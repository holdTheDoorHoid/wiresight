//! Process enumeration that works without administrator rights.
//!
//! An ordinary user cannot open processes that belong to other accounts, so
//! anything that asks each process about itself comes back empty for system
//! services. The system-wide process table has no such limit: it reports
//! every process's name, parent, start time, CPU time, memory and I/O totals
//! to any caller. A second query returns the executable path for a PID
//! without opening the process. This is the same route Task Manager and
//! Process Hacker take.

use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::Mutex;

use windows::Wdk::System::SystemInformation::{
    NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS, SystemProcessInformation,
};
use windows::Win32::Foundation::{
    CloseHandle, HANDLE, STATUS_BUFFER_TOO_SMALL, STATUS_INFO_LENGTH_MISMATCH,
};
use windows::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};
use windows::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::core::{PCWSTR, PWSTR};

use crate::Error;
use crate::wide::from_wide;

#[cfg(not(target_pointer_width = "64"))]
compile_error!("the process table layout below is for 64-bit Windows only");

/// 100-nanosecond intervals between 1601-01-01 and the Unix epoch.
const FILETIME_UNIX_OFFSET: i64 = 116_444_736_000_000_000;

/// Information class that maps a PID to its image path
/// (`SystemProcessIdInformation`). Not named in the Windows SDK headers.
const SYSTEM_PROCESS_ID_INFORMATION: SYSTEM_INFORMATION_CLASS = SYSTEM_INFORMATION_CLASS(88);

/// Refuse to grow the process-table buffer beyond this; a request for more
/// means something is wrong.
const MAX_TABLE_BYTES: usize = 256 * 1024 * 1024;

/// Counted UTF-16 string as the kernel lays it out on 64-bit Windows.
#[repr(C)]
#[derive(Clone, Copy)]
struct RawUnicodeString {
    /// Length in bytes, not characters.
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

/// One entry of the process table (`SYSTEM_PROCESS_INFORMATION`). The layout
/// has been stable since Windows Vista; the size is asserted below. An array
/// of per-thread records follows each entry and is skipped.
#[repr(C)]
#[derive(Clone, Copy)]
struct RawProcess {
    next_entry_offset: u32,
    number_of_threads: u32,
    working_set_private_size: i64,
    hard_fault_count: u32,
    number_of_threads_high_watermark: u32,
    cycle_time: u64,
    create_time: i64,
    user_time: i64,
    kernel_time: i64,
    image_name: RawUnicodeString,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
    handle_count: u32,
    session_id: u32,
    unique_process_key: usize,
    peak_virtual_size: usize,
    virtual_size: usize,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_page_count: usize,
    read_operation_count: i64,
    write_operation_count: i64,
    other_operation_count: i64,
    read_transfer_count: i64,
    write_transfer_count: i64,
    other_transfer_count: i64,
}

const RAW_PROCESS_SIZE: usize = size_of::<RawProcess>();
const _: () = assert!(RAW_PROCESS_SIZE == 256);
const _: () = assert!(size_of::<RawUnicodeString>() == 16);

/// One process as the system-wide table describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessRow {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    /// Seconds since the Unix epoch at which the process started.
    pub started: u64,
    /// Total CPU time used so far, kernel plus user, in 100 ns units.
    pub cpu_100ns: u64,
    /// Physical memory in use, in bytes.
    pub working_set: u64,
    /// Memory committed to this process alone, in bytes.
    pub private_bytes: u64,
    pub threads: u32,
    pub handles: u32,
    pub session_id: u32,
    /// Bytes read and written through file and device handles since start.
    pub read_bytes: u64,
    pub written_bytes: u64,
}

fn non_negative(value: i64) -> u64 {
    value.max(0) as u64
}

/// Copy the entries out of a process table. `table` holds exactly the bytes
/// the kernel wrote. Every offset and pointer the table contains is checked
/// against the bounds of `table` before it is followed.
fn parse_table(table: &[u8]) -> Vec<ProcessRow> {
    let mut rows = Vec::new();
    let base = table.as_ptr() as usize;
    let mut offset = 0usize;
    while let Some(entry) = table
        .get(offset..)
        .filter(|rest| rest.len() >= RAW_PROCESS_SIZE)
    {
        // SAFETY: `entry` is at least `RAW_PROCESS_SIZE` readable bytes, the
        // structure is plain data with no invalid bit patterns, and
        // `read_unaligned` places no requirement on alignment.
        let raw: RawProcess = unsafe { entry.as_ptr().cast::<RawProcess>().read_unaligned() };

        // The name's buffer pointer is an absolute address inside the table.
        let name_start = (raw.image_name.buffer as usize).wrapping_sub(base);
        let name_len = usize::from(raw.image_name.length);
        let name = match name_start
            .checked_add(name_len)
            .and_then(|end| table.get(name_start..end))
        {
            Some(bytes) if !raw.image_name.buffer.is_null() => {
                let units: Vec<u16> = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect();
                String::from_utf16_lossy(&units)
            }
            _ => String::new(),
        };

        let pid = raw.unique_process_id as u32;
        rows.push(ProcessRow {
            pid,
            parent_pid: raw.inherited_from_unique_process_id as u32,
            name: match (pid, name.is_empty()) {
                (0, _) => "System Idle Process".to_owned(),
                (_, true) => "System".to_owned(),
                (_, false) => name,
            },
            started: non_negative(raw.create_time.saturating_sub(FILETIME_UNIX_OFFSET))
                / 10_000_000,
            cpu_100ns: non_negative(raw.kernel_time).saturating_add(non_negative(raw.user_time)),
            working_set: raw.working_set_size as u64,
            private_bytes: raw.private_page_count as u64,
            threads: raw.number_of_threads,
            handles: raw.handle_count,
            session_id: raw.session_id,
            read_bytes: non_negative(raw.read_transfer_count),
            written_bytes: non_negative(raw.write_transfer_count),
        });

        let next = raw.next_entry_offset as usize;
        // A next offset smaller than one entry would loop or overlap.
        if next < RAW_PROCESS_SIZE {
            break;
        }
        offset = match offset.checked_add(next) {
            Some(o) => o,
            None => break,
        };
    }
    rows
}

/// Every process on the machine.
pub fn list_processes() -> Result<Vec<ProcessRow>, Error> {
    // `u64` storage keeps the buffer 8-byte aligned, as the kernel expects.
    let mut buf: Vec<u64> = vec![0; 64 * 1024];
    loop {
        let capacity = buf.len() * size_of::<u64>();
        let mut needed = 0u32;
        // SAFETY: `buf` is writable for `capacity` bytes, which is the length
        // passed, and `needed` is a valid out-pointer.
        let status = unsafe {
            NtQuerySystemInformation(
                SystemProcessInformation,
                buf.as_mut_ptr().cast::<c_void>(),
                capacity as u32,
                &mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH || status == STATUS_BUFFER_TOO_SMALL {
            // Processes come and go between calls, so ask for extra room.
            let want = (needed as usize).max(capacity) + 64 * 1024;
            if want > MAX_TABLE_BYTES {
                return Err(Error::Os("the process table is implausibly large".into()));
            }
            buf.resize(want.div_ceil(size_of::<u64>()), 0);
            continue;
        }
        if status.is_err() {
            return Err(Error::Os(format!(
                "reading the process table failed with status 0x{:08X}",
                status.0 as u32
            )));
        }
        let written = (needed as usize).min(capacity);
        // SAFETY: the kernel initialised the first `written` bytes of `buf`,
        // `written` does not exceed the allocation, and `u8` has no alignment
        // requirement. The slice is not used after `buf` is dropped.
        let table = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), written) };
        return Ok(parse_table(table));
    }
}

/// Maps kernel device names such as `\Device\HarddiskVolume3` to drive
/// letters such as `C:`.
#[derive(Debug, Default)]
struct DeviceMap(Vec<(String, String)>);

impl DeviceMap {
    fn load() -> Self {
        let mut pairs = Vec::new();
        // SAFETY: takes no arguments and returns a bitmask of drive letters.
        let drives = unsafe { GetLogicalDrives() };
        for index in 0..26u8 {
            if drives & (1 << index) == 0 {
                continue;
            }
            let drive = format!("{}:", char::from(b'A' + index));
            let name: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
            let mut target = [0u16; 512];
            // SAFETY: `name` is NUL-terminated and outlives the call; `target`
            // is a writable buffer whose length the wrapper passes along.
            let written = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut target)) };
            if written > 0 {
                pairs.push((from_wide(&target).to_lowercase(), drive));
            }
        }
        // Longest device name first, so `\Device\HarddiskVolume12` is not
        // mistaken for `\Device\HarddiskVolume1`.
        pairs.sort_by_key(|(device, _)| std::cmp::Reverse(device.len()));
        DeviceMap(pairs)
    }

    fn to_drive_path(&self, nt_path: &str) -> Option<PathBuf> {
        let lower = nt_path.to_lowercase();
        self.0.iter().find_map(|(device, drive)| {
            let rest = lower.strip_prefix(device.as_str())?;
            rest.starts_with('\\')
                .then(|| PathBuf::from(format!("{drive}{}", &nt_path[device.len()..])))
        })
    }
}

static DEVICE_MAP: Mutex<Option<DeviceMap>> = Mutex::new(None);

fn nt_to_win32(nt_path: &str) -> PathBuf {
    let mut guard = DEVICE_MAP.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(path) = guard.as_ref().and_then(|map| map.to_drive_path(nt_path)) {
        return path;
    }
    // Unknown device: a drive may have been attached since the map was built.
    let map = guard.insert(DeviceMap::load());
    map.to_drive_path(nt_path).unwrap_or_else(|| {
        // No drive letter (a network share, an unmounted volume). This prefix
        // lets ordinary file functions open a kernel path directly.
        PathBuf::from(format!(r"\\?\GLOBALROOT{nt_path}"))
    })
}

#[repr(C)]
struct RawProcessIdInformation {
    process_id: usize,
    image_name: RawUnicodeString,
}

/// Full path of the executable behind `pid`, without opening the process.
/// `None` for processes that have no executable file, such as the kernel's
/// own pseudo-processes, and for PIDs that no longer exist.
pub fn image_path(pid: u32) -> Option<PathBuf> {
    let mut units = 520usize;
    for _ in 0..3 {
        let mut name = vec![0u16; units];
        let mut info = RawProcessIdInformation {
            process_id: pid as usize,
            image_name: RawUnicodeString {
                length: 0,
                maximum_length: (units * 2).min(usize::from(u16::MAX) - 1) as u16,
                buffer: name.as_mut_ptr(),
            },
        };
        // SAFETY: `info` is the structure this information class expects and
        // its size is passed; the string inside it points at `name`, which is
        // writable for `maximum_length` bytes and outlives the call.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_ID_INFORMATION,
                (&raw mut info).cast::<c_void>(),
                size_of::<RawProcessIdInformation>() as u32,
                std::ptr::null_mut(),
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            // The kernel stored the size it needs in `maximum_length`.
            units = (usize::from(info.image_name.maximum_length) / 2 + 1).max(units * 2);
            continue;
        }
        if status.is_err() {
            return None;
        }
        let len = (usize::from(info.image_name.length) / 2).min(name.len());
        let nt_path = String::from_utf16_lossy(&name[..len]);
        // Kernel pseudo-processes such as "Registry" report a bare name
        // rather than a path; they have no file to inspect.
        return nt_path.starts_with('\\').then(|| nt_to_win32(&nt_path));
    }
    None
}

/// Closes a handle on drop.
struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful open call and is closed
        // exactly once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Account the process runs as, such as `SYSTEM` or the signed-in user's
/// name. `None` when Windows does not let the caller ask, which is the usual
/// answer for other accounts' processes when not elevated.
pub fn process_user(pid: u32) -> Option<String> {
    // SAFETY: plain values in, handle out; failure is reported as Err.
    let process =
        Owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?);
    let mut token = HANDLE::default();
    // SAFETY: the process handle is live and `token` is a valid out-pointer.
    unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) }.ok()?;
    let token = Owned(token);

    // `u64` storage keeps the buffer aligned for the structure read below.
    let mut buf = [0u64; 32];
    let capacity = size_of_val(&buf) as u32;
    let mut used = 0u32;
    // SAFETY: `buf` is writable for `capacity` bytes and `used` is a valid
    // out-pointer.
    unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            capacity,
            &mut used,
        )
    }
    .ok()?;
    if (used as usize) < size_of::<TOKEN_USER>() {
        return None;
    }
    // SAFETY: the call succeeded and wrote at least a TOKEN_USER at the start
    // of `buf`, which is 8-byte aligned. The SID it points to lies inside
    // `buf` and stays valid while `buf` is in scope.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };

    let mut name = [0u16; 257];
    let mut name_len = name.len() as u32;
    let mut domain = [0u16; 257];
    let mut domain_len = domain.len() as u32;
    let mut kind = SID_NAME_USE::default();
    // SAFETY: both buffers are writable for the lengths passed, the SID is
    // valid as established above, and a null system name means "this machine".
    unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid,
            Some(PWSTR(name.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut kind,
        )
    }
    .ok()?;
    let name = from_wide(&name);
    (!name.is_empty()).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_every_process_including_this_one() {
        let rows = list_processes().expect("process table");
        assert!(rows.len() > 10);
        let me = rows
            .iter()
            .find(|r| r.pid == std::process::id())
            .expect("own process is listed");
        assert!(me.working_set > 0);
        assert!(me.threads >= 1);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        assert!(me.started <= now && now - me.started < 3600, "{me:?}");
        // The kernel's pseudo-processes are always present.
        assert!(
            rows.iter()
                .any(|r| r.pid == 0 && r.name == "System Idle Process")
        );
        assert!(rows.iter().any(|r| r.pid == 4 && r.name == "System"));
    }

    #[test]
    fn resolves_paths_without_opening_processes() {
        let own = image_path(std::process::id()).expect("own path");
        let expected = std::env::current_exe().expect("current exe");
        assert_eq!(
            own.to_string_lossy().to_lowercase(),
            expected.to_string_lossy().to_lowercase()
        );

        // Service hosts run as SYSTEM and cannot be opened by an ordinary
        // user, yet their path must still resolve.
        let rows = list_processes().expect("process table");
        let services: Vec<_> = rows.iter().filter(|r| r.name == "services.exe").collect();
        assert!(!services.is_empty());
        let path = image_path(services[0].pid).expect("services.exe path");
        assert!(
            path.to_string_lossy()
                .to_lowercase()
                .ends_with(r"\system32\services.exe"),
            "{path:?}"
        );
        assert!(path.exists(), "{path:?} should be an openable path");

        // Kernel pseudo-processes have a name but no file.
        for row in rows.iter().filter(|r| r.name == "Registry") {
            assert_eq!(image_path(row.pid), None);
        }
        assert_eq!(image_path(0), None);
        assert_eq!(image_path(0xFFFF_FFF3), None);
    }

    #[test]
    fn names_the_owner_of_this_process() {
        let user = process_user(std::process::id()).expect("own user");
        assert!(!user.is_empty());
        assert_eq!(process_user(0xFFFF_FFF3), None);
    }

    #[test]
    fn maps_devices_to_drive_letters() {
        let map = DeviceMap(vec![
            (r"\device\harddiskvolume12".into(), "D:".into()),
            (r"\device\harddiskvolume1".into(), "C:".into()),
        ]);
        assert_eq!(
            map.to_drive_path(r"\Device\HarddiskVolume1\Windows\notepad.exe"),
            Some(PathBuf::from(r"C:\Windows\notepad.exe"))
        );
        assert_eq!(
            map.to_drive_path(r"\Device\HarddiskVolume12\x.exe"),
            Some(PathBuf::from(r"D:\x.exe"))
        );
        assert_eq!(map.to_drive_path(r"\Device\Mup\server\share\x.exe"), None);
    }

    #[test]
    fn parser_rejects_out_of_bounds_tables() {
        assert!(parse_table(&[]).is_empty());
        assert!(parse_table(&[0u8; 100]).is_empty());

        // One zeroed entry: PID 0, no name, no next entry.
        let rows = parse_table(&[0u8; RAW_PROCESS_SIZE]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "System Idle Process");

        // A name pointer and a next offset that both point outside the table
        // must be ignored rather than followed.
        let mut bad = vec![0u8; RAW_PROCESS_SIZE];
        bad[0..4].copy_from_slice(&u32::MAX.to_le_bytes()); // next_entry_offset
        bad[56..58].copy_from_slice(&64u16.to_le_bytes()); // image_name.length
        bad[64..72].copy_from_slice(&0x1000usize.to_le_bytes()); // image_name.buffer
        bad[80..88].copy_from_slice(&1234usize.to_le_bytes()); // unique_process_id
        let rows = parse_table(&bad);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].pid, 1234);
        assert_eq!(rows[0].name, "System");
    }
}
