//! Which Windows services run inside which process.
//!
//! Many services share one `svchost.exe`, so a PID alone says little. The
//! service manager reports the host process of every running service to any
//! user.

use std::collections::HashMap;

use windows::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
    SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows::core::PCWSTR;

use crate::Error;

/// A running service and the process that hosts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInfo {
    /// Short name, for example `Dnscache`.
    pub name: String,
    /// Display name, for example `DNS Client`.
    pub display_name: String,
}

struct Manager(SC_HANDLE);

impl Drop for Manager {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenSCManagerW and is closed once.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

/// Read a NUL-terminated UTF-16 string the service manager placed inside
/// `buf`. Refuses pointers that fall outside the buffer.
fn string_in(buf: &[u64], ptr: *const u16) -> Option<String> {
    let start = buf.as_ptr() as usize;
    let end = start + size_of_val(buf);
    let mut at = ptr as usize;
    if at < start || at >= end || !(at - start).is_multiple_of(2) {
        return None;
    }
    let mut units = Vec::new();
    while at + 2 <= end {
        // SAFETY: `at` is inside `buf`, 2-byte aligned, and at least two
        // bytes remain before the end of the buffer.
        let unit = unsafe { *(at as *const u16) };
        if unit == 0 {
            return Some(String::from_utf16_lossy(&units));
        }
        units.push(unit);
        at += 2;
    }
    None
}

/// Running services keyed by host process ID.
pub fn services_by_pid() -> Result<HashMap<u32, Vec<ServiceInfo>>, Error> {
    // SAFETY: null machine and database names mean "this computer's active
    // database"; the result is checked.
    let manager = Manager(
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) }
            .map_err(|e| Error::Os(e.message()))?,
    );

    // `u64` storage keeps the returned structures aligned.
    let mut buf: Vec<u64> = vec![0; 32 * 1024];
    let mut out: HashMap<u32, Vec<ServiceInfo>> = HashMap::new();
    let mut resume = 0u32;
    for _ in 0..64 {
        let mut needed = 0u32;
        let mut count = 0u32;
        // SAFETY: the byte view covers exactly `buf`, which stays alive and
        // unaliased for the call; out-pointers are valid.
        let bytes = unsafe {
            std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), size_of_val(&buf[..]))
        };
        // SAFETY: arguments as described above.
        let result = unsafe {
            EnumServicesStatusExW(
                manager.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                Some(bytes),
                &mut needed,
                &mut count,
                Some(&mut resume),
                PCWSTR::null(),
            )
        };
        let more = match &result {
            Ok(()) => false,
            // ERROR_MORE_DATA: this batch is valid, more follow.
            Err(e) if e.code().0 as u32 == 0x8007_00EA => true,
            Err(e) => return Err(Error::Os(e.message())),
        };
        let max = size_of_val(&buf[..]) / size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
        let count = (count as usize).min(max);
        // SAFETY: the call wrote `count` entries at the start of `buf`,
        // bounded above by what fits in it.
        let entries = unsafe {
            std::slice::from_raw_parts(buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), count)
        };
        for entry in entries {
            let pid = entry.ServiceStatusProcess.dwProcessId;
            if pid == 0 {
                continue;
            }
            let Some(name) = string_in(&buf, entry.lpServiceName.0) else {
                continue;
            };
            let display_name =
                string_in(&buf, entry.lpDisplayName.0).unwrap_or_else(|| name.clone());
            out.entry(pid)
                .or_default()
                .push(ServiceInfo { name, display_name });
        }
        if !more {
            break;
        }
        if needed as usize > size_of_val(&buf[..]) {
            buf = vec![0; (needed as usize).div_ceil(8) + 1024];
        }
    }
    for list in out.values_mut() {
        list.sort_by(|a, b| a.display_name.cmp(&b.display_name));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_running_services() {
        let map = services_by_pid().expect("service list");
        let all: Vec<&ServiceInfo> = map.values().flatten().collect();
        assert!(all.len() > 10, "only {} services", all.len());
        // The event log runs on every Windows machine.
        assert!(all.iter().any(|s| s.name.eq_ignore_ascii_case("EventLog")));
    }
}
