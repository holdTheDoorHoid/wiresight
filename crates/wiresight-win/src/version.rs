//! The version number stored in a program file's version resource.

use std::path::Path;

use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
};
use windows::core::{PCWSTR, w};

use crate::wide::to_wide;

/// The largest version resource read.
const MAX_RESOURCE: u32 = 1024 * 1024;
/// `VS_FIXEDFILEINFO::dwSignature`.
const SIGNATURE: u32 = 0xFEEF_04BD;

/// File version such as `126.0.6478.127`, when the file has one.
pub fn file_version(path: &Path) -> Option<String> {
    let wide = to_wide(path.as_os_str()).ok()?;
    // SAFETY: `wide` is a NUL-terminated path that outlives the call.
    let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), None) };
    if size == 0 || size > MAX_RESOURCE {
        return None;
    }
    // `u64` storage keeps the resource's structures aligned.
    let mut buf: Vec<u64> = vec![0; (size as usize).div_ceil(8)];
    // SAFETY: `buf` is writable for at least `size` bytes.
    unsafe { GetFileVersionInfoW(PCWSTR(wide.as_ptr()), None, size, buf.as_mut_ptr().cast()) }
        .ok()?;
    let mut fixed: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut len = 0u32;
    // SAFETY: `buf` holds the resource just read; "\" asks for the root
    // VS_FIXEDFILEINFO, returned as a pointer into `buf`.
    let found = unsafe { VerQueryValueW(buf.as_ptr().cast(), w!("\\"), &mut fixed, &mut len) };
    if !found.as_bool() || fixed.is_null() || (len as usize) < size_of::<VS_FIXEDFILEINFO>() {
        return None;
    }
    let start = buf.as_ptr() as usize;
    let end = start + size_of_val(&buf[..]);
    let at = fixed as usize;
    if at < start
        || at + size_of::<VS_FIXEDFILEINFO>() > end
        || !at.is_multiple_of(align_of::<VS_FIXEDFILEINFO>())
    {
        return None;
    }
    // SAFETY: the pointer lies inside `buf` with room for the whole
    // structure and is aligned (all checked above); `buf` is still alive.
    let info = unsafe { *(fixed as *const VS_FIXEDFILEINFO) };
    if info.dwSignature != SIGNATURE {
        return None;
    }
    let (ms, ls) = (info.dwFileVersionMS, info.dwFileVersionLS);
    Some(format!(
        "{}.{}.{}.{}",
        ms >> 16,
        ms & 0xFFFF,
        ls >> 16,
        ls & 0xFFFF
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_windows_file_version() {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot");
        let notepad = Path::new(&root).join("System32").join("notepad.exe");
        let version = file_version(&notepad).expect("version");
        assert_eq!(version.split('.').count(), 4, "{version}");
        assert_eq!(file_version(Path::new(r"C:\no\such\file.exe")), None);
    }
}
