//! UTF-16 string conversion for Win32 calls.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use crate::Error;

/// NUL-terminated UTF-16 copy of `s`. Rejects embedded NULs, which would
/// silently truncate the string on the Win32 side.
pub(crate) fn to_wide(s: &OsStr) -> Result<Vec<u16>, Error> {
    let mut out: Vec<u16> = s.encode_wide().collect();
    if out.contains(&0) {
        return Err(Error::EmbeddedNul);
    }
    out.push(0);
    Ok(out)
}

/// Text up to the first NUL in a UTF-16 buffer.
pub(crate) fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}
