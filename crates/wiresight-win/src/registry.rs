//! Reading single values from the registry. Read only: nothing here opens
//! a key for writing.

use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_QWORD,
    REG_SZ, REG_VALUE_TYPE, RRF_NOEXPAND, RRF_RT_ANY, RegGetValueW,
};
use windows::core::PCWSTR;

use crate::Error;
use crate::wide::{from_wide, to_wide};

/// The largest value read, as a guard against an unexpectedly huge one.
const MAX_VALUE: u32 = 64 * 1024;

/// Which part of the registry a key is under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegRoot {
    /// `HKEY_CURRENT_USER`: the signed-in user's settings.
    CurrentUser,
    /// `HKEY_LOCAL_MACHINE`: settings for the whole computer.
    LocalMachine,
}

/// A value read from the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegValue {
    /// `REG_DWORD` or `REG_QWORD`.
    Number(u64),
    /// `REG_SZ` or `REG_EXPAND_SZ` (not expanded).
    Text(String),
    /// `REG_BINARY` and any other type, as raw bytes.
    Bytes(Vec<u8>),
}

impl RegValue {
    pub fn number(&self) -> Option<u64> {
        match self {
            RegValue::Number(n) => Some(*n),
            _ => None,
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            RegValue::Text(t) => Some(t),
            _ => None,
        }
    }
}

fn root_key(root: RegRoot) -> HKEY {
    match root {
        RegRoot::CurrentUser => HKEY_CURRENT_USER,
        RegRoot::LocalMachine => HKEY_LOCAL_MACHINE,
    }
}

/// Read one value. `Ok(None)` when the key or the value does not exist.
pub fn read_reg_value(root: RegRoot, subkey: &str, name: &str) -> Result<Option<RegValue>, Error> {
    let subkey = to_wide(subkey.as_ref())?;
    let name = to_wide(name.as_ref())?;
    // `u64` storage keeps numbers aligned; sized in bytes below.
    let mut buf: Vec<u64> = vec![0; 512];
    for _ in 0..4 {
        let mut kind = REG_VALUE_TYPE(0);
        let mut size = u32::try_from(size_of_val(&buf[..])).unwrap_or(u32::MAX);
        // SAFETY: both names are NUL-terminated UTF-16 buffers that outlive
        // the call; `buf` is writable for `size` bytes; `kind` and `size`
        // are valid out-pointers. The function writes at most `size` bytes.
        let status = unsafe {
            RegGetValueW(
                root_key(root),
                PCWSTR(subkey.as_ptr()),
                PCWSTR(name.as_ptr()),
                RRF_RT_ANY | RRF_NOEXPAND,
                Some(&mut kind),
                Some(buf.as_mut_ptr().cast()),
                Some(&mut size),
            )
        };
        // A missing value, or a missing key (path not found).
        if status == ERROR_FILE_NOT_FOUND || status.0 == 3 {
            return Ok(None);
        }
        if status == ERROR_MORE_DATA {
            if size > MAX_VALUE {
                return Err(Error::Os("registry value is too large".into()));
            }
            buf = vec![0; (size as usize).div_ceil(8) + 1];
            continue;
        }
        if status != ERROR_SUCCESS {
            return Err(if status.0 == 5 {
                Error::AccessDenied
            } else {
                Error::Os(format!("registry read failed ({})", status.0))
            });
        }
        let len = (size as usize).min(size_of_val(&buf[..]));
        // SAFETY: `buf` is a live allocation of at least `len` bytes, all of
        // them initialised (it was zero-filled); the view is read-only and
        // ends before `buf` is touched again.
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len) };
        return Ok(Some(decode(kind, bytes)));
    }
    Err(Error::Os("registry value kept growing".into()))
}

fn decode(kind: REG_VALUE_TYPE, bytes: &[u8]) -> RegValue {
    match kind {
        REG_DWORD if bytes.len() >= 4 => RegValue::Number(u64::from(u32::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]))),
        REG_QWORD if bytes.len() >= 8 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[..8]);
            RegValue::Number(u64::from_le_bytes(b))
        }
        REG_SZ | REG_EXPAND_SZ => {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            RegValue::Text(from_wide(&units))
        }
        REG_BINARY => RegValue::Bytes(bytes.to_vec()),
        _ => RegValue::Bytes(bytes.to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_value_every_windows_has() {
        let value = read_reg_value(
            RegRoot::LocalMachine,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "SystemRoot",
        )
        .expect("read")
        .expect("present");
        assert!(value.text().is_some_and(|t| t.len() > 3), "{value:?}");
    }

    #[test]
    fn missing_values_are_none() {
        let value = read_reg_value(
            RegRoot::CurrentUser,
            r"Software\Wiresight-test-key-that-does-not-exist",
            "Nothing",
        )
        .expect("read");
        assert_eq!(value, None);
    }

    #[test]
    fn decodes_types() {
        assert_eq!(
            decode(REG_DWORD, &[1, 0, 0, 0]),
            RegValue::Number(1),
            "dword"
        );
        assert_eq!(
            decode(REG_SZ, &[b'h', 0, b'i', 0, 0, 0]),
            RegValue::Text("hi".into())
        );
        assert_eq!(decode(REG_BINARY, &[1, 2]), RegValue::Bytes(vec![1, 2]));
    }
}
