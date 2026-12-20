//! Starting Wiresight when the user signs in, through the per-user Run key
//! (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`). Nothing here
//! needs administrator rights or touches other users.

use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SZ, RRF_RT_REG_SZ, RegCloseKey,
    RegDeleteValueW, RegGetValueW, RegOpenKeyExW, RegSetValueExW,
};
use windows::core::{HSTRING, w};

const RUN_KEY: windows::core::PCWSTR = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run");

/// The command line Windows runs at sign-in for `name`, if there is one.
pub fn startup_command(name: &str) -> Option<String> {
    let value = HSTRING::from(name);
    let mut size: u32 = 0;
    // SAFETY: first call asks only for the size; no buffer is passed.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            RUN_KEY,
            &value,
            RRF_RT_REG_SZ,
            None,
            None,
            Some(&mut size),
        )
    };
    if status.is_err() || size == 0 {
        return None;
    }
    let mut buffer = vec![0u16; (size as usize).div_ceil(2)];
    // SAFETY: `buffer` holds `size` bytes, as Windows asked for.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            RUN_KEY,
            &value,
            RRF_RT_REG_SZ,
            None,
            Some(buffer.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    if status.is_err() {
        return None;
    }
    let text = String::from_utf16_lossy(&buffer);
    Some(text.trim_end_matches('\0').to_owned())
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: closing a key this module opened.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

/// Start `command` at sign-in under the name `name`, or stop doing so.
pub fn set_startup_command(name: &str, command: Option<&str>) -> Result<(), String> {
    let mut key = HKEY::default();
    // SAFETY: opens the current user's Run key; `key` receives the handle,
    // which `Key` closes.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            RUN_KEY,
            None,
            KEY_SET_VALUE | KEY_QUERY_VALUE,
            &mut key,
        )
    };
    if status.is_err() {
        return Err(format!("could not open the Run key ({})", status.0));
    }
    let key = Key(key);
    let value = HSTRING::from(name);
    match command {
        Some(command) => {
            let mut data: Vec<u8> = command
                .encode_utf16()
                .chain(std::iter::once(0))
                .flat_map(u16::to_le_bytes)
                .collect();
            data.shrink_to_fit();
            // SAFETY: `data` is a NUL-terminated UTF-16 string as bytes.
            let status = unsafe { RegSetValueExW(key.0, &value, None, REG_SZ, Some(&data)) };
            if status.is_err() {
                return Err(format!("could not write the Run entry ({})", status.0));
            }
        }
        None => {
            // SAFETY: deletes one value under a key we hold open.
            let status = unsafe { RegDeleteValueW(key.0, &value) };
            if status.is_err() && status != ERROR_FILE_NOT_FOUND {
                return Err(format!("could not remove the Run entry ({})", status.0));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_entry_reads_as_none() {
        // Reads only; never writes to the real Run key in tests.
        assert_eq!(
            startup_command("Wiresight test entry that does not exist"),
            None
        );
    }
}
