//! Whether this process runs with administrator rights, and restarting it
//! with them.

use std::ffi::c_void;
use std::path::Path;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{PCWSTR, w};

use crate::Error;
use crate::wide::to_wide;

/// True when the process token is elevated.
pub fn is_elevated() -> bool {
    let mut token = HANDLE::default();
    // SAFETY: the pseudo-handle for this process needs no closing; `token`
    // is a valid out-pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION::default();
    let mut used = 0u32;
    // SAFETY: `elevation` is writable for its size; `used` is a valid
    // out-pointer.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut used,
        )
    }
    .is_ok();
    // SAFETY: closing the token opened above, once.
    let _ = unsafe { CloseHandle(token) };
    ok && elevation.TokenIsElevated != 0
}

/// Start `exe` with administrator rights, which shows the Windows consent
/// prompt. Returns once the prompt is answered; an error means it was
/// declined or failed.
pub fn run_elevated(exe: &Path, arguments: &str) -> Result<(), Error> {
    let file = to_wide(exe.as_os_str())?;
    let args = to_wide(arguments.as_ref())?;
    // SAFETY: all strings are NUL-terminated and outlive the call.
    let result = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(file.as_ptr()),
            PCWSTR(args.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    // Values above 32 mean success.
    if result.0 as usize > 32 {
        Ok(())
    } else {
        Err(Error::Os(
            "Windows did not start the program with administrator rights".into(),
        ))
    }
}
