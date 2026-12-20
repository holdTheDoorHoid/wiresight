//! How long since the user last touched the keyboard or mouse, and whether
//! the session is locked.

use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, DESKTOP_CONTROL_FLAGS, DESKTOP_SWITCHDESKTOP, OpenInputDesktop,
};
use windows::Win32::System::SystemInformation::GetTickCount;
use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

/// Seconds since the last keyboard or mouse input in this session.
pub fn idle_seconds() -> Option<u64> {
    let mut info = LASTINPUTINFO {
        cbSize: size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: `info` is a valid structure with `cbSize` set as required.
    if !unsafe { GetLastInputInfo(&mut info) }.as_bool() {
        return None;
    }
    // SAFETY: GetTickCount has no preconditions.
    let now = unsafe { GetTickCount() };
    // Both are 32-bit millisecond counters that wrap every 49.7 days.
    Some(u64::from(now.wrapping_sub(info.dwTime)) / 1000)
}

/// The session's input desktop cannot be opened: the lock screen (or
/// another secure desktop, such as an elevation prompt) is showing.
pub fn session_locked() -> bool {
    // SAFETY: asks for the least access that fails on the secure desktop;
    // the handle is closed below.
    match unsafe { OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_SWITCHDESKTOP) } {
        Ok(desk) => {
            // SAFETY: the handle came from OpenInputDesktop and is closed
            // once.
            let _ = unsafe { CloseDesktop(desk) };
            false
        }
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_time_is_sane() {
        // Under a service account there may be no input at all; when there
        // is an answer it is under 50 days.
        if let Some(secs) = idle_seconds() {
            assert!(secs < 50 * 86_400);
        }
        let _ = session_locked();
    }
}
