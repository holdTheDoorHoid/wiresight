//! Windows notifications, a warning sound and the local time of day.
//!
//! Notifications use a notification-area icon with a balloon message, which
//! Windows 10 and 11 show as an ordinary notification. That works for a
//! plain desktop program without registering an application identity. The
//! icon lives on its own thread with a message-only window and is removed
//! when the [`Notifier`] is dropped.

use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::System::Diagnostics::Debug::MessageBeep;
use windows::Win32::System::SystemInformation::GetLocalTime;
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_TIP, NIIF_INFO, NIIF_LARGE_ICON, NIIF_USER, NIIF_WARNING, NIM_ADD,
    NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, HWND_MESSAGE,
    IDI_INFORMATION, LoadIconW, MB_ICONEXCLAMATION, MSG, PostMessageW, PostQuitMessage,
    RegisterClassW, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLOSE, WM_DESTROY, WNDCLASSW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    SPI_GETWORKAREA, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SystemParametersInfoW,
};
use windows::core::w;

use crate::icon::{IconGuard, balloon_icon};
use crate::icon_pixels::Icon;

/// Posted to the window when a message is waiting in the channel.
const WM_WAKE: u32 = WM_APP + 1;

enum Job {
    Show {
        title: String,
        body: String,
        warning: bool,
        image: Option<Icon>,
    },
}

/// Shows Windows notifications from a notification-area icon.
pub struct Notifier {
    jobs: Sender<Job>,
    /// The message-only window, as a number so the type is `Send`.
    window: isize,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for Notifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notifier").finish_non_exhaustive()
    }
}

/// Copy `text` into a fixed UTF-16 field, cut to fit with a terminating NUL.
fn fill(field: &mut [u16], text: &str) {
    let Some(room) = field.len().checked_sub(1) else {
        return;
    };
    let mut n = 0;
    for unit in text.encode_utf16().filter(|&u| u != 0).take(room) {
        field[n] = unit;
        n += 1;
    }
    field[n] = 0;
}

extern "system" fn window_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if msg == WM_DESTROY {
        // SAFETY: called on the thread that owns the message loop.
        unsafe { PostQuitMessage(0) };
        return LRESULT(0);
    }
    // SAFETY: forwarding the arguments Windows passed us, unchanged.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

fn icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        ..Default::default()
    }
}

fn run(jobs: Receiver<Job>, ready: Sender<Option<isize>>) {
    let class = w!("WiresightNotifier");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(window_proc),
        lpszClassName: class,
        ..Default::default()
    };
    // SAFETY: `wc` is fully initialised and its strings are static. A
    // second registration in the same process fails harmlessly and the
    // existing class is used.
    unsafe { RegisterClassW(&wc) };
    // SAFETY: creates a message-only window of the class registered above;
    // no pointers are passed besides the static class name.
    let hwnd = match unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class,
            w!("Wiresight"),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            Some(HWND_MESSAGE),
            None,
            None,
            None,
        )
    } {
        Ok(hwnd) => hwnd,
        Err(_) => {
            let _ = ready.send(None);
            return;
        }
    };

    let mut data = icon_data(hwnd);
    data.uFlags = NIF_ICON | NIF_TIP;
    // SAFETY: loads a shared system icon; nothing to free.
    if let Ok(icon) = unsafe { LoadIconW(None, IDI_INFORMATION) } {
        data.hIcon = icon;
    }
    fill(&mut data.szTip, "Wiresight");
    // SAFETY: `data` is a valid NOTIFYICONDATAW for our own window.
    let added = unsafe { Shell_NotifyIconW(NIM_ADD, &data) }.as_bool();
    let _ = ready.send(added.then_some(hwnd.0 as isize));
    if !added {
        // SAFETY: `hwnd` is the window created above, on this thread.
        let _ = unsafe { DestroyWindow(hwnd) };
        return;
    }

    // The picture of the last notification, kept alive while it may be on
    // screen and freed when the next one replaces it.
    let mut _balloon: Option<IconGuard> = None;
    let mut msg = MSG::default();
    // SAFETY: standard message loop on the thread that owns `hwnd`.
    while unsafe { GetMessageW(&mut msg, None, 0, 0) }.as_bool() {
        if msg.message == WM_WAKE {
            while let Ok(job) = jobs.try_recv() {
                match job {
                    Job::Show {
                        title,
                        body,
                        warning,
                        image,
                    } => {
                        let picture = balloon_icon(image.as_ref());
                        let mut note = icon_data(hwnd);
                        note.uFlags = NIF_INFO;
                        note.dwInfoFlags = match &picture {
                            // The program's own icon, shown large.
                            Some(p) => {
                                note.hBalloonIcon = p.0;
                                NIIF_USER | NIIF_LARGE_ICON
                            }
                            None if warning => NIIF_WARNING,
                            None => NIIF_INFO,
                        };
                        fill(&mut note.szInfoTitle, &title);
                        fill(&mut note.szInfo, &body);
                        // SAFETY: `note` is valid and refers to the icon
                        // added above; the balloon icon stays alive until
                        // the next notification.
                        unsafe {
                            let _ = Shell_NotifyIconW(NIM_MODIFY, &note);
                        }
                        _balloon = picture;
                    }
                }
            }
            continue;
        }
        if msg.message == WM_CLOSE && msg.hwnd == hwnd {
            break;
        }
        // SAFETY: `msg` was filled in by GetMessageW.
        unsafe { DispatchMessageW(&msg) };
    }
    // SAFETY: removes our own icon, then destroys our own window on the
    // thread that created it.
    unsafe {
        let _ = Shell_NotifyIconW(NIM_DELETE, &icon_data(hwnd));
        let _ = DestroyWindow(hwnd);
    }
}

impl Notifier {
    /// Add the notification-area icon. `None` if Windows refused.
    pub fn new() -> Option<Self> {
        let (jobs, rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("notifications".into())
            .spawn(move || run(rx, ready_tx))
            .ok()?;
        match ready_rx.recv().ok().flatten() {
            Some(window) => Some(Notifier {
                jobs,
                window,
                thread: Some(thread),
            }),
            None => {
                let _ = thread.join();
                None
            }
        }
    }

    fn post(&self, msg: u32) -> bool {
        let hwnd = HWND(self.window as *mut core::ffi::c_void);
        // SAFETY: posting a message carries no pointers; if the window is
        // already gone the call fails and nothing happens.
        unsafe { PostMessageW(Some(hwnd), msg, WPARAM(0), LPARAM(0)) }.is_ok()
    }

    /// Show a notification. Long text is cut to what Windows allows
    /// (63 characters of title, 255 of text). `image`, such as the
    /// program's own icon (32 × 32 works best), replaces the information or
    /// warning symbol.
    pub fn show(&self, title: &str, body: &str, warning: bool, image: Option<Icon>) {
        let job = Job::Show {
            title: title.to_owned(),
            body: body.to_owned(),
            warning,
            image,
        };
        if self.jobs.send(job).is_ok() {
            self.post(WM_WAKE);
        }
    }
}

impl Drop for Notifier {
    fn drop(&mut self) {
        // WM_CLOSE is picked out of the queue by the loop, which then
        // removes the icon.
        if self.post(WM_CLOSE)
            && let Some(thread) = self.thread.take()
        {
            let _ = thread.join();
        }
    }
}

/// Play the standard Windows warning sound.
pub fn warning_sound() {
    // SAFETY: no arguments besides a constant; failure is harmless.
    unsafe {
        let _ = MessageBeep(MB_ICONEXCLAMATION);
    }
}

/// The primary screen's work area (without the taskbar) in physical
/// pixels: left, top, right, bottom.
pub fn work_area() -> Option<(i32, i32, i32, i32)> {
    let mut rect = RECT::default();
    // SAFETY: SPI_GETWORKAREA writes one RECT to the pointer given, which
    // points at a live, correctly sized local.
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            Some((&raw mut rect).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    };
    ok.is_ok()
        .then_some((rect.left, rect.top, rect.right, rect.bottom))
        .filter(|(l, t, r, b)| r > l && b > t)
}

/// The local time: (day of week with 0 = Sunday, hour 0–23, minute).
pub fn local_time() -> (u8, u8, u8) {
    // SAFETY: GetLocalTime only writes the returned struct.
    let t = unsafe { GetLocalTime() };
    (t.wDayOfWeek as u8, t.wHour as u8, t.wMinute as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fill_cuts_and_terminates() {
        let mut field = [7u16; 4];
        fill(&mut field, "abcdef");
        assert_eq!(field, [97, 98, 99, 0]);
        fill(&mut field, "a\0b");
        assert_eq!(&field[..3], &[97, 98, 0]);
    }

    #[test]
    fn work_area_is_sane() {
        let (l, t, r, b) = work_area().expect("work area");
        assert!(r > l && b > t);
    }

    #[test]
    fn local_time_is_in_range() {
        let (day, hour, minute) = local_time();
        assert!(day < 7 && hour < 24 && minute < 60);
    }

    #[test]
    #[ignore = "shows a real Windows notification and plays a sound"]
    fn shows_a_notification() {
        let n = Notifier::new().expect("notification icon");
        n.show(
            "Wiresight test",
            "If you can read this, notifications work.",
            false,
            crate::program_icon(std::path::Path::new(r"C:\Windows\explorer.exe"), 32),
        );
        warning_sound();
        std::thread::sleep(std::time::Duration::from_secs(6));
    }
}
