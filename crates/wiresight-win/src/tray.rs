//! The notification-area (tray) icon with its menu.
//!
//! A thread owns a hidden window that receives the icon's mouse messages.
//! Clicks become [`TrayEvent`]s on a channel; the app is woken through the
//! callback given to [`Tray::new`], since its own loop may be asleep while
//! the main window is hidden.

use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_WARNING, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIcon, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, HICON, MF_CHECKED,
    MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, PostMessageW, PostQuitMessage, RegisterClassW,
    SetForegroundWindow, TPM_BOTTOMALIGN, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu,
    WINDOW_EX_STYLE, WM_APP, WM_CLOSE, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL,
    WM_RBUTTONUP, WNDCLASSW, WS_POPUP,
};
use windows::core::{HSTRING, w};

/// Posted to the window when a job is waiting in the channel.
const WM_WAKE: u32 = WM_APP + 11;
/// The icon's mouse messages arrive as this message.
const WM_TRAY: u32 = WM_APP + 12;

/// What the user picked in the tray.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    /// Click on the icon, or "Open Wiresight".
    Open,
    /// Snooze pop-ups for this many minutes; 0 resumes.
    Snooze(u32),
    ToggleIncognito,
    ToggleMiniViewer,
    Quit,
}

/// What the menu shows ticked or greyed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrayState {
    pub incognito: bool,
    pub mini_viewer: bool,
    /// "Snoozed until 14:30", or `None` when not snoozed.
    pub snoozed: Option<String>,
    /// Tooltip text, such as "Wiresight: 1.2 MB/s down".
    pub tip: String,
}

enum Job {
    State(TrayState),
    Notify {
        title: String,
        body: String,
        warning: bool,
    },
}

/// The tray icon. Dropping it removes the icon.
pub struct Tray {
    jobs: Sender<Job>,
    window: isize,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for Tray {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tray").finish_non_exhaustive()
    }
}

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

fn icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 7,
        ..Default::default()
    }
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

/// Build an icon from straight RGBA pixels, `size` × `size`.
fn make_icon(rgba: &[u8], size: i32) -> Option<HICON> {
    let side = usize::try_from(size).ok()?;
    if rgba.len() != side * side * 4 {
        return None;
    }
    // Colour bits as BGRA; the AND mask is all zeros because the alpha
    // channel decides transparency for 32-bit icons.
    let mut bgra = Vec::with_capacity(rgba.len());
    for px in rgba.as_chunks::<4>().0 {
        bgra.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
    }
    let mask = vec![0u8; side.div_ceil(8).next_multiple_of(2) * side];
    // SAFETY: both buffers are live for the call and sized for a
    // `size`×`size` icon (1-bit mask rows padded to 16 bits, 32-bit colour).
    unsafe { CreateIcon(None, size, size, 1, 32, mask.as_ptr(), bgra.as_ptr()) }.ok()
}

const ID_OPEN: usize = 1;
const ID_SNOOZE_1H: usize = 2;
const ID_SNOOZE_8H: usize = 3;
const ID_SNOOZE_24H: usize = 4;
const ID_RESUME: usize = 5;
const ID_INCOGNITO: usize = 6;
const ID_MINI: usize = 7;
const ID_QUIT: usize = 8;

fn show_menu(hwnd: HWND, state: &TrayState) -> Option<TrayEvent> {
    // SAFETY: creates a menu owned by this function and destroyed below.
    let menu = unsafe { CreatePopupMenu() }.ok()?;
    let add = |flags, id: usize, text: &str| {
        let text = HSTRING::from(text);
        // SAFETY: `menu` is live; the string outlives the call (copied by Windows).
        unsafe {
            let _ = AppendMenuW(menu, flags, id, &text);
        }
    };
    add(MF_STRING, ID_OPEN, "Open Wiresight");
    // SAFETY: appends a separator to the live menu.
    unsafe {
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, None);
    }
    match &state.snoozed {
        Some(until) => {
            add(MF_STRING | MF_GRAYED, 0, until);
            add(MF_STRING, ID_RESUME, "Resume pop-ups now");
        }
        None => {
            add(MF_STRING, ID_SNOOZE_1H, "Snooze pop-ups for 1 hour");
            add(MF_STRING, ID_SNOOZE_8H, "Snooze pop-ups for 8 hours");
            add(MF_STRING, ID_SNOOZE_24H, "Snooze pop-ups for 24 hours");
        }
    }
    add(
        if state.incognito {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING
        },
        ID_INCOGNITO,
        "Incognito (record no history)",
    );
    add(
        if state.mini_viewer {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING
        },
        ID_MINI,
        "Mini viewer",
    );
    // SAFETY: appends a separator to the live menu.
    unsafe {
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, None);
    }
    add(MF_STRING, ID_QUIT, "Quit Wiresight");

    let mut at = POINT::default();
    // SAFETY: writes the cursor position into a live local. Bringing our
    // window to the front first is what makes the menu close when the user
    // clicks elsewhere (documented for TrackPopupMenu).
    let picked = unsafe {
        let _ = GetCursorPos(&mut at);
        let _ = SetForegroundWindow(hwnd);
        let picked = TrackPopupMenu(
            menu,
            TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_RETURNCMD,
            at.x,
            at.y,
            None,
            hwnd,
            None,
        );
        let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
        let _ = DestroyMenu(menu);
        picked.0 as usize
    };
    match picked {
        ID_OPEN => Some(TrayEvent::Open),
        ID_SNOOZE_1H => Some(TrayEvent::Snooze(60)),
        ID_SNOOZE_8H => Some(TrayEvent::Snooze(8 * 60)),
        ID_SNOOZE_24H => Some(TrayEvent::Snooze(24 * 60)),
        ID_RESUME => Some(TrayEvent::Snooze(0)),
        ID_INCOGNITO => Some(TrayEvent::ToggleIncognito),
        ID_MINI => Some(TrayEvent::ToggleMiniViewer),
        ID_QUIT => Some(TrayEvent::Quit),
        _ => None,
    }
}

struct Setup {
    jobs: Receiver<Job>,
    events: Sender<TrayEvent>,
    wake: Box<dyn Fn() + Send>,
    icon: Vec<u8>,
    size: i32,
}

fn run(setup: Setup, ready: Sender<Option<isize>>) {
    let Setup {
        jobs,
        events,
        wake,
        icon,
        size,
    } = setup;
    let class = w!("WiresightTray");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(window_proc),
        lpszClassName: class,
        ..Default::default()
    };
    // SAFETY: `wc` is fully initialised and its strings are static. A second
    // registration fails harmlessly and the existing class is used.
    unsafe { RegisterClassW(&wc) };
    // SAFETY: creates a never-shown popup window of the class above. A real
    // (not message-only) window is needed so the menu can take focus.
    let hwnd = match unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class,
            w!("Wiresight tray"),
            WS_POPUP,
            0,
            0,
            0,
            0,
            None,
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
    let hicon = make_icon(&icon, size);
    let mut data = icon_data(hwnd);
    data.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    data.uCallbackMessage = WM_TRAY;
    if let Some(hicon) = hicon {
        data.hIcon = hicon;
    }
    fill(&mut data.szTip, "Wiresight");
    // SAFETY: `data` is a valid NOTIFYICONDATAW for our own window.
    let added = unsafe { Shell_NotifyIconW(NIM_ADD, &data) }.as_bool();
    let _ = ready.send(added.then_some(hwnd.0 as isize));
    if !added {
        // SAFETY: our own window and icon, on this thread.
        unsafe {
            let _ = DestroyWindow(hwnd);
            if let Some(hicon) = hicon {
                let _ = DestroyIcon(hicon);
            }
        }
        return;
    }

    let mut state = TrayState::default();
    let mut msg = MSG::default();
    // SAFETY: standard message loop on the thread that owns `hwnd`.
    while unsafe { GetMessageW(&mut msg, None, 0, 0) }.as_bool() {
        if msg.message == WM_WAKE && msg.hwnd == hwnd {
            while let Ok(job) = jobs.try_recv() {
                match job {
                    Job::State(new) => {
                        if new.tip != state.tip {
                            let mut tip = icon_data(hwnd);
                            tip.uFlags = NIF_TIP;
                            fill(&mut tip.szTip, &new.tip);
                            // SAFETY: valid data for the icon added above.
                            unsafe {
                                let _ = Shell_NotifyIconW(NIM_MODIFY, &tip);
                            }
                        }
                        state = new;
                    }
                    Job::Notify {
                        title,
                        body,
                        warning,
                    } => {
                        let mut note = icon_data(hwnd);
                        note.uFlags = NIF_INFO;
                        note.dwInfoFlags = if warning { NIIF_WARNING } else { NIIF_INFO };
                        fill(&mut note.szInfoTitle, &title);
                        fill(&mut note.szInfo, &body);
                        // SAFETY: valid data for the icon added above.
                        unsafe {
                            let _ = Shell_NotifyIconW(NIM_MODIFY, &note);
                        }
                    }
                }
            }
            continue;
        }
        if msg.message == WM_CLOSE && msg.hwnd == hwnd {
            break;
        }
        if msg.message == WM_TRAY && msg.hwnd == hwnd {
            // Without NOTIFYICON_VERSION_4 the mouse message is in lParam.
            let event = match msg.lParam.0 as u32 {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => Some(TrayEvent::Open),
                WM_RBUTTONUP => show_menu(hwnd, &state),
                _ => None,
            };
            if let Some(event) = event
                && events.send(event).is_ok()
            {
                wake();
            }
            continue;
        }
        // SAFETY: `msg` was filled in by GetMessageW.
        unsafe { DispatchMessageW(&msg) };
    }
    // SAFETY: removes our own icon and window, on the thread that made them.
    unsafe {
        let _ = Shell_NotifyIconW(NIM_DELETE, &icon_data(hwnd));
        let _ = DestroyWindow(hwnd);
        if let Some(hicon) = hicon {
            let _ = DestroyIcon(hicon);
        }
    }
}

impl Tray {
    /// Add the tray icon, drawn from `icon` (straight RGBA, `size`×`size`).
    /// `wake` is called after each event is queued. Returns the icon and the
    /// receiver of its events, or `None` if Windows refused.
    pub fn new(
        icon: Vec<u8>,
        size: u32,
        wake: Box<dyn Fn() + Send>,
    ) -> Option<(Self, Receiver<TrayEvent>)> {
        let (jobs, jobs_rx) = mpsc::channel();
        let (events_tx, events) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let size = i32::try_from(size).ok()?;
        let setup = Setup {
            jobs: jobs_rx,
            events: events_tx,
            wake,
            icon,
            size,
        };
        let thread = std::thread::Builder::new()
            .name("tray".into())
            .spawn(move || run(setup, ready_tx))
            .ok()?;
        match ready_rx.recv().ok().flatten() {
            Some(window) => Some((
                Tray {
                    jobs,
                    window,
                    thread: Some(thread),
                },
                events,
            )),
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

    /// Update the menu's ticks and the tooltip.
    pub fn set_state(&self, state: TrayState) {
        if self.jobs.send(Job::State(state)).is_ok() {
            self.post(WM_WAKE);
        }
    }

    /// Show a Windows notification from the tray icon.
    pub fn notify(&self, title: &str, body: &str, warning: bool) {
        let job = Job::Notify {
            title: title.to_owned(),
            body: body.to_owned(),
            warning,
        };
        if self.jobs.send(job).is_ok() {
            self.post(WM_WAKE);
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        if self.post(WM_CLOSE)
            && let Some(thread) = self.thread.take()
        {
            let _ = thread.join();
        }
    }
}

/// Seconds since the last keyboard or mouse input anywhere in this session.
pub fn idle_seconds() -> Option<u64> {
    use windows::Win32::System::SystemInformation::GetTickCount;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    let mut info = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: `info` is a live, correctly sized struct with cbSize set.
    if !unsafe { GetLastInputInfo(&mut info) }.as_bool() {
        return None;
    }
    // SAFETY: no arguments.
    let now = unsafe { GetTickCount() };
    Some(u64::from(now.wrapping_sub(info.dwTime)) / 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_is_built_from_pixels() {
        let size = 16;
        let mut rgba = Vec::new();
        for i in 0..size * size {
            rgba.extend_from_slice(&[(i % 255) as u8, 80, 200, 255]);
        }
        let icon = make_icon(&rgba, size).expect("icon");
        // SAFETY: destroying the icon created just above.
        unsafe {
            let _ = DestroyIcon(icon);
        }
        assert!(make_icon(&rgba[..10], 16).is_none());
    }

    #[test]
    fn idle_time_is_known() {
        assert!(idle_seconds().is_some());
    }
}
