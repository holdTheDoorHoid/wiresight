//! Everything around the main window: the tray icon, running in the
//! background, starting with Windows, the mini viewer, graph snapshots,
//! and exporting or importing settings.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::Receiver;
use std::time::Duration;

use eframe::egui::{
    self, Color32, CornerRadius, Ui, Vec2, ViewportBuilder, ViewportCommand, ViewportId,
};
use wiresight_collect::{Tray, TrayEvent, TrayState};

use crate::app::App;
use crate::prefs::Prefs;
use crate::theme;
use crate::views::settings::{field, section, sub};
use crate::widgets;

/// Name of the per-user Run entry that starts Wiresight at sign-in.
const STARTUP_NAME: &str = "Wiresight";
/// Command-line flag: start hidden in the notification area.
pub(crate) const START_HIDDEN: &str = "--background";

#[derive(Debug, Default)]
pub(crate) struct Shell {
    tray: Option<Tray>,
    tray_events: Option<Receiver<TrayEvent>>,
    tray_tried: bool,
    tray_state: TrayState,
    /// The main window is hidden; Wiresight lives in the tray.
    pub(crate) hidden: bool,
    /// Hide the window on the first frame (started with [`START_HIDDEN`]).
    pub(crate) start_hidden: bool,
    /// Really quit, rather than hide, on the next close request.
    pub(crate) quitting: bool,
    /// A moment on the overview graph the user clicked.
    pub(crate) pinned: Option<f64>,
    /// Where the overview graph card was drawn, for snapshots.
    pub(crate) graph_rect: Option<egui::Rect>,
    pub(crate) data_plan: crate::views::dataplan::PlanState,
    /// How Wiresight starts with Windows (read from Windows, cached).
    startup: Option<StartUp>,
    startup_error: Option<String>,
    /// The start-up entries were checked against the settings once.
    startup_synced: bool,
    /// Mini viewer: dragging started.
    mini_drag: bool,
    import: Import,
    /// Last snapshot saved, for the message.
    snapshot_path: Option<PathBuf>,
}

#[derive(Debug, Default)]
struct Import {
    path: String,
    /// Settings read from the file, waiting for confirmation.
    pending: Option<Box<Prefs>>,
    message: Option<(bool, String)>,
}

/// Wiresight's mark as a small RGBA image: blue over pink with a white
/// traffic line, like the one in the top bar.
pub(crate) fn mark_pixels(size: u32) -> Vec<u8> {
    let s = size as f32;
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    let line = [(0.18, 0.64), (0.40, 0.30), (0.58, 0.56), (0.82, 0.22)];
    let near_line = |x: f32, y: f32| {
        line.windows(2).any(|w| {
            let (ax, ay) = (w[0].0 * s, w[0].1 * s);
            let (bx, by) = (w[1].0 * s, w[1].1 * s);
            let (dx, dy) = (bx - ax, by - ay);
            let t = (((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
            let (px, py) = (ax + t * dx - x, ay + t * dy - y);
            (px * px + py * py).sqrt() < s * 0.075
        })
    };
    let radius = s * 0.22;
    for y in 0..size {
        for x in 0..size {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            // Rounded square: outside the corners is transparent.
            let cx = fx.clamp(radius, s - radius);
            let cy = fy.clamp(radius, s - radius);
            let inside = ((fx - cx).powi(2) + (fy - cy).powi(2)).sqrt() <= radius;
            let px = if !inside {
                [0, 0, 0, 0]
            } else if near_line(fx, fy) {
                [255, 255, 255, 255]
            } else if fy < s / 2.0 {
                [
                    theme::incoming().r(),
                    theme::incoming().g(),
                    theme::incoming().b(),
                    255,
                ]
            } else {
                [
                    theme::outgoing().r(),
                    theme::outgoing().g(),
                    theme::outgoing().b(),
                    255,
                ]
            };
            out.extend_from_slice(&px);
        }
    }
    out
}

/// The window's icon in the taskbar and title bar.
pub(crate) fn window_icon() -> egui::IconData {
    egui::IconData {
        rgba: mark_pixels(64),
        width: 64,
        height: 64,
    }
}

/// The command Windows should run at sign-in.
fn startup_command() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    Some(format!("\"{}\" {START_HIDDEN}", exe.display()))
}

/// How Wiresight starts with Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StartUp {
    /// The per-user Run entry, which starts it without administrator rights.
    run_key: Option<String>,
    /// The scheduled task, which starts it with them. An error means it
    /// could not be read.
    task: Result<Option<wiresight_collect::SignInTask>, String>,
}

impl StartUp {
    fn read() -> Self {
        StartUp {
            run_key: wiresight_collect::startup_command(STARTUP_NAME),
            task: wiresight_collect::sign_in_task(STARTUP_NAME),
        }
    }

    fn has_task(&self) -> bool {
        matches!(self.task, Ok(Some(_)))
    }

    fn starts(&self) -> bool {
        self.run_key.is_some() || self.has_task()
    }

    /// The task is there and starts this copy of Wiresight, hidden, with
    /// administrator rights.
    fn task_is_current(&self) -> bool {
        let Ok(Some(task)) = &self.task else {
            return false;
        };
        let same_program = std::env::current_exe().is_ok_and(|exe| {
            exe.to_string_lossy()
                .eq_ignore_ascii_case(task.program.trim_matches('"'))
        });
        same_program && task.highest && task.arguments == START_HIDDEN
    }
}

/// Whether `exe` sits in a folder an ordinary program could change: not
/// under Program Files or Windows. A program started there with
/// administrator rights could have been swapped by anything running as the
/// user.
fn user_changeable(exe: &std::path::Path) -> bool {
    let protected = [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "SystemRoot",
    ]
    .iter()
    .filter_map(std::env::var_os)
    .map(PathBuf::from);
    let exe = exe.to_string_lossy().to_lowercase();
    !protected
        .map(|dir| {
            let mut dir = dir.to_string_lossy().to_lowercase();
            if !dir.ends_with('\\') {
                dir.push('\\');
            }
            dir
        })
        .any(|dir| exe.starts_with(&dir))
}

fn documents() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .map(|home| PathBuf::from(home).join("Documents"))
        .unwrap_or_else(std::env::temp_dir)
}

fn pictures() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .map(|home| PathBuf::from(home).join("Pictures"))
        .unwrap_or_else(std::env::temp_dir)
}

/// Local date and time for file names, such as `2026-12-19 1432`.
fn stamp() -> String {
    let offset = local_offset();
    let local = App::wall_clock() as i64 + offset;
    let days = local.div_euclid(86_400);
    let secs = local.rem_euclid(86_400);
    // Civil date from days since 1970 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}{:02}",
        secs / 3600,
        (secs % 3600) / 60
    )
}

/// Seconds to add to UTC for local time, right now.
fn local_offset() -> i64 {
    let now = App::wall_clock() as i64;
    i64::from(wiresight_collect::utc_offset_minutes(now).unwrap_or(0)) * 60
}

impl Shell {
    /// The tray icon, when it is showing.
    pub(crate) fn tray(&self) -> Option<&Tray> {
        self.tray.as_ref()
    }

    pub(crate) fn new(start_hidden: bool) -> Self {
        Shell {
            start_hidden,
            ..Shell::default()
        }
    }
}

impl App {
    /// Once per frame, before the views: tray, hiding, the mini viewer.
    pub(crate) fn shell_tick(&mut self, ctx: &egui::Context) {
        let appearance = &self.prefs.appearance;
        // A theme picked in Settings applies at once.
        if theme::current() != appearance.theme {
            theme::apply(ctx, appearance.theme);
        }
        let (down, up) = appearance
            .graph
            .colors((appearance.custom_down, appearance.custom_up));
        theme::set_graph_colors(down, up);
        crate::format::set_bits(appearance.bits);

        self.tray_tick(ctx);
        self.startup_tick();

        // Closing the window hides it in the tray when that is chosen.
        let close_requested = ctx.input(|i| i.viewport().close_requested());
        if close_requested
            && !self.shell.quitting
            && self.prefs.background.close_to_tray
            && self.shell.tray.is_some()
            && !self.touring()
        {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.hide_window(ctx);
        }
        if std::mem::take(&mut self.shell.start_hidden) && self.shell.tray.is_some() {
            self.hide_window(ctx);
        }
        if self.shell.hidden {
            // A hidden window gets no frames of its own. A tiny transparent
            // helper window keeps them coming, so alerts and pop-ups still
            // work in the background.
            ctx.show_viewport_immediate(
                ViewportId::from_hash_of("wiresight-keepalive"),
                ViewportBuilder::default()
                    .with_title("Wiresight background")
                    .with_inner_size([1.0, 1.0])
                    .with_position([-4000.0, -4000.0])
                    .with_decorations(false)
                    .with_transparent(true)
                    .with_taskbar(false)
                    .with_active(false)
                    .with_mouse_passthrough(true),
                |ui, _| {
                    egui::CentralPanel::default()
                        .frame(egui::Frame::NONE)
                        .show(ui, |_| {});
                },
            );
            ctx.request_repaint_after(Duration::from_millis(500));
        }
        self.mini_viewer(ctx);
    }

    fn tray_tick(&mut self, ctx: &egui::Context) {
        if !self.prefs.background.tray || self.touring() {
            if self.shell.tray.take().is_some() {
                self.shell.tray_events = None;
                self.shell.tray_tried = false;
                if self.shell.hidden {
                    self.show_window(ctx);
                }
            }
            return;
        }
        if self.shell.tray.is_none() && !self.shell.tray_tried {
            self.shell.tray_tried = true;
            let waker = ctx.clone();
            if let Some((tray, events)) = Tray::new(
                mark_pixels(32),
                32,
                Box::new(move || waker.request_repaint()),
            ) {
                self.shell.tray = Some(tray);
                self.shell.tray_events = Some(events);
            }
        }
        let events: Vec<TrayEvent> = self
            .shell
            .tray_events
            .as_ref()
            .map(|rx| rx.try_iter().collect())
            .unwrap_or_default();
        for event in events {
            match event {
                TrayEvent::Open => self.show_window(ctx),
                TrayEvent::Snooze(minutes) => self.tray_snooze(minutes),
                TrayEvent::ToggleIncognito => {
                    self.prefs.collector.incognito = !self.prefs.collector.incognito;
                    self.notify(if self.prefs.collector.incognito {
                        "Incognito: no history is recorded until you turn it off."
                    } else {
                        "Incognito is off: history is recorded again."
                    });
                }
                TrayEvent::ToggleMiniViewer => self.prefs.mini.open = !self.prefs.mini.open,
                TrayEvent::Quit => {
                    self.shell.quitting = true;
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
            }
        }
        let snapshot = &self.snapshot;
        let state = TrayState {
            incognito: self.prefs.collector.incognito,
            mini_viewer: self.prefs.mini.open,
            snoozed: self.tray_snoozed_text(),
            tip: format!(
                "Wiresight\n↓ {}  ↑ {}{}",
                crate::format::rate(snapshot.net.received_per_sec),
                crate::format::rate(snapshot.net.sent_per_sec),
                if self.prefs.collector.incognito {
                    "\nIncognito"
                } else {
                    ""
                }
            ),
        };
        if state != self.shell.tray_state
            && let Some(tray) = &self.shell.tray
        {
            tray.set_state(state.clone());
            self.shell.tray_state = state;
        }
    }

    fn hide_window(&mut self, ctx: &egui::Context) {
        self.shell.hidden = true;
        ctx.send_viewport_cmd(ViewportCommand::Visible(false));
    }

    /// Bring the main window back from the tray or the taskbar.
    pub(crate) fn show_window(&mut self, ctx: &egui::Context) {
        self.shell.hidden = false;
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(ViewportCommand::Focus);
    }

    fn tray_snooze(&mut self, minutes: u32) {
        if minutes == 0 {
            self.resume_alerts();
            self.notify("Pop-ups are back on.");
        } else {
            self.snooze(Duration::from_secs(u64::from(minutes) * 60));
            self.notify(format!(
                "Pop-ups, sounds and flashing are snoozed for {}. Alerts are still listed.",
                if minutes >= 60 {
                    format!(
                        "{} hour{}",
                        minutes / 60,
                        if minutes == 60 { "" } else { "s" }
                    )
                } else {
                    format!("{minutes} minutes")
                }
            ));
        }
    }

    fn tray_snoozed_text(&self) -> Option<String> {
        let until = self.snoozed_until()?;
        let local = until as i64 + local_offset();
        let secs = local.rem_euclid(86_400);
        Some(format!(
            "Snoozed until {:02}:{:02}",
            secs / 3600,
            (secs % 3600) / 60
        ))
    }

    /// Raise the data plan alert; its rule decides how loudly.
    pub(crate) fn data_plan_warning(&mut self, over: bool, text: String) {
        self.raise_alert(wiresight_collect::alerting::External {
            kind: wiresight_collect::alerting::ExternalKind::DataPlan,
            subject: if over {
                "Data plan used up".to_owned()
            } else {
                "Data plan".to_owned()
            },
            message: text,
            pid: None,
            exe: None,
        });
    }

    /// The small always-on-top graph.
    fn mini_viewer(&mut self, ctx: &egui::Context) {
        if !self.prefs.mini.open || self.touring() {
            return;
        }
        let mini = self.prefs.mini.clone();
        let position = mini.position.unwrap_or_else(|| {
            let ppp = ctx.native_pixels_per_point().unwrap_or(1.0);
            match wiresight_collect::work_area() {
                Some((_, _, right, bottom)) => (
                    right as f32 / ppp - mini.width - 16.0,
                    bottom as f32 / ppp - mini.height - 16.0,
                ),
                None => (40.0, 40.0),
            }
        });
        let history = &self.history;
        let now = self.now();
        let window = f64::from(mini.minutes) * 60.0;
        let snapshot = self.snapshot.clone();
        let mut close = false;
        let mut open_main = false;
        let mut moved = None;
        let mut drag = self.shell.mini_drag;
        ctx.show_viewport_immediate(
            ViewportId::from_hash_of("wiresight-mini"),
            ViewportBuilder::default()
                .with_title("Wiresight mini viewer")
                .with_inner_size([mini.width, mini.height])
                .with_position(position)
                .with_decorations(false)
                .with_transparent(true)
                .with_always_on_top()
                .with_taskbar(false)
                .with_resizable(true)
                .with_min_inner_size([160.0, 70.0]),
            |ui, _class| {
                let fill = theme::bg().gamma_multiply(mini.opacity);
                egui::CentralPanel::default()
                    .frame(
                        egui::Frame::new()
                            .fill(fill)
                            .corner_radius(CornerRadius::same(12))
                            .stroke(egui::Stroke::new(1.0, theme::border()))
                            .inner_margin(egui::Margin::symmetric(10, 6)),
                    )
                    .show(ui, |ui| {
                        let bar = ui
                            .horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "↓ {}",
                                        crate::format::rate(snapshot.net.received_per_sec)
                                    ))
                                    .color(theme::down())
                                    .size(12.0),
                                );
                                ui.label(
                                    egui::RichText::new(format!(
                                        "↑ {}",
                                        crate::format::rate(snapshot.net.sent_per_sec)
                                    ))
                                    .color(theme::up())
                                    .size(12.0),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let glyph = |text: &str| {
                                            egui::RichText::new(text)
                                                .family(theme::icons())
                                                .size(11.0)
                                        };
                                        if ui
                                            .add(
                                                egui::Button::new(glyph(theme::icon::CLOSE))
                                                    .frame(false),
                                            )
                                            .on_hover_text("Close the mini viewer")
                                            .clicked()
                                        {
                                            close = true;
                                        }
                                        if ui
                                            .add(
                                                egui::Button::new(glyph(theme::icon::OPEN))
                                                    .frame(false),
                                            )
                                            .on_hover_text("Open Wiresight")
                                            .clicked()
                                        {
                                            open_main = true;
                                        }
                                    },
                                );
                            })
                            .response;
                        // Drag anywhere on the top row to move the window.
                        let handle =
                            ui.interact(bar.rect, ui.scope_id().with("drag"), egui::Sense::drag());
                        if handle.drag_started() {
                            drag = true;
                            ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag);
                        }
                        let height = ui.available_height().max(30.0);
                        let _ = widgets::traffic_graph(
                            ui,
                            history,
                            now,
                            window,
                            height,
                            &widgets::GraphExtras::default(),
                        );
                    });
                if drag && !ui.ctx().input(|i| i.pointer.any_down()) {
                    drag = false;
                    moved = ui
                        .ctx()
                        .input(|i| i.viewport().outer_rect)
                        .map(|r| (r.min.x, r.min.y));
                }
                if ui.ctx().input(|i| i.viewport().close_requested()) {
                    close = true;
                }
            },
        );
        self.shell.mini_drag = drag;
        if let Some(position) = moved {
            self.prefs.mini.position = Some(position);
        }
        if close {
            self.prefs.mini.open = false;
        }
        if open_main {
            self.show_window(ctx);
        }
        ctx.request_repaint_after(Duration::from_secs(1));
    }

    /// Save a picture of the overview graph to the Pictures folder.
    pub(crate) fn snapshot_graph(&mut self, ctx: &egui::Context) {
        let Some(rect) = self.shell.graph_rect else {
            return;
        };
        let folder = pictures();
        let path = folder.join(format!("Wiresight graph {}.png", stamp()));
        self.shell.snapshot_path = Some(path.clone());
        let ppp = ctx.pixels_per_point();
        ctx.request_screenshot(move |image: Arc<egui::ColorImage>| {
            let part = image.region(&rect, Some(ppp));
            let [width, height] = part.resolution();
            let _ = std::fs::create_dir_all(&folder);
            if let Err(e) = image::save_buffer(
                &path,
                part.as_raw(),
                width as u32,
                height as u32,
                image::ExtendedColorType::Rgba8,
            ) {
                eprintln!("could not save {}: {e}", path.display());
            }
        });
        self.notify(format!(
            "Saved a picture of the graph to your Pictures folder ({}).",
            self.shell
                .snapshot_path
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        ));
    }

    /// Turn starting at sign-in on or off. With administrator rights and
    /// "Always run as administrator", it uses the scheduled task; otherwise
    /// the per-user Run entry.
    fn set_start_at_sign_in(&mut self, on: bool) {
        let elevated = wiresight_collect::is_elevated();
        let admin = self.prefs.background.always_admin;
        let state = StartUp::read();
        let mut errors = Vec::new();
        if on && admin && elevated {
            self.use_task(&mut errors);
        } else if on {
            if let Err(e) =
                wiresight_collect::set_startup_command(STARTUP_NAME, startup_command().as_deref())
            {
                errors.push(e);
            }
            if state.has_task()
                && !admin
                && let Err(e) = wiresight_collect::remove_sign_in_task(STARTUP_NAME)
            {
                errors.push(format!("the scheduled task stays: {e}"));
            }
        } else {
            if let Err(e) = wiresight_collect::set_startup_command(STARTUP_NAME, None) {
                errors.push(e);
            }
            if state.has_task()
                && let Err(e) = wiresight_collect::remove_sign_in_task(STARTUP_NAME)
            {
                errors.push(format!("the scheduled task stays: {e}"));
            }
        }
        self.shell.startup = None;
        self.shell.startup_error = (!errors.is_empty()).then(|| errors.join("; "));
    }

    /// Register the scheduled task for this copy and drop the Run entry,
    /// so Wiresight does not start twice.
    fn use_task(&mut self, errors: &mut Vec<String>) {
        let exe = match std::env::current_exe() {
            Ok(exe) => exe,
            Err(e) => {
                errors.push(e.to_string());
                return;
            }
        };
        match wiresight_collect::set_sign_in_task(STARTUP_NAME, &exe, START_HIDDEN) {
            Ok(()) => {
                if let Err(e) = wiresight_collect::set_startup_command(STARTUP_NAME, None) {
                    errors.push(e);
                }
            }
            Err(e) => errors.push(e),
        }
    }

    /// Bring the start-up entries in line with "Always run as
    /// administrator", where this run has the rights to. Changes nothing
    /// when Wiresight does not start at sign-in.
    pub(crate) fn sync_start_at_sign_in(&mut self) {
        let state = StartUp::read();
        let elevated = wiresight_collect::is_elevated();
        let admin = self.prefs.background.always_admin;
        let mut errors = Vec::new();
        if state.starts() && elevated {
            if admin && (!state.task_is_current() || state.run_key.is_some()) {
                self.use_task(&mut errors);
            } else if !admin && state.has_task() {
                match wiresight_collect::set_startup_command(
                    STARTUP_NAME,
                    startup_command().as_deref(),
                ) {
                    Ok(()) => {
                        if let Err(e) = wiresight_collect::remove_sign_in_task(STARTUP_NAME) {
                            errors.push(format!("the scheduled task stays: {e}"));
                        }
                    }
                    Err(e) => errors.push(e),
                }
            }
        }
        self.shell.startup = None;
        self.shell.startup_error = (!errors.is_empty()).then(|| errors.join("; "));
    }

    /// Once per run: check the start-up entries against the settings.
    pub(crate) fn startup_tick(&mut self) {
        if std::mem::replace(&mut self.shell.startup_synced, true) || self.touring() {
            return;
        }
        self.sync_start_at_sign_in();
    }

    /// A line saying how Wiresight starts, and what still needs doing.
    fn start_up_status(&mut self, ui: &mut Ui) {
        let Some(state) = self.shell.startup.clone() else {
            return;
        };
        let elevated = self.snapshot.elevated;
        let admin = self.prefs.background.always_admin;
        let mut restart = false;
        if let Err(e) = &state.task {
            ui.label(
                widgets::small(format!("Could not read the scheduled task: {e}"))
                    .color(theme::warning()),
            );
        }
        if state.starts() && admin {
            if state.task_is_current() {
                ui.label(widgets::small(
                    "Starts at sign-in with administrator rights, without asking, through the \
                     Windows scheduled task named Wiresight.",
                ));
            } else {
                ui.label(
                    widgets::small(
                        "Windows will ask for permission each time you sign in. Run Wiresight \
                         as administrator once and it will set up a scheduled task, so it \
                         starts without asking.",
                    )
                    .color(theme::warning()),
                );
                restart = !elevated;
            }
        } else if state.has_task() && !admin {
            ui.label(
                widgets::small(
                    "The scheduled task that starts Wiresight with administrator rights is \
                     still there. Run Wiresight as administrator once to remove it.",
                )
                .color(theme::warning()),
            );
            restart = !elevated;
        } else if admin && !elevated {
            ui.label(widgets::small(
                "Takes effect the next time Wiresight starts.",
            ));
            restart = true;
        }
        if admin
            && let Ok(exe) = std::env::current_exe()
            && user_changeable(&exe)
        {
            ui.label(
                widgets::small(format!(
                    "Wiresight is in a folder your account can change ({}). A program \
                     running as you could replace it and be started with administrator \
                     rights. Keeping Wiresight under Program Files avoids that.",
                    exe.parent()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default()
                ))
                .color(theme::warning()),
            );
        }
        if restart
            && !self.touring()
            && ui
                .button("Restart as administrator")
                .on_hover_text("Windows asks for permission first.")
                .clicked()
        {
            let ctx = ui.ctx().clone();
            self.restart_as_admin(&ctx);
        }
        if let Some(error) = &self.restart_error {
            ui.label(widgets::small(error.clone()).color(theme::warning()));
        }
    }

    /// Settings › General.
    pub(crate) fn general_settings(&mut self, ui: &mut Ui) {
        section(
            ui,
            "General",
            "Starting, running in the background and history.",
        );

        sub(ui, "Start and background");
        let state = self.shell.startup.get_or_insert_with(StartUp::read).clone();
        let starts = state.starts();
        let mut wanted = starts;
        ui.checkbox(&mut wanted, "Start Wiresight when I sign in to Windows")
            .on_hover_text(
                "It starts in the notification area, without a window. Without administrator \
                 rights this uses your own Windows start-up list; with them, a Windows \
                 scheduled task named Wiresight.",
            );
        let mut admin = self.prefs.background.always_admin;
        ui.checkbox(&mut admin, "Always run as administrator")
            .on_hover_text(
                "Administrator rights let the firewall block programs and show every \
                 program's connections. When you open Wiresight, Windows asks for permission \
                 first. When it starts at sign-in, it starts with them without asking, once \
                 Wiresight has run as administrator one time to set that up.",
            );
        if !self.touring() {
            if wanted != starts {
                self.set_start_at_sign_in(wanted);
            }
            if admin != self.prefs.background.always_admin {
                self.prefs.background.always_admin = admin;
                self.sync_start_at_sign_in();
            }
        }
        self.start_up_status(ui);
        if let Some(error) = &self.shell.startup_error {
            ui.label(
                widgets::small(format!("Could not change it: {error}")).color(theme::warning()),
            );
        }
        let background = &mut self.prefs.background;
        ui.checkbox(
            &mut background.tray,
            "Show an icon in the notification area",
        )
        .on_hover_text(
            "Its menu can snooze pop-ups, turn on incognito, open the mini viewer or quit.",
        );
        ui.add_enabled_ui(background.tray, |ui| {
            ui.checkbox(
                &mut background.close_to_tray,
                "Closing the window keeps Wiresight running there",
            )
            .on_hover_text(
                "Alerts, pop-ups, the firewall's ask-to-connect cards and data plan warnings \
                 keep working. Quit from the icon's menu.",
            );
        });

        sub(ui, "Mini viewer");
        ui.label(widgets::small(
            "A small traffic graph that stays on top of other windows. Drag its top row to \
             move it, and its edges to resize it.",
        ));
        let mini = &mut self.prefs.mini;
        ui.checkbox(&mut mini.open, "Show the mini viewer");
        field(ui, "Shows the last", |ui| {
            ui.add(
                egui::DragValue::new(&mut mini.minutes)
                    .range(1..=60)
                    .suffix(" min"),
            );
        });
        field(ui, "See-through", |ui| {
            let mut clear = ((1.0 - mini.opacity) * 100.0).round();
            if ui
                .add(
                    egui::Slider::new(&mut clear, 0.0..=70.0)
                        .fixed_decimals(0)
                        .suffix(" %"),
                )
                .changed()
            {
                mini.opacity = 1.0 - clear / 100.0;
            }
        });
        if ui.button("Put it back in the corner").clicked() {
            mini.position = None;
        }

        sub(ui, "Incognito");
        ui.label(widgets::small(
            "Like a private browser window: the live view keeps working, but nothing is \
             written to usage or connection history.",
        ));
        let collector = &mut self.prefs.collector;
        ui.checkbox(&mut collector.incognito, "Incognito: record no history");
        ui.label(widgets::muted("Never record these programs"));
        ui.label(widgets::small(
            "File names such as firefox.exe, or full paths; one per line.",
        ));
        let mut text = collector.incognito_programs.join("\n");
        if ui
            .add(
                egui::TextEdit::multiline(&mut text)
                    .desired_rows(3)
                    .desired_width(380.0)
                    .hint_text("e.g. firefox.exe"),
            )
            .changed()
        {
            collector.incognito_programs = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect();
        }

        sub(ui, "Settings file");
        ui.label(widgets::small(
            "Copy your settings, alert rules and firewall settings to another PC, or keep a \
             backup. The VirusTotal key is never included (it stays in Windows' Credential \
             Manager).",
        ));
        if ui.button("Export settings to Documents").clicked() {
            let path = documents().join(format!("Wiresight settings {}.json", stamp()));
            let result = serde_json::to_vec_pretty(&self.prefs)
                .map_err(|e| e.to_string())
                .and_then(|bytes| std::fs::write(&path, bytes).map_err(|e| e.to_string()));
            self.shell.import.message = Some(match result {
                Ok(()) => (true, format!("Saved to {}", path.display())),
                Err(e) => (false, format!("Could not save: {e}")),
            });
        }
        let import = &mut self.shell.import;
        field(ui, "Import from", |ui| {
            ui.add(
                egui::TextEdit::singleline(&mut import.path)
                    .hint_text("Full path of an exported settings file")
                    .desired_width(380.0),
            );
            if ui.button("Read").clicked() {
                let path = import.path.trim().trim_matches('"');
                import.pending = None;
                import.message = Some(match std::fs::read(path) {
                    Err(e) => (false, format!("Could not read it: {e}")),
                    Ok(bytes) => match serde_json::from_slice::<Prefs>(&bytes) {
                        Err(e) => (
                            false,
                            format!("This is not a Wiresight settings file ({e})."),
                        ),
                        Ok(prefs) => {
                            let rules = prefs.alerts.rules.len();
                            import.pending = Some(Box::new(prefs));
                            (
                                true,
                                format!(
                                    "Read. It has {rules} alert rules. Replace your settings with it?"
                                ),
                            )
                        }
                    },
                });
            }
        });
        if let Some((ok, text)) = &import.message {
            ui.label(widgets::small(text.clone()).color(if *ok {
                theme::muted()
            } else {
                theme::warning()
            }));
        }
        let mut apply = false;
        let mut cancel = false;
        if import.pending.is_some() {
            ui.horizontal(|ui| {
                apply = ui.button("Replace my settings").clicked();
                cancel = ui.button("Cancel").clicked();
            });
        }
        if cancel {
            import.pending = None;
            import.message = None;
        }
        if apply && let Some(prefs) = self.shell.import.pending.take() {
            self.prefs = *prefs;
            self.shell.import.message = Some((true, "Settings replaced.".to_owned()));
        }
    }
}

/// Colour well for the graph colour settings.
pub(crate) fn color_edit(ui: &mut Ui, rgb: &mut [u8; 3]) {
    let mut color = Color32::from_rgb(rgb[0], rgb[1], rgb[2]);
    if egui::color_picker::color_edit_button_srgba(
        ui,
        &mut color,
        egui::color_picker::Alpha::Opaque,
    )
    .changed()
    {
        *rgb = [color.r(), color.g(), color.b()];
    }
}

/// A short preview of graph colours.
pub(crate) fn swatch(ui: &mut Ui, down: Color32, up: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(46.0, 18.0), egui::Sense::hover());
    let painter = ui.painter();
    let half = egui::Rect::from_min_max(rect.min, egui::pos2(rect.center().x, rect.max.y));
    painter.rect_filled(half, CornerRadius::same(4), down);
    let half = egui::Rect::from_min_max(egui::pos2(rect.center().x, rect.min.y), rect.max);
    painter.rect_filled(half, CornerRadius::same(4), up);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mark_has_transparent_corners_and_solid_middle() {
        let px = mark_pixels(32);
        assert_eq!(px.len(), 32 * 32 * 4);
        assert_eq!(px[3], 0, "top-left corner is transparent");
        let middle = ((16 * 32 + 4) * 4) as usize;
        assert_eq!(px[middle + 3], 255);
    }

    #[test]
    fn stamp_looks_like_a_date() {
        let s = stamp();
        assert_eq!(s.len(), "2026-12-19 1432".len());
        assert_eq!(&s[4..5], "-");
    }
}
