//! The main window: navigation, shared state, and dispatch to the views.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Frame, Layout, Margin, RichText, Sense, Ui, Vec2,
};
use wiresight_collect::Handle;
use wiresight_core::{APP_NAME, Severity, Snapshot};

use crate::theme::{self, ACCENT, BG, BORDER, FAINT, MUTED, SURFACE, TEXT, icon};
use crate::widgets::{self, Sample};

/// How much history the traffic chart shows, in seconds.
pub const GRAPH_WINDOW: f64 = 180.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Overview,
    Processes,
    Connections,
    Alerts,
    Settings,
}

impl View {
    const ALL: [View; 5] = [
        View::Overview,
        View::Processes,
        View::Connections,
        View::Alerts,
        View::Settings,
    ];

    fn label(self) -> &'static str {
        match self {
            View::Overview => "Overview",
            View::Processes => "Processes",
            View::Connections => "Connections",
            View::Alerts => "Alerts",
            View::Settings => "Settings",
        }
    }

    fn icon(self) -> &'static str {
        match self {
            View::Overview => icon::OVERVIEW,
            View::Processes => icon::PROCESSES,
            View::Connections => icon::CONNECTIONS,
            View::Alerts => icon::ALERTS,
            View::Settings => icon::SETTINGS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortBy {
    Attention,
    Name,
    Pid,
    Publisher,
    Cpu,
    Memory,
    Connections,
    User,
}

#[derive(Debug)]
pub struct KeyForm {
    pub input: String,
    pub stored: bool,
    /// Show the key in plain text instead of dots.
    pub reveal: bool,
    /// A key is stored and the user is typing a replacement.
    pub replacing: bool,
    /// Result of the last save or remove: success flag and message.
    pub message: Option<(bool, String)>,
}

/// Walks through every view and saves a picture of each, then closes the
/// window. Started with `--screenshots <folder>`; used to check the interface
/// and to produce images for the documentation.
#[derive(Debug)]
struct Tour {
    folder: PathBuf,
    step: usize,
    /// The view for this step has been shown and is waiting to be captured.
    shown: bool,
    next_at: f64,
    saving: Arc<AtomicBool>,
}

const TOUR: [(&str, View); 5] = [
    ("overview", View::Overview),
    ("processes", View::Processes),
    ("connections", View::Connections),
    ("alerts", View::Alerts),
    ("settings", View::Settings),
];

/// Seconds to let signature checks finish and the chart fill before the
/// first capture.
const TOUR_WARM_UP: f64 = 12.0;

#[derive(Debug)]
pub struct App {
    pub(crate) collector: Handle,
    pub(crate) snapshot: Arc<Snapshot>,
    pub(crate) view: View,
    pub(crate) search: String,
    pub(crate) selected: Option<u32>,
    pub(crate) history: VecDeque<Sample>,
    pub(crate) sort: (SortBy, bool),
    pub(crate) hide_loopback: bool,
    pub(crate) listening_only: bool,
    pub(crate) key_form: KeyForm,
    pub(crate) has_icons: bool,
    started: Instant,
    tour: Option<Tour>,
}

impl App {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        screenshots: Option<PathBuf>,
    ) -> Result<Self, String> {
        let has_icons = theme::install(&cc.egui_ctx);
        let ctx = cc.egui_ctx.clone();
        let collector =
            wiresight_collect::spawn(Duration::from_secs(2), move || ctx.request_repaint())
                .map_err(|e| e.to_string())?;
        let snapshot = collector.snapshot();
        Ok(App {
            collector,
            snapshot,
            view: View::Overview,
            search: String::new(),
            selected: None,
            history: VecDeque::new(),
            sort: (SortBy::Attention, true),
            hide_loopback: true,
            listening_only: false,
            key_form: KeyForm {
                input: String::new(),
                stored: wiresight_collect::virustotal::has_api_key(),
                reveal: false,
                replacing: false,
                message: None,
            },
            has_icons,
            started: Instant::now(),
            tour: screenshots.map(|folder| Tour {
                folder,
                step: 0,
                shown: false,
                next_at: TOUR_WARM_UP,
                saving: Arc::default(),
            }),
        })
    }

    /// Seconds since the app started; the time axis of the traffic chart.
    pub(crate) fn now(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    /// Seconds since the Unix epoch.
    pub(crate) fn wall_clock() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    fn pull_snapshot(&mut self) {
        let latest = self.collector.snapshot();
        if Arc::ptr_eq(&latest, &self.snapshot) {
            return;
        }
        self.snapshot = latest;
        let now = self.now();
        self.history.push_back(Sample {
            at: now,
            down: self.snapshot.net.received_per_sec,
            up: self.snapshot.net.sent_per_sec,
        });
        while self
            .history
            .front()
            .is_some_and(|s| now - s.at > GRAPH_WINDOW + 10.0)
        {
            self.history.pop_front();
        }
        if self
            .selected
            .is_some_and(|pid| self.snapshot.process(pid).is_none())
        {
            self.selected = None;
        }
    }

    fn run_tour(&mut self, ctx: &egui::Context) {
        let now = self.now();
        let Some(tour) = &mut self.tour else { return };
        ctx.request_repaint_after(Duration::from_millis(100));
        if now < tour.next_at || tour.saving.load(Ordering::Relaxed) {
            return;
        }
        let Some((name, view)) = TOUR.get(tour.step).copied() else {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        };
        if !tour.shown {
            self.view = view;
            // Show the detail panel on the two views that have one.
            self.selected = matches!(view, View::Processes | View::Connections)
                .then(|| {
                    let flagged = self
                        .snapshot
                        .processes
                        .iter()
                        .find(|p| !p.findings.is_empty());
                    let busiest = self
                        .snapshot
                        .processes
                        .iter()
                        .max_by_key(|p| p.sockets.len());
                    flagged.or(busiest).map(|p| p.info.pid)
                })
                .flatten();
            tour.shown = true;
            tour.next_at = now + 1.5;
            return;
        }
        let path = tour.folder.join(format!("{name}.png"));
        let saving = tour.saving.clone();
        saving.store(true, Ordering::Relaxed);
        ctx.request_screenshot(move |image: Arc<egui::ColorImage>| {
            let [width, height] = image.resolution();
            if let Err(e) = image::save_buffer(
                &path,
                image.as_raw(),
                width as u32,
                height as u32,
                image::ExtendedColorType::Rgba8,
            ) {
                eprintln!("could not save {}: {e}", path.display());
            }
            saving.store(false, Ordering::Relaxed);
        });
        tour.step += 1;
        tour.shown = false;
        tour.next_at = now + 0.3;
    }

    /// Jump to a process's details from another view.
    pub(crate) fn show_process(&mut self, pid: u32) {
        self.selected = Some(pid);
        self.view = View::Processes;
        self.search.clear();
    }

    fn nav_button(&mut self, ui: &mut Ui, view: View, count: Option<(usize, Color32)>) {
        let selected = self.view == view;
        let (rect, response) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 38.0), Sense::click());
        let painter = ui.painter();
        if selected {
            painter.rect_filled(rect, CornerRadius::same(8), ACCENT.gamma_multiply(0.16));
        } else if response.hovered() {
            painter.rect_filled(rect, CornerRadius::same(8), theme::CARD);
        }
        let color = if selected {
            Color32::WHITE
        } else if response.hovered() {
            TEXT
        } else {
            MUTED
        };
        let mut x = rect.left() + 14.0;
        if self.has_icons {
            painter.text(
                egui::pos2(x, rect.center().y),
                egui::Align2::LEFT_CENTER,
                view.icon(),
                FontId::new(15.0, theme::icons()),
                if selected { ACCENT } else { color },
            );
            x += 30.0;
        }
        painter.text(
            egui::pos2(x, rect.center().y),
            egui::Align2::LEFT_CENTER,
            view.label(),
            FontId::new(
                14.0,
                if selected {
                    theme::semibold()
                } else {
                    egui::FontFamily::Proportional
                },
            ),
            color,
        );
        if let Some((n, tint)) = count.filter(|(n, _)| *n > 0) {
            let text = n.to_string();
            let galley = painter.layout_no_wrap(text, FontId::new(11.5, theme::semibold()), tint);
            let size = galley.size() + Vec2::new(14.0, 5.0);
            let pill = egui::Rect::from_min_size(
                egui::pos2(rect.right() - 12.0 - size.x, rect.center().y - size.y / 2.0),
                size,
            );
            painter.rect_filled(pill, CornerRadius::same(99), tint.gamma_multiply(0.18));
            painter.galley(pill.min + Vec2::new(7.0, 2.5), galley, tint);
        }
        if response.clicked() {
            self.view = view;
        }
        response.on_hover_cursor(egui::CursorIcon::PointingHand);
    }

    fn nav(&mut self, ui: &mut Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.add_space(8.0);
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(22.0), Sense::hover());
            // A small mark: two traffic lines inside a rounded square.
            let p = ui.painter();
            p.rect_filled(rect, CornerRadius::same(6), ACCENT.gamma_multiply(0.22));
            let y = rect.center().y;
            p.line(
                vec![
                    egui::pos2(rect.left() + 4.0, y + 3.0),
                    egui::pos2(rect.left() + 9.0, y - 4.0),
                    egui::pos2(rect.left() + 13.0, y + 1.0),
                    egui::pos2(rect.right() - 4.0, y - 5.0),
                ],
                egui::Stroke::new(1.8, ACCENT),
            );
            ui.label(RichText::new(APP_NAME).size(16.0).family(theme::semibold()));
        });
        ui.add_space(18.0);

        let alerts = self.snapshot.count_at_least(Severity::Alert);
        let warnings = self.snapshot.count_at_least(Severity::Warning);
        let attention = if alerts > 0 {
            Some((alerts, theme::ALERT))
        } else {
            Some((warnings, theme::WARNING))
        };
        ui.spacing_mut().item_spacing.y = 4.0;
        for view in View::ALL {
            if view == View::Settings {
                ui.add_space(10.0);
                let (line, _) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                ui.painter().rect_filled(line, 0, BORDER);
                ui.add_space(10.0);
            }
            let count = if view == View::Alerts {
                attention
            } else {
                None
            };
            self.nav_button(ui, view, count);
        }

        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add_space(8.0);
                widgets::dot(ui, theme::OK);
                ui.label(widgets::small("Local only"));
            })
            .response
            .on_hover_text(
                "Nothing leaves this computer unless you ask for a VirusTotal check, \
                 which sends one file hash.",
            );
        });
    }

    /// Title row shared by every view, with an optional search box.
    pub(crate) fn header(&mut self, ui: &mut Ui, title: &str, subtitle: &str, searchable: bool) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.heading(title);
                ui.label(widgets::muted(subtitle));
            });
            if searchable {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let hint = if self.has_icons {
                        RichText::new(format!("{}   Search", icon::SEARCH))
                            .family(theme::icons())
                            .color(FAINT)
                    } else {
                        RichText::new("Search").color(FAINT)
                    };
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .hint_text(hint)
                            .desired_width(260.0)
                            .margin(Margin::symmetric(10, 7)),
                    );
                });
            }
        });
        ui.add_space(14.0);
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.pull_snapshot();
        self.run_tour(ui.ctx());

        egui::Panel::left("nav")
            .exact_size(216.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(SURFACE)
                    .inner_margin(Margin::symmetric(12, 16)),
            )
            .show(ui, |ui| self.nav(ui));

        let detail_views = matches!(self.view, View::Processes | View::Connections);
        if let Some(pid) = self.selected.filter(|_| detail_views) {
            egui::Panel::right("detail")
                .exact_size(384.0)
                .resizable(false)
                .show_separator_line(false)
                .frame(Frame::new().fill(SURFACE).inner_margin(Margin::same(20)))
                .show(ui, |ui| self.detail(ui, pid));
        }

        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(BG)
                    .inner_margin(Margin::symmetric(26, 22)),
            )
            .show(ui, |ui| match self.view {
                View::Overview => self.overview(ui),
                View::Processes => self.processes(ui),
                View::Connections => self.connections(ui),
                View::Alerts => self.alerts(ui),
                View::Settings => self.settings(ui),
            });
    }
}
