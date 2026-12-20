//! The main window: navigation, shared state, and dispatch to the views.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Frame, Layout, Margin, RichText, Sense, Ui, Vec2,
};
use wiresight_collect::{Handle, UsageRow, VtStatus};
use wiresight_core::{APP_NAME, Severity, Snapshot};

use crate::prefs::{Prefs, UsageWindow};
use crate::theme::{self, ACCENT, BG, BORDER, FAINT, MUTED, SURFACE, TEXT, icon};
use crate::views::settings::Section;
use crate::widgets::{self, Sample};

/// The most history the traffic chart can show, in seconds.
const GRAPH_KEEP: f64 = 3600.0;

/// How often usage over time is recalculated for display.
const USAGE_EVERY: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Overview,
    Alerts,
    Traffic,
    Connections,
    Processes,
    Firewall,
    Network,
    Internet,
    Settings,
}

impl View {
    const ALL: [View; 9] = [
        View::Overview,
        View::Alerts,
        View::Traffic,
        View::Connections,
        View::Processes,
        View::Firewall,
        View::Network,
        View::Internet,
        View::Settings,
    ];

    fn label(self) -> &'static str {
        match self {
            View::Overview => "Overview",
            View::Traffic => "Traffic",
            View::Processes => "Processes",
            View::Connections => "Connections",
            View::Alerts => "Alerts",
            View::Firewall => "Firewall",
            View::Network => "Network",
            View::Internet => "Internet",
            View::Settings => "Settings",
        }
    }

    fn icon(self) -> &'static str {
        match self {
            View::Overview => icon::OVERVIEW,
            View::Traffic => icon::TRAFFIC,
            View::Processes => icon::PROCESSES,
            View::Connections => icon::CONNECTIONS,
            View::Alerts => icon::ALERTS,
            View::Firewall => icon::FIREWALL,
            View::Network => icon::NETWORK,
            View::Internet => icon::INTERNET,
            View::Settings => icon::SETTINGS,
        }
    }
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

/// Pages captured by the screenshot tour; settings pages name their section.
const TOUR: [(&str, View, Option<Section>); 15] = [
    ("overview", View::Overview, None),
    ("alerts", View::Alerts, None),
    ("traffic", View::Traffic, None),
    ("connections", View::Connections, None),
    ("processes", View::Processes, None),
    ("firewall", View::Firewall, None),
    ("network", View::Network, None),
    ("internet", View::Internet, None),
    ("internet-dashboard", View::Internet, None),
    ("settings", View::Settings, Some(Section::Display)),
    ("settings-alerts", View::Settings, Some(Section::Alerts)),
    ("settings-firewall", View::Settings, Some(Section::Firewall)),
    ("settings-network", View::Settings, Some(Section::Network)),
    ("settings-internet", View::Settings, Some(Section::Internet)),
    ("settings-lookup", View::Settings, Some(Section::RemoteInfo)),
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
    pub(crate) prefs: Prefs,
    /// Preferences as last written to disk.
    saved_prefs: Prefs,
    pub(crate) prefs_error: Option<String>,
    /// Stop taking new snapshots so a table holds still.
    pub(crate) paused: bool,
    pub(crate) key_form: KeyForm,
    pub(crate) has_icons: bool,
    /// Usage over time, per window, and when it was calculated.
    usage: Vec<(UsageWindow, Instant, Arc<Vec<UsageRow>>)>,
    vt_status: Option<(Instant, VtStatus)>,
    pub(crate) restart_error: Option<String>,
    /// A message shown briefly at the bottom of the window.
    pub(crate) toast: Option<(Instant, String)>,
    pub(crate) settings_section: crate::views::settings::Section,
    pub(crate) firewall_page: crate::views::firewall::Page,
    pub(crate) network_page: crate::views::network::Page,
    pub(crate) internet_page: crate::views::internet::Page,
    pub(crate) remote_page: crate::views::remote::Page,
    pub(crate) alert_state: crate::views::alerts::AlertState,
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
        let prefs = Prefs::load();
        let collector = wiresight_collect::spawn(
            Duration::from_secs_f32(prefs.refresh_secs),
            prefs.collector.clone(),
            true,
            move || ctx.request_repaint(),
        )
        .map_err(|e| e.to_string())?;
        let snapshot = collector.snapshot();
        let ctx = &cc.egui_ctx;
        Ok(App {
            settings_section: crate::views::settings::Section::default(),
            firewall_page: crate::views::firewall::Page::new(ctx, &prefs),
            network_page: crate::views::network::Page::new(ctx, &prefs),
            internet_page: crate::views::internet::Page::new(ctx, &prefs),
            remote_page: crate::views::remote::Page::new(ctx, &prefs),
            alert_state: crate::views::alerts::AlertState::new(),
            collector,
            snapshot,
            view: View::Overview,
            search: String::new(),
            selected: None,
            history: VecDeque::new(),
            saved_prefs: prefs.clone(),
            prefs,
            prefs_error: None,
            paused: false,
            usage: Vec::new(),
            vt_status: None,
            restart_error: None,
            toast: None,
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

    /// Running the screenshot tour on sample data.
    pub(crate) fn touring(&self) -> bool {
        self.tour.is_some()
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

    /// Seconds of history the overview chart shows.
    pub(crate) fn graph_window(&self) -> f64 {
        f64::from(self.prefs.overview.chart_minutes.clamp(1, 60)) * 60.0
    }

    /// Usage over time for `window`, recalculated at most every few
    /// seconds.
    pub(crate) fn usage(&mut self, window: UsageWindow) -> Arc<Vec<UsageRow>> {
        if let Some((_, at, rows)) = self.usage.iter().find(|(w, ..)| *w == window)
            && at.elapsed() < USAGE_EVERY
        {
            return rows.clone();
        }
        let rows = Arc::new(self.collector.usage(Duration::from_secs(window.seconds())));
        self.usage.retain(|(w, ..)| *w != window);
        self.usage.push((window, Instant::now(), rows.clone()));
        rows
    }

    pub(crate) fn forget_usage_cache(&mut self) {
        self.usage.clear();
    }

    pub(crate) fn vt_status(&mut self) -> VtStatus {
        match &self.vt_status {
            Some((at, status)) if at.elapsed() < Duration::from_secs(1) => status.clone(),
            _ => {
                let status = self.collector.vt_status();
                self.vt_status = Some((Instant::now(), status.clone()));
                status
            }
        }
    }

    pub(crate) fn notify(&mut self, text: impl Into<String>) {
        self.toast = Some((Instant::now(), text.into()));
    }

    /// Start again as administrator and close this window.
    pub(crate) fn restart_as_admin(&mut self, ctx: &egui::Context) {
        match wiresight_collect::restart_elevated() {
            Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            Err(e) => self.restart_error = Some(e),
        }
    }

    /// Write preferences to disk when they changed, and pass collector
    /// settings on.
    fn sync_prefs(&mut self) {
        if self.prefs == self.saved_prefs {
            return;
        }
        if self.prefs.collector != self.saved_prefs.collector {
            self.collector.set_config(self.prefs.collector.clone());
            self.vt_status = None;
        }
        if self.prefs.refresh_secs != self.saved_prefs.refresh_secs {
            self.collector.set_interval(Duration::from_secs_f32(
                self.prefs.refresh_secs.clamp(0.5, 60.0),
            ));
        }
        self.prefs_error = self.prefs.save().err();
        self.saved_prefs = self.prefs.clone();
    }

    /// Take the collector's latest snapshot. True if it is new.
    fn pull_snapshot(&mut self) -> bool {
        if self.paused {
            return false;
        }
        let latest = self.collector.snapshot();
        if Arc::ptr_eq(&latest, &self.snapshot) {
            return false;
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
            .is_some_and(|s| now - s.at > GRAPH_KEEP + 10.0)
        {
            self.history.pop_front();
        }
        if self
            .selected
            .is_some_and(|pid| self.snapshot.process(pid).is_none())
        {
            self.selected = None;
        }
        true
    }

    fn run_tour(&mut self, ctx: &egui::Context) {
        let now = self.now();
        let Some(tour) = &mut self.tour else { return };
        ctx.request_repaint_after(Duration::from_millis(100));
        if now < tour.next_at || tour.saving.load(Ordering::Relaxed) {
            return;
        }
        let Some((name, view, section)) = TOUR.get(tour.step).copied() else {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        };
        if !tour.shown {
            self.view = view;
            if let Some(section) = section {
                self.settings_section = section;
            }
            if name == "internet-dashboard" {
                self.internet_page.show_dashboard();
            } else if view == View::Internet {
                self.internet_page.show_summary();
            }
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

        let signs = crate::views::alerts::groups(&self.snapshot, &self.prefs.alerts);
        let unread = self.alert_state.engine.unacknowledged();
        let alerts = signs.iter().filter(|g| g.worst >= Severity::Alert).count();
        let warnings = signs
            .iter()
            .filter(|g| g.worst >= Severity::Warning)
            .count();
        let attention = if alerts > 0 {
            Some((alerts + unread, theme::ALERT))
        } else if warnings + unread > 0 {
            Some((warnings + unread, theme::WARNING))
        } else {
            Some((0, theme::WARNING))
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
            let (text, color, tip) = if self.snapshot.traffic_source.is_measuring() {
                (
                    "Measuring traffic",
                    theme::OK,
                    "Running as administrator: traffic is counted per program and per connection."
                        .to_owned(),
                )
            } else {
                (
                    "Traffic per program off",
                    theme::WARNING,
                    match &self.snapshot.traffic_source {
                        wiresight_core::TrafficSource::Unavailable { reason } => reason.clone(),
                        wiresight_core::TrafficSource::Measuring => String::new(),
                    },
                )
            };
            let response = ui
                .horizontal(|ui| {
                    ui.add_space(8.0);
                    widgets::dot(ui, color);
                    ui.label(widgets::small(text));
                })
                .response
                .interact(Sense::click())
                .on_hover_text(format!("{tip}\nClick for details."));
            if response.clicked() {
                self.view = View::Settings;
            }
            ui.horizontal(|ui| {
                ui.add_space(8.0);
                widgets::dot(ui, theme::OK);
                ui.label(widgets::small("Local only"));
            })
            .response
            .on_hover_text(
                "Nothing leaves this computer unless you turn it on: VirusTotal checks \
                 (file hashes only), address databases and registration lookups, \
                 internet tests, active network scans (your own network only) and \
                 reverse DNS lookups. Settings says what each one sends and to whom.",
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
                    self.pause_button(ui);
                    ui.add_space(6.0);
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

    pub(crate) fn pause_button(&mut self, ui: &mut Ui) {
        let (glyph, word) = if self.paused {
            (icon::PLAY, "Resume")
        } else {
            (icon::PAUSE, "Pause")
        };
        let text = if self.has_icons {
            RichText::new(glyph).family(theme::icons())
        } else {
            RichText::new(word)
        };
        let button = egui::Button::new(text)
            .selected(self.paused)
            .min_size(Vec2::new(32.0, 30.0));
        if ui
            .add(button)
            .on_hover_text(if self.paused {
                "Paused: lists hold still. Click to resume live updates."
            } else {
                "Pause live updates so the lists hold still"
            })
            .clicked()
        {
            self.paused = !self.paused;
        }
    }

    fn show_toast(&mut self, ctx: &egui::Context) {
        let Some((at, text)) = &self.toast else {
            return;
        };
        if at.elapsed() > Duration::from_secs(4) {
            self.toast = None;
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(250));
        egui::Area::new(egui::Id::unique("toast"))
            .anchor(egui::Align2::CENTER_BOTTOM, Vec2::new(0.0, -24.0))
            .show(ctx, |ui| {
                Frame::new()
                    .fill(theme::CARD_HOVER)
                    .stroke(egui::Stroke::new(1.0, BORDER))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(14, 9))
                    .show(ui, |ui| ui.label(text.as_str()));
            });
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.sync_prefs();
        let fresh = self.pull_snapshot();
        let ctx = ui.ctx().clone();
        self.run_alerts(&ctx, fresh);
        self.firewall_tick(&ctx);
        self.network_tick(&ctx);
        self.internet_tick(&ctx);
        self.remote_tick(&ctx);
        self.run_tour(ui.ctx());
        self.show_toast(&ui.ctx().clone());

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
                View::Traffic => self.traffic(ui),
                View::Firewall => self.firewall(ui),
                View::Network => self.network(ui),
                View::Internet => self.internet(ui),
                View::Processes => self.processes(ui),
                View::Connections => self.connections(ui),
                View::Alerts => self.alerts(ui),
                View::Settings => self.settings(ui),
            });
    }
}
