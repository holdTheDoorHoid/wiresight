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
use crate::theme::{self, icon};
use crate::views::settings::Section;
use crate::widgets::{self, Sample};

/// The most history the traffic chart can show, in seconds.
const GRAPH_KEEP: f64 = 3600.0;

/// How often usage over time is recalculated for display.
const USAGE_EVERY: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Overview,
    /// Traffic, connections and processes: what uses the network.
    Usage,
    /// Alerts, warning signs and reports.
    Alerts,
    Firewall,
    Network,
    Internet,
    Settings,
}

impl View {
    const ALL: [View; 7] = [
        View::Overview,
        View::Usage,
        View::Alerts,
        View::Firewall,
        View::Network,
        View::Internet,
        View::Settings,
    ];

    fn label(self) -> &'static str {
        match self {
            View::Overview => "Overview",
            View::Usage => "Usage",
            View::Alerts => "Alerts & Reports",
            View::Firewall => "Firewall",
            View::Network => "Network",
            View::Internet => "Internet",
            View::Settings => "Settings",
        }
    }

    fn icon(self) -> &'static str {
        match self {
            View::Overview => icon::OVERVIEW,
            View::Usage => icon::TRAFFIC,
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
const TOUR: [(&str, View, Option<Section>); 27] = [
    ("overview", View::Overview, None),
    ("alerts", View::Alerts, None),
    ("usage", View::Usage, None),
    ("usage-open", View::Usage, None),
    ("connections", View::Usage, None),
    ("connections-map", View::Usage, None),
    ("processes", View::Usage, None),
    ("processes-system", View::Usage, None),
    ("firewall", View::Firewall, None),
    ("firewall-threats", View::Firewall, None),
    ("firewall-decisions", View::Firewall, None),
    ("network", View::Network, None),
    ("internet", View::Internet, None),
    ("internet-dashboard", View::Internet, None),
    ("internet-dnscheck", View::Internet, None),
    ("internet-providers", View::Internet, None),
    ("reports", View::Alerts, None),
    ("settings-general", View::Settings, Some(Section::General)),
    ("settings", View::Settings, Some(Section::Display)),
    ("settings-dataplan", View::Settings, Some(Section::DataPlan)),
    ("settings-alerts", View::Settings, Some(Section::Alerts)),
    ("settings-firewall", View::Settings, Some(Section::Firewall)),
    ("settings-crowdsec", View::Settings, Some(Section::Firewall)),
    (
        "settings-crowdsec-more",
        View::Settings,
        Some(Section::Firewall),
    ),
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
    /// Tray icon, mini viewer, data plan and other things around the window.
    pub(crate) shell: crate::views::shell::Shell,
    pub(crate) history_page: crate::views::history::Page,
    pub(crate) usage_page: crate::views::traffic::UsagePage,
    pub(crate) reports_page: crate::views::reports::Page,
    pub(crate) map_page: crate::views::map::Page,
    started: Instant,
    tour: Option<Tour>,
}

impl App {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        screenshots: Option<PathBuf>,
        start_hidden: bool,
    ) -> Result<Self, String> {
        let prefs = Prefs::load();
        let has_icons = theme::install(&cc.egui_ctx, prefs.appearance.theme);
        let ctx = cc.egui_ctx.clone();
        let collector = wiresight_collect::spawn(
            Duration::from_secs_f32(prefs.refresh_secs),
            prefs.collector.clone(),
            true,
            move || ctx.request_repaint(),
        )
        .map_err(|e| e.to_string())?;
        let snapshot = collector.snapshot();
        let ctx = &cc.egui_ctx;
        crate::icons::install(ctx, prefs.appearance.program_icons);
        Ok(App {
            settings_section: crate::views::settings::Section::default(),
            firewall_page: crate::views::firewall::Page::new(ctx, &prefs),
            network_page: crate::views::network::Page::new(ctx, &prefs),
            internet_page: crate::views::internet::Page::new(ctx, &prefs),
            remote_page: crate::views::remote::Page::new(ctx, &prefs),
            alert_state: crate::views::alerts::AlertState::new(),
            shell: crate::views::shell::Shell::new(start_hidden),
            history_page: Default::default(),
            usage_page: Default::default(),
            reports_page: Default::default(),
            map_page: Default::default(),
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

    /// The screenshot tour's current page, while touring.
    pub(crate) fn tour_name(&self) -> Option<&'static str> {
        let tour = self.tour.as_ref()?;
        TOUR.get(tour.step).map(|(name, _, _)| *name)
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
        match wiresight_collect::restart_elevated("") {
            Ok(()) => {
                // Really close, rather than hide in the notification area.
                self.shell.quitting = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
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

    /// The busiest programs and hosts in the current snapshot, for the graph.
    fn moment(&self) -> Option<Arc<widgets::Moment>> {
        const KEEP: usize = 6;
        if !self.snapshot.traffic_source.is_measuring() {
            return None;
        }
        let mut programs: std::collections::HashMap<&str, (f64, f64)> =
            std::collections::HashMap::new();
        for p in &self.snapshot.processes {
            if let Some(t) = p.traffic.filter(|t| t.rate() > 0.0) {
                let entry = programs.entry(p.info.name.as_str()).or_default();
                entry.0 += t.down_per_sec;
                entry.1 += t.up_per_sec;
            }
        }
        let mut programs: Vec<(String, f64, f64)> = programs
            .into_iter()
            .map(|(name, (d, u))| (name.to_owned(), d, u))
            .collect();
        programs.sort_by(|a, b| (b.1 + b.2).total_cmp(&(a.1 + a.2)));
        programs.truncate(KEEP);
        let mut hosts: Vec<(String, f64, f64)> = self
            .snapshot
            .remote_hosts
            .iter()
            .filter_map(|h| {
                let t = h.traffic.filter(|t| t.rate() > 0.0)?;
                let name = h.host.clone().unwrap_or_else(|| h.ip.to_string());
                Some((name, t.down_per_sec, t.up_per_sec))
            })
            .collect();
        hosts.sort_by(|a, b| (b.1 + b.2).total_cmp(&(a.1 + a.2)));
        hosts.truncate(KEEP);
        if programs.is_empty() && hosts.is_empty() {
            return None;
        }
        Some(Arc::new(widgets::Moment { programs, hosts }))
    }

    /// Nobody has touched the keyboard or mouse for five minutes.
    fn user_idle(&self) -> bool {
        const IDLE_AFTER: u64 = 300;
        wiresight_collect::idle_seconds().is_some_and(|s| s >= IDLE_AFTER)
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
        let moment = self.moment();
        self.history.push_back(Sample {
            at: now,
            down: self.snapshot.net.received_per_sec,
            up: self.snapshot.net.sent_per_sec,
            idle: self.user_idle(),
            moment,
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
            // Show the detail panel on the Usage parts that have one.
            self.usage_page.tab = crate::views::traffic::UsageTab::for_tour(name);
            self.alert_state.tab = if name == "reports" {
                crate::views::alerts::Tab::Reports
            } else {
                crate::views::alerts::Tab::Activity
            };
            self.selected = matches!(name, "processes" | "connections" | "usage-open")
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
            crate::views::system::tour_step(ctx, name, &mut self.selected);
            if name == "usage-open" {
                self.usage_page.open_busiest(&self.snapshot);
            }
            if view == View::Network {
                App::tour_network(&mut self.network_page);
            }
            self.firewall_page.tour_step(name);
            if view == View::Internet {
                crate::views::internet::tour_tab(&mut self.internet_page, name);
            }
            self.history_page.tab = if name == "connections-map" {
                crate::views::history::ConnTab::Map
            } else {
                crate::views::history::ConnTab::Live
            };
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
        use crate::views::traffic::UsageTab;
        self.selected = Some(pid);
        self.view = View::Usage;
        // Stay on a part of the page that has the detail panel.
        let live = self.history_page.tab == crate::views::history::ConnTab::Live;
        if self.usage_page.tab == UsageTab::Connections && !live {
            self.usage_page.tab = UsageTab::Programs;
        }
        self.search.clear();
    }

    /// One tab of the top bar: icon above its name, with an optional count.
    fn nav_button(&mut self, ui: &mut Ui, view: View, count: Option<(usize, Color32)>) {
        let selected = self.view == view;
        let label_font = FontId::new(
            12.5,
            if selected {
                theme::semibold()
            } else {
                egui::FontFamily::Proportional
            },
        );
        let label_width = ui
            .painter()
            .layout_no_wrap(view.label().to_owned(), label_font.clone(), theme::text())
            .size()
            .x;
        let width = (label_width + 26.0).max(70.0);
        let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 56.0), Sense::click());
        let painter = ui.painter();
        if selected {
            painter.rect_filled(
                rect,
                CornerRadius::same(10),
                theme::accent().gamma_multiply(0.30),
            );
        } else if response.hovered() {
            painter.rect_filled(rect, CornerRadius::same(10), theme::card_hover());
        }
        let color = if selected || response.hovered() {
            theme::text()
        } else {
            theme::muted()
        };
        let label_y = if self.has_icons {
            painter.text(
                egui::pos2(rect.center().x, rect.top() + 19.0),
                egui::Align2::CENTER_CENTER,
                view.icon(),
                FontId::new(18.0, theme::icons()),
                if selected {
                    theme::accent_light()
                } else {
                    color
                },
            );
            rect.top() + 41.0
        } else {
            rect.center().y
        };
        painter.text(
            egui::pos2(rect.center().x, label_y),
            egui::Align2::CENTER_CENTER,
            view.label(),
            label_font,
            color,
        );
        if let Some((n, tint)) = count.filter(|(n, _)| *n > 0) {
            // A round badge on the icon's top-right, as on a phone app.
            let text = if n > 99 {
                "99+".to_owned()
            } else {
                n.to_string()
            };
            let galley =
                painter.layout_no_wrap(text, FontId::new(10.5, theme::semibold()), Color32::WHITE);
            let size = Vec2::new((galley.size().x + 9.0).max(17.0), 17.0);
            let badge = egui::Rect::from_min_size(
                egui::pos2(rect.center().x + 7.0, rect.top() + 4.0),
                size,
            );
            painter.rect_filled(badge, CornerRadius::same(99), tint);
            painter.galley(badge.center() - galley.size() / 2.0, galley, Color32::WHITE);
        }
        if response.clicked() {
            self.view = view;
        }
        response.on_hover_cursor(egui::CursorIcon::PointingHand);
    }

    /// The top bar: name, tabs, and status on the right.
    fn nav(&mut self, ui: &mut Ui) {
        let signs = crate::views::alerts::groups(&self.snapshot, &self.prefs.alerts);
        let unread = self.alert_state.engine.unacknowledged();
        let alerts = signs.iter().filter(|g| g.worst >= Severity::Alert).count();
        let warnings = signs
            .iter()
            .filter(|g| g.worst >= Severity::Warning)
            .count();
        let attention = if alerts > 0 {
            Some((alerts + unread, theme::alert()))
        } else {
            Some((warnings + unread, theme::warning()))
        };

        ui.horizontal_centered(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            // The mark: a traffic line in a rounded square.
            ui.add_space(6.0);
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::hover());
            let p = ui.painter();
            p.rect_filled(rect, CornerRadius::same(8), theme::outgoing());
            p.rect_filled(
                egui::Rect::from_min_max(rect.min, egui::pos2(rect.right(), rect.center().y)),
                CornerRadius {
                    nw: 8,
                    ne: 8,
                    sw: 0,
                    se: 0,
                },
                theme::incoming(),
            );
            let y = rect.center().y;
            p.line(
                vec![
                    egui::pos2(rect.left() + 5.0, y + 4.0),
                    egui::pos2(rect.left() + 11.0, y - 5.0),
                    egui::pos2(rect.left() + 16.0, y + 2.0),
                    egui::pos2(rect.right() - 5.0, y - 6.0),
                ],
                egui::Stroke::new(2.2, Color32::WHITE),
            );
            ui.add_space(4.0);
            ui.label(RichText::new(APP_NAME).size(17.0).family(theme::semibold()));
            ui.add_space(22.0);

            for view in View::ALL {
                if view == View::Settings {
                    continue;
                }
                let count = if view == View::Alerts {
                    attention
                } else {
                    None
                };
                self.nav_button(ui, view, count);
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                self.nav_button(ui, View::Settings, None);
                ui.add_space(4.0);
                let measuring = self.snapshot.traffic_source.is_measuring();
                let (color, tip) = if measuring {
                    (
                        theme::ok(),
                        "Measuring traffic: running as administrator, so traffic is counted \
                         per program and per connection."
                            .to_owned(),
                    )
                } else {
                    (
                        theme::warning(),
                        match &self.snapshot.traffic_source {
                            wiresight_core::TrafficSource::Unavailable { reason } => {
                                format!("Traffic per program is off: {reason}")
                            }
                            wiresight_core::TrafficSource::Measuring => String::new(),
                        },
                    )
                };
                let response = ui
                    .allocate_ui_with_layout(
                        Vec2::new(170.0, 48.0),
                        Layout::top_down(Align::Max),
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            ui.horizontal(|ui| {
                                widgets::dot(ui, theme::ok());
                                ui.label(widgets::small("Local only"));
                            })
                            .response
                            .on_hover_text(
                                "Nothing leaves this computer unless you turn it on: VirusTotal \
                             checks (file hashes only), address databases and registration \
                             lookups, internet tests, active network scans (your own network \
                             only) and reverse DNS lookups. Settings says what each one sends \
                             and to whom.",
                            );
                            ui.horizontal(|ui| {
                                widgets::dot(ui, color);
                                ui.label(widgets::small(if measuring {
                                    "Per-program traffic"
                                } else {
                                    "Per-program traffic off"
                                }));
                            })
                            .response
                        },
                    )
                    .inner
                    .interact(Sense::click())
                    .on_hover_text(format!("{tip}\nClick for details."));
                if response.clicked() {
                    self.settings_section = crate::views::settings::Section::Traffic;
                    self.view = View::Settings;
                }
            });
        });
    }

    /// Title row shared by every view, with an optional search box.
    pub(crate) fn header(&mut self, ui: &mut Ui, title: &str, subtitle: &str, searchable: bool) {
        // The parts of the Usage page share its title.
        let title = if self.view == View::Usage {
            "Usage"
        } else {
            title
        };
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
                            .color(theme::faint())
                    } else {
                        RichText::new("Search").color(theme::faint())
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
        if self.view == View::Usage {
            ui.add_space(8.0);
            self.usage_switch(ui);
        }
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
                    .fill(theme::card_hover())
                    .stroke(egui::Stroke::new(1.0, theme::border()))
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
        crate::icons::set_enabled(&ctx, self.prefs.appearance.program_icons);
        crate::icons::learn(&ctx, &self.snapshot);
        self.shell_tick(&ctx);
        self.data_plan_tick(fresh);
        self.run_alerts(&ctx, fresh);
        self.popups(&ctx);
        self.firewall_tick(&ctx);
        self.network_tick(&ctx);
        self.internet_tick(&ctx);
        self.remote_tick(&ctx);
        self.monitors_tick(&ctx);
        self.run_tour(ui.ctx());
        self.show_toast(&ui.ctx().clone());

        egui::Panel::top("nav")
            .exact_size(72.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(theme::surface())
                    .inner_margin(Margin::symmetric(12, 8)),
            )
            .show(ui, |ui| self.nav(ui));

        let detail_views = self.view == View::Usage
            && match self.usage_page.tab {
                crate::views::traffic::UsageTab::Programs
                | crate::views::traffic::UsageTab::Processes => true,
                crate::views::traffic::UsageTab::Connections => {
                    self.history_page.tab == crate::views::history::ConnTab::Live
                }
            };
        if let Some(pid) = self.selected.filter(|_| detail_views) {
            egui::Panel::right("detail")
                .default_size(430.0)
                .size_range(360.0..=760.0)
                .resizable(true)
                .show_separator_line(false)
                .frame(
                    Frame::new()
                        .fill(theme::surface())
                        .inner_margin(Margin::same(20)),
                )
                .show(ui, |ui| self.detail(ui, pid));
        }

        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(theme::bg())
                    .inner_margin(Margin::symmetric(26, 22)),
            )
            .show(ui, |ui| match self.view {
                View::Overview => self.overview(ui),
                View::Usage => self.usage_view(ui),
                View::Firewall => self.firewall(ui),
                View::Network => self.network(ui),
                View::Internet => self.internet(ui),
                View::Alerts => self.alerts(ui),
                View::Settings => self.settings(ui),
            });
    }
}
