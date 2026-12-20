//! Overview: traffic at a glance, the biggest users of the connection now
//! and over time, and what needs attention. Which cards appear is a setting.

use eframe::egui::{self, Align, Layout, RichText, Sense, Ui};
use wiresight_core::{AddrScope, Severity, Snapshot, TcpState};

use crate::app::{App, View};
use crate::format;
use crate::prefs::OverviewPrefs;
use crate::theme::{self, icon};
use crate::views::alerts::groups;
use crate::views::traffic::{self, now_list, over_time_list, top_now};
use crate::widgets::{self, card};

/// A list card on the overview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Card {
    TopNow,
    TopOverTime,
    Attention,
    MostConnected,
    RemoteHosts,
    OpenPorts,
}

impl Card {
    fn enabled(prefs: &OverviewPrefs) -> Vec<Card> {
        [
            (prefs.top_now, Card::TopNow),
            (prefs.top_over_time, Card::TopOverTime),
            (prefs.attention, Card::Attention),
            (prefs.most_connected, Card::MostConnected),
            (prefs.remote_hosts, Card::RemoteHosts),
            (prefs.open_ports, Card::OpenPorts),
        ]
        .into_iter()
        .filter_map(|(on, card)| on.then_some(card))
        .collect()
    }
}

/// Checkboxes for every overview card. Used here and in Settings.
pub(crate) fn card_toggles(ui: &mut Ui, prefs: &mut OverviewPrefs) {
    ui.checkbox(&mut prefs.stats, "Headline numbers");
    ui.checkbox(&mut prefs.chart, "Traffic chart");
    ui.checkbox(&mut prefs.top_now, "Using the connection now");
    ui.checkbox(&mut prefs.top_over_time, "Biggest users over time");
    ui.checkbox(&mut prefs.attention, "Needs attention");
    ui.checkbox(&mut prefs.most_connected, "Most connected programs");
    ui.checkbox(&mut prefs.remote_hosts, "Top remote hosts");
    ui.checkbox(&mut prefs.open_ports, "Ports open to the network");
    ui.checkbox(&mut prefs.adapters, "Network adapters");
}

/// What the user clicked in a card.
enum Open {
    Process(u32),
    Program(String),
    View(View),
}

impl App {
    pub(crate) fn overview(&mut self, ui: &mut Ui) {
        let snapshot = self.snapshot.clone();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.heading("Overview");
                ui.label(widgets::muted(
                    "What this computer is doing on the network right now",
                ));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.menu_button("Customize", |ui| {
                    ui.set_min_width(230.0);
                    card_toggles(ui, &mut self.prefs.overview);
                    ui.separator();
                    ui.checkbox(
                        &mut self.prefs.overview.group_by_program,
                        "Combine processes of one program",
                    );
                    ui.label(widgets::small("More choices in Settings."));
                });
                self.pause_button(ui);
            });
        });
        ui.add_space(14.0);

        let prefs = self.prefs.overview.clone();
        let mut open = None;
        let mut restart = false;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width(ui.available_width() - 12.0);
                if prefs.stats {
                    stats(ui, &snapshot);
                    ui.add_space(8.0);
                }
                if prefs.chart {
                    self.chart(ui, &snapshot);
                    ui.add_space(8.0);
                }
                self.data_plan_card(ui);

                let cards = Card::enabled(&prefs);
                for pair in cards.chunks(2) {
                    ui.columns(2, |columns| {
                        for (column, &kind) in columns.iter_mut().zip(pair) {
                            card(column, |ui| {
                                ui.set_min_width(ui.available_width());
                                if let Some(o) =
                                    self.list_card(ui, kind, &snapshot, &prefs, &mut restart)
                                {
                                    open = Some(o);
                                }
                            });
                        }
                    });
                    ui.add_space(8.0);
                }
                if prefs.adapters {
                    traffic::adapters(ui, &snapshot);
                }
                if cards.is_empty() && !prefs.stats && !prefs.chart && !prefs.adapters {
                    ui.label(widgets::muted(
                        "Every card is hidden. Choose some under Customize or in Settings.",
                    ));
                }
            });
        if restart {
            self.restart_as_admin(&ui.ctx().clone());
        }
        match open {
            Some(Open::Process(pid)) => self.show_process(pid),
            Some(Open::Program(key)) => self.show_program(&key),
            Some(Open::View(view)) => {
                if view == View::Usage {
                    self.usage_page.tab = crate::views::traffic::UsageTab::Programs;
                }
                self.view = view;
            }
            None => {}
        }
    }

    fn chart(&mut self, ui: &mut Ui, snapshot: &Snapshot) {
        let window = self.graph_window();
        let minutes = self.prefs.overview.chart_minutes;
        let mut save_picture = false;
        let response = widgets::card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(widgets::strong("Network traffic").size(16.0));
                ui.label(widgets::small(format!(
                    "all adapters, last {minutes} minute{}",
                    if minutes == 1 { "" } else { "s" }
                )));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    save_picture = ui
                        .small_button("Save picture")
                        .on_hover_text("Save a picture of this graph to your Pictures folder.")
                        .clicked();
                    ui.add_space(10.0);
                    rate_readout(
                        ui,
                        self.has_icons,
                        icon::UP,
                        "Up",
                        snapshot.net.sent_per_sec,
                        theme::up(),
                    );
                    ui.add_space(14.0);
                    rate_readout(
                        ui,
                        self.has_icons,
                        icon::DOWN,
                        "Down",
                        snapshot.net.received_per_sec,
                        theme::down(),
                    );
                });
            });
            ui.add_space(6.0);
            let markers = self.alert_markers(window);
            let extras = widgets::GraphExtras {
                markers: &markers,
                pinned: self.shell.pinned,
                style: self.prefs.overview.chart_style,
            };
            if let Some(at) =
                widgets::traffic_graph(ui, &self.history, self.now(), window, 230.0, &extras)
            {
                self.shell.pinned = if self.shell.pinned == Some(at) {
                    None
                } else {
                    Some(at)
                };
            }
            self.pinned_moment(ui);
        });
        self.shell.graph_rect = Some(response.response.rect);
        if save_picture {
            let ctx = ui.ctx().clone();
            self.snapshot_graph(&ctx);
        }
    }

    /// Alerts in the graph's time span, as dots on its time line.
    fn alert_markers(&self, window: f64) -> Vec<widgets::Marker> {
        let now = self.now();
        let wall = Self::wall_clock();
        self.alert_state
            .engine
            .history()
            .iter()
            .filter(|e| wall.saturating_sub(e.at) as f64 <= window)
            .map(|e| widgets::Marker {
                at: now - wall.saturating_sub(e.at) as f64,
                color: theme::severity_color(e.severity),
                text: format!("{}: {}\n{}", e.rule_name, e.subject, e.message),
            })
            .collect()
    }

    /// Who was busy at the moment the user clicked on the graph.
    fn pinned_moment(&mut self, ui: &mut Ui) {
        let Some(at) = self.shell.pinned else {
            return;
        };
        let sample = self
            .history
            .iter()
            .find(|s| (s.at - at).abs() < 0.01)
            .cloned();
        let Some(sample) = sample else {
            self.shell.pinned = None;
            return;
        };
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(widgets::strong(format!(
                "{} ago",
                format::age((self.now() - at).max(0.0) as u64)
            )));
            ui.label(widgets::small(format!(
                "↓ {}  ↑ {}{}",
                format::rate(sample.down),
                format::rate(sample.up),
                if sample.idle { " · computer idle" } else { "" }
            )));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.small_button("Close").clicked() {
                    self.shell.pinned = None;
                }
            });
        });
        let Some(moment) = sample.moment else {
            ui.label(widgets::small(
                "Who was busy is only known when traffic is measured per program \
                 (running as administrator).",
            ));
            return;
        };
        ui.columns(2, |columns| {
            let pairs = [("Programs", &moment.programs), ("Hosts", &moment.hosts)];
            for (ui, (title, rows)) in columns.iter_mut().zip(pairs) {
                ui.label(widgets::muted(title));
                if rows.is_empty() {
                    ui.label(widgets::small("Nothing measured."));
                }
                for (name, down, up) in rows {
                    ui.horizontal(|ui| {
                        if title == "Programs" {
                            widgets::program_icon(ui, name.as_str());
                        }
                        ui.label(name);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("↑ {}", format::rate(*up)))
                                    .color(theme::up())
                                    .size(12.0),
                            );
                            ui.label(
                                RichText::new(format!("↓ {}", format::rate(*down)))
                                    .color(theme::down())
                                    .size(12.0),
                            );
                        });
                    });
                }
            }
        });
    }

    fn list_card(
        &mut self,
        ui: &mut Ui,
        kind: Card,
        snapshot: &Snapshot,
        prefs: &OverviewPrefs,
        restart: &mut bool,
    ) -> Option<Open> {
        let rows = prefs.rows;
        let measuring = snapshot.traffic_source.is_measuring();
        let title = |ui: &mut Ui, text: &str, link: Option<&str>| -> bool {
            let mut clicked = false;
            ui.horizontal(|ui| {
                ui.label(widgets::strong(text).size(16.0));
                if let Some(link) = link {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        clicked = ui.link(link).clicked();
                    });
                }
            });
            ui.add_space(4.0);
            clicked
        };
        let not_measured = |ui: &mut Ui, restart: &mut bool| {
            ui.label(widgets::muted(
                "Traffic per program is measured when running as administrator.",
            ));
            if ui.link("Restart as administrator").clicked() {
                *restart = true;
            }
        };
        match kind {
            Card::TopNow => {
                let all = title(ui, "Using the connection now", Some("Usage"));
                if !measuring {
                    not_measured(ui, restart);
                    return all.then_some(Open::View(View::Usage));
                }
                if let Some(pid) = now_list(ui, &top_now(snapshot, prefs.group_by_program), rows) {
                    return Some(Open::Process(pid));
                }
                all.then_some(Open::View(View::Usage))
            }
            Card::TopOverTime => {
                let mut open = None;
                ui.horizontal(|ui| {
                    ui.label(widgets::strong("Biggest users over time").size(16.0));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        egui::ComboBox::from_id_salt("overview-window")
                            .selected_text(self.prefs.overview.over_time_window.label())
                            .width(84.0)
                            .show_ui(ui, |ui| {
                                for w in crate::prefs::UsageWindow::ALL {
                                    ui.selectable_value(
                                        &mut self.prefs.overview.over_time_window,
                                        w,
                                        w.label(),
                                    );
                                }
                            });
                    });
                });
                ui.label(widgets::small(
                    "Steady users keep the line busy; spiky ones only burst.",
                ));
                ui.add_space(4.0);
                let usage = self.usage(prefs.over_time_window);
                if usage.is_empty() && !measuring {
                    not_measured(ui, restart);
                } else if let Some(key) = over_time_list(ui, &usage, rows) {
                    open = Some(Open::Program(key));
                }
                open
            }
            Card::Attention => {
                let all = title(ui, "Needs attention", Some("View all"));
                let flagged = groups(snapshot, &self.prefs.alerts);
                if flagged.is_empty() {
                    ui.add_space(8.0);
                    ui.label(widgets::muted("Nothing has been flagged."));
                }
                for group in flagged.iter().take(rows) {
                    let Some(finding) = group.findings.first() else {
                        continue;
                    };
                    let row = ui
                        .horizontal(|ui| {
                            widgets::dot(ui, theme::severity_color(finding.severity));
                            widgets::program_icon(
                                ui,
                                widgets::Program::new(group.exe.as_deref(), &group.name),
                            );
                            ui.label(widgets::strong(group.name.as_str()));
                            ui.add(
                                egui::Label::new(widgets::muted(finding.title.as_str())).truncate(),
                            );
                        })
                        .response
                        .interact(Sense::click());
                    if row
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        return Some(Open::Process(group.pids[0]));
                    }
                }
                all.then_some(Open::View(View::Alerts))
            }
            Card::MostConnected => {
                title(ui, "Most connected", None);
                most_connected(ui, snapshot, rows, prefs.group_by_program).map(Open::Process)
            }
            Card::RemoteHosts => {
                let all = title(ui, "Top remote hosts", Some("All"));
                let hosts: Vec<_> = snapshot
                    .remote_hosts
                    .iter()
                    .filter(|h| h.scope != AddrScope::Loopback)
                    .take(rows)
                    .collect();
                if hosts.is_empty() {
                    ui.label(widgets::muted("No connections to other devices."));
                }
                for h in hosts {
                    ui.horizontal(|ui| {
                        let name = h.host.clone().unwrap_or_else(|| h.ip.to_string());
                        ui.add(egui::Label::new(name).truncate())
                            .on_hover_text(format!("{}\n{}", h.ip, h.programs.join(", ")));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            match h.traffic {
                                Some(t) => ui.label(
                                    RichText::new(format::bytes(t.total()))
                                        .color(theme::muted())
                                        .size(12.5),
                                ),
                                None => ui.label(
                                    RichText::new(format!("{} conns", h.connections))
                                        .color(theme::muted())
                                        .size(12.5),
                                ),
                            };
                            ui.label(
                                RichText::new(h.programs.first().map_or("", String::as_str))
                                    .color(theme::faint())
                                    .size(12.0),
                            );
                            if let Some(first) = h.programs.first() {
                                widgets::program_icon(ui, first.as_str());
                            }
                        });
                    });
                }
                all.then_some(Open::View(View::Usage))
            }
            Card::OpenPorts => {
                title(ui, "Ports open to the network", None);
                let mut ports: Vec<(u16, &str, u32, &'static str)> = snapshot
                    .sockets
                    .iter()
                    .filter(|s| s.is_listener() && s.local_scope() != AddrScope::Loopback)
                    .map(|s| {
                        let name = snapshot
                            .process(s.pid)
                            .map_or("(exited)", |p| p.info.name.as_str());
                        (s.local.port(), name, s.pid, s.protocol.label())
                    })
                    .collect();
                ports.sort();
                ports.dedup();
                if ports.is_empty() {
                    ui.label(widgets::muted(
                        "No program accepts connections from the network.",
                    ));
                }
                for (port, name, pid, protocol) in ports.iter().take(rows) {
                    let row = ui
                        .horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("{protocol} {port}"))
                                    .monospace()
                                    .color(theme::warning()),
                            );
                            widgets::program_icon(ui, *name);
                            ui.label(*name);
                        })
                        .response
                        .interact(Sense::click());
                    if row
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        return Some(Open::Process(*pid));
                    }
                }
                if ports.len() > rows {
                    ui.label(widgets::small(format!("and {} more", ports.len() - rows)));
                }
                None
            }
        }
    }
}

fn stats(ui: &mut Ui, snapshot: &Snapshot) {
    let established = snapshot
        .sockets
        .iter()
        .filter(|s| s.state == Some(TcpState::Established))
        .count();
    let to_internet = snapshot
        .sockets
        .iter()
        .filter(|s| s.remote_scope() == Some(AddrScope::Public))
        .count();
    let listeners = snapshot.sockets.iter().filter(|s| s.is_listener()).count();
    let exposed = snapshot
        .sockets
        .iter()
        .filter(|s| s.is_listener() && s.local_scope() != AddrScope::Loopback)
        .count();
    let online = snapshot
        .processes
        .iter()
        .filter(|p| !p.sockets.is_empty())
        .count();
    let alerts = snapshot.count_at_least(Severity::Alert);
    let warnings = snapshot.count_at_least(Severity::Warning) - alerts;
    ui.columns(4, |columns| {
        widgets::stat(
            &mut columns[0],
            "Processes",
            &snapshot.processes.len().to_string(),
            &format!("{online} with network sockets"),
            theme::text(),
        );
        widgets::stat(
            &mut columns[1],
            "Connections",
            &established.to_string(),
            &format!("{to_internet} to the internet"),
            theme::text(),
        );
        widgets::stat(
            &mut columns[2],
            "Listening ports",
            &listeners.to_string(),
            &format!("{exposed} reachable from the network"),
            theme::text(),
        );
        let (value, color, detail) = match (alerts, warnings) {
            (0, 0) => ("0".to_owned(), theme::ok(), "Nothing flagged".to_owned()),
            (0, w) => (
                w.to_string(),
                theme::warning(),
                "warnings to review".to_owned(),
            ),
            (a, w) => (
                a.to_string(),
                theme::alert(),
                format!("alerts, plus {w} warnings"),
            ),
        };
        widgets::stat(&mut columns[3], "Needs attention", &value, &detail, color);
    });
}

fn most_connected(ui: &mut Ui, snapshot: &Snapshot, rows: usize, group: bool) -> Option<u32> {
    let mut by_name: Vec<(String, usize, u32)> = Vec::new();
    for process in snapshot.processes.iter().filter(|p| p.info.pid != 0) {
        let external = process
            .sockets
            .iter()
            .filter(|&&i| snapshot.sockets[i].leaves_machine())
            .count();
        if external == 0 {
            continue;
        }
        let existing = group
            .then(|| by_name.iter_mut().find(|(n, _, _)| *n == process.info.name))
            .flatten();
        match existing {
            Some(entry) => entry.1 += external,
            None => by_name.push((process.info.name.clone(), external, process.info.pid)),
        }
    }
    by_name.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let most = by_name.first().map_or(1, |e| e.1).max(1);
    if by_name.is_empty() {
        ui.add_space(8.0);
        ui.label(widgets::muted("No program is talking to another device."));
    }
    for (name, count, pid) in by_name.iter().take(rows) {
        let row = ui
            .vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                ui.horizontal(|ui| {
                    widgets::program_icon(ui, name.as_str());
                    ui.label(name.as_str());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(count.to_string()).color(theme::muted()));
                    });
                });
                widgets::bar(ui, *count as f32 / most as f32, theme::accent());
            })
            .response
            .interact(Sense::click());
        if row
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .clicked()
        {
            return Some(*pid);
        }
        ui.add_space(2.0);
    }
    None
}

fn rate_readout(
    ui: &mut Ui,
    has_icons: bool,
    glyph: &str,
    label: &str,
    rate: f64,
    color: egui::Color32,
) {
    // Laid out right to left, so the value comes first.
    ui.label(
        RichText::new(format::rate(rate))
            .family(theme::semibold())
            .size(15.0),
    );
    if has_icons {
        ui.label(
            RichText::new(glyph)
                .family(theme::icons())
                .color(color)
                .size(13.0),
        )
        .on_hover_text(label);
    } else {
        ui.label(RichText::new(label).color(color).size(12.0));
    }
}
