//! Overview: traffic at a glance, headline numbers, and what needs attention.

use eframe::egui::{self, Align, Layout, RichText, Ui};
use wiresight_core::{AddrScope, Severity, TcpState};

use crate::app::{App, GRAPH_WINDOW, View};
use crate::format;
use crate::theme::{self, MUTED, icon};
use crate::views::alerts::groups;
use crate::widgets::{self, card};

impl App {
    pub(crate) fn overview(&mut self, ui: &mut Ui) {
        let snapshot = self.snapshot.clone();
        self.header(
            ui,
            "Overview",
            "What this computer is doing on the network right now",
            false,
        );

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

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width(ui.available_width() - 12.0);
                ui.columns(4, |columns| {
                    widgets::stat(
                        &mut columns[0],
                        "Processes",
                        &snapshot.processes.len().to_string(),
                        &format!("{online} with network sockets"),
                        theme::TEXT,
                    );
                    widgets::stat(
                        &mut columns[1],
                        "Connections",
                        &established.to_string(),
                        &format!("{to_internet} to the internet"),
                        theme::TEXT,
                    );
                    widgets::stat(
                        &mut columns[2],
                        "Listening ports",
                        &listeners.to_string(),
                        &format!("{exposed} reachable from the network"),
                        theme::TEXT,
                    );
                    let (value, color, detail) = match (alerts, warnings) {
                        (0, 0) => ("0".to_owned(), theme::OK, "Nothing flagged".to_owned()),
                        (0, w) => (
                            w.to_string(),
                            theme::WARNING,
                            "warnings to review".to_owned(),
                        ),
                        (a, w) => (
                            a.to_string(),
                            theme::ALERT,
                            format!("alerts, plus {w} warnings"),
                        ),
                    };
                    widgets::stat(&mut columns[3], "Needs attention", &value, &detail, color);
                });
                ui.add_space(8.0);

                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(widgets::strong("Network traffic").size(16.0));
                        ui.label(widgets::small("all adapters, last 3 minutes"));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            rate_readout(
                                ui,
                                self.has_icons,
                                icon::UP,
                                "Up",
                                snapshot.net.sent_per_sec,
                                theme::UP,
                            );
                            ui.add_space(14.0);
                            rate_readout(
                                ui,
                                self.has_icons,
                                icon::DOWN,
                                "Down",
                                snapshot.net.received_per_sec,
                                theme::DOWN,
                            );
                        });
                    });
                    ui.add_space(6.0);
                    widgets::traffic_graph(ui, &self.history, self.now(), GRAPH_WINDOW, 230.0);
                });
                ui.add_space(8.0);

                ui.columns(2, |columns| {
                    card(&mut columns[0], |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(widgets::strong("Needs attention").size(16.0));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.link("View all").clicked() {
                                    self.view = View::Alerts;
                                }
                            });
                        });
                        ui.add_space(4.0);
                        let flagged = groups(&snapshot);
                        if flagged.is_empty() {
                            ui.add_space(8.0);
                            ui.label(widgets::muted("Nothing has been flagged."));
                        }
                        for group in flagged.iter().take(6) {
                            let Some(finding) = group.findings.first() else {
                                continue;
                            };
                            let row = ui
                                .horizontal(|ui| {
                                    widgets::dot(ui, theme::severity_color(finding.severity));
                                    ui.label(widgets::strong(group.name.as_str()));
                                    ui.add(
                                        egui::Label::new(widgets::muted(finding.title.as_str()))
                                            .truncate(),
                                    );
                                })
                                .response
                                .interact(egui::Sense::click());
                            if row
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                self.show_process(group.pids[0]);
                            }
                        }
                    });

                    card(&mut columns[1], |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(widgets::strong("Most connected").size(16.0));
                        ui.add_space(4.0);
                        // Combine processes that share a name, as browsers and
                        // other multi-process apps would otherwise fill the list.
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
                            match by_name.iter_mut().find(|(n, _, _)| *n == process.info.name) {
                                Some(entry) => entry.1 += external,
                                None => by_name.push((
                                    process.info.name.clone(),
                                    external,
                                    process.info.pid,
                                )),
                            }
                        }
                        by_name.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                        let most = by_name.first().map_or(1, |e| e.1).max(1);
                        if by_name.is_empty() {
                            ui.add_space(8.0);
                            ui.label(widgets::muted("No program is talking to another device."));
                        }
                        for (name, count, pid) in by_name.iter().take(6) {
                            let row = ui
                                .vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 3.0;
                                    ui.horizontal(|ui| {
                                        ui.label(name.as_str());
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                ui.label(
                                                    RichText::new(count.to_string()).color(MUTED),
                                                );
                                            },
                                        );
                                    });
                                    widgets::bar(ui, *count as f32 / most as f32, theme::ACCENT);
                                })
                                .response
                                .interact(egui::Sense::click());
                            if row
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                self.show_process(*pid);
                            }
                            ui.add_space(2.0);
                        }
                    });
                });
            });
    }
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
