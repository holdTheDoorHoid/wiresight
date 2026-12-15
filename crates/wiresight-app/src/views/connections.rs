//! Connections: every socket on the machine and the process that owns it.

use eframe::egui::{self, Align, Color32, Layout, RichText, Sense, Ui};
use egui_extras::{Column, TableBuilder};
use wiresight_core::{AddrScope, Protocol, Snapshot, Socket};

use crate::app::App;
use crate::theme::{self, FAINT, MUTED};

const ROW_HEIGHT: f32 = 30.0;

/// Who the other end of a socket is, in plain words.
pub fn reach(socket: &Socket) -> (&'static str, Color32) {
    match socket.remote_scope() {
        Some(AddrScope::Public) => ("Internet", theme::ACCENT),
        Some(AddrScope::Local) => ("Local network", theme::DOWN),
        Some(AddrScope::Loopback) => ("This PC", FAINT),
        Some(AddrScope::Unspecified) => ("–", FAINT),
        None => match socket.local_scope() {
            AddrScope::Loopback => ("This PC only", FAINT),
            AddrScope::Unspecified => ("Any network", theme::WARNING),
            AddrScope::Local | AddrScope::Public => ("One network", MUTED),
        },
    }
}

fn local_text(socket: &Socket) -> String {
    if socket.local_scope() == AddrScope::Unspecified {
        format!("*:{}", socket.local.port())
    } else {
        socket.local.to_string()
    }
}

fn heading(ui: &mut Ui, label: &str) {
    ui.label(
        RichText::new(label)
            .size(12.0)
            .family(theme::semibold())
            .color(MUTED),
    );
}

fn visible<'a>(
    snapshot: &'a Snapshot,
    needle: &str,
    hide_loopback: bool,
    listening_only: bool,
) -> Vec<(&'a Socket, &'a str)> {
    snapshot
        .sockets
        .iter()
        .filter(|s| !listening_only || s.is_listener() || s.protocol == Protocol::Udp)
        .filter(|s| !hide_loopback || s.leaves_machine())
        .map(|s| {
            let name = snapshot
                .process(s.pid)
                .map_or("(exited)", |p| p.info.name.as_str());
            (s, name)
        })
        .filter(|(s, name)| {
            needle.is_empty()
                || name.to_lowercase().contains(needle)
                || s.pid.to_string() == needle
                || s.local.to_string().contains(needle)
                || s.remote.is_some_and(|r| r.to_string().contains(needle))
                || s.state_label().to_lowercase().contains(needle)
        })
        .collect()
}

impl App {
    pub(crate) fn connections(&mut self, ui: &mut Ui) {
        let snapshot = self.snapshot.clone();
        let needle = self.search.trim().to_lowercase();
        let mut rows = visible(&snapshot, &needle, self.hide_loopback, self.listening_only);
        // Talking to the internet first, then by program.
        rows.sort_by(|(a, an), (b, bn)| {
            let rank = |s: &Socket| match s.remote_scope() {
                Some(AddrScope::Public) => 0,
                Some(AddrScope::Local) => 1,
                None => 2,
                _ => 3,
            };
            rank(a)
                .cmp(&rank(b))
                .then(an.to_lowercase().cmp(&bn.to_lowercase()))
                .then(a.pid.cmp(&b.pid))
                .then(a.local.port().cmp(&b.local.port()))
        });

        self.header(
            ui,
            "Connections",
            &format!("{} of {} sockets shown", rows.len(), snapshot.sockets.len()),
            true,
        );
        ui.horizontal(|ui| {
            ui.checkbox(
                &mut self.hide_loopback,
                "Hide traffic that stays on this PC",
            );
            ui.add_space(8.0);
            ui.checkbox(
                &mut self.listening_only,
                "Only ports open to incoming traffic",
            );
        });
        ui.add_space(6.0);

        let mut clicked = None;
        let selected = self.selected;
        // With the detail panel open there is less room, so the PID and local
        // address, which matter least when reading who talks to whom, go.
        let compact = ui.available_width() < 860.0;
        let mut table = TableBuilder::new(ui)
            .id_salt(if compact {
                "connections-compact"
            } else {
                "connections"
            })
            .sense(Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::remainder().at_least(110.0).clip(true));
        if !compact {
            table = table.column(Column::exact(56.0));
        }
        table = table
            .column(Column::exact(40.0))
            .column(Column::exact(92.0));
        if !compact {
            table = table.column(Column::remainder().at_least(110.0).clip(true));
        }
        table
            .column(Column::remainder().at_least(120.0).clip(true))
            .column(Column::exact(104.0))
            .header(32.0, |mut header| {
                let labels: &[&str] = if compact {
                    &["Program", "Type", "State", "Remote address", "Reach"]
                } else {
                    &[
                        "Program",
                        "PID",
                        "Type",
                        "State",
                        "Local address",
                        "Remote address",
                        "Reach",
                    ]
                };
                for label in labels {
                    header.col(|ui| heading(ui, label));
                }
            })
            .body(|body| {
                body.rows(ROW_HEIGHT, rows.len(), |mut row| {
                    let (socket, name) = rows[row.index()];
                    row.set_selected(selected == Some(socket.pid));
                    row.col(|ui| {
                        ui.add(egui::Label::new(name).selectable(false).truncate());
                    });
                    if !compact {
                        row.col(|ui| {
                            ui.label(RichText::new(socket.pid.to_string()).color(MUTED));
                        });
                    }
                    row.col(|ui| {
                        ui.label(
                            RichText::new(socket.protocol.label())
                                .color(MUTED)
                                .size(12.0),
                        );
                    });
                    row.col(|ui| {
                        ui.label(socket.state_label());
                    });
                    if !compact {
                        row.col(|ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(local_text(socket)).monospace().color(MUTED),
                                )
                                .selectable(false)
                                .truncate(),
                            );
                        });
                    }
                    row.col(|ui| {
                        let text = match socket.remote {
                            Some(remote) => RichText::new(remote.to_string()).monospace(),
                            None => RichText::new("–").color(FAINT),
                        };
                        ui.add(egui::Label::new(text).selectable(false).truncate());
                    });
                    row.col(|ui| {
                        let (text, color) = reach(socket);
                        ui.label(RichText::new(text).color(color));
                    });
                    if row.response().clicked() {
                        clicked = Some(socket.pid);
                    }
                });
            });
        if let Some(pid) = clicked {
            self.selected = if self.selected == Some(pid) {
                None
            } else {
                Some(pid)
            };
        }
    }
}
