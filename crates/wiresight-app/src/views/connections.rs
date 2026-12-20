//! Connections: every socket on the machine and the process that owns it,
//! with columns the user picks.

use std::cmp::Ordering;
use std::net::IpAddr;

use eframe::egui::{self, Align, Color32, Layout, RichText, Sense, Ui};
use egui_extras::TableBuilder;
use wiresight_collect::firewall::feeds::ThreatIndex;
use wiresight_collect::intel::Intel;
use wiresight_core::{AddrScope, ProcessEntry, Protocol, Snapshot, Socket, SocketInfo, Traffic};

use crate::app::App;
use crate::columns::{ConnCol, TableColumn};
use crate::format;
use crate::theme;
use crate::views::history::ConnTab;
use crate::views::processes::{RowAction, process_menu};
use crate::views::remote::{self, Brief};
use crate::views::table::{self, ROW_HEIGHT, directed, text_cmp};
use crate::widgets;

/// Who the other end of a socket is, in plain words.
pub fn reach(socket: &Socket) -> (&'static str, Color32) {
    match socket.remote_scope() {
        Some(AddrScope::Public) => ("Internet", theme::accent()),
        Some(AddrScope::Local) => ("Local network", theme::incoming()),
        Some(AddrScope::Loopback) => ("This PC", theme::faint()),
        Some(AddrScope::Unspecified) => ("–", theme::faint()),
        None => match socket.local_scope() {
            AddrScope::Loopback => ("This PC only", theme::faint()),
            AddrScope::Unspecified => ("Any network", theme::warning()),
            AddrScope::Local | AddrScope::Public => ("One network", theme::muted()),
        },
    }
}

fn reach_rank(socket: &Socket) -> u8 {
    match socket.remote_scope() {
        Some(AddrScope::Public) => 0,
        Some(AddrScope::Local) => 1,
        None => 2,
        _ => 3,
    }
}

fn local_text(socket: &Socket) -> String {
    if socket.local_scope() == AddrScope::Unspecified {
        "*".to_owned()
    } else {
        socket.local.ip().to_string()
    }
}

struct Row<'a> {
    socket: &'a Socket,
    info: Option<&'a SocketInfo>,
    process: Option<&'a ProcessEntry>,
    name: &'a str,
    /// Country and network owner of the remote address.
    brief: Brief,
    /// Threat lists naming the remote address or host; empty if none.
    threat: String,
}

impl Row<'_> {
    fn traffic(&self) -> Traffic {
        self.info.and_then(|i| i.traffic).unwrap_or_default()
    }

    fn host(&self) -> &str {
        self.info.and_then(|i| i.host.as_deref()).unwrap_or("")
    }

    fn first_seen(&self) -> u64 {
        self.info.map_or(0, |i| i.first_seen)
    }

    fn services(&self) -> String {
        self.process.map_or(String::new(), |p| {
            p.info
                .services
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        })
    }
}

fn visible<'a>(
    snapshot: &'a Snapshot,
    intel: &Intel,
    needle: &str,
    hide_loopback: bool,
    listening_only: bool,
    threats: &ThreatIndex,
) -> Vec<Row<'a>> {
    snapshot
        .sockets
        .iter()
        .enumerate()
        .filter(|(_, s)| !listening_only || s.is_listener() || s.protocol == Protocol::Udp)
        .filter(|(_, s)| !hide_loopback || s.leaves_machine())
        .map(|(index, socket)| {
            let process = snapshot.process(socket.pid);
            let info = snapshot.socket_info(index);
            let threat = match socket.remote {
                Some(r) if !threats.is_empty() => {
                    threats.names(Some(r.ip()), info.and_then(|i| i.host.as_deref()))
                }
                _ => String::new(),
            };
            Row {
                socket,
                info,
                process,
                name: process.map_or("(exited)", |p| p.info.name.as_str()),
                brief: socket
                    .remote
                    .map_or_else(Brief::default, |r| remote::brief(intel, r.ip())),
                threat,
            }
        })
        .filter(|row| {
            let s = row.socket;
            needle.is_empty()
                || row.name.to_lowercase().contains(needle)
                || s.pid.to_string() == needle
                || s.local.to_string().contains(needle)
                || s.remote.is_some_and(|r| r.to_string().contains(needle))
                || s.state_label().to_lowercase().contains(needle)
                || row.host().to_lowercase().contains(needle)
                || row.services().to_lowercase().contains(needle)
                || row.brief.country.to_lowercase().contains(needle)
                || row.brief.country_code.to_lowercase() == needle
                || row.brief.org.to_lowercase().contains(needle)
                || row.brief.asn.is_some_and(|n| format!("as{n}") == needle)
        })
        .collect()
}

fn compare(a: &Row, b: &Row, col: ConnCol) -> Ordering {
    let (x, y) = (a.socket, b.socket);
    match col {
        ConnCol::Program => text_cmp(a.name, b.name),
        ConnCol::Pid => x.pid.cmp(&y.pid),
        ConnCol::Protocol => x.protocol.cmp(&y.protocol),
        ConnCol::State => x.state_label().cmp(y.state_label()),
        ConnCol::LocalAddress => x.local.ip().cmp(&y.local.ip()),
        ConnCol::LocalPort => x.local.port().cmp(&y.local.port()),
        ConnCol::RemoteAddress => x.remote.map(|r| r.ip()).cmp(&y.remote.map(|r| r.ip())),
        ConnCol::RemotePort => x.remote.map(|r| r.port()).cmp(&y.remote.map(|r| r.port())),
        // Unnamed addresses go last when sorting A to Z.
        ConnCol::Host => (a.host().is_empty(), a.host().to_lowercase())
            .cmp(&(b.host().is_empty(), b.host().to_lowercase())),
        ConnCol::Reach => reach_rank(x).cmp(&reach_rank(y)),
        // Unknown values go last when sorting A to Z.
        ConnCol::Country => known_first(&a.brief.country, &b.brief.country),
        ConnCol::Place => known_first(&a.brief.place, &b.brief.place),
        ConnCol::Org => known_first(&a.brief.org, &b.brief.org),
        ConnCol::Asn => a.brief.asn.cmp(&b.brief.asn),
        ConnCol::Down => a
            .traffic()
            .down_per_sec
            .total_cmp(&b.traffic().down_per_sec),
        ConnCol::Up => a.traffic().up_per_sec.total_cmp(&b.traffic().up_per_sec),
        ConnCol::TotalDown => a.traffic().total_down.cmp(&b.traffic().total_down),
        ConnCol::TotalUp => a.traffic().total_up.cmp(&b.traffic().total_up),
        // Older first means seen earlier.
        ConnCol::Age => b.first_seen().cmp(&a.first_seen()),
        ConnCol::Services => text_cmp(&a.services(), &b.services()),
        ConnCol::Publisher => text_cmp(
            a.process.map_or("", |p| p.image.signature.short_label()),
            b.process.map_or("", |p| p.image.signature.short_label()),
        ),
        ConnCol::Path => a
            .process
            .and_then(|p| p.info.exe.as_ref())
            .cmp(&b.process.and_then(|p| p.info.exe.as_ref())),
        ConnCol::ThreatList => known_first(&a.threat, &b.threat),
    }
}

fn known_first(a: &str, b: &str) -> Ordering {
    (a.is_empty(), a.to_lowercase()).cmp(&(b.is_empty(), b.to_lowercase()))
}

fn cell_text(row: &Row, col: ConnCol, now: u64, new_secs: u64) -> RichText {
    let socket = row.socket;
    let dash = || RichText::new("–").color(theme::faint());
    let traffic = row.info.and_then(|i| i.traffic);
    match col {
        ConnCol::Program => RichText::new(row.name),
        ConnCol::Pid => RichText::new(socket.pid.to_string()).color(theme::muted()),
        ConnCol::Protocol => RichText::new(socket.protocol.label())
            .color(theme::muted())
            .size(12.0),
        ConnCol::State => RichText::new(socket.state_label()),
        ConnCol::LocalAddress => RichText::new(local_text(socket))
            .monospace()
            .color(theme::muted()),
        ConnCol::LocalPort => RichText::new(socket.local.port().to_string()).color(theme::muted()),
        ConnCol::RemoteAddress => match socket.remote {
            Some(remote) => RichText::new(remote.ip().to_string()).monospace(),
            None => dash(),
        },
        ConnCol::RemotePort => match socket.remote {
            Some(remote) => RichText::new(remote.port().to_string()),
            None => dash(),
        },
        ConnCol::Host if row.host().is_empty() => dash(),
        ConnCol::Host => RichText::new(row.host()),
        ConnCol::Reach => {
            let (text, color) = reach(socket);
            RichText::new(text).color(color)
        }
        ConnCol::Country if row.brief.country.is_empty() => dash(),
        ConnCol::Country => RichText::new(row.brief.country.as_str()),
        ConnCol::Place if row.brief.place.is_empty() => dash(),
        ConnCol::Place => RichText::new(row.brief.place.as_str()).color(theme::muted()),
        ConnCol::Org if row.brief.org.is_empty() => dash(),
        ConnCol::Org => RichText::new(row.brief.org.as_str()),
        ConnCol::Asn => row.brief.asn.map_or_else(dash, |n| {
            RichText::new(format!("AS{n}")).color(theme::muted())
        }),
        ConnCol::Down => traffic.map_or_else(dash, |t| {
            widgets::rate_text(t.down_per_sec).color(theme::incoming())
        }),
        ConnCol::Up => traffic.map_or_else(dash, |t| {
            widgets::rate_text(t.up_per_sec).color(theme::outgoing())
        }),
        ConnCol::TotalDown => traffic.map_or_else(dash, |t| widgets::bytes_text(t.total_down)),
        ConnCol::TotalUp => traffic.map_or_else(dash, |t| widgets::bytes_text(t.total_up)),
        ConnCol::Age => match row.info {
            Some(info) if info.first_seen > 0 => {
                let age = now.saturating_sub(info.first_seen);
                let text = RichText::new(format::age(age));
                if age < new_secs {
                    text.color(theme::accent())
                } else {
                    text.color(theme::muted())
                }
            }
            _ => dash(),
        },
        ConnCol::Services => {
            let text = row.services();
            if text.is_empty() {
                dash()
            } else {
                RichText::new(text).color(theme::muted())
            }
        }
        ConnCol::Publisher => row.process.map_or_else(dash, |p| {
            RichText::new(p.image.signature.short_label()).color(theme::muted())
        }),
        ConnCol::Path => row
            .process
            .and_then(|p| p.info.exe.as_ref())
            .map_or_else(dash, |exe| {
                RichText::new(exe.display().to_string()).color(theme::muted())
            }),
        ConnCol::ThreatList if row.threat.is_empty() => dash(),
        ConnCol::ThreatList => RichText::new(row.threat.as_str()).color(theme::alert()),
    }
}

fn plain(row: &Row, col: ConnCol, now: u64) -> String {
    let text = cell_text(row, col, now, 0).text().to_owned();
    if text == "–" { String::new() } else { text }
}

impl App {
    pub(crate) fn connections(&mut self, ui: &mut Ui) {
        if self.history_page.tab == ConnTab::History {
            self.header(
                ui,
                "Connections",
                "Every connection seen, kept on this PC to search later",
                false,
            );
            self.connection_tabs(ui);
            self.connection_history(ui);
            return;
        }
        if self.history_page.tab == ConnTab::Map {
            self.header(
                ui,
                "Connections",
                "Where this PC's internet connections go",
                false,
            );
            self.connection_tabs(ui);
            self.connection_map(ui);
            return;
        }
        self.live_connections(ui);
    }

    /// Live and History tabs.
    fn connection_tabs(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            let tab = &mut self.history_page.tab;
            ui.selectable_value(tab, ConnTab::Live, "Live");
            ui.selectable_value(tab, ConnTab::History, "History");
            ui.selectable_value(tab, ConnTab::Map, "Map");
        });
        ui.add_space(6.0);
    }

    fn live_connections(&mut self, ui: &mut Ui) {
        let snapshot = self.snapshot.clone();
        let needle = self.search.trim().to_lowercase();
        let now = App::wall_clock();
        let measuring = snapshot.traffic_source.is_measuring();
        let intel = self.remote_page.intel.clone();
        let threats = self.firewall_page.threat_index();
        let mut rows = visible(
            &snapshot,
            &intel,
            &needle,
            self.prefs.hide_loopback,
            self.prefs.listening_only,
            &threats,
        );
        let (by, descending) = self.prefs.connection_sort;
        rows.sort_by(|a, b| {
            directed(compare(a, b, by), descending)
                .then_with(|| reach_rank(a.socket).cmp(&reach_rank(b.socket)))
                .then_with(|| text_cmp(a.name, b.name))
                .then(a.socket.pid.cmp(&b.socket.pid))
                .then(a.socket.local.port().cmp(&b.socket.local.port()))
        });

        self.header(
            ui,
            "Connections",
            &format!("{} of {} sockets shown", rows.len(), snapshot.sockets.len()),
            true,
        );
        self.connection_tabs(ui);
        let mut columns = self.prefs.connection_columns.clone();
        let mut restart = false;
        ui.horizontal(|ui| {
            widgets::column_menu(
                ui,
                &mut columns,
                &ConnCol::DEFAULT,
                ConnCol::Program,
                measuring,
            );
            if ui
                .button("Copy as CSV")
                .on_hover_text("Copy the rows and columns shown, for a spreadsheet")
                .clicked()
            {
                let text = table::csv(
                    &columns,
                    rows.iter()
                        .map(|r| columns.iter().map(|&c| plain(r, c, now)).collect()),
                );
                ui.ctx().copy_text(text);
                self.notify(format!("Copied {} rows", rows.len()));
            }
            ui.add_space(10.0);
            ui.checkbox(
                &mut self.prefs.hide_loopback,
                "Hide traffic that stays on this PC",
            );
            ui.add_space(8.0);
            ui.checkbox(
                &mut self.prefs.listening_only,
                "Only ports open to incoming traffic",
            );
            if !measuring && columns.iter().any(|c| c.needs_traffic()) {
                ui.add_space(10.0);
                if ui
                    .link("Traffic columns need administrator rights")
                    .on_hover_text("Restart as administrator")
                    .clicked()
                {
                    restart = true;
                }
            }
        });
        if restart {
            self.restart_as_admin(&ui.ctx().clone());
        }
        self.prefs.connection_columns = columns.clone();
        ui.add_space(6.0);

        let mut sort = self.prefs.connection_sort;
        let mut clicked = None;
        let mut action = None;
        let mut about = None;
        let selected = self.selected;
        let has_icons = self.has_icons;
        let vt_ready = self.key_form.stored;
        let new_secs = self.prefs.highlight_new_secs;
        egui::ScrollArea::horizontal()
            .id_salt("connections-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let table = TableBuilder::new(ui)
                    .id_salt(("connections", &columns))
                    .sense(Sense::click())
                    .cell_layout(Layout::left_to_right(Align::Center));
                table::columns(table, &columns)
                    .header(32.0, |mut header| {
                        for &col in &columns {
                            header.col(|ui| widgets::sort_header(ui, col, &mut sort, has_icons));
                        }
                    })
                    .body(|body| {
                        body.rows(ROW_HEIGHT, rows.len(), |mut row| {
                            let entry = &rows[row.index()];
                            let socket = entry.socket;
                            row.set_selected(selected == Some(socket.pid));
                            for &col in &columns {
                                row.col(|ui| {
                                    let text = cell_text(entry, col, now, new_secs);
                                    match col {
                                        ConnCol::Program => {
                                            match entry.process {
                                                Some(p) => widgets::program_icon(ui, &p.info),
                                                None => widgets::program_icon(ui, entry.name),
                                            }
                                            table::cell(ui, col, text);
                                        }
                                        ConnCol::Host if !entry.host().is_empty() => {
                                            let tip = socket
                                                .remote
                                                .map_or(String::new(), |r| r.ip().to_string());
                                            ui.add(
                                                egui::Label::new(text).selectable(false).truncate(),
                                            )
                                            .on_hover_text(tip);
                                        }
                                        ConnCol::RemoteAddress
                                        | ConnCol::Country
                                        | ConnCol::Place
                                        | ConnCol::Org
                                        | ConnCol::Asn
                                            if socket.remote.is_some() =>
                                        {
                                            if let Some(ip) =
                                                address_cell(ui, col, text, socket, &intel)
                                            {
                                                about = Some(ip);
                                            }
                                        }
                                        _ => table::cell(ui, col, text),
                                    }
                                });
                            }
                            let response = row.response();
                            if response.clicked() {
                                clicked = Some(socket.pid);
                            }
                            response.context_menu(|ui| {
                                if let Some(remote) = socket.remote {
                                    if ui.button("About this address").clicked() {
                                        about = Some(remote.ip());
                                        ui.close();
                                    }
                                    if ui.button("Copy remote address").clicked() {
                                        ui.ctx().copy_text(remote.to_string());
                                        action = Some(RowAction::Copied("Remote address copied"));
                                        ui.close();
                                    }
                                    if !entry.host().is_empty()
                                        && ui.button("Copy host name").clicked()
                                    {
                                        ui.ctx().copy_text(entry.host().to_owned());
                                        action = Some(RowAction::Copied("Host name copied"));
                                        ui.close();
                                    }
                                }
                                if ui.button("Copy local address").clicked() {
                                    ui.ctx().copy_text(socket.local.to_string());
                                    action = Some(RowAction::Copied("Local address copied"));
                                    ui.close();
                                }
                                if ui.button("Copy row").clicked() {
                                    let text = columns
                                        .iter()
                                        .map(|&c| plain(entry, c, now))
                                        .collect::<Vec<_>>()
                                        .join("\t");
                                    ui.ctx().copy_text(text);
                                    action = Some(RowAction::Copied("Row copied"));
                                    ui.close();
                                }
                                crate::views::firewall::connection_menu(
                                    ui,
                                    socket,
                                    entry.process,
                                    &mut action,
                                );
                                if let Some(process) = entry.process {
                                    ui.separator();
                                    process_menu(ui, process, vt_ready, &mut action);
                                }
                            });
                        });
                    });
            });
        self.prefs.connection_sort = sort;
        match action {
            Some(RowAction::VirusTotal(path)) => {
                self.collector.check_virustotal(&path);
                self.notify("Queued for VirusTotal");
            }
            Some(RowAction::Copied(what)) => self.notify(what),
            Some(RowAction::Firewall(request)) => self.firewall_request(request),
            None => {}
        }
        if let Some(ip) = about {
            self.show_address(ip);
        }
        if let Some(pid) = clicked {
            self.selected = if self.selected == Some(pid) {
                None
            } else {
                Some(pid)
            };
        }
    }
}

/// A cell about the remote address: clickable to open its details, with a
/// summary on hover. Returns the address if it was clicked.
fn address_cell(
    ui: &mut Ui,
    col: ConnCol,
    text: RichText,
    socket: &Socket,
    intel: &Intel,
) -> Option<IpAddr> {
    let ip = socket.remote?.ip();
    let label = egui::Label::new(text)
        .selectable(false)
        .truncate()
        .sense(Sense::click());
    let response = if col.numeric() {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| ui.add(label))
            .inner
    } else {
        ui.add(label)
    };
    let response = response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_ui(|ui| {
            ui.label(remote::hover_text(intel, ip));
        });
    response.clicked().then_some(ip)
}
