//! The Usage page: one chart and one list of programs, each opening to
//! show who it talks to. The full connection and process tables are parts
//! of the same page.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;

use eframe::egui::{self, Align, Layout, RichText, Sense, Ui, Vec2};
use wiresight_collect::UsageRow;
use wiresight_collect::intel::Intel;
use wiresight_core::{ProcessEntry, Snapshot, Socket};

use crate::app::App;
use crate::format;
use crate::theme;
use crate::views::history::ConnTab;
use crate::views::remote;
use crate::views::traffic::UsageTab;
use crate::widgets::{self, Program};

/// Most programs the list shows.
const MOST_PROGRAMS: usize = 200;
/// Most connections listed under an opened program.
const MOST_CONNECTIONS: usize = 40;

/// How the program list is ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ListSort {
    /// Data moved in the span shown.
    #[default]
    Total,
    /// Rate this moment.
    Now,
    /// Open connections.
    Connections,
    Name,
}

impl ListSort {
    const ALL: [ListSort; 4] = [
        ListSort::Total,
        ListSort::Now,
        ListSort::Connections,
        ListSort::Name,
    ];

    fn label(self) -> &'static str {
        match self {
            ListSort::Total => "Most data",
            ListSort::Now => "Busiest now",
            ListSort::Connections => "Most connections",
            ListSort::Name => "Name",
        }
    }
}

/// The key the usage history uses for a running process.
pub(crate) fn program_key(process: &ProcessEntry) -> String {
    match &process.info.exe {
        Some(exe) => exe.to_string_lossy().to_lowercase(),
        None => format!("name:{}", process.info.name.to_lowercase()),
    }
}

/// One program in the list: its use over the span, and what it is doing
/// now.
struct ProgramRow<'a> {
    key: String,
    name: String,
    exe: Option<PathBuf>,
    usage: Option<&'a UsageRow>,
    /// Running processes of this program.
    pids: Vec<u32>,
    down_now: f64,
    up_now: f64,
    /// Indexes into the snapshot's sockets that reach past this PC.
    sockets: Vec<usize>,
}

impl ProgramRow<'_> {
    fn total(&self) -> u64 {
        self.usage.map_or(0, UsageRow::total)
    }

    fn now(&self) -> f64 {
        self.down_now + self.up_now
    }
}

/// Programs that used the network in the span, joined with what running
/// programs are doing now.
fn program_rows<'a>(usage: &'a [UsageRow], snapshot: &Snapshot) -> Vec<ProgramRow<'a>> {
    let mut rows: Vec<ProgramRow> = usage
        .iter()
        .filter(|r| r.total() > 0)
        .map(|r| ProgramRow {
            key: r.key.clone(),
            name: r.name.clone(),
            exe: r.exe.clone(),
            usage: Some(r),
            pids: Vec::new(),
            down_now: 0.0,
            up_now: 0.0,
            sockets: Vec::new(),
        })
        .collect();
    let mut index: std::collections::HashMap<String, usize> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| (r.key.clone(), i))
        .collect();
    for process in &snapshot.processes {
        let reaching: Vec<usize> = process
            .sockets
            .iter()
            .copied()
            .filter(|&i| snapshot.sockets.get(i).is_some_and(Socket::leaves_machine))
            .collect();
        let traffic = process.traffic.unwrap_or_default();
        let key = program_key(process);
        let at = match index.get(&key) {
            Some(&at) => at,
            None => {
                // Running and online, but nothing recorded in the span.
                if reaching.is_empty() && traffic.rate() <= 0.0 {
                    continue;
                }
                rows.push(ProgramRow {
                    key: key.clone(),
                    name: process.info.name.clone(),
                    exe: process.info.exe.clone(),
                    usage: None,
                    pids: Vec::new(),
                    down_now: 0.0,
                    up_now: 0.0,
                    sockets: Vec::new(),
                });
                index.insert(key, rows.len() - 1);
                rows.len() - 1
            }
        };
        let row = &mut rows[at];
        row.pids.push(process.info.pid);
        row.down_now += traffic.down_per_sec;
        row.up_now += traffic.up_per_sec;
        row.sockets.extend(reaching);
    }
    rows
}

fn matches(row: &ProgramRow, snapshot: &Snapshot, intel: &Intel, needle: &str) -> bool {
    if needle.is_empty() || row.name.to_lowercase().contains(needle) {
        return true;
    }
    row.sockets.iter().any(|&i| {
        let host = snapshot
            .socket_info(i)
            .and_then(|s| s.host.as_deref())
            .unwrap_or("");
        let Some(remote) = snapshot.sockets.get(i).and_then(|s| s.remote) else {
            return false;
        };
        host.to_lowercase().contains(needle)
            || remote.to_string().contains(needle)
            || remote::brief(intel, remote.ip())
                .country
                .to_lowercase()
                .contains(needle)
    })
}

/// What the user asked for in the program list.
pub(crate) enum ListAction {
    /// Show the details of this process in the side panel.
    Details(u32),
    /// Show this program's rows in the full connection table.
    Connections(String),
    /// Show what is known about a remote address.
    Address(IpAddr),
}

/// Fixed widths of the list's columns, after the name.
const W_PATTERN: f32 = 96.0;
const W_TREND: f32 = 120.0;
const W_NOW: f32 = 150.0;
const W_TOTAL: f32 = 84.0;
const W_CONNS: f32 = 92.0;

/// The list of programs. Each row opens to show the program's
/// connections.
#[allow(clippy::too_many_arguments)]
pub(crate) fn program_list(
    ui: &mut Ui,
    usage: &[UsageRow],
    snapshot: &Snapshot,
    intel: &Intel,
    needle: &str,
    open: &mut HashSet<String>,
    sort: &mut ListSort,
    measuring: bool,
) -> Option<ListAction> {
    let mut action = None;
    let mut rows: Vec<ProgramRow> = program_rows(usage, snapshot)
        .into_iter()
        .filter(|r| matches(r, snapshot, intel, needle))
        .collect();
    rows.sort_by(|a, b| {
        let by = match sort {
            ListSort::Total => b.total().cmp(&a.total()),
            ListSort::Now => b.now().total_cmp(&a.now()),
            ListSort::Connections => b.sockets.len().cmp(&a.sockets.len()),
            ListSort::Name => std::cmp::Ordering::Equal,
        };
        by.then_with(|| crate::views::table::text_cmp(&a.name, &b.name))
    });

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        ui.label(widgets::small("Order by"));
        for s in ListSort::ALL {
            ui.selectable_value(sort, s, s.label());
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let any_open = !open.is_empty();
            if ui
                .add_enabled(any_open, egui::Button::new("Close all").small())
                .clicked()
            {
                open.clear();
            }
        });
    });
    ui.add_space(4.0);

    if rows.is_empty() {
        ui.label(widgets::muted(if needle.is_empty() {
            "No program used the network in this period."
        } else {
            "No program matches the search."
        }));
        return None;
    }

    // Column headings.
    let (head, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 20.0), Sense::hover());
    let cols = columns(head);
    put(ui, cols[0], false, |ui| heading(ui, "Program"));
    put(ui, cols[1], false, |ui| heading(ui, "Pattern"));
    put(ui, cols[2], false, |ui| heading(ui, "Over time"));
    put(ui, cols[3], true, |ui| heading(ui, "Right now"));
    put(ui, cols[4], true, |ui| heading(ui, "Total"));
    put(ui, cols[5], true, |ui| heading(ui, "Connections"));
    ui.separator();

    let shown = rows.len().min(MOST_PROGRAMS);
    for row in rows.iter().take(shown) {
        let is_open = open.contains(&row.key);
        let (rect, response) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 30.0), Sense::click());
        if response.hovered() || is_open {
            ui.painter().rect_filled(
                rect,
                egui::CornerRadius::same(6),
                theme::card_hover().gamma_multiply(if is_open { 0.5 } else { 0.8 }),
            );
        }
        let cols = columns(rect);
        // The open or closed marker: a small triangle.
        let c = egui::pos2(rect.left() + ARROW / 2.0, rect.center().y);
        let points = if is_open {
            vec![
                c + Vec2::new(-4.0, -2.0),
                c + Vec2::new(4.0, -2.0),
                c + Vec2::new(0.0, 3.0),
            ]
        } else {
            vec![
                c + Vec2::new(-2.0, -4.0),
                c + Vec2::new(3.0, 0.0),
                c + Vec2::new(-2.0, 4.0),
            ]
        };
        ui.painter().add(egui::Shape::convex_polygon(
            points,
            theme::muted(),
            egui::Stroke::NONE,
        ));
        put(ui, cols[0], false, |ui| {
            widgets::program_icon(ui, Program::new(row.exe.as_deref(), &row.name));
            let name = if row.pids.len() > 1 {
                format!("{} ({})", row.name, row.pids.len())
            } else {
                row.name.clone()
            };
            ui.add(egui::Label::new(name).truncate().selectable(false));
        });
        put(ui, cols[1], false, |ui| match row.usage {
            Some(u) => widgets::pattern_badge(ui, u.pattern),
            None => {
                ui.label(widgets::small("–"));
            }
        });
        put(ui, cols[2], false, |ui| {
            if let Some(u) = row.usage {
                widgets::sparkline(
                    ui,
                    &u.series_down,
                    &u.series_up,
                    Vec2::new(W_TREND - 10.0, 20.0),
                );
            }
        });
        put(ui, cols[3], true, |ui| {
            if !measuring {
                ui.label(widgets::small("–"));
            } else if row.now() < 1.0 {
                ui.label(widgets::small("idle"));
            } else {
                ui.label(
                    RichText::new(format!("↑ {}", format::rate(row.up_now)))
                        .color(theme::outgoing())
                        .size(12.0),
                );
                ui.label(
                    RichText::new(format!("↓ {}", format::rate(row.down_now)))
                        .color(theme::incoming())
                        .size(12.0),
                );
            }
        });
        put(ui, cols[4], true, |ui| {
            if row.usage.is_some() {
                ui.label(widgets::bytes_text(row.total()));
            } else {
                ui.label(widgets::small("–"));
            }
        });
        put(ui, cols[5], true, |ui| {
            let n = row.sockets.len();
            ui.label(if n == 0 {
                RichText::new("none").color(theme::faint())
            } else {
                RichText::new(n.to_string())
            });
        });
        let response = response
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(match &row.exe {
                Some(exe) => format!("{}\nClick to see who it talks to", exe.display()),
                None => "Click to see who it talks to".to_owned(),
            });
        if response.clicked() {
            if is_open {
                open.remove(&row.key);
            } else {
                open.insert(row.key.clone());
            }
        }
        if is_open && let Some(a) = opened(ui, row, snapshot, intel, measuring) {
            action = Some(a);
        }
    }
    if rows.len() > shown {
        ui.label(widgets::small(format!(
            "Showing the first {shown} of {} programs. Search to find others.",
            rows.len()
        )));
    }
    action
}

/// Room for the open or closed marker before the name.
const ARROW: f32 = 18.0;
/// Space between columns.
const GAP: f32 = 12.0;

/// The six column areas of a row: name, pattern, trend, now, total and
/// connections. The name takes what the fixed columns leave.
fn columns(row: egui::Rect) -> [egui::Rect; 6] {
    let fixed = [W_PATTERN, W_TREND, W_NOW, W_TOTAL, W_CONNS];
    let used: f32 = fixed.iter().sum::<f32>() + GAP * fixed.len() as f32 + ARROW + 8.0;
    let name = (row.width() - used).max(120.0);
    let mut x = row.left() + ARROW;
    let mut out = [egui::Rect::NOTHING; 6];
    for (i, width) in std::iter::once(name).chain(fixed).enumerate() {
        out[i] = egui::Rect::from_min_max(
            egui::pos2(x, row.top()),
            egui::pos2(x + width, row.bottom()),
        );
        x += width + GAP;
    }
    out
}

fn heading(ui: &mut Ui, text: &str) {
    ui.label(widgets::small(text).color(theme::muted()));
}

/// Draw into one cell, its content to the left or right.
fn put(ui: &mut Ui, rect: egui::Rect, right: bool, add: impl FnOnce(&mut Ui)) {
    let layout = if right {
        Layout::right_to_left(Align::Center)
    } else {
        Layout::left_to_right(Align::Center)
    };
    ui.scope_builder(egui::UiBuilder::new().max_rect(rect).layout(layout), |ui| {
        ui.set_clip_rect(rect.intersect(ui.clip_rect()));
        ui.spacing_mut().item_spacing.x = 6.0;
        add(ui);
    });
}

/// An opened program: who it talks to, and buttons for more.
fn opened(
    ui: &mut Ui,
    row: &ProgramRow,
    snapshot: &Snapshot,
    intel: &Intel,
    measuring: bool,
) -> Option<ListAction> {
    let mut action = None;
    egui::Frame::new()
        .fill(theme::card_hover().gamma_multiply(0.5))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin {
            left: 34,
            right: 12,
            top: 8,
            bottom: 8,
        })
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                if let Some(u) = row.usage {
                    ui.label(widgets::small(format!(
                        "↓ {} downloaded, ↑ {} uploaded, {:.0}% of all traffic, peak {}",
                        format::bytes(u.total_down),
                        format::bytes(u.total_up),
                        u.share * 100.0,
                        format::rate(u.peak),
                    )));
                } else {
                    ui.label(widgets::small("Nothing recorded for it in this period."));
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .button("Show in All connections")
                        .on_hover_text("Every connection of this program, with all columns")
                        .clicked()
                    {
                        action = Some(ListAction::Connections(row.name.clone()));
                    }
                    if let Some(&pid) = row.pids.first() {
                        if ui
                            .button("Program details")
                            .on_hover_text(
                                "Signature, VirusTotal, firewall rules and more, in the side panel",
                            )
                            .clicked()
                        {
                            action = Some(ListAction::Details(pid));
                        }
                    } else {
                        ui.label(widgets::small("Not running now"));
                    }
                });
            });
            ui.add_space(4.0);
            if row.sockets.is_empty() {
                ui.label(widgets::muted(if row.pids.is_empty() {
                    "Not running, so no connections now."
                } else {
                    "No connections to other devices right now."
                }));
                return;
            }
            egui::Grid::new(("program-connections", &row.key))
                .num_columns(6)
                .spacing(Vec2::new(18.0, 4.0))
                .striped(false)
                .show(ui, |ui| {
                    for text in ["Talks to", "Where", "Network", "Port", "State", "Right now"] {
                        ui.label(widgets::small(text).color(theme::muted()));
                    }
                    ui.end_row();
                    let mut sockets: Vec<usize> = row.sockets.clone();
                    // Busiest first, then by address.
                    sockets.sort_by(|&a, &b| {
                        let rate = |i: usize| {
                            snapshot
                                .socket_info(i)
                                .and_then(|s| s.traffic)
                                .map_or(0.0, |t| t.rate())
                        };
                        rate(b).total_cmp(&rate(a))
                    });
                    for &i in sockets.iter().take(MOST_CONNECTIONS) {
                        let Some(socket) = snapshot.sockets.get(i) else {
                            continue;
                        };
                        let info = snapshot.socket_info(i);
                        if let Some(ip) = connection_row(ui, socket, info, intel, measuring) {
                            action = Some(ListAction::Address(ip));
                        }
                        ui.end_row();
                    }
                });
            if row.sockets.len() > MOST_CONNECTIONS {
                ui.label(widgets::small(format!(
                    "And {} more. \"Show in All connections\" lists them all.",
                    row.sockets.len() - MOST_CONNECTIONS
                )));
            }
        });
    ui.add_space(4.0);
    action
}

/// One connection under an opened program. Returns an address the user
/// clicked.
fn connection_row(
    ui: &mut Ui,
    socket: &Socket,
    info: Option<&wiresight_core::SocketInfo>,
    intel: &Intel,
    measuring: bool,
) -> Option<IpAddr> {
    let mut clicked = None;
    let host = info.and_then(|i| i.host.as_deref());
    match socket.remote {
        Some(remote) => {
            let ip = remote.ip();
            let text = host.map_or_else(|| ip.to_string(), str::to_owned);
            let response = ui
                .add(
                    egui::Label::new(text)
                        .truncate()
                        .selectable(false)
                        .sense(Sense::click()),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_text(remote::hover_text(intel, ip));
            if response.clicked() {
                clicked = Some(ip);
            }
            let brief = remote::brief(intel, ip);
            ui.label(if brief.country.is_empty() {
                RichText::new("–").color(theme::faint())
            } else {
                RichText::new(brief.country).color(theme::muted())
            });
        }
        None => {
            ui.label(RichText::new("Waiting for others to connect").color(theme::muted()));
            ui.label(RichText::new("–").color(theme::faint()));
        }
    }
    let (reach, color) = crate::views::connections::reach(socket);
    ui.label(RichText::new(reach).color(color));
    let port = socket.remote.map_or(socket.local.port(), |r| r.port());
    ui.label(RichText::new(format!("{} {port}", socket.protocol.label())).color(theme::muted()));
    ui.label(RichText::new(socket.state_label()).color(theme::muted()));
    match info.and_then(|i| i.traffic).filter(|_| measuring) {
        Some(t) if t.rate() >= 1.0 => {
            ui.label(
                RichText::new(format!(
                    "↓ {}  ↑ {}",
                    format::rate(t.down_per_sec),
                    format::rate(t.up_per_sec)
                ))
                .size(12.0),
            );
        }
        _ => {
            ui.label(widgets::small("–"));
        }
    }
    clicked
}

impl App {
    /// The Usage page: the chosen part.
    pub(crate) fn usage_view(&mut self, ui: &mut Ui) {
        match self.usage_page.tab {
            UsageTab::Programs => self.traffic(ui),
            UsageTab::Connections => self.connections(ui),
            UsageTab::Processes => self.processes(ui),
        }
    }

    /// The switch between the parts of the Usage page, under its title.
    pub(crate) fn usage_switch(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            for tab in UsageTab::ALL {
                let selected = self.usage_page.tab == tab;
                let text = if selected {
                    RichText::new(tab.label()).family(theme::semibold())
                } else {
                    RichText::new(tab.label())
                };
                if ui
                    .add(
                        egui::Button::new(text)
                            .selected(selected)
                            .min_size(Vec2::new(0.0, 28.0)),
                    )
                    .on_hover_text(tab.describe())
                    .clicked()
                {
                    self.usage_page.tab = tab;
                }
            }
        });
    }

    /// Carry out what the user asked for in the program list.
    pub(crate) fn list_action(&mut self, action: ListAction) {
        match action {
            ListAction::Details(pid) => {
                self.selected = if self.selected == Some(pid) {
                    None
                } else {
                    Some(pid)
                };
            }
            ListAction::Connections(name) => {
                self.usage_page.tab = UsageTab::Connections;
                self.history_page.tab = ConnTab::Live;
                self.search = name;
            }
            ListAction::Address(ip) => self.show_address(ip),
        }
    }
}

impl crate::views::traffic::UsagePage {
    /// Used by the screenshot tour: open the program with the most
    /// connections.
    pub(crate) fn open_busiest(&mut self, snapshot: &Snapshot) {
        if let Some(process) = snapshot.processes.iter().max_by_key(|p| p.sockets.len()) {
            self.open.insert(program_key(process));
        }
        self.scroll_to_list = true;
    }
}
