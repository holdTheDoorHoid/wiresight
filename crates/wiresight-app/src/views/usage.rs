//! The Usage page: one chart and one list of programs, each opening to
//! show who it talks to. The full connection and process tables are parts
//! of the same page.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;

use eframe::egui::{self, Align, Layout, RichText, Sense, Ui, Vec2};
use wiresight_collect::UsageRow;
use wiresight_collect::firewall::program::DefaultAction;
use wiresight_collect::intel::Intel;
use wiresight_core::{ProcessEntry, Protocol, Snapshot, Socket};

use crate::prefs::{ProgramCol, TrendStyle, UsagePrefs};
use crate::views::firewall::access::Access;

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
    /// Connections it opened to others.
    out: usize,
    /// Connections others opened to it.
    inbound: usize,
    /// Ports it keeps open for others to connect to.
    open_ports: usize,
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
            out: 0,
            inbound: 0,
            open_ports: 0,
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
                    out: 0,
                    inbound: 0,
                    open_ports: 0,
                });
                index.insert(key, rows.len() - 1);
                rows.len() - 1
            }
        };
        let (out, inbound, open_ports) = directions(snapshot, &reaching);
        let row = &mut rows[at];
        row.pids.push(process.info.pid);
        row.down_now += traffic.down_per_sec;
        row.up_now += traffic.up_per_sec;
        row.sockets.extend(reaching);
        row.out += out;
        row.inbound += inbound;
        row.open_ports += open_ports;
    }
    rows
}

/// Of one process's sockets: connections it opened, connections opened
/// to it (on a port it listens on), and its open ports.
fn directions(snapshot: &Snapshot, sockets: &[usize]) -> (usize, usize, usize) {
    let listening: HashSet<u16> = sockets
        .iter()
        .filter_map(|&i| snapshot.sockets.get(i))
        .filter(|s| s.is_listener())
        .map(|s| s.local.port())
        .collect();
    let (mut out, mut inbound, mut open) = (0, 0, 0);
    for socket in sockets.iter().filter_map(|&i| snapshot.sockets.get(i)) {
        match socket.remote {
            None => open += 1,
            Some(_)
                if socket.protocol == Protocol::Tcp && listening.contains(&socket.local.port()) =>
            {
                inbound += 1
            }
            Some(_) => out += 1,
        }
    }
    (out, inbound, open)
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
    /// Give a program its own firewall default.
    SetAccess(PathBuf, DefaultAction),
    /// Open the firewall settings for a program.
    FirewallSettings(PathBuf),
}

/// Firewall status of each program, by path; empty when the firewall is
/// not running.
pub(crate) type AccessMap = std::collections::HashMap<PathBuf, Access>;

/// Width of a column of the program list.
fn width(col: ProgramCol) -> f32 {
    match col {
        ProgramCol::Access => 96.0,
        ProgramCol::Pattern => 90.0,
        ProgramCol::Trend => 120.0,
        ProgramCol::Now => 130.0,
        ProgramCol::Down | ProgramCol::Up | ProgramCol::Total => 84.0,
        ProgramCol::Out => 48.0,
        ProgramCol::In => 84.0,
    }
}

fn right_aligned(col: ProgramCol) -> bool {
    !matches!(
        col,
        ProgramCol::Access | ProgramCol::Pattern | ProgramCol::Trend
    )
}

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
    prefs: &UsagePrefs,
    access: &AccessMap,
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

    let cols = &prefs.columns;
    // Column headings.
    let (head, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 20.0), Sense::hover());
    let (name_rect, rects) = layout(head, cols);
    put(ui, name_rect, false, |ui| {
        heading(ui, "Program", "The program, and how many of it run")
    });
    for (&col, &rect) in cols.iter().zip(&rects) {
        put(ui, rect, right_aligned(col), |ui| {
            heading(ui, col.label(), col.describe())
        });
    }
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
        let (name_rect, rects) = layout(rect, cols);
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
        put(ui, name_rect, false, |ui| {
            widgets::program_icon(ui, Program::new(row.exe.as_deref(), &row.name));
            let name = if row.pids.len() > 1 {
                format!("{} ({})", row.name, row.pids.len())
            } else {
                row.name.clone()
            };
            ui.add(egui::Label::new(name).truncate().selectable(false));
        });
        for (&col, &cell) in cols.iter().zip(&rects) {
            put(ui, cell, right_aligned(col), |ui| {
                if let Some(a) = column_cell(ui, col, row, prefs, access, measuring) {
                    action = Some(a);
                }
            });
        }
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

/// One cell of a program's row. Returns a firewall change asked for.
fn column_cell(
    ui: &mut Ui,
    col: ProgramCol,
    row: &ProgramRow,
    prefs: &UsagePrefs,
    access: &AccessMap,
    measuring: bool,
) -> Option<ListAction> {
    let dash = |ui: &mut Ui| {
        ui.label(widgets::small("–"));
    };
    match col {
        ProgramCol::Access => return access_cell(ui, row, access),
        ProgramCol::Pattern => match row.usage {
            Some(u) => widgets::pattern_badge(ui, u.pattern),
            None => dash(ui),
        },
        ProgramCol::Trend => {
            if let Some(u) = row.usage {
                let size = Vec2::new(width(col) - 10.0, 20.0);
                match prefs.trend {
                    TrendStyle::Line => {
                        widgets::sparkline(ui, &u.series_down, &u.series_up, size);
                    }
                    TrendStyle::Candles => mini_candles(ui, &u.series_down, &u.series_up, size),
                }
            }
        }
        ProgramCol::Now => {
            if !measuring {
                dash(ui);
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
        }
        ProgramCol::Down | ProgramCol::Up | ProgramCol::Total => match row.usage {
            Some(u) => {
                let (bytes, color) = match col {
                    ProgramCol::Down => (u.total_down, theme::incoming()),
                    ProgramCol::Up => (u.total_up, theme::outgoing()),
                    _ => (u.total(), theme::text()),
                };
                ui.label(widgets::bytes_text(bytes).color(color));
            }
            None => dash(ui),
        },
        ProgramCol::Out => {
            ui.label(count_text(row.out))
                .on_hover_text(format!("{} connections opened by this program", row.out));
        }
        ProgramCol::In => {
            let text = if row.open_ports > 0 {
                format!("{} · {} open", row.inbound, row.open_ports)
            } else {
                row.inbound.to_string()
            };
            let color = if row.inbound > 0 {
                theme::warning()
            } else if row.open_ports > 0 {
                theme::muted()
            } else {
                theme::faint()
            };
            ui.label(RichText::new(text).color(color))
                .on_hover_text(format!(
                    "{} connections opened to this program by others; {} ports open for others \
                 to connect to",
                    row.inbound, row.open_ports
                ));
        }
    }
    None
}

fn count_text(n: usize) -> RichText {
    if n == 0 {
        RichText::new("0").color(theme::faint())
    } else {
        RichText::new(n.to_string())
    }
}

/// Allowed or Blocked, as a button with a menu to change it.
fn access_cell(ui: &mut Ui, row: &ProgramRow, access: &AccessMap) -> Option<ListAction> {
    let Some(exe) = &row.exe else {
        ui.label(widgets::small("–"))
            .on_hover_text("Rules need the program's file, which is not known");
        return None;
    };
    let Some(state) = access.get(exe) else {
        ui.label(widgets::small("–"))
            .on_hover_text("The firewall runs when Wiresight runs as administrator");
        return None;
    };
    let color = match state.label() {
        "Allowed" => theme::ok(),
        "Blocked" => theme::alert(),
        _ => theme::warning(),
    };
    let mut action = None;
    let button = egui::Button::new(RichText::new(state.label()).color(color).size(12.5))
        .fill(color.gamma_multiply(0.12))
        .stroke(egui::Stroke::new(1.0, color.gamma_multiply(0.5)))
        .corner_radius(egui::CornerRadius::same(10));
    let response = ui.add(button).on_hover_text(match state.default {
        DefaultAction::Mode => "Follows the firewall mode. Click to change.",
        DefaultAction::Allow => "Has its own Allow setting. Click to change.",
        DefaultAction::Block => "Has its own Block setting. Click to change.",
        DefaultAction::Ask => "You are asked when it connects. Click to change.",
    });
    egui::Popup::menu(&response).show(|ui| {
        ui.set_min_width(220.0);
        for (default, text) in [
            (DefaultAction::Allow, "Allow"),
            (DefaultAction::Block, "Block, in and out"),
            (DefaultAction::Ask, "Ask me when it connects"),
            (DefaultAction::Mode, "Follow the firewall mode"),
        ] {
            if ui
                .add(egui::Button::selectable(state.default == default, text))
                .clicked()
            {
                action = Some(ListAction::SetAccess(exe.clone(), default));
                ui.close();
            }
        }
        ui.separator();
        if ui.button("More firewall settings…").clicked() {
            action = Some(ListAction::FirewallSettings(exe.clone()));
            ui.close();
        }
    });
    action
}

/// Use over the span as small candles: each covers a stretch of buckets,
/// from its slowest to its fastest moment, the body from first to last.
fn mini_candles(ui: &mut Ui, down: &[f32], up: &[f32], size: Vec2) {
    const CANDLES: usize = 12;
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let total: Vec<f32> = down
        .iter()
        .zip(up.iter().chain(std::iter::repeat(&0.0)))
        .map(|(d, u)| d + u)
        .collect();
    if total.is_empty() {
        return;
    }
    let max = total
        .iter()
        .copied()
        .fold(0.0_f32, f32::max)
        .max(f32::MIN_POSITIVE);
    let per = total.len().div_ceil(CANDLES).max(1);
    let groups: Vec<&[f32]> = total.chunks(per).collect();
    let slot = rect.width() / groups.len() as f32;
    let y = |v: f32| rect.bottom() - 1.0 - (v / max) * (rect.height() - 2.0);
    let painter = ui.painter();
    for (i, g) in groups.iter().enumerate() {
        let (first, last) = (g[0], g[g.len() - 1]);
        let low = g.iter().copied().fold(f32::MAX, f32::min);
        let high = g.iter().copied().fold(0.0_f32, f32::max);
        let x = rect.left() + slot * (i as f32 + 0.5);
        let color = if last >= first {
            theme::incoming()
        } else {
            theme::outgoing()
        };
        painter.line_segment(
            [egui::pos2(x, y(high)), egui::pos2(x, y(low))],
            egui::Stroke::new(1.0, color),
        );
        let (top, bottom) = (y(first.max(last)), y(first.min(last)));
        let body = egui::Rect::from_min_max(
            egui::pos2(x - (slot * 0.32).max(1.0), top),
            egui::pos2(x + (slot * 0.32).max(1.0), bottom.max(top + 1.5)),
        );
        painter.rect_filled(body, egui::CornerRadius::same(1), color);
    }
}

/// Room for the open or closed marker before the name.
const ARROW: f32 = 18.0;
/// Space between columns.
const GAP: f32 = 12.0;

/// The name's area and each shown column's area in a row. The name takes
/// what the columns leave.
fn layout(row: egui::Rect, cols: &[ProgramCol]) -> (egui::Rect, Vec<egui::Rect>) {
    let fixed: f32 = cols.iter().map(|&c| width(c) + GAP).sum();
    let name = (row.width() - fixed - ARROW - 8.0).max(120.0);
    let span = |x: f32, w: f32| {
        egui::Rect::from_min_max(egui::pos2(x, row.top()), egui::pos2(x + w, row.bottom()))
    };
    let mut x = row.left() + ARROW;
    let name_rect = span(x, name);
    x += name + GAP;
    let rects = cols
        .iter()
        .map(|&c| {
            let r = span(x, width(c));
            x += width(c) + GAP;
            r
        })
        .collect();
    (name_rect, rects)
}

fn heading(ui: &mut Ui, text: &str, tip: &str) {
    ui.label(widgets::small(text).color(theme::muted()))
        .on_hover_text(tip);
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
            if self.usage_page.tab == UsageTab::Programs {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.menu_button("Customize", |ui| {
                        ui.set_min_width(250.0);
                        customize(ui, &mut self.prefs.usage);
                    });
                });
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
            ListAction::SetAccess(program, default) => self.set_program_default(&program, default),
            ListAction::FirewallSettings(program) => {
                self.firewall_request(crate::views::firewall::Request::ProgramSettings(program))
            }
        }
    }
}

/// The Usage page's Customize menu: which parts and columns show.
fn customize(ui: &mut Ui, prefs: &mut UsagePrefs) {
    ui.label(widgets::small("Show").color(theme::muted()));
    ui.checkbox(
        &mut prefs.stats,
        "Figures: downloaded, uploaded, biggest and steady users",
    );
    ui.checkbox(&mut prefs.chart, "Usage chart");
    ui.checkbox(&mut prefs.more, "Who this PC talks to now, and adapters");
    ui.separator();
    ui.label(widgets::small("Program list columns").color(theme::muted()));
    for col in ProgramCol::ALL {
        let mut on = prefs.columns.contains(&col);
        if ui
            .checkbox(&mut on, col.label())
            .on_hover_text(col.describe())
            .changed()
        {
            if on {
                prefs.columns.push(col);
                // Keep the columns in their usual order.
                prefs
                    .columns
                    .sort_by_key(|c| ProgramCol::ALL.iter().position(|a| a == c));
            } else {
                prefs.columns.retain(|c| *c != col);
            }
        }
    }
    ui.separator();
    ui.label(widgets::small("\"Over time\" column").color(theme::muted()));
    ui.horizontal(|ui| {
        ui.selectable_value(&mut prefs.trend, TrendStyle::Line, "Line");
        ui.selectable_value(&mut prefs.trend, TrendStyle::Candles, "Candles");
    });
    ui.separator();
    if ui.button("Reset to the defaults").clicked() {
        *prefs = UsagePrefs::default();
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
