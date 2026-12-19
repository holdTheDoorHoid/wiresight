//! Traffic: which programs use the connection right now and over time,
//! steady hogs versus short bursts, who they talk to, and per adapter.

use std::cmp::Ordering;

use eframe::egui::{self, Align, Layout, RichText, Sense, Ui, Vec2};
use egui_extras::{Column, TableBuilder};
use wiresight_collect::UsageRow;
use wiresight_core::{AddrScope, Snapshot};

use crate::app::App;
use crate::columns::{TableColumn, UsageCol};
use crate::format;
use crate::prefs::UsageWindow;
use crate::theme::{self, FAINT, MUTED};
use crate::views::remote;
use crate::views::table::{self, ROW_HEIGHT, directed, text_cmp};
use crate::widgets::{self, card};

/// Most rows the usage table shows.
const USAGE_ROWS: usize = 200;
/// Most rows the remote host table shows.
const HOST_ROWS: usize = 60;

/// A program's traffic right now.
pub(crate) struct NowRow {
    pub name: String,
    /// A process of this program, to open its details.
    pub pid: u32,
    pub down: f64,
    pub up: f64,
    pub processes: usize,
}

/// Programs moving data right now, busiest first. With `group`, processes
/// sharing a name are combined.
pub(crate) fn top_now(snapshot: &Snapshot, group: bool) -> Vec<NowRow> {
    let mut rows: Vec<NowRow> = Vec::new();
    for process in &snapshot.processes {
        let Some(traffic) = process.traffic else {
            continue;
        };
        if traffic.rate() < 1.0 {
            continue;
        }
        let existing = group
            .then(|| rows.iter_mut().find(|r| r.name == process.info.name))
            .flatten();
        match existing {
            Some(row) => {
                row.down += traffic.down_per_sec;
                row.up += traffic.up_per_sec;
                row.processes += 1;
            }
            None => rows.push(NowRow {
                name: process.info.name.clone(),
                pid: process.info.pid,
                down: traffic.down_per_sec,
                up: traffic.up_per_sec,
                processes: 1,
            }),
        }
    }
    rows.sort_by(|a, b| (b.down + b.up).total_cmp(&(a.down + a.up)));
    rows
}

/// List of programs by current rate, with split bars. Returns a process
/// the user clicked.
pub(crate) fn now_list(ui: &mut Ui, rows: &[NowRow], limit: usize) -> Option<u32> {
    let mut clicked = None;
    if rows.is_empty() {
        ui.add_space(6.0);
        ui.label(widgets::muted("No program is moving data right now."));
        return None;
    }
    let most = rows
        .first()
        .map_or(1.0, |r| r.down + r.up)
        .max(f64::MIN_POSITIVE);
    for row in rows.iter().take(limit) {
        let response = ui
            .vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                ui.horizontal(|ui| {
                    let name = if row.processes > 1 {
                        format!("{} ({})", row.name, row.processes)
                    } else {
                        row.name.clone()
                    };
                    ui.add(egui::Label::new(name).truncate().selectable(false));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("↑ {}", format::rate(row.up)))
                                .color(theme::UP)
                                .size(12.0),
                        );
                        ui.label(
                            RichText::new(format!("↓ {}", format::rate(row.down)))
                                .color(theme::DOWN)
                                .size(12.0),
                        );
                    });
                });
                widgets::split_bar(ui, ((row.down + row.up) / most) as f32, row.down, row.up);
            })
            .response
            .interact(Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        if response.clicked() {
            clicked = Some(row.pid);
        }
        ui.add_space(3.0);
    }
    clicked
}

/// List of programs by use over a window, with pattern and trend.
pub(crate) fn over_time_list(ui: &mut Ui, rows: &[UsageRow], limit: usize) -> Option<String> {
    let mut clicked = None;
    let active: Vec<&UsageRow> = rows.iter().filter(|r| r.total() > 0).collect();
    if active.is_empty() {
        ui.add_space(6.0);
        ui.label(widgets::muted("No traffic recorded in this window yet."));
        return None;
    }
    for row in active.into_iter().take(limit) {
        let response = ui
            .horizontal(|ui| {
                ui.add_sized(
                    Vec2::new(ui.available_width() * 0.34, 20.0),
                    egui::Label::new(row.name.as_str())
                        .truncate()
                        .selectable(false),
                );
                widgets::sparkline(ui, &row.series_down, &row.series_up, Vec2::new(90.0, 20.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format::bytes(row.total()))
                            .color(MUTED)
                            .size(12.5),
                    );
                    widgets::pattern_badge(ui, row.pattern);
                });
            })
            .response
            .interact(Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        if response.clicked() {
            clicked = Some(row.key.clone());
        }
    }
    clicked
}

fn compare(a: &UsageRow, b: &UsageRow, col: UsageCol) -> Ordering {
    match col {
        UsageCol::Program => text_cmp(&a.name, &b.name),
        UsageCol::Pattern => a.pattern.cmp_rank().cmp(&b.pattern.cmp_rank()),
        UsageCol::Trend | UsageCol::Total => a.total().cmp(&b.total()),
        UsageCol::Down => a.total_down.cmp(&b.total_down),
        UsageCol::Up => a.total_up.cmp(&b.total_up),
        UsageCol::Share => a.share.total_cmp(&b.share),
        UsageCol::Average => a.average.total_cmp(&b.average),
        UsageCol::Peak => a.peak.total_cmp(&b.peak),
        UsageCol::Active => a.active_share.total_cmp(&b.active_share),
    }
}

/// Ranks patterns from the heaviest kind of use to the lightest.
trait PatternRank {
    fn cmp_rank(self) -> u8;
}

impl PatternRank for wiresight_collect::Pattern {
    fn cmp_rank(self) -> u8 {
        match self {
            wiresight_collect::Pattern::Quiet => 0,
            wiresight_collect::Pattern::Spiky => 1,
            wiresight_collect::Pattern::Intermittent => 2,
            wiresight_collect::Pattern::Sustained => 3,
        }
    }
}

pub(crate) fn window_picker(ui: &mut Ui, window: &mut UsageWindow) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        for w in UsageWindow::ALL {
            ui.selectable_value(window, w, w.label());
        }
    });
}

impl App {
    /// Open the details of a running process of the program with this
    /// usage key, if one is running.
    pub(crate) fn show_program(&mut self, key: &str) {
        let pid = self.snapshot.processes.iter().find_map(|p| {
            let k = match &p.info.exe {
                Some(exe) => exe.to_string_lossy().to_lowercase(),
                None => format!("name:{}", p.info.name.to_lowercase()),
            };
            (k == key).then_some(p.info.pid)
        });
        match pid {
            Some(pid) => self.show_process(pid),
            None => self.notify("That program is not running now"),
        }
    }

    pub(crate) fn traffic(&mut self, ui: &mut Ui) {
        let snapshot = self.snapshot.clone();
        let measuring = snapshot.traffic_source.is_measuring();
        let window = self.prefs.traffic_window;
        let usage = self.usage(window);
        let needle = self.search.trim().to_lowercase();
        self.header(
            ui,
            "Traffic",
            "Which programs use your connection, now and over time",
            true,
        );

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width(ui.available_width() - 12.0);
                if let wiresight_core::TrafficSource::Unavailable { reason } =
                    &snapshot.traffic_source
                    && widgets::traffic_unavailable(ui, reason)
                {
                    self.restart_as_admin(&ui.ctx().clone());
                }
                if let Some(e) = &self.restart_error {
                    ui.label(
                        RichText::new(format!("Could not restart: {e}")).color(theme::WARNING),
                    );
                }
                if !measuring {
                    ui.add_space(8.0);
                }

                // Headline numbers for the window.
                let down: u64 = usage.iter().map(|r| r.total_down).sum();
                let up: u64 = usage.iter().map(|r| r.total_up).sum();
                let busiest = usage.iter().find(|r| r.total() > 0);
                let sustained = usage
                    .iter()
                    .filter(|r| r.pattern == wiresight_collect::Pattern::Sustained)
                    .count();
                ui.columns(4, |columns| {
                    widgets::stat(
                        &mut columns[0],
                        "Downloaded",
                        &format::bytes(down),
                        window.phrase(),
                        theme::DOWN,
                    );
                    widgets::stat(
                        &mut columns[1],
                        "Uploaded",
                        &format::bytes(up),
                        window.phrase(),
                        theme::UP,
                    );
                    widgets::stat(
                        &mut columns[2],
                        "Biggest user",
                        busiest.map_or("–", |b| b.name.as_str()),
                        &busiest.map_or(String::new(), |b| {
                            format!("{:.0}% of the traffic", b.share * 100.0)
                        }),
                        theme::TEXT,
                    );
                    widgets::stat(
                        &mut columns[3],
                        "Steady users",
                        &sustained.to_string(),
                        "busy most of the window",
                        if sustained > 0 {
                            theme::WARNING
                        } else {
                            theme::TEXT
                        },
                    );
                });
                ui.add_space(8.0);

                let mut open = None;
                ui.columns(2, |columns| {
                    card(&mut columns[0], |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(widgets::strong("Using the connection now").size(16.0));
                        ui.label(widgets::small("Per program, this moment"));
                        ui.add_space(4.0);
                        if let Some(pid) = now_list(ui, &top_now(&snapshot, true), 8) {
                            open = Some(pid);
                        }
                    });
                    card(&mut columns[1], |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(widgets::strong("How to read the patterns").size(16.0));
                        ui.add_space(4.0);
                        for pattern in [
                            wiresight_collect::Pattern::Sustained,
                            wiresight_collect::Pattern::Intermittent,
                            wiresight_collect::Pattern::Spiky,
                            wiresight_collect::Pattern::Quiet,
                        ] {
                            ui.horizontal_top(|ui| {
                                ui.allocate_ui_with_layout(
                                    Vec2::new(96.0, 18.0),
                                    Layout::left_to_right(Align::Min),
                                    |ui| {
                                        ui.set_min_width(96.0);
                                        ui.label(
                                            RichText::new(pattern.label())
                                                .color(widgets::pattern_color(pattern))
                                                .family(theme::semibold()),
                                        );
                                    },
                                );
                                ui.add(egui::Label::new(widgets::small(pattern.explain())).wrap());
                            });
                        }
                    });
                });
                if let Some(pid) = open {
                    self.show_process(pid);
                }
                ui.add_space(8.0);

                self.usage_table(ui, &usage, &needle, measuring);
                ui.add_space(8.0);
                self.remote_hosts(ui, &snapshot, &needle);
                ui.add_space(8.0);
                adapters(ui, &snapshot);
            });
    }

    fn usage_table(&mut self, ui: &mut Ui, usage: &[UsageRow], needle: &str, measuring: bool) {
        let mut window = self.prefs.traffic_window;
        let mut sort = self.prefs.usage_sort;
        let has_icons = self.has_icons;
        let mut open = None;
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(widgets::strong("Usage over time").size(16.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .button("Copy as CSV")
                        .on_hover_text("Copy this table, for a spreadsheet")
                        .clicked()
                    {
                        let text = table::csv(
                            UsageCol::ALL,
                            usage.iter().map(|r| {
                                vec![
                                    r.name.clone(),
                                    r.pattern.label().to_owned(),
                                    String::new(),
                                    r.total_down.to_string(),
                                    r.total_up.to_string(),
                                    r.total().to_string(),
                                    format!("{:.1}", r.share * 100.0),
                                    format!("{:.0}", r.average),
                                    format!("{:.0}", r.peak),
                                    format!("{:.0}", r.active_share * 100.0),
                                ]
                            }),
                        );
                        ui.ctx().copy_text(text);
                    }
                });
            });
            window_picker(ui, &mut window);
            ui.label(widgets::small(format!(
                "Every program that used the network in {}, combining its processes. \
                 Byte counts in the copied table are exact.",
                window.phrase()
            )));
            ui.add_space(6.0);
            if !measuring && usage.is_empty() {
                ui.label(widgets::muted(
                    "Nothing recorded yet. History starts once traffic is being measured.",
                ));
                return;
            }
            let mut rows: Vec<&UsageRow> = usage
                .iter()
                .filter(|r| r.total() > 0)
                .filter(|r| needle.is_empty() || r.name.to_lowercase().contains(needle))
                .collect();
            rows.sort_by(|a, b| {
                directed(compare(a, b, sort.0), sort.1).then_with(|| text_cmp(&a.name, &b.name))
            });
            let shown = rows.len().min(USAGE_ROWS);
            let table = TableBuilder::new(ui)
                .id_salt("usage")
                .vscroll(false)
                .sense(Sense::click())
                .cell_layout(Layout::left_to_right(Align::Center));
            table::columns(table, UsageCol::ALL)
                .header(30.0, |mut header| {
                    for &col in UsageCol::ALL {
                        header.col(|ui| widgets::sort_header(ui, col, &mut sort, has_icons));
                    }
                })
                .body(|body| {
                    body.rows(ROW_HEIGHT, shown, |mut row| {
                        let r = rows[row.index()];
                        for &col in UsageCol::ALL {
                            row.col(|ui| match col {
                                UsageCol::Program => {
                                    let label = ui.add(
                                        egui::Label::new(r.name.as_str())
                                            .selectable(false)
                                            .truncate(),
                                    );
                                    if let Some(exe) = &r.exe {
                                        label.on_hover_text(exe.display().to_string());
                                    }
                                }
                                UsageCol::Pattern => widgets::pattern_badge(ui, r.pattern),
                                UsageCol::Trend => {
                                    let size = Vec2::new(ui.available_width().min(170.0), 20.0);
                                    widgets::sparkline(ui, &r.series_down, &r.series_up, size);
                                }
                                UsageCol::Down => table::cell(
                                    ui,
                                    col,
                                    widgets::bytes_text(r.total_down).color(theme::DOWN),
                                ),
                                UsageCol::Up => table::cell(
                                    ui,
                                    col,
                                    widgets::bytes_text(r.total_up).color(theme::UP),
                                ),
                                UsageCol::Total => {
                                    table::cell(ui, col, widgets::bytes_text(r.total()))
                                }
                                UsageCol::Share => table::cell(
                                    ui,
                                    col,
                                    RichText::new(format!("{:.1}%", r.share * 100.0)).color(MUTED),
                                ),
                                UsageCol::Average => {
                                    table::cell(ui, col, widgets::rate_text(r.average))
                                }
                                UsageCol::Peak => table::cell(ui, col, widgets::rate_text(r.peak)),
                                UsageCol::Active => table::cell(
                                    ui,
                                    col,
                                    RichText::new(format!("{:.0}%", r.active_share * 100.0))
                                        .color(MUTED),
                                ),
                            });
                        }
                        if row.response().clicked() {
                            open = Some(r.key.clone());
                        }
                    });
                });
            if rows.len() > shown {
                ui.label(widgets::small(format!(
                    "Showing the first {shown} of {} programs.",
                    rows.len()
                )));
            }
        });
        self.prefs.traffic_window = window;
        self.prefs.usage_sort = sort;
        if let Some(key) = open {
            self.show_program(&key);
        }
    }

    fn remote_hosts(&mut self, ui: &mut Ui, snapshot: &Snapshot, needle: &str) {
        let mut open = None;
        let mut about = None;
        let intel = self.remote_page.intel.clone();
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(widgets::strong("Who this PC talks to").size(16.0));
            ui.label(widgets::small(
                "Remote addresses with open connections or traffic in the last 10 minutes.",
            ));
            ui.add_space(6.0);
            let hosts: Vec<_> = snapshot
                .remote_hosts
                .iter()
                .map(|h| (h, remote::brief(&intel, h.ip)))
                .filter(|(h, brief)| {
                    needle.is_empty()
                        || h.ip.to_string().contains(needle)
                        || brief.country.to_lowercase().contains(needle)
                        || brief.org.to_lowercase().contains(needle)
                        || h.host
                            .as_deref()
                            .is_some_and(|n| n.to_lowercase().contains(needle))
                        || h.programs.iter().any(|p| p.to_lowercase().contains(needle))
                })
                .take(HOST_ROWS)
                .collect();
            if hosts.is_empty() {
                ui.label(widgets::muted("No connections to other devices."));
                return;
            }
            TableBuilder::new(ui)
                .id_salt("remote-hosts")
                .vscroll(false)
                .cell_layout(Layout::left_to_right(Align::Center))
                .column(
                    Column::initial(170.0)
                        .at_least(80.0)
                        .resizable(true)
                        .clip(true),
                )
                .column(
                    Column::initial(130.0)
                        .at_least(80.0)
                        .resizable(true)
                        .clip(true),
                )
                .column(Column::exact(96.0))
                .column(
                    Column::initial(100.0)
                        .at_least(60.0)
                        .resizable(true)
                        .clip(true),
                )
                .column(
                    Column::initial(150.0)
                        .at_least(60.0)
                        .resizable(true)
                        .clip(true),
                )
                .column(
                    Column::initial(140.0)
                        .at_least(80.0)
                        .resizable(true)
                        .clip(true),
                )
                .column(Column::exact(52.0))
                .column(Column::exact(84.0))
                .column(Column::exact(84.0))
                .column(Column::remainder().at_least(80.0))
                .header(28.0, |mut header| {
                    for label in [
                        "Host name",
                        "Address",
                        "Reach",
                        "Country",
                        "ISP / organisation",
                        "Programs",
                        "Conns",
                        "Down",
                        "Up",
                        "Total",
                    ] {
                        header.col(|ui| {
                            ui.label(
                                RichText::new(label)
                                    .size(12.0)
                                    .family(theme::semibold())
                                    .color(MUTED),
                            );
                        });
                    }
                })
                .body(|body| {
                    body.rows(ROW_HEIGHT, hosts.len(), |mut row| {
                        let (h, brief) = &hosts[row.index()];
                        row.col(|ui| {
                            ui.add(
                                egui::Label::new(match &h.host {
                                    Some(name) => RichText::new(name.as_str()),
                                    None => RichText::new("–").color(FAINT),
                                })
                                .truncate(),
                            );
                        });
                        let address_tip = |ui: &mut Ui| {
                            ui.label(remote::hover_text(&intel, h.ip));
                        };
                        row.col(|ui| {
                            let response = ui
                                .add(
                                    egui::Label::new(RichText::new(h.ip.to_string()).monospace())
                                        .truncate()
                                        .sense(Sense::click()),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_ui(address_tip);
                            if response.clicked() {
                                about = Some(h.ip);
                            }
                        });
                        row.col(|ui| {
                            let (text, color) = match h.scope {
                                AddrScope::Public => ("Internet", theme::ACCENT),
                                AddrScope::Local => ("Local network", theme::DOWN),
                                _ => ("This PC", FAINT),
                            };
                            ui.label(RichText::new(text).color(color));
                        });
                        for text in [&brief.country, &brief.org] {
                            row.col(|ui| {
                                let label = if text.is_empty() {
                                    RichText::new("–").color(FAINT)
                                } else {
                                    RichText::new(text.as_str())
                                };
                                let response = ui
                                    .add(egui::Label::new(label).truncate().sense(Sense::click()))
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_ui(address_tip);
                                if response.clicked() {
                                    about = Some(h.ip);
                                }
                            });
                        }
                        row.col(|ui| {
                            let text = h.programs.join(", ");
                            let response = ui.add(
                                egui::Label::new(RichText::new(text).color(MUTED))
                                    .truncate()
                                    .sense(Sense::click()),
                            );
                            if response.clicked()
                                && let Some(name) = h.programs.first()
                            {
                                open = snapshot
                                    .processes
                                    .iter()
                                    .find(|p| &p.info.name == name)
                                    .map(|p| p.info.pid);
                            }
                        });
                        row.col(|ui| {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(if h.connections == 0 {
                                    RichText::new("–").color(FAINT)
                                } else {
                                    RichText::new(h.connections.to_string())
                                });
                            });
                        });
                        let t = h.traffic;
                        for text in [
                            t.map(|t| widgets::rate_text(t.down_per_sec).color(theme::DOWN)),
                            t.map(|t| widgets::rate_text(t.up_per_sec).color(theme::UP)),
                            t.map(|t| widgets::bytes_text(t.total())),
                        ] {
                            row.col(|ui| {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        text.unwrap_or_else(|| RichText::new("–").color(FAINT)),
                                    );
                                });
                            });
                        }
                    });
                });
            if hosts
                .iter()
                .any(|(_, b)| !b.country.is_empty() || b.asn.is_some())
            {
                remote::attribution(ui);
            }
        });
        if let Some(pid) = open {
            self.show_process(pid);
        }
        if let Some(ip) = about {
            self.show_address(ip);
        }
    }
}

pub(crate) fn adapters(ui: &mut Ui, snapshot: &Snapshot) {
    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(widgets::strong("Network adapters").size(16.0));
        ui.label(widgets::small(
            "Totals since Windows started. Adapters marked “not counted” would count the same \
             bytes twice and are left out of the overall rate.",
        ));
        ui.add_space(6.0);
        egui::Grid::new("adapters")
            .num_columns(5)
            .spacing([18.0, 6.0])
            .striped(false)
            .show(ui, |ui| {
                for heading in ["Adapter", "Now", "Received", "Sent", "Addresses"] {
                    ui.label(
                        RichText::new(heading)
                            .size(12.0)
                            .family(theme::semibold())
                            .color(MUTED),
                    );
                }
                ui.end_row();
                for adapter in snapshot
                    .adapters
                    .iter()
                    .filter(|a| a.total_down + a.total_up > 0 || !a.addresses.is_empty())
                {
                    let name = if adapter.counted {
                        RichText::new(adapter.name.as_str())
                    } else {
                        RichText::new(format!("{} (not counted)", adapter.name)).color(FAINT)
                    };
                    ui.label(name).on_hover_text(format!("MAC {}", adapter.mac));
                    ui.label(format!(
                        "↓ {}  ↑ {}",
                        format::rate(adapter.down_per_sec),
                        format::rate(adapter.up_per_sec)
                    ));
                    ui.label(format::bytes(adapter.total_down));
                    ui.label(format::bytes(adapter.total_up));
                    let addresses = adapter
                        .addresses
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    ui.add(
                        egui::Label::new(RichText::new(addresses).color(MUTED).size(12.0))
                            .truncate(),
                    );
                    ui.end_row();
                }
            });
    });
}
