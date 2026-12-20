//! Traffic: which programs use the connection right now and over time,
//! steady hogs versus short bursts, who they talk to, and per adapter.

use std::cmp::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Layout, RichText, Sense, Ui, Vec2};
use egui_extras::{Column, TableBuilder};
use wiresight_collect::reports::{Period, PeriodKind};
use wiresight_collect::{Breakdown, BreakdownRow, ReachFilter, UsageChart, UsageRow};
use wiresight_core::{AddrScope, Snapshot};

use crate::app::App;
use crate::charts;
use crate::columns::{TableColumn, UsageCol};
use crate::format;
use crate::prefs::{ChartStyle, UsageWindow};
use crate::theme;
use crate::views::remote;
use crate::views::table::{self, ROW_HEIGHT, directed, text_cmp};
use crate::widgets::{self, Program, card};

/// Most rows the usage table shows.
const USAGE_ROWS: usize = 200;
/// Most rows the remote host table shows.
const HOST_ROWS: usize = 60;
/// How often usage for a chosen range or breakdown is recalculated.
const RANGE_EVERY: Duration = Duration::from_secs(5);

/// The time a usage figure covers: one of the recent windows, or a
/// calendar day, week or month.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Span {
    Window(UsageWindow),
    Period(Period),
    /// A stretch picked on the usage chart, Unix seconds.
    Picked(u64, u64),
}

/// Rows worked out for a key, and when.
type Cached<K, R> = (K, Instant, Arc<Vec<R>>);

/// The parts of the Usage page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum UsageTab {
    /// One chart and one list of programs, each opening to its
    /// connections.
    #[default]
    Programs,
    /// Every connection: live, kept history, and the map.
    Connections,
    /// Every running process, and the PC's processor and memory.
    Processes,
}

impl UsageTab {
    pub const ALL: [UsageTab; 3] = [
        UsageTab::Programs,
        UsageTab::Connections,
        UsageTab::Processes,
    ];

    pub fn label(self) -> &'static str {
        match self {
            UsageTab::Programs => "Programs",
            UsageTab::Connections => "All connections",
            UsageTab::Processes => "All processes",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            UsageTab::Programs => {
                "Which programs use the network over time. Click one to see who it talks to."
            }
            UsageTab::Connections => "Every connection, one per row, with a kept history and map",
            UsageTab::Processes => "Every running process, and processor and memory use",
        }
    }

    /// The part shown by a screenshot tour step.
    pub fn for_tour(name: &str) -> UsageTab {
        match name {
            "connections" | "connections-map" => UsageTab::Connections,
            "processes" | "processes-system" => UsageTab::Processes,
            _ => UsageTab::Programs,
        }
    }
}

/// State of the Usage page.
#[derive(Debug, Default)]
pub(crate) struct UsagePage {
    pub tab: UsageTab,
    /// Programs opened in the list to show their connections, by usage
    /// key.
    pub open: std::collections::HashSet<String>,
    pub list_sort: crate::views::usage::ListSort,
    /// Scroll the program list into view once; set by the screenshot tour.
    pub scroll_to_list: bool,
    pub breakdown: Breakdown,
    pub reach: ReachFilter,
    /// A calendar day, week or month instead of a recent window.
    pub period: Option<Period>,
    sort: Option<(BreakCol, bool)>,
    /// Chart style picked on the page this session; until then the
    /// default from Settings.
    pub chart_style: Option<ChartStyle>,
    /// A stretch clicked on the chart; the table lists only it.
    pub picked: Option<(u64, u64)>,
    chart: Option<(Span, ReachFilter, Instant, Arc<UsageChart>)>,
    rows: Option<Cached<(Span, ReachFilter), UsageRow>>,
    groups: Option<Cached<(Span, ReachFilter, Breakdown), BreakdownRow>>,
}

/// Columns of the host, country, service and publisher tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BreakCol {
    Name,
    Detail,
    Count,
    Programs,
    Down,
    Up,
    Total,
    Share,
}

impl TableColumn for BreakCol {
    const ALL: &'static [BreakCol] = &[
        BreakCol::Name,
        BreakCol::Detail,
        BreakCol::Count,
        BreakCol::Programs,
        BreakCol::Down,
        BreakCol::Up,
        BreakCol::Total,
        BreakCol::Share,
    ];

    fn label(self) -> &'static str {
        match self {
            BreakCol::Name => "Name",
            BreakCol::Detail => "Details",
            BreakCol::Count => "Count",
            BreakCol::Programs => "Programs",
            BreakCol::Down => "Downloaded",
            BreakCol::Up => "Uploaded",
            BreakCol::Total => "Total",
            BreakCol::Share => "Share",
        }
    }

    fn describe(self) -> &'static str {
        match self {
            BreakCol::Name => "Host name, country, service or publisher",
            BreakCol::Detail => "Addresses, port, or the programs signed",
            BreakCol::Count => "Different remote addresses; for publishers, programs",
            BreakCol::Programs => "Programs that moved this data",
            BreakCol::Down => "Downloaded in the period",
            BreakCol::Up => "Uploaded in the period",
            BreakCol::Total => "Downloaded plus uploaded in the period",
            BreakCol::Share => "Share of all traffic in this table",
        }
    }

    fn width(self) -> f32 {
        match self {
            BreakCol::Name => 200.0,
            BreakCol::Detail => 200.0,
            BreakCol::Count => 60.0,
            BreakCol::Programs => 180.0,
            BreakCol::Share => 64.0,
            _ => 90.0,
        }
    }

    fn numeric(self) -> bool {
        !matches!(self, BreakCol::Name | BreakCol::Detail | BreakCol::Programs)
    }
}

fn break_compare(a: &BreakdownRow, b: &BreakdownRow, col: BreakCol) -> Ordering {
    match col {
        BreakCol::Name => text_cmp(&a.label, &b.label),
        BreakCol::Detail => text_cmp(&a.detail, &b.detail),
        BreakCol::Count => a.count.cmp(&b.count),
        BreakCol::Programs => text_cmp(&a.programs.join(", "), &b.programs.join(", ")),
        BreakCol::Down => a.total_down.cmp(&b.total_down),
        BreakCol::Up => a.total_up.cmp(&b.total_up),
        BreakCol::Total => a.total().cmp(&b.total()),
        BreakCol::Share => a.share.total_cmp(&b.share),
    }
}

/// The start and end of a span at `now`.
fn bounds(span: Span, now: u64) -> (u64, u64) {
    match span {
        Span::Window(w) => (now.saturating_sub(w.seconds()), now),
        Span::Period(p) => (p.start, p.end),
        Span::Picked(start, end) => (start, end),
    }
}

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
                    widgets::program_icon(ui, row.name.as_str());
                    ui.add(egui::Label::new(name).truncate().selectable(false));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("↑ {}", format::rate(row.up)))
                                .color(theme::outgoing())
                                .size(12.0),
                        );
                        ui.label(
                            RichText::new(format!("↓ {}", format::rate(row.down)))
                                .color(theme::incoming())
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
                widgets::program_icon(ui, Program::new(row.exe.as_deref(), &row.name));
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
                            .color(theme::muted())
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

impl App {
    /// The span shown: a stretch picked on the chart, or else the
    /// chart's own span.
    fn usage_span(&self) -> Span {
        match self.usage_page.picked {
            Some((start, end)) => Span::Picked(start, end),
            None => self.chart_span(),
        }
    }

    /// The span of the usage chart: a recent window or a calendar period.
    fn chart_span(&self) -> Span {
        match self.usage_page.period {
            Some(p) => Span::Period(p),
            None => Span::Window(self.prefs.traffic_window),
        }
    }

    /// Words for the span shown, such as "the last hour" or "this week".
    fn usage_phrase(&self) -> String {
        let mut phrase = match self.usage_span() {
            Span::Window(w) => w.phrase().to_owned(),
            Span::Period(p) => p.phrase(App::wall_clock()),
            Span::Picked(start, end) => {
                let tz = wiresight_collect::quality::time::offset_at(start);
                charts::range_text(start, end, tz)
            }
        };
        match self.usage_page.reach {
            ReachFilter::Both => {}
            ReachFilter::Internet => phrase.push_str(", internet only"),
            ReachFilter::Local => phrase.push_str(", local network only"),
        }
        phrase
    }

    /// Programs' use for the span and reach chosen on the Traffic page.
    fn usage_rows(&mut self) -> Arc<Vec<UsageRow>> {
        let span = self.usage_span();
        let reach = self.usage_page.reach;
        if let (Span::Window(window), ReachFilter::Both) = (span, reach) {
            return self.usage(window);
        }
        if let Some((key, at, rows)) = &self.usage_page.rows
            && *key == (span, reach)
            && at.elapsed() < RANGE_EVERY
        {
            return rows.clone();
        }
        let (start, end) = bounds(span, App::wall_clock());
        let rows = Arc::new(self.collector.history().usage_range(start, end, reach));
        self.usage_page.rows = Some(((span, reach), Instant::now(), rows.clone()));
        rows
    }

    /// The usage chart for the chart's span and the reach chosen. The
    /// screenshot tour shows sample data when nothing was recorded.
    fn usage_chart(&mut self) -> Arc<UsageChart> {
        let span = self.chart_span();
        let reach = self.usage_page.reach;
        if let Some((s, r, at, chart)) = &self.usage_page.chart
            && (*s, *r) == (span, reach)
            && at.elapsed() < RANGE_EVERY
        {
            return chart.clone();
        }
        let (start, end) = bounds(span, App::wall_clock());
        let step = self.prefs.refresh_secs.ceil().max(1.0) as u64;
        let mut chart = self
            .collector
            .history()
            .usage_chart(start, end, reach, step);
        if self.touring() && chart.is_empty() {
            chart = charts::sample_chart(chart.start, chart.end, chart.tz_minutes);
        }
        let chart = Arc::new(chart);
        self.usage_page.chart = Some((span, reach, Instant::now(), chart.clone()));
        chart
    }

    /// Use grouped by host, country, service or publisher.
    fn usage_groups(&mut self, by: Breakdown) -> Arc<Vec<BreakdownRow>> {
        let span = self.usage_span();
        let reach = self.usage_page.reach;
        if let Some((key, at, rows)) = &self.usage_page.groups
            && *key == (span, reach, by)
            && at.elapsed() < RANGE_EVERY
        {
            return rows.clone();
        }
        let (start, end) = bounds(span, App::wall_clock());
        let intel = self.remote_page.intel.clone();
        let country = move |ip| {
            let brief = remote::brief(&intel, ip);
            (!brief.country.is_empty()).then_some(brief.country)
        };
        let rows = Arc::new(
            self.collector
                .history()
                .breakdown(start, end, reach, by, &country),
        );
        self.usage_page.groups = Some(((span, reach, by), Instant::now(), rows.clone()));
        rows
    }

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
        self.hook_history();
        let usage = self.usage_rows();
        let phrase = self.usage_phrase();
        let needle = self.search.trim().to_lowercase();
        self.header(ui, "Usage", UsageTab::Programs.describe(), true);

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
                        RichText::new(format!("Could not restart: {e}")).color(theme::warning()),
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
                if self.prefs.usage.stats {
                    ui.columns(4, |columns| {
                        widgets::stat(
                            &mut columns[0],
                            "Downloaded",
                            &format::bytes(down),
                            &phrase,
                            theme::incoming(),
                        );
                        widgets::stat(
                            &mut columns[1],
                            "Uploaded",
                            &format::bytes(up),
                            &phrase,
                            theme::outgoing(),
                        );
                        widgets::stat(
                            &mut columns[2],
                            "Biggest user",
                            busiest.map_or("–", |b| b.name.as_str()),
                            &busiest.map_or(String::new(), |b| {
                                format!("{:.0}% of the traffic", b.share * 100.0)
                            }),
                            theme::text(),
                        );
                        widgets::stat(
                            &mut columns[3],
                            "Steady users",
                            &sustained.to_string(),
                            "busy most of the window",
                            if sustained > 0 {
                                theme::warning()
                            } else {
                                theme::text()
                            },
                        );
                    });
                    ui.add_space(8.0);
                }

                self.usage_table(ui, &usage, &needle, measuring);
                ui.add_space(8.0);
                if !self.prefs.usage.more {
                    return;
                }
                egui::CollapsingHeader::new(
                    widgets::strong("More: who this PC talks to now, and network adapters")
                        .size(15.0),
                )
                .id_salt("usage-more")
                .show(ui, |ui| {
                    self.remote_hosts(ui, &snapshot, &needle);
                    ui.add_space(8.0);
                    adapters(ui, &snapshot);
                });
            });
    }

    fn usage_table(&mut self, ui: &mut Ui, usage: &[UsageRow], needle: &str, measuring: bool) {
        let mut window = self.prefs.traffic_window;
        let mut sort = self.prefs.usage_sort;
        let mut breakdown = self.usage_page.breakdown;
        let mut reach = self.usage_page.reach;
        let mut period = self.usage_page.period;
        let mut group_sort = self.usage_page.sort.unwrap_or((BreakCol::Total, true));
        let groups = (breakdown != Breakdown::Programs).then(|| self.usage_groups(breakdown));
        let phrase = self.usage_phrase();
        let now = App::wall_clock();
        let oldest = self.collector.history().usage_since();
        let keep_days = self.prefs.collector.history_days;
        let has_icons = self.has_icons;
        let mut open = None;
        let mut copied = None;
        let chart = self.usage_chart();
        let shown_style = self
            .usage_page
            .chart_style
            .unwrap_or(self.prefs.traffic_chart);
        let mut style = shown_style;
        let mut picked = self.usage_page.picked;
        let snapshot = self.snapshot.clone();
        let intel = self.remote_page.intel.clone();
        let mut list_open = std::mem::take(&mut self.usage_page.open);
        let mut list_sort = self.usage_page.list_sort;
        let mut list_action = None;
        let mut scroll_to_list = self.usage_page.scroll_to_list;
        let list_prefs = self.prefs.usage.clone();
        let access: crate::views::usage::AccessMap = if list_prefs
            .columns
            .contains(&crate::prefs::ProgramCol::Access)
        {
            let mut paths: Vec<std::path::PathBuf> =
                usage.iter().filter_map(|r| r.exe.clone()).collect();
            paths.extend(snapshot.processes.iter().filter_map(|p| p.info.exe.clone()));
            paths.sort();
            paths.dedup();
            paths
                .into_iter()
                .filter_map(|p| self.program_access(&p).map(|a| (p, a)))
                .collect()
        } else {
            Default::default()
        };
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
                        let text = match &groups {
                            None => table::csv(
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
                            ),
                            Some(groups) => table::csv(
                                BreakCol::ALL,
                                groups.iter().map(|r| {
                                    vec![
                                        r.label.clone(),
                                        r.detail.clone(),
                                        r.count.to_string(),
                                        r.programs.join(", "),
                                        r.total_down.to_string(),
                                        r.total_up.to_string(),
                                        r.total().to_string(),
                                        format!("{:.1}", r.share * 100.0),
                                    ]
                                }),
                            ),
                        };
                        ui.ctx().copy_text(text);
                        copied = Some(breakdown.label());
                    }
                });
            });
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for b in Breakdown::ALL {
                    ui.selectable_value(&mut breakdown, b, b.label());
                }
            });
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for w in UsageWindow::ALL {
                    if ui
                        .selectable_label(period.is_none() && window == w, w.label())
                        .clicked()
                    {
                        window = w;
                        period = None;
                    }
                }
                ui.add_space(10.0);
                for kind in [PeriodKind::Day, PeriodKind::Week, PeriodKind::Month] {
                    if ui
                        .selectable_label(period.is_some_and(|p| p.kind == kind), kind.label())
                        .on_hover_text(format!("A calendar {}", kind.label().to_lowercase()))
                        .clicked()
                    {
                        period = Some(Period::containing(kind, now));
                    }
                }
                if let Some(p) = period {
                    ui.add_space(6.0);
                    let older = oldest.is_some_and(|o| o < p.start);
                    if ui
                        .add_enabled(
                            older,
                            egui::Button::new(crate::views::reports::arrow(has_icons, true)),
                        )
                        .on_hover_text("Earlier")
                        .clicked()
                    {
                        period = Some(p.previous());
                    }
                    ui.label(widgets::strong(p.label()));
                    if ui
                        .add_enabled(
                            p.end <= now,
                            egui::Button::new(crate::views::reports::arrow(has_icons, false)),
                        )
                        .on_hover_text("Later")
                        .clicked()
                    {
                        period = Some(p.next());
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                ui.label(widgets::small("Traffic to"));
                for r in ReachFilter::ALL {
                    ui.selectable_value(&mut reach, r, r.label());
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    charts::style_picker(ui, &mut style);
                });
            });
            ui.add_space(4.0);
            if list_prefs.chart
                && let Some(range) = charts::usage_chart(ui, &chart, style, picked, 220.0)
            {
                picked = (picked != Some(range)).then_some(range);
            }
            if let Some((start, end)) = picked {
                ui.horizontal(|ui| {
                    ui.label(
                        widgets::strong(format!(
                            "Showing {} only",
                            charts::range_text(start, end, chart.tz_minutes)
                        ))
                        .color(theme::accent_light()),
                    );
                    if ui.small_button("Show the whole span").clicked() {
                        picked = None;
                    }
                });
            }
            ui.add_space(4.0);
            let what = match breakdown {
                Breakdown::Programs => "Every program that used the network",
                Breakdown::Hosts => "Every remote host this PC exchanged data with",
                Breakdown::Countries => "Data by the country of the remote address",
                Breakdown::Services => "Data by remote port: the kind of service used",
                Breakdown::Publishers => "Data by who signed the programs",
            };
            ui.label(widgets::small(format!(
                "{what} in {phrase}. Click a stretch of the chart to list only it. Byte counts \
                 in the copied table are exact. Usage is kept for {keep_days} days (Settings › \
                 Traffic)."
            )));
            ui.add_space(6.0);
            if groups.is_none() {
                if std::mem::take(&mut scroll_to_list) {
                    ui.scroll_to_cursor(Some(Align::TOP));
                }
                list_action = crate::views::usage::program_list(
                    ui,
                    usage,
                    &snapshot,
                    &intel,
                    needle,
                    &mut list_open,
                    &mut list_sort,
                    measuring,
                    &list_prefs,
                    &access,
                );
                return;
            }
            if !measuring && usage.is_empty() && groups.as_ref().is_none_or(|g| g.is_empty()) {
                ui.label(widgets::muted(
                    "Nothing recorded yet. History starts once traffic is being measured.",
                ));
                return;
            }
            if let Some(groups) = &groups {
                group_table(ui, groups, needle, &mut group_sort, has_icons, breakdown);
                return;
            }
            let mut rows: Vec<&UsageRow> = usage
                .iter()
                .filter(|r| r.total() > 0)
                .filter(|r| needle.is_empty() || r.name.to_lowercase().contains(needle))
                .collect();
            if rows.is_empty() {
                ui.label(widgets::muted("No traffic recorded in this period."));
                return;
            }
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
                                    widgets::program_icon(
                                        ui,
                                        Program::new(r.exe.as_deref(), &r.name),
                                    );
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
                                    widgets::bytes_text(r.total_down).color(theme::incoming()),
                                ),
                                UsageCol::Up => table::cell(
                                    ui,
                                    col,
                                    widgets::bytes_text(r.total_up).color(theme::outgoing()),
                                ),
                                UsageCol::Total => {
                                    table::cell(ui, col, widgets::bytes_text(r.total()))
                                }
                                UsageCol::Share => table::cell(
                                    ui,
                                    col,
                                    RichText::new(format!("{:.1}%", r.share * 100.0))
                                        .color(theme::muted()),
                                ),
                                UsageCol::Average => {
                                    table::cell(ui, col, widgets::rate_text(r.average))
                                }
                                UsageCol::Peak => table::cell(ui, col, widgets::rate_text(r.peak)),
                                UsageCol::Active => table::cell(
                                    ui,
                                    col,
                                    RichText::new(format!("{:.0}%", r.active_share * 100.0))
                                        .color(theme::muted()),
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
        self.usage_page.open = list_open;
        self.usage_page.list_sort = list_sort;
        self.usage_page.scroll_to_list = scroll_to_list;
        if let Some(action) = list_action {
            self.list_action(action);
        }
        // A picked stretch belongs to the span it was picked in.
        if window != self.prefs.traffic_window || period != self.usage_page.period {
            picked = None;
        }
        self.usage_page.picked = picked;
        if style != shown_style {
            self.usage_page.chart_style = Some(style);
        }
        self.prefs.traffic_window = window;
        self.prefs.usage_sort = sort;
        self.usage_page.breakdown = breakdown;
        self.usage_page.reach = reach;
        self.usage_page.period = period;
        if self.usage_page.sort.is_some() || group_sort != (BreakCol::Total, true) {
            self.usage_page.sort = Some(group_sort);
        }
        if let Some(what) = copied {
            self.notify(format!("{what} copied"));
        }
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
                                    .color(theme::muted()),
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
                                    None => RichText::new("–").color(theme::faint()),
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
                                AddrScope::Public => ("Internet", theme::accent()),
                                AddrScope::Local => ("Local network", theme::incoming()),
                                _ => ("This PC", theme::faint()),
                            };
                            ui.label(RichText::new(text).color(color));
                        });
                        for text in [&brief.country, &brief.org] {
                            row.col(|ui| {
                                let label = if text.is_empty() {
                                    RichText::new("–").color(theme::faint())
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
                            if let Some(first) = h.programs.first() {
                                widgets::program_icon(ui, first.as_str());
                            }
                            let text = h.programs.join(", ");
                            let response = ui.add(
                                egui::Label::new(RichText::new(text).color(theme::muted()))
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
                                    RichText::new("–").color(theme::faint())
                                } else {
                                    RichText::new(h.connections.to_string())
                                });
                            });
                        });
                        let t = h.traffic;
                        for text in [
                            t.map(|t| widgets::rate_text(t.down_per_sec).color(theme::incoming())),
                            t.map(|t| widgets::rate_text(t.up_per_sec).color(theme::outgoing())),
                            t.map(|t| widgets::bytes_text(t.total())),
                        ] {
                            row.col(|ui| {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(text.unwrap_or_else(|| {
                                        RichText::new("–").color(theme::faint())
                                    }));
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
                            .color(theme::muted()),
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
                        RichText::new(format!("{} (not counted)", adapter.name))
                            .color(theme::faint())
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
                        egui::Label::new(RichText::new(addresses).color(theme::muted()).size(12.0))
                            .truncate(),
                    );
                    ui.end_row();
                }
            });
    });
}

/// Table of use grouped by host, country, service or publisher.
fn group_table(
    ui: &mut Ui,
    groups: &[BreakdownRow],
    needle: &str,
    sort: &mut (BreakCol, bool),
    has_icons: bool,
    breakdown: Breakdown,
) {
    let mut rows: Vec<&BreakdownRow> = groups
        .iter()
        .filter(|r| r.total() > 0)
        .filter(|r| {
            needle.is_empty()
                || r.label.to_lowercase().contains(needle)
                || r.detail.to_lowercase().contains(needle)
                || r.programs.iter().any(|p| p.to_lowercase().contains(needle))
        })
        .collect();
    if rows.is_empty() {
        ui.label(widgets::muted(if breakdown == Breakdown::Publishers {
            "No traffic recorded in this period."
        } else {
            "No traffic recorded in this period. Hosts, countries and services are counted \
             from when this version of Wiresight started measuring."
        }));
        return;
    }
    rows.sort_by(|a, b| {
        directed(break_compare(a, b, sort.0), sort.1).then_with(|| text_cmp(&a.label, &b.label))
    });
    let shown = rows.len().min(USAGE_ROWS);
    let table = TableBuilder::new(ui)
        .id_salt(("usage-groups", breakdown.label()))
        .vscroll(false)
        .cell_layout(Layout::left_to_right(Align::Center));
    table::columns(table, BreakCol::ALL)
        .header(30.0, |mut header| {
            for &col in BreakCol::ALL {
                header.col(|ui| widgets::sort_header(ui, col, sort, has_icons));
            }
        })
        .body(|body| {
            body.rows(ROW_HEIGHT, shown, |mut row| {
                let r = rows[row.index()];
                for &col in BreakCol::ALL {
                    row.col(|ui| {
                        let text = match col {
                            BreakCol::Name => RichText::new(r.label.as_str()),
                            BreakCol::Detail if r.detail.is_empty() => {
                                RichText::new("–").color(theme::faint())
                            }
                            BreakCol::Detail => {
                                RichText::new(r.detail.as_str()).color(theme::muted())
                            }
                            BreakCol::Count => {
                                RichText::new(r.count.to_string()).color(theme::muted())
                            }
                            BreakCol::Programs => {
                                RichText::new(r.programs.join(", ")).color(theme::muted())
                            }
                            BreakCol::Down => {
                                widgets::bytes_text(r.total_down).color(theme::incoming())
                            }
                            BreakCol::Up => {
                                widgets::bytes_text(r.total_up).color(theme::outgoing())
                            }
                            BreakCol::Total => widgets::bytes_text(r.total()),
                            BreakCol::Share => RichText::new(format!("{:.1}%", r.share * 100.0))
                                .color(theme::muted()),
                        };
                        if col == BreakCol::Programs
                            && let Some(first) = r.programs.first()
                        {
                            widgets::program_icon(ui, first.as_str());
                        }
                        if matches!(col, BreakCol::Name | BreakCol::Detail | BreakCol::Programs) {
                            let tip = text.text().to_owned();
                            ui.add(egui::Label::new(text).selectable(false).truncate())
                                .on_hover_text(tip);
                        } else {
                            table::cell(ui, col, text);
                        }
                    });
                }
            });
        });
    if rows.len() > shown {
        ui.label(widgets::small(format!(
            "Showing the first {shown} of {} rows.",
            rows.len()
        )));
    }
}
