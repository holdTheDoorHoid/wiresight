//! Connections › History: every connection Wiresight saw, searchable by
//! date, text, reach and firewall verdict. Also the connection history
//! settings, which Settings shows.

use std::cmp::Ordering;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Layout, RichText, Sense, Ui};
use egui_extras::TableBuilder;
use wiresight_collect::history::{Query, Reach, Record, Results};
use wiresight_collect::intel::Intel;
use wiresight_collect::reports;

use crate::app::App;
use crate::columns::TableColumn;
use crate::format;
use crate::theme;
use crate::views::remote;
use crate::views::table::{self, ROW_HEIGHT, directed, text_cmp};
use crate::widgets::{self, card};

/// Rows per page.
const PAGE_ROWS: usize = 100;
/// A search whose range reaches now is repeated this often.
const REFRESH_EVERY: Duration = Duration::from_secs(20);

/// Which part of the Connections page is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ConnTab {
    #[default]
    Live,
    History,
    /// Connections on a world map.
    Map,
}

/// The time span searched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Span {
    Hour,
    Today,
    #[default]
    Day,
    Week,
    Month,
    Custom,
}

impl Span {
    const ALL: [Span; 6] = [
        Span::Hour,
        Span::Today,
        Span::Day,
        Span::Week,
        Span::Month,
        Span::Custom,
    ];

    fn label(self) -> &'static str {
        match self {
            Span::Hour => "Last hour",
            Span::Today => "Today",
            Span::Day => "Last 24 hours",
            Span::Week => "Last 7 days",
            Span::Month => "Last 30 days",
            Span::Custom => "Dates…",
        }
    }
}

/// What the search controls are set to; a change starts a new search.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Controls {
    span: Span,
    from: String,
    to: String,
    text: String,
    reach: Option<Reach>,
    blocked_only: bool,
}

impl Controls {
    /// The query for these controls at `now`, or why they make none.
    fn query(&self, now: u64) -> Result<Query, &'static str> {
        let (from, to) = match self.span {
            Span::Hour => (now.saturating_sub(3600), now),
            Span::Today => (
                reports::parse_date(&reports::date_text(now)).unwrap_or(0),
                now,
            ),
            Span::Day => (now.saturating_sub(86_400), now),
            Span::Week => (now.saturating_sub(7 * 86_400), now),
            Span::Month => (now.saturating_sub(30 * 86_400), now),
            Span::Custom => {
                let from =
                    reports::parse_date(&self.from).ok_or("Write the first date as 2026-12-14.")?;
                let to =
                    reports::parse_date(&self.to).ok_or("Write the last date as 2026-12-14.")?;
                if to < from {
                    return Err("The last date is before the first.");
                }
                // The whole of the last day.
                (from, to + 86_400 - 1)
            }
        };
        Ok(Query {
            from,
            to,
            text: self.text.trim().to_owned(),
            reach: self.reach,
            blocked_only: self.blocked_only,
        })
    }

    /// The range ends now, so new connections keep arriving.
    fn live(&self) -> bool {
        self.span != Span::Custom
    }
}

/// Table columns of the history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HistCol {
    LastSeen,
    Program,
    Remote,
    Port,
    Protocol,
    Reach,
    Country,
    Down,
    Up,
    Verdict,
    Duration,
}

impl TableColumn for HistCol {
    const ALL: &'static [HistCol] = &[
        HistCol::LastSeen,
        HistCol::Program,
        HistCol::Remote,
        HistCol::Port,
        HistCol::Protocol,
        HistCol::Reach,
        HistCol::Country,
        HistCol::Down,
        HistCol::Up,
        HistCol::Verdict,
        HistCol::Duration,
    ];

    fn label(self) -> &'static str {
        match self {
            HistCol::LastSeen => "Last seen",
            HistCol::Program => "Program",
            HistCol::Remote => "Remote host",
            HistCol::Port => "Port",
            HistCol::Protocol => "Protocol",
            HistCol::Reach => "Reach",
            HistCol::Country => "Country",
            HistCol::Down => "Downloaded",
            HistCol::Up => "Uploaded",
            HistCol::Verdict => "Firewall",
            HistCol::Duration => "Open for",
        }
    }

    fn heading(self) -> &'static str {
        match self {
            HistCol::Down => "Down",
            HistCol::Up => "Up",
            HistCol::Protocol => "Proto",
            _ => self.label(),
        }
    }

    fn describe(self) -> &'static str {
        match self {
            HistCol::LastSeen => "When the connection was last seen",
            HistCol::Program => "The program that made the connection",
            HistCol::Remote => "Host name of the other end, or its address",
            HistCol::Port => "Remote port",
            HistCol::Protocol => "TCP or UDP",
            HistCol::Reach => "This PC, the local network or the internet",
            HistCol::Country => "Country of the remote address, from the address databases",
            HistCol::Down => "Bytes received; measured only as administrator",
            HistCol::Up => "Bytes sent; measured only as administrator",
            HistCol::Verdict => "Blocked if the firewall logged a block for it",
            HistCol::Duration => "From first to last sight",
        }
    }

    fn width(self) -> f32 {
        match self {
            HistCol::LastSeen => 150.0,
            HistCol::Program => 160.0,
            HistCol::Remote => 220.0,
            HistCol::Port | HistCol::Protocol => 56.0,
            HistCol::Reach => 104.0,
            HistCol::Country => 110.0,
            HistCol::Verdict => 76.0,
            _ => 84.0,
        }
    }

    fn numeric(self) -> bool {
        matches!(
            self,
            HistCol::Port | HistCol::Down | HistCol::Up | HistCol::Duration
        )
    }
}

/// State of the Connections page beyond the live table.
#[derive(Default)]
pub(crate) struct Page {
    pub tab: ConnTab,
    controls: Controls,
    /// Controls of the search shown (or running), and when it started.
    searched: Option<(Controls, Instant)>,
    results: Arc<Results>,
    pending: Option<Receiver<Results>>,
    error: Option<&'static str>,
    page: usize,
    sort: Option<(HistCol, bool)>,
    /// Id of the record whose details are shown.
    selected: Option<u64>,
    confirm_clear: bool,
    /// The history settings are open below the search controls.
    show_settings: bool,
    /// The country lookup was handed to the collector.
    hooked: bool,
}

impl std::fmt::Debug for Page {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("history::Page")
            .field("tab", &self.tab)
            .finish_non_exhaustive()
    }
}

fn reach_color(reach: Reach) -> egui::Color32 {
    match reach {
        Reach::Internet => theme::accent(),
        Reach::Local => theme::incoming(),
        Reach::ThisPc => theme::faint(),
    }
}

/// Country name of a record: from the address databases, else the code
/// saved with it.
fn country(intel: &Intel, r: &Record) -> String {
    if r.reach != Reach::Internet {
        return String::new();
    }
    let brief = remote::brief(intel, r.remote);
    if brief.country.is_empty() {
        r.country.clone().unwrap_or_default()
    } else {
        brief.country
    }
}

fn remote_text(r: &Record) -> String {
    r.host.clone().unwrap_or_else(|| r.remote.to_string())
}

fn plain(r: &Record, col: HistCol, intel: &Intel) -> String {
    match col {
        HistCol::LastSeen => reports::date_time(r.last_seen),
        HistCol::Program => r.program.clone(),
        HistCol::Remote => remote_text(r),
        HistCol::Port => r.port.to_string(),
        HistCol::Protocol => r.protocol.label().to_owned(),
        HistCol::Reach => r.reach.label().to_owned(),
        HistCol::Country => country(intel, r),
        HistCol::Down => r.down.to_string(),
        HistCol::Up => r.up.to_string(),
        HistCol::Verdict => r.verdict().to_owned(),
        HistCol::Duration => r.last_seen.saturating_sub(r.first_seen).to_string(),
    }
}

fn compare(a: &Record, b: &Record, col: HistCol) -> Ordering {
    match col {
        HistCol::LastSeen => a.last_seen.cmp(&b.last_seen),
        HistCol::Program => text_cmp(&a.program, &b.program),
        HistCol::Remote => text_cmp(&remote_text(a), &remote_text(b)),
        HistCol::Port => a.port.cmp(&b.port),
        HistCol::Protocol => a.protocol.cmp(&b.protocol),
        HistCol::Reach => (a.reach as u8).cmp(&(b.reach as u8)),
        HistCol::Country => a.country.cmp(&b.country),
        HistCol::Down => a.down.cmp(&b.down),
        HistCol::Up => a.up.cmp(&b.up),
        HistCol::Verdict => a.blocked.cmp(&b.blocked),
        HistCol::Duration => (a.last_seen - a.first_seen.min(a.last_seen))
            .cmp(&(b.last_seen - b.first_seen.min(b.last_seen))),
    }
}

impl App {
    /// Give the collector a way to name countries, once.
    pub(crate) fn hook_history(&mut self) {
        if self.history_page.hooked {
            return;
        }
        self.history_page.hooked = true;
        let intel = self.remote_page.intel.clone();
        // Never waits: an address not looked up yet is queued and answers
        // None for now.
        self.collector
            .history()
            .set_country_lookup(Arc::new(move |ip| {
                intel.country(ip).filter(|c| !c.is_empty())
            }));
    }

    /// Start a search if the controls changed or the results are stale.
    fn history_search(&mut self, ctx: &egui::Context, force: bool) {
        let page = &mut self.history_page;
        if let Some(rx) = &page.pending {
            match rx.try_recv() {
                Ok(results) => {
                    page.results = Arc::new(results);
                    page.pending = None;
                }
                Err(mpsc::TryRecvError::Empty) => return,
                Err(mpsc::TryRecvError::Disconnected) => page.pending = None,
            }
        }
        let stale = match &page.searched {
            None => true,
            Some((controls, at)) => {
                *controls != page.controls
                    || (page.controls.live() && at.elapsed() >= REFRESH_EVERY)
            }
        };
        if !(stale || force) {
            return;
        }
        let query = match page.controls.query(App::wall_clock()) {
            Ok(q) => q,
            Err(e) => {
                page.error = Some(e);
                page.searched = Some((page.controls.clone(), Instant::now()));
                return;
            }
        };
        page.error = None;
        if page
            .searched
            .as_ref()
            .is_some_and(|(c, _)| *c != page.controls)
        {
            page.page = 0;
        }
        page.searched = Some((page.controls.clone(), Instant::now()));
        let history = self.collector.history();
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        let started = std::thread::Builder::new()
            .name("wiresight-history-search".into())
            .spawn(move || {
                let _ = tx.send(history.search(&query));
                ctx.request_repaint();
            });
        if started.is_ok() {
            page.pending = Some(rx);
        }
    }

    /// The History tab of the Connections page.
    pub(crate) fn connection_history(&mut self, ui: &mut Ui) {
        self.hook_history();
        self.history_search(&ui.ctx().clone(), false);
        let intel = self.remote_page.intel.clone();
        let has_icons = self.has_icons;
        let mut refresh = false;
        let mut clear = false;
        let mut about = None;
        let page = &mut self.history_page;

        // Search controls.
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            for span in Span::ALL {
                if ui
                    .selectable_label(page.controls.span == span, span.label())
                    .clicked()
                {
                    if span == Span::Custom && page.controls.from.is_empty() {
                        let now = App::wall_clock();
                        page.controls.from = reports::date_text(now.saturating_sub(6 * 86_400));
                        page.controls.to = reports::date_text(now);
                    }
                    page.controls.span = span;
                }
            }
            if page.controls.span == Span::Custom {
                ui.add_space(8.0);
                ui.label(widgets::muted("From"));
                ui.add(
                    egui::TextEdit::singleline(&mut page.controls.from)
                        .desired_width(92.0)
                        .hint_text("2026-12-14"),
                );
                ui.label(widgets::muted("to"));
                ui.add(
                    egui::TextEdit::singleline(&mut page.controls.to)
                        .desired_width(92.0)
                        .hint_text("2026-12-20"),
                );
            }
        });
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut page.controls.text)
                    .hint_text("Program, host, address, port or country code")
                    .desired_width(300.0),
            );
            ui.add_space(6.0);
            egui::ComboBox::from_id_salt("history-reach")
                .selected_text(page.controls.reach.map_or("Any reach", Reach::label))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut page.controls.reach, None, "Any reach");
                    for reach in Reach::ALL {
                        ui.selectable_value(&mut page.controls.reach, Some(reach), reach.label());
                    }
                });
            ui.checkbox(&mut page.controls.blocked_only, "Blocked only");
            ui.add_space(6.0);
            if ui
                .button("Refresh")
                .on_hover_text("Search again now")
                .clicked()
            {
                refresh = true;
            }
            if ui
                .button("Copy as CSV")
                .on_hover_text("Copy every matching connection, for a spreadsheet")
                .clicked()
            {
                let text = table::csv(
                    HistCol::ALL,
                    page.results
                        .records
                        .iter()
                        .map(|r| HistCol::ALL.iter().map(|&c| plain(r, c, &intel)).collect()),
                );
                ui.ctx().copy_text(text);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if page.confirm_clear {
                    if ui.button("Cancel").clicked() {
                        page.confirm_clear = false;
                    }
                    if ui
                        .button(RichText::new("Delete all").color(theme::alert()))
                        .clicked()
                    {
                        clear = true;
                        page.confirm_clear = false;
                    }
                    ui.label(widgets::small("Delete every saved connection?"));
                } else {
                    if ui
                        .selectable_label(page.show_settings, "Settings")
                        .on_hover_text("How long connections are kept, and how much space they use")
                        .clicked()
                    {
                        page.show_settings = !page.show_settings;
                    }
                    if ui
                        .button("Clear history")
                        .on_hover_text("Delete all connection history, saved and from this run")
                        .clicked()
                    {
                        page.confirm_clear = true;
                    }
                }
            });
        });
        if page.show_settings {
            card(ui, |ui| {
                ui.set_min_width(ui.available_width());
                self.connection_history_settings(ui);
            });
            ui.add_space(4.0);
        }
        let page = &mut self.history_page;
        ui.add_space(2.0);

        let results = page.results.clone();
        let total = results.records.len();
        let pages = total.div_ceil(PAGE_ROWS).max(1);
        page.page = page.page.min(pages - 1);
        let first = page.page * PAGE_ROWS;
        let shown_to = (first + PAGE_ROWS).min(total);
        ui.horizontal(|ui| {
            let status = if let Some(e) = page.error {
                RichText::new(e).color(theme::warning()).size(12.0)
            } else if page.pending.is_some() && total == 0 {
                widgets::small("Searching…")
            } else if total == 0 {
                widgets::small("No connections match.")
            } else {
                widgets::small(format!(
                    "{}–{} of {}{} connections, most recent first{}",
                    first + 1,
                    shown_to,
                    if results.truncated { "the newest " } else { "" },
                    total,
                    if page.pending.is_some() {
                        " (updating)"
                    } else {
                        ""
                    }
                ))
            };
            ui.label(status);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add_enabled(page.page + 1 < pages, egui::Button::new("Next"))
                    .clicked()
                {
                    page.page += 1;
                }
                ui.label(widgets::small(format!("Page {} of {pages}", page.page + 1)));
                if ui
                    .add_enabled(page.page > 0, egui::Button::new("Previous"))
                    .clicked()
                {
                    page.page -= 1;
                }
            });
        });

        let mut rows: Vec<&Record> = results.records.iter().collect();
        if let Some((col, descending)) = page.sort {
            rows.sort_by(|a, b| {
                directed(compare(a, b, col), descending).then(b.last_seen.cmp(&a.last_seen))
            });
        }
        let rows = &rows[first.min(rows.len())..shown_to.min(rows.len())];

        // The selected connection's details, above the table so they stay
        // in view.
        if let Some(r) = page
            .selected
            .and_then(|id| results.records.iter().find(|r| r.id == id))
        {
            card(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    widgets::program_icon(ui, widgets::Program::new(r.exe.as_deref(), &r.program));
                    ui.label(widgets::strong(format!(
                        "{} → {}",
                        r.program,
                        remote_text(r)
                    )));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Close").clicked() {
                            page.selected = None;
                        }
                        if ui.button("About this address").clicked() {
                            about = Some(r.remote);
                        }
                        if ui.button("Copy address").clicked() {
                            ui.ctx().copy_text(r.remote.to_string());
                        }
                    });
                });
                egui::Grid::new("history-detail")
                    .num_columns(4)
                    .spacing([18.0, 4.0])
                    .show(ui, |ui| {
                        let pair = |ui: &mut Ui, k: &str, v: String| {
                            ui.label(widgets::muted(k));
                            ui.add(egui::Label::new(v).truncate());
                        };
                        pair(
                            ui,
                            "Program file",
                            r.exe
                                .as_ref()
                                .map_or("Not known".into(), |e| e.display().to_string()),
                        );
                        pair(
                            ui,
                            "Process ID",
                            if r.pid == 0 {
                                "Not known".into()
                            } else {
                                r.pid.to_string()
                            },
                        );
                        ui.end_row();
                        pair(
                            ui,
                            "Remote",
                            format!("{} port {} ({})", r.remote, r.port, r.protocol.label()),
                        );
                        pair(
                            ui,
                            "This PC",
                            r.local.map_or("Not known".into(), |l| l.to_string()),
                        );
                        ui.end_row();
                        pair(ui, "Host name", r.host.clone().unwrap_or("–".into()));
                        let c = country(&intel, r);
                        pair(
                            ui,
                            "Reach",
                            if c.is_empty() {
                                r.reach.label().to_owned()
                            } else {
                                format!("{}, {c}", r.reach.label())
                            },
                        );
                        ui.end_row();
                        pair(ui, "First seen", reports::date_time(r.first_seen));
                        pair(ui, "Last seen", reports::date_time(r.last_seen));
                        ui.end_row();
                        pair(
                            ui,
                            "Traffic",
                            if r.total() == 0 {
                                "Not measured, or none".into()
                            } else {
                                format!("↓ {}  ↑ {}", format::bytes(r.down), format::bytes(r.up))
                            },
                        );
                        pair(
                            ui,
                            "Firewall",
                            if r.blocked > 0 {
                                format!("Blocked {} times", r.blocked)
                            } else {
                                "No block logged".into()
                            },
                        );
                        ui.end_row();
                    });
            });
            ui.add_space(6.0);
        }

        let mut sort = page.sort.unwrap_or((HistCol::LastSeen, true));
        let had_sort = sort;
        let mut clicked = None;
        let selected = page.selected;
        egui::ScrollArea::horizontal()
            .id_salt("history-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let table = TableBuilder::new(ui)
                    .id_salt("connection-history")
                    .sense(Sense::click())
                    .cell_layout(Layout::left_to_right(Align::Center));
                table::columns(table, HistCol::ALL)
                    .header(32.0, |mut header| {
                        for &col in HistCol::ALL {
                            header.col(|ui| widgets::sort_header(ui, col, &mut sort, has_icons));
                        }
                    })
                    .body(|body| {
                        body.rows(ROW_HEIGHT, rows.len(), |mut row| {
                            let r = rows[row.index()];
                            row.set_selected(selected == Some(r.id));
                            for &col in HistCol::ALL {
                                row.col(|ui| {
                                    let dash = || RichText::new("–").color(theme::faint());
                                    let text = match col {
                                        HistCol::LastSeen => {
                                            RichText::new(reports::date_time(r.last_seen))
                                                .color(theme::muted())
                                        }
                                        HistCol::Program => RichText::new(r.program.as_str()),
                                        HistCol::Remote => match &r.host {
                                            Some(h) => RichText::new(h.as_str()),
                                            None => RichText::new(r.remote.to_string()).monospace(),
                                        },
                                        HistCol::Port => RichText::new(r.port.to_string()),
                                        HistCol::Protocol => RichText::new(r.protocol.label())
                                            .color(theme::muted())
                                            .size(12.0),
                                        HistCol::Reach => RichText::new(r.reach.label())
                                            .color(reach_color(r.reach)),
                                        HistCol::Country => {
                                            let c = country(&intel, r);
                                            if c.is_empty() {
                                                dash()
                                            } else {
                                                RichText::new(c)
                                            }
                                        }
                                        HistCol::Down => {
                                            widgets::bytes_text(r.down).color(theme::incoming())
                                        }
                                        HistCol::Up => {
                                            widgets::bytes_text(r.up).color(theme::outgoing())
                                        }
                                        HistCol::Verdict if r.blocked > 0 => {
                                            RichText::new("Blocked").color(theme::alert())
                                        }
                                        HistCol::Verdict => {
                                            RichText::new("Allowed").color(theme::muted())
                                        }
                                        HistCol::Duration => RichText::new(format::age(
                                            r.last_seen.saturating_sub(r.first_seen),
                                        ))
                                        .color(theme::muted()),
                                    };
                                    if col == HistCol::Program {
                                        widgets::program_icon(
                                            ui,
                                            widgets::Program::new(r.exe.as_deref(), &r.program),
                                        );
                                    }
                                    if col == HistCol::Remote {
                                        let tip = format!("{} port {}", r.remote, r.port);
                                        ui.add(egui::Label::new(text).selectable(false).truncate())
                                            .on_hover_text(tip);
                                    } else {
                                        table::cell(ui, col, text);
                                    }
                                });
                            }
                            if row.response().clicked() {
                                clicked = Some(r.id);
                            }
                        });
                    });
            });
        if sort != had_sort || page.sort.is_some() {
            page.sort = Some(sort);
        }
        if let Some(id) = clicked {
            page.selected = if page.selected == Some(id) {
                None
            } else {
                Some(id)
            };
        }
        if clear {
            self.collector.history().clear_connections();
            self.history_page.results = Arc::default();
            self.history_page.selected = None;
            self.notify("Connection history cleared");
            refresh = true;
        }
        if refresh {
            self.history_search(&ui.ctx().clone(), true);
        }
        if let Some(ip) = about {
            self.show_address(ip);
        }
    }

    /// Settings for connection history. Shown by Settings › Traffic.
    pub(crate) fn connection_history_settings(&mut self, ui: &mut Ui) {
        use crate::views::settings::{field, sub};
        sub(ui, "Connection history");
        let settings = &mut self.prefs.collector.connection_history;
        ui.checkbox(&mut settings.enabled, "Keep a history of every connection")
            .on_hover_text(
                "Program, address, host name, port, reach, country, traffic and firewall \
             verdict of each connection, searchable under Connections › History.",
            );
        ui.add_enabled_ui(settings.enabled, |ui| {
            field(ui, "Keep connections for", |ui| {
                ui.add(
                    egui::DragValue::new(&mut settings.keep_days)
                        .range(0..=wiresight_collect::history::Settings::MAX_DAYS)
                        .suffix(" days"),
                );
                ui.label(widgets::small(if settings.keep_days == 0 {
                    "this run only, nothing saved"
                } else {
                    "saved in this PC's app data folder"
                }));
            });
            field(ui, "Most disk space to use", |ui| {
                ui.add(
                    egui::DragValue::new(&mut settings.max_mb)
                        .range(5..=5000)
                        .suffix(" MB"),
                );
                ui.label(widgets::small("the oldest days go first"));
            });
        });
        let used = self.collector.history().connections_disk_bytes();
        ui.label(widgets::small(format!(
            "Saved now: {}. Connections that stay on this PC are left out unless \
             \"Count traffic between programs on this PC\" is on, and programs \
             excluded by incognito are never recorded.",
            format::bytes(used)
        )));
        if ui.button("Clear connection history").clicked() {
            self.collector.history().clear_connections();
            self.history_page.results = Arc::default();
            self.history_page.searched = None;
            self.notify("Connection history cleared");
        }
    }
}
