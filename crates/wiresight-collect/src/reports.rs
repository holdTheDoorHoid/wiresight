//! Weekly and monthly reports: how much data moved, who used it, what was
//! new, and what went wrong, for one calendar week or month. Built from the
//! histories already kept on this PC; nothing is sent anywhere. A report
//! can be saved as a self-contained HTML page.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::discovery::Device;
use crate::history::{CountryFn, Record, days_from_civil};
use crate::quality::analysis::Outage;
use crate::quality::time::{local, offset_at};
use crate::usage::{Breakdown, BreakdownRow, ReachFilter, UsageHistory};

const DAY: i64 = 86_400;
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const WEEKDAYS: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];
/// Rows in each top list.
const TOP: usize = 10;

/// How long a period is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum PeriodKind {
    #[default]
    Day,
    Week,
    Month,
}

impl PeriodKind {
    pub fn label(self) -> &'static str {
        match self {
            PeriodKind::Day => "Day",
            PeriodKind::Week => "Week",
            PeriodKind::Month => "Month",
        }
    }
}

/// A calendar day, week (Monday to Sunday) or month in local time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Period {
    pub kind: PeriodKind,
    /// Unix seconds of its first moment.
    pub start: u64,
    /// Unix seconds of the first moment after it.
    pub end: u64,
}

/// Unix seconds of local midnight starting the day `day_number`.
fn local_midnight(day_number: i64) -> u64 {
    let guess = day_number * DAY;
    let offset = offset_at(u64::try_from(guess).unwrap_or(0));
    u64::try_from(guess - i64::from(offset) * 60).unwrap_or(0)
}

fn local_now(unix: u64) -> crate::quality::time::Local {
    local(unix, offset_at(unix))
}

impl Period {
    /// The period of `kind` that contains `unix`.
    pub fn containing(kind: PeriodKind, unix: u64) -> Period {
        let l = local_now(unix);
        let (first, last) = match kind {
            PeriodKind::Day => (l.day_number, l.day_number + 1),
            PeriodKind::Week => {
                let monday = l.day_number - i64::from(l.weekday);
                (monday, monday + 7)
            }
            PeriodKind::Month => {
                let year = i64::from(l.year);
                let (next_year, next_month) = if l.month == 12 {
                    (year + 1, 1)
                } else {
                    (year, l.month + 1)
                };
                (
                    days_from_civil(year, l.month, 1),
                    days_from_civil(next_year, next_month, 1),
                )
            }
        };
        Period {
            kind,
            start: local_midnight(first),
            end: local_midnight(last),
        }
    }

    pub fn previous(self) -> Period {
        Period::containing(self.kind, self.start.saturating_sub(1))
    }

    pub fn next(self) -> Period {
        Period::containing(self.kind, self.end)
    }

    pub fn contains(self, unix: u64) -> bool {
        unix >= self.start && unix < self.end
    }

    /// Starts of its days, followed by its end.
    pub fn day_bounds(self) -> Vec<u64> {
        let first = local_now(self.start).day_number;
        let last = local_now(self.end.saturating_sub(1)).day_number;
        (first..=last + 1).map(local_midnight).collect()
    }

    /// "Saturday 19 December 2026", "14 – 20 December 2026" or
    /// "December 2026".
    pub fn label(self) -> String {
        let a = local_now(self.start);
        let b = local_now(self.end.saturating_sub(1));
        let month = |m: u32| MONTHS[(m as usize + 11) % 12];
        match self.kind {
            PeriodKind::Day => format!(
                "{} {} {} {}",
                WEEKDAYS[usize::from(a.weekday) % 7],
                a.day,
                month(a.month),
                a.year
            ),
            PeriodKind::Week if a.year != b.year => format!(
                "{} {} {} – {} {} {}",
                a.day,
                month(a.month),
                a.year,
                b.day,
                month(b.month),
                b.year
            ),
            PeriodKind::Week if a.month != b.month => format!(
                "{} {} – {} {} {}",
                a.day,
                month(a.month),
                b.day,
                month(b.month),
                b.year
            ),
            PeriodKind::Week => format!("{} – {} {} {}", a.day, b.day, month(b.month), b.year),
            PeriodKind::Month => format!("{} {}", month(a.month), a.year),
        }
    }

    /// "this week", "the week of 14 – 20 December 2026", and so on.
    pub fn phrase(self, now: u64) -> String {
        let current = self.contains(now);
        match (self.kind, current) {
            (PeriodKind::Day, true) => "today".into(),
            (PeriodKind::Week, true) => "this week".into(),
            (PeriodKind::Month, true) => "this month".into(),
            (PeriodKind::Day, false) => self.label(),
            (PeriodKind::Week, false) => format!("the week of {}", self.label()),
            (PeriodKind::Month, false) => self.label(),
        }
    }

    /// Short date for file names: `2026-12-14`.
    pub fn file_date(self) -> String {
        let a = local_now(self.start);
        format!("{:04}-{:02}-{:02}", a.year, a.month, a.day)
    }
}

/// "Sat 19 Dec 2026, 14:05" in local time.
pub fn date_time(unix: u64) -> String {
    let l = local_now(unix);
    format!(
        "{} {} {} {}, {:02}:{:02}",
        &WEEKDAYS[usize::from(l.weekday) % 7][..3],
        l.day,
        &MONTHS[(l.month as usize + 11) % 12][..3],
        l.year,
        l.hour,
        l.minute
    )
}

/// The local date of `unix`, written `2026-12-14`.
pub fn date_text(unix: u64) -> String {
    let l = local_now(unix);
    format!("{:04}-{:02}-{:02}", l.year, l.month, l.day)
}

/// Local midnight at the start of a date written `2026-12-14`.
pub fn parse_date(text: &str) -> Option<u64> {
    let mut parts = text.trim().split('-');
    let year: i64 = parts.next()?.trim().parse().ok()?;
    let month: u32 = parts.next()?.trim().parse().ok()?;
    let day: u32 = parts.next()?.trim().parse().ok()?;
    if parts.next().is_some()
        || !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
    {
        return None;
    }
    Some(local_midnight(days_from_civil(year, month, day)))
}

/// "Mon 14" in local time.
pub fn short_day(unix: u64) -> String {
    let l = local_now(unix);
    format!("{} {}", &WEEKDAYS[usize::from(l.weekday) % 7][..3], l.day)
}

/// What the interface adds to a report: things kept outside the collector.
#[derive(Clone, Default)]
pub struct Extras {
    /// When each alert fired, and its kind in words.
    pub alerts: Vec<(u64, String)>,
    /// Failed ping runs in a row that make an outage, and the longest gap
    /// between runs that does not end one (as on the Internet page).
    pub outage_after: u32,
    pub outage_gap: u64,
    /// Names the country of an address.
    pub country: Option<CountryFn>,
}

impl std::fmt::Debug for Extras {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Extras")
            .field("alerts", &self.alerts.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct DayTotal {
    pub start: u64,
    pub label: String,
    pub down: u64,
    pub up: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProgramLine {
    pub name: String,
    pub exe: Option<PathBuf>,
    pub publisher: Option<String>,
    pub down: u64,
    pub up: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewProgram {
    pub name: String,
    pub exe: Option<PathBuf>,
    pub first: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct OutageLine {
    pub start: u64,
    /// `None` while it lasts.
    pub end: Option<u64>,
    pub cause: String,
    pub seconds: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DeviceLine {
    pub name: String,
    pub address: String,
    pub first: u64,
}

/// Everything in one report.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub period: Period,
    pub made_at: u64,
    pub total_down: u64,
    pub total_up: u64,
    pub days: Vec<DayTotal>,
    pub programs: Vec<ProgramLine>,
    pub hosts: Vec<BreakdownRow>,
    pub countries: Vec<BreakdownRow>,
    pub new_programs: Vec<NewProgram>,
    /// (kind of alert, how many), most first.
    pub alerts: Vec<(String, usize)>,
    pub alert_total: usize,
    /// Attempts the firewall blocked, and the programs they came from.
    pub blocked_attempts: u64,
    pub blocked_programs: Vec<String>,
    pub outages: Vec<OutageLine>,
    pub new_devices: Vec<DeviceLine>,
    /// Connections recorded, programs that made them, and addresses.
    pub connections: usize,
    pub connection_programs: usize,
    pub connection_addresses: usize,
    /// Caveats about the data, in plain sentences.
    pub notes: Vec<String>,
}

impl Report {
    pub fn total(&self) -> u64 {
        self.total_down + self.total_up
    }
}

/// Build a report from what is kept. `now` is the current time.
pub(crate) fn build(
    period: Period,
    now: u64,
    usage: &UsageHistory,
    connections: &[Record],
    outages: &[Outage],
    devices: &[Device],
    extras: &Extras,
) -> Report {
    let bounds = period.day_bounds();
    let totals = usage.totals_between(&bounds);
    let days: Vec<DayTotal> = bounds
        .iter()
        .zip(&totals)
        .map(|(&start, &(down, up))| DayTotal {
            start,
            label: short_day(start + 3600),
            down,
            up,
        })
        .collect();
    let total_down = totals.iter().map(|t| t.0).sum();
    let total_up = totals.iter().map(|t| t.1).sum();

    let rows = usage.report_range(now, period.start, period.end, ReachFilter::Both);
    let programs = rows
        .iter()
        .take(TOP)
        .map(|r| ProgramLine {
            name: r.name.clone(),
            exe: r.exe.clone(),
            publisher: r.publisher.clone(),
            down: r.total_down,
            up: r.total_up,
        })
        .collect();

    let country = |ip: IpAddr| extras.country.as_ref().and_then(|f| f(ip));
    let mut hosts = usage.breakdown(
        now,
        period.start,
        period.end,
        ReachFilter::Both,
        Breakdown::Hosts,
        &country,
    );
    hosts.truncate(TOP);
    let mut countries = usage.breakdown(
        now,
        period.start,
        period.end,
        ReachFilter::Internet,
        Breakdown::Countries,
        &country,
    );
    // "Unknown" says nothing in a summary; the page explains missing data.
    countries.retain(|c| c.key != "?");
    countries.truncate(TOP);

    let mut notes = Vec::new();
    let oldest = usage.oldest();
    let mut new_programs: Vec<NewProgram> = usage
        .first_use()
        .into_iter()
        .filter(|(_, _, _, first)| period.contains(*first))
        .map(|(_, name, exe, first)| NewProgram { name, exe, first })
        .collect();
    new_programs.sort_by(|a, b| a.first.cmp(&b.first).then(a.name.cmp(&b.name)));
    match oldest {
        None => notes.push(
            "No usage was recorded yet. Usage is measured while Wiresight runs as \
             administrator."
                .to_owned(),
        ),
        Some(oldest) if oldest >= period.start => {
            notes.push(format!(
                "Usage history starts on {}, so programs listed as new may have been \
                 online before that.",
                date_time(oldest)
            ));
        }
        Some(_) => {}
    }

    let mut by_kind: HashMap<&str, usize> = HashMap::new();
    for (at, kind) in &extras.alerts {
        if period.contains(*at) {
            *by_kind.entry(kind.as_str()).or_default() += 1;
        }
    }
    let alert_total = by_kind.values().sum();
    let mut alerts: Vec<(String, usize)> = by_kind
        .into_iter()
        .map(|(k, n)| (k.to_owned(), n))
        .collect();
    alerts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));

    let in_period: Vec<&Record> = connections
        .iter()
        .filter(|r| r.last_seen >= period.start && r.first_seen < period.end)
        .collect();
    let blocked_attempts = in_period.iter().map(|r| r.blocked).sum();
    let mut blocked_programs: Vec<String> = in_period
        .iter()
        .filter(|r| r.blocked > 0)
        .map(|r| r.program.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    blocked_programs.truncate(TOP);
    let connection_programs = in_period
        .iter()
        .map(|r| r.program.to_lowercase())
        .collect::<HashSet<_>>()
        .len();
    let connection_addresses = in_period
        .iter()
        .map(|r| r.remote)
        .collect::<HashSet<_>>()
        .len();

    let outages = outages
        .iter()
        .filter(|o| o.start < period.end && o.end.unwrap_or(now) >= period.start)
        .map(|o| OutageLine {
            start: o.start,
            end: o.end,
            cause: o.kind.label().to_owned(),
            seconds: o.duration(now),
        })
        .collect();

    let mut new_devices: Vec<DeviceLine> = devices
        .iter()
        .filter(|d| period.contains(d.first_seen) && !d.this_pc)
        .map(|d| DeviceLine {
            name: d.name().unwrap_or("Unnamed device").to_owned(),
            address: d.ip.map_or(String::new(), |ip| ip.to_string()),
            first: d.first_seen,
        })
        .collect();
    new_devices.sort_by_key(|d| d.first);

    Report {
        period,
        made_at: now,
        total_down,
        total_up,
        days,
        programs,
        hosts,
        countries,
        new_programs,
        alerts,
        alert_total,
        blocked_attempts,
        blocked_programs,
        outages,
        new_devices,
        connections: in_period.len(),
        connection_programs,
        connection_addresses,
        notes,
    }
}

/// Read what a report needs from the other histories in `data` (internet
/// test results and network devices). Read-only.
pub(crate) fn read_outages_and_devices(
    data: Option<&Path>,
    extras: &Extras,
) -> (Vec<Outage>, Vec<Device>) {
    let Some(data) = data else {
        return (Vec::new(), Vec::new());
    };
    let store = crate::quality::history::Store::open(Some(data.to_path_buf()), 256 * 1024 * 1024);
    let outages = crate::quality::analysis::outages(
        store.records(),
        extras.outage_after.max(1),
        extras.outage_gap.max(600),
    );
    let devices =
        crate::discovery::store::Store::load(&data.join("network").join("devices.json")).devices;
    (outages, devices)
}

/// Text made safe to put in HTML.
fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// A byte count such as `1.4 GB`.
pub fn bytes(count: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = count as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 || value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// How long something lasted, such as `1 h 5 min`.
pub fn duration(seconds: u64) -> String {
    match seconds {
        0..=59 => format!("{seconds} s"),
        60..=3599 => format!("{} min", seconds / 60),
        3600..=86_399 => format!("{} h {} min", seconds / 3600, (seconds % 3600) / 60),
        _ => format!("{} d {} h", seconds / 86_400, (seconds % 86_400) / 3600),
    }
}

const STYLE: &str = "
body{margin:0;background:#3f3883;color:#f2f1fc;font:14px/1.5 'Segoe UI',system-ui,sans-serif}
main{max-width:980px;margin:0 auto;padding:28px 26px 40px}
h1{font-size:26px;margin:0 0 2px;font-weight:600}
h2{font-size:16px;margin:0 0 8px;font-weight:600}
.sub{color:#bcbae6;margin:0 0 18px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-bottom:12px}
.card{background:#48408e;border:1px solid #5f55a2;border-radius:10px;padding:16px;margin-bottom:12px}
.cap{color:#8c86c8;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.04em}
.big{font-size:28px;font-weight:600}
.down{color:#6284f0}.up{color:#de73aa}.warn{color:#f8bc5c}.alert{color:#f06470}.ok{color:#5cd68e}
.muted{color:#bcbae6}.faint{color:#8c86c8}
table{width:100%;border-collapse:collapse}
th{color:#bcbae6;font-size:12px;font-weight:600;text-align:left;border-bottom:1px solid #5f55a2;padding:4px 8px}
td{border-bottom:1px solid #4a4291;padding:5px 8px;vertical-align:top}
td.n,th.n{text-align:right;white-space:nowrap}
.chart{display:flex;align-items:flex-end;gap:4px;height:150px;padding-top:6px}
.col{flex:1;display:flex;flex-direction:column;justify-content:flex-end;height:100%;min-width:6px}
.col div{border-radius:2px 2px 0 0}
.labels{display:flex;gap:4px;margin-top:4px}
.labels span{flex:1;text-align:center;color:#8c86c8;font-size:11px;overflow:hidden;white-space:nowrap}
.two{display:grid;grid-template-columns:1fr 1fr;gap:12px}
@media(max-width:700px){.two{grid-template-columns:1fr}}
ul{margin:4px 0;padding-left:20px}
footer{color:#8c86c8;font-size:12px;margin-top:18px}
";

/// The report as a self-contained HTML page: no scripts, no external files.
pub fn to_html(report: &Report) -> String {
    let mut h = String::new();
    let title = format!(
        "Wiresight {} report: {}",
        match report.period.kind {
            PeriodKind::Month => "monthly",
            PeriodKind::Week => "weekly",
            PeriodKind::Day => "daily",
        },
        report.period.label()
    );
    let _ = write!(
        h,
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{}</title><style>{STYLE}</style></head><body><main>",
        esc(&title)
    );
    let _ = write!(
        h,
        "<h1>{}</h1><p class=\"sub\">Made by Wiresight on {}, from the history kept on this PC.</p>",
        esc(&title),
        esc(&date_time(report.made_at))
    );

    // Headline numbers.
    let _ = write!(
        h,
        "<div class=\"grid\">\
         <div class=\"card\"><div class=\"cap\">Downloaded</div><div class=\"big down\">{}</div></div>\
         <div class=\"card\"><div class=\"cap\">Uploaded</div><div class=\"big up\">{}</div></div>\
         <div class=\"card\"><div class=\"cap\">Alerts</div><div class=\"big\">{}</div></div>\
         <div class=\"card\"><div class=\"cap\">Firewall blocks</div><div class=\"big\">{}</div></div>\
         </div>",
        bytes(report.total_down),
        bytes(report.total_up),
        report.alert_total,
        report.blocked_attempts
    );

    // Daily chart.
    let most = report
        .days
        .iter()
        .map(|d| d.down + d.up)
        .max()
        .unwrap_or(0)
        .max(1);
    h.push_str("<div class=\"card\"><h2>Data per day</h2><div class=\"chart\">");
    for d in &report.days {
        let pct = |b: u64| b as f64 / most as f64 * 100.0;
        let _ = write!(
            h,
            "<div class=\"col\" title=\"{}: down {}, up {}\">\
             <div style=\"height:{:.1}%;background:#de73aa\"></div>\
             <div style=\"height:{:.1}%;background:#6284f0\"></div></div>",
            esc(&d.label),
            bytes(d.down),
            bytes(d.up),
            pct(d.up),
            pct(d.down)
        );
    }
    h.push_str("</div><div class=\"labels\">");
    for d in &report.days {
        let _ = write!(h, "<span>{}</span>", esc(&d.label));
    }
    h.push_str("</div><p class=\"faint\">Blue is downloaded, pink is uploaded.</p></div>");

    // Top programs.
    h.push_str("<div class=\"card\"><h2>Programs that used the most data</h2>");
    if report.programs.is_empty() {
        h.push_str("<p class=\"muted\">No program use was recorded.</p>");
    } else {
        h.push_str(
            "<table><tr><th>Program</th><th>Publisher</th><th class=\"n\">Downloaded</th>\
             <th class=\"n\">Uploaded</th></tr>",
        );
        for p in &report.programs {
            let _ = write!(
                h,
                "<tr><td title=\"{}\">{}</td><td class=\"muted\">{}</td><td class=\"n\">{}</td>\
                 <td class=\"n\">{}</td></tr>",
                esc(&p
                    .exe
                    .as_ref()
                    .map_or(String::new(), |e| e.display().to_string())),
                esc(&p.name),
                esc(p.publisher.as_deref().unwrap_or("–")),
                bytes(p.down),
                bytes(p.up)
            );
        }
        h.push_str("</table>");
    }
    h.push_str("</div><div class=\"two\">");
    for (heading, rows) in [
        ("Top hosts", &report.hosts),
        ("Top countries", &report.countries),
    ] {
        let _ = write!(h, "<div class=\"card\"><h2>{heading}</h2>");
        if rows.is_empty() {
            h.push_str("<p class=\"muted\">Nothing recorded.</p>");
        } else {
            h.push_str("<table>");
            for r in rows {
                let _ = write!(
                    h,
                    "<tr><td>{}</td><td class=\"n\">{}</td></tr>",
                    esc(&r.label),
                    bytes(r.total())
                );
            }
            h.push_str("</table>");
        }
        h.push_str("</div>");
    }
    h.push_str("</div>");

    // Lists.
    let list = |h: &mut String, heading: &str, empty: &str, items: Vec<String>| {
        let _ = write!(h, "<div class=\"card\"><h2>{}</h2>", esc(heading));
        if items.is_empty() {
            let _ = write!(h, "<p class=\"muted\">{}</p>", esc(empty));
        } else {
            h.push_str("<ul>");
            for item in items {
                let _ = write!(h, "<li>{item}</li>");
            }
            h.push_str("</ul>");
        }
        h.push_str("</div>");
    };
    h.push_str("<div class=\"two\">");
    list(
        &mut h,
        "Programs online for the first time",
        "None.",
        report
            .new_programs
            .iter()
            .map(|p| {
                format!(
                    "{} <span class=\"faint\">{}</span>",
                    esc(&p.name),
                    esc(&date_time(p.first))
                )
            })
            .collect(),
    );
    list(
        &mut h,
        "Alerts by kind",
        "No alerts.",
        report
            .alerts
            .iter()
            .map(|(kind, n)| format!("{}: {n}", esc(kind)))
            .collect(),
    );
    list(
        &mut h,
        "Internet outages",
        "No outages were detected.",
        report
            .outages
            .iter()
            .map(|o| {
                format!(
                    "{} <span class=\"warn\">{}</span> <span class=\"faint\">({}{})</span>",
                    esc(&date_time(o.start)),
                    esc(&duration(o.seconds)),
                    esc(&o.cause),
                    if o.end.is_none() { ", still going" } else { "" }
                )
            })
            .collect(),
    );
    list(
        &mut h,
        "New devices on the network",
        "No new devices.",
        report
            .new_devices
            .iter()
            .map(|d| {
                format!(
                    "{} <span class=\"muted\">{}</span> <span class=\"faint\">{}</span>",
                    esc(&d.name),
                    esc(&d.address),
                    esc(&date_time(d.first))
                )
            })
            .collect(),
    );
    h.push_str("</div>");

    let _ = write!(
        h,
        "<div class=\"card\"><h2>Connections</h2><p>{} connections from {} programs to {} \
         addresses were recorded. The firewall blocked {} attempts{}.</p></div>",
        report.connections,
        report.connection_programs,
        report.connection_addresses,
        report.blocked_attempts,
        if report.blocked_programs.is_empty() {
            String::new()
        } else {
            format!(" from {}", esc(&report.blocked_programs.join(", ")))
        }
    );
    for note in &report.notes {
        let _ = write!(h, "<p class=\"faint\">{}</p>", esc(note));
    }
    h.push_str(
        "<footer>Wiresight keeps this information on this PC only. This page has no \
         scripts and loads nothing from the internet.</footer></main></body></html>\n",
    );
    h
}

/// The user's Documents folder.
pub fn documents_folder() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("Documents"))
}

/// Write the report as HTML into `folder`. Returns the file's path.
pub fn save_html(report: &Report, folder: &Path) -> std::io::Result<PathBuf> {
    let kind = match report.period.kind {
        PeriodKind::Day => "day",
        PeriodKind::Week => "week",
        PeriodKind::Month => "month",
    };
    let path = folder.join(format!(
        "Wiresight report, {kind} of {}.html",
        report.period.file_date()
    ));
    crate::config::write_atomic(&path, to_html(report).as_bytes())?;
    Ok(path)
}

/// Alert counts by kind, for [`Extras::alerts`]: the kind of each event's
/// rule, or the rule's name if the rule is gone.
pub fn alert_kinds(
    events: &[crate::alerting::AlertEvent],
    config: &crate::alerting::Config,
) -> Vec<(u64, String)> {
    let kinds: BTreeMap<u64, &str> = config
        .rules
        .iter()
        .map(|r| (r.id, r.trigger.kind_label()))
        .collect();
    events
        .iter()
        .map(|e| {
            (
                e.at,
                kinds
                    .get(&e.rule_id)
                    .map_or_else(|| e.rule_name.clone(), |k| (*k).to_owned()),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::Reach;
    use crate::usage::{Delta, EndpointDelta};
    use wiresight_core::Protocol;

    #[test]
    fn periods_line_up() {
        let now = 1_766_150_000; // December 2025
        let week = Period::containing(PeriodKind::Week, now);
        assert_eq!(week.end - week.start, 7 * 86_400);
        assert!(week.contains(now));
        assert_eq!(local_now(week.start).weekday, 0);
        assert_eq!(local_now(week.start).hour, 0);
        assert_eq!(week.next().start, week.end);
        assert_eq!(week.previous().end, week.start);
        assert_eq!(week.day_bounds().len(), 8);
        let month = Period::containing(PeriodKind::Month, now);
        assert_eq!(local_now(month.start).day, 1);
        assert_eq!(month.label(), "December 2025");
        assert_eq!(month.day_bounds().len(), 32);
        assert_eq!(month.next().label(), "January 2026");
        let day = Period::containing(PeriodKind::Day, now);
        assert_eq!(day.end - day.start, 86_400);
    }

    fn record(program: &str, remote: &str, at: u64, blocked: u64) -> Record {
        let remote: IpAddr = remote.parse().expect("ip");
        Record {
            id: at,
            program: program.into(),
            exe: None,
            pid: 1,
            protocol: Protocol::Tcp,
            local: None,
            remote,
            port: 443,
            host: None,
            reach: Reach::of(remote),
            country: None,
            first_seen: at,
            last_seen: at + 10,
            down: 0,
            up: 0,
            blocked,
        }
    }

    #[test]
    fn builds_a_weekly_report() {
        let now = 1_766_150_000;
        let week = Period::containing(PeriodKind::Week, now);
        let mut usage = UsageHistory::load(None, 30);
        // Something old, before the week, so "new" means new.
        usage.record(
            week.start - 3 * 86_400,
            vec![Delta {
                key: "old".into(),
                name: "old.exe".into(),
                exe: None,
                down: 10,
                up: 0,
            }],
        );
        for (day, name, down) in [(0u64, "old.exe", 1000u64), (1, "new.exe", 5000)] {
            let at = week.start + day * 86_400 + 7200;
            usage.record(
                at,
                vec![Delta {
                    key: name.trim_end_matches(".exe").into(),
                    name: name.into(),
                    exe: None,
                    down,
                    up: 100,
                }],
            );
            usage.record_detail(
                at,
                [],
                [],
                [EndpointDelta {
                    ip: "93.184.216.34".parse().expect("ip"),
                    port: 443,
                    protocol: Protocol::Tcp,
                    host: Some("example.com".into()),
                    program: name.into(),
                    down,
                    up: 100,
                }],
            );
        }
        let connections = vec![
            record("new.exe", "93.184.216.34", week.start + 100, 0),
            record("bad.exe", "203.0.113.1", week.start + 200, 4),
            record("gone.exe", "203.0.113.2", week.start - 30 * 86_400, 0),
        ];
        let outage = Outage {
            start: week.start + 3600,
            end: Some(week.start + 3600 + 300),
            last_failed: week.start + 3600 + 240,
            kind: crate::quality::analysis::OutageKind::Provider,
            runs: 3,
            tz: 0,
        };
        let device = Device {
            key: "mac:1".into(),
            ip: Some("192.168.1.9".parse().expect("ip")),
            first_seen: week.start + 500,
            label: Some("Printer".into()),
            ..Device::default()
        };
        let extras = Extras {
            alerts: vec![
                (
                    week.start + 10,
                    "A program goes online for the first time".into(),
                ),
                (
                    week.start + 20,
                    "A program goes online for the first time".into(),
                ),
                (week.start + 30, "A firewall block".into()),
                (week.start - 10, "A firewall block".into()),
            ],
            outage_after: 2,
            outage_gap: 1800,
            country: Some(std::sync::Arc::new(|_| Some("Netherlands".to_owned()))),
        };
        let report = build(
            week,
            now.max(week.start + 2 * 86_400),
            &usage,
            &connections,
            &[outage],
            &[device],
            &extras,
        );
        assert_eq!(report.total_down, 6000);
        assert_eq!(report.total_up, 200);
        assert_eq!(report.days.len(), 7);
        assert_eq!(report.days[1].down, 5000);
        assert_eq!(report.programs[0].name, "new.exe");
        assert_eq!(
            report
                .new_programs
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            ["new.exe"]
        );
        assert_eq!(report.hosts[0].label, "example.com");
        assert_eq!(report.countries[0].label, "Netherlands");
        assert_eq!(report.alert_total, 3);
        assert_eq!(
            report.alerts[0],
            ("A program goes online for the first time".to_owned(), 2)
        );
        assert_eq!(report.blocked_attempts, 4);
        assert_eq!(report.blocked_programs, ["bad.exe"]);
        assert_eq!(report.connections, 2);
        assert_eq!(report.outages.len(), 1);
        assert_eq!(report.outages[0].seconds, 300);
        assert_eq!(report.new_devices[0].name, "Printer");
        assert!(report.notes.is_empty(), "{:?}", report.notes);

        let html = to_html(&report);
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("new.exe"));
        assert!(!html.contains("http://") && !html.contains("https://"));
        assert!(!html.contains("<script"));
    }

    #[test]
    fn dates_round_trip() {
        let midnight = parse_date("2025-12-19").expect("date");
        assert_eq!(date_text(midnight), "2025-12-19");
        assert_eq!(date_text(midnight + 86_399), "2025-12-19");
        assert_eq!(local_now(midnight).hour, 0);
        assert_eq!(parse_date("2025-13-01"), None);
        assert_eq!(parse_date("yesterday"), None);
    }

    #[test]
    fn html_escapes_names() {
        assert_eq!(esc("<b>&\"'"), "&lt;b&gt;&amp;&quot;&#39;");
    }
}
