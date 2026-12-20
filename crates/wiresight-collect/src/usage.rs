//! Per-program network use over time, to tell programs that use the
//! connection steadily from ones that only burst now and then.
//!
//! Each snapshot adds the bytes every program moved since the last one.
//! Recent history is kept per snapshot for fine detail; older history is
//! kept per minute and, if the user allows, saved to disk.
//!
//! Alongside programs, use is kept per remote address and port
//! ("endpoints"), per minute for two days and per hour after that, so it can
//! be broken down by host, country and service.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use wiresight_core::{AddrScope, Protocol};

use crate::usage_chart::{ChartBuilder, UsageChart};

/// How long fine-grained samples are kept.
const FINE_WINDOW: u64 = 15 * 60;
/// Buckets in a report's series, for sparklines.
const BUCKETS: usize = 60;
/// A bucket counts as active above this rate.
const ACTIVE_RATE: f64 = 2.0 * 1024.0;
/// Programs that moved less than this in a window are called quiet.
const QUIET_BYTES: u64 = 256 * 1024;
/// Endpoint use is kept per minute this long, then per hour.
const ENDPOINT_MINUTES: u64 = 2 * 24 * 60;
/// Most endpoints kept; the ones quiet longest go first.
const MAX_ENDPOINTS: usize = 6000;
/// Most program names remembered per endpoint.
const MAX_ENDPOINT_PROGRAMS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Pattern {
    /// Busy most of the time: the likely cause of a slow connection.
    Sustained,
    /// Busy in stretches.
    Intermittent,
    /// Short bursts well above its average.
    Spiky,
    /// Moved little.
    Quiet,
}

impl Pattern {
    pub fn label(self) -> &'static str {
        match self {
            Pattern::Sustained => "Sustained",
            Pattern::Intermittent => "Intermittent",
            Pattern::Spiky => "Spiky",
            Pattern::Quiet => "Quiet",
        }
    }

    pub fn explain(self) -> &'static str {
        match self {
            Pattern::Sustained => {
                "Busy most of the time in this window. Steady use like this is what \
                 slows a connection down for everything else."
            }
            Pattern::Intermittent => "Busy in stretches, idle in between.",
            Pattern::Spiky => {
                "Short bursts well above its average, idle the rest of the time. \
                 Usually harmless: updates, page loads, syncs."
            }
            Pattern::Quiet => "Moved very little in this window.",
        }
    }
}

/// Which traffic a usage figure counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ReachFilter {
    #[default]
    Both,
    /// Only traffic to and from internet addresses.
    Internet,
    /// Only traffic to and from the local network (and this PC, when
    /// loopback is counted).
    Local,
}

impl ReachFilter {
    pub const ALL: [ReachFilter; 3] =
        [ReachFilter::Both, ReachFilter::Internet, ReachFilter::Local];

    pub fn label(self) -> &'static str {
        match self {
            ReachFilter::Both => "Both",
            ReachFilter::Internet => "Internet",
            ReachFilter::Local => "Local network",
        }
    }

    fn admits(self, ip: IpAddr) -> bool {
        match self {
            ReachFilter::Both => true,
            ReachFilter::Internet => is_internet(ip),
            ReachFilter::Local => !is_internet(ip),
        }
    }
}

fn is_internet(ip: IpAddr) -> bool {
    AddrScope::of(ip) == AddrScope::Public
}

/// Ways to group use other than by program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Breakdown {
    #[default]
    Programs,
    Hosts,
    Countries,
    Services,
    Publishers,
}

impl Breakdown {
    pub const ALL: [Breakdown; 5] = [
        Breakdown::Programs,
        Breakdown::Hosts,
        Breakdown::Countries,
        Breakdown::Services,
        Breakdown::Publishers,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Breakdown::Programs => "Programs",
            Breakdown::Hosts => "Hosts",
            Breakdown::Countries => "Countries",
            Breakdown::Services => "Services",
            Breakdown::Publishers => "Publishers",
        }
    }
}

/// One program's use over a window.
#[derive(Debug, Clone, PartialEq)]
pub struct UsageRow {
    /// Stable identity: the lower-case program path, or the name.
    pub key: String,
    pub name: String,
    pub exe: Option<PathBuf>,
    /// Who signed the program, when known.
    pub publisher: Option<String>,
    pub total_down: u64,
    pub total_up: u64,
    /// Average rate over the whole window, bytes per second.
    pub average: f64,
    /// Highest rate in any one bucket.
    pub peak: f64,
    /// Share of the window, 0 to 1, in which the program was active.
    pub active_share: f32,
    pub pattern: Pattern,
    /// Share of all programs' bytes in the window, 0 to 1.
    pub share: f32,
    /// Rates per bucket, oldest first; download and upload.
    pub series_down: Vec<f32>,
    pub series_up: Vec<f32>,
}

impl UsageRow {
    pub fn total(&self) -> u64 {
        self.total_down + self.total_up
    }
}

/// Use grouped by host, country, service or publisher.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct BreakdownRow {
    /// Stable identity within its breakdown.
    pub key: String,
    pub label: String,
    /// More about it: addresses, the port, or the programs signed.
    pub detail: String,
    pub total_down: u64,
    pub total_up: u64,
    /// Share of all bytes in the breakdown, 0 to 1.
    pub share: f32,
    /// Different remote addresses (or programs, for publishers).
    pub count: usize,
    /// Programs involved, up to a few.
    pub programs: Vec<String>,
}

impl BreakdownRow {
    pub fn total(&self) -> u64 {
        self.total_down + self.total_up
    }
}

/// Bytes one program moved since the previous record.
#[derive(Debug, Clone)]
pub struct Delta {
    pub key: String,
    pub name: String,
    pub exe: Option<PathBuf>,
    pub down: u64,
    pub up: u64,
}

/// Bytes moved with one remote address and port since the previous record.
#[derive(Debug, Clone)]
pub(crate) struct EndpointDelta {
    pub ip: IpAddr,
    pub port: u16,
    pub protocol: Protocol,
    pub host: Option<String>,
    pub program: String,
    pub down: u64,
    pub up: u64,
}

/// `(time, bytes down, bytes up)`.
type Sample = (u64, u64, u64);

#[derive(Debug, Default, Serialize, Deserialize)]
struct Program {
    name: String,
    exe: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    publisher: Option<String>,
    /// `(unix seconds, bytes down, bytes up)` per snapshot, recent only.
    #[serde(skip)]
    fine: VecDeque<Sample>,
    /// The part of `fine` that stayed on the local network or this PC.
    #[serde(skip)]
    fine_local: VecDeque<Sample>,
    /// `(unix minute, bytes down, bytes up)`, only for minutes with traffic.
    minutes: VecDeque<Sample>,
    /// The part of `minutes` that stayed on the local network or this PC.
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    local: VecDeque<Sample>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Endpoint {
    ip: IpAddr,
    port: u16,
    protocol: Protocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    #[serde(default)]
    programs: Vec<String>,
    /// `(unix minute, bytes down, bytes up)`, recent days.
    #[serde(default)]
    minutes: VecDeque<Sample>,
    /// `(unix hour, bytes down, bytes up)`, older days.
    #[serde(default)]
    hours: VecDeque<Sample>,
}

impl Endpoint {
    fn last_active(&self) -> u64 {
        let minute = self.minutes.back().map_or(0, |m| m.0 * 60);
        let hour = self.hours.back().map_or(0, |h| h.0 * 3600);
        minute.max(hour)
    }

    /// Bytes moved between `start` and `end`.
    fn bytes(&self, start: u64, end: u64) -> (u64, u64) {
        let mut down = 0;
        let mut up = 0;
        for &(minute, d, u) in &self.minutes {
            if in_range(minute * 60, start, end) {
                down += d;
                up += u;
            }
        }
        for &(hour, d, u) in &self.hours {
            if in_range(hour * 3600, start, end) {
                down += d;
                up += u;
            }
        }
        (down, up)
    }
}

/// A minute or hour starting at `t` belongs to `start..end`.
fn in_range(t: u64, start: u64, end: u64) -> bool {
    t >= start && t < end
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Saved {
    programs: HashMap<String, Program>,
    #[serde(default)]
    endpoints: HashMap<String, Endpoint>,
}

#[derive(Debug)]
pub(crate) struct UsageHistory {
    programs: HashMap<String, Program>,
    endpoints: HashMap<String, Endpoint>,
    file: Option<PathBuf>,
    retention_days: u32,
    dirty: bool,
}

impl UsageHistory {
    /// Load saved history from `file` if it exists.
    pub(crate) fn load(file: Option<PathBuf>, retention_days: u32) -> Self {
        let saved = file
            .as_deref()
            .filter(|_| retention_days > 0)
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|bytes| serde_json::from_slice::<Saved>(&bytes).ok())
            .unwrap_or_default();
        UsageHistory {
            programs: saved.programs,
            endpoints: saved.endpoints,
            file,
            retention_days,
            dirty: false,
        }
    }

    pub(crate) fn set_retention(&mut self, days: u32) {
        self.retention_days = days;
    }

    /// Add one snapshot's worth of bytes.
    pub(crate) fn record(&mut self, now: u64, deltas: impl IntoIterator<Item = Delta>) {
        let minute = now / 60;
        for delta in deltas {
            if delta.down == 0 && delta.up == 0 {
                continue;
            }
            let program = self.programs.entry(delta.key).or_default();
            program.name = delta.name;
            if delta.exe.is_some() {
                program.exe = delta.exe;
            }
            program.fine.push_back((now, delta.down, delta.up));
            add_to(&mut program.minutes, minute, delta.down, delta.up);
            self.dirty = true;
        }
        self.prune(now);
    }

    /// Add what [`Self::record`] does not know: which part of each
    /// program's bytes stayed on the local network, who signed it, and
    /// which addresses and ports the bytes went to. Programs must have
    /// been recorded first.
    pub(crate) fn record_detail(
        &mut self,
        now: u64,
        local: impl IntoIterator<Item = (String, u64, u64)>,
        publishers: impl IntoIterator<Item = (String, String)>,
        endpoints: impl IntoIterator<Item = EndpointDelta>,
    ) {
        let minute = now / 60;
        for (key, down, up) in local {
            if down == 0 && up == 0 {
                continue;
            }
            if let Some(program) = self.programs.get_mut(&key) {
                program.fine_local.push_back((now, down, up));
                add_to(&mut program.local, minute, down, up);
            }
        }
        for (key, publisher) in publishers {
            if let Some(program) = self.programs.get_mut(&key)
                && program.publisher.as_deref() != Some(publisher.as_str())
            {
                program.publisher = Some(publisher);
                self.dirty = true;
            }
        }
        for delta in endpoints {
            if delta.down == 0 && delta.up == 0 {
                continue;
            }
            let key = format!("{}|{}|{}", delta.ip, delta.port, delta.protocol.label());
            let endpoint = self.endpoints.entry(key).or_insert_with(|| Endpoint {
                ip: delta.ip,
                port: delta.port,
                protocol: delta.protocol,
                host: None,
                programs: Vec::new(),
                minutes: VecDeque::new(),
                hours: VecDeque::new(),
            });
            if delta.host.is_some() {
                endpoint.host = delta.host;
            }
            if !endpoint.programs.contains(&delta.program)
                && endpoint.programs.len() < MAX_ENDPOINT_PROGRAMS
            {
                endpoint.programs.push(delta.program);
            }
            add_to(&mut endpoint.minutes, minute, delta.down, delta.up);
            self.dirty = true;
        }
        self.prune_endpoints(now);
    }

    fn prune(&mut self, now: u64) {
        // In memory, keep at least a day even when nothing is saved.
        let keep_minutes = u64::from(self.retention_days.max(1)) * 24 * 60;
        let oldest_minute = (now / 60).saturating_sub(keep_minutes);
        for program in self.programs.values_mut() {
            for fine in [&mut program.fine, &mut program.fine_local] {
                while fine
                    .front()
                    .is_some_and(|s| now.saturating_sub(s.0) > FINE_WINDOW)
                {
                    fine.pop_front();
                }
            }
            for minutes in [&mut program.minutes, &mut program.local] {
                while minutes.front().is_some_and(|m| m.0 < oldest_minute) {
                    minutes.pop_front();
                }
            }
        }
        self.programs
            .retain(|_, p| !p.fine.is_empty() || !p.minutes.is_empty());
    }

    /// Fold old endpoint minutes into hours, drop what is past retention,
    /// and keep the number of endpoints bounded.
    fn prune_endpoints(&mut self, now: u64) {
        let keep_minutes = u64::from(self.retention_days.max(1)) * 24 * 60;
        let oldest_minute = (now / 60).saturating_sub(keep_minutes);
        let fold_before = (now / 60).saturating_sub(ENDPOINT_MINUTES);
        for endpoint in self.endpoints.values_mut() {
            while let Some(&(minute, d, u)) = endpoint.minutes.front() {
                if minute >= fold_before {
                    break;
                }
                endpoint.minutes.pop_front();
                if minute >= oldest_minute {
                    add_to(&mut endpoint.hours, minute / 60, d, u);
                }
            }
            while endpoint
                .hours
                .front()
                .is_some_and(|h| h.0 * 60 + 59 < oldest_minute)
            {
                endpoint.hours.pop_front();
            }
        }
        self.endpoints
            .retain(|_, e| !e.minutes.is_empty() || !e.hours.is_empty());
        if self.endpoints.len() > MAX_ENDPOINTS {
            let mut by_age: Vec<(u64, String)> = self
                .endpoints
                .iter()
                .map(|(k, e)| (e.last_active(), k.clone()))
                .collect();
            by_age.sort();
            let excess = self.endpoints.len() - MAX_ENDPOINTS;
            for (_, key) in by_age.into_iter().take(excess) {
                self.endpoints.remove(&key);
            }
        }
    }

    /// Save to disk if anything changed and saving is on.
    pub(crate) fn save(&mut self) {
        if !self.dirty {
            return;
        }
        let Some(file) = self.file.as_deref() else {
            return;
        };
        // With saving off, leave any earlier file alone; the user deletes it
        // explicitly with `clear`.
        if self.retention_days == 0 {
            return;
        }
        #[derive(Serialize)]
        struct SavedRef<'a> {
            programs: &'a HashMap<String, Program>,
            endpoints: &'a HashMap<String, Endpoint>,
        }
        if let Ok(bytes) = serde_json::to_vec(&SavedRef {
            programs: &self.programs,
            endpoints: &self.endpoints,
        }) && crate::config::write_atomic(file, &bytes).is_ok()
        {
            self.dirty = false;
        }
    }

    /// Delete all history, in memory and on disk.
    pub(crate) fn clear(&mut self) {
        self.programs.clear();
        self.endpoints.clear();
        if let Some(file) = self.file.as_deref() {
            let _ = std::fs::remove_file(file);
        }
        self.dirty = false;
    }

    /// Unix second of the oldest use kept.
    pub(crate) fn oldest(&self) -> Option<u64> {
        self.programs
            .values()
            .filter_map(|p| p.minutes.front().map(|m| m.0 * 60))
            .min()
    }

    /// Every program's use over the `window` ending at `now`, busiest first.
    pub(crate) fn report(&self, now: u64, window: Duration) -> Vec<UsageRow> {
        let window = window.as_secs().max(60);
        self.report_range(now, now.saturating_sub(window), now, ReachFilter::Both)
    }

    /// Every program's use between `start` and `end`, busiest first,
    /// counting only traffic `reach` admits. `now` is the current time.
    pub(crate) fn report_range(
        &self,
        now: u64,
        start: u64,
        end: u64,
        reach: ReachFilter,
    ) -> Vec<UsageRow> {
        let end = end.max(start + 60);
        let window = end - start;
        let bucket_secs = (window as f64 / BUCKETS as f64).max(1.0);
        // Per-snapshot samples cover the last few minutes only.
        let use_fine = window <= FINE_WINDOW && start + FINE_WINDOW >= now;
        let live = end >= now;

        let mut rows: Vec<UsageRow> = self
            .programs
            .iter()
            .filter_map(|(key, program)| {
                let fill = |fine: &VecDeque<Sample>, minutes: &VecDeque<Sample>| {
                    let mut down = vec![0u64; BUCKETS];
                    let mut up = vec![0u64; BUCKETS];
                    let mut place = |at: u64, d: u64, u: u64| {
                        let i = (((at.saturating_sub(start)) as f64 / bucket_secs) as usize)
                            .min(BUCKETS - 1);
                        down[i] += d;
                        up[i] += u;
                    };
                    if use_fine {
                        for &(at, d, u) in fine {
                            if at >= start && at <= end {
                                place(at, d, u);
                            }
                        }
                    } else {
                        for &(minute, d, u) in minutes {
                            let t = minute * 60;
                            if t >= start && (t < end || (live && t <= end)) {
                                // The middle of the minute, but never after
                                // the end: the current minute is still
                                // filling.
                                place((t + 30).min(end), d, u);
                            }
                        }
                    }
                    (down, up)
                };
                let (mut down, mut up) = match reach {
                    ReachFilter::Local => fill(&program.fine_local, &program.local),
                    _ => fill(&program.fine, &program.minutes),
                };
                if reach == ReachFilter::Internet {
                    let (local_down, local_up) = fill(&program.fine_local, &program.local);
                    for i in 0..BUCKETS {
                        down[i] = down[i].saturating_sub(local_down[i]);
                        up[i] = up[i].saturating_sub(local_up[i]);
                    }
                }
                let total_down: u64 = down.iter().sum();
                let total_up: u64 = up.iter().sum();
                if total_down + total_up == 0 {
                    return None;
                }
                let series_down: Vec<f32> = down
                    .iter()
                    .map(|&b| (b as f64 / bucket_secs) as f32)
                    .collect();
                let series_up: Vec<f32> = up
                    .iter()
                    .map(|&b| (b as f64 / bucket_secs) as f32)
                    .collect();
                let rates: Vec<f64> = down
                    .iter()
                    .zip(&up)
                    .map(|(&d, &u)| (d + u) as f64 / bucket_secs)
                    .collect();
                let peak = rates.iter().copied().fold(0.0, f64::max);
                let average = (total_down + total_up) as f64 / window as f64;
                let active = rates.iter().filter(|&&r| r >= ACTIVE_RATE).count();
                let active_share = active as f32 / BUCKETS as f32;
                Some(UsageRow {
                    key: key.clone(),
                    name: program.name.clone(),
                    exe: program.exe.clone(),
                    publisher: program.publisher.clone(),
                    total_down,
                    total_up,
                    average,
                    peak,
                    active_share,
                    pattern: classify(total_down + total_up, average, peak, active_share),
                    share: 0.0,
                    series_down,
                    series_up,
                })
            })
            .collect();
        let all: u64 = rows.iter().map(UsageRow::total).sum();
        for row in &mut rows {
            row.share = if all > 0 {
                row.total() as f32 / all as f32
            } else {
                0.0
            };
        }
        rows.sort_by(|a, b| b.total().cmp(&a.total()).then(a.name.cmp(&b.name)));
        rows
    }

    /// Use between `start` and `end`, counting only traffic `reach`
    /// admits, shaped for charts. `now` is the current time, `fine_step`
    /// the seconds between snapshots, and `tz_minutes` the local offset
    /// from UTC that buckets line up with.
    pub(crate) fn chart(
        &self,
        now: u64,
        start: u64,
        end: u64,
        reach: ReachFilter,
        fine_step: u64,
        tz_minutes: i32,
    ) -> UsageChart {
        let end = end.max(start + 60);
        let window = end - start;
        // The same choice of detail as `report_range`.
        let use_fine = window <= FINE_WINDOW && start + FINE_WINDOW >= now;
        let live = end >= now;
        let step = if use_fine { fine_step.max(1) } else { 60 };
        let mut chart = ChartBuilder::new(start, end, step, tz_minutes);
        // Records as `(time placed, down, up)`.
        let records = |fine: &VecDeque<Sample>, minutes: &VecDeque<Sample>| -> Vec<Sample> {
            if use_fine {
                fine.iter()
                    .filter(|s| s.0 >= start && s.0 <= end)
                    .copied()
                    .collect()
            } else {
                minutes
                    .iter()
                    .filter(|m| {
                        let t = m.0 * 60;
                        t >= start && (t < end || (live && t <= end))
                    })
                    .map(|&(minute, d, u)| ((minute * 60 + 30).min(end), d, u))
                    .collect()
            }
        };
        for (key, program) in &self.programs {
            let list = match reach {
                ReachFilter::Local => records(&program.fine_local, &program.local),
                ReachFilter::Both => records(&program.fine, &program.minutes),
                ReachFilter::Internet => {
                    let mut local: HashMap<u64, (u64, u64)> = HashMap::new();
                    for (at, d, u) in records(&program.fine_local, &program.local) {
                        let e = local.entry(at).or_default();
                        e.0 += d;
                        e.1 += u;
                    }
                    records(&program.fine, &program.minutes)
                        .into_iter()
                        .map(|(at, d, u)| {
                            let (ld, lu) = local.remove(&at).unwrap_or_default();
                            (at, d.saturating_sub(ld), u.saturating_sub(lu))
                        })
                        .collect()
                }
            };
            for (at, d, u) in list {
                chart.add(key, &program.name, at, d, u);
            }
        }
        chart.finish()
    }

    /// Use between `start` and `end` grouped `by` host, country, service or
    /// publisher (for programs, see [`Self::report_range`]). `country`
    /// names an address's country.
    pub(crate) fn breakdown(
        &self,
        now: u64,
        start: u64,
        end: u64,
        reach: ReachFilter,
        by: Breakdown,
        country: &dyn Fn(IpAddr) -> Option<String>,
    ) -> Vec<BreakdownRow> {
        if matches!(by, Breakdown::Publishers | Breakdown::Programs) {
            let rows = self.report_range(now, start, end, reach);
            return match by {
                Breakdown::Publishers => by_publisher(&rows),
                _ => rows
                    .iter()
                    .map(|r| BreakdownRow {
                        key: r.key.clone(),
                        label: r.name.clone(),
                        detail: r
                            .exe
                            .as_ref()
                            .map_or(String::new(), |e| e.display().to_string()),
                        total_down: r.total_down,
                        total_up: r.total_up,
                        share: r.share,
                        count: 1,
                        programs: vec![r.name.clone()],
                    })
                    .collect(),
            };
        }
        struct Group {
            label: String,
            detail: String,
            down: u64,
            up: u64,
            ips: BTreeSet<IpAddr>,
            programs: BTreeSet<String>,
        }
        let mut groups: HashMap<String, Group> = HashMap::new();
        for endpoint in self.endpoints.values() {
            if !reach.admits(endpoint.ip) {
                continue;
            }
            let (down, up) = endpoint.bytes(start, end);
            if down + up == 0 {
                continue;
            }
            let (key, label, detail) = match by {
                Breakdown::Hosts => match &endpoint.host {
                    Some(host) => (host.to_lowercase(), host.clone(), String::new()),
                    None => {
                        let ip = endpoint.ip.to_string();
                        (ip.clone(), ip, String::new())
                    }
                },
                Breakdown::Countries => {
                    if is_internet(endpoint.ip) {
                        let name = country(endpoint.ip).filter(|c| !c.is_empty());
                        match name {
                            Some(name) => (name.to_lowercase(), name, String::new()),
                            None => ("?".into(), "Unknown".into(), String::new()),
                        }
                    } else {
                        (
                            "~local".into(),
                            "Local network and this PC".into(),
                            String::new(),
                        )
                    }
                }
                _ => {
                    let (key, label) = service_group(endpoint.port, endpoint.protocol);
                    let detail = if key.starts_with('~') {
                        "Ports 49152 and up, chosen at random by programs".to_owned()
                    } else {
                        format!("{} {}", endpoint.protocol.label(), endpoint.port)
                    };
                    (key, label, detail)
                }
            };
            let group = groups.entry(key).or_insert_with(|| Group {
                label,
                detail,
                down: 0,
                up: 0,
                ips: BTreeSet::new(),
                programs: BTreeSet::new(),
            });
            group.down += down;
            group.up += up;
            group.ips.insert(endpoint.ip);
            group.programs.extend(endpoint.programs.iter().cloned());
        }
        let mut rows: Vec<BreakdownRow> = groups
            .into_iter()
            .map(|(key, g)| {
                let detail = if by == Breakdown::Hosts {
                    let mut shown: Vec<String> =
                        g.ips.iter().take(3).map(|ip| ip.to_string()).collect();
                    if g.ips.len() > 3 {
                        shown.push(format!("and {} more", g.ips.len() - 3));
                    }
                    let shown = shown.join(", ");
                    // An unnamed host is its own address.
                    if shown == g.label {
                        String::new()
                    } else {
                        shown
                    }
                } else {
                    g.detail
                };
                BreakdownRow {
                    key,
                    label: g.label,
                    detail,
                    total_down: g.down,
                    total_up: g.up,
                    share: 0.0,
                    count: g.ips.len(),
                    programs: g.programs.into_iter().collect(),
                }
            })
            .collect();
        finish(&mut rows);
        rows
    }

    /// Total bytes down and up between each pair of neighbouring
    /// `bounds` (Unix seconds, ascending).
    pub(crate) fn totals_between(&self, bounds: &[u64]) -> Vec<(u64, u64)> {
        let mut out = vec![(0u64, 0u64); bounds.len().saturating_sub(1)];
        if out.is_empty() {
            return out;
        }
        for program in self.programs.values() {
            for &(minute, d, u) in &program.minutes {
                let t = minute * 60;
                let slot = bounds.partition_point(|&b| b <= t);
                if slot == 0 || slot > out.len() {
                    continue;
                }
                out[slot - 1].0 += d;
                out[slot - 1].1 += u;
            }
        }
        out
    }

    /// Each program's first minute of use kept: (key, name, exe, Unix
    /// second).
    pub(crate) fn first_use(&self) -> Vec<(String, String, Option<PathBuf>, u64)> {
        self.programs
            .iter()
            .filter_map(|(key, p)| {
                let first = p.minutes.front()?.0 * 60;
                Some((key.clone(), p.name.clone(), p.exe.clone(), first))
            })
            .collect()
    }
}

fn add_to(series: &mut VecDeque<Sample>, at: u64, down: u64, up: u64) {
    match series.back_mut() {
        Some(last) if last.0 == at => {
            last.1 += down;
            last.2 += up;
        }
        _ => series.push_back((at, down, up)),
    }
}

/// Shares, then busiest first.
fn finish(rows: &mut [BreakdownRow]) {
    let all: u64 = rows.iter().map(BreakdownRow::total).sum();
    for row in rows.iter_mut() {
        row.share = if all > 0 {
            row.total() as f32 / all as f32
        } else {
            0.0
        };
    }
    rows.sort_by(|a, b| b.total().cmp(&a.total()).then(a.label.cmp(&b.label)));
}

/// Programs' use grouped by who signed them.
pub fn by_publisher(rows: &[UsageRow]) -> Vec<BreakdownRow> {
    let mut groups: HashMap<String, BreakdownRow> = HashMap::new();
    for row in rows {
        let (key, label) = match row.publisher.as_deref().filter(|p| !p.is_empty()) {
            Some(p) => (p.to_lowercase(), p.to_owned()),
            None => ("~".to_owned(), "Unsigned or not known".to_owned()),
        };
        let group = groups.entry(key.clone()).or_insert_with(|| BreakdownRow {
            key,
            label,
            ..BreakdownRow::default()
        });
        group.total_down += row.total_down;
        group.total_up += row.total_up;
        group.count += 1;
        if !group.programs.contains(&row.name) {
            group.programs.push(row.name.clone());
        }
    }
    let mut rows: Vec<BreakdownRow> = groups
        .into_values()
        .map(|mut g| {
            g.detail = g.programs.join(", ");
            g
        })
        .collect();
    finish(&mut rows);
    rows
}

/// Well-known services by port and protocol.
const SERVICES: &[(u16, Option<Protocol>, &str)] = &[
    (20, Some(Protocol::Tcp), "FTP data"),
    (21, Some(Protocol::Tcp), "FTP"),
    (22, Some(Protocol::Tcp), "SSH"),
    (23, Some(Protocol::Tcp), "Telnet"),
    (25, Some(Protocol::Tcp), "Mail (SMTP)"),
    (53, None, "DNS"),
    (67, Some(Protocol::Udp), "DHCP"),
    (68, Some(Protocol::Udp), "DHCP"),
    (80, Some(Protocol::Tcp), "HTTP"),
    (110, Some(Protocol::Tcp), "Mail (POP3)"),
    (123, Some(Protocol::Udp), "Time (NTP)"),
    (135, Some(Protocol::Tcp), "Windows RPC"),
    (137, Some(Protocol::Udp), "NetBIOS"),
    (138, Some(Protocol::Udp), "NetBIOS"),
    (139, Some(Protocol::Tcp), "NetBIOS"),
    (143, Some(Protocol::Tcp), "Mail (IMAP)"),
    (161, Some(Protocol::Udp), "SNMP"),
    (389, None, "LDAP"),
    (443, Some(Protocol::Tcp), "HTTPS"),
    (443, Some(Protocol::Udp), "QUIC (HTTP/3)"),
    (445, Some(Protocol::Tcp), "File sharing (SMB)"),
    (465, Some(Protocol::Tcp), "Mail (SMTPS)"),
    (500, Some(Protocol::Udp), "VPN (IPsec)"),
    (554, None, "Streaming (RTSP)"),
    (587, Some(Protocol::Tcp), "Mail (submission)"),
    (636, Some(Protocol::Tcp), "LDAPS"),
    (853, None, "DNS over TLS"),
    (993, Some(Protocol::Tcp), "Mail (IMAPS)"),
    (995, Some(Protocol::Tcp), "Mail (POP3S)"),
    (1194, None, "VPN (OpenVPN)"),
    (1883, Some(Protocol::Tcp), "MQTT"),
    (1900, Some(Protocol::Udp), "SSDP (UPnP)"),
    (3074, None, "Xbox Live"),
    (3389, None, "Remote Desktop"),
    (3478, None, "STUN / TURN (calls)"),
    (3479, None, "STUN / TURN (calls)"),
    (4500, Some(Protocol::Udp), "VPN (IPsec)"),
    (5060, None, "SIP (calls)"),
    (5222, Some(Protocol::Tcp), "XMPP (chat)"),
    (5228, Some(Protocol::Tcp), "Google push"),
    (5353, Some(Protocol::Udp), "mDNS"),
    (5355, Some(Protocol::Udp), "LLMNR"),
    (7680, Some(Protocol::Tcp), "Windows Update sharing"),
    (8080, Some(Protocol::Tcp), "HTTP (alternate)"),
    (8443, Some(Protocol::Tcp), "HTTPS (alternate)"),
    (8883, Some(Protocol::Tcp), "MQTT over TLS"),
    (27015, None, "Steam"),
    (51820, Some(Protocol::Udp), "VPN (WireGuard)"),
];

/// Name of the well-known service on `port`, if there is one.
pub fn service_name(port: u16, protocol: Protocol) -> Option<&'static str> {
    SERVICES
        .iter()
        .find(|(p, proto, _)| *p == port && proto.is_none_or(|x| x == protocol))
        .map(|s| s.2)
}

/// The group a remote port falls in for the Services breakdown: (key,
/// label).
fn service_group(port: u16, protocol: Protocol) -> (String, String) {
    match service_name(port, protocol) {
        Some(name) => (name.to_lowercase(), name.to_owned()),
        None if port >= 49_152 => ("~high".into(), "Other (high ports)".into()),
        None => (
            format!("{}-{port}", protocol.label()),
            format!("{} port {port}", protocol.label()),
        ),
    }
}

fn classify(total: u64, average: f64, peak: f64, active_share: f32) -> Pattern {
    if total < QUIET_BYTES {
        Pattern::Quiet
    } else if active_share >= 0.6 {
        Pattern::Sustained
    } else if active_share <= 0.25 && peak >= 4.0 * average {
        Pattern::Spiky
    } else {
        Pattern::Intermittent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delta(key: &str, down: u64) -> Delta {
        Delta {
            key: key.into(),
            name: key.into(),
            exe: None,
            down,
            up: 0,
        }
    }

    fn endpoint(
        ip: &str,
        port: u16,
        protocol: Protocol,
        host: Option<&str>,
        down: u64,
    ) -> EndpointDelta {
        EndpointDelta {
            ip: ip.parse().expect("ip"),
            port,
            protocol,
            host: host.map(str::to_owned),
            program: "app".into(),
            down,
            up: 0,
        }
    }

    #[test]
    fn tells_steady_from_spiky() {
        let mut history = UsageHistory::load(None, 0);
        let start = 1_700_000_000;
        for t in 0..600u64 {
            let now = start + t;
            let mut deltas = vec![delta("steady", 200 * 1024)];
            if t % 120 == 0 {
                deltas.push(delta("spiky", 20 * 1024 * 1024));
            }
            history.record(now, deltas);
        }
        let rows = history.report(start + 599, Duration::from_secs(600));
        let steady = rows.iter().find(|r| r.key == "steady").expect("steady");
        let spiky = rows.iter().find(|r| r.key == "spiky").expect("spiky");
        assert_eq!(steady.pattern, Pattern::Sustained);
        assert_eq!(spiky.pattern, Pattern::Spiky);
        assert!(steady.active_share > 0.9);
        assert!(spiky.peak > steady.peak);
        assert!((rows.iter().map(|r| r.share).sum::<f32>() - 1.0).abs() < 0.01);
        assert_eq!(steady.series_down.len(), BUCKETS);
    }

    #[test]
    fn long_windows_use_minute_buckets_and_prune() {
        let mut history = UsageHistory::load(None, 1);
        let start = 1_700_000_000;
        history.record(start, vec![delta("a", 10 * 1024 * 1024)]);
        history.record(start + 3600, vec![delta("a", 10 * 1024 * 1024)]);
        let rows = history.report(start + 3600, Duration::from_secs(2 * 3600));
        assert_eq!(rows[0].total_down, 20 * 1024 * 1024);
        // Two days later everything has aged out.
        history.record(start + 2 * 86_400, vec![]);
        assert!(
            history
                .report(start + 2 * 86_400, Duration::from_secs(86_400))
                .is_empty()
        );
    }

    #[test]
    fn charts_by_reach_and_range() {
        let mut history = UsageHistory::load(None, 1);
        let start = 1_700_000_000 - 1_700_000_000 % 3600;
        history.record(start + 90, vec![delta("a", 1000)]);
        history.record_detail(start + 90, [("a".to_owned(), 400, 0)], [], []);
        history.record(start + 1290, vec![delta("b", 3000)]);
        // An hour later only the minutes remain.
        let now = start + 3600;
        let chart = history.chart(now, start, now, ReachFilter::Both, 2, 0);
        assert_eq!(chart.buckets.len(), 12);
        assert_eq!(chart.sample_secs, 60);
        assert_eq!(chart.buckets[0].down, 1000);
        assert_eq!(chart.buckets[4].down, 3000);
        assert_eq!(chart.programs[0].key, "b");
        let local = history.chart(now, start, now, ReachFilter::Local, 2, 0);
        assert_eq!(local.down(), 400);
        let internet = history.chart(now, start, now, ReachFilter::Internet, 2, 0);
        assert_eq!(internet.buckets[0].down, 600);
        assert_eq!(internet.down(), 3600);
        // A past range uses the minutes too.
        let part = history.chart(now, start, start + 300, ReachFilter::Both, 2, 0);
        assert_eq!(part.down(), 1000);
        assert_eq!(part.buckets.len(), 20);
    }

    #[test]
    fn saves_and_loads() {
        let file =
            std::env::temp_dir().join(format!("wiresight-usage-{}.json", std::process::id()));
        let mut history = UsageHistory::load(Some(file.clone()), 7);
        let now = 1_700_000_000;
        history.record(now, vec![delta("a", 5 * 1024 * 1024)]);
        history.record_detail(
            now,
            [],
            [],
            [endpoint(
                "8.8.8.8",
                443,
                Protocol::Tcp,
                None,
                5 * 1024 * 1024,
            )],
        );
        history.save();
        let loaded = UsageHistory::load(Some(file.clone()), 7);
        let _ = std::fs::remove_file(&file);
        let rows = loaded.report(now + 120, Duration::from_secs(3600));
        assert_eq!(rows[0].total_down, 5 * 1024 * 1024);
        let hosts = loaded.breakdown(
            now + 120,
            now - 60,
            now + 120,
            ReachFilter::Both,
            Breakdown::Hosts,
            &|_| None,
        );
        assert_eq!(hosts[0].total_down, 5 * 1024 * 1024);
    }

    #[test]
    fn separates_internet_from_local_network() {
        let mut history = UsageHistory::load(None, 7);
        let now = 1_700_000_000;
        history.record(now, vec![delta("a", 1000), delta("b", 300)]);
        history.record_detail(now, [("a".to_owned(), 400, 0)], [], []);
        let range = |reach| {
            history
                .report_range(now + 3600, now - 60, now + 60, reach)
                .into_iter()
                .map(|r| (r.key, r.total_down))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            range(ReachFilter::Both),
            [("a".into(), 1000), ("b".into(), 300)]
        );
        assert_eq!(
            range(ReachFilter::Internet),
            [("a".into(), 600), ("b".into(), 300)]
        );
        assert_eq!(range(ReachFilter::Local), [("a".into(), 400)]);
    }

    #[test]
    fn breaks_down_by_host_country_service_and_publisher() {
        let mut history = UsageHistory::load(None, 30);
        let now = 1_700_000_000;
        history.record(now, vec![delta("a", 1000), delta("b", 500)]);
        history.record_detail(
            now,
            [],
            [("a".to_owned(), "Contoso Ltd".to_owned())],
            [
                endpoint(
                    "93.184.216.34",
                    443,
                    Protocol::Tcp,
                    Some("example.com"),
                    600,
                ),
                endpoint(
                    "93.184.216.35",
                    443,
                    Protocol::Udp,
                    Some("Example.com"),
                    300,
                ),
                endpoint("8.8.8.8", 53, Protocol::Udp, None, 50),
                endpoint("192.168.1.2", 445, Protocol::Tcp, None, 100),
                endpoint("203.0.113.5", 50_000, Protocol::Udp, None, 10),
            ],
        );
        let (start, end) = (now - 60, now + 60);
        let country = |ip: IpAddr| match ip.to_string().as_str() {
            "8.8.8.8" => Some("United States".to_owned()),
            s if s.starts_with("93.") => Some("Netherlands".to_owned()),
            _ => None,
        };
        let get = |reach, by| history.breakdown(now, start, end, reach, by, &country);

        let hosts = get(ReachFilter::Both, Breakdown::Hosts);
        // Names differing only in case are one host.
        assert!(hosts[0].label.eq_ignore_ascii_case("example.com"));
        assert_eq!(hosts[0].total_down, 900);
        assert_eq!(hosts[0].count, 2);
        assert_eq!(hosts.len(), 4);

        let countries = get(ReachFilter::Internet, Breakdown::Countries);
        let names: Vec<_> = countries
            .iter()
            .map(|r| (r.label.as_str(), r.total_down))
            .collect();
        assert_eq!(
            names,
            [("Netherlands", 900), ("United States", 50), ("Unknown", 10)]
        );
        let local = get(ReachFilter::Local, Breakdown::Countries);
        assert_eq!(local.len(), 1);
        assert_eq!(local[0].total_down, 100);

        let services = get(ReachFilter::Both, Breakdown::Services);
        let names: Vec<_> = services.iter().map(|r| r.label.as_str()).collect();
        assert_eq!(
            names,
            [
                "HTTPS",
                "QUIC (HTTP/3)",
                "File sharing (SMB)",
                "DNS",
                "Other (high ports)"
            ]
        );
        assert!((services.iter().map(|r| r.share).sum::<f32>() - 1.0).abs() < 0.01);

        let publishers = get(ReachFilter::Both, Breakdown::Publishers);
        assert_eq!(publishers[0].label, "Contoso Ltd");
        assert_eq!(publishers[1].label, "Unsigned or not known");
        assert_eq!(publishers[1].programs, ["b"]);
    }

    #[test]
    fn old_endpoint_minutes_fold_into_hours() {
        let mut history = UsageHistory::load(None, 30);
        let start = 1_700_000_000;
        history.record_detail(
            start,
            [],
            [],
            [endpoint("8.8.8.8", 443, Protocol::Tcp, None, 100)],
        );
        history.record_detail(
            start + 3 * 86_400,
            [],
            [],
            [endpoint("8.8.8.8", 443, Protocol::Tcp, None, 50)],
        );
        let e = history.endpoints.values().next().expect("endpoint");
        assert_eq!(e.hours.len(), 1);
        assert_eq!(e.minutes.len(), 1);
        let day = history.breakdown(
            start + 3 * 86_400,
            start - 3600,
            start + 3600,
            ReachFilter::Both,
            Breakdown::Hosts,
            &|_| None,
        );
        assert_eq!(day[0].total_down, 100);
    }

    #[test]
    fn totals_between_bounds() {
        let mut history = UsageHistory::load(None, 30);
        let day = 86_400;
        let start = 1_700_006_400 - 1_700_006_400 % day;
        history.record(start + 10, vec![delta("a", 100)]);
        history.record(start + day + 10, vec![delta("a", 50), delta("b", 5)]);
        let totals = history.totals_between(&[start, start + day, start + 2 * day]);
        assert_eq!(totals, [(100, 0), (55, 0)]);
    }
}
