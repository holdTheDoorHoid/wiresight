//! Connection history: a record of every connection Wiresight saw, kept on
//! this PC so it can be searched later ("which programs talked to that
//! address last Tuesday?").
//!
//! There is one record per program, remote address, remote port and
//! protocol for each run of the app, updated while the connection stays
//! open. Records are saved in daily files in
//! `%LOCALAPPDATA%\Wiresight\connections`, kept for a number of days and
//! within a size cap. Nothing is recorded for programs the incognito
//! settings exclude.

mod files;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use wiresight_core::{AddrScope, Protocol};

use crate::reports::{Extras, Period, Report};
use crate::usage::{Breakdown, BreakdownRow, ReachFilter, UsageHistory, UsageRow};

pub(crate) use files::days_from_civil;

/// Records kept in memory for the current run; quiet ones that are already
/// saved make room for new ones.
const MAX_SESSION_RECORDS: usize = 20_000;
/// Most records a search returns.
pub const MAX_RESULTS: usize = 50_000;
/// How often changed records are written to disk, in seconds.
const FLUSH_EVERY: u64 = 60;
/// How often old files are deleted, in seconds.
const PRUNE_EVERY: u64 = 3600;
/// How often the firewall's block log is read, in seconds.
const BLOCKS_EVERY: u64 = 30;
/// A record not seen for this long may leave memory once saved.
const EVICT_AFTER: u64 = 3600;

/// Where the other end of a connection is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Reach {
    ThisPc,
    Local,
    Internet,
}

impl Reach {
    pub const ALL: [Reach; 3] = [Reach::Internet, Reach::Local, Reach::ThisPc];

    pub fn of(ip: IpAddr) -> Reach {
        match AddrScope::of(ip) {
            AddrScope::Public => Reach::Internet,
            AddrScope::Local => Reach::Local,
            AddrScope::Loopback | AddrScope::Unspecified => Reach::ThisPc,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Reach::ThisPc => "This PC",
            Reach::Local => "Local network",
            Reach::Internet => "Internet",
        }
    }
}

/// One connection: a program talking to one remote port, during one run of
/// the app. Field names are short to keep the files small.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Unique across runs.
    pub id: u64,
    #[serde(rename = "p")]
    pub program: String,
    #[serde(rename = "x", default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<PathBuf>,
    /// Latest process ID; 0 when unknown (firewall blocks).
    #[serde(default)]
    pub pid: u32,
    #[serde(rename = "pr")]
    pub protocol: Protocol,
    /// This PC's end, when known.
    #[serde(rename = "l", default, skip_serializing_if = "Option::is_none")]
    pub local: Option<SocketAddr>,
    #[serde(rename = "r")]
    pub remote: IpAddr,
    /// Remote port (for blocked incoming attempts, the local port).
    #[serde(rename = "rp")]
    pub port: u16,
    #[serde(rename = "h", default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(rename = "re")]
    pub reach: Reach,
    /// Two-letter country code, when the address databases knew it.
    #[serde(rename = "c", default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Unix seconds.
    #[serde(rename = "f")]
    pub first_seen: u64,
    #[serde(rename = "t")]
    pub last_seen: u64,
    /// Bytes measured; zero when traffic was not measured.
    #[serde(rename = "d", default)]
    pub down: u64,
    #[serde(rename = "u", default)]
    pub up: u64,
    /// Attempts the firewall blocked; zero if none were logged.
    #[serde(rename = "b", default, skip_serializing_if = "is_zero")]
    pub blocked: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl Record {
    pub fn total(&self) -> u64 {
        self.down + self.up
    }

    /// "Blocked" if the firewall logged a block, else "Allowed".
    pub fn verdict(&self) -> &'static str {
        if self.blocked > 0 {
            "Blocked"
        } else {
            "Allowed"
        }
    }

    /// Whether any text field contains `needle`, which must be lower case.
    pub fn matches(&self, needle: &str) -> bool {
        needle.is_empty()
            || self.program.to_lowercase().contains(needle)
            || self
                .exe
                .as_ref()
                .is_some_and(|e| e.to_string_lossy().to_lowercase().contains(needle))
            || self
                .host
                .as_ref()
                .is_some_and(|h| h.to_lowercase().contains(needle))
            || self.remote.to_string().contains(needle)
            || self.port.to_string() == needle
            || self
                .country
                .as_ref()
                .is_some_and(|c| c.to_lowercase() == needle)
    }
}

/// How connection history is kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Record connections at all.
    pub enabled: bool,
    /// Days of history kept on disk; zero keeps this run's in memory only.
    pub keep_days: u32,
    /// Most megabytes the files may take together.
    pub max_mb: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            enabled: true,
            keep_days: 30,
            max_mb: 200,
        }
    }
}

impl Settings {
    pub const MAX_DAYS: u32 = 365;

    pub fn sanitized(&self) -> Settings {
        Settings {
            enabled: self.enabled,
            keep_days: self.keep_days.min(Self::MAX_DAYS),
            max_mb: self.max_mb.clamp(5, 5000),
        }
    }

    /// History is written to disk.
    pub fn saves(&self) -> bool {
        self.enabled && self.keep_days > 0
    }

    fn cap_bytes(&self) -> u64 {
        u64::from(self.max_mb) * 1024 * 1024
    }
}

/// What the collector saw of one connection in one snapshot.
#[derive(Debug, Clone)]
pub(crate) struct Sighting {
    pub program: String,
    pub exe: Option<PathBuf>,
    pub pid: u32,
    pub protocol: Protocol,
    pub local: Option<SocketAddr>,
    pub remote: SocketAddr,
    pub host: Option<String>,
    pub reach: Reach,
    pub at: u64,
    /// Bytes since the previous snapshot.
    pub down: u64,
    pub up: u64,
    /// Firewall blocks so far (a running total), and when the first was.
    pub blocked: u64,
    pub first: Option<u64>,
}

/// A search of the history.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Query {
    /// Unix seconds; records active at any time in `from..=to` match.
    pub from: u64,
    pub to: u64,
    /// Program, path, host name, address, port or country code.
    pub text: String,
    pub reach: Option<Reach>,
    pub blocked_only: bool,
}

/// What a search found, most recently active first.
#[derive(Debug, Clone, Default)]
pub struct Results {
    pub records: Vec<Record>,
    /// More matched than [`MAX_RESULTS`].
    pub truncated: bool,
}

/// Looks up the country code of an address, if known.
pub type CountryFn = Arc<dyn Fn(IpAddr) -> Option<String> + Send + Sync>;

type Key = (String, IpAddr, u16, Protocol);

/// The usage-history identity of a program, as in the collector.
fn program_key(name: &str, exe: Option<&Path>) -> String {
    match exe {
        Some(exe) => exe.to_string_lossy().to_lowercase(),
        None => format!("name:{}", name.to_lowercase()),
    }
}

/// This run's records, and the files of earlier ones.
pub(crate) struct ConnHistory {
    /// `None` keeps everything in memory.
    dir: Option<PathBuf>,
    /// The firewall's block log, read to mark blocked connections.
    block_log: Option<PathBuf>,
    settings: Settings,
    /// When this run started; also the high part of record ids.
    session: u64,
    next_seq: u64,
    index: HashMap<Key, usize>,
    records: Vec<Record>,
    dirty: Vec<bool>,
    last_flush: u64,
    last_prune: u64,
    last_blocks: u64,
    country: Option<CountryFn>,
}

impl std::fmt::Debug for ConnHistory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnHistory")
            .field("dir", &self.dir)
            .field("records", &self.records.len())
            .finish_non_exhaustive()
    }
}

impl ConnHistory {
    /// `data` is the app's data folder; `None` keeps history in memory.
    pub(crate) fn new(data: Option<&Path>, settings: Settings, now: u64) -> Self {
        ConnHistory {
            dir: data.map(|d| d.join("connections")),
            block_log: data.map(|d| d.join("firewall-log.json")),
            settings: settings.sanitized(),
            session: now,
            next_seq: 0,
            index: HashMap::new(),
            records: Vec::new(),
            dirty: Vec::new(),
            last_flush: now,
            last_prune: 0,
            last_blocks: 0,
            country: None,
        }
    }

    pub(crate) fn set_settings(&mut self, settings: Settings) {
        self.settings = settings.sanitized();
    }

    pub(crate) fn set_country_lookup(&mut self, lookup: Option<CountryFn>) {
        self.country = lookup;
    }

    /// Folder searched for saved days, when history is saved.
    fn saved_dir(&self) -> Option<PathBuf> {
        self.dir.clone().filter(|_| self.settings.saves())
    }

    /// Add or update the record for one sighting.
    pub(crate) fn observe(&mut self, s: Sighting) {
        if !self.settings.enabled {
            return;
        }
        let key: Key = (
            program_key(&s.program, s.exe.as_deref()),
            s.remote.ip(),
            s.remote.port(),
            s.protocol,
        );
        let i = match self.index.get(&key) {
            Some(&i) => i,
            None => {
                if self.records.len() >= MAX_SESSION_RECORDS {
                    self.evict(s.at);
                    if self.records.len() >= MAX_SESSION_RECORDS {
                        return;
                    }
                }
                let id = self.session * 1_000_000 + self.next_seq % 1_000_000;
                self.next_seq += 1;
                self.records.push(Record {
                    id,
                    program: s.program.clone(),
                    exe: s.exe.clone(),
                    pid: s.pid,
                    protocol: s.protocol,
                    local: s.local,
                    remote: s.remote.ip(),
                    port: s.remote.port(),
                    host: None,
                    reach: s.reach,
                    country: None,
                    first_seen: s.first.unwrap_or(s.at).min(s.at),
                    last_seen: s.at,
                    down: 0,
                    up: 0,
                    blocked: 0,
                });
                self.dirty.push(true);
                self.index.insert(key, self.records.len() - 1);
                self.records.len() - 1
            }
        };
        let r = &mut self.records[i];
        r.last_seen = r.last_seen.max(s.at);
        if let Some(first) = s.first {
            r.first_seen = r.first_seen.min(first);
        }
        if s.pid != 0 {
            r.pid = s.pid;
        }
        if s.local.is_some() {
            r.local = s.local;
        }
        if s.host.is_some() {
            r.host = s.host;
        }
        if r.country.is_none()
            && r.reach == Reach::Internet
            && let Some(lookup) = &self.country
        {
            r.country = lookup(r.remote);
        }
        r.down = r.down.saturating_add(s.down);
        r.up = r.up.saturating_add(s.up);
        r.blocked = r.blocked.max(s.blocked);
        self.dirty[i] = true;
    }

    /// Drop saved records that have been quiet for a while.
    fn evict(&mut self, now: u64) {
        if !self.settings.saves() {
            return;
        }
        let mut kept = Vec::with_capacity(self.records.len());
        let mut dirty = Vec::with_capacity(self.records.len());
        for (r, d) in self.records.drain(..).zip(self.dirty.drain(..)) {
            if d || r.last_seen + EVICT_AFTER > now {
                kept.push(r);
                dirty.push(d);
            }
        }
        self.records = kept;
        self.dirty = dirty;
        self.index = self
            .records
            .iter()
            .enumerate()
            .map(|(i, r)| {
                (
                    (
                        program_key(&r.program, r.exe.as_deref()),
                        r.remote,
                        r.port,
                        r.protocol,
                    ),
                    i,
                )
            })
            .collect();
    }

    /// Mark connections the firewall blocked, from its saved log. `records`
    /// says whether a program may be recorded (incognito).
    pub(crate) fn read_blocks(&mut self, now: u64, records: impl Fn(&str, Option<&Path>) -> bool) {
        if now < self.last_blocks + BLOCKS_EVERY || !self.settings.enabled {
            return;
        }
        self.last_blocks = now;
        let Some(path) = &self.block_log else { return };
        let Some(log) = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<crate::firewall::BlockLog>(&b).ok())
        else {
            return;
        };
        let session = self.session;
        let sightings: Vec<Sighting> = log
            .entries()
            .iter()
            .filter(|b| b.last >= session)
            .filter_map(|b| {
                let remote = b.remote?;
                let protocol = match b.protocol {
                    6 => Protocol::Tcp,
                    17 => Protocol::Udp,
                    _ => return None,
                };
                let program = b.name();
                if !records(&program, b.program.as_deref()) {
                    return None;
                }
                Some(Sighting {
                    program,
                    exe: b.program.clone(),
                    pid: 0,
                    protocol,
                    local: None,
                    remote: SocketAddr::new(remote, b.port),
                    host: None,
                    reach: Reach::of(remote),
                    at: b.last,
                    down: 0,
                    up: 0,
                    blocked: b.count.max(1),
                    first: Some(b.first.max(session)),
                })
            })
            .collect();
        for s in sightings {
            self.observe(s);
        }
    }

    /// Save changed records now and then, and delete old files.
    pub(crate) fn tick(&mut self, now: u64) {
        if now >= self.last_flush + FLUSH_EVERY {
            self.flush(now);
        }
    }

    /// Write changed records to their daily files.
    pub(crate) fn flush(&mut self, now: u64) {
        self.last_flush = now;
        let Some(dir) = self.saved_dir() else {
            return;
        };
        let cap = self.settings.cap_bytes();
        let mut by_day: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
        for (i, r) in self.records.iter().enumerate() {
            if self.dirty[i] {
                by_day.entry(r.first_seen / files::DAY).or_default().push(i);
            }
        }
        for (day, indexes) in by_day {
            if files::write_day(&dir, day, indexes.iter().map(|&i| &self.records[i]), cap).is_ok() {
                for i in indexes {
                    self.dirty[i] = false;
                }
            }
        }
        if now >= self.last_prune + PRUNE_EVERY {
            self.last_prune = now;
            files::prune(&dir, now / files::DAY, self.settings.keep_days, cap);
        }
    }

    /// Forget everything, in memory and on disk.
    pub(crate) fn clear(&mut self) {
        self.records.clear();
        self.dirty.clear();
        self.index.clear();
        if let Some(dir) = &self.dir {
            files::remove_all(dir);
        }
    }

    /// This run's records and the folder of saved ones, for a search that
    /// runs without holding the lock.
    fn search_inputs(&self) -> (Option<PathBuf>, Vec<Record>, u64) {
        (
            self.saved_dir(),
            self.records.clone(),
            self.settings.cap_bytes(),
        )
    }
}

/// Search saved days in `dir` and this run's `session` records.
pub(crate) fn search(dir: Option<&Path>, session: Vec<Record>, cap: u64, q: &Query) -> Results {
    let mut by_id: HashMap<u64, Record> = HashMap::new();
    if let Some(dir) = dir {
        // Records are filed by the day they started; one may have started
        // a couple of days before the range and still been open in it.
        let first_day = (q.from / files::DAY).saturating_sub(2);
        let last_day = q.to / files::DAY;
        for (day, path, _) in files::list(dir) {
            if day < first_day || day > last_day {
                continue;
            }
            for r in files::read(&path, cap.saturating_mul(2)) {
                by_id.insert(r.id, r);
            }
        }
    }
    for r in session {
        by_id.insert(r.id, r);
    }
    let needle = q.text.trim().to_lowercase();
    let mut records: Vec<Record> = by_id
        .into_values()
        .filter(|r| r.last_seen >= q.from && r.first_seen <= q.to)
        .filter(|r| q.reach.is_none_or(|reach| r.reach == reach))
        .filter(|r| !q.blocked_only || r.blocked > 0)
        .filter(|r| r.matches(&needle))
        .collect();
    records.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then(b.id.cmp(&a.id)));
    let truncated = records.len() > MAX_RESULTS;
    records.truncate(MAX_RESULTS);
    Results { records, truncated }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Read access to the connection and usage histories, for the interface.
/// Cheap to clone and safe to use from any thread; searches and reports
/// read files, so run them off the interface thread.
#[derive(Clone)]
pub struct History {
    pub(crate) connections: Arc<Mutex<ConnHistory>>,
    pub(crate) usage: Arc<Mutex<UsageHistory>>,
}

impl std::fmt::Debug for History {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("History").finish_non_exhaustive()
    }
}

impl History {
    /// Connections matching `query`, most recently active first.
    pub fn search(&self, query: &Query) -> Results {
        let (dir, session, cap) = lock(&self.connections).search_inputs();
        search(dir.as_deref(), session, cap, query)
    }

    /// Delete all connection history, in memory and on disk.
    pub fn clear_connections(&self) {
        lock(&self.connections).clear();
    }

    /// Fill in countries of new records with this lookup.
    pub fn set_country_lookup(&self, lookup: CountryFn) {
        lock(&self.connections).set_country_lookup(Some(lookup));
    }

    /// Size of the saved connection history files, in bytes.
    pub fn connections_disk_bytes(&self) -> u64 {
        let dir = lock(&self.connections).dir.clone();
        dir.map_or(0, |d| files::list(&d).iter().map(|f| f.2).sum())
    }

    /// Every program's use between `start` and `end` (Unix seconds), busiest
    /// first, counting only traffic with the given reach.
    pub fn usage_range(&self, start: u64, end: u64, reach: ReachFilter) -> Vec<UsageRow> {
        lock(&self.usage).report_range(crate::quality::time::now(), start, end, reach)
    }

    /// Use between `start` and `end` (Unix seconds) shaped for charts,
    /// counting only traffic with the given reach. `sample_secs` is the
    /// time between snapshots.
    pub fn usage_chart(
        &self,
        start: u64,
        end: u64,
        reach: ReachFilter,
        sample_secs: u64,
    ) -> crate::UsageChart {
        let now = crate::quality::time::now();
        let tz = crate::quality::time::offset_at(end.min(now));
        lock(&self.usage).chart(now, start, end, reach, sample_secs, tz)
    }

    /// Use between `start` and `end` grouped by host, country, service or
    /// publisher. `country` names the country of an address.
    pub fn breakdown(
        &self,
        start: u64,
        end: u64,
        reach: ReachFilter,
        by: Breakdown,
        country: &dyn Fn(IpAddr) -> Option<String>,
    ) -> Vec<BreakdownRow> {
        lock(&self.usage).breakdown(crate::quality::time::now(), start, end, reach, by, country)
    }

    /// Unix second of the oldest usage kept, if any.
    pub fn usage_since(&self) -> Option<u64> {
        lock(&self.usage).oldest()
    }

    /// Build the report for `period`. Reads files: call from a background
    /// thread.
    pub fn report(&self, period: Period, extras: &Extras) -> Report {
        let query = Query {
            from: period.start,
            to: period.end.saturating_sub(1),
            ..Query::default()
        };
        let connections = self.search(&query).records;
        let data = crate::data_dir();
        let (outages, devices) = crate::reports::read_outages_and_devices(data.as_deref(), extras);
        let usage = lock(&self.usage);
        crate::reports::build(
            period,
            crate::quality::time::now(),
            &usage,
            &connections,
            &outages,
            &devices,
            extras,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wiresight-history-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn sighting(program: &str, remote: &str, at: u64, down: u64) -> Sighting {
        let remote: SocketAddr = remote.parse().expect("address");
        Sighting {
            program: program.into(),
            exe: Some(PathBuf::from(format!(r"C:\Apps\{program}"))),
            pid: 42,
            protocol: Protocol::Tcp,
            local: Some("192.168.1.5:50000".parse().expect("address")),
            remote,
            host: None,
            reach: Reach::of(remote.ip()),
            at,
            down,
            up: down / 2,
            blocked: 0,
            first: None,
        }
    }

    fn all(h: &ConnHistory) -> Results {
        let (dir, session, cap) = h.search_inputs();
        search(
            dir.as_deref(),
            session,
            cap,
            &Query {
                from: 0,
                to: u64::MAX,
                ..Query::default()
            },
        )
    }

    const T: u64 = 1_766_100_000;

    #[test]
    fn records_and_updates_one_row_per_connection() {
        let mut h = ConnHistory::new(None, Settings::default(), T);
        h.observe(sighting("app.exe", "93.184.216.34:443", T, 1000));
        let mut later = sighting("app.exe", "93.184.216.34:443", T + 30, 500);
        later.host = Some("example.com".into());
        h.observe(later);
        h.observe(sighting("app.exe", "93.184.216.34:80", T + 31, 10));
        h.observe(sighting("other.exe", "93.184.216.34:443", T + 32, 10));
        let found = all(&h).records;
        assert_eq!(found.len(), 3);
        let r = found
            .iter()
            .find(|r| r.program == "app.exe" && r.port == 443)
            .expect("record");
        assert_eq!((r.first_seen, r.last_seen), (T, T + 30));
        assert_eq!((r.down, r.up), (1500, 750));
        assert_eq!(r.host.as_deref(), Some("example.com"));
        assert_eq!(r.reach, Reach::Internet);
        // Newest first.
        assert_eq!(found[0].program, "other.exe");
    }

    #[test]
    fn saves_daily_files_and_merges_updates() {
        let dir = temp_dir("save");
        let mut h = ConnHistory::new(Some(&dir), Settings::default(), T);
        h.observe(sighting("app.exe", "1.1.1.1:443", T, 100));
        h.flush(T + 60);
        h.observe(sighting("app.exe", "1.1.1.1:443", T + 120, 100));
        h.flush(T + 180);
        let files = files::list(&dir.join("connections"));
        assert_eq!(files.len(), 1);
        // A new run sees the saved record, updated, once.
        let fresh = ConnHistory::new(Some(&dir), Settings::default(), T + 1000);
        let found = all(&fresh).records;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].down, 200);
        assert_eq!(found[0].last_seen, T + 120);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn retention_zero_keeps_memory_only_and_old_days_are_deleted() {
        let dir = temp_dir("retention");
        let mut h = ConnHistory::new(
            Some(&dir),
            Settings {
                keep_days: 0,
                ..Settings::default()
            },
            T,
        );
        h.observe(sighting("app.exe", "1.1.1.1:443", T, 100));
        h.flush(T + 60);
        assert!(files::list(&dir.join("connections")).is_empty());
        assert_eq!(all(&h).records.len(), 1);

        // Ten days of files, keep three.
        let mut h = ConnHistory::new(Some(&dir), Settings::default(), T);
        for day in 0..10 {
            h.observe(sighting(
                "app.exe",
                &format!("1.1.1.{day}:443"),
                T + day * DAY,
                1,
            ));
        }
        h.flush(T + 10 * DAY);
        h.set_settings(Settings {
            keep_days: 3,
            ..Settings::default()
        });
        h.last_prune = 0;
        h.flush(T + 10 * DAY);
        let kept = files::list(&dir.join("connections"));
        assert_eq!(kept.len(), 3, "{kept:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    const DAY: u64 = files::DAY;

    #[test]
    fn size_cap_removes_oldest_files() {
        let dir = temp_dir("cap");
        let settings = Settings {
            max_mb: 5,
            ..Settings::default()
        };
        let mut h = ConnHistory::new(Some(&dir), settings.clone(), T);
        // About 2 MB a day of long host names.
        let long = "h".repeat(2000);
        for day in 0..4u64 {
            for n in 0..1000u64 {
                let mut s = sighting(
                    "app.exe",
                    &format!("10.{}.{}.{}:443", day, n / 250, n % 250),
                    T + day * DAY + n,
                    1,
                );
                s.host = Some(long.clone());
                h.observe(s);
            }
        }
        h.flush(T + 4 * DAY);
        let kept = files::list(&dir.join("connections"));
        let total: u64 = kept.iter().map(|f| f.2).sum();
        assert!(total <= 5 * 1024 * 1024, "{total}");
        assert!(kept.len() < 4);
        // The newest day survives.
        assert_eq!(
            kept.last().map(|f| f.0),
            Some((T + 3 * DAY) / DAY),
            "{kept:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_filters_by_time_text_reach_and_blocks() {
        let mut h = ConnHistory::new(None, Settings::default(), T);
        let mut a = sighting("browser.exe", "93.184.216.34:443", T, 10);
        a.host = Some("www.Example.com".into());
        h.observe(a);
        h.observe(sighting("nas.exe", "192.168.1.20:445", T + 100, 10));
        let mut blocked = sighting("bad.exe", "203.0.113.9:8080", T + 200, 0);
        blocked.blocked = 3;
        h.observe(blocked);
        let (dir, session, cap) = h.search_inputs();
        let run = |q: Query| {
            search(dir.as_deref(), session.clone(), cap, &q)
                .records
                .into_iter()
                .map(|r| r.program)
                .collect::<Vec<_>>()
        };
        let every = Query {
            from: 0,
            to: u64::MAX,
            ..Query::default()
        };
        assert_eq!(
            run(Query {
                text: "example".into(),
                ..every.clone()
            }),
            ["browser.exe"]
        );
        assert_eq!(
            run(Query {
                reach: Some(Reach::Local),
                ..every.clone()
            }),
            ["nas.exe"]
        );
        assert_eq!(
            run(Query {
                blocked_only: true,
                ..every.clone()
            }),
            ["bad.exe"]
        );
        assert_eq!(
            run(Query {
                from: T + 50,
                to: T + 150,
                ..every.clone()
            }),
            ["nas.exe"]
        );
        assert_eq!(
            run(Query {
                text: "445".into(),
                ..every
            }),
            ["nas.exe"]
        );
    }

    #[test]
    fn disabled_history_records_nothing() {
        let mut h = ConnHistory::new(
            None,
            Settings {
                enabled: false,
                ..Settings::default()
            },
            T,
        );
        h.observe(sighting("app.exe", "1.1.1.1:443", T, 100));
        assert!(all(&h).records.is_empty());
    }
}
