//! Test results and where they are kept.
//!
//! Results go to `internet-history.jsonl` in the app's data folder, one
//! JSON object per line. New results are appended, so a crash can at worst
//! cut the last line short, and that line is skipped on loading. Old
//! results are dropped by age and by file size, and the file is then
//! rewritten through a temporary file. The month's speed-test data use is
//! kept separately in `internet-budget.json`, so clearing results does not
//! reset it.

use std::io::{BufRead, Read, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::stats::Latency;

const HISTORY_FILE: &str = "internet-history.jsonl";
const BUDGET_FILE: &str = "internet-budget.json";
/// Lines longer than this are not results this app wrote.
const MAX_LINE: usize = 256 * 1024;
/// Upper bound on results held in memory, whatever the settings say.
const MAX_RECORDS: usize = 250_000;
/// Rewrite the file after this many appends even if nothing aged out.
const COMPACT_EVERY: usize = 2000;

/// What a ping target is, for telling local trouble from provider trouble.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Role {
    /// The home router.
    Gateway,
    /// The internet provider's first router.
    Provider,
    /// A server out on the internet.
    Internet,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetResult {
    #[serde(rename = "n")]
    pub name: String,
    #[serde(rename = "ro")]
    pub role: Role,
    /// `None` when the address could not be found (no gateway, no route).
    #[serde(rename = "a", default)]
    pub address: Option<String>,
    #[serde(rename = "l")]
    pub latency: Latency,
}

/// One round of pings to every target.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct LatencyRecord {
    pub targets: Vec<TargetResult>,
    /// This PC's DNS server answered a lookup, when that was checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_ms: Option<f32>,
    /// Web response times, when they were due in this run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub web: Vec<WebResult>,
}

/// One web page fetched, with how long each step took, in milliseconds.
/// Steps that did not happen (no encryption for `http://`, or the check
/// failed earlier) are `None`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct WebResult {
    pub name: String,
    pub url: String,
    /// HTTP status code, when an answer came.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Looking up the name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_ms: Option<f32>,
    /// Opening the connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_ms: Option<f32>,
    /// Setting up encryption.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ms: Option<f32>,
    /// From sending the request to the first byte of the answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<f32>,
    /// The whole check, start to last byte read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_ms: Option<f32>,
    #[serde(default)]
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl WebResult {
    /// An answer came with a status below 400.
    pub fn ok(&self) -> bool {
        self.error.is_none() && self.status.is_some_and(|s| s < 400)
    }

    /// Time spent reading the answer after its first byte.
    pub fn transfer_ms(&self) -> Option<f32> {
        let before: f32 = [self.dns_ms, self.connect_ms, self.tls_ms, self.wait_ms]
            .iter()
            .flatten()
            .sum();
        self.total_ms.map(|t| (t - before).max(0.0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HopRole {
    /// Inside the home network.
    Local,
    /// The internet provider's network (first public hops).
    Provider,
    /// Beyond.
    Internet,
    /// Did not answer.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hop {
    pub ttl: u8,
    #[serde(default)]
    pub address: Option<String>,
    pub role: HopRole,
    pub latency: Latency,
}

/// A traced route.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct PathRecord {
    pub target: String,
    #[serde(default)]
    pub address: Option<String>,
    /// The last hop is the target itself.
    pub reached: bool,
    pub hops: Vec<Hop>,
}

/// One DNS server's benchmark.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ResolverResult {
    pub name: String,
    pub address: String,
    /// One of the servers this PC is set to use.
    #[serde(default)]
    pub system: bool,
    /// Popular names asked a second time, answered from the server's cache.
    pub cached: Latency,
    /// Made-up names the server had to look up.
    pub uncached: Latency,
    pub sent: u16,
    /// Proper answers, including "no such name".
    pub answered: u16,
    /// Failures the server reported (SERVFAIL, REFUSED and the like).
    pub errors: u16,
    pub timeouts: u16,
    /// Returned an address for a name that does not exist.
    #[serde(default)]
    pub hijack: bool,
    /// Could not be reached at all (often: an IPv6 server on a PC without
    /// IPv6).
    #[serde(default)]
    pub unreachable: bool,
}

impl ResolverResult {
    /// Share of queries properly answered, 0 to 1.
    pub fn reliability(&self) -> f32 {
        if self.sent == 0 {
            0.0
        } else {
            f32::from(self.answered) / f32::from(self.sent)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct DnsRecord {
    pub resolvers: Vec<ResolverResult>,
}

/// A download and upload test.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct SpeedRecord {
    /// Host name of the server.
    pub server: String,
    #[serde(default)]
    pub down_mbps: Option<f32>,
    #[serde(default)]
    pub up_mbps: Option<f32>,
    /// Delay with the line idle, just before the test.
    #[serde(default)]
    pub idle: Option<Latency>,
    /// Delay while downloading and while uploading.
    #[serde(default)]
    pub loaded_down: Option<Latency>,
    #[serde(default)]
    pub loaded_up: Option<Latency>,
    /// Bytes moved, both directions.
    pub bytes: u64,
    pub streams: u8,
    #[serde(default)]
    pub error: Option<String>,
}

impl SpeedRecord {
    /// Extra delay under load: the larger of the download and upload
    /// increases over idle, in milliseconds.
    pub fn bloat_ms(&self) -> Option<f32> {
        let idle = self.idle.and_then(|l| l.typical())?;
        [self.loaded_down, self.loaded_up]
            .into_iter()
            .flatten()
            .filter_map(|l| l.typical())
            .map(|loaded| (loaded - idle).max(0.0))
            .reduce(f32::max)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Test {
    Latency(LatencyRecord),
    Path(PathRecord),
    Dns(DnsRecord),
    Speed(SpeedRecord),
}

/// One test's result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    /// Unix seconds when the test started.
    pub at: u64,
    /// UTC offset of local time then, in minutes.
    pub tz: i32,
    /// Started by the user rather than the schedule.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub manual: bool,
    pub test: Test,
}

impl Record {
    pub fn latency(&self) -> Option<&LatencyRecord> {
        match &self.test {
            Test::Latency(r) => Some(r),
            _ => None,
        }
    }
    pub fn path(&self) -> Option<&PathRecord> {
        match &self.test {
            Test::Path(r) => Some(r),
            _ => None,
        }
    }
    pub fn dns(&self) -> Option<&DnsRecord> {
        match &self.test {
            Test::Dns(r) => Some(r),
            _ => None,
        }
    }
    pub fn speed(&self) -> Option<&SpeedRecord> {
        match &self.test {
            Test::Speed(r) => Some(r),
            _ => None,
        }
    }
}

/// Bytes scheduled and manual speed tests used in one calendar month.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Budget {
    pub month: u32,
    pub bytes: u64,
}

/// Results in memory, mirrored to disk when a folder is given.
#[derive(Debug)]
pub struct Store {
    dir: Option<PathBuf>,
    records: Vec<Record>,
    budget: Budget,
    file_bytes: u64,
    appends: usize,
}

impl Store {
    /// Load saved results from `dir`, skipping anything unreadable.
    /// `max_bytes` bounds how much of the file is read.
    pub fn open(dir: Option<PathBuf>, max_bytes: u64) -> Store {
        let mut records = Vec::new();
        let mut file_bytes = 0;
        if let Some(file) = dir.as_ref().map(|d| d.join(HISTORY_FILE))
            && let Ok(f) = std::fs::File::open(&file)
        {
            file_bytes = f.metadata().map_or(0, |m| m.len());
            // Read a little past the cap so a file that just outgrew it is
            // still read whole; compaction trims it.
            let reader = std::io::BufReader::new(f.take(max_bytes.saturating_mul(2)));
            records = parse_lines(reader);
        }
        let budget = dir
            .as_ref()
            .and_then(|d| std::fs::read(d.join(BUDGET_FILE)).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        records.sort_by_key(|r| r.at);
        if records.len() > MAX_RECORDS {
            records.drain(..records.len() - MAX_RECORDS);
        }
        Store {
            dir,
            records,
            budget,
            file_bytes,
            appends: 0,
        }
    }

    pub fn records(&self) -> &[Record] {
        &self.records
    }

    pub fn file_bytes(&self) -> u64 {
        self.file_bytes
    }

    /// Add a result, save it, and drop what is too old or too much.
    pub fn push(&mut self, record: Record, now: u64, keep_days: u32, max_bytes: u64) {
        let line = serde_json::to_string(&record).unwrap_or_default();
        let at = record.at;
        // Keep the list in time order even if the clock went back.
        let place = self.records.partition_point(|r| r.at <= at);
        self.records.insert(place, record);
        if let Some(dir) = &self.dir
            && !line.is_empty()
        {
            let _ = std::fs::create_dir_all(dir);
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join(HISTORY_FILE))
                && f.write_all(format!("{line}\n").as_bytes()).is_ok()
            {
                self.file_bytes += line.len() as u64 + 1;
            }
        }
        self.appends += 1;
        let oldest_allowed = now.saturating_sub(u64::from(keep_days) * 86_400);
        let aged = self.records.first().is_some_and(|r| r.at < oldest_allowed);
        if aged
            || self.file_bytes > max_bytes
            || self.records.len() > MAX_RECORDS
            || self.appends >= COMPACT_EVERY
        {
            self.compact(now, keep_days, max_bytes);
        }
    }

    /// Drop results older than `keep_days`, then the oldest until the
    /// file fits in `max_bytes`, and rewrite the file.
    pub fn compact(&mut self, now: u64, keep_days: u32, max_bytes: u64) {
        let oldest_allowed = now.saturating_sub(u64::from(keep_days) * 86_400);
        self.records.retain(|r| r.at >= oldest_allowed);
        if self.records.len() > MAX_RECORDS {
            self.records.drain(..self.records.len() - MAX_RECORDS);
        }
        let mut lines: Vec<String> = self
            .records
            .iter()
            .map(|r| serde_json::to_string(r).unwrap_or_default())
            .collect();
        let mut total: u64 = lines.iter().map(|l| l.len() as u64 + 1).sum();
        // Leave room to grow before the next rewrite.
        let target = max_bytes - max_bytes / 10;
        let mut drop = 0;
        while total > target && drop < lines.len() {
            total -= lines[drop].len() as u64 + 1;
            drop += 1;
        }
        if drop > 0 {
            lines.drain(..drop);
            self.records.drain(..drop);
        }
        self.appends = 0;
        let Some(dir) = &self.dir else {
            self.file_bytes = total;
            return;
        };
        let mut text = String::with_capacity(total as usize);
        for line in &lines {
            text.push_str(line);
            text.push('\n');
        }
        if crate::config::write_atomic(&dir.join(HISTORY_FILE), text.as_bytes()).is_ok() {
            self.file_bytes = total;
        }
    }

    /// Delete every result, in memory and on disk. The month's data use
    /// is kept.
    pub fn clear(&mut self) {
        self.records.clear();
        self.file_bytes = 0;
        if let Some(dir) = &self.dir {
            let _ = std::fs::remove_file(dir.join(HISTORY_FILE));
        }
    }

    /// Bytes speed tests used in the month with this key.
    pub fn month_bytes(&self, month: u32) -> u64 {
        if self.budget.month == month {
            self.budget.bytes
        } else {
            0
        }
    }

    pub fn add_month_bytes(&mut self, month: u32, bytes: u64) {
        if self.budget.month != month {
            self.budget = Budget { month, bytes: 0 };
        }
        self.budget.bytes = self.budget.bytes.saturating_add(bytes);
        if let Some(dir) = &self.dir
            && let Ok(json) = serde_json::to_vec(&self.budget)
        {
            let _ = crate::config::write_atomic(&dir.join(BUDGET_FILE), &json);
        }
    }
}

/// Read results, one per line, skipping lines that are too long or do
/// not parse. Never holds more than one line of `MAX_LINE` bytes.
fn parse_lines(mut reader: impl BufRead) -> Vec<Record> {
    let mut records = Vec::new();
    let mut line = Vec::new();
    let mut too_long = false;
    let finish = |line: &mut Vec<u8>, too_long: &mut bool, records: &mut Vec<Record>| {
        if !*too_long
            && records.len() < MAX_RECORDS * 2
            && let Ok(record) = serde_json::from_slice::<Record>(line)
        {
            records.push(record);
        }
        line.clear();
        *too_long = false;
    };
    while let Ok(available) = reader.fill_buf() {
        if available.is_empty() {
            break;
        }
        let newline = available.iter().position(|&b| b == b'\n');
        let chunk = &available[..newline.unwrap_or(available.len())];
        if !too_long && line.len() + chunk.len() <= MAX_LINE {
            line.extend_from_slice(chunk);
        } else {
            too_long = true;
            line.clear();
        }
        let used = newline.map_or(chunk.len(), |i| i + 1);
        reader.consume(used);
        if newline.is_some() {
            finish(&mut line, &mut too_long, &mut records);
        }
    }
    // A last line without a newline; a cut-off one fails to parse.
    if !line.is_empty() {
        finish(&mut line, &mut too_long, &mut records);
    }
    records
}

#[cfg(test)]
mod tests {
    use super::*;

    fn latency_record(at: u64) -> Record {
        Record {
            at,
            tz: 60,
            manual: false,
            test: Test::Latency(LatencyRecord {
                targets: vec![TargetResult {
                    name: "Cloudflare".into(),
                    role: Role::Internet,
                    address: Some("1.1.1.1".into()),
                    latency: Latency::from_samples(3, &[10.0, 11.0, 12.0]),
                }],
                dns_ok: Some(true),
                dns_ms: Some(8.0),
                web: Vec::new(),
            }),
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wiresight-quality-{name}-{}-{}",
            std::process::id(),
            super::super::random_u64()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn appends_reloads_and_skips_damage() {
        let dir = scratch("reload");
        let mut store = Store::open(Some(dir.clone()), 1 << 20);
        store.push(latency_record(1000), 1000, 30, 1 << 20);
        store.push(latency_record(2000), 2000, 30, 1 << 20);
        // A crash mid-write leaves half a line; junk and huge lines too.
        let file = dir.join(HISTORY_FILE);
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&file)
            .expect("open");
        f.write_all(b"not json\n").expect("write");
        f.write_all(&vec![b'x'; MAX_LINE + 10]).expect("write");
        f.write_all(b"\n{\"at\":3000,\"tz\":0,\"te").expect("write");
        drop(f);
        let loaded = Store::open(Some(dir.clone()), 1 << 20);
        assert_eq!(loaded.records().len(), 2);
        assert_eq!(loaded.records()[1], latency_record(2000));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prunes_by_age_and_size() {
        let dir = scratch("prune");
        let mut store = Store::open(Some(dir.clone()), 1 << 20);
        let day = 86_400;
        for i in 0..10 {
            store.push(latency_record(i * day), i * day, 365, 1 << 20);
        }
        store.compact(9 * day, 3, 1 << 20);
        assert_eq!(store.records().first().map(|r| r.at), Some(6 * day));
        let line = serde_json::to_string(&latency_record(0))
            .expect("json")
            .len() as u64
            + 1;
        store.compact(9 * day, 365, line * 3);
        // Down to 90% of three lines: two remain, the newest.
        assert_eq!(store.records().len(), 2);
        assert_eq!(store.records()[1].at, 9 * day);
        let reloaded = Store::open(Some(dir.clone()), 1 << 20);
        assert_eq!(reloaded.records().len(), 2);
        store.clear();
        assert!(Store::open(Some(dir.clone()), 1 << 20).records().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tracks_monthly_bytes() {
        let dir = scratch("budget");
        let mut store = Store::open(Some(dir.clone()), 1 << 20);
        store.add_month_bytes(100, 5);
        store.add_month_bytes(100, 7);
        assert_eq!(store.month_bytes(100), 12);
        store.clear();
        let reloaded = Store::open(Some(dir.clone()), 1 << 20);
        assert_eq!(reloaded.month_bytes(100), 12);
        assert_eq!(reloaded.month_bytes(101), 0);
        let mut store = reloaded;
        store.add_month_bytes(101, 1);
        assert_eq!(store.month_bytes(100), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bloat_is_worst_direction() {
        let speed = SpeedRecord {
            idle: Some(Latency::from_samples(3, &[20.0, 20.0, 20.0])),
            loaded_down: Some(Latency::from_samples(3, &[90.0, 90.0, 90.0])),
            loaded_up: Some(Latency::from_samples(3, &[150.0, 150.0, 150.0])),
            ..Default::default()
        };
        assert_eq!(speed.bloat_ms(), Some(130.0));
        assert_eq!(SpeedRecord::default().bloat_ms(), None);
    }
}
