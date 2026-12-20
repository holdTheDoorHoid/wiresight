//! Ping history of watched devices: every answer (or its absence) for the
//! last day, then one summary per hour for as many days as the settings
//! keep. Bounded in size whatever the interval.

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Full-resolution samples are kept this long.
pub const RECENT_SECS: u64 = 86_400;
/// Most full-resolution samples per device (one every 10 s for a day).
const MAX_RECENT: usize = 8640;
/// Most hourly summaries per device (a year).
const MAX_HOURLY: usize = 24 * 366;
/// Most devices with a history.
pub const MAX_DEVICES: usize = 512;
/// A history file larger than this is not read.
const MAX_FILE: u64 = 64 * 1024 * 1024;

/// One ping: when, and the round trip in milliseconds (`None`: no answer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sample(pub u64, pub Option<u16>);

/// One hour of pings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Hourly {
    /// Start of the hour, Unix seconds.
    pub start: u64,
    pub sent: u32,
    pub lost: u32,
    pub min_ms: u16,
    pub max_ms: u16,
    /// Sum of the round trips of the answers, for the average.
    pub sum_ms: u64,
}

impl Hourly {
    pub fn answered(&self) -> u32 {
        self.sent.saturating_sub(self.lost)
    }

    pub fn avg_ms(&self) -> Option<f32> {
        let n = self.answered();
        (n > 0).then(|| self.sum_ms as f32 / n as f32)
    }

    fn add(&mut self, sample: Sample) {
        self.sent += 1;
        match sample.1 {
            Some(ms) => {
                if self.answered() == 1 {
                    self.min_ms = ms;
                    self.max_ms = ms;
                } else {
                    self.min_ms = self.min_ms.min(ms);
                    self.max_ms = self.max_ms.max(ms);
                }
                self.sum_ms += u64::from(ms);
            }
            None => self.lost += 1,
        }
    }
}

/// Pings of one device.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PingHistory {
    /// The last day, oldest first.
    pub recent: VecDeque<Sample>,
    /// Older hours, oldest first.
    pub hourly: VecDeque<Hourly>,
}

/// Sent and answered pings over a stretch of time.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Tally {
    pub sent: u64,
    pub answered: u64,
    pub sum_ms: u64,
}

impl Tally {
    /// Share of pings answered, 0 to 100.
    pub fn availability(&self) -> Option<f32> {
        (self.sent > 0).then(|| self.answered as f32 * 100.0 / self.sent as f32)
    }

    pub fn avg_ms(&self) -> Option<f32> {
        (self.answered > 0).then(|| self.sum_ms as f32 / self.answered as f32)
    }
}

impl PingHistory {
    /// Add a ping taken at `sample.0`, fold what is older than a day into
    /// hourly summaries, and drop hours older than `keep_days`.
    pub fn push(&mut self, sample: Sample, keep_days: u32) {
        if self.recent.back().is_some_and(|s| s.0 > sample.0) {
            // The clock went back: start the full-resolution list afresh.
            let old: Vec<Sample> = self.recent.drain(..).collect();
            for s in old {
                self.fold(s);
            }
        }
        self.recent.push_back(sample);
        self.roll(sample.0, keep_days);
    }

    /// Move samples older than a day into the hourly list and forget what is
    /// older than `keep_days`.
    pub fn roll(&mut self, now: u64, keep_days: u32) {
        let cutoff = now.saturating_sub(RECENT_SECS);
        while let Some(&first) = self.recent.front() {
            if first.0 >= cutoff && self.recent.len() <= MAX_RECENT {
                break;
            }
            self.recent.pop_front();
            self.fold(first);
        }
        let keep = now.saturating_sub(u64::from(keep_days.clamp(1, 366)) * 86_400);
        while self.hourly.front().is_some_and(|h| h.start + 3600 <= keep) {
            self.hourly.pop_front();
        }
        while self.hourly.len() > MAX_HOURLY {
            self.hourly.pop_front();
        }
    }

    fn fold(&mut self, sample: Sample) {
        let start = sample.0 - sample.0 % 3600;
        match self.hourly.back_mut() {
            Some(h) if h.start == start => h.add(sample),
            Some(h) if h.start > start => {
                // Out of order: put it in its own hour if that is kept.
                if let Some(h) = self.hourly.iter_mut().find(|h| h.start == start) {
                    h.add(sample);
                }
            }
            _ => {
                let mut h = Hourly {
                    start,
                    ..Default::default()
                };
                h.add(sample);
                self.hourly.push_back(h);
            }
        }
    }

    /// Pings sent and answered since `from`.
    pub fn tally(&self, from: u64) -> Tally {
        let mut t = Tally::default();
        for h in self.hourly.iter().filter(|h| h.start + 3600 > from) {
            t.sent += u64::from(h.sent);
            t.answered += u64::from(h.answered());
            t.sum_ms += h.sum_ms;
        }
        for s in self.recent.iter().filter(|s| s.0 >= from) {
            t.sent += 1;
            if let Some(ms) = s.1 {
                t.answered += 1;
                t.sum_ms += u64::from(ms);
            }
        }
        t
    }

    pub fn is_empty(&self) -> bool {
        self.recent.is_empty() && self.hourly.is_empty()
    }

    pub fn last(&self) -> Option<Sample> {
        self.recent.back().copied()
    }
}

/// Every watched device's pings, saved in a file of their own.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PingBook {
    pub devices: BTreeMap<String, PingHistory>,
}

impl PingBook {
    pub fn load(file: &Path) -> Self {
        let small = std::fs::metadata(file).is_ok_and(|m| m.len() <= MAX_FILE);
        let mut book: PingBook = small
            .then(|| std::fs::read(file).ok())
            .flatten()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        while book.devices.len() > MAX_DEVICES {
            book.devices.pop_last();
        }
        for history in book.devices.values_mut() {
            while history.recent.len() > MAX_RECENT {
                history.recent.pop_front();
            }
            while history.hourly.len() > MAX_HOURLY {
                history.hourly.pop_front();
            }
        }
        book
    }

    pub fn save(&self, file: &Path) -> std::io::Result<()> {
        let bytes = serde_json::to_vec(self).map_err(std::io::Error::other)?;
        crate::config::write_atomic(file, &bytes)
    }

    /// Record a ping of `key`. Returns false when the book is full.
    pub fn record(&mut self, key: &str, sample: Sample, keep_days: u32) -> bool {
        if !self.devices.contains_key(key) && self.devices.len() >= MAX_DEVICES {
            return false;
        }
        self.devices
            .entry(key.to_owned())
            .or_default()
            .push(sample, keep_days);
        true
    }

    /// Roll every history forward and drop the empty ones.
    pub fn prune(&mut self, now: u64, keep_days: u32) {
        for history in self.devices.values_mut() {
            history.roll(now, keep_days);
        }
        self.devices.retain(|_, h| !h.is_empty());
    }
}

/// Whether a watched device is up, with a debounce: it is down only after
/// `down_after` missed pings in a row, and back up after `up_after`
/// answers in a row.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkState {
    /// `None` until enough pings have settled it.
    pub up: Option<bool>,
    /// When it last changed.
    pub since: u64,
    misses: u32,
    hits: u32,
}

/// A change worth an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Down,
    /// Back after this many seconds down.
    Up(u64),
}

impl LinkState {
    /// Note one ping. Returns a change from a settled state; the first
    /// settling is quiet.
    pub fn note(
        &mut self,
        answered: bool,
        now: u64,
        down_after: u32,
        up_after: u32,
    ) -> Option<Change> {
        if answered {
            self.hits = self.hits.saturating_add(1);
            self.misses = 0;
        } else {
            self.misses = self.misses.saturating_add(1);
            self.hits = 0;
        }
        match self.up {
            Some(true) if self.misses >= down_after.max(1) => {
                self.up = Some(false);
                self.since = now;
                Some(Change::Down)
            }
            Some(false) if self.hits >= up_after.max(1) => {
                let away = now.saturating_sub(self.since);
                self.up = Some(true);
                self.since = now;
                Some(Change::Up(away))
            }
            None if self.hits >= up_after.max(1) => {
                self.up = Some(true);
                self.since = now;
                None
            }
            None if self.misses >= down_after.max(1) => {
                self.up = Some(false);
                self.since = now;
                None
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolls_a_day_into_hours_and_forgets_old_hours() {
        let mut h = PingHistory::default();
        let start = 1_000 * 3600;
        // Two days at one ping a minute, every tenth lost, 5 ms otherwise.
        for i in 0..2 * 1440u64 {
            let rtt = (i % 10 != 0).then_some(5);
            h.push(Sample(start + i * 60, rtt), 30);
        }
        let now = start + (2 * 1440 - 1) * 60;
        assert!(h.recent.front().expect("recent").0 >= now - RECENT_SECS);
        assert_eq!(h.recent.len(), 1440 + 1);
        assert_eq!(h.hourly.len(), 24 - 1 + 1);
        let first = h.hourly[0];
        assert_eq!(first.start, start);
        assert_eq!(first.sent, 60);
        assert_eq!(first.lost, 6);
        assert_eq!(first.avg_ms(), Some(5.0));
        // Nothing lost or counted twice.
        let all = h.tally(0);
        assert_eq!(all.sent, 2 * 1440);
        assert_eq!(all.answered, 2 * 1440 - 2 * 144);
        assert!((all.availability().expect("pct") - 90.0).abs() < 0.01);
        // A month later the hours are gone too.
        h.roll(now + 31 * 86_400, 30);
        assert!(h.is_empty());
    }

    #[test]
    fn stays_bounded_at_a_short_interval() {
        let mut h = PingHistory::default();
        for i in 0..20_000u64 {
            h.push(Sample(i * 5, Some(1)), 30);
        }
        assert!(h.recent.len() <= MAX_RECENT);
        assert_eq!(h.tally(0).sent, 20_000);
        // The clock going back keeps everything counted.
        h.push(Sample(10, None), 30);
        assert_eq!(h.tally(0).sent, 20_001);
    }

    #[test]
    fn book_saves_and_loads() {
        let dir = std::env::temp_dir().join(format!("wiresight-pings-{}", std::process::id()));
        let file = dir.join("pings.json");
        let mut book = PingBook::default();
        for i in 0..100u64 {
            book.record("mac:aa", Sample(i * 60, Some(3)), 30);
        }
        book.record("ip:192.168.1.9", Sample(10, None), 30);
        book.save(&file).expect("save");
        let loaded = PingBook::load(&file);
        assert_eq!(loaded, book);
        // A broken file gives an empty book.
        std::fs::write(&file, b"{not json").expect("write");
        assert_eq!(PingBook::load(&file), PingBook::default());
        let _ = std::fs::remove_file(&file);
        let _ = std::fs::remove_dir(&dir);
        // Pruning drops histories that ran out.
        book.prune(400 * 86_400, 30);
        assert!(book.devices.is_empty());
    }

    #[test]
    fn debounces_down_and_up() {
        let mut s = LinkState::default();
        // Settling is quiet.
        assert_eq!(s.note(true, 0, 3, 2), None);
        assert_eq!(s.up, None);
        assert_eq!(s.note(true, 30, 3, 2), None);
        assert_eq!(s.up, Some(true));
        assert_eq!(s.note(false, 60, 3, 2), None);
        assert_eq!(s.note(false, 120, 3, 2), None);
        // One answer resets the count.
        assert_eq!(s.note(true, 180, 3, 2), None);
        assert_eq!(s.note(false, 240, 3, 2), None);
        assert_eq!(s.note(false, 300, 3, 2), None);
        assert_eq!(s.note(false, 360, 3, 2), Some(Change::Down));
        assert_eq!(s.note(false, 420, 3, 2), None);
        assert_eq!(s.note(true, 480, 3, 2), None);
        assert_eq!(s.note(true, 540, 3, 2), Some(Change::Up(180)));
        // Down from the start is quiet too.
        let mut quiet = LinkState::default();
        for t in 0..5 {
            assert_eq!(quiet.note(false, t, 3, 1), None);
        }
        assert_eq!(quiet.up, Some(false));
        assert_eq!(quiet.note(true, 10, 3, 1), Some(Change::Up(8)));
    }
}
