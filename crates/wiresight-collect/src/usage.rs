//! Per-program network use over time, to tell programs that use the
//! connection steadily from ones that only burst now and then.
//!
//! Each snapshot adds the bytes every program moved since the last one.
//! Recent history is kept per snapshot for fine detail; older history is
//! kept per minute and, if the user allows, saved to disk.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// How long fine-grained samples are kept.
const FINE_WINDOW: u64 = 15 * 60;
/// Buckets in a report's series, for sparklines.
const BUCKETS: usize = 60;
/// A bucket counts as active above this rate.
const ACTIVE_RATE: f64 = 2.0 * 1024.0;
/// Programs that moved less than this in a window are called quiet.
const QUIET_BYTES: u64 = 256 * 1024;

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

/// One program's use over a window.
#[derive(Debug, Clone, PartialEq)]
pub struct UsageRow {
    /// Stable identity: the lower-case program path, or the name.
    pub key: String,
    pub name: String,
    pub exe: Option<PathBuf>,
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

/// Bytes one program moved since the previous record.
#[derive(Debug, Clone)]
pub struct Delta {
    pub key: String,
    pub name: String,
    pub exe: Option<PathBuf>,
    pub down: u64,
    pub up: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Program {
    name: String,
    exe: Option<PathBuf>,
    /// `(unix seconds, bytes down, bytes up)` per snapshot, recent only.
    #[serde(skip)]
    fine: VecDeque<(u64, u64, u64)>,
    /// `(unix minute, bytes down, bytes up)`, only for minutes with traffic.
    minutes: VecDeque<(u64, u64, u64)>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Saved {
    programs: HashMap<String, Program>,
}

#[derive(Debug)]
pub(crate) struct UsageHistory {
    programs: HashMap<String, Program>,
    file: Option<PathBuf>,
    retention_days: u32,
    dirty: bool,
}

impl UsageHistory {
    /// Load saved history from `file` if it exists.
    pub(crate) fn load(file: Option<PathBuf>, retention_days: u32) -> Self {
        let programs = file
            .as_deref()
            .filter(|_| retention_days > 0)
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|bytes| serde_json::from_slice::<Saved>(&bytes).ok())
            .map(|saved| saved.programs)
            .unwrap_or_default();
        UsageHistory {
            programs,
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
            match program.minutes.back_mut() {
                Some(last) if last.0 == minute => {
                    last.1 += delta.down;
                    last.2 += delta.up;
                }
                _ => program.minutes.push_back((minute, delta.down, delta.up)),
            }
            self.dirty = true;
        }
        self.prune(now);
    }

    fn prune(&mut self, now: u64) {
        // In memory, keep at least a day even when nothing is saved.
        let keep_minutes = u64::from(self.retention_days.max(1)) * 24 * 60;
        let oldest_minute = (now / 60).saturating_sub(keep_minutes);
        for program in self.programs.values_mut() {
            while program
                .fine
                .front()
                .is_some_and(|s| now.saturating_sub(s.0) > FINE_WINDOW)
            {
                program.fine.pop_front();
            }
            while program.minutes.front().is_some_and(|m| m.0 < oldest_minute) {
                program.minutes.pop_front();
            }
        }
        self.programs
            .retain(|_, p| !p.fine.is_empty() || !p.minutes.is_empty());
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
        }
        if let Ok(bytes) = serde_json::to_vec(&SavedRef {
            programs: &self.programs,
        }) && crate::config::write_atomic(file, &bytes).is_ok()
        {
            self.dirty = false;
        }
    }

    /// Delete all history, in memory and on disk.
    pub(crate) fn clear(&mut self) {
        self.programs.clear();
        if let Some(file) = self.file.as_deref() {
            let _ = std::fs::remove_file(file);
        }
        self.dirty = false;
    }

    /// Every program's use over the `window` ending at `now`, busiest first.
    pub(crate) fn report(&self, now: u64, window: Duration) -> Vec<UsageRow> {
        let window = window.as_secs().max(60);
        let start = now.saturating_sub(window);
        let bucket_secs = (window as f64 / BUCKETS as f64).max(1.0);
        let use_fine = window <= FINE_WINDOW;

        let mut rows: Vec<UsageRow> = self
            .programs
            .iter()
            .filter_map(|(key, program)| {
                let mut down = vec![0u64; BUCKETS];
                let mut up = vec![0u64; BUCKETS];
                let mut place = |at: u64, d: u64, u: u64| {
                    if at < start || at > now {
                        return;
                    }
                    let i = (((at - start) as f64 / bucket_secs) as usize).min(BUCKETS - 1);
                    down[i] += d;
                    up[i] += u;
                };
                if use_fine {
                    for &(at, d, u) in &program.fine {
                        place(at, d, u);
                    }
                } else {
                    for &(minute, d, u) in &program.minutes {
                        // The middle of the minute, but never after `now`:
                        // the current minute is still filling.
                        place((minute * 60 + 30).min(now), d, u);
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
    fn saves_and_loads() {
        let file =
            std::env::temp_dir().join(format!("wiresight-usage-{}.json", std::process::id()));
        let mut history = UsageHistory::load(Some(file.clone()), 7);
        let now = 1_700_000_000;
        history.record(now, vec![delta("a", 5 * 1024 * 1024)]);
        history.save();
        let loaded = UsageHistory::load(Some(file.clone()), 7);
        let _ = std::fs::remove_file(&file);
        let rows = loaded.report(now + 120, Duration::from_secs(3600));
        assert_eq!(rows[0].total_down, 5 * 1024 * 1024);
    }
}
