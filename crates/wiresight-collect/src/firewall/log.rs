//! Connections Wiresight's filters blocked, grouped so a program retrying
//! the same address a thousand times is one line with a count. Bounded in
//! size and age.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::plan::Cause;
use super::rule::{program_name, same_program};

/// Most distinct entries kept; the least recently seen goes first.
pub const MAX_ENTRIES: usize = 1000;
/// Per-minute counts kept for the "blocked in the last hour" figure.
const MINUTES: usize = 60;

/// A group of blocked attempts with the same program, address, port,
/// protocol and direction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blocked {
    /// `None` when Windows did not say which program it was.
    pub program: Option<PathBuf>,
    pub remote: Option<IpAddr>,
    /// The remote port for outgoing attempts, the local port for incoming.
    pub port: u16,
    /// IP protocol number (6 TCP, 17 UDP), 0 when unknown.
    pub protocol: u8,
    pub outbound: bool,
    /// Unix times of the first and latest attempt.
    pub first: u64,
    pub last: u64,
    pub count: u64,
    /// What blocked it (the latest attempt's cause).
    pub cause: Cause,
}

impl Blocked {
    pub fn name(&self) -> String {
        self.program
            .as_deref()
            .map_or_else(|| "Unknown program".to_owned(), program_name)
    }

    pub fn protocol_label(&self) -> &'static str {
        match self.protocol {
            6 => "TCP",
            17 => "UDP",
            1 | 58 => "ICMP",
            _ => "",
        }
    }

    /// Whether two entries are the same kind of connection (one line in
    /// the list).
    pub fn same_group(&self, other: &Blocked) -> bool {
        self.remote == other.remote
            && self.port == other.port
            && self.protocol == other.protocol
            && self.outbound == other.outbound
            && match (&self.program, &other.program) {
                (Some(a), Some(b)) => same_program(a, b),
                (None, None) => true,
                _ => false,
            }
    }
}

/// What recording an attempt changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Recorded {
    /// The attempt started a new group.
    pub new_entry: bool,
    /// No earlier entry names this program.
    pub new_program: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BlockLog {
    entries: Vec<Blocked>,
    /// (minute since the epoch, attempts in that minute), oldest first.
    minutes: VecDeque<(u64, u64)>,
}

impl BlockLog {
    pub fn entries(&self) -> &[Blocked] {
        &self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Add one attempt.
    pub fn record(&mut self, attempt: Blocked) -> Recorded {
        self.count_minute(attempt.last, attempt.count);
        if let Some(entry) = self.entries.iter_mut().find(|e| e.same_group(&attempt)) {
            entry.count = entry.count.saturating_add(attempt.count);
            entry.first = entry.first.min(attempt.first);
            entry.last = entry.last.max(attempt.last);
            entry.cause = attempt.cause;
            return Recorded::default();
        }
        let new_program = match &attempt.program {
            Some(p) => !self
                .entries
                .iter()
                .any(|e| e.program.as_deref().is_some_and(|q| same_program(p, q))),
            None => false,
        };
        if self.entries.len() >= MAX_ENTRIES
            && let Some(oldest) = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last)
                .map(|(i, _)| i)
        {
            self.entries.swap_remove(oldest);
        }
        self.entries.push(attempt);
        Recorded {
            new_entry: true,
            new_program,
        }
    }

    fn count_minute(&mut self, time: u64, count: u64) {
        let minute = time / 60;
        match self.minutes.iter_mut().find(|(m, _)| *m == minute) {
            Some((_, n)) => *n = n.saturating_add(count),
            None => {
                self.minutes.push_back((minute, count));
                self.minutes.make_contiguous().sort_by_key(|(m, _)| *m);
                while self.minutes.len() > MINUTES {
                    self.minutes.pop_front();
                }
            }
        }
    }

    /// Blocked attempts in the 60 minutes up to `now`.
    pub fn last_hour(&self, now: u64) -> u64 {
        let since = (now / 60).saturating_sub(MINUTES as u64 - 1);
        self.minutes
            .iter()
            .filter(|(m, _)| *m >= since)
            .map(|(_, n)| n)
            .sum()
    }

    /// Forget entries last seen more than `keep_secs` ago. Returns true if
    /// anything was removed.
    pub fn prune(&mut self, now: u64, keep_secs: u64) -> bool {
        let before = self.entries.len();
        let cutoff = now.saturating_sub(keep_secs);
        self.entries.retain(|e| e.last >= cutoff);
        let oldest_minute = (now / 60).saturating_sub(MINUTES as u64);
        self.minutes.retain(|(m, _)| *m >= oldest_minute);
        self.entries.len() != before
    }

    /// Forget a program's entries, for example once it is allowed.
    pub fn forget_program(&mut self, program: &std::path::Path) {
        self.entries.retain(|e| {
            e.program
                .as_deref()
                .is_none_or(|p| !same_program(p, program))
        });
    }

    /// Forget the entries for these kinds of connection.
    pub fn forget_entries(&mut self, entries: &[Blocked]) {
        self.entries
            .retain(|e| !entries.iter().any(|x| x.same_group(e)));
    }

    /// Forget entries caused by a rule that no longer blocks.
    pub fn forget_cause(&mut self, cause: Cause) {
        self.entries.retain(|e| e.cause != cause);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.minutes.clear();
    }

    /// Keep at most [`MAX_ENTRIES`], after reading a file that may have
    /// been edited by hand.
    pub fn repaired(mut self) -> Self {
        if self.entries.len() > MAX_ENTRIES {
            self.entries.sort_by_key(|e| std::cmp::Reverse(e.last));
            self.entries.truncate(MAX_ENTRIES);
        }
        while self.minutes.len() > MINUTES {
            self.minutes.pop_front();
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attempt(program: &str, remote: &str, port: u16, at: u64) -> Blocked {
        Blocked {
            program: Some(PathBuf::from(program)),
            remote: remote.parse().ok(),
            port,
            protocol: 6,
            outbound: true,
            first: at,
            last: at,
            count: 1,
            cause: Cause::Lockdown,
        }
    }

    #[test]
    fn groups_repeated_attempts() {
        let mut log = BlockLog::default();
        let first = log.record(attempt(r"C:\a.exe", "1.1.1.1", 443, 100));
        assert!(first.new_entry && first.new_program);
        let again = log.record(attempt(r"c:\A.EXE", "1.1.1.1", 443, 160));
        assert!(!again.new_entry);
        let other_port = log.record(attempt(r"C:\a.exe", "1.1.1.1", 80, 170));
        assert!(other_port.new_entry && !other_port.new_program);
        assert_eq!(log.entries().len(), 2);
        let grouped = &log.entries()[0];
        assert_eq!((grouped.count, grouped.first, grouped.last), (2, 100, 160));
        let mut inbound = attempt(r"C:\a.exe", "1.1.1.1", 443, 200);
        inbound.outbound = false;
        assert!(log.record(inbound).new_entry);
    }

    #[test]
    fn stays_bounded() {
        let mut log = BlockLog::default();
        for i in 0..(MAX_ENTRIES as u64 + 50) {
            log.record(attempt(
                r"C:\a.exe",
                "1.1.1.1",
                (i % 60_000) as u16 + 1,
                1000 + i,
            ));
        }
        assert_eq!(log.entries().len(), MAX_ENTRIES);
        // The oldest ones went.
        assert!(log.entries().iter().all(|e| e.last >= 1050));
        assert!(log.minutes.len() <= MINUTES);
    }

    #[test]
    fn counts_the_last_hour() {
        let mut log = BlockLog::default();
        log.record(attempt(r"C:\a.exe", "1.1.1.1", 1, 0));
        log.record(attempt(r"C:\a.exe", "1.1.1.1", 1, 7200));
        log.record(attempt(r"C:\b.exe", "1.1.1.1", 1, 7230));
        assert_eq!(log.last_hour(7250), 2);
        assert_eq!(log.last_hour(7200 + 3600 + 60), 0);
    }

    #[test]
    fn prunes_old_entries() {
        let mut log = BlockLog::default();
        log.record(attempt(r"C:\a.exe", "1.1.1.1", 1, 100));
        log.record(attempt(r"C:\b.exe", "1.1.1.1", 1, 5000));
        assert!(log.prune(5000, 3600));
        assert_eq!(log.entries().len(), 1);
        assert!(!log.prune(5000, 3600));
        log.forget_program(std::path::Path::new(r"c:\B.exe"));
        assert!(log.is_empty());
    }

    #[test]
    fn unknown_programs_group_together() {
        let mut log = BlockLog::default();
        let mut a = attempt("x", "1.1.1.1", 1, 1);
        a.program = None;
        assert!(!log.record(a.clone()).new_program);
        assert!(!log.record(a).new_entry);
        assert_eq!(log.entries()[0].name(), "Unknown program");
    }

    #[test]
    fn serializes_and_repairs() {
        let mut log = BlockLog::default();
        log.record(attempt(r"C:\a.exe", "2001:db8::1", 53, 100));
        let json = serde_json::to_string(&log).unwrap_or_default();
        let back: BlockLog = serde_json::from_str(&json).unwrap_or_default();
        assert_eq!(back, log);
        let mut big = BlockLog::default();
        for i in 0..(MAX_ENTRIES + 5) {
            big.entries
                .push(attempt(r"C:\a.exe", "1.1.1.1", 1, i as u64));
        }
        assert_eq!(big.repaired().entries().len(), MAX_ENTRIES);
    }
}
