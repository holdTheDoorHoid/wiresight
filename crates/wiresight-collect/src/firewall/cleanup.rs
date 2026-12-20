//! Automatic rule cleanup: removing rules for programs that are gone (the
//! file was deleted) or, if the user asks for it, not seen for a number of
//! days. Every removal is written down so it can be shown.
//!
//! The choice is made by [`select`], which only looks at what it is given,
//! so it can be tested without files or clocks.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::rule::{Lifetime, Rule, SYSTEM_PROGRAM};

/// A missing file must still be missing this long after it was first found
/// missing before its rules go (a program being updated or a drive being
/// remounted is back well within this).
pub const MISSING_FOR: u64 = 60 * 60;
/// Removals remembered for the interface.
pub const MAX_LOG: usize = 100;
/// Programs remembered as seen.
pub const MAX_SEEN: usize = 20_000;

/// Why a rule was removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reason {
    /// The program's file no longer exists.
    Missing,
    /// The program was not seen for this many days.
    Unseen(u32),
}

impl Reason {
    pub fn text(self) -> String {
        match self {
            Reason::Missing => "the program's file is gone".to_owned(),
            Reason::Unseen(days) => format!("the program was not seen for {days} days"),
        }
    }
}

/// One removal, for the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Removal {
    pub at: u64,
    pub rule: Rule,
    pub reason: Reason,
}

/// Whether a program file is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    Present,
    Missing,
    /// Cannot tell, for example because its drive is not connected.
    Unknown,
}

/// Look at a program file. A file on a drive that is not there (a USB
/// stick, a network share) counts as unknown, never as missing.
pub fn presence(path: &Path) -> Presence {
    if path.is_file() {
        return Presence::Present;
    }
    if !path.is_absolute() {
        return Presence::Unknown;
    }
    // "C:\" or "\\server\share\": the part before the first folder.
    let drive = path
        .components()
        .take_while(|c| !matches!(c, std::path::Component::Normal(_)))
        .collect::<PathBuf>();
    if drive.as_os_str().is_empty() || !drive.exists() {
        Presence::Unknown
    } else {
        Presence::Missing
    }
}

/// What cleanup keeps between runs, saved to firewall-seen.json.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Memory {
    /// When each program (lower-case path) was last seen using the network.
    pub seen: HashMap<String, u64>,
    /// When seen-tracking started; nothing counts as unseen before this.
    pub since: u64,
    /// Programs found missing, with when they were first found so.
    pub missing: HashMap<String, u64>,
    /// Recent removals, newest last.
    pub log: VecDeque<Removal>,
}

fn key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

impl Memory {
    /// Note that `program` used the network at `now`.
    pub fn saw(&mut self, program: &Path, now: u64) {
        if self.seen.len() >= MAX_SEEN && !self.seen.contains_key(&key(program)) {
            // Forget the longest-unseen program.
            if let Some(oldest) = self
                .seen
                .iter()
                .min_by_key(|(_, t)| **t)
                .map(|(k, _)| k.clone())
            {
                self.seen.remove(&oldest);
            }
        }
        self.seen.insert(key(program), now);
    }

    pub fn last_seen(&self, program: &Path) -> Option<u64> {
        self.seen.get(&key(program)).copied()
    }

    pub fn record(&mut self, removal: Removal) {
        if self.log.len() >= MAX_LOG {
            self.log.pop_front();
        }
        self.log.push_back(removal);
    }
}

/// The cleanup settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub missing: bool,
    /// `Some(days)`: remove rules for programs not seen for that long.
    pub unseen_days: Option<u32>,
}

/// Programs that are never cleaned up after: the system and Windows' own.
fn exempt(program: &Path, windows_dir: &Path) -> bool {
    program.as_os_str() == SYSTEM_PROGRAM
        || key(program).starts_with(&format!("{}\\", key(windows_dir)))
}

/// The rules to remove now, with why. `memory.missing` is brought up to
/// date: programs found missing are noted, ones that came back are
/// forgotten. Only lasting rules about a program are considered.
pub fn select(
    rules: &[Rule],
    settings: Settings,
    memory: &mut Memory,
    now: u64,
    windows_dir: &Path,
    presence: impl Fn(&Path) -> Presence,
) -> Vec<(u64, Reason)> {
    let mut out = Vec::new();
    let mut checked: HashMap<String, Presence> = HashMap::new();
    let mut still_missing = HashMap::new();
    for rule in rules {
        let Some(program) = rule.program.as_deref() else {
            continue;
        };
        if rule.lifetime != Lifetime::Always || exempt(program, windows_dir) {
            continue;
        }
        let k = key(program);
        if settings.missing {
            let p = *checked
                .entry(k.clone())
                .or_insert_with(|| presence(program));
            if p == Presence::Missing {
                let first = memory.missing.get(&k).copied().unwrap_or(now);
                still_missing.insert(k.clone(), first);
                if now.saturating_sub(first) >= MISSING_FOR {
                    out.push((rule.id, Reason::Missing));
                    continue;
                }
            } else if p == Presence::Unknown
                && let Some(first) = memory.missing.get(&k)
            {
                // Keep counting from before; do not remove while unsure.
                still_missing.insert(k.clone(), *first);
            }
        }
        if let Some(days) = settings.unseen_days {
            let days = days.max(1);
            let last = memory
                .last_seen(program)
                .unwrap_or(0)
                .max(rule.created)
                .max(memory.since);
            if now.saturating_sub(last) >= u64::from(days) * 86_400 {
                out.push((rule.id, Reason::Unseen(days)));
            }
        }
    }
    if settings.missing {
        memory.missing = still_missing;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: u64, program: &str, created: u64) -> Rule {
        Rule {
            id,
            program: Some(PathBuf::from(program)),
            created,
            ..Rule::default()
        }
    }

    #[test]
    fn missing_programs_go_after_two_checks() {
        let windows = Path::new(r"C:\Windows");
        let rules = [
            rule(1, r"C:\Gone\old.exe", 0),
            rule(2, r"C:\Apps\here.exe", 0),
            rule(3, r"E:\Portable\tool.exe", 0),
            rule(4, r"C:\Windows\System32\gone.exe", 0),
            Rule {
                lifetime: Lifetime::UntilReboot { boot: 1 },
                ..rule(5, r"C:\Gone\old.exe", 0)
            },
            Rule {
                program: None,
                ..rule(6, "", 0)
            },
        ];
        let look = |p: &Path| match p.to_string_lossy().as_ref() {
            r"C:\Apps\here.exe" => Presence::Present,
            r"E:\Portable\tool.exe" => Presence::Unknown,
            _ => Presence::Missing,
        };
        let settings = Settings {
            missing: true,
            unseen_days: None,
        };
        let mut memory = Memory::default();
        // First check: noted, nothing removed.
        assert!(select(&rules, settings, &mut memory, 1000, windows, look).is_empty());
        assert_eq!(memory.missing.len(), 1);
        // Too soon.
        assert!(select(&rules, settings, &mut memory, 1000 + 60, windows, look).is_empty());
        let out = select(
            &rules,
            settings,
            &mut memory,
            1000 + MISSING_FOR,
            windows,
            look,
        );
        assert_eq!(out, vec![(1, Reason::Missing)]);
        // The file came back: forgotten.
        let back = |_: &Path| Presence::Present;
        assert!(select(&rules, settings, &mut memory, 9999, windows, back).is_empty());
        assert!(memory.missing.is_empty());
        // Off: nothing.
        let off = Settings {
            missing: false,
            unseen_days: None,
        };
        assert!(select(&rules, off, &mut memory, 99_999, windows, look).is_empty());
    }

    #[test]
    fn unseen_programs_go_after_the_chosen_days() {
        let windows = Path::new(r"C:\Windows");
        let day = 86_400;
        let rules = [
            rule(1, r"C:\Apps\old.exe", 0),
            rule(2, r"C:\Apps\busy.exe", 0),
            rule(3, r"C:\Apps\new.exe", 40 * day),
        ];
        let mut memory = Memory {
            since: day,
            ..Memory::default()
        };
        memory.saw(Path::new(r"C:\APPS\BUSY.EXE"), 35 * day);
        let settings = Settings {
            missing: false,
            unseen_days: Some(30),
        };
        let here = |_: &Path| Presence::Present;
        let out = select(&rules, settings, &mut memory, 45 * day, windows, here);
        assert_eq!(out, vec![(1, Reason::Unseen(30))]);
        // Tracking only just started: nothing is unseen yet.
        let mut fresh = Memory {
            since: 44 * day,
            ..Memory::default()
        };
        assert!(select(&rules, settings, &mut fresh, 45 * day, windows, here).is_empty());
    }

    #[test]
    fn memory_is_bounded() {
        let mut memory = Memory::default();
        for i in 0..(MAX_SEEN + 5) {
            memory.saw(&PathBuf::from(format!(r"C:\p{i}.exe")), i as u64);
        }
        assert_eq!(memory.seen.len(), MAX_SEEN);
        assert!(memory.last_seen(Path::new(r"C:\p0.exe")).is_none());
        for i in 0..(MAX_LOG + 3) {
            memory.record(Removal {
                at: i as u64,
                rule: Rule::default(),
                reason: Reason::Missing,
            });
        }
        assert_eq!(memory.log.len(), MAX_LOG);
        assert_eq!(memory.log.front().map(|r| r.at), Some(3));
        assert_eq!(presence(Path::new(r"Q:\surely\not\here.exe")), {
            if Path::new(r"Q:\").exists() {
                Presence::Missing
            } else {
                Presence::Unknown
            }
        });
    }
}
