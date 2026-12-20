//! The rules file: Wiresight's own record of rules and mode, and the
//! source of truth Windows' filters are made to match.

use std::path::Path;

use serde::{Deserialize, Serialize};

use super::netprofile::Profiles;
use super::plan::Mode;
use super::rule::{Lifetime, Origin, Rule};

/// Current file layout.
const VERSION: u32 = 1;

/// "Block all" is on. It ends when Windows restarts, like its filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockAll {
    /// Unix time it was turned on.
    pub since: u64,
    /// When Windows had started at that time, if known.
    pub boot: Option<u64>,
}

/// Learning mode is on: programs that go online get Allow rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Learning {
    /// Unix time it started.
    pub since: u64,
    /// Unix time it ends.
    pub until: u64,
    /// Switch to lockdown when it ends.
    pub then_lockdown: bool,
}

/// Longest learning period, in minutes (a week).
pub const MAX_LEARN_MINUTES: u32 = 7 * 24 * 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleFile {
    pub version: u32,
    pub mode: Mode,
    pub block_all: Option<BlockAll>,
    pub rules: Vec<Rule>,
    /// The next rule gets this ID.
    pub next_id: u64,
    pub learning: Option<Learning>,
    /// Firewall control paused since this time: no filters in Windows, rules
    /// kept. Ends when switched back on.
    pub paused: Option<u64>,
    /// Firewall profiles by network. For the active profile, `mode` above
    /// is the one in force; its own copy is brought up to date on
    /// switching away.
    pub profiles: Profiles,
}

impl Default for RuleFile {
    fn default() -> Self {
        RuleFile {
            version: VERSION,
            mode: Mode::Normal,
            block_all: None,
            rules: Vec::new(),
            next_id: 1,
            learning: None,
            paused: None,
            profiles: Profiles::default(),
        }
    }
}

/// Most rules kept, so a runaway script cannot grow the file without end.
pub const MAX_RULES: usize = 5000;

impl RuleFile {
    /// Read the file. `Ok(None)` when there is none yet; an error when it
    /// exists but cannot be read, so a damaged file is never mistaken for
    /// "no rules" (which would remove every filter).
    pub fn load(path: &Path) -> Result<Option<RuleFile>, String> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("could not read {}: {e}", path.display())),
        };
        let file: RuleFile = serde_json::from_slice(&bytes)
            .map_err(|e| format!("{} is damaged: {e}", path.display()))?;
        Ok(Some(file.repaired()))
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let json = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        crate::config::write_atomic(path, &json)
    }

    /// Fix what a hand-edited file could get wrong: duplicate or missing IDs
    /// and too many rules.
    fn repaired(mut self) -> Self {
        self.version = VERSION;
        self.profiles = self.profiles.repaired();
        self.rules.truncate(MAX_RULES);
        let mut seen = std::collections::HashSet::new();
        let mut next = self
            .rules
            .iter()
            .map(|r| r.id)
            .max()
            .unwrap_or(0)
            .max(self.next_id.saturating_sub(1))
            + 1;
        for rule in &mut self.rules {
            if rule.id == 0 || !seen.insert(rule.id) {
                rule.id = next;
                seen.insert(next);
                next += 1;
            }
        }
        self.next_id = next;
        self
    }

    /// Add a rule and return its new ID.
    pub fn add(&mut self, mut rule: Rule, now: u64) -> u64 {
        let id = self.next_id.max(1);
        self.next_id = id + 1;
        rule.id = id;
        if rule.created == 0 {
            rule.created = now;
        }
        self.rules.push(rule);
        if self.rules.len() > MAX_RULES {
            self.rules.remove(0);
        }
        id
    }

    pub fn rule(&self, id: u64) -> Option<&Rule> {
        self.rules.iter().find(|r| r.id == id)
    }

    pub fn rule_mut(&mut self, id: u64) -> Option<&mut Rule> {
        self.rules.iter_mut().find(|r| r.id == id)
    }

    /// Replace the rule with the same ID; returns false if there is none.
    pub fn replace(&mut self, rule: Rule) -> bool {
        match self.rule_mut(rule.id) {
            Some(slot) => {
                *slot = rule;
                true
            }
            None => false,
        }
    }

    pub fn remove(&mut self, id: u64) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| r.id != id);
        self.rules.len() != before
    }

    /// Drop rules that have run their course, and "Block all" from an
    /// earlier Windows session. Returns how many rules were removed.
    pub fn prune(&mut self, now: u64, boot: Option<u64>) -> usize {
        let before = self.rules.len();
        self.rules.retain(|r| !r.expired(now, boot));
        if let Some(BlockAll {
            boot: Some(made), ..
        }) = self.block_all
            && boot.is_some_and(|current| current.abs_diff(made) > 120)
        {
            self.block_all = None;
        }
        before - self.rules.len()
    }

    /// Drop rules that only lasted while Wiresight was open; called at
    /// start-up, since the last run has ended.
    pub fn drop_session_rules(&mut self) -> usize {
        let before = self.rules.len();
        self.rules.retain(|r| r.lifetime != Lifetime::WhileOpen);
        before - self.rules.len()
    }

    /// The soonest time a rule runs out, if any rule has an end time.
    pub fn next_expiry(&self) -> Option<u64> {
        self.rules
            .iter()
            .filter(|r| r.enabled)
            .filter_map(|r| match r.lifetime {
                Lifetime::Until(end) => Some(end),
                _ => None,
            })
            .min()
    }

    /// Emergency stop: no mode, no "Block all", no learning, every rule
    /// turned off (but kept, so it can be turned on again).
    pub fn switch_off(&mut self) {
        self.mode = Mode::Normal;
        self.block_all = None;
        self.learning = None;
        for rule in &mut self.rules {
            rule.enabled = false;
        }
    }

    /// Start learning for `minutes`. Learning runs in normal mode, so
    /// programs can go online and be seen; lockdown follows if asked.
    pub fn start_learning(&mut self, now: u64, minutes: u32, then_lockdown: bool) {
        let minutes = minutes.clamp(1, MAX_LEARN_MINUTES);
        self.learning = Some(Learning {
            since: now,
            until: now + u64::from(minutes) * 60,
            then_lockdown,
        });
        self.mode = Mode::Normal;
    }

    /// End learning if its time is up (or now, with `force`). Returns how
    /// it was set up; switches to lockdown if it asked for that and
    /// `apply` is true.
    pub fn finish_learning(&mut self, now: u64, force: bool, apply: bool) -> Option<Learning> {
        let learning = self.learning?;
        if !force && now < learning.until {
            return None;
        }
        self.learning = None;
        if learning.then_lockdown && apply {
            self.mode = Mode::Lockdown;
        }
        Some(learning)
    }

    /// Rules learning mode added since `since`.
    pub fn learned_since(&self, since: u64) -> impl Iterator<Item = &Rule> {
        self.rules
            .iter()
            .filter(move |r| r.origin == Origin::Learned && r.created >= since)
    }

    /// Add several rules at once; returns their IDs.
    pub fn add_all(&mut self, rules: Vec<Rule>, now: u64) -> Vec<u64> {
        rules.into_iter().map(|r| self.add(r, now)).collect()
    }

    /// Put profile `id` in force: the current mode is kept with the
    /// profile being left, and the new profile's mode takes over. Returns
    /// false if there is no such profile or it is already in force.
    pub fn switch_profile(&mut self, id: u32) -> bool {
        if id == self.profiles.active {
            return false;
        }
        let Some(mode) = self.profiles.get(id).map(|p| p.mode) else {
            return false;
        };
        // Learning picks the mode while it runs; the profiles keep theirs.
        let learning = self.learning.is_some();
        let current = self.mode;
        let active = self.profiles.active;
        if !learning && let Some(p) = self.profiles.get_mut(active) {
            p.mode = current;
        }
        self.profiles.active = id;
        if !learning {
            self.mode = mode;
        }
        true
    }

    /// The mode a profile uses: the one in force for the active profile.
    pub fn profile_mode(&self, id: u32) -> Option<Mode> {
        if id == self.profiles.active {
            return Some(self.mode);
        }
        self.profiles.get(id).map(|p| p.mode)
    }

    /// Remove a profile and take it off every rule. Rules that belonged
    /// only to it are removed too. Returns false if the profile must stay.
    pub fn remove_profile(&mut self, id: u32) -> bool {
        if !self.profiles.remove(id) {
            return false;
        }
        self.rules.retain(|r| r.profiles.ids() != [id]);
        for rule in &mut self.rules {
            rule.profiles.remove(id);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::rule::{Action, Remote};
    use std::path::PathBuf;

    fn rule() -> Rule {
        Rule {
            program: Some(PathBuf::from(r"C:\a.exe")),
            ..Rule::default()
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("wiresight-fw-test-{}-{name}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir.join("firewall-rules.json")
    }

    #[test]
    fn adds_with_fresh_ids() {
        let mut file = RuleFile::default();
        let a = file.add(rule(), 10);
        let b = file.add(rule(), 11);
        assert_eq!((a, b), (1, 2));
        assert_eq!(file.rule(2).map(|r| r.created), Some(11));
        assert!(file.remove(1));
        assert!(!file.remove(1));
        let c = file.add(rule(), 12);
        assert_eq!(c, 3);
    }

    #[test]
    fn switching_profiles_keeps_each_mode() {
        let mut file = RuleFile::default();
        assert_eq!(file.profiles.active, 1);
        file.mode = Mode::Lockdown;
        // Public asks by default.
        assert!(file.switch_profile(3));
        assert_eq!(file.mode, Mode::Ask);
        assert_eq!(file.profile_mode(1), Some(Mode::Lockdown));
        assert!(!file.switch_profile(3));
        assert!(!file.switch_profile(42));
        assert!(file.switch_profile(1));
        assert_eq!(file.mode, Mode::Lockdown);
        // While learning, the mode stays and the profiles keep theirs.
        file.start_learning(0, 10, false);
        let learning_mode = file.mode;
        assert!(file.switch_profile(2));
        assert_eq!(file.mode, learning_mode);
        assert_eq!(file.profile_mode(1), Some(Mode::Lockdown));
    }

    #[test]
    fn removing_a_profile_takes_it_off_rules() {
        let mut file = RuleFile::default();
        let travel = file.profiles.add("Travel", Mode::Lockdown).unwrap_or(0);
        let only = file.add(
            Rule {
                profiles: [travel].into_iter().collect(),
                ..rule()
            },
            0,
        );
        let both = file.add(
            Rule {
                profiles: [1, travel].into_iter().collect(),
                ..rule()
            },
            0,
        );
        let all = file.add(rule(), 0);
        assert!(!file.remove_profile(1));
        assert!(file.remove_profile(travel));
        assert!(file.rule(only).is_none());
        assert_eq!(file.rule(both).map(|r| r.profiles.ids()), Some(vec![1]));
        assert!(file.rule(all).is_some_and(|r| r.profiles.is_empty()));
    }

    #[test]
    fn saves_and_loads() {
        let path = scratch("roundtrip");
        let mut file = RuleFile {
            mode: Mode::Lockdown,
            ..RuleFile::default()
        };
        file.add(
            Rule {
                action: Action::Allow,
                remote: Remote::parse("10.0.0.0/8").ok(),
                note: "office".into(),
                ..rule()
            },
            5,
        );
        assert!(file.save(&path).is_ok());
        let loaded = RuleFile::load(&path);
        assert_eq!(loaded, Ok(Some(file)));
        let _ = std::fs::remove_file(&path);
        assert_eq!(RuleFile::load(&path), Ok(None));
    }

    #[test]
    fn damaged_file_is_an_error_not_an_empty_list() {
        let path = scratch("damaged");
        let _ = std::fs::write(&path, b"{ not json");
        assert!(RuleFile::load(&path).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn repairs_ids() {
        let json = r#"{"rules":[{"id":4},{"id":4},{"id":0}],"next_id":1}"#;
        let file: RuleFile = serde_json::from_str(json).unwrap_or_default();
        let file = file.repaired();
        let ids: Vec<u64> = file.rules.iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![4, 5, 6]);
        assert_eq!(file.next_id, 7);
    }

    #[test]
    fn prunes_expired_and_old_block_all() {
        let mut file = RuleFile::default();
        file.add(
            Rule {
                lifetime: Lifetime::Until(100),
                ..rule()
            },
            1,
        );
        file.add(
            Rule {
                lifetime: Lifetime::Until(300),
                ..rule()
            },
            1,
        );
        file.add(rule(), 1);
        file.add(
            Rule {
                lifetime: Lifetime::WhileOpen,
                ..rule()
            },
            1,
        );
        assert_eq!(file.next_expiry(), Some(100));
        file.block_all = Some(BlockAll {
            since: 1,
            boot: Some(50),
        });
        assert_eq!(file.prune(200, Some(60)), 1);
        assert!(file.block_all.is_some());
        assert_eq!(file.prune(200, Some(9000)), 0);
        assert!(file.block_all.is_none());
        assert_eq!(file.drop_session_rules(), 1);
        assert_eq!(file.rules.len(), 2);
    }

    #[test]
    fn learning_starts_and_ends() {
        let mut file = RuleFile {
            mode: Mode::Lockdown,
            ..RuleFile::default()
        };
        file.start_learning(1000, 60, true);
        assert_eq!(file.mode, Mode::Normal);
        assert_eq!(file.learning.map(|l| l.until), Some(1000 + 3600));
        assert_eq!(file.finish_learning(2000, false, true), None);
        file.add(
            Rule {
                origin: Origin::Learned,
                ..rule()
            },
            1500,
        );
        file.add(rule(), 1500);
        assert_eq!(file.learned_since(1000).count(), 1);
        assert_eq!(file.learned_since(1600).count(), 0);
        let ended = file.finish_learning(4600, false, true);
        assert_eq!(ended.map(|l| l.then_lockdown), Some(true));
        assert_eq!(file.mode, Mode::Lockdown);
        assert!(file.learning.is_none());
        // Stopped early without lockdown.
        file.start_learning(5000, 0, true);
        assert_eq!(file.learning.map(|l| l.until), Some(5060));
        assert!(file.finish_learning(5001, true, false).is_some());
        assert_eq!(file.mode, Mode::Normal);
        // Never longer than a week.
        file.start_learning(0, u32::MAX, false);
        assert_eq!(
            file.learning.map(|l| l.until),
            Some(u64::from(MAX_LEARN_MINUTES) * 60)
        );
        file.switch_off();
        assert!(file.learning.is_none());
    }

    #[test]
    fn switch_off_keeps_rules() {
        let mut file = RuleFile {
            mode: Mode::Lockdown,
            block_all: Some(BlockAll {
                since: 1,
                boot: None,
            }),
            ..RuleFile::default()
        };
        file.add(rule(), 1);
        file.switch_off();
        assert_eq!(file.mode, Mode::Normal);
        assert!(file.block_all.is_none());
        assert_eq!(file.rules.len(), 1);
        assert!(!file.rules[0].enabled);
    }
}
