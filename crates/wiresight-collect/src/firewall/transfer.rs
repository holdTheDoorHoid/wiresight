//! Export and import: rules, profiles, mode and firewall settings as one
//! JSON file, for a backup or another PC.
//!
//! Importing never trusts the file: it must say it is a Wiresight firewall
//! file, be small, and every rule is checked like one typed in. Only rules
//! that last until removed travel; temporary ones are left out. The result
//! is worked out against the current rules first, so the person sees what
//! would change before anything does.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::Config;
use super::feeds::FEEDS;
use super::netprofile::{Profiles, clean_name};
use super::plan::Mode;
use super::rule::{Lifetime, Remote, Rule};
use super::store::{MAX_RULES, RuleFile};

/// Written in every export, and required on import.
pub const FORMAT: &str = "wiresight-firewall";
/// Current layout of the export file.
pub const VERSION: u32 = 1;
/// Largest file read on import.
pub const MAX_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Export {
    pub format: String,
    pub version: u32,
    /// Unix time the file was written.
    pub exported: u64,
    pub mode: Mode,
    pub profiles: Profiles,
    pub rules: Vec<Rule>,
    pub settings: Option<Config>,
}

impl Default for Export {
    fn default() -> Self {
        Export {
            format: String::new(),
            version: 0,
            exported: 0,
            mode: Mode::Normal,
            profiles: Profiles::default(),
            rules: Vec::new(),
            settings: None,
        }
    }
}

/// Make an export of the rules that last until removed, the profiles (with
/// the networks linked to them), the mode and, if given, the settings.
pub fn export(file: &RuleFile, settings: Option<&Config>, now: u64) -> Export {
    Export {
        format: FORMAT.to_owned(),
        version: VERSION,
        exported: now,
        mode: file.mode,
        profiles: file.profiles.clone(),
        rules: file
            .rules
            .iter()
            .filter(|r| r.lifetime == Lifetime::Always)
            .cloned()
            .collect(),
        settings: settings.cloned(),
    }
}

/// Where an export goes unless the person chooses otherwise: Documents.
pub fn default_path(now: u64) -> PathBuf {
    let base = std::env::var_os("USERPROFILE")
        .map(|home| PathBuf::from(home).join("Documents"))
        .filter(|p| p.is_dir())
        .or_else(|| std::env::var_os("USERPROFILE").map(PathBuf::from))
        .unwrap_or_default();
    let day = now / 86_400;
    let (y, m, d) = civil(day);
    base.join(format!("wiresight-firewall-{y:04}-{m:02}-{d:02}.json"))
}

/// Days since 1970 to a calendar date (proleptic Gregorian).
fn civil(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

/// Write an export. Refuses to overwrite a file that is not a Wiresight
/// export.
pub fn write(path: &Path, export: &Export) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("Type where to save the file.".into());
    }
    if path.is_dir() {
        return Err("That is a folder; add a file name ending in .json.".into());
    }
    if path.exists() && read(path).is_err() {
        return Err(
            "A different file already has that name; choose another name so it is not replaced."
                .into(),
        );
    }
    let json = serde_json::to_vec_pretty(export).map_err(|e| e.to_string())?;
    crate::config::write_atomic(path, &json).map_err(|e| format!("Could not save: {e}"))
}

/// Read and check an export file.
pub fn read(path: &Path) -> Result<Export, String> {
    if path.as_os_str().is_empty() {
        return Err("Type the path of the file to import.".into());
    }
    let size = std::fs::metadata(path)
        .map_err(|e| format!("Could not open {}: {e}", path.display()))?
        .len();
    if size > MAX_BYTES {
        return Err("The file is too large to be a Wiresight firewall export.".into());
    }
    let bytes = std::fs::read(path).map_err(|e| format!("Could not read: {e}"))?;
    parse(&bytes)
}

/// Check an export's bytes.
pub fn parse(bytes: &[u8]) -> Result<Export, String> {
    if bytes.len() as u64 > MAX_BYTES {
        return Err("The file is too large to be a Wiresight firewall export.".into());
    }
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| format!("This is not a JSON file ({e})."))?;
    if value.get("format").and_then(|f| f.as_str()) != Some(FORMAT) {
        return Err("This is not a Wiresight firewall export.".into());
    }
    let mut export: Export = serde_json::from_value(value)
        .map_err(|e| format!("The file is a Wiresight export but is damaged: {e}"))?;
    if export.version == 0 || export.version > VERSION {
        return Err(
            "The file was made by a newer Wiresight. Update Wiresight to import it.".into(),
        );
    }
    if export.rules.len() > MAX_RULES {
        return Err(format!(
            "The file has more than {MAX_RULES} rules, which is more than Wiresight keeps."
        ));
    }
    export.profiles = export.profiles.repaired();
    Ok(export)
}

/// What an import would do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Rules that would be added.
    pub added: Vec<Rule>,
    /// Rules already present, left as they are.
    pub duplicates: usize,
    /// Temporary rules in the file, left out.
    pub temporary: usize,
    /// Rules that failed the checks: their summary or position, and why.
    pub skipped: Vec<(String, String)>,
    /// Profiles that would be created, by name.
    pub new_profiles: Vec<String>,
    /// Rules the current file has that would be removed (replace only).
    pub removed: usize,
}

/// The same rule, ignoring ID, creation time, on/off and note.
pub fn same_rule(a: &Rule, b: &Rule) -> bool {
    a.action == b.action
        && a.program == b.program
        && a.remote == b.remote
        && a.remote_ports == b.remote_ports
        && a.local_ports == b.local_ports
        && a.protocol == b.protocol
        && a.direction == b.direction
        && a.lifetime == b.lifetime
        && a.origin == b.origin
        && a.profiles == b.profiles
}

/// Check one imported rule like one typed in, and put its remote in the
/// form Wiresight itself writes.
fn checked(rule: &Rule) -> Result<Rule, String> {
    let mut rule = rule.clone();
    rule.validate()?;
    if let Some(remote) = &rule.remote {
        let text = remote.text();
        if text.len() > 300 {
            return Err("The address is too long".into());
        }
        rule.remote = Some(Remote::parse(&text)?);
    }
    if let Some(program) = &rule.program
        && program.as_os_str().len() > 1024
    {
        return Err("The program path is too long".into());
    }
    Ok(rule)
}

fn label(rule: &Rule, index: usize) -> String {
    let summary = rule.summary();
    if summary.is_empty() {
        format!("Rule {} in the file", index + 1)
    } else {
        summary
    }
}

/// Add the file's rules to `current`, leaving out ones already there.
/// Profiles are matched by name; missing ones are made (without network
/// links, which belong to the PC that made the file). Mode, settings and
/// profiles' modes are left alone.
pub fn merge(current: &RuleFile, import: &Export, now: u64) -> (RuleFile, Outcome) {
    let mut file = current.clone();
    let mut outcome = Outcome::default();
    let mut ids: BTreeMap<u32, Option<u32>> = BTreeMap::new();
    for (index, rule) in import.rules.iter().enumerate() {
        if rule.lifetime != Lifetime::Always {
            outcome.temporary += 1;
            continue;
        }
        let mut rule = match checked(rule) {
            Ok(rule) => rule,
            Err(why) => {
                outcome.skipped.push((label(rule, index), why));
                continue;
            }
        };
        if !rule.profiles.is_empty() {
            let mut mapped = super::netprofile::ProfileSet::default();
            for id in rule.profiles.ids() {
                let local = *ids.entry(id).or_insert_with(|| {
                    let theirs = import.profiles.get(id)?;
                    let name = clean_name(&theirs.name)?;
                    if let Some(p) = file
                        .profiles
                        .list
                        .iter()
                        .find(|p| p.name.eq_ignore_ascii_case(&name))
                    {
                        return Some(p.id);
                    }
                    let made = file.profiles.add(&name, theirs.mode)?;
                    outcome.new_profiles.push(name);
                    Some(made)
                });
                if let Some(local) = local {
                    mapped.insert(local);
                }
            }
            if mapped.is_empty() {
                outcome.skipped.push((
                    label(&rule, index),
                    "Its profiles could not be made here".into(),
                ));
                continue;
            }
            rule.profiles = mapped;
        }
        if file.rules.iter().any(|r| same_rule(r, &rule)) {
            outcome.duplicates += 1;
            continue;
        }
        if file.rules.len() >= MAX_RULES {
            outcome.skipped.push((
                label(&rule, index),
                "Wiresight keeps at most 5000 rules".into(),
            ));
            continue;
        }
        outcome.added.push(rule.clone());
        file.add(rule, now);
    }
    (file, outcome)
}

/// Use the file's rules, profiles and mode instead of the current ones.
/// "Block all", a pause and learning in progress are kept as they are.
pub fn replace(current: &RuleFile, import: &Export, now: u64) -> (RuleFile, Outcome) {
    let mut file = RuleFile {
        mode: import.mode,
        rules: Vec::new(),
        next_id: 1,
        profiles: import.profiles.clone().repaired(),
        ..current.clone()
    };
    let mut outcome = Outcome {
        removed: current.rules.len(),
        ..Outcome::default()
    };
    if let Some(active) = file.profiles.get_mut(file.profiles.active) {
        active.mode = import.mode;
    }
    for (index, rule) in import.rules.iter().enumerate() {
        if rule.lifetime != Lifetime::Always {
            outcome.temporary += 1;
            continue;
        }
        let mut rule = match checked(rule) {
            Ok(rule) => rule,
            Err(why) => {
                outcome.skipped.push((label(rule, index), why));
                continue;
            }
        };
        if !rule.profiles.is_empty() {
            let had = rule.profiles;
            for id in had.ids() {
                if file.profiles.get(id).is_none() {
                    rule.profiles.remove(id);
                }
            }
            if rule.profiles.is_empty() {
                outcome.skipped.push((
                    label(&rule, index),
                    "It belongs to a profile the file does not have".into(),
                ));
                continue;
            }
        }
        if file.rules.iter().any(|r| same_rule(r, &rule)) {
            outcome.duplicates += 1;
            continue;
        }
        outcome.added.push(rule.clone());
        file.add(rule, now);
    }
    (file, outcome)
}

/// Settings that differ, in words, for the preview.
pub fn settings_changes(current: &Config, new: &Config) -> Vec<&'static str> {
    let (Ok(a), Ok(b)) = (serde_json::to_value(current), serde_json::to_value(new)) else {
        return vec!["Firewall settings"];
    };
    let names: [(&str, &str); 19] = [
        ("start_mode", "Mode when Wiresight starts"),
        ("log_blocked", "Listing blocked connections"),
        ("log_hours", "How long blocked connections are listed"),
        ("notify_blocked", "Notices for blocked connections"),
        ("notify_new_program", "Notices for new programs in lockdown"),
        ("confirm_system", "Asking before blocking Windows programs"),
        ("lockdown_allow", "Exceptions that keep Windows working"),
        (
            "block_malware_ports",
            "Blocking remote-control malware ports",
        ),
        ("threat_lists", "Threat lists"),
        ("watch_hosts", "Watching the hosts file"),
        ("guard_rules_file", "Guarding the rules file"),
        ("learn_minutes", "Learning period"),
        ("learn_then_lockdown", "Lockdown after learning"),
        ("ask_timeout_secs", "How long questions wait"),
        ("ask_corner", "Where questions appear"),
        ("cleanup_missing", "Cleanup of rules for deleted programs"),
        ("cleanup_unseen", "Cleanup of rules for unused programs"),
        ("cleanup_days", "Days before unused programs' rules go"),
        ("custom_list", "Your own list"),
    ];
    let mut changes = Vec::new();
    let mut known = std::collections::HashSet::new();
    for (key, name) in names {
        known.insert(key);
        if a.get(key) != b.get(key) {
            changes.push(name);
        }
    }
    let unnamed = a
        .as_object()
        .into_iter()
        .flat_map(|o| o.iter())
        .any(|(k, v)| !known.contains(k.as_str()) && b.get(k) != Some(v));
    if unnamed {
        changes.push("Other firewall settings");
    }
    changes
}

/// Threat lists the new settings would start downloading, by name.
pub fn downloads_turned_on(current: &Config, new: &Config) -> Vec<&'static str> {
    FEEDS
        .iter()
        .filter(|feed| new.threat_lists.choice(feed).on && !current.threat_lists.choice(feed).on)
        .map(|feed| feed.name)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::rule::Action;

    fn rule(program: &str, remote: Option<&str>) -> Rule {
        Rule {
            program: Some(PathBuf::from(program)),
            remote: remote.map(|r| Remote::parse(r).unwrap_or(Remote::Internet)),
            ..Rule::default()
        }
    }

    fn file_with(rules: Vec<Rule>) -> RuleFile {
        let mut file = RuleFile::default();
        for r in rules {
            file.add(r, 100);
        }
        file
    }

    #[test]
    fn export_round_trips_and_leaves_out_temporary_rules() {
        let mut file = file_with(vec![
            rule("C:\\a.exe", None),
            Rule {
                lifetime: Lifetime::Until(5000),
                ..rule("C:\\b.exe", None)
            },
            rule("C:\\c.exe", Some("country RU")),
        ]);
        file.mode = Mode::Lockdown;
        let settings = Config {
            log_hours: 7,
            ..Config::default()
        };
        let export = export(&file, Some(&settings), 1_766_000_000);
        assert_eq!(export.rules.len(), 2);
        let bytes = serde_json::to_vec(&export).unwrap_or_default();
        let back = parse(&bytes);
        assert_eq!(back.as_ref().map(|e| e.rules.len()), Ok(2));
        assert_eq!(back.as_ref().map(|e| e.mode), Ok(Mode::Lockdown));
        assert_eq!(
            back.as_ref()
                .ok()
                .and_then(|e| e.settings.as_ref())
                .map(|s| s.log_hours),
            Some(7)
        );
    }

    #[test]
    fn rejects_files_that_are_not_exports() {
        assert!(parse(b"not json").is_err());
        assert!(parse(br#"{"rules": []}"#).is_err());
        assert!(parse(br#"{"format": "something-else", "version": 1}"#).is_err());
        assert!(parse(br#"{"format": "wiresight-firewall", "version": 99}"#).is_err());
        assert!(parse(br#"{"format": "wiresight-firewall", "version": 1, "rules": 5}"#).is_err());
        assert!(parse(br#"{"format": "wiresight-firewall", "version": 1}"#).is_ok());
        let huge = vec![b' '; MAX_BYTES as usize + 1];
        assert!(parse(&huge).is_err());
    }

    #[test]
    fn merge_adds_new_rules_once_and_skips_bad_ones() {
        let current = file_with(vec![rule("C:\\a.exe", None)]);
        let mut theirs = file_with(vec![
            rule("C:\\a.exe", None),
            rule("C:\\b.exe", Some("8.8.8.8")),
            Rule {
                note: "relative path".into(),
                ..rule("b.exe", None)
            },
            Rule {
                lifetime: Lifetime::WhileOpen,
                ..rule("C:\\c.exe", None)
            },
        ]);
        theirs.rules[0].note = "only the note differs".into();
        let import = export(&theirs, None, 0);
        // WhileOpen is not exported; put it back to see it left out on import.
        let mut import = import;
        import.rules.push(theirs.rules[3].clone());
        let (merged, outcome) = merge(&current, &import, 200);
        assert_eq!(outcome.added.len(), 1);
        assert_eq!(outcome.duplicates, 1);
        assert_eq!(outcome.temporary, 1);
        assert_eq!(outcome.skipped.len(), 1);
        assert_eq!(merged.rules.len(), 2);
        assert!(merged.rules.iter().all(|r| r.id != 0));
        // Importing again adds nothing.
        let (_, again) = merge(&merged, &import, 300);
        assert!(again.added.is_empty());
    }

    #[test]
    fn merge_matches_profiles_by_name_and_makes_missing_ones() {
        let current = RuleFile::default();
        let mut theirs = RuleFile::default();
        let office = theirs.profiles.add("Office", Mode::Lockdown).unwrap_or(0);
        let mut home_only = rule("C:\\a.exe", None);
        home_only.profiles.insert(1);
        let mut office_only = rule("C:\\b.exe", None);
        office_only.profiles.insert(office);
        theirs.add(home_only, 1);
        theirs.add(office_only, 1);
        let (merged, outcome) = merge(&current, &export(&theirs, None, 0), 2);
        assert_eq!(outcome.new_profiles, vec!["Office".to_owned()]);
        let local_office = merged
            .profiles
            .list
            .iter()
            .find(|p| p.name == "Office")
            .map(|p| (p.id, p.mode));
        assert_eq!(local_office.map(|o| o.1), Some(Mode::Lockdown));
        let ids: Vec<Vec<u32>> = merged.rules.iter().map(|r| r.profiles.ids()).collect();
        assert_eq!(ids, vec![vec![1], vec![local_office.map_or(0, |o| o.0)]]);
        assert_eq!(merged.mode, current.mode);
    }

    #[test]
    fn replace_uses_the_file_and_keeps_block_all() {
        let mut current = file_with(vec![rule("C:\\a.exe", None), rule("C:\\x.exe", None)]);
        current.block_all = Some(crate::firewall::BlockAll {
            since: 1,
            boot: None,
        });
        let mut theirs = file_with(vec![Rule {
            action: Action::Allow,
            ..rule("C:\\b.exe", Some("example.com"))
        }]);
        theirs.mode = Mode::Ask;
        let (replaced, outcome) = replace(&current, &export(&theirs, None, 0), 5);
        assert_eq!(outcome.removed, 2);
        assert_eq!(outcome.added.len(), 1);
        assert_eq!(replaced.rules.len(), 1);
        assert_eq!(replaced.mode, Mode::Ask);
        assert!(replaced.block_all.is_some());
        assert_eq!(replaced.rules[0].action, Action::Allow);
    }

    #[test]
    fn settings_preview_names_changes_and_new_downloads() {
        let current = Config::default();
        assert!(settings_changes(&current, &current).is_empty());
        let mut new = Config {
            log_hours: 48,
            ..Config::default()
        };
        assert_eq!(
            settings_changes(&current, &new),
            vec!["How long blocked connections are listed"]
        );
        assert!(downloads_turned_on(&current, &new).is_empty());
        new.threat_lists.set_choice(
            &FEEDS[0],
            crate::firewall::feeds::FeedChoice {
                on: true,
                ..Default::default()
            },
        );
        assert_eq!(downloads_turned_on(&current, &new), vec![FEEDS[0].name]);
    }

    #[test]
    fn default_path_is_dated() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(20_440), (2025, 12, 18));
        let name = default_path(20_440 * 86_400);
        assert!(name.ends_with("wiresight-firewall-2025-12-18.json"));
    }
}
