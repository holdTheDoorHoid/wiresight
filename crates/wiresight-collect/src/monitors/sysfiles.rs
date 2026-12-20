//! System file monitor: the network files in
//! `%SystemRoot%\System32\drivers\etc`. The hosts file overrides DNS, so a
//! line added there can quietly send a bank's name to another server. The
//! files are only read.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The files watched.
pub const FILES: [&str; 6] = [
    "hosts",
    "networks",
    "protocol",
    "services",
    "lmhosts",
    "lmhosts.sam",
];

/// Largest file read; the hosts file of a big block list is a few MB.
const MAX_FILE: u64 = 16 * 1024 * 1024;
/// Most hosts entries remembered for showing what changed.
const MAX_ENTRIES: usize = 100_000;
/// Examples named in one message.
const EXAMPLES: usize = 3;

/// What is remembered about one file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileState {
    /// SHA-256 as hex; `None` when the file does not exist.
    pub sha256: Option<String>,
    /// For hosts: its entries as `address name` lines, to show what changed.
    /// `None` when there were too many to keep.
    pub entries: Option<Vec<String>>,
}

/// Name → last state.
pub type SystemFiles = BTreeMap<String, FileState>;

/// The folder the files live in.
pub fn etc_dir() -> Option<PathBuf> {
    let root = std::env::var_os("SystemRoot")?;
    Some(
        PathBuf::from(root)
            .join("System32")
            .join("drivers")
            .join("etc"),
    )
}

fn hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// `address name` for every name on every entry line of a hosts file,
/// lower-cased, without comments.
pub fn hosts_entries(text: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default();
        let mut words = line.split_whitespace();
        let Some(address) = words.next() else {
            continue;
        };
        for name in words {
            out.insert(format!(
                "{} {}",
                address.to_ascii_lowercase(),
                name.to_ascii_lowercase()
            ));
            if out.len() >= MAX_ENTRIES {
                return out.into_iter().collect();
            }
        }
    }
    out.into_iter().collect()
}

/// Read one file's state. `Err` when it exists but cannot be read.
pub fn read_state(dir: &Path, name: &str) -> Result<FileState, String> {
    let path = dir.join(name);
    match std::fs::metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(FileState::default()),
        Err(e) => return Err(e.to_string()),
        Ok(m) if m.len() > MAX_FILE => return Err("the file is too large to read".into()),
        Ok(_) => {}
    }
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let entries = (name == "hosts").then(|| hosts_entries(&String::from_utf8_lossy(&bytes)));
    Ok(FileState {
        sha256: Some(hex(&bytes)),
        entries: entries.filter(|e| e.len() < MAX_ENTRIES),
    })
}

/// A blocking entry points a name at nowhere (or at this PC), as ad
/// blockers do; anything else sends the name to another address.
fn blocks(address: &str) -> bool {
    match address.parse::<IpAddr>() {
        Ok(ip) => ip.is_unspecified() || ip.is_loopback(),
        Err(_) => true,
    }
}

/// What changed in the hosts file, in words.
pub fn hosts_diff(old: &[String], new: &[String]) -> String {
    let old: BTreeSet<&String> = old.iter().collect();
    let new: BTreeSet<&String> = new.iter().collect();
    let added: Vec<&&String> = new.difference(&old).collect();
    let removed = old.difference(&new).count();
    let mut redirects = Vec::new();
    let mut blocked = 0;
    for line in &added {
        let mut parts = line.splitn(2, ' ');
        let (Some(address), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        if blocks(address) {
            blocked += 1;
        } else {
            redirects.push(format!("{name} \u{2192} {address}"));
        }
    }
    let mut text = format!(
        "{} {} added, {} removed.",
        added.len(),
        if added.len() == 1 { "entry" } else { "entries" },
        removed
    );
    if !redirects.is_empty() {
        let shown: Vec<&str> = redirects
            .iter()
            .take(EXAMPLES)
            .map(String::as_str)
            .collect();
        let more = redirects.len().saturating_sub(EXAMPLES);
        text.push_str(&format!(
            " It now sends {}{} to another address. The hosts file overrides DNS, so a name \
             listed there goes wherever the file says; if you did not add this, it may be an \
             attempt to send you to a fake site.",
            shown.join(", "),
            if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            }
        ));
    }
    if blocked > 0 {
        text.push_str(&format!(
            " {blocked} added {} block a name by pointing it at this PC or nowhere, as ad \
             blockers do.",
            if blocked == 1 { "entry" } else { "entries" }
        ));
    }
    text
}

/// The alert text for a change of `name`, or `None` when it did not change.
pub fn change_message(dir: &Path, name: &str, old: &FileState, new: &FileState) -> Option<String> {
    if old.sha256 == new.sha256 {
        return None;
    }
    let path = dir.join(name);
    let what = match (&old.sha256, &new.sha256) {
        (None, Some(_)) => format!("{} was created.", path.display()),
        (Some(_), None) => format!("{} was deleted.", path.display()),
        _ => format!("{} changed.", path.display()),
    };
    let detail = match (&old.entries, &new.entries) {
        (Some(a), Some(b)) => format!(" {}", hosts_diff(a, b)),
        (None, Some(b)) if old.sha256.is_none() => format!(" {}", hosts_diff(&[], b)),
        _ if name == "hosts" && new.sha256.is_some() => {
            " The file is too large to show what changed.".to_owned()
        }
        _ => String::new(),
    };
    Some(format!("{what}{detail}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT_HOSTS: &str = "# Copyright (c) 1993-2009 Microsoft Corp.\r\n\
        #\r\n\
        # localhost name resolution is handled within DNS itself.\r\n\
        #\t127.0.0.1       localhost\r\n\
        #\t::1             localhost\r\n";

    #[test]
    fn entries_skip_comments() {
        assert!(hosts_entries(DEFAULT_HOSTS).is_empty());
        let text = "127.0.0.1 localhost  # me\n0.0.0.0 ads.example ADS2.example\n";
        assert_eq!(
            hosts_entries(text),
            vec![
                "0.0.0.0 ads.example".to_owned(),
                "0.0.0.0 ads2.example".to_owned(),
                "127.0.0.1 localhost".to_owned()
            ]
        );
    }

    #[test]
    fn redirects_are_flagged() {
        let old = hosts_entries(DEFAULT_HOSTS);
        let new = hosts_entries(&format!(
            "{DEFAULT_HOSTS}203.0.113.5 www.mybank.example\n0.0.0.0 tracker.example\n"
        ));
        let text = hosts_diff(&old, &new);
        assert!(text.starts_with("2 entries added, 0 removed."), "{text}");
        assert!(
            text.contains("www.mybank.example \u{2192} 203.0.113.5"),
            "{text}"
        );
        assert!(text.contains("1 added entry block"), "{text}");
    }

    #[test]
    fn messages_for_created_changed_deleted() {
        let dir = Path::new(r"C:\Windows\System32\drivers\etc");
        let missing = FileState::default();
        let present = FileState {
            sha256: Some("aa".into()),
            entries: None,
        };
        let changed = FileState {
            sha256: Some("bb".into()),
            entries: None,
        };
        assert_eq!(change_message(dir, "lmhosts", &missing, &missing), None);
        assert!(
            change_message(dir, "lmhosts", &missing, &present)
                .expect("created")
                .ends_with("was created.")
        );
        assert!(
            change_message(dir, "services", &present, &missing)
                .expect("deleted")
                .ends_with("was deleted.")
        );
        assert!(
            change_message(dir, "hosts", &present, &changed)
                .expect("changed")
                .contains("too large")
        );
    }

    #[test]
    fn reads_the_real_files() {
        let Some(dir) = etc_dir() else { return };
        if dir.exists() {
            let state = read_state(&dir, "hosts").expect("hosts");
            assert!(state.sha256.is_some());
            assert!(state.entries.is_some());
            let none = read_state(&dir, "no-such-file-here").expect("missing");
            assert_eq!(none.sha256, None);
        }
    }
}
