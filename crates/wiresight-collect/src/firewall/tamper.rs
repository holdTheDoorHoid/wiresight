//! Noticing changes made behind Wiresight's back, besides its filters in
//! Windows (which `engine.rs` already compares and puts back):
//!
//! - the Windows hosts file, which malware edits to send well-known names
//!   (banks, updates, antivirus) to its own servers. Wiresight only reads
//!   it and reports what changed; it never writes it;
//! - Wiresight's own rules file, which another program could edit to slip
//!   in an Allow rule for the next start. Wiresight notices and writes its
//!   own copy back.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Largest hosts file read in full; larger ones are only hashed.
const MAX_HOSTS_BYTES: u64 = 4 * 1024 * 1024;
/// Most changed lines reported at once.
pub const MAX_REPORTED: usize = 20;

pub type Hash = [u8; 32];

pub fn hash(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

/// The Windows hosts file.
pub fn hosts_path(windows_dir: &Path) -> PathBuf {
    windows_dir
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts")
}

/// The meaningful lines of a hosts file: comments and blank lines
/// dropped, spacing normalised, bounded in length.
fn entries(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .map(|l| {
            let mut line = l.split_whitespace().collect::<Vec<_>>().join(" ");
            if line.len() > 200 {
                let mut cut = 200;
                while !line.is_char_boundary(cut) {
                    cut -= 1;
                }
                line.truncate(cut);
                line.push('…');
            }
            line
        })
        .collect()
}

/// What changed in the hosts file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostsChange {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    /// An added line sends a name to a real address rather than blocking
    /// it (0.0.0.0, 127.0.0.1 or ::1), the pattern hijacking uses.
    pub redirects: bool,
}

impl HostsChange {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }
}

/// Whether a hosts line points a name at a real address.
fn redirects(line: &str) -> bool {
    line.split_whitespace()
        .next()
        .and_then(|a| a.parse::<IpAddr>().ok())
        .is_some_and(|ip| !(ip.is_unspecified() || ip.is_loopback()))
}

/// Lines added and removed between two versions of the hosts file.
pub fn hosts_diff(old: &str, new: &str) -> HostsChange {
    let (old, new) = (entries(old), entries(new));
    let old_set: std::collections::HashSet<&String> = old.iter().collect();
    let new_set: std::collections::HashSet<&String> = new.iter().collect();
    let added: Vec<String> = new
        .iter()
        .filter(|l| !old_set.contains(l))
        .cloned()
        .collect();
    let removed: Vec<String> = old
        .iter()
        .filter(|l| !new_set.contains(l))
        .cloned()
        .collect();
    HostsChange {
        redirects: added.iter().any(|l| redirects(l)),
        added: added.into_iter().take(MAX_REPORTED).collect(),
        removed: removed.into_iter().take(MAX_REPORTED).collect(),
    }
}

/// Watches the hosts file between checks.
#[derive(Debug, Clone, Default)]
pub struct HostsWatch {
    last: Option<(Hash, String)>,
}

impl HostsWatch {
    /// Read the file and compare it with the last read. The first read
    /// only records it. Returns a change when there is one.
    pub fn check(&mut self, path: &Path) -> Option<HostsChange> {
        let bytes = match std::fs::metadata(path) {
            Ok(meta) if meta.len() <= MAX_HOSTS_BYTES => std::fs::read(path).ok()?,
            Ok(_) => {
                // Too large to diff; compare the hash of the first part.
                let mut buf = Vec::new();
                use std::io::Read;
                std::fs::File::open(path)
                    .ok()?
                    .take(MAX_HOSTS_BYTES)
                    .read_to_end(&mut buf)
                    .ok()?;
                buf
            }
            Err(_) => return None,
        };
        self.observe(&bytes)
    }

    /// Compare `bytes` with the last version seen.
    pub fn observe(&mut self, bytes: &[u8]) -> Option<HostsChange> {
        let digest = hash(bytes);
        let text = String::from_utf8_lossy(bytes).into_owned();
        let previous = self.last.replace((digest, text.clone()));
        let (old_hash, old_text) = previous?;
        if old_hash == digest {
            return None;
        }
        let change = hosts_diff(&old_text, &text);
        // Only spacing or comments changed.
        (!change.is_empty()).then_some(change)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGINAL: &str = "# Copyright (c) 1993-2009 Microsoft Corp.\r\n\
        #\r\n\
        # 127.0.0.1       localhost\r\n\
        0.0.0.0 ads.example.com\r\n";

    #[test]
    fn reports_added_and_removed_lines() {
        let changed = "# Copyright (c) 1993-2009 Microsoft Corp.\n\
            203.0.113.9   www.mybank.example   # hijack\n\
            0.0.0.0 tracker.example\n";
        let diff = hosts_diff(ORIGINAL, changed);
        assert_eq!(
            diff.added,
            vec!["203.0.113.9 www.mybank.example", "0.0.0.0 tracker.example"]
        );
        assert_eq!(diff.removed, vec!["0.0.0.0 ads.example.com"]);
        assert!(diff.redirects);
        let blocking_only = hosts_diff(ORIGINAL, &format!("{ORIGINAL}127.0.0.1 x.example\n"));
        assert!(!blocking_only.redirects);
        assert_eq!(blocking_only.added.len(), 1);
    }

    #[test]
    fn watch_ignores_comment_only_changes() {
        let mut watch = HostsWatch::default();
        assert_eq!(watch.observe(ORIGINAL.as_bytes()), None);
        assert_eq!(watch.observe(ORIGINAL.as_bytes()), None);
        let comment = format!("{ORIGINAL}# a new comment\n");
        assert_eq!(watch.observe(comment.as_bytes()), None);
        let hijack = format!("{comment}198.51.100.1 update.example\n");
        let change = watch.observe(hijack.as_bytes());
        assert!(change.is_some_and(|c| c.redirects && c.added.len() == 1));
        assert_eq!(watch.observe(hijack.as_bytes()), None);
    }

    #[test]
    fn reports_are_bounded() {
        let many: String = (0..100)
            .map(|i| format!("0.0.0.0 h{i}.example\n"))
            .collect();
        let diff = hosts_diff("", &many);
        assert_eq!(diff.added.len(), MAX_REPORTED);
        let long = format!("1.2.3.4 {}\n", "é".repeat(300));
        let diff = hosts_diff("", &long);
        assert!(diff.added[0].chars().count() <= 202);
        // Missing files are not a change.
        let mut watch = HostsWatch::default();
        assert_eq!(watch.check(Path::new(r"Z:\no\such\hosts")), None);
    }
}
