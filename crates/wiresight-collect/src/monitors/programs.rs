//! Application info monitor: a program seen before whose file changed.
//!
//! A small local store remembers each program file's SHA-256, signer and
//! version. When a program runs again with a different file, the change is
//! sorted: a normal update (same signer) is a notice; a file that lost its
//! signature or is now signed by someone else is an alert, because that is
//! what tampering looks like.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use wiresight_core::SignatureStatus;

use crate::alerting::{External, ExternalKind};
use crate::config::write_atomic;

/// Most program files remembered; the longest unseen are dropped first.
const STORE_LIMIT: usize = 5_000;

/// What a file's signature said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Signer {
    /// Signed and verified, by this subject.
    Signed(String),
    Unsigned,
    /// A signature that does not verify.
    Invalid,
    /// Could not be checked.
    Unknown,
}

impl Signer {
    pub fn from_status(status: &SignatureStatus) -> Option<Signer> {
        match status {
            SignatureStatus::Signed { subject, .. } => Some(Signer::Signed(subject.clone())),
            SignatureStatus::Unsigned => Some(Signer::Unsigned),
            SignatureStatus::Invalid { .. } => Some(Signer::Invalid),
            SignatureStatus::Unavailable { .. } => Some(Signer::Unknown),
            SignatureStatus::Pending => None,
        }
    }
}

/// What is remembered about one program file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramRecord {
    pub sha256: String,
    pub signer: Signer,
    pub version: Option<String>,
    /// File size and modification time (Unix seconds) when last hashed,
    /// to skip hashing a file that has not changed.
    pub size: u64,
    pub modified: u64,
    pub first_seen: u64,
    pub last_seen: u64,
}

/// Facts about a file as it is now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileFacts {
    pub sha256: String,
    pub signer: Signer,
    pub version: Option<String>,
    pub size: u64,
    pub modified: u64,
}

/// How a known file changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Same signer, new file: a normal update.
    Updated,
    /// Was unsigned, now signed.
    NowSigned,
    /// Unsigned before and after; the file changed.
    UnsignedModified,
    /// Was signed, now unsigned.
    LostSignature,
    /// Was signed, now carries a signature that does not verify.
    SignatureBroken,
    /// Signed by someone else now.
    SignerChanged,
}

impl Change {
    /// Losing or changing a signature is the alarming kind.
    pub fn alarming(&self) -> bool {
        matches!(
            self,
            Change::LostSignature | Change::SignatureBroken | Change::SignerChanged
        )
    }
}

/// Sort a change of file. `None` when the file is the same.
pub fn classify(old: &ProgramRecord, new: &FileFacts) -> Option<Change> {
    if old.sha256 == new.sha256 {
        return None;
    }
    Some(match (&old.signer, &new.signer) {
        (Signer::Signed(a), Signer::Signed(b)) if a == b => Change::Updated,
        (Signer::Signed(_), Signer::Signed(_)) => Change::SignerChanged,
        (Signer::Signed(_), Signer::Unsigned) => Change::LostSignature,
        (Signer::Signed(_), Signer::Invalid) => Change::SignatureBroken,
        (_, Signer::Signed(_)) => Change::NowSigned,
        // Nothing known about the signature: judge by the file alone.
        (Signer::Signed(_), Signer::Unknown) => Change::Updated,
        _ => Change::UnsignedModified,
    })
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

fn versions(old: &ProgramRecord, new: &FileFacts) -> String {
    match (&old.version, &new.version) {
        (Some(a), Some(b)) if a != b => format!("version {a} \u{2192} {b}"),
        (Some(a), Some(_)) => format!("still version {a}"),
        (None, Some(b)) => format!("now version {b}"),
        _ => "no version number".to_owned(),
    }
}

/// The alert for a change.
pub fn change_event(
    path: &Path,
    old: &ProgramRecord,
    new: &FileFacts,
    change: &Change,
) -> External {
    let name = file_name(path);
    let was = match &old.signer {
        Signer::Signed(s) => s.clone(),
        _ => String::new(),
    };
    let now = match &new.signer {
        Signer::Signed(s) => s.clone(),
        _ => String::new(),
    };
    let message = match change {
        Change::Updated => format!(
            "{name} was updated ({}){}.",
            versions(old, new),
            if now.is_empty() {
                String::new()
            } else {
                format!(", still signed by {now}")
            }
        ),
        Change::NowSigned => format!(
            "{name}'s file changed ({}) and is now signed by {now}.",
            versions(old, new)
        ),
        Change::UnsignedModified => format!(
            "{name}'s file changed ({}). It is not signed, so there is no telling who made \
             the new file.",
            versions(old, new)
        ),
        Change::LostSignature => format!(
            "{name}'s file changed ({}) and is no longer signed; it was signed by {was}. \
             Programs do not normally lose their signature in an update; this can mean the \
             file was replaced or tampered with.",
            versions(old, new)
        ),
        Change::SignatureBroken => format!(
            "{name}'s file changed ({}) and its signature no longer verifies; it was signed \
             by {was}. The file may have been modified after it was signed.",
            versions(old, new)
        ),
        Change::SignerChanged => format!(
            "{name}'s file changed ({}) and is now signed by {now} instead of {was}. Check \
             that the new publisher is one you expect.",
            versions(old, new)
        ),
    };
    External {
        kind: if change.alarming() {
            ExternalKind::ProgramSignatureChanged
        } else {
            ExternalKind::ProgramChanged
        },
        subject: name,
        message: format!("{message} File: {}", path.display()),
        pid: None,
        exe: Some(path.to_path_buf()),
    }
}

/// The remembered program files, saved in the data folder.
#[derive(Debug, Default)]
pub struct ProgramStore {
    file: Option<PathBuf>,
    records: BTreeMap<String, ProgramRecord>,
    dirty: bool,
}

fn key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

impl ProgramStore {
    pub fn load(file: Option<PathBuf>) -> Self {
        let records = file
            .as_deref()
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        ProgramStore {
            file,
            records,
            dirty: false,
        }
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn get(&self, path: &Path) -> Option<&ProgramRecord> {
        self.records.get(&key(path))
    }

    /// The file is known and its size and time are unchanged, so it need
    /// not be hashed again.
    pub fn unchanged(&self, path: &Path, size: u64, modified: u64) -> bool {
        self.get(path)
            .is_some_and(|r| r.size == size && r.modified == modified)
    }

    /// Note that a known, unchanged file was seen running.
    pub fn touch(&mut self, path: &Path, now: u64) {
        if let Some(r) = self.records.get_mut(&key(path))
            // Saved at most once a day per file for this alone.
            && now.saturating_sub(r.last_seen) > 86_400
        {
            r.last_seen = now;
            self.dirty = true;
        }
    }

    /// Record a file's facts. Returns the alert when a known file changed.
    pub fn observe(&mut self, path: &Path, facts: FileFacts, now: u64) -> Option<External> {
        let k = key(path);
        let event = self
            .records
            .get(&k)
            .and_then(|old| classify(old, &facts).map(|c| change_event(path, old, &facts, &c)));
        let first_seen = self.records.get(&k).map_or(now, |r| r.first_seen);
        self.records.insert(
            k,
            ProgramRecord {
                sha256: facts.sha256,
                signer: facts.signer,
                version: facts.version,
                size: facts.size,
                modified: facts.modified,
                first_seen,
                last_seen: now,
            },
        );
        if self.records.len() > STORE_LIMIT {
            let oldest = self
                .records
                .iter()
                .min_by_key(|(_, r)| r.last_seen)
                .map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                self.records.remove(&oldest);
            }
        }
        self.dirty = true;
        event
    }

    pub fn save(&mut self) {
        if !self.dirty {
            return;
        }
        if let Some(file) = &self.file
            && let Ok(json) = serde_json::to_vec(&self.records)
            && write_atomic(file, &json).is_ok()
        {
            self.dirty = false;
        }
    }
}

/// Size and modification time of a file, for the cheap "has it changed"
/// check.
pub fn stat(path: &Path) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    Some((meta.len(), modified))
}

/// Hash, version and (when `signer` is not given) signature of a file.
pub fn facts(path: &Path, signer: Option<Signer>) -> Option<FileFacts> {
    let (size, modified) = stat(path)?;
    let (sha256, _) = crate::hash::sha256_file(path).ok()?;
    let signer = match signer {
        Some(s) => s,
        None => {
            Signer::from_status(&wiresight_win::verify_signature(path)).unwrap_or(Signer::Unknown)
        }
    };
    Some(FileFacts {
        sha256,
        signer,
        version: wiresight_win::file_version(path),
        size,
        modified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(hash: &str, signer: Signer, version: &str) -> FileFacts {
        FileFacts {
            sha256: hash.into(),
            signer,
            version: Some(version.into()),
            size: 1,
            modified: 1,
        }
    }

    fn signed(s: &str) -> Signer {
        Signer::Signed(s.into())
    }

    #[test]
    fn learns_then_reports_changes() {
        let path = Path::new(r"C:\Program Files\App\app.exe");
        let mut store = ProgramStore::load(None);
        assert!(
            store
                .observe(path, record("aa", signed("App Ltd"), "1.0"), 10)
                .is_none()
        );
        // Same file: nothing.
        assert!(
            store
                .observe(path, record("aa", signed("App Ltd"), "1.0"), 20)
                .is_none()
        );
        // A normal update.
        let update = store
            .observe(path, record("bb", signed("App Ltd"), "1.1"), 30)
            .expect("update");
        assert_eq!(update.kind, ExternalKind::ProgramChanged);
        assert!(
            update.message.contains("version 1.0 \u{2192} 1.1"),
            "{}",
            update.message
        );
        assert!(update.message.contains("still signed by App Ltd"));
        assert_eq!(store.get(path).map(|r| r.first_seen), Some(10));

        // Losing the signature is alarming.
        let lost = store
            .observe(path, record("cc", Signer::Unsigned, "1.1"), 40)
            .expect("lost");
        assert_eq!(lost.kind, ExternalKind::ProgramSignatureChanged);
        assert!(lost.message.contains("no longer signed"));
    }

    #[test]
    fn sorts_every_kind_of_change() {
        let old = ProgramRecord {
            sha256: "aa".into(),
            signer: signed("A"),
            version: None,
            size: 1,
            modified: 1,
            first_seen: 0,
            last_seen: 0,
        };
        let new = |signer| record("bb", signer, "2");
        assert_eq!(classify(&old, &new(signed("A"))), Some(Change::Updated));
        assert_eq!(
            classify(&old, &new(signed("B"))),
            Some(Change::SignerChanged)
        );
        assert_eq!(
            classify(&old, &new(Signer::Invalid)),
            Some(Change::SignatureBroken)
        );
        assert_eq!(classify(&old, &new(Signer::Unknown)), Some(Change::Updated));
        let unsigned = ProgramRecord {
            signer: Signer::Unsigned,
            ..old.clone()
        };
        assert_eq!(
            classify(&unsigned, &new(Signer::Unsigned)),
            Some(Change::UnsignedModified)
        );
        assert_eq!(
            classify(&unsigned, &new(signed("A"))),
            Some(Change::NowSigned)
        );
        assert!(Change::SignerChanged.alarming() && !Change::Updated.alarming());
    }

    #[test]
    fn store_survives_a_round_trip() {
        let dir = std::env::temp_dir().join(format!("wiresight-programs-{}", std::process::id()));
        let file = dir.join("programs.json");
        let path = Path::new(r"C:\x.exe");
        let mut store = ProgramStore::load(Some(file.clone()));
        store.observe(path, record("aa", Signer::Unsigned, "1"), 5);
        store.save();
        let loaded = ProgramStore::load(Some(file));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(loaded.len(), 1);
        assert!(loaded.unchanged(path, 1, 1));
        assert!(!loaded.unchanged(path, 2, 1));
    }
}
