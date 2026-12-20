//! Settings tamper monitor: Wiresight's own settings file changed by
//! something other than Wiresight. Malware that wants to go unnoticed may
//! try to switch alerts off or trust itself by editing that file.

use sha2::{Digest, Sha256};

use crate::alerting::{External, ExternalKind};

/// SHA-256 of some bytes as hex.
pub fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// What the settings file is known to contain.
#[derive(Debug, Default)]
pub struct SettingsWatch {
    /// Hash of the file as last accepted: as found at start, as written by
    /// the app, or as already reported.
    accepted: Option<Option<String>>,
}

impl SettingsWatch {
    /// Look at the file's current hash (`None`: no file). `written_by_app`
    /// says whether the current content is what the app holds, and is only
    /// asked when the hash is new. Returns the alert for a change made by
    /// something else.
    pub fn check(
        &mut self,
        current: Option<String>,
        file: &str,
        written_by_app: impl FnOnce() -> bool,
    ) -> Option<External> {
        let Some(accepted) = &self.accepted else {
            self.accepted = Some(current);
            return None;
        };
        if *accepted == current {
            return None;
        }
        let was_missing = accepted.is_none();
        self.accepted = Some(current.clone());
        if current.is_some() && written_by_app() {
            return None;
        }
        let what = match (was_missing, current.is_some()) {
            (_, false) => "was deleted",
            (true, true) => "was created",
            (false, true) => "was changed",
        };
        Some(External {
            kind: ExternalKind::SettingsTampered,
            subject: "Wiresight settings".to_owned(),
            message: format!(
                "Wiresight's settings file {what} by another program: {file}. Wiresight keeps \
                 using the settings it has and writes them back at the next change. If you did \
                 not edit the file yourself, check which programs run on this PC."
            ),
            pid: None,
            exe: None,
        })
    }

    /// The app wrote the file: accept its new content.
    pub fn accept(&mut self, current: Option<String>) {
        self.accepted = Some(current);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_writes_are_accepted_others_reported_once() {
        let mut watch = SettingsWatch::default();
        let file = "settings.json";
        assert!(watch.check(Some(hash(b"a")), file, || false).is_none());
        assert!(watch.check(Some(hash(b"a")), file, || false).is_none());
        // The app saved new settings.
        assert!(watch.check(Some(hash(b"b")), file, || true).is_none());
        // Something else edited it.
        let alert = watch
            .check(Some(hash(b"c")), file, || false)
            .expect("alert");
        assert_eq!(alert.kind, ExternalKind::SettingsTampered);
        assert!(alert.message.contains("was changed"));
        // Reported once.
        assert!(watch.check(Some(hash(b"c")), file, || false).is_none());
        // Deleted.
        let gone = watch.check(None, file, || true).expect("deleted");
        assert!(gone.message.contains("was deleted"));
    }
}
