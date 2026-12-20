//! Settings the collector acts on. The interface stores them with the rest of
//! its preferences and hands them over with [`crate::Handle::set_config`].

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Which running programs the automatic VirusTotal check looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VtScope {
    /// Every program with a file on disk.
    AllPrograms,
    /// Programs with any network socket, including local-only ones.
    WithSockets,
    /// Programs talking to, or reachable from, other devices.
    LeavingMachine,
    /// Programs with a connection to an internet address.
    Internet,
}

impl VtScope {
    pub const ALL: [VtScope; 4] = [
        VtScope::Internet,
        VtScope::LeavingMachine,
        VtScope::WithSockets,
        VtScope::AllPrograms,
    ];

    pub fn label(self) -> &'static str {
        match self {
            VtScope::AllPrograms => "Every running program",
            VtScope::WithSockets => "Programs with any network socket",
            VtScope::LeavingMachine => "Programs talking to other devices",
            VtScope::Internet => "Programs connected to the internet",
        }
    }
}

/// Signed programs the automatic check leaves out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SkipSigned {
    /// Check signed and unsigned programs alike.
    Nothing,
    /// Skip programs with a valid Microsoft signature.
    Microsoft,
    /// Skip every program with a valid signature; check only unsigned ones.
    AnyValid,
}

impl SkipSigned {
    pub const ALL: [SkipSigned; 3] = [
        SkipSigned::Microsoft,
        SkipSigned::AnyValid,
        SkipSigned::Nothing,
    ];

    pub fn label(self) -> &'static str {
        match self {
            SkipSigned::Nothing => "Check signed programs too",
            SkipSigned::Microsoft => "Skip programs signed by Microsoft",
            SkipSigned::AnyValid => "Skip every program with a valid signature",
        }
    }
}

/// Automatic VirusTotal checks. Only file hashes are ever sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VtAuto {
    pub enabled: bool,
    pub scope: VtScope,
    pub skip: SkipSigned,
    /// Requests per minute; free keys allow 4.
    pub per_minute: u32,
    /// Automatic requests per day; free keys allow 500.
    pub daily_cap: u32,
    /// Reuse a saved answer for this many days before asking again.
    /// Zero means never ask again about a file already checked.
    pub recheck_days: u32,
    /// Engines that must flag a file before a warning.
    pub warn_at: u32,
    /// Engines that must call a file malicious before an alert.
    pub alert_at: u32,
    /// Remember answers between runs, in the app's data folder.
    pub save_results: bool,
}

impl Default for VtAuto {
    fn default() -> Self {
        VtAuto {
            enabled: false,
            scope: VtScope::Internet,
            skip: SkipSigned::Microsoft,
            per_minute: 4,
            daily_cap: 500,
            recheck_days: 7,
            warn_at: 1,
            alert_at: 3,
            save_results: true,
        }
    }
}

/// Where host names for remote addresses come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostNames {
    /// Show addresses only.
    Off,
    /// Names this computer already looked up, read from the Windows DNS
    /// cache. Sends nothing.
    CacheOnly,
    /// Also ask the DNS server for the names of other addresses (reverse
    /// lookups). Sends a query per new address.
    CacheAndReverse,
}

impl HostNames {
    pub const ALL: [HostNames; 3] = [
        HostNames::CacheOnly,
        HostNames::CacheAndReverse,
        HostNames::Off,
    ];

    pub fn label(self) -> &'static str {
        match self {
            HostNames::Off => "Off: show addresses only",
            HostNames::CacheOnly => "From this PC's DNS cache (sends nothing)",
            HostNames::CacheAndReverse => "DNS cache, then ask the DNS server (reverse lookup)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub virustotal: VtAuto,
    pub host_names: HostNames,
    /// Days of per-program usage history to keep on disk. Zero keeps
    /// history in memory only, for this run.
    pub history_days: u32,
    /// Count traffic between programs on this PC (loopback) as network use.
    pub count_loopback: bool,
    /// Incognito: record no history at all. The live view still works.
    pub incognito: bool,
    /// Programs (file names such as `firefox.exe`, or full paths) whose
    /// activity is never recorded in any history.
    pub incognito_programs: Vec<String>,
    /// Connection history: how long it is kept and how big it may grow.
    pub connection_history: crate::history::Settings,
}

impl Config {
    /// Whether activity of the program `name` (with file `exe`, if known)
    /// may be written to history. Every history must ask this first.
    pub fn records(&self, name: &str, exe: Option<&std::path::Path>) -> bool {
        if self.incognito {
            return false;
        }
        !self.incognito_programs.iter().any(|entry| {
            let entry = entry.trim();
            !entry.is_empty()
                && (entry.eq_ignore_ascii_case(name)
                    || exe.is_some_and(|exe| {
                        exe.as_os_str()
                            .to_string_lossy()
                            .eq_ignore_ascii_case(entry)
                    }))
        })
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            virustotal: VtAuto::default(),
            host_names: HostNames::CacheOnly,
            history_days: 7,
            count_loopback: false,
            incognito: false,
            incognito_programs: Vec::new(),
            connection_history: crate::history::Settings::default(),
        }
    }
}

/// Folder for the app's own data: `%LOCALAPPDATA%\Wiresight`.
pub fn data_dir() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")?;
    Some(PathBuf::from(base).join(wiresight_core::APP_NAME))
}

/// Write `contents` to `path` through a temporary file, so a crash mid-write
/// cannot leave a truncated file behind.
pub(crate) fn write_atomic(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temp = path.with_extension("tmp");
    std::fs::write(&temp, contents)?;
    std::fs::rename(&temp, path)
}
