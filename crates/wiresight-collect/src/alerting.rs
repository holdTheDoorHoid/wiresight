//! User-defined alerts: rules that watch for something (a finding, a
//! traffic threshold, a program going online for the first time, a new
//! open port, events from the firewall, network scan or internet tests),
//! and say what to do when it happens.
//!
//! The engine is plain logic: it is fed snapshots and outside events with
//! the current time and returns the alerts that fired. Carrying out the
//! responses (a desktop notification, a sound, blocking a program) is up to
//! the caller.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use wiresight_core::{AddrScope, Finding, ProcessEntry, RuleId, Severity, Snapshot, TcpState};

use crate::config::write_atomic;

pub use wiresight_win::{
    EventLevel, EventLog, Notifier, idle_seconds, local_time, session_locked, warning_sound,
    work_area,
};

/// Most alerts kept in the history.
const HISTORY_LIMIT: usize = 2_000;
/// Most programs and ports remembered as known.
const KNOWN_LIMIT: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Direction {
    Download,
    Upload,
    Either,
}

impl Direction {
    pub const ALL: [Direction; 3] = [Direction::Download, Direction::Upload, Direction::Either];

    pub fn label(self) -> &'static str {
        match self {
            Direction::Download => "downloading",
            Direction::Upload => "uploading",
            Direction::Either => "downloading or uploading",
        }
    }

    fn pick(self, down: f64, up: f64) -> f64 {
        match self {
            Direction::Download => down,
            Direction::Upload => up,
            Direction::Either => down + up,
        }
    }
}

/// Events other parts of the app report to the alert engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExternalKind {
    /// The firewall blocked a connection attempt.
    FirewallBlocked,
    /// In lockdown mode, a program not yet allowed tried to connect.
    FirewallNewProgram,
    /// A device appeared on the local network for the first time.
    NewDevice,
    /// The router's hardware address changed, or one address answered with
    /// several (possible ARP spoofing).
    NetworkAnomaly,
    /// A device on the network opened a port it did not have before.
    DevicePortOpened,
    /// The internet connection went down (or came back).
    Outage,
    /// A speed test came in well below the plan speed.
    SlowConnection,
    /// Packet loss or latency above the set limits.
    PoorQuality,
    /// A connection to a country on the watch list.
    WatchedCountry,
    /// A connection to an address (or host name) on a threat list.
    ThreatListMatch,
    /// The per-user or WinHTTP proxy settings changed.
    ProxyChanged,
    /// A network adapter's DNS servers changed.
    DnsChanged,
    /// A known program's file changed: an update, or an unsigned file
    /// modified.
    ProgramChanged,
    /// A known program's file lost its signature or got another signer.
    ProgramSignatureChanged,
    /// hosts, networks, protocol, services or lmhosts changed.
    SystemFileChanged,
    /// A WiFi network with your network's name but weaker security, or
    /// your network losing its password.
    WifiEvilTwin,
    /// Someone connected to this PC with Remote Desktop.
    RemoteDesktop,
    /// Wiresight's settings file was changed by another program.
    SettingsTampered,
    /// A watched device went offline or came back.
    DeviceOnlineOffline,
    /// A summary of what happened while you were away.
    WhileAway,
    /// Data use is close to or over the data plan's limit.
    DataPlan,
    /// One address flooded, scanned or kept trying to log in to this PC
    /// (auto-block).
    InboundAbuse,
    /// The router opened a new port to the internet (UPnP).
    RouterPortMapping,
    /// A risky service was found on a device on the network.
    RiskyService,
}

impl ExternalKind {
    pub const ALL: [ExternalKind; 24] = [
        ExternalKind::FirewallBlocked,
        ExternalKind::FirewallNewProgram,
        ExternalKind::NewDevice,
        ExternalKind::NetworkAnomaly,
        ExternalKind::DevicePortOpened,
        ExternalKind::Outage,
        ExternalKind::SlowConnection,
        ExternalKind::PoorQuality,
        ExternalKind::WatchedCountry,
        ExternalKind::ThreatListMatch,
        ExternalKind::ProxyChanged,
        ExternalKind::DnsChanged,
        ExternalKind::ProgramChanged,
        ExternalKind::ProgramSignatureChanged,
        ExternalKind::SystemFileChanged,
        ExternalKind::WifiEvilTwin,
        ExternalKind::RemoteDesktop,
        ExternalKind::SettingsTampered,
        ExternalKind::DeviceOnlineOffline,
        ExternalKind::WhileAway,
        ExternalKind::DataPlan,
        ExternalKind::InboundAbuse,
        ExternalKind::RouterPortMapping,
        ExternalKind::RiskyService,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ExternalKind::FirewallBlocked => "The firewall blocks a connection",
            ExternalKind::FirewallNewProgram => "A new program asks to connect (lockdown)",
            ExternalKind::NewDevice => "A new device joins the network",
            ExternalKind::NetworkAnomaly => "Router or address spoofing signs",
            ExternalKind::DevicePortOpened => "A device opens a new port",
            ExternalKind::Outage => "The internet goes down",
            ExternalKind::SlowConnection => "Speed falls well below the plan",
            ExternalKind::PoorQuality => "Packet loss or latency too high",
            ExternalKind::WatchedCountry => "A connection to a watched country",
            ExternalKind::ThreatListMatch => "A connection to an address on a threat list",
            ExternalKind::ProxyChanged => "The proxy settings change",
            ExternalKind::DnsChanged => "The DNS servers change",
            ExternalKind::ProgramChanged => "A known program's file changes",
            ExternalKind::ProgramSignatureChanged => "A program loses or changes its signature",
            ExternalKind::SystemFileChanged => "The hosts file or another network file changes",
            ExternalKind::WifiEvilTwin => "A WiFi network imitates yours (evil twin)",
            ExternalKind::RemoteDesktop => "Someone connects with Remote Desktop",
            ExternalKind::SettingsTampered => "Another program changes Wiresight's settings",
            ExternalKind::DeviceOnlineOffline => "A watched device goes offline or comes back",
            ExternalKind::WhileAway => "Summary of what happened while you were away",
            ExternalKind::DataPlan => "Data plan limit",
            ExternalKind::InboundAbuse => "An address floods, scans or keeps trying to log in",
            ExternalKind::RouterPortMapping => "The router opens a port to the internet",
            ExternalKind::RiskyService => "A risky service is found on a device",
        }
    }
}

/// What a rule watches for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Trigger {
    /// One of the built-in warning signs, at or above a severity.
    Finding { min_severity: Severity },
    /// A program moves data faster than a rate for a while.
    ProgramRate {
        direction: Direction,
        kib_per_sec: u32,
        for_secs: u32,
    },
    /// A program moves more than an amount within a time window.
    ProgramVolume {
        direction: Direction,
        mib: u32,
        within_mins: u32,
    },
    /// The whole computer moves data faster than a rate for a while.
    TotalRate {
        direction: Direction,
        kib_per_sec: u32,
        for_secs: u32,
    },
    /// A program talks to another device for the first time.
    NewProgramOnNetwork,
    /// A program starts accepting connections from the network on a port
    /// it did not before.
    NewListeningPort,
    /// A program holds more than this many open connections.
    ManyConnections { count: u32 },
    /// A program talks to more than this many different addresses at
    /// once, typical of scanning or some malware.
    ManyRemoteHosts { count: u32 },
    /// An event from the firewall, network scan or internet tests.
    External { kind: ExternalKind },
}

impl Trigger {
    /// Templates offered when adding a rule.
    pub fn templates() -> Vec<Trigger> {
        let mut out = vec![
            Trigger::Finding {
                min_severity: Severity::Warning,
            },
            Trigger::ProgramRate {
                direction: Direction::Upload,
                kib_per_sec: 1024,
                for_secs: 60,
            },
            Trigger::ProgramVolume {
                direction: Direction::Upload,
                mib: 500,
                within_mins: 60,
            },
            Trigger::TotalRate {
                direction: Direction::Either,
                kib_per_sec: 10 * 1024,
                for_secs: 300,
            },
            Trigger::NewProgramOnNetwork,
            Trigger::NewListeningPort,
            Trigger::ManyConnections { count: 100 },
            Trigger::ManyRemoteHosts { count: 50 },
        ];
        out.extend(
            ExternalKind::ALL
                .iter()
                .map(|&kind| Trigger::External { kind }),
        );
        out
    }

    /// Short name of the kind of trigger.
    pub fn kind_label(&self) -> &'static str {
        match self {
            Trigger::Finding { .. } => "A warning sign is found",
            Trigger::ProgramRate { .. } => "A program uses a lot of bandwidth",
            Trigger::ProgramVolume { .. } => "A program moves a lot of data",
            Trigger::TotalRate { .. } => "This PC uses a lot of bandwidth",
            Trigger::NewProgramOnNetwork => "A program goes online for the first time",
            Trigger::NewListeningPort => "A new port opens to the network",
            Trigger::ManyConnections { .. } => "A program opens many connections",
            Trigger::ManyRemoteHosts { .. } => "A program contacts many addresses",
            Trigger::External { kind } => kind.label(),
        }
    }

    /// The whole condition in plain words.
    pub fn describe(&self) -> String {
        match self {
            Trigger::Finding { min_severity } => format!(
                "a program shows a warning sign rated {} or higher",
                min_severity.label().to_lowercase()
            ),
            Trigger::ProgramRate {
                direction,
                kib_per_sec,
                for_secs,
            } => format!(
                "a program keeps {} above {} for {}",
                direction.label(),
                rate_words(*kib_per_sec),
                secs_words(*for_secs)
            ),
            Trigger::ProgramVolume {
                direction,
                mib,
                within_mins,
            } => format!(
                "a program is {} more than {mib} MB within {}",
                direction.label(),
                secs_words(within_mins.saturating_mul(60))
            ),
            Trigger::TotalRate {
                direction,
                kib_per_sec,
                for_secs,
            } => format!(
                "this PC keeps {} above {} for {}",
                direction.label(),
                rate_words(*kib_per_sec),
                secs_words(*for_secs)
            ),
            Trigger::NewProgramOnNetwork => {
                "a program talks to another device for the first time".to_owned()
            }
            Trigger::NewListeningPort => {
                "a program opens a new port that other devices can reach".to_owned()
            }
            Trigger::ManyConnections { count } => {
                format!("a program holds more than {count} open connections")
            }
            Trigger::ManyRemoteHosts { count } => {
                format!("a program talks to more than {count} different addresses at once")
            }
            Trigger::External { kind } => kind.label().to_lowercase(),
        }
    }

    /// Needs per-program traffic, which needs administrator rights.
    pub fn needs_traffic(&self) -> bool {
        matches!(
            self,
            Trigger::ProgramRate { .. } | Trigger::ProgramVolume { .. }
        )
    }
}

fn rate_words(kib_per_sec: u32) -> String {
    if kib_per_sec >= 1024 {
        format!("{:.1} MB/s", f64::from(kib_per_sec) / 1024.0)
    } else {
        format!("{kib_per_sec} KB/s")
    }
}

fn secs_words(secs: u32) -> String {
    match secs {
        0..=89 => format!("{secs} seconds"),
        90..=5399 => format!("{} minutes", (secs + 30) / 60),
        _ => format!("{:.1} hours", f64::from(secs) / 3600.0),
    }
}

/// Which programs a rule applies to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Scope {
    /// Program names or paths (or parts of them); empty means every program.
    pub only: Vec<String>,
    /// Program names or paths (or parts of them) never alerted on.
    pub except: Vec<String>,
    /// Only programs without a valid signature.
    pub unsigned_only: bool,
}

impl Scope {
    fn matches(&self, name: &str, exe: Option<&Path>, signed: bool) -> bool {
        if self.unsigned_only && signed {
            return false;
        }
        let name = name.to_lowercase();
        let path = exe.map(|p| p.to_string_lossy().to_lowercase());
        let hit = |pattern: &String| {
            let pattern = pattern.trim().to_lowercase();
            !pattern.is_empty()
                && (name == pattern
                    || name.contains(&pattern)
                    || path.as_deref().is_some_and(|p| p.contains(&pattern)))
        };
        if self.except.iter().any(hit) {
            return false;
        }
        self.only.iter().all(|p| p.trim().is_empty()) || self.only.iter().any(hit)
    }
}

/// What to do when a rule fires. The alert is always kept in the history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Responses {
    /// A message inside the app window.
    pub in_app: bool,
    /// A pop-up in the corner of the screen, even when the window is in
    /// the background or minimised. How it looks is set in [`Popups`].
    pub desktop: bool,
    pub sound: bool,
    /// Flash the taskbar button until the window is looked at.
    pub flash: bool,
    /// Block the program with the firewall (needs administrator rights).
    pub block_program: bool,
    /// Also append the alert to a log file in the app's data folder.
    pub log_file: bool,
    /// Also write the alert to the Windows Application event log.
    pub event_log: bool,
}

impl Default for Responses {
    fn default() -> Self {
        Responses {
            in_app: true,
            desktop: false,
            sound: false,
            flash: false,
            block_program: false,
            log_file: false,
            event_log: false,
        }
    }
}

impl Responses {
    pub fn describe(&self) -> String {
        let mut parts = vec!["list it under Alerts"];
        if self.in_app {
            parts.push("show a message in the app");
        }
        if self.desktop {
            parts.push("pop up in the corner of the screen");
        }
        if self.sound {
            parts.push("play a sound");
        }
        if self.flash {
            parts.push("flash the taskbar");
        }
        if self.block_program {
            parts.push("block the program");
        }
        if self.log_file {
            parts.push("write it to the log file");
        }
        if self.event_log {
            parts.push("write it to the Windows event log");
        }
        match parts.split_last() {
            Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
            _ => parts.join(""),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertRule {
    pub id: u64,
    pub enabled: bool,
    pub name: String,
    pub severity: Severity,
    pub trigger: Trigger,
    pub scope: Scope,
    pub responses: Responses,
    /// Minutes before the same rule alerts again about the same thing.
    pub cooldown_mins: u32,
}

impl Default for AlertRule {
    fn default() -> Self {
        AlertRule {
            id: 0,
            enabled: true,
            name: String::new(),
            severity: Severity::Warning,
            trigger: Trigger::NewProgramOnNetwork,
            scope: Scope::default(),
            responses: Responses::default(),
            cooldown_mins: 30,
        }
    }
}

impl AlertRule {
    /// The whole rule in one sentence.
    pub fn sentence(&self) -> String {
        format!(
            "When {}, {}.",
            self.trigger.describe(),
            self.responses.describe()
        )
    }
}

/// What a pop-up is drawn as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PopupStyle {
    /// Wiresight's own card, with buttons to act on the alert.
    Wiresight,
    /// A standard Windows notification, which also lands in the
    /// notification centre.
    Windows,
    /// Both.
    Both,
}

impl PopupStyle {
    pub const ALL: [PopupStyle; 3] = [PopupStyle::Wiresight, PopupStyle::Windows, PopupStyle::Both];

    pub fn label(self) -> &'static str {
        match self {
            PopupStyle::Wiresight => "Wiresight pop-up, with buttons",
            PopupStyle::Windows => "Windows notification",
            PopupStyle::Both => "Both",
        }
    }

    pub fn own(self) -> bool {
        matches!(self, PopupStyle::Wiresight | PopupStyle::Both)
    }

    pub fn windows(self) -> bool {
        matches!(self, PopupStyle::Windows | PopupStyle::Both)
    }
}

/// Screen corner for Wiresight's own pop-ups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Corner {
    BottomRight,
    BottomLeft,
    TopRight,
    TopLeft,
}

impl Corner {
    pub const ALL: [Corner; 4] = [
        Corner::BottomRight,
        Corner::BottomLeft,
        Corner::TopRight,
        Corner::TopLeft,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Corner::BottomRight => "Bottom right",
            Corner::BottomLeft => "Bottom left",
            Corner::TopRight => "Top right",
            Corner::TopLeft => "Top left",
        }
    }
}

/// How pop-ups look and behave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Popups {
    pub style: PopupStyle,
    pub corner: Corner,
    /// Seconds a pop-up stays up; 0 keeps it until it is closed. Pointing
    /// at a pop-up keeps it up.
    pub seconds: u32,
    /// Most pop-ups on screen at once; older ones make way.
    pub max_visible: u8,
    /// Only alerts at or above this rating pop up.
    pub min_severity: Severity,
    /// Also pop up while the Wiresight window is in front.
    pub when_window_active: bool,
    /// Offer Block, Show and Mute buttons on the pop-up.
    pub buttons: bool,
}

impl Default for Popups {
    fn default() -> Self {
        Popups {
            style: PopupStyle::Wiresight,
            corner: Corner::BottomRight,
            seconds: 12,
            max_visible: 3,
            min_severity: Severity::Notice,
            when_window_active: true,
            buttons: true,
        }
    }
}

/// Alert settings, saved with the app's preferences.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub rules: Vec<AlertRule>,
    /// Built-in warning signs that are switched off entirely.
    pub muted_findings: Vec<RuleId>,
    /// Programs whose warning signs are not shown (names or paths).
    pub trusted_programs: Vec<String>,
    /// Hours (0–23, local time) during which alerts are only listed:
    /// no messages, notifications, sounds or flashing.
    pub quiet_hours: Option<(u8, u8)>,
    /// Master switch for pop-ups.
    pub desktop_notifications: bool,
    /// How pop-ups look and behave.
    pub popups: Popups,
    /// Country codes (ISO 3166, such as `RU`) that raise
    /// [`ExternalKind::WatchedCountry`] when a program connects there.
    pub watched_countries: Vec<String>,
    /// Ids of built-in rules this config has already been given, so a rule
    /// added in a later version appears once and a deleted one stays gone.
    /// Missing in files from before it existed, hence its own default.
    #[serde(default)]
    pub offered_defaults: Vec<u64>,
    /// Pop-ups, notifications, sounds and flashing are held back until this
    /// time (Unix seconds). Alerts are still listed.
    pub snoozed_until: Option<u64>,
    /// Write every alert to the Windows event log, whatever its rule says.
    pub event_log_all: bool,
    /// Which security monitors run.
    pub monitors: Monitors,
    /// Keys of network devices whose going offline or coming back raises
    /// [`ExternalKind::DeviceOnlineOffline`].
    pub watched_devices: Vec<String>,
}

/// Switches and settings for the security monitors. Each one only reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Monitors {
    /// Per-user and WinHTTP proxy settings.
    pub proxy: bool,
    /// DNS servers of each network adapter.
    pub dns: bool,
    /// Programs' files, signatures and versions.
    pub programs: bool,
    /// hosts, networks, protocol, services and lmhosts.
    pub system_files: bool,
    /// WiFi networks imitating yours.
    pub wifi: bool,
    /// Incoming Remote Desktop connections.
    pub remote_desktop: bool,
    /// Wiresight's own settings file.
    pub settings_file: bool,
    /// Random-looking host names (a warning sign).
    pub domain_names: bool,
    /// Minutes without keyboard or mouse input that count as being away;
    /// 0 turns the summary off.
    pub away_minutes: u32,
    /// Show the summary even when nothing happened.
    pub away_always: bool,
}

impl Default for Monitors {
    fn default() -> Self {
        Monitors {
            proxy: true,
            dns: true,
            programs: true,
            system_files: true,
            wifi: true,
            remote_desktop: true,
            settings_file: true,
            domain_names: true,
            away_minutes: 10,
            away_always: false,
        }
    }
}

/// Built-in rules that existed before [`Config::offered_defaults`] did.
const FIRST_UNTRACKED_DEFAULTS: u64 = 11;

impl Config {
    /// Add built-in rules introduced since this config was saved. Returns
    /// whether anything changed.
    pub fn add_new_defaults(&mut self) -> bool {
        let before = (self.rules.len(), self.offered_defaults.len());
        if self.offered_defaults.is_empty() {
            self.offered_defaults = (1..=FIRST_UNTRACKED_DEFAULTS).collect();
        }
        for rule in Config::built_in().rules {
            if self.offered_defaults.contains(&rule.id) {
                continue;
            }
            self.offered_defaults.push(rule.id);
            if !self.rules.iter().any(|r| r.id == rule.id) {
                self.rules.push(rule);
            }
        }
        before != (self.rules.len(), self.offered_defaults.len())
    }
}

impl Default for Config {
    fn default() -> Self {
        let mut config = Self::built_in();
        config.offered_defaults = config.rules.iter().map(|r| r.id).collect();
        config
    }
}

impl Config {
    fn built_in() -> Self {
        let rule = |id, name: &str, severity, trigger, responses| AlertRule {
            id,
            name: name.to_owned(),
            severity,
            trigger,
            responses,
            ..AlertRule::default()
        };
        let toast = Responses::default();
        let loud = Responses {
            desktop: true,
            flash: true,
            ..Responses::default()
        };
        let quiet = Responses {
            in_app: false,
            ..Responses::default()
        };
        // A corner pop-up and nothing louder.
        let popup = Responses {
            desktop: true,
            ..Responses::default()
        };
        Config {
            rules: vec![
                rule(
                    1,
                    "Serious warning sign",
                    Severity::Alert,
                    Trigger::Finding {
                        min_severity: Severity::Alert,
                    },
                    loud.clone(),
                ),
                rule(
                    2,
                    "New program online",
                    Severity::Notice,
                    Trigger::NewProgramOnNetwork,
                    quiet.clone(),
                ),
                rule(
                    3,
                    "New open port",
                    Severity::Warning,
                    Trigger::NewListeningPort,
                    toast.clone(),
                ),
                rule(
                    4,
                    "Heavy upload",
                    Severity::Notice,
                    Trigger::ProgramRate {
                        direction: Direction::Upload,
                        kib_per_sec: 2048,
                        for_secs: 120,
                    },
                    toast.clone(),
                ),
                rule(
                    5,
                    "New device on the network",
                    Severity::Notice,
                    Trigger::External {
                        kind: ExternalKind::NewDevice,
                    },
                    toast.clone(),
                ),
                rule(
                    6,
                    "Possible spoofing on the network",
                    Severity::Alert,
                    Trigger::External {
                        kind: ExternalKind::NetworkAnomaly,
                    },
                    loud.clone(),
                ),
                rule(
                    7,
                    "Internet outage",
                    Severity::Warning,
                    Trigger::External {
                        kind: ExternalKind::Outage,
                    },
                    toast.clone(),
                ),
                rule(
                    9,
                    "Device opened a port",
                    Severity::Warning,
                    Trigger::External {
                        kind: ExternalKind::DevicePortOpened,
                    },
                    toast.clone(),
                ),
                rule(
                    10,
                    "Connection quality",
                    Severity::Notice,
                    Trigger::External {
                        kind: ExternalKind::PoorQuality,
                    },
                    toast.clone(),
                ),
                rule(
                    11,
                    "Slow connection",
                    Severity::Notice,
                    Trigger::External {
                        kind: ExternalKind::SlowConnection,
                    },
                    toast.clone(),
                ),
                rule(
                    8,
                    "Program asks to connect",
                    Severity::Notice,
                    Trigger::External {
                        kind: ExternalKind::FirewallNewProgram,
                    },
                    loud.clone(),
                ),
                rule(
                    12,
                    "Threat list match",
                    Severity::Alert,
                    Trigger::External {
                        kind: ExternalKind::ThreatListMatch,
                    },
                    loud.clone(),
                ),
                rule(
                    20,
                    "Proxy settings changed",
                    Severity::Warning,
                    Trigger::External {
                        kind: ExternalKind::ProxyChanged,
                    },
                    popup.clone(),
                ),
                rule(
                    21,
                    "DNS servers changed",
                    Severity::Warning,
                    Trigger::External {
                        kind: ExternalKind::DnsChanged,
                    },
                    popup.clone(),
                ),
                rule(
                    22,
                    "Program updated",
                    Severity::Notice,
                    Trigger::External {
                        kind: ExternalKind::ProgramChanged,
                    },
                    quiet,
                ),
                rule(
                    23,
                    "Program signature changed",
                    Severity::Alert,
                    Trigger::External {
                        kind: ExternalKind::ProgramSignatureChanged,
                    },
                    loud.clone(),
                ),
                rule(
                    24,
                    "System file changed",
                    Severity::Warning,
                    Trigger::External {
                        kind: ExternalKind::SystemFileChanged,
                    },
                    popup.clone(),
                ),
                rule(
                    25,
                    "WiFi evil twin",
                    Severity::Alert,
                    Trigger::External {
                        kind: ExternalKind::WifiEvilTwin,
                    },
                    loud.clone(),
                ),
                rule(
                    26,
                    "Remote Desktop connection",
                    Severity::Warning,
                    Trigger::External {
                        kind: ExternalKind::RemoteDesktop,
                    },
                    popup.clone(),
                ),
                rule(
                    27,
                    "Settings changed by another program",
                    Severity::Warning,
                    Trigger::External {
                        kind: ExternalKind::SettingsTampered,
                    },
                    popup.clone(),
                ),
                rule(
                    28,
                    "Watched device online or offline",
                    Severity::Notice,
                    Trigger::External {
                        kind: ExternalKind::DeviceOnlineOffline,
                    },
                    popup.clone(),
                ),
                rule(
                    29,
                    "While you were away",
                    Severity::Notice,
                    Trigger::External {
                        kind: ExternalKind::WhileAway,
                    },
                    popup.clone(),
                ),
                rule(
                    30,
                    "Data plan limit",
                    Severity::Warning,
                    Trigger::External {
                        kind: ExternalKind::DataPlan,
                    },
                    popup.clone(),
                ),
                rule(
                    31,
                    "Incoming abuse (auto-block)",
                    Severity::Alert,
                    Trigger::External {
                        kind: ExternalKind::InboundAbuse,
                    },
                    popup.clone(),
                ),
                rule(
                    40,
                    "Router opened a port to the internet",
                    Severity::Warning,
                    Trigger::External {
                        kind: ExternalKind::RouterPortMapping,
                    },
                    popup.clone(),
                ),
                rule(
                    41,
                    "Risky service on a device",
                    Severity::Warning,
                    Trigger::External {
                        kind: ExternalKind::RiskyService,
                    },
                    popup,
                ),
            ],
            muted_findings: Vec::new(),
            trusted_programs: Vec::new(),
            quiet_hours: None,
            desktop_notifications: true,
            popups: Popups::default(),
            watched_countries: Vec::new(),
            offered_defaults: Vec::new(),
            snoozed_until: None,
            event_log_all: false,
            monitors: Monitors::default(),
            watched_devices: Vec::new(),
        }
    }
}

impl Config {
    /// An id not used by any rule.
    pub fn next_id(&self) -> u64 {
        self.rules.iter().map(|r| r.id).max().unwrap_or(0) + 1
    }

    /// Whether `hour` (0–23, local time) is within quiet hours.
    pub fn is_quiet(&self, hour: u8) -> bool {
        match self.quiet_hours {
            Some((start, end)) if start == end => false,
            Some((start, end)) if start < end => hour >= start && hour < end,
            Some((start, end)) => hour >= start || hour < end,
            None => false,
        }
    }

    /// Whether pop-ups, sounds and flashing are snoozed at `now` (Unix
    /// seconds).
    pub fn is_snoozed(&self, now: u64) -> bool {
        self.snoozed_until.is_some_and(|until| until > now)
    }

    /// Whether `code` (an ISO country code) is on the watch list.
    pub fn watches_country(&self, code: &str) -> bool {
        self.watched_countries
            .iter()
            .any(|c| c.trim().eq_ignore_ascii_case(code.trim()))
    }

    /// Whether this program's warning signs are hidden.
    pub fn trusts(&self, name: &str, exe: Option<&Path>) -> bool {
        let scope = Scope {
            only: self.trusted_programs.clone(),
            ..Scope::default()
        };
        !self.trusted_programs.is_empty() && scope.matches(name, exe, false)
    }
}

/// One alert that fired.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertEvent {
    /// Unique within the history.
    pub seq: u64,
    /// Unix seconds.
    pub at: u64,
    pub rule_id: u64,
    pub rule_name: String,
    pub severity: Severity,
    /// What it is about: a program, an address, a device.
    pub subject: String,
    pub message: String,
    pub pid: Option<u32>,
    pub exe: Option<PathBuf>,
    pub responses: Responses,
    pub acknowledged: bool,
}

/// An event reported by another part of the app.
#[derive(Debug, Clone, PartialEq)]
pub struct External {
    pub kind: ExternalKind,
    /// What it is about, shown as the alert's subject. Also used, with the
    /// kind, to hold back repeats during the cooldown.
    pub subject: String,
    pub message: String,
    pub pid: Option<u32>,
    pub exe: Option<PathBuf>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    history: VecDeque<AlertEvent>,
    known_programs: BTreeSet<String>,
    known_ports: BTreeSet<String>,
    next_seq: u64,
}

/// A program's processes combined.
struct Program<'a> {
    key: String,
    name: &'a str,
    exe: Option<&'a Path>,
    signed: bool,
    pid: u32,
    down: f64,
    up: f64,
    connections: usize,
    remotes: BTreeSet<std::net::IpAddr>,
    online: bool,
    listening: Vec<(String, u16)>,
    worst: Option<(Severity, String)>,
}

fn program_key(name: &str, exe: Option<&Path>) -> String {
    match exe {
        Some(exe) => exe.to_string_lossy().to_lowercase(),
        None => format!("name:{}", name.to_lowercase()),
    }
}

fn programs<'a>(
    snapshot: &'a Snapshot,
    config: &Config,
    extra: &HashMap<String, Finding>,
) -> Vec<Program<'a>> {
    let mut map: HashMap<String, Program<'a>> = HashMap::new();
    for process in &snapshot.processes {
        if process.info.pid == 0 {
            continue;
        }
        let exe = process.info.exe.as_deref();
        let key = program_key(&process.info.name, exe);
        let entry = map.entry(key.clone()).or_insert_with(|| Program {
            key,
            name: &process.info.name,
            exe,
            signed: matches!(
                process.image.signature,
                wiresight_core::SignatureStatus::Signed { .. }
            ),
            pid: process.info.pid,
            down: 0.0,
            up: 0.0,
            connections: 0,
            remotes: BTreeSet::new(),
            online: false,
            listening: Vec::new(),
            worst: None,
        });
        add_process(entry, process, snapshot, config);
        if let Some(exe) = exe
            && let Some(finding) = extra.get(&exe.to_string_lossy().to_lowercase())
        {
            consider(entry, finding, config);
        }
    }
    let mut list: Vec<Program> = map.into_values().collect();
    list.sort_by(|a, b| a.key.cmp(&b.key));
    list
}

fn add_process(entry: &mut Program, process: &ProcessEntry, snapshot: &Snapshot, config: &Config) {
    if let Some(t) = process.traffic {
        entry.down += t.down_per_sec;
        entry.up += t.up_per_sec;
    }
    for &i in &process.sockets {
        let Some(socket) = snapshot.sockets.get(i) else {
            continue;
        };
        if socket.leaves_machine() {
            entry.online = true;
        }
        if socket.state == Some(TcpState::Established)
            && let Some(remote) = socket.remote
            && matches!(
                socket.remote_scope(),
                Some(AddrScope::Public | AddrScope::Local)
            )
        {
            entry.connections += 1;
            entry.remotes.insert(remote.ip());
        }
        if socket.is_listener() && socket.local_scope() != AddrScope::Loopback {
            entry
                .listening
                .push((socket.protocol.label().to_owned(), socket.local.port()));
        }
    }
    for finding in &process.findings {
        consider(entry, finding, config);
    }
}

/// Keep `finding` as the program's worst if it is, and not muted.
fn consider(entry: &mut Program, finding: &Finding, config: &Config) {
    if config.muted_findings.contains(&finding.rule) {
        return;
    }
    if entry
        .worst
        .as_ref()
        .is_none_or(|(s, _)| finding.severity > *s)
    {
        entry.worst = Some((finding.severity, finding.title.clone()));
    }
}

/// Runs the rules. Keep one for the life of the app.
#[derive(Debug)]
pub struct Engine {
    file: Option<PathBuf>,
    saved: Saved,
    /// First evaluation: what is running now is learned, not alerted on.
    learning: bool,
    dirty: bool,
    /// (rule, subject) → when it last fired.
    cooldowns: HashMap<(u64, String), u64>,
    /// (rule, program) → since when it has been over the rate.
    over_since: HashMap<(u64, String), u64>,
    /// (rule, program) → recent (time, bytes).
    volumes: HashMap<(u64, String), VecDeque<(u64, f64)>>,
    last_eval: Option<u64>,
    /// Warning signs worked out outside the collector (the domain
    /// heuristics), by lower-case program path.
    extra_findings: Arc<HashMap<String, Finding>>,
}

impl Engine {
    /// Load history and what is already known from `file`, if given.
    pub fn load(file: Option<PathBuf>) -> Self {
        let saved: Option<Saved> = file
            .as_deref()
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        let learning = saved.is_none();
        Engine {
            file,
            saved: saved.unwrap_or_default(),
            learning,
            dirty: false,
            cooldowns: HashMap::new(),
            over_since: HashMap::new(),
            volumes: HashMap::new(),
            last_eval: None,
            extra_findings: Arc::default(),
        }
    }

    /// Warning signs to add to those in the snapshots, by lower-case
    /// program path.
    pub fn set_extra_findings(&mut self, findings: Arc<HashMap<String, Finding>>) {
        self.extra_findings = findings;
    }

    pub fn history(&self) -> &VecDeque<AlertEvent> {
        &self.saved.history
    }

    pub fn unacknowledged(&self) -> usize {
        self.saved
            .history
            .iter()
            .filter(|e| !e.acknowledged)
            .count()
    }

    pub fn acknowledge(&mut self, seq: u64) {
        if let Some(e) = self.saved.history.iter_mut().find(|e| e.seq == seq) {
            e.acknowledged = true;
            self.dirty = true;
        }
    }

    pub fn acknowledge_all(&mut self) {
        for e in &mut self.saved.history {
            e.acknowledged = true;
        }
        self.dirty = true;
    }

    pub fn clear_history(&mut self) {
        self.saved.history.clear();
        self.dirty = true;
    }

    /// Forget which programs and ports are known, so the next look
    /// learns them again without alerting.
    pub fn relearn(&mut self) {
        self.saved.known_programs.clear();
        self.saved.known_ports.clear();
        self.learning = true;
        self.dirty = true;
    }

    /// Write history and known programs to disk if they changed.
    pub fn save(&mut self) {
        if !self.dirty {
            return;
        }
        if let Some(file) = &self.file
            && let Ok(json) = serde_json::to_vec(&self.saved)
            && write_atomic(file, &json).is_ok()
        {
            self.dirty = false;
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "private helper; each argument is a separate fact about the alert"
    )]
    fn fire(
        &mut self,
        rule: &AlertRule,
        now: u64,
        subject: &str,
        cooldown_key: &str,
        message: String,
        pid: Option<u32>,
        exe: Option<&Path>,
    ) -> Option<AlertEvent> {
        let key = (rule.id, cooldown_key.to_owned());
        if let Some(&last) = self.cooldowns.get(&key)
            && now.saturating_sub(last) < u64::from(rule.cooldown_mins) * 60
        {
            return None;
        }
        self.cooldowns.insert(key, now);
        self.saved.next_seq += 1;
        let event = AlertEvent {
            seq: self.saved.next_seq,
            at: now,
            rule_id: rule.id,
            rule_name: rule.name.clone(),
            severity: rule.severity,
            subject: subject.to_owned(),
            message,
            pid,
            exe: exe.map(Path::to_path_buf),
            responses: rule.responses.clone(),
            acknowledged: false,
        };
        self.saved.history.push_back(event.clone());
        while self.saved.history.len() > HISTORY_LIMIT {
            self.saved.history.pop_front();
        }
        self.dirty = true;
        Some(event)
    }

    /// Check every enabled rule against a new snapshot. Returns the alerts
    /// that fired, already added to the history.
    pub fn evaluate(&mut self, snapshot: &Snapshot, config: &Config, now: u64) -> Vec<AlertEvent> {
        let dt = self
            .last_eval
            .map_or(0.0, |last| now.saturating_sub(last) as f64)
            .min(60.0);
        self.last_eval = Some(now);
        let extra = self.extra_findings.clone();
        let list = programs(snapshot, config, &extra);
        let mut fired = Vec::new();

        // What is new since last time.
        let mut new_programs = Vec::new();
        let mut new_ports = Vec::new();
        for p in &list {
            if p.online && !self.saved.known_programs.contains(&p.key) {
                new_programs.push(p.key.clone());
            }
            for (protocol, port) in &p.listening {
                let key = format!("{}|{protocol}|{port}", p.key);
                if !self.saved.known_ports.contains(&key) {
                    new_ports.push((p.key.clone(), protocol.clone(), *port, key));
                }
            }
        }
        let learning = std::mem::take(&mut self.learning);

        for rule in config.rules.iter().filter(|r| r.enabled) {
            match &rule.trigger {
                Trigger::Finding { min_severity } => {
                    for p in &list {
                        if let Some((severity, title)) = &p.worst
                            && severity >= min_severity
                            && rule.scope.matches(p.name, p.exe, p.signed)
                            && !config.trusts(p.name, p.exe)
                            && let Some(e) = self.fire(
                                rule,
                                now,
                                p.name,
                                &format!("{}|{title}", p.key),
                                title.clone(),
                                Some(p.pid),
                                p.exe,
                            )
                        {
                            fired.push(e);
                        }
                    }
                }
                Trigger::ProgramRate {
                    direction,
                    kib_per_sec,
                    for_secs,
                } => {
                    let limit = f64::from(*kib_per_sec) * 1024.0;
                    for p in &list {
                        let key = (rule.id, p.key.clone());
                        let rate = direction.pick(p.down, p.up);
                        if rate < limit || !rule.scope.matches(p.name, p.exe, p.signed) {
                            self.over_since.remove(&key);
                            continue;
                        }
                        let since = *self.over_since.entry(key).or_insert(now);
                        if now.saturating_sub(since) >= u64::from(*for_secs)
                            && let Some(e) = self.fire(
                                rule,
                                now,
                                p.name,
                                &p.key,
                                format!(
                                    "{} has been {} at {} for {}.",
                                    p.name,
                                    direction.label(),
                                    rate_words((rate / 1024.0) as u32),
                                    secs_words(now.saturating_sub(since) as u32)
                                ),
                                Some(p.pid),
                                p.exe,
                            )
                        {
                            fired.push(e);
                        }
                    }
                    self.over_since
                        .retain(|(id, k), _| *id != rule.id || list.iter().any(|p| &p.key == k));
                }
                Trigger::ProgramVolume {
                    direction,
                    mib,
                    within_mins,
                } => {
                    let window = u64::from(*within_mins).max(1) * 60;
                    let limit = f64::from(*mib) * 1024.0 * 1024.0;
                    for p in &list {
                        if !rule.scope.matches(p.name, p.exe, p.signed) {
                            continue;
                        }
                        let bytes = direction.pick(p.down, p.up) * dt;
                        let samples = self.volumes.entry((rule.id, p.key.clone())).or_default();
                        if bytes > 0.0 {
                            samples.push_back((now, bytes));
                        }
                        while samples
                            .front()
                            .is_some_and(|(t, _)| now.saturating_sub(*t) > window)
                        {
                            samples.pop_front();
                        }
                        let total: f64 = samples.iter().map(|(_, b)| b).sum();
                        if total >= limit
                            && let Some(e) = self.fire(
                                rule,
                                now,
                                p.name,
                                &p.key,
                                format!(
                                    "{} moved {:.0} MB {} within {}.",
                                    p.name,
                                    total / 1024.0 / 1024.0,
                                    match direction {
                                        Direction::Download => "down",
                                        Direction::Upload => "up",
                                        Direction::Either => "in total",
                                    },
                                    secs_words(window as u32)
                                ),
                                Some(p.pid),
                                p.exe,
                            )
                        {
                            fired.push(e);
                        }
                    }
                    self.volumes.retain(|(id, k), samples| {
                        *id != rule.id || (!samples.is_empty() && list.iter().any(|p| &p.key == k))
                    });
                }
                Trigger::TotalRate {
                    direction,
                    kib_per_sec,
                    for_secs,
                } => {
                    let rate =
                        direction.pick(snapshot.net.received_per_sec, snapshot.net.sent_per_sec);
                    let key = (rule.id, String::new());
                    if rate < f64::from(*kib_per_sec) * 1024.0 {
                        self.over_since.remove(&key);
                        continue;
                    }
                    let since = *self.over_since.entry(key).or_insert(now);
                    if now.saturating_sub(since) >= u64::from(*for_secs)
                        && let Some(e) = self.fire(
                            rule,
                            now,
                            "This PC",
                            "",
                            format!(
                                "This PC has been {} at {} for {}.",
                                direction.label(),
                                rate_words((rate / 1024.0) as u32),
                                secs_words(now.saturating_sub(since) as u32)
                            ),
                            None,
                            None,
                        )
                    {
                        fired.push(e);
                    }
                }
                Trigger::NewProgramOnNetwork if !learning => {
                    for p in list.iter().filter(|p| new_programs.contains(&p.key)) {
                        if rule.scope.matches(p.name, p.exe, p.signed)
                            && let Some(e) = self.fire(
                                rule,
                                now,
                                p.name,
                                &p.key,
                                format!(
                                    "{} is talking to other devices for the first time.",
                                    p.name
                                ),
                                Some(p.pid),
                                p.exe,
                            )
                        {
                            fired.push(e);
                        }
                    }
                }
                Trigger::NewListeningPort if !learning => {
                    for (key, protocol, port, port_key) in &new_ports {
                        let Some(p) = list.iter().find(|p| &p.key == key) else {
                            continue;
                        };
                        if rule.scope.matches(p.name, p.exe, p.signed)
                            && let Some(e) = self.fire(
                                rule,
                                now,
                                p.name,
                                port_key,
                                format!(
                                    "{} now accepts {protocol} connections from the network on port {port}.",
                                    p.name
                                ),
                                Some(p.pid),
                                p.exe,
                            )
                        {
                            fired.push(e);
                        }
                    }
                }
                Trigger::NewProgramOnNetwork | Trigger::NewListeningPort => {}
                Trigger::ManyConnections { count } => {
                    for p in &list {
                        if p.connections > *count as usize
                            && rule.scope.matches(p.name, p.exe, p.signed)
                            && let Some(e) = self.fire(
                                rule,
                                now,
                                p.name,
                                &p.key,
                                format!("{} holds {} open connections.", p.name, p.connections),
                                Some(p.pid),
                                p.exe,
                            )
                        {
                            fired.push(e);
                        }
                    }
                }
                Trigger::ManyRemoteHosts { count } => {
                    for p in &list {
                        if p.remotes.len() > *count as usize
                            && rule.scope.matches(p.name, p.exe, p.signed)
                            && let Some(e) = self.fire(
                                rule,
                                now,
                                p.name,
                                &p.key,
                                format!(
                                    "{} is talking to {} different addresses.",
                                    p.name,
                                    p.remotes.len()
                                ),
                                Some(p.pid),
                                p.exe,
                            )
                        {
                            fired.push(e);
                        }
                    }
                }
                Trigger::External { .. } => {}
            }
        }

        // Remember what is now known.
        for key in new_programs {
            if self.saved.known_programs.len() < KNOWN_LIMIT {
                self.saved.known_programs.insert(key);
                self.dirty = true;
            }
        }
        for (.., port_key) in new_ports {
            if self.saved.known_ports.len() < KNOWN_LIMIT {
                self.saved.known_ports.insert(port_key);
                self.dirty = true;
            }
        }
        fired
    }

    /// Report an event from another part of the app. Returns the alerts it
    /// fired.
    pub fn external(&mut self, event: &External, config: &Config, now: u64) -> Vec<AlertEvent> {
        let mut fired = Vec::new();
        for rule in config.rules.iter().filter(|r| r.enabled) {
            if rule.trigger != (Trigger::External { kind: event.kind }) {
                continue;
            }
            let name = event
                .exe
                .as_deref()
                .and_then(Path::file_name)
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| event.subject.clone());
            if event.exe.is_some() && !rule.scope.matches(&name, event.exe.as_deref(), false) {
                continue;
            }
            let key = format!("{:?}|{}", event.kind, event.subject);
            if let Some(e) = self.fire(
                rule,
                now,
                &event.subject,
                &key,
                event.message.clone(),
                event.pid,
                event.exe.as_deref(),
            ) {
                fired.push(e);
            }
        }
        fired
    }
}

/// One line of the optional alert log file.
pub fn log_line(event: &AlertEvent) -> String {
    serde_json::to_string(event).unwrap_or_default()
}

#[cfg(test)]
mod tests {

    #[test]
    fn new_built_in_rules_reach_old_configs_once() {
        // A config saved before rule 12 existed, with rule 3 deleted.
        let mut old = Config::default();
        old.rules.retain(|r| r.id <= 11 && r.id != 3);
        old.offered_defaults.clear();
        assert!(old.add_new_defaults());
        assert!(old.rules.iter().any(|r| r.id == 12));
        assert!(
            !old.rules.iter().any(|r| r.id == 3),
            "deleted rule came back"
        );
        // Deleting the new rule sticks.
        old.rules.retain(|r| r.id != 12);
        assert!(!old.add_new_defaults());
        assert!(!old.rules.iter().any(|r| r.id == 12));
        // A fresh config needs nothing.
        assert!(!Config::default().add_new_defaults());
    }

    use super::*;
    use std::net::SocketAddr;
    use wiresight_core::{
        Finding, ImageFacts, NetRate, ProcessInfo, Protocol, SignatureStatus, Socket, Traffic,
        VtState,
    };

    fn process(pid: u32, name: &str, sockets: Vec<usize>, up: f64) -> ProcessEntry {
        ProcessEntry {
            info: ProcessInfo {
                pid,
                parent_pid: None,
                name: name.to_owned(),
                exe: Some(PathBuf::from(format!(r"C:\Apps\{name}"))),
                user: None,
                start_time: 0,
                cpu_percent: 0.0,
                memory_bytes: 0,
                private_bytes: 0,
                threads: 1,
                handles: 1,
                session_id: 1,
                io_read_per_sec: 0.0,
                io_write_per_sec: 0.0,
                services: Vec::new(),
            },
            image: ImageFacts {
                signature: SignatureStatus::Unsigned,
                ..ImageFacts::default()
            },
            virustotal: VtState::NotChecked,
            findings: Vec::new(),
            sockets,
            traffic: Some(Traffic {
                down_per_sec: 0.0,
                up_per_sec: up,
                total_down: 0,
                total_up: 0,
            }),
        }
    }

    fn connected(pid: u32, remote: &str) -> Socket {
        Socket {
            protocol: Protocol::Tcp,
            local: "192.168.1.5:50000".parse().expect("addr"),
            remote: Some(remote.parse::<SocketAddr>().expect("addr")),
            state: Some(TcpState::Established),
            pid,
        }
    }

    fn listening(pid: u32, port: u16) -> Socket {
        Socket {
            protocol: Protocol::Tcp,
            local: SocketAddr::new("0.0.0.0".parse().expect("ip"), port),
            remote: None,
            state: Some(TcpState::Listen),
            pid,
        }
    }

    fn snapshot(processes: Vec<ProcessEntry>, sockets: Vec<Socket>) -> Snapshot {
        Snapshot {
            processes,
            sockets,
            net: NetRate::default(),
            ..Snapshot::default()
        }
    }

    fn only(rule: AlertRule) -> Config {
        Config {
            rules: vec![rule],
            ..Config::default()
        }
    }

    #[test]
    fn learns_first_then_alerts_on_new_programs_and_ports() {
        let config = only(AlertRule {
            id: 1,
            trigger: Trigger::NewProgramOnNetwork,
            cooldown_mins: 0,
            ..AlertRule::default()
        });
        let mut engine = Engine::load(None);
        let first = snapshot(
            vec![process(10, "old.exe", vec![0], 0.0)],
            vec![connected(10, "8.8.8.8:443")],
        );
        assert!(engine.evaluate(&first, &config, 100).is_empty());
        let second = snapshot(
            vec![
                process(10, "old.exe", vec![0], 0.0),
                process(11, "new.exe", vec![1], 0.0),
            ],
            vec![connected(10, "8.8.8.8:443"), connected(11, "1.1.1.1:443")],
        );
        let fired = engine.evaluate(&second, &config, 101);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].subject, "new.exe");
        // Known now: no repeat.
        assert!(engine.evaluate(&second, &config, 102).is_empty());

        let ports = only(AlertRule {
            id: 2,
            trigger: Trigger::NewListeningPort,
            ..AlertRule::default()
        });
        let with_port = snapshot(
            vec![process(10, "old.exe", vec![0, 1], 0.0)],
            vec![connected(10, "8.8.8.8:443"), listening(10, 8080)],
        );
        let fired = engine.evaluate(&with_port, &ports, 103);
        assert_eq!(fired.len(), 1);
        assert!(fired[0].message.contains("8080"));
    }

    #[test]
    fn rate_must_last_and_respects_cooldown() {
        let config = only(AlertRule {
            id: 1,
            trigger: Trigger::ProgramRate {
                direction: Direction::Upload,
                kib_per_sec: 100,
                for_secs: 30,
            },
            cooldown_mins: 10,
            ..AlertRule::default()
        });
        let mut engine = Engine::load(None);
        let busy = snapshot(vec![process(10, "up.exe", vec![], 200.0 * 1024.0)], vec![]);
        let calm = snapshot(vec![process(10, "up.exe", vec![], 10.0)], vec![]);
        assert!(engine.evaluate(&busy, &config, 0).is_empty());
        assert!(engine.evaluate(&busy, &config, 20).is_empty());
        assert_eq!(engine.evaluate(&busy, &config, 31).len(), 1);
        // Cooldown holds the repeat back.
        assert!(engine.evaluate(&busy, &config, 100).is_empty());
        // Dropping below resets the clock.
        assert!(engine.evaluate(&calm, &config, 700).is_empty());
        assert!(engine.evaluate(&busy, &config, 710).is_empty());
        assert_eq!(engine.evaluate(&busy, &config, 741).len(), 1);
    }

    #[test]
    fn volume_adds_up_over_the_window() {
        let config = only(AlertRule {
            id: 1,
            trigger: Trigger::ProgramVolume {
                direction: Direction::Upload,
                mib: 1,
                within_mins: 1,
            },
            ..AlertRule::default()
        });
        let mut engine = Engine::load(None);
        let s = snapshot(vec![process(10, "a.exe", vec![], 30_000.0)], vec![]);
        let mut fired = 0;
        for t in 0..40 {
            fired += engine.evaluate(&s, &config, t).len();
        }
        assert_eq!(fired, 1);
    }

    #[test]
    fn findings_scope_trust_and_mute() {
        let mut p = process(10, "bad.exe", vec![], 0.0);
        p.findings.push(Finding {
            rule: RuleId::InvalidSignature,
            severity: Severity::Alert,
            title: "Signature does not verify".into(),
            detail: String::new(),
        });
        let s = snapshot(vec![p], vec![]);
        let rule = AlertRule {
            id: 1,
            trigger: Trigger::Finding {
                min_severity: Severity::Warning,
            },
            ..AlertRule::default()
        };
        let mut engine = Engine::load(None);
        assert_eq!(engine.evaluate(&s, &only(rule.clone()), 1).len(), 1);

        let mut trusted = only(AlertRule {
            id: 2,
            ..rule.clone()
        });
        trusted.trusted_programs = vec!["bad.exe".into()];
        assert!(Engine::load(None).evaluate(&s, &trusted, 1).is_empty());

        let mut muted = only(AlertRule {
            id: 3,
            ..rule.clone()
        });
        muted.muted_findings = vec![RuleId::InvalidSignature];
        assert!(Engine::load(None).evaluate(&s, &muted, 1).is_empty());

        let scoped = only(AlertRule {
            id: 4,
            scope: Scope {
                except: vec!["bad".into()],
                ..Scope::default()
            },
            ..rule
        });
        assert!(Engine::load(None).evaluate(&s, &scoped, 1).is_empty());
    }

    #[test]
    fn external_events_match_their_kind() {
        let config = Config::default();
        let mut engine = Engine::load(None);
        let event = External {
            kind: ExternalKind::NewDevice,
            subject: "192.168.1.77".into(),
            message: "A new device joined.".into(),
            pid: None,
            exe: None,
        };
        assert_eq!(engine.external(&event, &config, 5).len(), 1);
        assert!(engine.external(&event, &config, 6).is_empty());
    }

    #[test]
    fn quiet_hours_wrap_midnight() {
        let config = Config {
            quiet_hours: Some((22, 7)),
            ..Config::default()
        };
        assert!(config.is_quiet(23));
        assert!(config.is_quiet(3));
        assert!(!config.is_quiet(12));
    }

    #[test]
    fn sentences_read_naturally() {
        let rule = &Config::default().rules[3];
        assert_eq!(
            rule.sentence(),
            "When a program keeps uploading above 2.0 MB/s for 2 minutes, list it under \
             Alerts and show a message in the app."
        );
    }

    #[test]
    fn monitor_rules_reach_old_configs() {
        let mut old = Config::default();
        old.rules.retain(|r| r.id <= 12);
        old.offered_defaults.retain(|&id| id <= 12);
        assert!(old.add_new_defaults());
        for kind in [
            ExternalKind::ProxyChanged,
            ExternalKind::DnsChanged,
            ExternalKind::ProgramChanged,
            ExternalKind::ProgramSignatureChanged,
            ExternalKind::SystemFileChanged,
            ExternalKind::WifiEvilTwin,
            ExternalKind::RemoteDesktop,
            ExternalKind::SettingsTampered,
            ExternalKind::DeviceOnlineOffline,
            ExternalKind::WhileAway,
            ExternalKind::DataPlan,
            ExternalKind::RouterPortMapping,
            ExternalKind::RiskyService,
        ] {
            let rule = old
                .rules
                .iter()
                .find(|r| r.trigger == Trigger::External { kind })
                .unwrap_or_else(|| panic!("no rule for {kind:?}"));
            assert!(!rule.responses.event_log, "event log is off by default");
        }
        let plan = old
            .rules
            .iter()
            .find(|r| r.id == 30)
            .expect("data plan rule");
        assert_eq!(plan.name, "Data plan limit");
        assert_eq!(plan.severity, Severity::Warning);
        assert!(plan.responses.desktop);
        // Ids are unique.
        let mut ids: Vec<u64> = Config::default().rules.iter().map(|r| r.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), Config::default().rules.len());
    }

    #[test]
    fn snooze_has_an_end() {
        let mut config = Config::default();
        assert!(!config.is_snoozed(100));
        config.snoozed_until = Some(200);
        assert!(config.is_snoozed(100));
        assert!(!config.is_snoozed(200));
    }

    #[test]
    fn extra_findings_fire_finding_rules() {
        let config = only(AlertRule {
            id: 1,
            trigger: Trigger::Finding {
                min_severity: Severity::Warning,
            },
            ..AlertRule::default()
        });
        let s = snapshot(vec![process(10, "bot.exe", vec![], 0.0)], vec![]);
        let mut engine = Engine::load(None);
        assert!(engine.evaluate(&s, &config, 1).is_empty());
        let finding = Finding {
            rule: RuleId::RandomLookingNames,
            severity: Severity::Warning,
            title: "Looks up random-looking names".into(),
            detail: String::new(),
        };
        engine.set_extra_findings(Arc::new(HashMap::from([(
            r"c:\apps\bot.exe".to_owned(),
            finding,
        )])));
        let fired = engine.evaluate(&s, &config, 2);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].message, "Looks up random-looking names");
    }

    #[test]
    fn event_log_response_reads_naturally() {
        let r = Responses {
            in_app: false,
            event_log: true,
            ..Responses::default()
        };
        assert_eq!(
            r.describe(),
            "list it under Alerts and write it to the Windows event log"
        );
    }
}
