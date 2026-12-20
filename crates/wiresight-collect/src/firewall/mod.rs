//! Firewall: rules that block or allow programs and connections, applied
//! through the Windows Filtering Platform.
//!
//! - [`rule`]: what a rule matches, its plain-language summary, and which
//!   rule wins when several match ([`rule::precedence`]).
//! - [`plan`]: rules, mode and built-in exceptions turned into the exact
//!   filters Windows should have.
//! - [`reconcile`]: the difference between those and what Windows has.
//! - [`store`]: the rules file, the source of truth.
//! - [`log`]: blocked connections, grouped and bounded.
//! - [`Firewall`]: the background thread that keeps Windows in step and
//!   records what was blocked.
//! - [`learn`]: learning mode, which allows programs seen going online.
//! - [`profiles`]: what well-known programs and parts of Windows need, and
//!   the malware port list.
//! - [`feeds`]: threat lists (opt-in downloads), their lookups and the
//!   addresses they block.
//! - [`ranges`]: address sets as merged ranges.
//! - [`tamper`]: noticing changes to the hosts file and the rules file.

pub mod ask;
pub mod cleanup;
mod engine;
pub mod feeds;
pub mod learn;
pub mod log;
pub mod netprofile;
pub mod places;
pub mod plan;
pub mod profiles;
pub mod program;
pub mod ranges;
pub mod reconcile;
pub mod rule;
pub mod store;
pub mod tamper;
pub mod transfer;

use serde::{Deserialize, Serialize};

pub use engine::{EngineState, Event, Firewall, Status, emergency_off};
pub use feeds::FeedService;
pub use log::{BlockLog, Blocked};
pub use plan::{Builtin, Builtins, Cause, Mode};
pub use ranges::RangeSet;
pub use rule::{
    Action, Attempt, Direction, Lifetime, Origin, PortRange, ProgramSetting, Protocol, Remote,
    Rule, SYSTEM_PROGRAM, Scope,
};
pub use store::{BlockAll, Learning, RuleFile};

/// Mode to use when Wiresight starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum StartMode {
    /// Whatever was in force when Wiresight last closed.
    #[default]
    Keep,
    Normal,
    Lockdown,
    Ask,
}

impl StartMode {
    pub const ALL: [StartMode; 4] = [
        StartMode::Keep,
        StartMode::Normal,
        StartMode::Ask,
        StartMode::Lockdown,
    ];

    pub fn label(self) -> &'static str {
        match self {
            StartMode::Keep => "Keep the mode from last time",
            StartMode::Normal => "Normal: allow unless a rule blocks",
            StartMode::Ask => "Ask to connect: hold new programs back and ask me",
            StartMode::Lockdown => "Lockdown: block going out unless a rule allows",
        }
    }

    /// The mode to switch to, or `None` to keep the last one.
    pub fn mode(self) -> Option<Mode> {
        match self {
            StartMode::Keep => None,
            StartMode::Normal => Some(Mode::Normal),
            StartMode::Ask => Some(Mode::Ask),
            StartMode::Lockdown => Some(Mode::Lockdown),
        }
    }
}

/// Firewall settings. Saved with the app's preferences.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub start_mode: StartMode,
    /// Record connections Wiresight's filters block.
    pub log_blocked: bool,
    /// Hours a blocked connection stays in the list after it was last seen.
    pub log_hours: u32,
    /// Show a notice for each new kind of blocked connection.
    pub notify_blocked: bool,
    /// In lockdown, show a notice when a program is blocked for the first
    /// time.
    pub notify_new_program: bool,
    /// Ask before blocking a program that ships with Windows.
    pub confirm_system: bool,
    /// Exceptions that keep Windows working in lockdown.
    pub lockdown_allow: Builtins,
    /// Block ports often used by remote-control malware.
    pub block_malware_ports: bool,
    /// Threat lists: which are on, alert or block, and exceptions.
    pub threat_lists: feeds::Settings,
    /// CrowdSec: local engine link, auto-block and reputation lookups.
    pub crowdsec: crate::crowdsec::Settings,
    /// Report changes to the Windows hosts file.
    pub watch_hosts: bool,
    /// Put the rules file back if another program changes it.
    pub guard_rules_file: bool,
    /// Learning mode: how long, in minutes, and whether lockdown follows.
    pub learn_minutes: u32,
    pub learn_then_lockdown: bool,
    /// Ask to connect: seconds a question waits for an answer; after that
    /// the program stays blocked, without a rule.
    pub ask_timeout_secs: u32,
    /// Screen corner for the questions.
    pub ask_corner: crate::alerting::Corner,
    /// Remove rules for programs whose file is gone.
    pub cleanup_missing: bool,
    /// Remove rules for programs not seen for `cleanup_days` days.
    pub cleanup_unseen: bool,
    pub cleanup_days: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            start_mode: StartMode::Keep,
            log_blocked: true,
            log_hours: 24,
            notify_blocked: false,
            notify_new_program: true,
            confirm_system: true,
            lockdown_allow: Builtins::default(),
            block_malware_ports: false,
            threat_lists: feeds::Settings::default(),
            crowdsec: crate::crowdsec::Settings::default(),
            watch_hosts: true,
            guard_rules_file: true,
            learn_minutes: 60,
            learn_then_lockdown: true,
            ask_timeout_secs: 60,
            ask_corner: crate::alerting::Corner::TopRight,
            cleanup_missing: true,
            cleanup_unseen: false,
            cleanup_days: 30,
        }
    }
}

impl Config {
    /// Longest the log can be kept, in hours (30 days).
    pub const MAX_LOG_HOURS: u32 = 720;

    pub fn log_secs(&self) -> u64 {
        u64::from(self.log_hours.clamp(1, Self::MAX_LOG_HOURS)) * 3600
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_reads_partial_json() {
        let config: Config =
            serde_json::from_str(r#"{"log_hours": 5, "lockdown_allow": {"dns": false}}"#)
                .unwrap_or_default();
        assert_eq!(config.log_hours, 5);
        assert!(!config.lockdown_allow.dns);
        assert!(config.lockdown_allow.dhcp);
        assert!(config.confirm_system);
        let json = serde_json::to_string(&Config::default()).unwrap_or_default();
        let back: Config = serde_json::from_str(&json).unwrap_or_default();
        assert_eq!(back, Config::default());
        assert_eq!(
            Config {
                log_hours: 0,
                ..Config::default()
            }
            .log_secs(),
            3600
        );
    }
}
