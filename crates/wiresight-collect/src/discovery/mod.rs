//! Network discovery: devices on the local network, and an audit of open
//! ports on this PC and on those devices.
//!
//! Active probes only ever go to private and local addresses on networks
//! this PC is attached to ([`net::check_target`]); public addresses are
//! refused. Passive discovery reads Windows' neighbour table and sends
//! nothing.
//!
//! [`Discovery`] runs the work on its own thread and publishes a
//! [`NetworkView`] for the interface. Changes worth alerting on (new
//! devices, a router whose hardware address changed, ARP conflicts, newly
//! opened ports) are [`Event`]s, read with [`Discovery::events_since`].

pub mod announce;
pub mod audit;
pub mod banner;
pub mod cert;
pub mod classify;
pub mod computer;
pub mod device_api;
mod engine;
pub mod favicon;
pub mod guard;
pub mod identity;
mod inflight;
pub mod ipv6;
pub mod lookup;
pub mod mdns;
pub mod net;
pub mod netbios;
pub mod osguess;
pub mod oui;
pub mod passive;
mod pool;
pub mod portscan;
pub mod protocols;
mod schedule;
pub mod services;
pub mod snmp;
pub mod ssdp;
pub mod store;
mod sweep;

use std::time::Duration;

use serde::{Deserialize, Serialize};

pub use audit::{Exposure, ListeningPort, Risk, audit};
pub use classify::{Confidence, DeviceKind, Guess};
pub use engine::{DeviceView, Discovery, LocalNetwork, NetworkView, ProgressView};
pub use guard::{Guard, GuardConfig, GuardEvent, GuardView};
pub use net::{IpNet, Mac, ScopeError, check_target, is_private_scope, parse_targets};
pub use oui::OuiSource;
pub use passive::{ListenConfig, ListenStatus};
pub use portscan::Tuning;
pub use schedule::ScanEngine;
pub use services::{PortPreset, parse_ports};
pub use store::{Device, Event, EventKind, Session, Source};

/// What runs on its own, on a timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutoMode {
    Off,
    /// Read Windows' list of devices this PC has talked to. Sends nothing.
    Passive,
    /// Also ping and ARP every address and ask devices their names.
    Active,
}

impl AutoMode {
    pub const ALL: [AutoMode; 3] = [AutoMode::Passive, AutoMode::Active, AutoMode::Off];

    pub fn label(self) -> &'static str {
        match self {
            AutoMode::Off => "Off: only when I press Scan",
            AutoMode::Passive => "Passive: read what Windows already knows (sends nothing)",
            AutoMode::Active => "Active: look for every device (ping, ARP, names)",
        }
    }
}

/// How hard scans push the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Intensity {
    Gentle,
    Normal,
    Fast,
    Custom,
}

impl Intensity {
    pub const ALL: [Intensity; 4] = [
        Intensity::Gentle,
        Intensity::Normal,
        Intensity::Fast,
        Intensity::Custom,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Intensity::Gentle => "Gentle: slow and quiet, for busy or fragile networks",
            Intensity::Normal => "Normal",
            Intensity::Fast => "Fast: many probes at once",
            Intensity::Custom => "Custom",
        }
    }
}

/// Discovery and port audit settings. Saved with the app's preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub auto: AutoMode,
    /// Minutes between automatic rounds.
    pub interval_minutes: u32,
    /// Networks (such as `192.168.56.0/24`) left out of automatic
    /// discovery and of scans.
    pub excluded_networks: Vec<String>,
    pub intensity: Intensity,
    /// Used with `Intensity::Custom`.
    pub workers: u32,
    pub rate_per_sec: u32,
    pub min_timeout_ms: u32,
    pub max_timeout_ms: u32,
    /// Wait longer for slow devices, measured by ping.
    pub adaptive_timeout: bool,
    /// Largest number of addresses swept per network; bigger networks are
    /// swept around this PC's own address.
    pub max_hosts: u32,
    pub ping: bool,
    pub arp: bool,
    pub tcp_probe: bool,
    pub mdns: bool,
    pub ssdp: bool,
    /// Read UPnP device descriptions from the devices that announce them.
    pub upnp_details: bool,
    pub netbios: bool,
    /// Ask the network's own DNS server for device names. Only used when
    /// that server is on the local network.
    pub reverse_dns: bool,
    /// Read greetings, web titles and TLS from open ports.
    pub banners: bool,
    pub preset: PortPreset,
    pub custom_ports: String,
    /// Also scan every device's ports after a network scan.
    pub ports_with_network_scan: bool,
    /// Days of device history kept; zero keeps it for this run only.
    pub history_days: u32,
    pub notify_new_device: bool,
    pub notify_anomalies: bool,
    pub notify_new_ports: bool,
    /// Download the IEEE manufacturer registry again when the copy on
    /// this PC is older than `oui_update_days`. Only acts once the user
    /// has downloaded the registry themselves.
    pub oui_auto_update: bool,
    pub oui_update_days: u32,
    /// Probe order, second looks, quick rescans and rescans on a new
    /// network.
    pub engine: ScanEngine,
    /// Passive listening and IPv6 discovery.
    pub listen: ListenConfig,
    /// Device names, what devices announce, and private addresses.
    pub identity: identity::IdentityConfig,
    /// Web pages, certificates, and asking smart devices about themselves.
    pub ask: device_api::AskConfig,
    /// Computer details (SMB, SSH, Remote Desktop, SNMP) and the
    /// operating system guess.
    pub computer: computer::ComputerConfig,
    /// Router ports open to the internet, ping monitor, risky services
    /// and Wake-on-LAN.
    pub guard: guard::GuardConfig,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            auto: AutoMode::Passive,
            interval_minutes: 10,
            excluded_networks: Vec::new(),
            intensity: Intensity::Normal,
            workers: 64,
            rate_per_sec: 300,
            min_timeout_ms: 250,
            max_timeout_ms: 1500,
            adaptive_timeout: true,
            max_hosts: 1024,
            ping: true,
            arp: true,
            tcp_probe: true,
            mdns: true,
            ssdp: true,
            upnp_details: true,
            netbios: true,
            reverse_dns: true,
            banners: true,
            preset: PortPreset::Quick,
            custom_ports: "22, 80, 443, 445, 3389, 8000-8100".into(),
            ports_with_network_scan: false,
            history_days: 90,
            notify_new_device: true,
            notify_anomalies: true,
            notify_new_ports: true,
            oui_auto_update: false,
            oui_update_days: 30,
            engine: ScanEngine::default(),
            listen: ListenConfig::default(),
            identity: identity::IdentityConfig::default(),
            ask: device_api::AskConfig::default(),
            computer: computer::ComputerConfig::default(),
            guard: guard::GuardConfig::default(),
        }
    }
}

impl Config {
    /// Scan limits for the chosen intensity.
    pub fn tuning(&self) -> Tuning {
        let (workers, rate, low, high) = match self.intensity {
            Intensity::Gentle => (16, 50, 400, 2000),
            Intensity::Normal => (64, 300, 250, 1500),
            Intensity::Fast => (256, 2000, 150, 1000),
            Intensity::Custom => (
                self.workers.clamp(1, 512),
                self.rate_per_sec.clamp(5, 5000),
                self.min_timeout_ms.clamp(50, 5000),
                self.max_timeout_ms.clamp(50, 10_000),
            ),
        };
        Tuning {
            workers: workers as usize,
            rate,
            min_timeout: Duration::from_millis(u64::from(low)),
            max_timeout: Duration::from_millis(u64::from(high.max(low))),
            adaptive: self.adaptive_timeout,
            banners: self.banners,
            web: self.ask.web(),
        }
    }

    /// Seconds between automatic rounds.
    pub fn interval(&self) -> Duration {
        Duration::from_secs(u64::from(self.interval_minutes.clamp(1, 24 * 60)) * 60)
    }

    /// A device not seen for this long counts as offline.
    pub fn online_window(&self) -> u64 {
        (u64::from(self.interval_minutes.clamp(1, 24 * 60)) * 60 * 2).max(15 * 60)
    }

    /// Seconds between automatic manufacturer registry downloads.
    pub fn oui_update_every(&self) -> u64 {
        u64::from(self.oui_update_days.clamp(1, 365)) * 86_400
    }

    /// When the registry downloaded at `at` is next due for an automatic
    /// download, if automatic downloads are on.
    pub fn oui_next_update(&self, at: u64) -> Option<u64> {
        self.oui_auto_update
            .then(|| at.saturating_add(self.oui_update_every()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuning_presets_and_custom_limits() {
        let config = Config::default();
        let t = config.tuning();
        assert_eq!((t.workers, t.rate), (64, 300));
        let custom = Config {
            intensity: Intensity::Custom,
            workers: 100_000,
            rate_per_sec: 0,
            min_timeout_ms: 900,
            max_timeout_ms: 100,
            ..Config::default()
        };
        let t = custom.tuning();
        assert_eq!(t.workers, 512);
        assert_eq!(t.rate, 5);
        assert!(t.max_timeout >= t.min_timeout);
        // Older settings files without these fields still load.
        let loaded: Config = serde_json::from_str("{\"auto\":\"Active\"}").expect("json");
        assert_eq!(loaded.auto, AutoMode::Active);
        assert_eq!(loaded.history_days, 90);
        assert!(!loaded.oui_auto_update);
        assert_eq!(loaded.oui_update_days, 30);
        assert_eq!(loaded.oui_next_update(1000), None);
        assert_eq!(loaded.identity, identity::IdentityConfig::default());
        assert_eq!(loaded.ask, device_api::AskConfig::default());
        let auto = Config {
            oui_auto_update: true,
            oui_update_days: 0,
            ..Config::default()
        };
        assert_eq!(auto.oui_next_update(1000), Some(1000 + 86_400));
    }
}
