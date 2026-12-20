//! Settings for the internet tests. Stored with the app's preferences as
//! `prefs.quality`; every field has a default so older files still load.

use serde::{Deserialize, Serialize};

/// What a latency target points at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetKind {
    /// This PC's default gateway (usually the home router).
    Gateway,
    /// The first router past the home network, found by tracing the route.
    ProviderHop,
    /// A fixed address or host name on the internet.
    Host(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Target {
    pub name: String,
    pub kind: TargetKind,
    pub enabled: bool,
}

impl Default for Target {
    fn default() -> Self {
        Target {
            name: String::new(),
            kind: TargetKind::Host(String::new()),
            enabled: true,
        }
    }
}

impl Target {
    fn host(name: &str, address: &str) -> Self {
        Target {
            name: name.into(),
            kind: TargetKind::Host(address.into()),
            enabled: true,
        }
    }
}

/// A DNS server to benchmark.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Resolver {
    pub name: String,
    /// An IPv4 or IPv6 address.
    pub address: String,
    pub enabled: bool,
}

impl Default for Resolver {
    fn default() -> Self {
        Resolver {
            name: String::new(),
            address: String::new(),
            enabled: true,
        }
    }
}

impl Resolver {
    fn new(name: &str, address: &str) -> Self {
        Resolver {
            name: name.into(),
            address: address.into(),
            enabled: true,
        }
    }
}

/// Well-known public resolvers offered by default: every resolver DNSPerf
/// ranks that can be used without an account, and a few long-standing
/// ones.
pub fn default_resolvers() -> Vec<Resolver> {
    super::catalog::PUBLIC_RESOLVERS
        .iter()
        .map(|r| Resolver::new(r.provider, r.address))
        .collect()
}

/// Most DNS servers in the benchmark list.
pub const MAX_RESOLVERS: usize = 64;

/// Version of the built-in resolver list. Saved settings with an older
/// version get the servers added since, once.
pub const RESOLVER_LIST_VERSION: u32 = 2;

fn default_targets() -> Vec<Target> {
    vec![
        Target {
            name: "Your router".into(),
            kind: TargetKind::Gateway,
            enabled: true,
        },
        Target {
            name: "Provider's first router".into(),
            kind: TargetKind::ProviderHop,
            enabled: true,
        },
        Target::host("Cloudflare", "1.1.1.1"),
        Target::host("Google", "8.8.8.8"),
        Target::host("Quad9", "9.9.9.9"),
    ]
}

/// Ping tests: latency, loss and jitter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LatencyConfig {
    pub enabled: bool,
    pub interval_minutes: u32,
    /// Pings per target per run.
    pub count: u32,
    /// Time between pings to one target.
    pub spacing_ms: u32,
    pub timeout_ms: u32,
    /// Also ask this PC's DNS server for one well-known name, to tell a DNS
    /// failure from a connection failure.
    pub check_dns: bool,
    pub targets: Vec<Target>,
}

impl Default for LatencyConfig {
    fn default() -> Self {
        LatencyConfig {
            enabled: true,
            interval_minutes: 5,
            count: 10,
            spacing_ms: 250,
            timeout_ms: 1000,
            check_dns: true,
            targets: default_targets(),
        }
    }
}

/// Route tracing, mtr style.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PathConfig {
    pub enabled: bool,
    pub interval_hours: u32,
    /// Address or host name the route is traced to.
    pub target: String,
    pub max_hops: u32,
    /// Probes per hop.
    pub probes: u32,
    pub timeout_ms: u32,
}

impl Default for PathConfig {
    fn default() -> Self {
        PathConfig {
            enabled: true,
            interval_hours: 6,
            target: "1.1.1.1".into(),
            max_hops: 20,
            probes: 5,
            timeout_ms: 1000,
        }
    }
}

/// DNS server benchmark.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    pub enabled: bool,
    pub interval_hours: u32,
    /// Also test the DNS servers this PC uses now.
    pub include_system: bool,
    pub resolvers: Vec<Resolver>,
    /// Popular names asked twice: the second answer comes from the
    /// server's cache.
    pub names: Vec<String>,
    /// Made-up names under this domain measure lookups the server has not
    /// cached; they should come back "no such name".
    pub uncached_domain: String,
    pub uncached_queries: u32,
    pub timeout_ms: u32,
    /// Test IPv6 server addresses too (skipped if this PC has no IPv6).
    pub ipv6: bool,
    /// Version of the built-in list these settings have seen; 0 for
    /// settings saved before the list was versioned.
    #[serde(default)]
    pub list_version: u32,
}

impl DnsConfig {
    /// Add the built-in servers that are newer than these settings,
    /// without duplicating any already listed (compared as addresses) and
    /// within the list's size limit. Servers the user removed after the
    /// update are not brought back. Returns how many were added.
    pub fn migrate(&mut self) -> usize {
        if self.list_version >= RESOLVER_LIST_VERSION {
            return 0;
        }
        let mut added = 0;
        for r in default_resolvers() {
            if self.resolvers.len() >= MAX_RESOLVERS {
                break;
            }
            let ip = r.address.parse::<std::net::IpAddr>().ok();
            let present = self.resolvers.iter().any(|have| {
                have.address.trim().eq_ignore_ascii_case(&r.address)
                    || (ip.is_some() && have.address.trim().parse().ok() == ip)
            });
            if !present {
                self.resolvers.push(r);
                added += 1;
            }
        }
        self.list_version = RESOLVER_LIST_VERSION;
        added
    }
}

impl Default for DnsConfig {
    fn default() -> Self {
        DnsConfig {
            enabled: true,
            interval_hours: 12,
            include_system: true,
            resolvers: default_resolvers(),
            names: [
                "google.com",
                "youtube.com",
                "facebook.com",
                "amazon.com",
                "wikipedia.org",
                "microsoft.com",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            uncached_domain: "example.com".into(),
            uncached_queries: 5,
            timeout_ms: 1500,
            ipv6: true,
            list_version: RESOLVER_LIST_VERSION,
        }
    }
}

/// Where speed tests download from and upload to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpeedServer {
    /// speed.cloudflare.com, Cloudflare's public test endpoints.
    Cloudflare,
    /// Your own server, by URL.
    Custom,
}

/// Download and upload test.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SpeedConfig {
    pub enabled: bool,
    pub interval_hours: u32,
    pub server: SpeedServer,
    /// Download URL; `{bytes}` is replaced by the size wanted.
    pub custom_down_url: String,
    /// Upload URL; data is sent with POST.
    pub custom_up_url: String,
    /// Parallel connections.
    pub streams: u32,
    /// Longest time spent on each direction.
    pub seconds: u32,
    /// Most data moved in each direction, in megabytes.
    pub max_mb: u32,
    pub upload: bool,
    /// Megabytes scheduled speed tests may use per calendar month; 0 means
    /// no limit.
    pub monthly_budget_mb: u32,
    /// Pinged before and during the test to measure delay under load.
    pub latency_target: String,
}

impl Default for SpeedConfig {
    fn default() -> Self {
        SpeedConfig {
            enabled: false,
            interval_hours: 12,
            server: SpeedServer::Cloudflare,
            custom_down_url: String::new(),
            custom_up_url: String::new(),
            streams: 4,
            seconds: 10,
            max_mb: 250,
            upload: true,
            monthly_budget_mb: 10_000,
            latency_target: "1.1.1.1".into(),
        }
    }
}

pub const CLOUDFLARE_DOWN: &str = "https://speed.cloudflare.com/__down?bytes={bytes}";
pub const CLOUDFLARE_UP: &str = "https://speed.cloudflare.com/__up";

impl SpeedConfig {
    /// Download URL template and upload URL in use.
    pub fn urls(&self) -> (String, String) {
        match self.server {
            SpeedServer::Cloudflare => (CLOUDFLARE_DOWN.into(), CLOUDFLARE_UP.into()),
            SpeedServer::Custom => (self.custom_down_url.clone(), self.custom_up_url.clone()),
        }
    }

    /// Most bytes one test can use, both directions.
    pub fn worst_case_bytes(&self) -> u64 {
        let one = u64::from(self.max_mb.clamp(1, 10_000)) * 1024 * 1024;
        if self.upload { one * 2 } else { one }
    }
}

/// Hours and days when scheduled tests may run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActiveHours {
    /// First hour (0 to 23) and the hour to stop (1 to 24). When `from` is
    /// after `to` the window crosses midnight.
    pub from_hour: u8,
    pub to_hour: u8,
    /// Monday first.
    pub days: [bool; 7],
}

impl Default for ActiveHours {
    fn default() -> Self {
        ActiveHours {
            from_hour: 0,
            to_hour: 24,
            days: [true; 7],
        }
    }
}

/// The speeds the internet plan promises.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Plan {
    /// 0 when not set.
    pub down_mbps: f32,
    pub up_mbps: f32,
    /// A test meets the plan at this share of it, in percent.
    pub meets_at_pct: f32,
}

impl Default for Plan {
    fn default() -> Self {
        Plan {
            down_mbps: 0.0,
            up_mbps: 0.0,
            meets_at_pct: 80.0,
        }
    }
}

/// Connection quality settings. Saved with the app's preferences.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Master switch for scheduled tests. Off: nothing is sent unless you
    /// press "Run test now".
    pub enabled: bool,
    pub latency: LatencyConfig,
    pub path: PathConfig,
    pub dns: DnsConfig,
    pub speed: SpeedConfig,
    /// Random delay of up to this many minutes added to each scheduled
    /// test, so tests do not line up with other periodic traffic.
    pub jitter_minutes: u32,
    pub active: ActiveHours,
    /// Hold scheduled tests while this PC is using the network.
    pub skip_when_busy: bool,
    pub busy_down_mbps: f32,
    pub busy_up_mbps: f32,
    pub plan: Plan,
    /// Days of results kept on disk.
    pub keep_days: u32,
    /// Largest size of the results file.
    pub max_history_mb: u32,
    /// Failed ping runs in a row that make an outage.
    pub outage_after: u32,
    /// Average loss, in percent, worth a warning.
    pub loss_warn_pct: f32,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            enabled: false,
            latency: LatencyConfig::default(),
            path: PathConfig::default(),
            dns: DnsConfig::default(),
            speed: SpeedConfig::default(),
            jitter_minutes: 2,
            active: ActiveHours::default(),
            skip_when_busy: true,
            busy_down_mbps: 5.0,
            busy_up_mbps: 2.0,
            plan: Plan::default(),
            keep_days: 180,
            max_history_mb: 32,
            outage_after: 2,
            loss_warn_pct: 2.0,
        }
    }
}

impl Config {
    /// The same settings with every number inside its allowed range, so a
    /// hand-edited file cannot make tests run constantly or forever.
    pub fn sanitized(&self) -> Config {
        let mut c = self.clone();
        c.latency.interval_minutes = c.latency.interval_minutes.clamp(1, 60);
        c.latency.count = c.latency.count.clamp(1, 100);
        c.latency.spacing_ms = c.latency.spacing_ms.clamp(50, 5000);
        c.latency.timeout_ms = c.latency.timeout_ms.clamp(200, 5000);
        c.latency.targets.truncate(16);
        c.path.interval_hours = c.path.interval_hours.clamp(1, 168);
        c.path.max_hops = c.path.max_hops.clamp(2, 30);
        c.path.probes = c.path.probes.clamp(1, 20);
        c.path.timeout_ms = c.path.timeout_ms.clamp(200, 5000);
        c.dns.interval_hours = c.dns.interval_hours.clamp(1, 168);
        c.dns.resolvers.truncate(MAX_RESOLVERS);
        c.dns.names.truncate(20);
        c.dns.uncached_queries = c.dns.uncached_queries.clamp(1, 20);
        c.dns.timeout_ms = c.dns.timeout_ms.clamp(200, 5000);
        c.speed.interval_hours = c.speed.interval_hours.clamp(1, 168);
        c.speed.streams = c.speed.streams.clamp(1, 8);
        c.speed.seconds = c.speed.seconds.clamp(3, 30);
        c.speed.max_mb = c.speed.max_mb.clamp(10, 2000);
        c.jitter_minutes = c.jitter_minutes.min(30);
        c.active.from_hour = c.active.from_hour.min(23);
        c.active.to_hour = c.active.to_hour.clamp(1, 24);
        c.busy_down_mbps = c.busy_down_mbps.clamp(0.1, 10_000.0);
        c.busy_up_mbps = c.busy_up_mbps.clamp(0.1, 10_000.0);
        c.plan.down_mbps = c.plan.down_mbps.clamp(0.0, 100_000.0);
        c.plan.up_mbps = c.plan.up_mbps.clamp(0.0, 100_000.0);
        c.plan.meets_at_pct = c.plan.meets_at_pct.clamp(10.0, 100.0);
        c.keep_days = c.keep_days.clamp(1, 3650);
        c.max_history_mb = c.max_history_mb.clamp(1, 500);
        c.outage_after = c.outage_after.clamp(1, 10);
        c.loss_warn_pct = c.loss_warn_pct.clamp(0.1, 50.0);
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_send_nothing_and_old_files_load() {
        let config = Config::default();
        assert!(!config.enabled);
        assert!(!config.speed.enabled);
        let loaded: Config = serde_json::from_str(r#"{"enabled":true,"latency":{"count":3}}"#)
            .expect("partial config loads");
        assert!(loaded.enabled);
        assert_eq!(loaded.latency.count, 3);
        assert_eq!(loaded.latency.interval_minutes, 5);
        assert_eq!(loaded.dns.resolvers.len(), default_resolvers().len());
    }

    #[test]
    fn old_resolver_lists_gain_new_servers_once() {
        // Saved before the list had a version: two of the old defaults,
        // one written differently, a custom one, and Google removed.
        let mut dns: DnsConfig = serde_json::from_str(
            r#"{"resolvers":[
                {"name":"Cloudflare","address":"1.1.1.1","enabled":true},
                {"name":"Control D","address":"2606:1a40:0::","enabled":false},
                {"name":"Mine","address":"10.0.0.53","enabled":true}]}"#,
        )
        .expect("loads");
        assert_eq!(dns.list_version, 0);
        let added = dns.migrate();
        assert_eq!(dns.list_version, RESOLVER_LIST_VERSION);
        assert_eq!(added, default_resolvers().len() - 2);
        assert_eq!(dns.resolvers.len(), default_resolvers().len() + 1);
        // The user's own choices are kept.
        assert!(!dns.resolvers[1].enabled);
        assert_eq!(dns.resolvers[2].name, "Mine");
        // Removing one afterwards sticks.
        dns.resolvers.retain(|r| r.address != "8.8.8.8");
        assert_eq!(dns.migrate(), 0);
        assert!(dns.resolvers.iter().all(|r| r.address != "8.8.8.8"));
        // New settings are already current.
        let mut fresh = DnsConfig::default();
        assert_eq!(fresh.migrate(), 0);
        // The cap holds.
        let mut full = DnsConfig {
            resolvers: (0..MAX_RESOLVERS - 1)
                .map(|i| Resolver::new("x", &format!("10.1.0.{i}")))
                .collect(),
            list_version: 0,
            ..DnsConfig::default()
        };
        assert_eq!(full.migrate(), 1);
        assert_eq!(full.resolvers.len(), MAX_RESOLVERS);
    }

    #[test]
    fn sanitizes_extremes() {
        let mut config = Config::default();
        config.latency.interval_minutes = 0;
        config.speed.max_mb = 1_000_000;
        let clean = config.sanitized();
        assert_eq!(clean.latency.interval_minutes, 1);
        assert_eq!(clean.speed.max_mb, 2000);
    }
}
