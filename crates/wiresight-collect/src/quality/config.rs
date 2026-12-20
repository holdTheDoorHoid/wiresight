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

/// A web address whose response time is checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebTarget {
    pub name: String,
    /// `http://` or `https://` address.
    pub url: String,
    pub enabled: bool,
}

impl Default for WebTarget {
    fn default() -> Self {
        WebTarget {
            name: String::new(),
            url: String::new(),
            enabled: true,
        }
    }
}

fn default_web_targets() -> Vec<WebTarget> {
    [
        ("Google", "https://www.google.com/generate_204"),
        ("Cloudflare", "https://www.cloudflare.com/cdn-cgi/trace"),
        ("Example", "https://example.com/"),
    ]
    .into_iter()
    .map(|(name, url)| WebTarget {
        name: name.into(),
        url: url.into(),
        enabled: true,
    })
    .collect()
}

/// Web response times: how long chosen pages take to start and finish
/// loading, split into name lookup, connection, encryption and waiting.
/// Runs together with the ping test.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebConfig {
    pub enabled: bool,
    /// Least time between two checks; ping runs in between skip them.
    pub interval_minutes: u32,
    pub timeout_ms: u32,
    /// Most of each page read, in kilobytes.
    pub max_kb: u32,
    pub targets: Vec<WebTarget>,
}

impl Default for WebConfig {
    fn default() -> Self {
        WebConfig {
            enabled: false,
            interval_minutes: 15,
            timeout_ms: 5000,
            max_kb: 256,
            targets: default_web_targets(),
        }
    }
}

/// Where results turn amber and red, for charts, gauges and alerts. The
/// loss warning level is [`Config::loss_warn_pct`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Thresholds {
    pub latency_warn_ms: f32,
    pub latency_critical_ms: f32,
    pub jitter_warn_ms: f32,
    pub jitter_critical_ms: f32,
    pub loss_critical_pct: f32,
    pub web_warn_ms: f32,
    pub web_critical_ms: f32,
    /// Download and upload tiles turn amber and red below these when no
    /// plan speed is set.
    pub down_warn_mbps: f32,
    pub down_critical_mbps: f32,
    pub up_warn_mbps: f32,
    pub up_critical_mbps: f32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            latency_warn_ms: 100.0,
            latency_critical_ms: 250.0,
            jitter_warn_ms: 30.0,
            jitter_critical_ms: 100.0,
            loss_critical_pct: 25.0,
            web_warn_ms: 1000.0,
            web_critical_ms: 3000.0,
            down_warn_mbps: 25.0,
            down_critical_mbps: 10.0,
            up_warn_mbps: 5.0,
            up_critical_mbps: 2.0,
        }
    }
}

/// How a value compares with its thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Ok,
    Warning,
    Critical,
}

impl Level {
    /// For values where more is worse (delay, loss).
    pub fn of_high(value: f32, warn: f32, critical: f32) -> Level {
        if value >= critical {
            Level::Critical
        } else if value >= warn {
            Level::Warning
        } else {
            Level::Ok
        }
    }

    /// For values where less is worse (speed).
    pub fn of_low(value: f32, warn: f32, critical: f32) -> Level {
        if value < critical {
            Level::Critical
        } else if value < warn {
            Level::Warning
        } else {
            Level::Ok
        }
    }
}

impl Config {
    /// Download speed levels: the plan's "meets at" share and half of it
    /// when a plan is set, else the fixed thresholds.
    pub fn down_levels(&self) -> (f32, f32) {
        if self.plan.down_mbps > 0.0 {
            let meets = self.plan.down_mbps * self.plan.meets_at_pct / 100.0;
            (meets, meets / 2.0)
        } else {
            (
                self.thresholds.down_warn_mbps,
                self.thresholds.down_critical_mbps,
            )
        }
    }

    pub fn up_levels(&self) -> (f32, f32) {
        if self.plan.up_mbps > 0.0 {
            let meets = self.plan.up_mbps * self.plan.meets_at_pct / 100.0;
            (meets, meets / 2.0)
        } else {
            (
                self.thresholds.up_warn_mbps,
                self.thresholds.up_critical_mbps,
            )
        }
    }

    /// Loss warning and critical levels, in percent.
    pub fn loss_levels(&self) -> (f32, f32) {
        let warn = self.loss_warn_pct;
        (warn, self.thresholds.loss_critical_pct.max(warn))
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
    /// Web response time checks.
    pub web: WebConfig,
    /// Where charts turn amber and red, and when to warn about delay.
    pub thresholds: Thresholds,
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
            web: WebConfig::default(),
            thresholds: Thresholds::default(),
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
        c.web.interval_minutes = c.web.interval_minutes.clamp(1, 1440);
        c.web.timeout_ms = c.web.timeout_ms.clamp(500, 30_000);
        c.web.max_kb = c.web.max_kb.clamp(1, 10_240);
        c.web.targets.truncate(16);
        let t = &mut c.thresholds;
        let pair = |warn: &mut f32, critical: &mut f32, lo: f32, hi: f32| {
            *warn = if warn.is_finite() {
                warn.clamp(lo, hi)
            } else {
                lo
            };
            *critical = if critical.is_finite() {
                critical.clamp(*warn, hi)
            } else {
                hi
            };
        };
        pair(
            &mut t.latency_warn_ms,
            &mut t.latency_critical_ms,
            1.0,
            5000.0,
        );
        pair(
            &mut t.jitter_warn_ms,
            &mut t.jitter_critical_ms,
            1.0,
            2000.0,
        );
        pair(&mut t.web_warn_ms, &mut t.web_critical_ms, 10.0, 60_000.0);
        t.loss_critical_pct = if t.loss_critical_pct.is_finite() {
            t.loss_critical_pct.clamp(c.loss_warn_pct, 100.0)
        } else {
            25.0
        };
        // Speeds: the critical level is the lower one.
        let low_pair = |warn: &mut f32, critical: &mut f32| {
            *warn = if warn.is_finite() {
                warn.clamp(0.1, 100_000.0)
            } else {
                25.0
            };
            *critical = if critical.is_finite() {
                critical.clamp(0.0, *warn)
            } else {
                0.0
            };
        };
        low_pair(&mut t.down_warn_mbps, &mut t.down_critical_mbps);
        low_pair(&mut t.up_warn_mbps, &mut t.up_critical_mbps);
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

    #[test]
    fn web_checks_are_off_and_thresholds_stay_ordered() {
        let config = Config::default();
        assert!(!config.web.enabled);
        assert!(!config.web.targets.is_empty());
        let mut config = Config::default();
        config.thresholds.latency_warn_ms = 300.0;
        config.thresholds.latency_critical_ms = 100.0;
        config.thresholds.down_warn_mbps = 10.0;
        config.thresholds.down_critical_mbps = 50.0;
        config.thresholds.jitter_warn_ms = f32::NAN;
        let clean = config.sanitized();
        assert_eq!(clean.thresholds.latency_critical_ms, 300.0);
        assert_eq!(clean.thresholds.down_critical_mbps, 10.0);
        assert_eq!(clean.thresholds.jitter_warn_ms, 1.0);
        assert_eq!(Level::of_high(120.0, 100.0, 250.0), Level::Warning);
        assert_eq!(Level::of_high(250.0, 100.0, 250.0), Level::Critical);
        assert_eq!(Level::of_low(30.0, 25.0, 10.0), Level::Ok);
        assert_eq!(Level::of_low(5.0, 25.0, 10.0), Level::Critical);
        // A plan sets the speed levels.
        let mut config = Config::default();
        config.plan.down_mbps = 200.0;
        assert_eq!(config.down_levels(), (160.0, 80.0));
        assert_eq!(config.up_levels(), (5.0, 2.0));
        // Old settings without these sections load with defaults.
        let loaded: Config = serde_json::from_str(r#"{"loss_warn_pct":3.0}"#).expect("loads");
        assert_eq!(loaded.thresholds, Thresholds::default());
        assert_eq!(loaded.loss_levels(), (3.0, 25.0));
    }
}
