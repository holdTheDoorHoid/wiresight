//! Built-in auto-block: CrowdSec's scenario idea applied to Wiresight's own
//! record of incoming connections, with nothing installed and nothing sent.
//!
//! Each scenario keeps a leaky bucket per remote address. Every incoming
//! connection (or blocked incoming attempt) pours one drop in; the bucket
//! leaks at `threshold / window` drops a second. When it fills to the
//! threshold it overflows: the address gets a decision, an alert and, if
//! the user chose so, a timed block. A steady trickle below the rate never
//! fills it; a burst does.
//!
//! - [`Scenario::Flood`]: many incoming connections from one address.
//! - [`Scenario::PortScan`]: one address touching many different ports
//!   (only a new port pours a drop).
//! - [`Scenario::Login`]: repeated connections to remote-login and file
//!   sharing ports (Remote Desktop, SMB, SSH, WinRM, VNC, Telnet).

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use wiresight_core::AddrScope;

use crate::firewall::ranges::RangeSet;
use crate::firewall::rule::Remote;

/// Ban durations allowed, in minutes: 15 minutes to 7 days.
pub const MIN_BAN_MINUTES: u32 = 15;
pub const MAX_BAN_MINUTES: u32 = 7 * 24 * 60;
/// Most buckets kept at once; the least recently used go first.
pub const MAX_BUCKETS: usize = 10_000;
/// Most decisions kept in the list.
pub const MAX_DECISIONS: usize = 500;
/// Most allowlist entries.
pub const MAX_ALLOW: usize = 1000;
/// Ports the login scenario watches.
pub const LOGIN_PORTS: [(u16, &str); 8] = [
    (22, "SSH"),
    (23, "Telnet"),
    (139, "file sharing (NetBIOS)"),
    (445, "file sharing (SMB)"),
    (3389, "Remote Desktop"),
    (5900, "VNC"),
    (5985, "WinRM"),
    (5986, "WinRM"),
];

/// A kind of abuse to watch for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Scenario {
    Flood,
    PortScan,
    Login,
}

impl Scenario {
    pub const ALL: [Scenario; 3] = [Scenario::Flood, Scenario::PortScan, Scenario::Login];

    pub fn label(self) -> &'static str {
        match self {
            Scenario::Flood => "Connection flood",
            Scenario::PortScan => "Port scan",
            Scenario::Login => "Repeated login attempts",
        }
    }

    pub fn explain(self) -> &'static str {
        match self {
            Scenario::Flood => {
                "One address opens many incoming connections to programs listening on this PC."
            }
            Scenario::PortScan => "One address tries many different ports on this PC.",
            Scenario::Login => {
                "One address connects again and again to Remote Desktop, file sharing (SMB), \
                 SSH, WinRM, VNC or Telnet, as password guessing does."
            }
        }
    }

    /// What is counted, for the threshold slider.
    pub fn unit(self) -> &'static str {
        match self {
            Scenario::Flood | Scenario::Login => "connections",
            Scenario::PortScan => "different ports",
        }
    }
}

/// One scenario's settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Bucket {
    pub on: bool,
    /// Drops that make the bucket overflow (the bucket's capacity).
    pub threshold: u32,
    /// Seconds the bucket takes to leak `threshold` drops.
    pub window_secs: u32,
    pub ban_minutes: u32,
}

impl Default for Bucket {
    fn default() -> Self {
        Bucket {
            on: true,
            threshold: 30,
            window_secs: 60,
            ban_minutes: 60,
        }
    }
}

impl Bucket {
    fn threshold(&self) -> f64 {
        f64::from(self.threshold.clamp(2, 10_000))
    }

    /// Drops leaked per second.
    fn leak_rate(&self) -> f64 {
        self.threshold() / f64::from(self.window_secs.clamp(1, 86_400))
    }

    pub fn ban_secs(&self) -> u64 {
        u64::from(self.ban_minutes.clamp(MIN_BAN_MINUTES, MAX_BAN_MINUTES)) * 60
    }
}

/// Auto-block settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub on: bool,
    /// Block offenders for a time; otherwise alert only.
    pub block: bool,
    /// Never act on addresses of the local network.
    pub allow_local: bool,
    /// Addresses and networks never acted on ([`Remote::parse`] forms).
    pub allowlist: Vec<String>,
    pub flood: Bucket,
    pub scan: Bucket,
    pub login: Bucket,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            on: false,
            block: false,
            allow_local: true,
            allowlist: Vec::new(),
            flood: Bucket {
                threshold: 40,
                window_secs: 60,
                ban_minutes: 60,
                ..Bucket::default()
            },
            scan: Bucket {
                threshold: 8,
                window_secs: 60,
                ban_minutes: 24 * 60,
                ..Bucket::default()
            },
            login: Bucket {
                threshold: 10,
                window_secs: 300,
                ban_minutes: 4 * 60,
                ..Bucket::default()
            },
        }
    }
}

impl Settings {
    pub fn bucket(&self, scenario: Scenario) -> &Bucket {
        match scenario {
            Scenario::Flood => &self.flood,
            Scenario::PortScan => &self.scan,
            Scenario::Login => &self.login,
        }
    }

    pub fn bucket_mut(&mut self, scenario: Scenario) -> &mut Bucket {
        match scenario {
            Scenario::Flood => &mut self.flood,
            Scenario::PortScan => &mut self.scan,
            Scenario::Login => &mut self.login,
        }
    }

    /// The allowlist entries that parse, as a set.
    pub fn allow_set(&self) -> RangeSet {
        let mut set = RangeSet::new();
        for text in self.allowlist.iter().take(MAX_ALLOW) {
            match Remote::parse(text) {
                Ok(Remote::Address(a)) => set.push_addr(a),
                Ok(Remote::Network { addr, prefix }) => set.push_cidr(addr, prefix),
                Ok(Remote::Range { first, last }) => set.push_range(first, last),
                _ => {}
            }
        }
        set.normalize();
        set
    }
}

/// One incoming connection, or `count` blocked incoming attempts, from
/// `ip` to `port` on this PC at unix time `at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observation {
    pub ip: IpAddr,
    pub port: u16,
    pub count: u32,
    pub at: u64,
}

/// What happened to an address that overflowed a bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub ip: IpAddr,
    pub scenario: Scenario,
    /// Unix time it was made.
    pub at: u64,
    /// Unix time it ends.
    pub until: u64,
    /// Drops in the bucket when it overflowed.
    pub events: u32,
    /// Ports seen (up to a few), for the explanation.
    pub ports: Vec<u16>,
    /// A block rule was made for it (its ID).
    pub rule: Option<u64>,
    /// The user lifted it early.
    pub lifted: bool,
}

impl Decision {
    pub fn active(&self, now: u64) -> bool {
        !self.lifted && self.until > now
    }

    /// A sentence for alerts.
    pub fn describe(&self) -> String {
        let ports = if self.ports.is_empty() {
            String::new()
        } else {
            let list: Vec<String> = self.ports.iter().map(u16::to_string).collect();
            format!(" (ports {})", list.join(", "))
        };
        match self.scenario {
            Scenario::Flood => format!(
                "{} opened {} incoming connections in a short time{ports}.",
                self.ip, self.events
            ),
            Scenario::PortScan => format!(
                "{} tried {} different ports on this PC in a short time{ports}; this looks \
                 like a port scan.",
                self.ip, self.events
            ),
            Scenario::Login => format!(
                "{} connected {} times to login or file-sharing ports{ports}; this looks like \
                 password guessing.",
                self.ip, self.events
            ),
        }
    }
}

/// A leaky bucket.
#[derive(Debug, Clone, Default)]
struct Level {
    level: f64,
    /// Unix time of the last change.
    last: u64,
    /// Port scan: ports seen and when, newest last.
    ports: VecDeque<(u16, u64)>,
}

impl Level {
    /// Let the bucket leak up to `now`.
    fn leak(&mut self, now: u64, rate: f64) {
        let elapsed = now.saturating_sub(self.last) as f64;
        self.level = (self.level - elapsed * rate).max(0.0);
        self.last = self.last.max(now);
    }
}

/// The buckets and the decisions they made.
#[derive(Debug, Clone, Default)]
pub struct Detector {
    buckets: HashMap<(IpAddr, Scenario), Level>,
    /// Decisions, newest last.
    decisions: Vec<Decision>,
}

impl Detector {
    pub fn with_decisions(mut decisions: Vec<Decision>) -> Detector {
        decisions.truncate(MAX_DECISIONS);
        Detector {
            buckets: HashMap::new(),
            decisions,
        }
    }

    pub fn decisions(&self) -> &[Decision] {
        &self.decisions
    }

    pub fn decision_mut(
        &mut self,
        ip: IpAddr,
        scenario: Scenario,
        at: u64,
    ) -> Option<&mut Decision> {
        self.decisions
            .iter_mut()
            .find(|d| d.ip == ip && d.scenario == scenario && d.at == at)
    }

    /// Forget every decision.
    pub fn clear(&mut self) {
        self.decisions.clear();
        self.buckets.clear();
    }

    /// Buckets in use (for tests and status).
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    /// Whether an address is never acted on.
    pub fn allowed(ip: IpAddr, settings: &Settings, allow: &RangeSet) -> bool {
        match AddrScope::of(ip) {
            AddrScope::Loopback | AddrScope::Unspecified => true,
            AddrScope::Local if settings.allow_local => true,
            _ => allow.contains(ip),
        }
    }

    /// Pour one observation into the buckets it concerns. Returns the
    /// decisions made (at most one per scenario).
    pub fn observe(
        &mut self,
        obs: Observation,
        settings: &Settings,
        allow: &RangeSet,
    ) -> Vec<Decision> {
        let mut made = Vec::new();
        if !settings.on || obs.count == 0 || Self::allowed(obs.ip, settings, allow) {
            return made;
        }
        for scenario in Scenario::ALL {
            let bucket = settings.bucket(scenario);
            if !bucket.on {
                continue;
            }
            if scenario == Scenario::Login && !LOGIN_PORTS.iter().any(|(p, _)| *p == obs.port) {
                continue;
            }
            // While a decision stands, the address is not counted again.
            if self
                .decisions
                .iter()
                .any(|d| d.ip == obs.ip && d.scenario == scenario && d.until > obs.at)
            {
                continue;
            }
            if let Some(d) = self.pour(obs, scenario, bucket) {
                made.push(d);
            }
        }
        made
    }

    fn pour(&mut self, obs: Observation, scenario: Scenario, bucket: &Bucket) -> Option<Decision> {
        if self.buckets.len() >= MAX_BUCKETS && !self.buckets.contains_key(&(obs.ip, scenario)) {
            self.evict(obs.at);
        }
        let rate = bucket.leak_rate();
        let threshold = bucket.threshold();
        let window = u64::from(bucket.window_secs.clamp(1, 86_400));
        let level = self.buckets.entry((obs.ip, scenario)).or_default();
        level.leak(obs.at, rate);
        let drops = if scenario == Scenario::PortScan {
            // Only ports not seen within the window count.
            level
                .ports
                .retain(|(_, at)| obs.at.saturating_sub(*at) < window);
            if level.ports.iter().any(|(p, _)| *p == obs.port) {
                0.0
            } else {
                if level.ports.len() >= 256 {
                    level.ports.pop_front();
                }
                level.ports.push_back((obs.port, obs.at));
                1.0
            }
        } else {
            if !level.ports.iter().any(|(p, _)| *p == obs.port) && level.ports.len() < 8 {
                level.ports.push_back((obs.port, obs.at));
            }
            f64::from(obs.count.min(10_000))
        };
        level.level += drops;
        if level.level + 1e-9 < threshold {
            return None;
        }
        // Overflow.
        let mut ports: Vec<u16> = level.ports.iter().map(|(p, _)| *p).collect();
        ports.sort_unstable();
        ports.dedup();
        ports.truncate(8);
        let events = level.level.round() as u32;
        self.buckets.remove(&(obs.ip, scenario));
        let decision = Decision {
            ip: obs.ip,
            scenario,
            at: obs.at,
            until: obs.at.saturating_add(bucket.ban_secs()),
            events,
            ports,
            rule: None,
            lifted: false,
        };
        self.decisions.push(decision.clone());
        if self.decisions.len() > MAX_DECISIONS {
            let extra = self.decisions.len() - MAX_DECISIONS;
            self.decisions.drain(..extra);
        }
        Some(decision)
    }

    /// Drop empty buckets, and if still full, the least recently used.
    fn evict(&mut self, now: u64) {
        self.buckets
            .retain(|_, l| l.level > 0.5 || now.saturating_sub(l.last) < 3600);
        if self.buckets.len() >= MAX_BUCKETS {
            let mut ages: Vec<u64> = self.buckets.values().map(|l| l.last).collect();
            ages.sort_unstable();
            let cut = ages[ages.len() / 4];
            self.buckets.retain(|_, l| l.last > cut);
        }
    }

    /// Forget buckets that have leaked dry. Call now and then.
    pub fn tidy(&mut self, now: u64, settings: &Settings) {
        self.buckets.retain(|(_, scenario), l| {
            l.leak(now, settings.bucket(*scenario).leak_rate());
            l.level > 0.01
        });
    }

    /// Mark a decision lifted. Returns its block rule, if any.
    pub fn lift(&mut self, ip: IpAddr, scenario: Scenario, at: u64) -> Option<u64> {
        let d = self.decision_mut(ip, scenario, at)?;
        d.lifted = true;
        d.rule.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    }

    fn on() -> Settings {
        Settings {
            on: true,
            ..Settings::default()
        }
    }

    fn obs(addr: &str, port: u16, at: u64) -> Observation {
        Observation {
            ip: ip(addr),
            port,
            count: 1,
            at,
        }
    }

    #[test]
    fn off_by_default_and_alert_only() {
        let s = Settings::default();
        assert!(!s.on && !s.block && s.allow_local);
        let mut d = Detector::default();
        for t in 0..100 {
            assert!(
                d.observe(obs("203.0.113.5", 80, t), &s, &RangeSet::new())
                    .is_empty()
            );
        }
    }

    #[test]
    fn a_burst_overflows_and_a_trickle_does_not() {
        let s = on();
        let allow = RangeSet::new();
        let mut d = Detector::default();
        // Flood: 40 in 60 s. 39 at once: nothing yet.
        for _ in 0..39 {
            assert!(
                d.observe(obs("203.0.113.5", 8080, 100), &s, &allow)
                    .is_empty()
            );
        }
        let made = d.observe(obs("203.0.113.5", 8080, 100), &s, &allow);
        assert_eq!(made.len(), 1);
        assert_eq!(made[0].scenario, Scenario::Flood);
        assert_eq!(made[0].until, 100 + 3600);
        assert_eq!(made[0].events, 40);
        assert_eq!(made[0].ports, vec![8080]);
        // While the decision stands, more traffic makes no new one.
        for _ in 0..100 {
            assert!(
                d.observe(obs("203.0.113.5", 8080, 200), &s, &allow)
                    .is_empty()
            );
        }
        assert_eq!(d.decisions().len(), 1);

        // A steady trickle below the leak rate (40 a minute) never fills it:
        // one every two seconds is 30 a minute.
        let mut d = Detector::default();
        for i in 0..1000u64 {
            assert!(
                d.observe(obs("198.51.100.1", 8080, i * 2), &s, &allow)
                    .is_empty()
            );
        }
    }

    #[test]
    fn leaks_over_time() {
        let s = on();
        let allow = RangeSet::new();
        let mut d = Detector::default();
        for _ in 0..30 {
            d.observe(obs("203.0.113.5", 8080, 0), &s, &allow);
        }
        // 60 s later the bucket (rate 40/60 s) has leaked dry: 30 more do
        // not overflow.
        for _ in 0..30 {
            assert!(
                d.observe(obs("203.0.113.5", 8080, 60), &s, &allow)
                    .is_empty()
            );
        }
        d.tidy(10_000, &s);
        assert_eq!(d.bucket_count(), 0);
    }

    #[test]
    fn port_scans_count_distinct_ports() {
        let s = on();
        let allow = RangeSet::new();
        let mut d = Detector::default();
        // The same port many times is not a scan (flood off to isolate it).
        let mut only_scan = s.clone();
        only_scan.flood.on = false;
        only_scan.login.on = false;
        for _ in 0..20 {
            assert!(
                d.observe(obs("203.0.113.9", 80, 5), &only_scan, &allow)
                    .is_empty()
            );
        }
        let mut made = Vec::new();
        for port in 1000..1010 {
            made.extend(d.observe(obs("203.0.113.9", port, 6), &only_scan, &allow));
        }
        assert_eq!(made.len(), 1);
        assert_eq!(made[0].scenario, Scenario::PortScan);
        assert_eq!(made[0].until, 6 + 24 * 3600);
    }

    #[test]
    fn login_ports_only() {
        let mut s = on();
        s.flood.on = false;
        s.scan.on = false;
        let allow = RangeSet::new();
        let mut d = Detector::default();
        for t in 0..20 {
            assert!(
                d.observe(obs("203.0.113.7", 8080, t), &s, &allow)
                    .is_empty()
            );
        }
        let mut made = Vec::new();
        // Ten tries within a few seconds (the bucket leaks a little).
        for t in 0..11 {
            made.extend(d.observe(obs("203.0.113.7", 3389, t / 4), &s, &allow));
        }
        assert_eq!(made.len(), 1);
        assert_eq!(made[0].scenario, Scenario::Login);
        assert!(made[0].describe().contains("password guessing"));
    }

    #[test]
    fn counts_and_allowlist() {
        let mut s = on();
        s.allowlist = vec!["203.0.113.0/24".into(), "junk".into()];
        let allow = s.allow_set();
        let mut d = Detector::default();
        // Allowed: listed, local network, loopback.
        for addr in ["203.0.113.5", "192.168.1.20", "127.0.0.1"] {
            let big = Observation {
                count: 1000,
                ..obs(addr, 445, 1)
            };
            assert!(d.observe(big, &s, &allow).is_empty(), "{addr}");
        }
        // Local network allowed only while the switch is on.
        s.allow_local = false;
        let big = Observation {
            count: 1000,
            ..obs("192.168.1.20", 445, 1)
        };
        // Flood and login both overflow at once.
        assert_eq!(d.observe(big, &s, &allow).len(), 2);
    }

    #[test]
    fn lifting_and_limits() {
        let s = on();
        let allow = RangeSet::new();
        let mut d = Detector::default();
        let big = Observation {
            count: 100,
            ..obs("203.0.113.5", 8080, 10)
        };
        let made = d.observe(big, &s, &allow);
        assert_eq!(made.len(), 1);
        if let Some(x) = d.decision_mut(made[0].ip, made[0].scenario, made[0].at) {
            x.rule = Some(42);
        }
        assert!(d.decisions()[0].active(11));
        assert_eq!(d.lift(made[0].ip, made[0].scenario, made[0].at), Some(42));
        assert!(!d.decisions()[0].active(11));
        // Ban length is clamped to 15 minutes .. 7 days.
        let short = Bucket {
            ban_minutes: 1,
            ..Bucket::default()
        };
        assert_eq!(short.ban_secs(), 15 * 60);
        let long = Bucket {
            ban_minutes: 1_000_000,
            ..Bucket::default()
        };
        assert_eq!(long.ban_secs(), 7 * 24 * 3600);
        // The bucket table is bounded.
        let mut many = Detector::default();
        for i in 0..(MAX_BUCKETS as u32 + 500) {
            let a = IpAddr::V4(std::net::Ipv4Addr::from(0x0B00_0000 + i));
            many.observe(
                Observation {
                    ip: a,
                    port: 8080,
                    count: 1,
                    at: u64::from(i),
                },
                &s,
                &allow,
            );
        }
        assert!(many.bucket_count() <= MAX_BUCKETS);
        // The decision list is bounded too.
        let json = serde_json::to_string(&d.decisions()).unwrap_or_default();
        let back: Vec<Decision> = serde_json::from_str(&json).unwrap_or_default();
        assert_eq!(back, d.decisions());
    }
}
