//! What to probe and in which order: the router and devices seen before
//! first, quick rescans between full sweeps, reading Windows' neighbour
//! table to confirm or skip addresses, and noticing when the PC joins a
//! different network. Pure logic; the probing itself is in `sweep`.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::engine::LocalNetwork;
use super::net::Mac;
use super::sweep::Target;

/// How network scans are planned. Saved with the discovery settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanEngine {
    /// Probe the router, devices seen before and addresses Windows
    /// already knows before the rest.
    pub smart_order: bool,
    /// Use Windows' neighbour table to confirm devices that ignore ping,
    /// and to skip further probes of addresses where Windows found nothing.
    pub use_neighbour_table: bool,
    /// Look again, more slowly, at addresses that did not answer.
    pub second_pass: bool,
    /// How long the second look waits for an answer.
    pub second_pass_timeout_ms: u32,
    /// Between full sweeps, only re-check known devices and addresses
    /// Windows has newly seen.
    pub quick_rescans: bool,
    /// With quick rescans, every this many automatic rounds is a full sweep.
    pub full_sweep_every: u32,
    /// Scan again soon after this PC joins a different network.
    pub rescan_on_network_change: bool,
}

impl Default for ScanEngine {
    fn default() -> Self {
        ScanEngine {
            smart_order: true,
            use_neighbour_table: true,
            second_pass: true,
            second_pass_timeout_ms: 2000,
            quick_rescans: false,
            full_sweep_every: 6,
            rescan_on_network_change: true,
        }
    }
}

impl ScanEngine {
    pub const SECOND_PASS_MS: (u32, u32) = (500, 10_000);
    pub const FULL_EVERY: (u32, u32) = (2, 100);

    /// The second look's wait, when it is on.
    pub fn second_pass_timeout(&self) -> Option<Duration> {
        let (low, high) = Self::SECOND_PASS_MS;
        self.second_pass
            .then(|| Duration::from_millis(u64::from(self.second_pass_timeout_ms.clamp(low, high))))
    }

    /// Rounds per full sweep: 1 when quick rescans are off.
    pub fn full_every(&self) -> u32 {
        let (low, high) = Self::FULL_EVERY;
        if self.quick_rescans {
            self.full_sweep_every.clamp(low, high)
        } else {
            1
        }
    }
}

/// What one active round covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RoundKind {
    /// Every address on the included networks.
    Full,
    /// Known devices and addresses in Windows' neighbour table only.
    Quick,
}

/// Counts rounds between full sweeps.
#[derive(Debug, Clone, Default)]
pub(crate) struct Cadence {
    /// Quick rounds since the last finished full sweep.
    quick_since_full: u32,
    /// The network the last finished full sweep covered.
    swept: Option<String>,
}

impl Cadence {
    /// The kind of the next round. A round the user asked for, the first
    /// round on a network, and every `full_every`th round are full.
    pub fn plan(&self, engine: &ScanEngine, manual: bool, network: &str) -> RoundKind {
        let every = engine.full_every();
        if manual
            || every <= 1
            || self.swept.as_deref() != Some(network)
            || self.quick_since_full + 1 >= every
        {
            RoundKind::Full
        } else {
            RoundKind::Quick
        }
    }

    /// Note a round that ran. A cancelled full sweep does not count.
    pub fn record(&mut self, kind: RoundKind, network: &str, finished: bool) {
        match kind {
            RoundKind::Full if finished => {
                self.quick_since_full = 0;
                self.swept = Some(network.to_owned());
            }
            RoundKind::Full => {}
            RoundKind::Quick => self.quick_since_full = self.quick_since_full.saturating_add(1),
        }
    }
}

/// What is already known about the addresses to probe.
#[derive(Debug, Clone, Default)]
pub(crate) struct Priority {
    pub gateways: BTreeSet<Ipv4Addr>,
    /// Addresses in Windows' neighbour table with a hardware address.
    pub neighbours: BTreeSet<Ipv4Addr>,
    /// Devices seen before, with when they were last seen.
    pub last_seen: HashMap<Ipv4Addr, u64>,
}

impl Priority {
    pub fn new(
        gateways: impl IntoIterator<Item = IpAddr>,
        neighbours: impl IntoIterator<Item = IpAddr>,
        devices: impl IntoIterator<Item = (IpAddr, u64)>,
    ) -> Self {
        let v4 = |ip: IpAddr| match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        };
        let mut last_seen: HashMap<Ipv4Addr, u64> = HashMap::new();
        for (ip, at) in devices {
            if let Some(ip) = v4(ip) {
                let entry = last_seen.entry(ip).or_insert(at);
                *entry = (*entry).max(at);
            }
        }
        Priority {
            gateways: gateways.into_iter().filter_map(v4).collect(),
            neighbours: neighbours.into_iter().filter_map(v4).collect(),
            last_seen,
        }
    }

    /// Anything is known about `ip`.
    fn known(&self, ip: Ipv4Addr) -> bool {
        self.gateways.contains(&ip)
            || self.neighbours.contains(&ip)
            || self.last_seen.contains_key(&ip)
    }

    /// Sort key: gateways, then devices seen most recently, then other
    /// neighbour-table entries, then the rest in address order.
    fn key(&self, ip: Ipv4Addr) -> (u8, std::cmp::Reverse<u64>, Ipv4Addr) {
        let seen = self.last_seen.get(&ip).copied();
        let rank = if self.gateways.contains(&ip) {
            0
        } else if seen.is_some() {
            1
        } else if self.neighbours.contains(&ip) {
            2
        } else {
            3
        };
        (rank, std::cmp::Reverse(seen.unwrap_or(0)), ip)
    }
}

/// Put the most promising addresses first.
pub(crate) fn order(targets: &mut [Target], priority: &Priority) {
    targets.sort_by_key(|t| priority.key(t.ip));
}

/// Only the addresses a quick rescan covers: known devices, gateways and
/// neighbour-table entries.
pub(crate) fn quick_targets(targets: Vec<Target>, priority: &Priority) -> Vec<Target> {
    targets
        .into_iter()
        .filter(|t| priority.known(t.ip))
        .collect()
}

/// What Windows' neighbour table says about one address after probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Answered an ARP request just now.
    Present(Mac),
    /// Windows asked and nobody answered.
    Absent,
    /// Windows is still asking.
    Resolving,
    /// Nothing recent: an old entry, or none.
    Unknown,
}

/// Read one neighbour-table row. Only a freshly confirmed entry proves a
/// device is there; only a failed lookup proves nothing is.
pub(crate) fn verdict(state: wiresight_win::NeighborState, mac: Option<[u8; 6]>) -> Verdict {
    use wiresight_win::NeighborState as S;
    match state {
        S::Reachable => match mac.map(Mac) {
            Some(mac) if mac.is_unicast() => Verdict::Present(mac),
            _ => Verdict::Unknown,
        },
        S::Unreachable => Verdict::Absent,
        S::Incomplete | S::Probe => Verdict::Resolving,
        _ => Verdict::Unknown,
    }
}

/// Verdicts for `targets` from the rows of the neighbour table, matched
/// by address and interface. Targets without a row are `Unknown`.
pub(crate) fn verdicts(
    rows: &[wiresight_win::Neighbor],
    targets: &[Target],
) -> HashMap<Ipv4Addr, Verdict> {
    let mut out: HashMap<Ipv4Addr, Verdict> =
        targets.iter().map(|t| (t.ip, Verdict::Unknown)).collect();
    let wanted: HashMap<Ipv4Addr, u32> = targets.iter().map(|t| (t.ip, t.if_index)).collect();
    for row in rows {
        let IpAddr::V4(ip) = row.ip else { continue };
        if wanted
            .get(&ip)
            .is_some_and(|&i| i == row.if_index || i == 0)
        {
            out.insert(ip, verdict(row.state, row.mac));
        }
    }
    out
}

/// Identity of the networks this PC is on: which adapters, subnets,
/// routers, DHCP servers and DNS suffixes. Changes when it joins a
/// different network.
pub(crate) fn fingerprint(networks: &[LocalNetwork]) -> String {
    let mut parts: Vec<String> = networks
        .iter()
        .filter(|n| n.up && n.included && n.scannable)
        .map(|n| {
            let mut gateways: Vec<String> = n.gateways.iter().map(IpAddr::to_string).collect();
            gateways.sort();
            format!(
                "{}|{}|{}|{}|{}",
                n.adapter,
                n.id,
                gateways.join(","),
                n.dhcp_server.map(|d| d.to_string()).unwrap_or_default(),
                n.dns_suffix
            )
        })
        .collect();
    parts.sort();
    parts.join(";")
}

/// Notices a move to a different network once it has held for two
/// checks in a row, so a network that is still coming up is not scanned.
#[derive(Debug, Clone, Default)]
pub(crate) struct NetworkWatch {
    settled: Option<String>,
    candidate: Option<String>,
}

impl NetworkWatch {
    /// Feed the current fingerprint. True when the PC has settled on a
    /// different network (not on start, and not when it has none).
    pub fn observe(&mut self, now: String) -> bool {
        match &self.settled {
            None => {
                self.settled = Some(now);
                false
            }
            Some(settled) if *settled == now => {
                self.candidate = None;
                false
            }
            Some(_) if self.candidate.as_ref() == Some(&now) => {
                self.candidate = None;
                let joined = !now.is_empty();
                self.settled = Some(now);
                joined
            }
            Some(_) => {
                self.candidate = Some(now);
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiresight_win::{Neighbor, NeighborState};

    fn target(last: u8) -> Target {
        Target {
            ip: Ipv4Addr::new(192, 168, 1, last),
            local: Ipv4Addr::new(192, 168, 1, 47),
            if_index: 7,
        }
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, last))
    }

    #[test]
    fn gateway_then_recent_devices_then_neighbours_then_the_rest() {
        let priority = Priority::new(
            [ip(1)],
            [ip(50), ip(20)],
            [(ip(30), 100), (ip(20), 300), (ip(40), 200)],
        );
        let mut targets: Vec<Target> = (1..=60).map(target).collect();
        order(&mut targets, &priority);
        let first: Vec<u8> = targets.iter().take(6).map(|t| t.ip.octets()[3]).collect();
        // Router; seen devices newest first (20 is also a neighbour);
        // the other neighbour; then address order.
        assert_eq!(first, vec![1, 20, 40, 30, 50, 2]);
        assert_eq!(targets.len(), 60);
        assert_eq!(targets.last().map(|t| t.ip.octets()[3]), Some(60));
    }

    #[test]
    fn quick_rescan_keeps_only_known_addresses() {
        let priority = Priority::new([ip(1)], [ip(9)], [(ip(5), 10)]);
        let all: Vec<Target> = (1..=20).map(target).collect();
        let quick = quick_targets(all, &priority);
        let left: Vec<u8> = quick.iter().map(|t| t.ip.octets()[3]).collect();
        assert_eq!(left, vec![1, 5, 9]);
        // IPv6 addresses are ignored.
        let p = Priority::new([IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)], [], []);
        assert!(p.gateways.is_empty());
    }

    #[test]
    fn full_sweep_every_n_rounds() {
        let engine = ScanEngine {
            quick_rescans: true,
            full_sweep_every: 3,
            ..ScanEngine::default()
        };
        let mut cadence = Cadence::default();
        let mut kinds = Vec::new();
        for _ in 0..7 {
            let kind = cadence.plan(&engine, false, "net-a");
            kinds.push(kind);
            cadence.record(kind, "net-a", true);
        }
        use RoundKind::{Full, Quick};
        assert_eq!(kinds, vec![Full, Quick, Quick, Full, Quick, Quick, Full]);

        // A press of Scan is always full and restarts the count.
        assert_eq!(cadence.plan(&engine, true, "net-a"), Full);
        cadence.record(Full, "net-a", true);
        assert_eq!(cadence.plan(&engine, false, "net-a"), Quick);
        // A different network starts with a full sweep.
        assert_eq!(cadence.plan(&engine, false, "net-b"), Full);
        // A cancelled full sweep does not count.
        cadence.record(Full, "net-b", false);
        assert_eq!(cadence.plan(&engine, false, "net-b"), Full);
    }

    #[test]
    fn old_settings_files_still_load() {
        let old: super::super::Config =
            serde_json::from_str("{\"auto\":\"Active\",\"workers\":32}").expect("json");
        assert_eq!(old.engine, ScanEngine::default());
        let partial: super::super::Config =
            serde_json::from_str("{\"engine\":{\"quick_rescans\":true}}").expect("json");
        assert!(partial.engine.quick_rescans);
        assert!(partial.engine.second_pass);
        assert_eq!(partial.engine.full_sweep_every, 6);
    }

    #[test]
    fn quick_rescans_off_means_always_full() {
        let engine = ScanEngine::default();
        assert!(!engine.quick_rescans);
        let mut cadence = Cadence::default();
        for _ in 0..4 {
            assert_eq!(cadence.plan(&engine, false, "n"), RoundKind::Full);
            cadence.record(RoundKind::Full, "n", true);
        }
        // Limits.
        let engine = ScanEngine {
            quick_rescans: true,
            full_sweep_every: 0,
            second_pass_timeout_ms: 1,
            ..ScanEngine::default()
        };
        assert_eq!(engine.full_every(), 2);
        assert_eq!(
            engine.second_pass_timeout(),
            Some(Duration::from_millis(500))
        );
        let off = ScanEngine {
            second_pass: false,
            ..ScanEngine::default()
        };
        assert_eq!(off.second_pass_timeout(), None);
    }

    #[test]
    fn neighbour_states_confirm_or_rule_out() {
        let mac = Some([0x20, 0xc0, 0x47, 0xe9, 0x3c, 0x07]);
        assert!(matches!(
            verdict(NeighborState::Reachable, mac),
            Verdict::Present(_)
        ));
        // A stale entry is no proof either way.
        assert_eq!(verdict(NeighborState::Stale, mac), Verdict::Unknown);
        assert_eq!(verdict(NeighborState::Delay, mac), Verdict::Unknown);
        assert_eq!(verdict(NeighborState::Unreachable, None), Verdict::Absent);
        assert_eq!(verdict(NeighborState::Incomplete, None), Verdict::Resolving);
        // Broadcast or multicast hardware addresses are not devices.
        assert_eq!(
            verdict(NeighborState::Reachable, Some([0xff; 6])),
            Verdict::Unknown
        );
        let rows = vec![
            Neighbor {
                ip: ip(2),
                mac,
                if_index: 7,
                state: NeighborState::Reachable,
                is_router: false,
            },
            Neighbor {
                ip: ip(3),
                mac: None,
                if_index: 7,
                state: NeighborState::Unreachable,
                is_router: false,
            },
            // Another interface: ignored.
            Neighbor {
                ip: ip(4),
                mac,
                if_index: 99,
                state: NeighborState::Reachable,
                is_router: false,
            },
        ];
        let v = verdicts(&rows, &[target(2), target(3), target(4), target(5)]);
        assert!(matches!(
            v[&Ipv4Addr::new(192, 168, 1, 2)],
            Verdict::Present(_)
        ));
        assert_eq!(v[&Ipv4Addr::new(192, 168, 1, 3)], Verdict::Absent);
        assert_eq!(v[&Ipv4Addr::new(192, 168, 1, 4)], Verdict::Unknown);
        assert_eq!(v[&Ipv4Addr::new(192, 168, 1, 5)], Verdict::Unknown);
    }

    #[test]
    fn network_change_needs_two_checks_in_a_row() {
        let mut watch = NetworkWatch::default();
        assert!(!watch.observe("home".into()), "not on start");
        assert!(!watch.observe("home".into()));
        assert!(!watch.observe("cafe".into()), "first sight only");
        assert!(watch.observe("cafe".into()), "settled on a new network");
        assert!(!watch.observe("cafe".into()));
        // A blip back and forth does not count.
        assert!(!watch.observe("home".into()));
        assert!(!watch.observe("cafe".into()));
        // Losing every network is no reason to scan.
        assert!(!watch.observe(String::new()));
        assert!(!watch.observe(String::new()));
        assert!(!watch.observe("home".into()));
        assert!(watch.observe("home".into()));
    }

    #[test]
    fn fingerprint_follows_included_networks() {
        let network = |id: &str, gateway: &str| LocalNetwork {
            adapter: "Wi-Fi".into(),
            description: String::new(),
            kind: "Wi-Fi",
            if_index: 7,
            ipv6_index: 7,
            mac: None,
            up: true,
            addresses: Vec::new(),
            subnets: Vec::new(),
            gateways: vec![gateway.parse().expect("ip")],
            dns_servers: Vec::new(),
            dns_suffix: "home".into(),
            dhcp_server: None,
            speed_bps: 0,
            id: id.into(),
            included: true,
            scannable: true,
            sweep: None,
        };
        let a = fingerprint(&[network("192.168.1.0/24", "192.168.1.1")]);
        let b = fingerprint(&[network("192.168.1.0/24", "192.168.1.254")]);
        assert_ne!(a, b);
        assert_eq!(a, fingerprint(&[network("192.168.1.0/24", "192.168.1.1")]));
        let mut left_out = network("10.0.0.0/24", "10.0.0.1");
        left_out.included = false;
        assert_eq!(fingerprint(&[left_out]), "");
    }
}
