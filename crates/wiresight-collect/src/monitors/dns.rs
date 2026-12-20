//! DNS servers of each network adapter. Whoever answers this PC's DNS
//! lookups decides where every name leads, so malware that changes them can
//! send you to look-alike sites.
//!
//! Moving to another network (a different router) changes the DNS servers
//! too; that alone is not reported unless the new server is unusual.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use wiresight_core::AddrScope;

/// What was last seen on one adapter.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdapterDns {
    pub description: String,
    /// The last non-empty list of DNS servers.
    pub servers: Vec<IpAddr>,
    pub gateways: Vec<IpAddr>,
}

/// Adapter name → what was last seen.
pub type DnsState = BTreeMap<String, AdapterDns>;

/// One adapter as it is now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// Name shown in Windows, such as "Wi-Fi".
    pub name: String,
    pub description: String,
    pub servers: Vec<IpAddr>,
    pub gateways: Vec<IpAddr>,
    /// The adapter's own addresses and prefix lengths.
    pub subnets: Vec<(IpAddr, u8)>,
}

/// A change worth reporting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsChange {
    pub adapter: String,
    pub old: Vec<IpAddr>,
    pub new: Vec<IpAddr>,
    /// New servers outside the local network that are not well-known
    /// public DNS services.
    pub unusual: Vec<IpAddr>,
}

/// Well-known public DNS services and their addresses.
const PUBLIC_RESOLVERS: &[(&str, &str)] = &[
    ("Google", "8.8.8.8"),
    ("Google", "8.8.4.4"),
    ("Google", "2001:4860:4860::8888"),
    ("Google", "2001:4860:4860::8844"),
    ("Cloudflare", "1.1.1.1"),
    ("Cloudflare", "1.0.0.1"),
    ("Cloudflare", "1.1.1.2"),
    ("Cloudflare", "1.0.0.2"),
    ("Cloudflare", "1.1.1.3"),
    ("Cloudflare", "1.0.0.3"),
    ("Cloudflare", "2606:4700:4700::1111"),
    ("Cloudflare", "2606:4700:4700::1001"),
    ("Cloudflare", "2606:4700:4700::1112"),
    ("Cloudflare", "2606:4700:4700::1002"),
    ("Cloudflare", "2606:4700:4700::1113"),
    ("Cloudflare", "2606:4700:4700::1003"),
    ("Quad9", "9.9.9.9"),
    ("Quad9", "149.112.112.112"),
    ("Quad9", "9.9.9.10"),
    ("Quad9", "149.112.112.10"),
    ("Quad9", "9.9.9.11"),
    ("Quad9", "149.112.112.11"),
    ("Quad9", "2620:fe::fe"),
    ("Quad9", "2620:fe::9"),
    ("Quad9", "2620:fe::10"),
    ("Quad9", "2620:fe::11"),
    ("OpenDNS", "208.67.222.222"),
    ("OpenDNS", "208.67.220.220"),
    ("OpenDNS", "208.67.222.123"),
    ("OpenDNS", "208.67.220.123"),
    ("OpenDNS", "2620:119:35::35"),
    ("OpenDNS", "2620:119:53::53"),
    ("AdGuard", "94.140.14.14"),
    ("AdGuard", "94.140.15.15"),
    ("AdGuard", "94.140.14.15"),
    ("AdGuard", "94.140.15.16"),
    ("AdGuard", "2a10:50c0::ad1:ff"),
    ("AdGuard", "2a10:50c0::ad2:ff"),
    ("CleanBrowsing", "185.228.168.9"),
    ("CleanBrowsing", "185.228.169.9"),
    ("CleanBrowsing", "185.228.168.168"),
    ("CleanBrowsing", "185.228.169.168"),
    ("Comodo", "8.26.56.26"),
    ("Comodo", "8.20.247.20"),
    ("Mullvad", "194.242.2.2"),
    ("Mullvad", "194.242.2.3"),
    ("Mullvad", "194.242.2.4"),
    ("DNS.Watch", "84.200.69.80"),
    ("DNS.Watch", "84.200.70.40"),
    ("Control D", "76.76.2.0"),
    ("Control D", "76.76.10.0"),
    ("NextDNS", "45.90.28.0"),
    ("NextDNS", "45.90.30.0"),
    ("Level3", "4.2.2.1"),
    ("Level3", "4.2.2.2"),
];

/// The name of a well-known public DNS service at `ip`, if it is one.
pub fn public_resolver(ip: IpAddr) -> Option<&'static str> {
    PUBLIC_RESOLVERS
        .iter()
        .find(|(_, addr)| addr.parse::<IpAddr>().ok() == Some(ip))
        .map(|(name, _)| *name)
}

fn in_subnet(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let bits = u32::from(prefix.min(32));
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let bits = u32::from(prefix.min(128));
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}

/// On this PC or the local network: private ranges, link-local, the
/// adapter's own subnets, and the old IPv6 site-local defaults
/// (`fec0:0:0:ffff::1`) Windows lists when nothing else is set.
pub fn is_local(ip: IpAddr, subnets: &[(IpAddr, u8)]) -> bool {
    if matches!(AddrScope::of(ip), AddrScope::Local | AddrScope::Loopback) {
        return true;
    }
    if let IpAddr::V6(v6) = ip
        && (v6.segments()[0] & 0xFFC0) == 0xFEC0
    {
        return true;
    }
    subnets
        .iter()
        .any(|&(net, prefix)| in_subnet(ip, net, prefix))
}

fn same_set(a: &[IpAddr], b: &[IpAddr]) -> bool {
    let mut a = a.to_vec();
    let mut b = b.to_vec();
    a.sort();
    a.dedup();
    b.sort();
    b.dedup();
    a == b
}

/// Compare what adapters have now with `state`, update it, and return the
/// changes worth reporting. Adapters seen for the first time are learned.
pub fn compare(state: &mut DnsState, now: &[Observed]) -> Vec<DnsChange> {
    let mut out = Vec::new();
    for adapter in now {
        let entry = state.entry(adapter.name.clone()).or_default();
        entry.description = adapter.description.clone();
        if adapter.servers.is_empty() {
            // Disconnected: keep what it had, to compare when it is back.
            continue;
        }
        let first = entry.servers.is_empty();
        if !first && !same_set(&entry.servers, &adapter.servers) {
            let moved = !entry.gateways.is_empty()
                && !adapter.gateways.is_empty()
                && !same_set(&entry.gateways, &adapter.gateways);
            let unusual: Vec<IpAddr> = adapter
                .servers
                .iter()
                .copied()
                .filter(|ip| !entry.servers.contains(ip))
                .filter(|ip| !is_local(*ip, &adapter.subnets) && public_resolver(*ip).is_none())
                .collect();
            if !moved || !unusual.is_empty() {
                out.push(DnsChange {
                    adapter: adapter.name.clone(),
                    old: entry.servers.clone(),
                    new: adapter.servers.clone(),
                    unusual,
                });
            }
        }
        entry.servers = adapter.servers.clone();
        if !adapter.gateways.is_empty() {
            entry.gateways = adapter.gateways.clone();
        }
    }
    out
}

fn list(ips: &[IpAddr]) -> String {
    let words: Vec<String> = ips
        .iter()
        .map(|ip| match public_resolver(*ip) {
            Some(name) => format!("{ip} ({name})"),
            None => ip.to_string(),
        })
        .collect();
    words.join(", ")
}

impl DnsChange {
    pub fn message(&self) -> String {
        let mut text = format!(
            "The DNS servers of {} changed from {} to {}.",
            self.adapter,
            list(&self.old),
            list(&self.new)
        );
        if !self.unusual.is_empty() {
            let unusual: Vec<String> = self.unusual.iter().map(ToString::to_string).collect();
            text.push_str(&format!(
                " {} {} outside your local network and not a well-known public DNS service. \
                 A DNS server decides where every name you visit leads; if you did not change \
                 this, check the adapter's settings.",
                unusual.join(", "),
                if unusual.len() == 1 { "is" } else { "are" }
            ));
        }
        text
    }
}

/// The adapters as Windows reports them now.
pub fn observe() -> Result<Vec<Observed>, String> {
    let adapters = wiresight_win::list_adapters().map_err(|e| e.to_string())?;
    Ok(adapters
        .into_iter()
        // Loopback has no DNS servers worth watching.
        .filter(|a| a.if_type != 24)
        .map(|a| Observed {
            name: a.name,
            description: a.description,
            servers: a.dns_servers,
            gateways: a.gateways,
            subnets: a
                .addresses
                .iter()
                .map(|addr| (addr.ip, addr.prefix_len))
                .collect(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    fn wifi(servers: &[&str], gateway: &str) -> Observed {
        Observed {
            name: "Wi-Fi".into(),
            description: "Test adapter".into(),
            servers: servers.iter().map(|s| ip(s)).collect(),
            gateways: vec![ip(gateway)],
            subnets: vec![(ip("192.168.1.20"), 24)],
        }
    }

    #[test]
    fn first_look_learns() {
        let mut state = DnsState::new();
        assert!(compare(&mut state, &[wifi(&["192.168.1.1"], "192.168.1.1")]).is_empty());
        assert!(compare(&mut state, &[wifi(&["192.168.1.1"], "192.168.1.1")]).is_empty());
    }

    #[test]
    fn a_changed_server_is_reported_with_a_note() {
        let mut state = DnsState::new();
        compare(&mut state, &[wifi(&["192.168.1.1"], "192.168.1.1")]);
        let changes = compare(&mut state, &[wifi(&["203.0.113.53"], "192.168.1.1")]);
        assert_eq!(changes.len(), 1);
        let text = changes[0].message();
        assert!(text.contains("from 192.168.1.1 to 203.0.113.53"), "{text}");
        assert!(text.contains("not a well-known"), "{text}");

        // Switching to a public resolver is reported, without the note.
        let changes = compare(&mut state, &[wifi(&["1.1.1.1"], "192.168.1.1")]);
        assert_eq!(changes.len(), 1);
        assert!(changes[0].unusual.is_empty());
        assert!(changes[0].message().contains("1.1.1.1 (Cloudflare)"));
    }

    #[test]
    fn moving_to_another_network_is_quiet_unless_unusual() {
        let mut state = DnsState::new();
        compare(&mut state, &[wifi(&["192.168.1.1"], "192.168.1.1")]);
        // At a café: new router, its own DNS server.
        let mut cafe = wifi(&["10.0.0.1"], "10.0.0.1");
        cafe.subnets = vec![(ip("10.0.0.23"), 24)];
        assert!(compare(&mut state, &[cafe]).is_empty());
        // A different router handing out an odd public DNS server is noted.
        let odd = wifi(&["198.51.100.7"], "192.168.7.1");
        let changes = compare(&mut state, &[odd]);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].unusual, vec![ip("198.51.100.7")]);
    }

    #[test]
    fn disconnecting_and_order_are_not_changes() {
        let mut state = DnsState::new();
        compare(
            &mut state,
            &[wifi(&["192.168.1.1", "1.1.1.1"], "192.168.1.1")],
        );
        assert!(compare(&mut state, &[wifi(&[], "192.168.1.1")]).is_empty());
        assert!(
            compare(
                &mut state,
                &[wifi(&["1.1.1.1", "192.168.1.1"], "192.168.1.1")]
            )
            .is_empty()
        );
    }

    #[test]
    fn local_addresses() {
        assert!(is_local(ip("fec0:0:0:ffff::1"), &[]));
        assert!(is_local(ip("127.0.0.1"), &[]));
        assert!(is_local(ip("100.100.100.100"), &[(ip("100.100.1.5"), 16)]));
        assert!(!is_local(ip("203.0.113.5"), &[(ip("192.168.1.5"), 24)]));
        assert_eq!(public_resolver(ip("9.9.9.9")), Some("Quad9"));
    }
}
