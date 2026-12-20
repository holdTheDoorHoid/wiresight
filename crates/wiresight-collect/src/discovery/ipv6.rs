//! IPv6 on the local network: what kind each address is, which addresses
//! are short-lived privacy addresses, the all-nodes ping that makes devices
//! show up in Windows' neighbour table, and a hint when a device has a
//! public IPv6 address.
//!
//! IPv6 addresses are always tied to a device through its hardware address,
//! so one device with several (rotating) addresses stays one device.

use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::engine::LocalNetwork;
use super::net::{Mac, is_private_scope};
use super::passive::ListenConfig;
use super::store::{Device, Observation, Round, Source};

/// All devices on the link (link-scope multicast).
pub const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

/// The reach of an IPv6 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V6Scope {
    /// `fe80::/10`: only on this link. Every IPv6 device has one.
    LinkLocal,
    /// `fc00::/7`: private to this network, like 192.168.x.x.
    UniqueLocal,
    /// `2000::/3`: a public internet address.
    Global,
    Other,
}

impl V6Scope {
    pub fn of(ip: Ipv6Addr) -> Self {
        let first = ip.segments()[0];
        if first & 0xFFC0 == 0xFE80 {
            V6Scope::LinkLocal
        } else if first & 0xFE00 == 0xFC00 {
            V6Scope::UniqueLocal
        } else if first & 0xE000 == 0x2000 {
            V6Scope::Global
        } else {
            V6Scope::Other
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            V6Scope::LinkLocal => "link-local",
            V6Scope::UniqueLocal => "unique local (private)",
            V6Scope::Global => "global (public)",
            V6Scope::Other => "other",
        }
    }
}

/// The interface identifier (last 64 bits) built from `mac` (modified
/// EUI-64), as older devices and routers use for a fixed address.
fn eui64(mac: Mac) -> [u8; 8] {
    let m = mac.0;
    [m[0] ^ 0x02, m[1], m[2], 0xFF, 0xFE, m[3], m[4], m[5]]
}

fn prefix64(ip: Ipv6Addr) -> [u8; 8] {
    let o = ip.octets();
    [o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]]
}

/// A temporary (privacy) address: a global or unique-local address not
/// built from the hardware address, while the device also has an older
/// address in the same network. Phones and PCs make a new one every day or
/// so; they are shown, but they are the same device.
pub fn is_temporary(device: &Device, ip: Ipv6Addr) -> bool {
    if !matches!(V6Scope::of(ip), V6Scope::Global | V6Scope::UniqueLocal) {
        return false;
    }
    if device.mac.is_some_and(|m| ip.octets()[8..] == eui64(m)[..]) {
        return false;
    }
    let first = |a: Ipv6Addr| {
        device
            .ip_history
            .iter()
            .find(|h| h.ip == IpAddr::V6(a))
            .map_or(u64::MAX, |h| h.first)
    };
    let mine = first(ip);
    device.addresses().any(|other| match other {
        IpAddr::V6(o) if o != ip && prefix64(o) == prefix64(ip) => {
            let theirs = first(o);
            theirs < mine || (theirs == mine && o < ip)
        }
        _ => false,
    })
}

/// A short description of an address for the device details, such as
/// "global (public), temporary". `None` for IPv4.
pub fn describe(device: &Device, ip: IpAddr) -> Option<String> {
    let IpAddr::V6(v6) = ip else {
        return None;
    };
    let scope = V6Scope::of(v6);
    Some(if is_temporary(device, v6) {
        format!("{}, temporary (privacy)", scope.label())
    } else {
        scope.label().to_owned()
    })
}

/// A hint, not a test: the device has a public IPv6 address, so unlike its
/// IPv4 address behind the router it can be reached straight from the
/// internet unless the router's IPv6 firewall blocks incoming connections.
/// Nothing outside is contacted to check.
pub fn outside_hint(device: &Device) -> Option<String> {
    let global = device.addresses().find(|ip| match ip {
        IpAddr::V6(v6) => V6Scope::of(*v6) == V6Scope::Global,
        IpAddr::V4(_) => false,
    })?;
    let mut text = format!(
        "Has a public IPv6 address ({global}). With IPv6 there is no address sharing \
         behind the router, so the internet can reach it directly unless the router's \
         IPv6 firewall blocks incoming connections (most do by default)."
    );
    if !device.ports.is_empty() {
        let ports: Vec<String> = device.ports.keys().take(8).map(u16::to_string).collect();
        text.push_str(&format!(
            " It has open ports ({}); check that the router does not let them through.",
            ports.join(", ")
        ));
    }
    Some(text)
}

/// Fit a discovery round to the IPv6 settings: with IPv6 off, drop its
/// IPv6 sightings; with it on, add the public IPv6 addresses, from the
/// neighbour table `rows`, of devices seen in this round by a private
/// address, so they are linked to the device. Nothing is sent.
pub(super) fn prepare(
    round: &mut Round,
    rows: &[wiresight_win::Neighbor],
    included: &[LocalNetwork],
    config: &ListenConfig,
) {
    if !config.ipv6 {
        round.observations.retain(|o| o.ip.is_ipv4());
        return;
    }
    let interfaces: Vec<u32> = included
        .iter()
        .map(|n| n.ipv6_index)
        .filter(|&i| i != 0)
        .collect();
    let mut added = 0;
    for row in rows {
        let IpAddr::V6(v6) = row.ip else { continue };
        let Some(mac) = row.mac.map(Mac).filter(Mac::is_unicast) else {
            continue;
        };
        if added >= 1024
            || !interfaces.contains(&row.if_index)
            || is_private_scope(row.ip)
            || V6Scope::of(v6) != V6Scope::Global
            || matches!(
                row.state,
                wiresight_win::NeighborState::Unreachable
                    | wiresight_win::NeighborState::Incomplete
            )
        {
            continue;
        }
        // On a network this PC is attached to.
        if !included
            .iter()
            .flat_map(|n| n.subnets.iter())
            .any(|net| net.contains(row.ip))
        {
            continue;
        }
        // Only for devices seen by a private address, so a device is never
        // known by its public address alone.
        let known = round
            .observations
            .iter()
            .any(|o| o.mac == Some(mac) && is_private_scope(o.ip));
        if known {
            round.observations.push(Observation {
                ip: row.ip,
                mac: Some(mac),
                source: Source::Neighbors,
                rtt_ms: None,
                ttl: None,
                if_index: row.if_index,
            });
            added += 1;
        }
    }
}

/// Ping every device on each included link at once (`ff02::1`), so they
/// answer and fill Windows' neighbour table. One echo per interface; link
/// scope, so it never leaves the local network.
pub(super) fn ping_all_nodes(
    included: &[LocalNetwork],
    config: &ListenConfig,
    cancel: &AtomicBool,
) {
    if !config.ipv6 || !config.all_nodes_ping {
        return;
    }
    let interfaces: Vec<u32> = included
        .iter()
        .filter(|n| {
            n.addresses.iter().any(|(ip, _)| match ip {
                IpAddr::V6(v6) => V6Scope::of(*v6) == V6Scope::LinkLocal,
                IpAddr::V4(_) => false,
            })
        })
        .map(|n| n.ipv6_index)
        .filter(|&i| i != 0)
        .take(16)
        .collect();
    if interfaces.is_empty() || cancel.load(Ordering::Relaxed) {
        return;
    }
    let options = wiresight_win::PingOptions {
        timeout: Duration::from_millis(1000),
        ttl: Some(1),
        payload: 16,
    };
    std::thread::scope(|scope| {
        for &index in &interfaces {
            scope.spawn(move || wiresight_win::ping_v6_scoped(ALL_NODES, index, &options));
        }
    });
    // Answers after the first still arrive; give them a moment.
    std::thread::sleep(Duration::from_millis(400));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::store::AddressSeen;

    fn v6(s: &str) -> Ipv6Addr {
        s.parse().expect("ip")
    }

    #[test]
    fn scopes() {
        assert_eq!(V6Scope::of(v6("fe80::1")), V6Scope::LinkLocal);
        assert_eq!(V6Scope::of(v6("fd12:3456::1")), V6Scope::UniqueLocal);
        assert_eq!(V6Scope::of(v6("2a01:4f8::1")), V6Scope::Global);
        assert_eq!(V6Scope::of(v6("ff02::1")), V6Scope::Other);
        assert_eq!(V6Scope::of(Ipv6Addr::LOCALHOST), V6Scope::Other);
    }

    #[test]
    fn temporary_addresses_are_grouped_and_hinted() {
        let mac: Mac = "3c:07:54:00:00:01".parse().expect("mac");
        let stable = v6("2a01:db8:1:2::abcd");
        let temp = v6("2a01:db8:1:2:1111:2222:3333:4444");
        let eui = v6("2a01:db8:1:2:3e07:54ff:fe00:1");
        let seen = |ip: Ipv6Addr, first: u64| AddressSeen {
            ip: IpAddr::V6(ip),
            first,
            last: 500,
        };
        let device = Device {
            mac: Some(mac),
            ip: Some("192.168.1.20".parse().expect("ip")),
            other_ips: vec![
                IpAddr::V6(v6("fe80::1")),
                IpAddr::V6(stable),
                IpAddr::V6(temp),
                IpAddr::V6(eui),
            ],
            ip_history: vec![seen(stable, 100), seen(temp, 300), seen(eui, 400)],
            ..Default::default()
        };
        assert!(!is_temporary(&device, stable));
        assert!(is_temporary(&device, temp));
        // Built from the hardware address: a fixed address.
        assert!(!is_temporary(&device, eui));
        assert!(!is_temporary(&device, v6("fe80::1")));
        assert_eq!(
            describe(&device, IpAddr::V6(temp)).as_deref(),
            Some("global (public), temporary (privacy)")
        );
        assert_eq!(describe(&device, "10.0.0.1".parse().expect("ip")), None);
        assert!(outside_hint(&device).expect("hint").contains("public IPv6"));
        let local_only = Device {
            other_ips: vec![IpAddr::V6(v6("fe80::1"))],
            ..Default::default()
        };
        assert_eq!(outside_hint(&local_only), None);
    }

    #[test]
    fn ipv6_off_drops_ipv6_sightings() {
        let mut round = Round {
            observations: vec![
                Observation {
                    ip: "192.168.1.5".parse().expect("ip"),
                    mac: None,
                    source: Source::Passive,
                    rtt_ms: None,
                    ttl: None,
                    if_index: 0,
                },
                Observation {
                    ip: "fe80::5".parse().expect("ip"),
                    mac: None,
                    source: Source::Passive,
                    rtt_ms: None,
                    ttl: None,
                    if_index: 0,
                },
            ],
            ..Default::default()
        };
        let config = ListenConfig {
            ipv6: false,
            ..ListenConfig::default()
        };
        prepare(&mut round, &[], &[], &config);
        assert_eq!(round.observations.len(), 1);
    }
}
