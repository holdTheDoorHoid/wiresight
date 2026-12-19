//! Addresses, subnets, hardware addresses, and the rule that decides which
//! addresses may be probed at all.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An IPv4 or IPv6 network: a network address and a prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    }
}

impl IpNet {
    /// The network containing `addr` with this prefix length. `None` when
    /// the prefix is too long for the address family.
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Self> {
        let addr = match addr {
            IpAddr::V4(v4) if prefix <= 32 => {
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask_v4(prefix)))
            }
            IpAddr::V6(v6) if prefix <= 128 => {
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask_v6(prefix)))
            }
            _ => return None,
        };
        Some(IpNet { addr, prefix })
    }

    pub fn network(&self) -> IpAddr {
        self.addr
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn is_ipv4(&self) -> bool {
        self.addr.is_ipv4()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                u32::from(ip) & mask_v4(self.prefix) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                u128::from(ip) & mask_v6(self.prefix) == u128::from(net)
            }
            (IpAddr::V4(_), IpAddr::V6(v6)) => v6
                .to_ipv4_mapped()
                .is_some_and(|v4| self.contains(IpAddr::V4(v4))),
            _ => false,
        }
    }

    /// The broadcast address of an IPv4 network.
    pub fn broadcast(&self) -> Option<Ipv4Addr> {
        match self.addr {
            IpAddr::V4(net) => Some(Ipv4Addr::from(u32::from(net) | !mask_v4(self.prefix))),
            IpAddr::V6(_) => None,
        }
    }

    /// Addresses in the network, saturating at `u64::MAX`.
    pub fn size(&self) -> u64 {
        let bits = match self.addr {
            IpAddr::V4(_) => 32 - u32::from(self.prefix),
            IpAddr::V6(_) => 128 - u32::from(self.prefix),
        };
        if bits >= 64 { u64::MAX } else { 1 << bits }
    }

    /// Usable host addresses of an IPv4 network, leaving out the network
    /// and broadcast addresses (except in /31 and /32), in order. Empty for
    /// IPv6, where sweeping is not practical.
    pub fn hosts(&self) -> impl Iterator<Item = Ipv4Addr> + use<> {
        let (first, last) = match self.addr {
            IpAddr::V4(net) => {
                let start = u32::from(net);
                let end = start | !mask_v4(self.prefix);
                if self.prefix >= 31 {
                    (u64::from(start), u64::from(end))
                } else {
                    (u64::from(start) + 1, u64::from(end).saturating_sub(1))
                }
            }
            IpAddr::V6(_) => (1, 0),
        };
        (first..=last).map(|n| Ipv4Addr::from(n as u32))
    }

    /// The smaller network of `prefix` bits around `ip`, when this network
    /// is bigger than that; otherwise this network.
    pub fn narrowed(&self, ip: IpAddr, prefix: u8) -> IpNet {
        if self.prefix >= prefix || !self.contains(ip) {
            *self
        } else {
            IpNet::new(ip, prefix).unwrap_or(*self)
        }
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl FromStr for IpNet {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = addr
            .trim()
            .parse()
            .map_err(|_| format!("\"{s}\" is not an address"))?;
        let prefix = match prefix {
            Some(p) => p
                .trim()
                .parse::<u8>()
                .map_err(|_| format!("\"{s}\" has a bad prefix length"))?,
            None if addr.is_ipv4() => 32,
            None => 128,
        };
        IpNet::new(addr, prefix).ok_or_else(|| format!("\"{s}\" has a bad prefix length"))
    }
}

impl Serialize for IpNet {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for IpNet {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// A 6-byte hardware (MAC) address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    /// The first three bytes, which name the manufacturer for globally
    /// unique addresses.
    pub fn oui(&self) -> [u8; 3] {
        [self.0[0], self.0[1], self.0[2]]
    }

    /// Set by the device itself rather than its manufacturer. Phones,
    /// tablets and Windows use such addresses for privacy ("private",
    /// "random" or "randomised" addresses), so the manufacturer cannot be
    /// known from it.
    pub fn is_locally_administered(&self) -> bool {
        self.0[0] & 0x02 != 0
    }

    pub fn is_multicast(&self) -> bool {
        self.0[0] & 0x01 != 0
    }

    /// An address that can belong to one device: not all zeros, not
    /// broadcast or multicast.
    pub fn is_unicast(&self) -> bool {
        !self.is_multicast() && self.0.iter().any(|&b| b != 0)
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl FromStr for Mac {
    type Err = String;
    /// Accepts `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff` and `aabbccddeeff`.
    fn from_str(s: &str) -> Result<Self, String> {
        let hex: String = s
            .trim()
            .chars()
            .filter(|c| !matches!(c, ':' | '-' | '.'))
            .collect();
        if hex.len() != 12 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("\"{s}\" is not a hardware address"));
        }
        let mut out = [0u8; 6];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|_| format!("\"{s}\" is not a hardware address"))?;
        }
        Ok(Mac(out))
    }
}

impl Serialize for Mac {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Mac {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Private and local address ranges that may be probed: RFC 1918,
/// link-local 169.254.0.0/16, carrier-grade NAT 100.64.0.0/10, IPv6
/// link-local fe80::/10 and unique-local fc00::/7, and loopback.
pub fn is_private_scope(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 169 && b == 254)
                || (a == 100 && (b & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_scope(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            v6.is_loopback() || (first & 0xFFC0) == 0xFE80 || (first & 0xFE00) == 0xFC00
        }
    }
}

/// Why an address may not be probed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeError {
    /// An internet address. Wiresight only checks devices on your own
    /// network.
    Public(IpAddr),
    /// A private address, but not on a network this PC is attached to.
    NotAttached(IpAddr),
    /// Broadcast, multicast or unspecified: not one device.
    NotADevice(IpAddr),
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScopeError::Public(ip) => write!(
                f,
                "{ip} is an internet address. Wiresight only scans devices on your own \
                 local network, never addresses on the internet."
            ),
            ScopeError::NotAttached(ip) => write!(
                f,
                "{ip} is a private address, but not on a network this PC is connected to, \
                 so Wiresight will not scan it."
            ),
            ScopeError::NotADevice(ip) => write!(
                f,
                "{ip} is a broadcast, multicast or empty address, not a single device."
            ),
        }
    }
}

/// Decide whether `ip` may be probed: it must be a private or local
/// address on one of the `attached` networks, or loopback.
pub fn check_target(ip: IpAddr, attached: &[IpNet]) -> Result<(), ScopeError> {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    if ip.is_loopback() {
        return Ok(());
    }
    if ip.is_unspecified() || ip.is_multicast() || ip == IpAddr::V4(Ipv4Addr::BROADCAST) {
        return Err(ScopeError::NotADevice(ip));
    }
    if !is_private_scope(ip) {
        return Err(ScopeError::Public(ip));
    }
    let mut on_link = false;
    for net in attached {
        if net.contains(ip) {
            if net.is_ipv4() && net.prefix() < 31 {
                if net.broadcast()
                    == Some(match ip {
                        IpAddr::V4(v4) => v4,
                        IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
                    })
                {
                    return Err(ScopeError::NotADevice(ip));
                }
                if net.network() == ip {
                    return Err(ScopeError::NotADevice(ip));
                }
            }
            on_link = true;
        }
    }
    if on_link {
        Ok(())
    } else {
        Err(ScopeError::NotAttached(ip))
    }
}

/// Parse a list of targets: single addresses, networks (`192.168.1.0/24`)
/// and ranges (`192.168.1.10-40` or `192.168.1.10-192.168.1.40`),
/// separated by commas, spaces or new lines. Every address must pass
/// [`check_target`]; at most `limit` addresses.
pub fn parse_targets(text: &str, attached: &[IpNet], limit: usize) -> Result<Vec<IpAddr>, String> {
    let mut out: Vec<IpAddr> = Vec::new();
    let push = |out: &mut Vec<IpAddr>, ip: IpAddr| -> Result<(), String> {
        check_target(ip, attached).map_err(|e| e.to_string())?;
        if !out.contains(&ip) {
            if out.len() >= limit {
                return Err(format!("That is more than {limit} addresses."));
            }
            out.push(ip);
        }
        Ok(())
    };
    for item in text
        .split(|c: char| c == ',' || c.is_whitespace() || c == ';')
        .filter(|s| !s.is_empty())
    {
        if item.contains('/') {
            let net: IpNet = item.parse()?;
            if !net.is_ipv4() {
                if net.prefix() == 128 {
                    push(&mut out, net.network())?;
                    continue;
                }
                return Err(format!(
                    "\"{item}\": IPv6 networks are too big to scan; give single addresses."
                ));
            }
            if net.size() > limit as u64 + 2 {
                return Err(format!("\"{item}\" is more than {limit} addresses."));
            }
            for host in net.hosts() {
                push(&mut out, IpAddr::V4(host))?;
            }
        } else if let Some((start, end)) = item.split_once('-') {
            let start: Ipv4Addr = start
                .trim()
                .parse()
                .map_err(|_| format!("\"{item}\" is not a range"))?;
            let end: Ipv4Addr = match end.trim().parse::<u8>() {
                Ok(last) => {
                    let [a, b, c, _] = start.octets();
                    Ipv4Addr::new(a, b, c, last)
                }
                Err(_) => end
                    .trim()
                    .parse()
                    .map_err(|_| format!("\"{item}\" is not a range"))?,
            };
            let (first, last) = (u32::from(start), u32::from(end));
            if last < first {
                return Err(format!("\"{item}\" ends before it starts"));
            }
            if u64::from(last - first) >= limit as u64 {
                return Err(format!("\"{item}\" is more than {limit} addresses."));
            }
            for n in first..=last {
                push(&mut out, IpAddr::V4(Ipv4Addr::from(n)))?;
            }
        } else {
            let ip: IpAddr = item
                .parse()
                .map_err(|_| format!("\"{item}\" is not an address"))?;
            push(&mut out, ip)?;
        }
    }
    if out.is_empty() {
        return Err("Enter at least one address.".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("address")
    }

    #[test]
    fn subnet_math() {
        let net: IpNet = "192.168.1.77/24".parse().expect("net");
        assert_eq!(net.to_string(), "192.168.1.0/24");
        assert!(net.contains(ip("192.168.1.200")));
        assert!(!net.contains(ip("192.168.2.1")));
        assert!(net.contains(ip("::ffff:192.168.1.5")));
        assert_eq!(net.broadcast(), Some(Ipv4Addr::new(192, 168, 1, 255)));
        assert_eq!(net.size(), 256);
        let hosts: Vec<_> = net.hosts().collect();
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts[0], Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(hosts[253], Ipv4Addr::new(192, 168, 1, 254));

        let p2p: IpNet = "10.0.0.0/31".parse().expect("net");
        assert_eq!(p2p.hosts().count(), 2);
        let single: IpNet = "10.0.0.9/32".parse().expect("net");
        assert_eq!(
            single.hosts().collect::<Vec<_>>(),
            [Ipv4Addr::new(10, 0, 0, 9)]
        );
        let all: IpNet = "0.0.0.0/0".parse().expect("net");
        assert_eq!(all.size(), 1 << 32);

        let big: IpNet = "10.0.0.0/16".parse().expect("net");
        assert_eq!(big.narrowed(ip("10.0.7.9"), 24).to_string(), "10.0.7.0/24");
        assert_eq!(net.narrowed(ip("192.168.1.9"), 22), net);

        let v6: IpNet = "fe80::1234/64".parse().expect("net");
        assert_eq!(v6.to_string(), "fe80::/64");
        assert!(v6.contains(ip("fe80::1")));
        assert_eq!(v6.hosts().count(), 0);
        assert!(IpNet::new(ip("10.0.0.1"), 33).is_none());
        assert!("10.0.0.1/x".parse::<IpNet>().is_err());
    }

    #[test]
    fn macs() {
        let mac: Mac = "AA-bb-cc-01-02-03".parse().expect("mac");
        assert_eq!(mac.to_string(), "aa:bb:cc:01:02:03");
        assert!(mac.is_locally_administered());
        let real: Mac = "3c:07:54:00:00:01".parse().expect("mac");
        assert!(!real.is_locally_administered());
        assert!(real.is_unicast());
        assert!(
            !"ff:ff:ff:ff:ff:ff"
                .parse::<Mac>()
                .expect("mac")
                .is_unicast()
        );
        assert!(
            !"01:00:5e:00:00:fb"
                .parse::<Mac>()
                .expect("mac")
                .is_unicast()
        );
        assert!("zz:00".parse::<Mac>().is_err());
        let json = serde_json::to_string(&mac).expect("json");
        assert_eq!(json, "\"aa:bb:cc:01:02:03\"");
        assert_eq!(serde_json::from_str::<Mac>(&json).expect("back"), mac);
    }

    #[test]
    fn scope_rules() {
        for private in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.10",
            "169.254.3.4",
            "100.64.0.1",
            "100.127.255.1",
            "127.0.0.1",
            "fe80::1",
            "fd12:3456::1",
            "::1",
        ] {
            assert!(is_private_scope(ip(private)), "{private}");
        }
        for public in [
            "8.8.8.8",
            "172.32.0.1",
            "100.128.0.1",
            "192.169.0.1",
            "2001:4860::8888",
            "11.0.0.1",
        ] {
            assert!(!is_private_scope(ip(public)), "{public}");
        }

        let attached: Vec<IpNet> = vec!["192.168.1.0/24".parse().expect("net")];
        assert_eq!(check_target(ip("127.0.0.1"), &[]), Ok(()));
        assert_eq!(check_target(ip("::1"), &[]), Ok(()));
        assert_eq!(check_target(ip("192.168.1.20"), &attached), Ok(()));
        assert_eq!(
            check_target(ip("8.8.8.8"), &attached),
            Err(ScopeError::Public(ip("8.8.8.8")))
        );
        assert_eq!(
            check_target(ip("10.0.0.5"), &attached),
            Err(ScopeError::NotAttached(ip("10.0.0.5")))
        );
        assert!(matches!(
            check_target(ip("192.168.1.255"), &attached),
            Err(ScopeError::NotADevice(_))
        ));
        assert!(matches!(
            check_target(ip("224.0.0.251"), &attached),
            Err(ScopeError::NotADevice(_))
        ));
        assert!(check_target(ip("::ffff:8.8.8.8"), &attached).is_err());
        assert!(
            check_target(ip("8.8.8.8"), &attached)
                .expect_err("refused")
                .to_string()
                .contains("internet")
        );
    }

    #[test]
    fn target_lists() {
        let attached: Vec<IpNet> = vec!["192.168.1.0/24".parse().expect("net")];
        let list = parse_targets("192.168.1.5, 192.168.1.10-12\n127.0.0.1", &attached, 100)
            .expect("targets");
        assert_eq!(list.len(), 5);
        let net = parse_targets("192.168.1.0/30", &attached, 100).expect("targets");
        assert_eq!(net, [ip("192.168.1.1"), ip("192.168.1.2")]);
        assert!(parse_targets("192.168.1.0/24", &attached, 100).is_err());
        assert!(parse_targets("8.8.8.8", &attached, 100).is_err());
        assert!(parse_targets("192.168.1.9-3", &attached, 100).is_err());
        assert!(parse_targets("", &attached, 100).is_err());
        assert!(parse_targets("192.168.1.1-192.168.1.4", &attached, 100).is_ok());
    }
}
