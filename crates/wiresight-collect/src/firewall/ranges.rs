//! Sets of IP addresses kept as sorted, merged ranges: fast to search
//! (binary search), cheap to combine, and easy to turn into a small number
//! of firewall conditions.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Addresses that never belong on a block list: this PC, the local
/// network, multicast and reserved space. A list that names them is either
/// wrong or hostile, and blocking them would cut off the LAN. (IPv4-mapped
/// IPv6 addresses are looked up as IPv4, so they need no entry.)
pub const NEVER_LISTED: [&str; 15] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/127",
    "64:ff9b::/96",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
    "2001:db8::/32",
];

/// A set of IPv4 and IPv6 addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RangeSet {
    /// Inclusive, sorted, non-overlapping and non-adjacent.
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

fn normalize<T: Copy + Ord>(ranges: &mut Vec<(T, T)>, next: impl Fn(T) -> Option<T>) {
    ranges.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for &(first, last) in ranges.iter() {
        if let Some(prev) = out.last_mut() {
            // Overlapping, or touching (the previous range ends right
            // before this one starts).
            let touches = next(prev.1).is_none_or(|after| first <= after);
            if touches {
                if last > prev.1 {
                    prev.1 = last;
                }
                continue;
            }
        }
        out.push((first, last));
    }
    *ranges = out;
}

fn find<T: Copy + Ord>(ranges: &[(T, T)], x: T) -> bool {
    // First range whose end is at or after x.
    let i = ranges.partition_point(|&(_, last)| last < x);
    ranges.get(i).is_some_and(|&(first, _)| first <= x)
}

fn subtract<T: Copy + Ord>(
    ranges: &[(T, T)],
    remove: &[(T, T)],
    before: impl Fn(T) -> Option<T>,
    after: impl Fn(T) -> Option<T>,
) -> Vec<(T, T)> {
    let mut out = Vec::with_capacity(ranges.len());
    let mut j = 0;
    for &(mut first, last) in ranges {
        let mut alive = true;
        // Skip holes that end before this range.
        while j < remove.len() && remove[j].1 < first {
            j += 1;
        }
        let mut k = j;
        while alive && k < remove.len() && remove[k].0 <= last {
            let (hole_first, hole_last) = remove[k];
            if hole_first > first
                && let Some(end) = before(hole_first)
            {
                out.push((first, end));
            }
            match after(hole_last) {
                Some(next) if hole_last < last => first = next,
                _ => alive = false,
            }
            k += 1;
        }
        if alive {
            out.push((first, last));
        }
    }
    out
}

fn v4_cidr(addr: Ipv4Addr, prefix: u8) -> (u32, u32) {
    let prefix = u32::from(prefix.min(32));
    let host = if prefix == 32 { 0 } else { u32::MAX >> prefix };
    let first = u32::from(addr) & !host;
    (first, first | host)
}

fn v6_cidr(addr: Ipv6Addr, prefix: u8) -> (u128, u128) {
    let prefix = u32::from(prefix.min(128));
    let host = if prefix == 128 {
        0
    } else {
        u128::MAX >> prefix
    };
    let first = u128::from(addr) & !host;
    (first, first | host)
}

/// IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) are looked up as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

impl RangeSet {
    pub fn new() -> RangeSet {
        RangeSet::default()
    }

    /// The addresses that never belong on a block list.
    pub fn never_listed() -> RangeSet {
        let mut set = RangeSet::new();
        for text in NEVER_LISTED {
            if let Some((addr, prefix)) = text.split_once('/')
                && let (Ok(addr), Ok(prefix)) = (addr.parse::<IpAddr>(), prefix.parse::<u8>())
            {
                set.push_cidr(addr, prefix);
            }
        }
        set.normalize();
        set
    }

    /// Add a network in CIDR form. Call [`RangeSet::normalize`] after a
    /// batch of pushes.
    pub fn push_cidr(&mut self, addr: IpAddr, prefix: u8) {
        match addr {
            IpAddr::V4(a) => self.v4.push(v4_cidr(a, prefix)),
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                // Only a mapped /96 or narrower can be expressed in IPv4.
                Some(v4) if prefix >= 96 => self.v4.push(v4_cidr(v4, prefix - 96)),
                _ => self.v6.push(v6_cidr(a, prefix)),
            },
        }
    }

    /// Add every address from `first` to `last`. Mixed families are ignored.
    pub fn push_range(&mut self, first: IpAddr, last: IpAddr) {
        match (canonical(first), canonical(last)) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let (a, b) = (u32::from(a), u32::from(b));
                self.v4.push((a.min(b), a.max(b)));
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let (a, b) = (u128::from(a), u128::from(b));
                self.v6.push((a.min(b), a.max(b)));
            }
            _ => {}
        }
    }

    pub fn push_addr(&mut self, ip: IpAddr) {
        self.push_range(ip, ip);
    }

    /// Sort and merge overlapping and touching ranges.
    pub fn normalize(&mut self) {
        normalize(&mut self.v4, |x: u32| x.checked_add(1));
        normalize(&mut self.v6, |x: u128| x.checked_add(1));
    }

    /// Whether `ip` is in the set. The set must be normalized.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match canonical(ip) {
            IpAddr::V4(v4) => find(&self.v4, u32::from(v4)),
            IpAddr::V6(v6) => find(&self.v6, u128::from(v6)),
        }
    }

    /// Everything in `self` that is not in `other`. Both must be
    /// normalized; so is the result.
    pub fn without(&self, other: &RangeSet) -> RangeSet {
        RangeSet {
            v4: subtract(
                &self.v4,
                &other.v4,
                |x: u32| x.checked_sub(1),
                |x: u32| x.checked_add(1),
            ),
            v6: subtract(
                &self.v6,
                &other.v6,
                |x: u128| x.checked_sub(1),
                |x: u128| x.checked_add(1),
            ),
        }
    }

    /// Add everything in `other`, keeping the set normalized.
    pub fn extend(&mut self, other: &RangeSet) {
        self.v4.extend_from_slice(&other.v4);
        self.v6.extend_from_slice(&other.v6);
        self.normalize();
    }

    /// Number of ranges (not addresses).
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// How many IPv4 addresses the set holds.
    pub fn v4_addresses(&self) -> u64 {
        self.v4
            .iter()
            .map(|&(a, b)| u64::from(b - a) + 1)
            .sum::<u64>()
    }

    pub fn v4_ranges(&self) -> &[(u32, u32)] {
        &self.v4
    }

    pub fn v6_ranges(&self) -> &[(u128, u128)] {
        &self.v6
    }

    /// Keep at most `max` ranges in total, IPv4 first. Returns how many
    /// were dropped.
    pub fn truncate(&mut self, max: usize) -> usize {
        let before = self.len();
        self.v4.truncate(max);
        self.v6.truncate(max.saturating_sub(self.v4.len()));
        before - self.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }

    fn set(items: &[&str]) -> RangeSet {
        let mut set = RangeSet::new();
        for item in items {
            match item.split_once('/') {
                Some((a, p)) => set.push_cidr(ip(a), p.parse().unwrap_or(32)),
                None => match item.split_once('-') {
                    Some((a, b)) => set.push_range(ip(a), ip(b)),
                    None => set.push_addr(ip(item)),
                },
            }
        }
        set.normalize();
        set
    }

    #[test]
    fn merges_overlapping_and_adjacent_ranges() {
        let s = set(&[
            "10.0.0.5",
            "10.0.0.0/30",
            "10.0.0.4",
            "10.0.0.6-10.0.0.9",
            "10.0.1.0/24",
            "1.2.3.4",
        ]);
        // 10.0.0.0-10.0.0.9 merges; 10.0.1.0/24 does not touch it.
        assert_eq!(s.v4_ranges().len(), 3);
        assert_eq!(
            s.v4_ranges()[1],
            (
                u32::from(Ipv4Addr::new(10, 0, 0, 0)),
                u32::from(Ipv4Addr::new(10, 0, 0, 9))
            )
        );
        assert_eq!(s.v4_addresses(), 1 + 10 + 256);
        let full = set(&["0.0.0.0/1", "128.0.0.0/1"]);
        assert_eq!(full.v4_ranges(), &[(0, u32::MAX)]);
        let top = set(&["255.255.255.255", "255.255.255.254"]);
        assert_eq!(top.v4_ranges().len(), 1);
    }

    #[test]
    fn looks_up_addresses() {
        let s = set(&["1.10.16.0/20", "2001:db8:1::/48", "9.9.9.9"]);
        assert!(s.contains(ip("1.10.16.0")));
        assert!(s.contains(ip("1.10.31.255")));
        assert!(!s.contains(ip("1.10.32.0")));
        assert!(!s.contains(ip("1.10.15.255")));
        assert!(s.contains(ip("9.9.9.9")));
        assert!(s.contains(ip("::ffff:9.9.9.9")));
        assert!(!s.contains(ip("9.9.9.10")));
        assert!(s.contains(ip("2001:db8:1:ffff::1")));
        assert!(!s.contains(ip("2001:db8:2::1")));
        assert!(!RangeSet::new().contains(ip("1.1.1.1")));
    }

    #[test]
    fn subtracts_holes() {
        let s = set(&["10.0.0.0-10.0.0.255", "20.0.0.0/24", "2001:db8::/120"]);
        let holes = set(&[
            "10.0.0.10-10.0.0.19",
            "10.0.0.255",
            "20.0.0.0/24",
            "2001:db8::5",
        ]);
        let rest = s.without(&holes);
        assert!(rest.contains(ip("10.0.0.9")));
        assert!(!rest.contains(ip("10.0.0.10")));
        assert!(!rest.contains(ip("10.0.0.19")));
        assert!(rest.contains(ip("10.0.0.20")));
        assert!(!rest.contains(ip("10.0.0.255")));
        assert!(!rest.contains(ip("20.0.0.1")));
        assert!(rest.contains(ip("2001:db8::4")));
        assert!(!rest.contains(ip("2001:db8::5")));
        assert!(rest.contains(ip("2001:db8::6")));
        assert_eq!(rest.v4_ranges().len(), 2);
        // Edges of the address space do not overflow.
        let all = set(&["0.0.0.0/0"]);
        let edges = set(&["0.0.0.0", "255.255.255.255"]);
        assert_eq!(all.without(&edges).v4_ranges(), &[(1, u32::MAX - 1)]);
        assert!(all.without(&all).is_empty());
    }

    #[test]
    fn never_listed_covers_private_space() {
        let never = RangeSet::never_listed();
        for private in [
            "10.1.2.3",
            "192.168.1.1",
            "127.0.0.1",
            "fe80::1",
            "::1",
            "224.0.0.251",
        ] {
            assert!(never.contains(ip(private)), "{private}");
        }
        assert!(!never.contains(ip("8.8.8.8")));
        assert!(!never.contains(ip("2606:4700::1111")));
    }

    #[test]
    fn truncates_to_a_cap() {
        let mut s = set(&["1.0.0.1", "1.0.0.3", "1.0.0.5", "2001:db8::1"]);
        assert_eq!(s.truncate(2), 2);
        assert_eq!(s.len(), 2);
        assert!(s.v6_ranges().is_empty());
    }
}
