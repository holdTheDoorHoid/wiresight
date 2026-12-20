//! Reverse name lookups sent straight to one address, each a single small
//! UDP question:
//!
//! - LLMNR (RFC 4795) to the device itself on UDP 5355, which Windows PCs
//!   answer with their name;
//! - mDNS (RFC 6762, section 5.5: a direct unicast question to port 5353)
//!   to the device itself, which Apple and Linux (Avahi) devices answer;
//! - DNS to the network's own DNS server (usually the router, which knows
//!   the names devices gave when they asked for an address).
//!
//! Every address asked passes [`check_target`]: devices and DNS servers
//! on the networks this PC is attached to, never the internet. Replies are
//! hostile input: only answers from the address asked, to the question
//! asked, are read, through the bounded parser in [`super::mdns`].

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::mdns::{RData, TYPE_PTR, build_query, parse_response, reverse_name};
use super::net::{IpNet, check_target};
use super::pool::Pacer;

pub const LLMNR_PORT: u16 = 5355;
pub const MDNS_PORT: u16 = 5353;
pub const DNS_PORT: u16 = 53;

/// Longest name kept.
const MAX_NAME: usize = 120;
/// Most hosts asked per lookup.
const MAX_HOSTS: usize = 1024;

/// Which protocol a lookup uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Llmnr,
    Mdns,
    /// The DNS server at this address.
    Dns(Ipv4Addr),
}

impl Via {
    /// Where the question about `host` goes.
    fn destination(self, host: Ipv4Addr) -> SocketAddr {
        match self {
            Via::Llmnr => SocketAddr::from((host, LLMNR_PORT)),
            Via::Mdns => SocketAddr::from((host, MDNS_PORT)),
            Via::Dns(server) => SocketAddr::from((server, DNS_PORT)),
        }
    }
}

/// A reverse (PTR) question about `ip`. The flags are all clear: for LLMNR
/// and mDNS that is a plain query, and for DNS it leaves "recursion
/// desired" off, so the server answers from what it knows itself (its
/// DHCP leases) instead of passing local addresses on to an internet
/// resolver.
pub fn build_reverse_query(id: u16, ip: Ipv4Addr) -> Vec<u8> {
    build_query(id, &[(&reverse_name(ip), TYPE_PTR)])
}

/// A host name made safe to keep: no control characters or trailing dot,
/// `.local` removed, at most [`MAX_NAME`] characters. Rejects empty names,
/// reverse names echoed back and bare addresses.
pub fn clean_name(raw: &str) -> Option<String> {
    let name: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME + 8)
        .collect();
    let name = name.trim().trim_end_matches('.');
    let name = name.strip_suffix(".local").unwrap_or(name);
    let lower = name.to_ascii_lowercase();
    if name.is_empty()
        || lower.ends_with(".in-addr.arpa")
        || lower.ends_with(".ip6.arpa")
        || name.parse::<IpAddr>().is_ok()
    {
        return None;
    }
    Some(name.chars().take(MAX_NAME).collect())
}

/// The name in an answer to the reverse question `id` about `ip`, if the
/// packet is that answer.
pub fn read_answer(packet: &[u8], id: u16, ip: Ipv4Addr) -> Option<String> {
    if packet.len() < 12 || u16::from_be_bytes([packet[0], packet[1]]) != id {
        return None;
    }
    let asked = reverse_name(ip);
    parse_response(packet)
        .ok()?
        .into_iter()
        .find_map(|record| match record.data {
            RData::Ptr(target) if record.name.eq_ignore_ascii_case(&asked) => clean_name(&target),
            _ => None,
        })
}

/// Ask for the name of each of `hosts` through `via`, paced by `pacer`,
/// then wait up to `listen` for the last answers. Hosts (and the DNS
/// server) outside `attached` are skipped.
pub(crate) fn reverse_lookup(
    hosts: &[Ipv4Addr],
    via: Via,
    attached: &[IpNet],
    pacer: &Pacer,
    listen: Duration,
    cancel: &AtomicBool,
) -> HashMap<Ipv4Addr, String> {
    let mut out = HashMap::new();
    if let Via::Dns(server) = via
        && check_target(IpAddr::V4(server), attached).is_err()
    {
        return out;
    }
    let hosts: Vec<Ipv4Addr> = hosts
        .iter()
        .copied()
        .filter(|h| check_target(IpAddr::V4(*h), attached).is_ok())
        .take(MAX_HOSTS)
        .collect();
    if hosts.is_empty() {
        return out;
    }
    let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
        return out;
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(20)));
    // Question ids start at a different point per protocol; at most
    // MAX_HOSTS ids, so they never repeat within one lookup.
    let base: u16 = match via {
        Via::Llmnr => 0x1000,
        Via::Mdns => 0x5000,
        Via::Dns(_) => 0x9000,
    };
    let mut buf = [0u8; 1500];
    let mut receive = |out: &mut HashMap<Ipv4Addr, String>| {
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let Some(packet) = buf.get(..n) else {
                continue;
            };
            if packet.len() < 2 {
                continue;
            }
            let id = u16::from_be_bytes([packet[0], packet[1]]);
            let Some(index) = id.checked_sub(base).map(usize::from) else {
                continue;
            };
            let Some(&host) = hosts.get(index) else {
                continue;
            };
            // Only the address asked may answer.
            if from != via.destination(host) || out.contains_key(&host) {
                continue;
            }
            if let Some(name) = read_answer(packet, id, host) {
                out.insert(host, name);
            }
        }
    };
    for (i, &host) in hosts.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return out;
        }
        pacer.wait(cancel);
        let id = base.wrapping_add(i as u16);
        let _ = socket.send_to(&build_reverse_query(id, host), via.destination(host));
        receive(&mut out);
    }
    let deadline = Instant::now() + listen;
    while Instant::now() < deadline && !cancel.load(Ordering::Relaxed) && out.len() < hosts.len() {
        receive(&mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An answer as a Windows PC sends it over LLMNR: the question, then a
    /// PTR record pointing (by compression) back at the question name.
    fn llmnr_answer(id: u16) -> Vec<u8> {
        let mut p = id.to_be_bytes().to_vec();
        // QR set; one question, one answer.
        p.extend_from_slice(&[0x80, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        p.extend_from_slice(b"\x0220\x011\x03168\x03192\x07in-addr\x04arpa\x00");
        p.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01]);
        p.extend_from_slice(&[0xC0, 0x0C]); // name: the question's
        p.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01, 0, 0, 0, 30]);
        let target = b"\x0aDESKTOP-42\x00";
        p.extend_from_slice(&(target.len() as u16).to_be_bytes());
        p.extend_from_slice(target);
        p
    }

    /// An mDNS answer to a direct unicast question, as macOS sends it.
    fn mdns_answer(id: u16) -> Vec<u8> {
        let mut p = id.to_be_bytes().to_vec();
        p.extend_from_slice(&[0x84, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        p.extend_from_slice(b"\x0220\x011\x03168\x03192\x07in-addr\x04arpa\x00");
        p.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01]);
        p.extend_from_slice(&[0xC0, 0x0C]);
        p.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01, 0, 0, 0x00, 0x0A]);
        let target = b"\x0dJanes-MacBook\x05local\x00";
        p.extend_from_slice(&(target.len() as u16).to_be_bytes());
        p.extend_from_slice(target);
        p
    }

    /// A router's DNS answer without the question repeated.
    fn dns_answer(id: u16, target: &[u8]) -> Vec<u8> {
        let mut p = id.to_be_bytes().to_vec();
        p.extend_from_slice(&[0x85, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        p.extend_from_slice(b"\x0220\x011\x03168\x03192\x07in-addr\x04arpa\x00");
        p.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01, 0, 0, 0, 0]);
        p.extend_from_slice(&(target.len() as u16).to_be_bytes());
        p.extend_from_slice(target);
        p
    }

    const HOST: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);

    #[test]
    fn builds_reverse_queries() {
        let q = build_reverse_query(0x1234, HOST);
        // Id, all flags clear (no recursion), one question.
        assert_eq!(&q[..6], &[0x12, 0x34, 0x00, 0x00, 0x00, 0x01]);
        assert_eq!(
            &q[12..],
            b"\x0220\x011\x03168\x03192\x07in-addr\x04arpa\x00\x00\x0c\x00\x01"
        );
    }

    #[test]
    fn reads_llmnr_mdns_and_dns_answers() {
        assert_eq!(
            read_answer(&llmnr_answer(0x1001), 0x1001, HOST).as_deref(),
            Some("DESKTOP-42")
        );
        assert_eq!(
            read_answer(&mdns_answer(0x5001), 0x5001, HOST).as_deref(),
            Some("Janes-MacBook")
        );
        assert_eq!(
            read_answer(&dns_answer(0x9001, b"\x05phone\x03lan\x00"), 0x9001, HOST).as_deref(),
            Some("phone.lan")
        );
        // The wrong id, or an answer about another address: ignored.
        assert_eq!(read_answer(&llmnr_answer(0x1001), 0x1002, HOST), None);
        assert_eq!(
            read_answer(
                &llmnr_answer(0x1001),
                0x1001,
                Ipv4Addr::new(192, 168, 1, 21)
            ),
            None
        );
        // Our own question is not an answer.
        assert_eq!(read_answer(&build_reverse_query(7, HOST), 7, HOST), None);
    }

    #[test]
    fn survives_hostile_answers() {
        let good = mdns_answer(0x5001);
        for cut in 0..good.len() {
            let _ = read_answer(&good[..cut], 0x5001, HOST);
        }
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0xA5;
            let _ = read_answer(&bad, 0x5001, HOST);
        }
        // Names that are no names.
        assert_eq!(
            read_answer(
                &dns_answer(0x9001, b"\x0220\x011\x03168\x03192\x07in-addr\x04arpa\x00"),
                0x9001,
                HOST
            ),
            None
        );
        assert_eq!(
            read_answer(&dns_answer(0x9001, b"\x0b192.168.1.9\x00"), 0x9001, HOST),
            None
        );
        // Control characters are removed and length is capped.
        assert_eq!(clean_name("bad\u{7}name.").as_deref(), Some("badname"));
        assert_eq!(
            clean_name(&"x".repeat(500)).map(|n| n.len()),
            Some(MAX_NAME)
        );
        assert_eq!(clean_name(" . "), None);
    }

    #[test]
    #[ignore = "asks this PC and its router for names; run by hand"]
    fn live_lookups_on_the_lan() {
        let cancel = AtomicBool::new(false);
        for adapter in wiresight_win::list_adapters().unwrap_or_default() {
            let Some((ip, prefix)) = adapter.addresses.iter().find_map(|a| match a.ip {
                IpAddr::V4(v4) if !v4.is_loopback() => Some((v4, a.prefix_len)),
                _ => None,
            }) else {
                continue;
            };
            let Some(net) = IpNet::new(IpAddr::V4(ip), prefix) else {
                continue;
            };
            let attached = [net];
            let mut hosts = vec![ip];
            hosts.extend(adapter.gateways.iter().filter_map(|g| match g {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            }));
            let pacer = Pacer::new(20);
            let listen = Duration::from_millis(1500);
            println!("{} {ip}/{prefix}", adapter.name);
            println!(
                "  LLMNR {:?}",
                reverse_lookup(&hosts, Via::Llmnr, &attached, &pacer, listen, &cancel)
            );
            println!(
                "  mDNS  {:?}",
                reverse_lookup(&hosts, Via::Mdns, &attached, &pacer, listen, &cancel)
            );
            for server in adapter.dns_servers.iter().filter_map(|s| match s {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            }) {
                println!(
                    "  DNS {server} {:?}",
                    reverse_lookup(&hosts, Via::Dns(server), &attached, &pacer, listen, &cancel)
                );
            }
        }
    }

    #[test]
    fn refuses_addresses_off_the_local_networks() {
        let attached = vec![IpNet::new("192.168.1.0".parse().expect("ip"), 24).expect("net")];
        let pacer = Pacer::new(1000);
        let cancel = AtomicBool::new(false);
        // A public DNS server, and hosts on another network: nothing sent.
        let out = reverse_lookup(
            &[HOST],
            Via::Dns(Ipv4Addr::new(8, 8, 8, 8)),
            &attached,
            &pacer,
            Duration::from_millis(10),
            &cancel,
        );
        assert!(out.is_empty());
        let out = reverse_lookup(
            &[Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(1, 1, 1, 1)],
            Via::Llmnr,
            &attached,
            &pacer,
            Duration::from_millis(10),
            &cancel,
        );
        assert!(out.is_empty());
    }
}
