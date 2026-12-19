//! Ping series and route tracing over ICMP, through the Windows IP Helper
//! API (no administrator rights needed).
//!
//! A trace sends pings with increasing time-to-live, as `tracert` and
//! `mtr` do: the router where the TTL runs out answers "time exceeded",
//! which reveals each hop on the way.

use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use wiresight_win::{PingOptions, PingOutcome, ping};

use super::history::{Hop, HopRole, PathRecord};
use super::stats::Latency;

/// Inside a home or office network: private, link-local or loopback.
pub fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_loopback(),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback() || (first & 0xffc0) == 0xfe80 || (first & 0xfe00) == 0xfc00
        }
    }
}

/// Carrier-grade NAT space (100.64.0.0/10), used inside providers'
/// networks.
pub fn is_cgnat(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
}

/// An address, or a host name looked up through this PC's DNS server.
/// IPv4 is preferred.
pub fn resolve(host: &str) -> Option<IpAddr> {
    let host = host.trim();
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    let addrs: Vec<IpAddr> = (host, 0).to_socket_addrs().ok()?.map(|a| a.ip()).collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
}

/// Sleep for `duration` in short steps, returning early if cancelled.
pub(crate) fn nap(duration: Duration, cancel: &AtomicBool) {
    let until = Instant::now() + duration;
    while !cancel.load(Ordering::Relaxed) {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        std::thread::sleep(left.min(Duration::from_millis(100)));
    }
}

/// Ping `target` `count` times, `spacing` apart.
pub fn ping_series(
    target: IpAddr,
    count: u32,
    spacing: Duration,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Latency {
    let options = PingOptions {
        timeout,
        ..Default::default()
    };
    let mut samples = Vec::new();
    let mut sent = 0;
    for i in 0..count {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let started = Instant::now();
        sent += 1;
        if let PingOutcome::Reply { rtt, .. } = ping(target, &options) {
            samples.push(rtt.as_secs_f64() * 1000.0);
        }
        if i + 1 < count {
            nap(spacing.saturating_sub(started.elapsed()), cancel);
        }
    }
    Latency::from_samples(sent, &samples)
}

#[derive(Debug, Clone, Copy)]
pub struct TraceOptions {
    pub max_hops: u8,
    pub probes: u32,
    pub timeout: Duration,
}

/// What came back at one TTL.
#[derive(Debug, Clone, Default)]
struct HopProbe {
    /// Responders and how often each answered.
    from: Vec<(IpAddr, u32)>,
    samples: Vec<f64>,
    sent: usize,
    /// The target itself answered at this TTL.
    reached: bool,
}

fn probe_hop(target: IpAddr, ttl: u8, options: TraceOptions, cancel: &AtomicBool) -> HopProbe {
    let ping_options = PingOptions {
        timeout: options.timeout,
        ttl: Some(ttl),
        payload: 32,
    };
    let mut hop = HopProbe::default();
    for i in 0..options.probes {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        hop.sent += 1;
        let answer = match ping(target, &ping_options) {
            PingOutcome::TtlExpired { rtt, from } => Some((rtt, from)),
            PingOutcome::Reply { rtt, from, .. } => {
                hop.reached = true;
                Some((rtt, from))
            }
            _ => None,
        };
        if let Some((rtt, from)) = answer {
            hop.samples.push(rtt.as_secs_f64() * 1000.0);
            match hop.from.iter_mut().find(|(ip, _)| *ip == from) {
                Some(entry) => entry.1 += 1,
                None => hop.from.push((from, 1)),
            }
        }
        if i + 1 < options.probes {
            nap(Duration::from_millis(150), cancel);
        }
    }
    hop
}

/// Name each hop's part of the path. Hops up to the gateway, and private
/// hops right after it (a second home router), are local; the first hop
/// past them, and the private or carrier-NAT hops that follow, belong to
/// the provider; the rest is the wider internet.
fn assign_roles(addresses: &[Option<IpAddr>], gateway: Option<IpAddr>) -> Vec<HopRole> {
    let gateway_at = gateway.and_then(|g| addresses.iter().position(|a| *a == Some(g)));
    let mut roles = Vec::with_capacity(addresses.len());
    #[derive(PartialEq)]
    enum Stage {
        Home,
        Provider,
        Internet,
    }
    let mut stage = Stage::Home;
    for (i, address) in addresses.iter().enumerate() {
        let Some(ip) = *address else {
            roles.push(HopRole::Unknown);
            continue;
        };
        let home_like = match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                (o[0] == 192 && o[1] == 168) || (o[0] == 172 && (o[1] & 0xf0) == 16)
            }
            IpAddr::V6(_) => is_local(ip),
        } || ip.is_loopback();
        let role = match stage {
            Stage::Home if gateway_at.is_some_and(|g| i <= g) => HopRole::Local,
            Stage::Home if home_like || (gateway_at.is_none() && is_local(ip)) => HopRole::Local,
            Stage::Home => {
                stage = Stage::Provider;
                HopRole::Provider
            }
            Stage::Provider if is_local(ip) || is_cgnat(ip) => HopRole::Provider,
            Stage::Provider | Stage::Internet => {
                stage = Stage::Internet;
                HopRole::Internet
            }
        };
        roles.push(role);
    }
    roles
}

/// Trace the route to `target`, probing every hop at once.
pub fn trace(
    target: IpAddr,
    options: TraceOptions,
    gateway: Option<IpAddr>,
    cancel: &AtomicBool,
) -> PathRecord {
    let max_hops = options.max_hops.clamp(1, 30);
    let probes: Vec<HopProbe> = std::thread::scope(|scope| {
        let handles: Vec<_> = (1..=max_hops)
            .map(|ttl| scope.spawn(move || probe_hop(target, ttl, options, cancel)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    let reached_at = probes.iter().position(|p| p.reached);
    let mut probes = match reached_at {
        Some(i) => probes[..=i].to_vec(),
        None => {
            // Keep one silent hop after the last that answered, to show
            // where the trace stopped.
            let last = probes.iter().rposition(|p| !p.from.is_empty());
            let keep = last.map_or(1, |l| (l + 2).min(probes.len()));
            probes[..keep].to_vec()
        }
    };
    let addresses: Vec<Option<IpAddr>> = probes
        .iter_mut()
        .map(|p| {
            p.from.sort_by_key(|entry| std::cmp::Reverse(entry.1));
            p.from.first().map(|(ip, _)| *ip)
        })
        .collect();
    let roles = assign_roles(&addresses, gateway);
    let hops = probes
        .iter()
        .zip(&addresses)
        .zip(roles)
        .enumerate()
        .map(|(i, ((p, address), role))| Hop {
            ttl: (i + 1) as u8,
            address: address.map(|a| a.to_string()),
            role,
            latency: Latency::from_samples(p.sent, &p.samples),
        })
        .collect();
    PathRecord {
        target: target.to_string(),
        address: Some(target.to_string()),
        reached: reached_at.is_some(),
        hops,
    }
}

/// The provider's first router on a traced path.
pub fn first_provider_hop(path: &PathRecord) -> Option<IpAddr> {
    path.hops
        .iter()
        .find(|h| h.role == HopRole::Provider)
        .and_then(|h| h.address.as_deref()?.parse().ok())
}

/// A quick, light trace to find the provider's first router: one probe
/// per hop, up to eight hops, towards a well-known address.
pub fn find_provider_hop(gateway: Option<IpAddr>, cancel: &AtomicBool) -> Option<IpAddr> {
    let path = trace(
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        TraceOptions {
            max_hops: 8,
            probes: 2,
            timeout: Duration::from_millis(800),
        },
        gateway,
        cancel,
    );
    first_provider_hop(&path)
}

/// Plain-language reading of a traced path, mtr style: loss that starts
/// at a hop and carries on to the end is real; loss at one hop that later
/// hops do not show is that router ignoring pings, which is normal.
pub fn path_findings(path: &PathRecord) -> Vec<String> {
    let mut out = Vec::new();
    let hops = &path.hops;
    if hops.is_empty() {
        return out;
    }
    let last = hops.last().map(|h| h.latency);
    if !path.reached {
        out.push(format!(
            "The trace did not reach {} within {} hops. Some servers do not answer pings; if \
             web pages work, this is not a problem.",
            path.target,
            hops.len()
        ));
    }
    if let Some(end) = last.filter(|l| l.sent > 0 && path.reached) {
        let end_loss = end.loss();
        if end_loss >= 0.1 {
            // Where does the loss begin? The first hop whose loss is close
            // to the end's and stays at that level.
            let start = hops.iter().position(|h| {
                h.latency.ok() && h.latency.loss() >= end_loss * 0.7 && h.latency.sent > 0
            });
            match start.map(|i| &hops[i]) {
                Some(h) => out.push(format!(
                    "{:.0}% of probes to the destination were lost, starting at hop {} ({}). \
                     Loss that carries on to the end like this is real.",
                    end_loss * 100.0,
                    h.ttl,
                    role_phrase(h.role)
                )),
                None => out.push(format!(
                    "{:.0}% of probes to the destination were lost.",
                    end_loss * 100.0
                )),
            }
        } else {
            let lossy: Vec<u8> = hops[..hops.len() - 1]
                .iter()
                .filter(|h| h.latency.ok() && h.latency.loss() >= 0.2)
                .map(|h| h.ttl)
                .collect();
            if !lossy.is_empty() {
                out.push(format!(
                    "Hop{} {} dropped some probes, but the destination did not: those routers \
                     just give pings low priority. Nothing to worry about.",
                    if lossy.len() == 1 { "" } else { "s" },
                    lossy
                        .iter()
                        .map(u8::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
    }
    // The biggest rise in delay between answering hops.
    let answered: Vec<&Hop> = hops.iter().filter(|h| h.latency.ok()).collect();
    let jump = answered
        .windows(2)
        .map(|w| (w[1], w[1].latency.median - w[0].latency.median))
        .max_by(|a, b| a.1.total_cmp(&b.1));
    if let Some((hop, rise)) = jump
        && rise >= 30.0
    {
        out.push(format!(
            "The largest delay, +{rise:.0} ms, is added at hop {} ({}). {}",
            hop.ttl,
            role_phrase(hop.role),
            if hop.role == HopRole::Internet {
                "Long distances (such as crossing an ocean) add delay like this."
            } else {
                "A jump this early in the path is worth watching."
            }
        ));
    }
    if let Some(local) = hops
        .iter()
        .filter(|h| h.role == HopRole::Local && h.latency.ok())
        .map(|h| h.latency.median)
        .reduce(f32::max)
        && local >= 20.0
    {
        out.push(format!(
            "Your own network takes {local:.0} ms to answer, which is slow: Wi-Fi \
             interference or a busy router are the usual causes."
        ));
    }
    out
}

pub fn role_phrase(role: HopRole) -> &'static str {
    match role {
        HopRole::Local => "your home network",
        HopRole::Provider => "your internet provider",
        HopRole::Internet => "the wider internet",
        HopRole::Unknown => "a router that did not answer",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Option<IpAddr> {
        s.parse().ok()
    }

    #[test]
    fn classifies_addresses() {
        assert!(is_local("192.168.1.1".parse().expect("ip")));
        assert!(is_local("10.0.0.1".parse().expect("ip")));
        assert!(is_local("fe80::1".parse().expect("ip")));
        assert!(is_local("fd00::1".parse().expect("ip")));
        assert!(!is_local("1.1.1.1".parse().expect("ip")));
        assert!(is_cgnat("100.64.0.1".parse().expect("ip")));
        assert!(is_cgnat("100.127.255.1".parse().expect("ip")));
        assert!(!is_cgnat("100.128.0.1".parse().expect("ip")));
    }

    #[test]
    fn names_path_segments() {
        let path = [
            ip("192.168.1.1"),
            ip("192.168.0.1"),
            None,
            ip("100.70.0.1"),
            ip("10.20.0.1"),
            ip("84.116.1.1"),
            ip("1.1.1.1"),
        ];
        let roles = assign_roles(&path, ip("192.168.1.1"));
        assert_eq!(
            roles,
            vec![
                HopRole::Local,
                HopRole::Local,
                HopRole::Unknown,
                HopRole::Provider,
                HopRole::Provider,
                HopRole::Internet,
                HopRole::Internet
            ]
        );
        // A provider using 10.x right after the router.
        let roles = assign_roles(&[ip("192.168.1.1"), ip("10.0.0.1"), ip("8.8.8.8")], None);
        assert_eq!(
            roles,
            vec![HopRole::Local, HopRole::Local, HopRole::Provider]
        );
        let roles = assign_roles(
            &[ip("192.168.1.1"), ip("10.0.0.1"), ip("8.8.8.8")],
            ip("192.168.1.1"),
        );
        assert_eq!(
            roles,
            vec![HopRole::Local, HopRole::Provider, HopRole::Internet]
        );
    }

    fn hop(ttl: u8, role: HopRole, sent: usize, rtts: &[f64]) -> Hop {
        Hop {
            ttl,
            address: Some(format!("10.0.0.{ttl}")),
            role,
            latency: Latency::from_samples(sent, rtts),
        }
    }

    #[test]
    fn reads_paths_like_mtr() {
        // Hop 2 drops pings, the destination does not: harmless.
        let path = PathRecord {
            target: "1.1.1.1".into(),
            address: None,
            reached: true,
            hops: vec![
                hop(1, HopRole::Local, 5, &[1.0; 5]),
                hop(2, HopRole::Provider, 5, &[9.0, 9.0]),
                hop(3, HopRole::Internet, 5, &[12.0; 5]),
            ],
        };
        let text = path_findings(&path).join(" ");
        assert!(text.contains("Hop 2 dropped"), "{text}");
        // Loss from hop 2 onwards: real, at the provider. A big jump too.
        let path = PathRecord {
            hops: vec![
                hop(1, HopRole::Local, 10, &[1.0; 10]),
                hop(2, HopRole::Provider, 10, &[50.0; 7]),
                hop(3, HopRole::Internet, 10, &[52.0; 7]),
            ],
            ..path
        };
        let text = path_findings(&path).join(" ");
        assert!(
            text.contains("starting at hop 2 (your internet provider)"),
            "{text}"
        );
        assert!(text.contains("+49 ms"), "{text}");
    }

    #[test]
    fn pings_loopback() {
        let cancel = AtomicBool::new(false);
        let l = ping_series(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            3,
            Duration::from_millis(50),
            Duration::from_millis(500),
            &cancel,
        );
        assert_eq!((l.sent, l.received), (3, 3));
        assert!(l.median < 10.0);
        let path = trace(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            TraceOptions {
                max_hops: 3,
                probes: 1,
                timeout: Duration::from_millis(300),
            },
            None,
            &cancel,
        );
        assert!(path.reached);
        assert_eq!(path.hops.len(), 1);
        assert_eq!(resolve("127.0.0.1"), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(resolve(""), None);
    }
}
