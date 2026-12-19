//! Active host discovery on the local networks: ping each address, ask for
//! the hardware address of those that ignore ping (ARP), and as a last
//! resort try a few common TCP ports.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::net::Mac;
use super::pool::{JobProgress, Pacer, for_each};
use super::services::PROBE_PORTS;
use super::store::{Observation, Source};

/// One address to look at, with the local address and interface to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Target {
    pub ip: Ipv4Addr,
    pub local: Ipv4Addr,
    pub if_index: u32,
}

/// What the sweep may do.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SweepOptions {
    pub ping: bool,
    pub arp: bool,
    pub tcp: bool,
    pub workers: usize,
    pub rate: u32,
    pub timeout: Duration,
}

fn probe(
    target: Target,
    options: &SweepOptions,
    pacer: &Pacer,
    cancel: &AtomicBool,
) -> Option<Observation> {
    let ip = IpAddr::V4(target.ip);
    let seen = |source, mac: Option<Mac>, rtt: Option<Duration>, ttl| Observation {
        ip,
        mac,
        source,
        rtt_ms: rtt.map(|r| r.as_secs_f32() * 1000.0),
        ttl,
        if_index: target.if_index,
    };
    if options.ping {
        pacer.wait(cancel);
        let ping = wiresight_win::PingOptions {
            timeout: options.timeout,
            ..Default::default()
        };
        if let wiresight_win::PingOutcome::Reply { rtt, ttl, from } = wiresight_win::ping(ip, &ping)
            && from == ip
        {
            return Some(seen(Source::Ping, None, Some(rtt), ttl));
        }
    }
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    if options.arp {
        pacer.wait(cancel);
        if let Ok(mac) = wiresight_win::arp_request(target.ip, Some(target.local)) {
            let mac = Mac(mac);
            if mac.is_unicast() {
                return Some(seen(Source::Arp, Some(mac), None, None));
            }
        }
    }
    if options.tcp {
        for &port in PROBE_PORTS {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            pacer.wait(cancel);
            let addr = SocketAddr::new(ip, port);
            match TcpStream::connect_timeout(&addr, options.timeout) {
                Ok(_) => return Some(seen(Source::Tcp, None, None, None)),
                // A refusal also proves something is there.
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    return Some(seen(Source::Tcp, None, None, None));
                }
                Err(_) => {}
            }
        }
    }
    None
}

/// Look for devices at every target. Returns what answered.
pub(crate) fn sweep(
    targets: &[Target],
    options: &SweepOptions,
    cancel: &AtomicBool,
    progress: &JobProgress,
) -> Vec<Observation> {
    progress.phase(
        format!("Looking for devices at {} addresses", targets.len()),
        targets.len() as u64,
    );
    let pacer = Pacer::new(options.rate);
    let found: Mutex<Vec<Observation>> = Mutex::new(Vec::new());
    for_each(targets, options.workers, cancel, |&target| {
        if let Some(obs) = probe(target, options, &pacer, cancel) {
            found.lock().unwrap_or_else(|e| e.into_inner()).push(obs);
            progress.found.fetch_add(1, Ordering::Relaxed);
        }
        progress.step();
    });
    found.into_inner().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_loopback_by_ping() {
        // Loopback only; nothing leaves this PC.
        let target = Target {
            ip: Ipv4Addr::LOCALHOST,
            local: Ipv4Addr::LOCALHOST,
            if_index: 1,
        };
        let options = SweepOptions {
            ping: true,
            arp: false,
            tcp: false,
            workers: 4,
            rate: 100,
            timeout: Duration::from_millis(500),
        };
        let cancel = AtomicBool::new(false);
        let progress = JobProgress::new("test");
        let found = sweep(&[target], &options, &cancel, &progress);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].source, Source::Ping);
        assert!(found[0].rtt_ms.is_some());
        assert_eq!(progress.done.load(Ordering::Relaxed), 1);
    }
}
