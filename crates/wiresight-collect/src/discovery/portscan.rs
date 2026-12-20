//! TCP connect scan: tries to open a connection to each port and closes it
//! at once. It needs no special rights and is the gentlest kind of scan,
//! but every attempt is still paced and bounded.

use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::banner::{PortDetail, WebOptions, grab};
use super::inflight::{self, Connects};
use super::pool::{JobProgress, Pacer, for_each};

/// How hard to push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tuning {
    /// Connection attempts in flight at once.
    pub workers: usize,
    /// Attempts per second, across all targets.
    pub rate: u32,
    /// Shortest and longest wait for an answer.
    pub min_timeout: Duration,
    pub max_timeout: Duration,
    /// Derive the wait from the measured round-trip time.
    pub adaptive: bool,
    /// Read what open ports say about themselves.
    pub banners: bool,
    /// What to ask web and TLS ports.
    pub web: WebOptions,
}

/// Result for one target.
#[derive(Debug, Clone, PartialEq)]
pub struct HostScan {
    pub ip: IpAddr,
    pub open: Vec<(u16, PortDetail)>,
    /// The wait used per attempt.
    pub timeout: Duration,
    pub rtt: Option<Duration>,
    /// False when cancelled before every port was tried.
    pub complete: bool,
}

/// The wait for one target: four round trips plus a margin, within the
/// limits, or the middle of the limits when the target ignores ping.
pub fn timeout_for(rtt: Option<Duration>, tuning: &Tuning) -> Duration {
    let (low, high) = (
        tuning.min_timeout,
        tuning.max_timeout.max(tuning.min_timeout),
    );
    match rtt {
        Some(rtt) if tuning.adaptive => (rtt * 4 + Duration::from_millis(100)).clamp(low, high),
        None if tuning.adaptive => (low + high) / 2,
        _ => low,
    }
}

fn measure_rtt(ip: IpAddr, limit: Duration) -> Option<Duration> {
    let options = wiresight_win::PingOptions {
        timeout: limit.clamp(Duration::from_millis(200), Duration::from_secs(2)),
        ..Default::default()
    };
    let mut worst: Option<Duration> = None;
    for _ in 0..3 {
        if let Some(rtt) = wiresight_win::ping(ip, &options).rtt() {
            worst = Some(worst.map_or(rtt, |w| w.max(rtt)));
        }
    }
    worst
}

/// Scan `ports` (sorted) on every target. Targets must already have passed
/// the scope check. Attempts alternate between targets so no single device
/// takes the whole burst.
pub(crate) fn scan(
    targets: &[IpAddr],
    ports: &[u16],
    tuning: &Tuning,
    cancel: &AtomicBool,
    progress: &JobProgress,
) -> Vec<HostScan> {
    if targets.is_empty() || ports.is_empty() {
        return Vec::new();
    }
    progress.phase("Measuring response times", targets.len() as u64);
    let rtts: Mutex<Vec<Option<Duration>>> = Mutex::new(vec![None; targets.len()]);
    if tuning.adaptive {
        let indexes: Vec<usize> = (0..targets.len()).collect();
        for_each(&indexes, 16, cancel, |&i| {
            let rtt = measure_rtt(targets[i], tuning.max_timeout);
            rtts.lock().unwrap_or_else(|e| e.into_inner())[i] = rtt;
            progress.step();
        });
    }
    let rtts = rtts.into_inner().unwrap_or_else(|e| e.into_inner());
    let timeouts: Vec<Duration> = rtts.iter().map(|r| timeout_for(*r, tuning)).collect();

    let total = targets.len() * ports.len();
    progress.phase(
        format!(
            "Trying {} port{} on {} device{}",
            ports.len(),
            if ports.len() == 1 { "" } else { "s" },
            targets.len(),
            if targets.len() == 1 { "" } else { "s" }
        ),
        total as u64,
    );
    // Many attempts in flight from this thread, none blocking.
    let pacer = Pacer::new(tuning.rate);
    let mut found: Vec<Vec<u16>> = vec![Vec::new(); targets.len()];
    let mut connects = Connects {
        batch: wiresight_win::ConnectBatch::new(tuning.workers),
        target: |i: usize| {
            let host = i % targets.len();
            (
                SocketAddr::new(targets[host], ports[i / targets.len()]),
                timeouts[host],
            )
        },
    };
    inflight::run(
        &mut connects,
        total,
        &pacer,
        cancel,
        |_| false,
        |i, outcome| {
            if outcome == wiresight_win::ConnectOutcome::Open {
                found[i % targets.len()].push(ports[i / targets.len()]);
                progress.found.fetch_add(1, Ordering::Relaxed);
            }
            progress.step();
        },
    );
    let complete = !cancel.load(Ordering::Relaxed);
    for ports in &mut found {
        ports.sort_unstable();
    }

    // Ask each open port what it is, a few at a time.
    let pairs: Vec<(usize, u16)> = found
        .iter()
        .enumerate()
        .flat_map(|(h, ports)| ports.iter().map(move |&p| (h, p)))
        .collect();
    let details: Mutex<Vec<(usize, u16, PortDetail)>> = Mutex::new(Vec::new());
    if tuning.banners && !pairs.is_empty() && complete {
        progress.phase("Asking open ports what they are", pairs.len() as u64);
        for_each(&pairs, 8, cancel, |&(h, port)| {
            let detail = grab(
                SocketAddr::new(targets[h], port),
                timeouts[h] * 2,
                &tuning.web,
            );
            details
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((h, port, detail));
            progress.step();
        });
    }
    let mut details = details.into_inner().unwrap_or_else(|e| e.into_inner());

    targets
        .iter()
        .enumerate()
        .map(|(h, &ip)| {
            let mut open: Vec<(u16, PortDetail)> = found[h]
                .iter()
                .map(|&port| {
                    let detail = details
                        .iter()
                        .position(|(dh, dp, _)| *dh == h && *dp == port)
                        .map(|i| details.swap_remove(i).2)
                        .unwrap_or_default();
                    (port, detail)
                })
                .collect();
            open.sort_by_key(|(p, _)| *p);
            HostScan {
                ip,
                open,
                timeout: timeouts[h],
                rtt: rtts[h],
                complete,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{Ipv4Addr, TcpListener};

    fn tuning() -> Tuning {
        Tuning {
            workers: 16,
            rate: 2000,
            min_timeout: Duration::from_millis(200),
            max_timeout: Duration::from_millis(800),
            adaptive: true,
            banners: true,
            web: WebOptions::default(),
        }
    }

    #[test]
    fn adaptive_timeouts() {
        let t = tuning();
        assert_eq!(
            timeout_for(Some(Duration::from_millis(1)), &t),
            Duration::from_millis(200)
        );
        assert_eq!(
            timeout_for(Some(Duration::from_millis(100)), &t),
            Duration::from_millis(500)
        );
        assert_eq!(
            timeout_for(Some(Duration::from_secs(1)), &t),
            Duration::from_millis(800)
        );
        assert_eq!(timeout_for(None, &t), Duration::from_millis(500));
        let fixed = Tuning {
            adaptive: false,
            ..t
        };
        assert_eq!(
            timeout_for(Some(Duration::from_secs(1)), &fixed),
            Duration::from_millis(200)
        );
    }

    #[test]
    fn scans_loopback() {
        // Only 127.0.0.1: a listener that greets, and a port with nothing.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let open = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(3).flatten() {
                let mut stream = stream;
                let _ = stream.write_all(b"SSH-2.0-LoopbackTest_1.0\r\n");
            }
        });
        let closed = {
            let spare = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
            spare.local_addr().expect("addr").port()
        };
        let mut ports = vec![open, closed];
        ports.sort_unstable();
        let cancel = AtomicBool::new(false);
        let progress = JobProgress::new("test");
        let result = scan(
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            &ports,
            &tuning(),
            &cancel,
            &progress,
        );
        assert_eq!(result.len(), 1);
        let host = &result[0];
        assert!(host.complete);
        assert_eq!(host.open.len(), 1, "{host:?}");
        assert_eq!(host.open[0].0, open);
        assert_eq!(
            host.open[0].1.product.as_deref(),
            Some("SSH: LoopbackTest 1.0")
        );
        assert_eq!(progress.found.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn cancelled_scan_is_incomplete() {
        let cancel = AtomicBool::new(true);
        let progress = JobProgress::new("test");
        let result = scan(
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            &[1, 2, 3],
            &Tuning {
                adaptive: false,
                ..tuning()
            },
            &cancel,
            &progress,
        );
        assert!(!result[0].complete);
        assert!(result[0].open.is_empty());
    }
}
