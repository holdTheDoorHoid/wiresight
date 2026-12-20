//! Active host discovery on the local networks, in steps:
//!
//! 1. ping every address, many at once from one thread;
//! 2. read Windows' neighbour table: the pings made Windows ask every
//!    address for its hardware address (ARP), so devices that ignore ping
//!    but answered ARP are confirmed, and addresses where nobody answered
//!    are skipped by the next steps;
//! 3. ask the rest for their hardware address (ARP) directly;
//! 4. try a few common TCP ports on what is still silent, without blocking;
//! 5. a slower second look at the addresses that never answered, for
//!    phones and gadgets that sleep.
//!
//! Every packet goes through one rate limit, with a cap on probes in
//! flight, so small routers are not flooded.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::inflight::{self, Connects, Pings};
use super::net::Mac;
use super::pool::{JobProgress, Pacer, for_each};
use super::schedule::{Verdict, verdicts};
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
    /// Probes waiting for an answer at once.
    pub in_flight: usize,
    /// Packets per second, across every step.
    pub rate: u32,
    pub timeout: Duration,
    /// Read the neighbour table to confirm and skip addresses.
    pub neighbour_table: bool,
    /// The wait of the second look, when on.
    pub second_pass: Option<Duration>,
}

/// Longest wait for Windows to finish asking for hardware addresses.
const SETTLE: Duration = Duration::from_millis(3500);
/// Threads for blocking ARP requests.
const MAX_ARP_THREADS: usize = 64;

/// The neighbour table, read on demand.
pub(crate) type Table<'a> = &'a (dyn Fn() -> Vec<wiresight_win::Neighbor> + Sync);

/// Look for devices at every target, in the order given. Returns what
/// answered.
pub(crate) fn sweep(
    targets: &[Target],
    options: &SweepOptions,
    cancel: &AtomicBool,
    progress: &JobProgress,
) -> Vec<Observation> {
    let table = || wiresight_win::neighbor_table().unwrap_or_default();
    sweep_with(targets, options, cancel, progress, &table)
}

/// Step titles, numbered as "Step 2 of 4".
struct Steps<'a> {
    progress: &'a JobProgress,
    count: usize,
    at: usize,
}

impl Steps<'_> {
    fn next(&mut self, text: String, total: usize) {
        self.at += 1;
        let text = if self.count > 1 {
            format!("Step {} of {}: {text}", self.at.min(self.count), self.count)
        } else {
            text
        };
        self.progress.phase(text, total as u64);
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "es" }
}

pub(crate) fn sweep_with(
    targets: &[Target],
    options: &SweepOptions,
    cancel: &AtomicBool,
    progress: &JobProgress,
    table: Table<'_>,
) -> Vec<Observation> {
    let n = targets.len();
    let mut found: Vec<Option<Observation>> = vec![None; n];
    let mut absent = vec![false; n];
    let pacer = Pacer::new(options.rate);
    let confirm = options.neighbour_table && options.ping;
    let mut steps = Steps {
        progress,
        count: [
            options.ping,
            confirm,
            options.arp,
            options.tcp,
            options.second_pass.is_some() && (options.ping || options.arp),
        ]
        .iter()
        .filter(|&&on| on)
        .count(),
        at: 0,
    };
    if n == 0 {
        progress.phase("No addresses to look at", 0);
        return Vec::new();
    }
    let silent = |found: &[Option<Observation>], absent: &[bool], skip_absent: bool| {
        (0..n)
            .filter(|&i| found[i].is_none() && !(skip_absent && absent[i]))
            .collect::<Vec<usize>>()
    };

    if options.ping {
        steps.next(format!("Pinging {n} address{}", plural(n)), n);
        let all: Vec<usize> = (0..n).collect();
        ping_pass(
            targets,
            &all,
            options,
            options.timeout,
            &pacer,
            cancel,
            progress,
            &mut found,
        );
    }
    if confirm && !cancel.load(Ordering::Relaxed) {
        let left = silent(&found, &absent, false);
        steps.next("Checking what Windows found (neighbour table)".into(), 0);
        apply_verdicts(
            targets,
            &left,
            table,
            cancel,
            progress,
            &mut found,
            &mut absent,
        );
    }
    let skip_absent = options.neighbour_table;
    if options.arp && !cancel.load(Ordering::Relaxed) {
        let left = silent(&found, &absent, skip_absent);
        steps.next(
            format!(
                "Asking {} address{} for a hardware address (ARP)",
                left.len(),
                plural(left.len())
            ),
            left.len(),
        );
        arp_pass(
            targets, &left, options, &pacer, cancel, progress, &mut found,
        );
    }
    if options.tcp && !cancel.load(Ordering::Relaxed) {
        let left = silent(&found, &absent, skip_absent);
        steps.next(
            format!(
                "Trying common ports on {} address{}",
                left.len(),
                plural(left.len())
            ),
            left.len() * PROBE_PORTS.len(),
        );
        tcp_pass(
            targets, &left, options, &pacer, cancel, progress, &mut found,
        );
    }
    if let Some(wait) = options.second_pass
        && (options.ping || options.arp)
        && !cancel.load(Ordering::Relaxed)
    {
        let left = silent(&found, &absent, false);
        steps.next(
            format!(
                "Second look at {} quiet address{}",
                left.len(),
                plural(left.len())
            ),
            left.len(),
        );
        if options.ping {
            ping_pass(
                targets, &left, options, wait, &pacer, cancel, progress, &mut found,
            );
            if options.neighbour_table && !cancel.load(Ordering::Relaxed) {
                let still = silent(&found, &absent, false);
                apply_verdicts(
                    targets,
                    &still,
                    table,
                    cancel,
                    progress,
                    &mut found,
                    &mut absent,
                );
            }
        } else {
            arp_pass(
                targets, &left, options, &pacer, cancel, progress, &mut found,
            );
        }
    }
    found.into_iter().flatten().collect()
}

fn observation(
    target: &Target,
    source: Source,
    mac: Option<Mac>,
    rtt: Option<Duration>,
    ttl: Option<u8>,
) -> Observation {
    Observation {
        ip: IpAddr::V4(target.ip),
        mac,
        source,
        rtt_ms: rtt.map(|r| r.as_secs_f32() * 1000.0),
        ttl,
        if_index: target.if_index,
    }
}

fn mark(found: &mut [Option<Observation>], i: usize, obs: Observation, progress: &JobProgress) {
    if found[i].is_none() {
        found[i] = Some(obs);
        progress.found.fetch_add(1, Ordering::Relaxed);
    }
}

/// Ping `items` (indexes into `targets`) many at once.
#[allow(clippy::too_many_arguments)]
fn ping_pass(
    targets: &[Target],
    items: &[usize],
    options: &SweepOptions,
    timeout: Duration,
    pacer: &Pacer,
    cancel: &AtomicBool,
    progress: &JobProgress,
    found: &mut [Option<Observation>],
) {
    let ping_options = wiresight_win::PingOptions {
        timeout,
        ..Default::default()
    };
    let handle =
        |i: usize, outcome: wiresight_win::PingOutcome, found: &mut [Option<Observation>]| {
            let target = &targets[i];
            if let wiresight_win::PingOutcome::Reply { rtt, ttl, from } = outcome
                && from == IpAddr::V4(target.ip)
            {
                mark(
                    found,
                    i,
                    observation(target, Source::Ping, None, Some(rtt), ttl),
                    progress,
                );
            }
            progress.step();
        };
    match wiresight_win::PingBatch::new(options.in_flight, &ping_options) {
        Ok(batch) => {
            let mut pings = Pings {
                batch,
                target: |item: usize| {
                    let t = &targets[items[item]];
                    (t.ip, Some(t.local))
                },
                timeout,
            };
            inflight::run(
                &mut pings,
                items.len(),
                pacer,
                cancel,
                |_| false,
                |item, outcome| handle(items[item], outcome, found),
            );
        }
        Err(_) => {
            // No asynchronous pings: fall back to a few blocking ones.
            let results: Mutex<Vec<(usize, wiresight_win::PingOutcome)>> = Mutex::new(Vec::new());
            for_each(
                items,
                options.in_flight.min(MAX_ARP_THREADS),
                cancel,
                |&i| {
                    pacer.wait(cancel);
                    let outcome = wiresight_win::ping(IpAddr::V4(targets[i].ip), &ping_options);
                    results
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((i, outcome));
                },
            );
            for (i, outcome) in results.into_inner().unwrap_or_else(|e| e.into_inner()) {
                handle(i, outcome, found);
            }
        }
    }
}

/// Wait for Windows to finish asking for hardware addresses, then confirm
/// devices that answered and note addresses where nobody did.
fn apply_verdicts(
    targets: &[Target],
    items: &[usize],
    table: Table<'_>,
    cancel: &AtomicBool,
    progress: &JobProgress,
    found: &mut [Option<Observation>],
    absent: &mut [bool],
) {
    if items.is_empty() {
        return;
    }
    let wanted: Vec<Target> = items.iter().map(|&i| targets[i]).collect();
    let verdicts = settle(&wanted, table, cancel, SETTLE);
    for &i in items {
        match verdicts.get(&targets[i].ip) {
            Some(Verdict::Present(mac)) => {
                mark(
                    found,
                    i,
                    observation(&targets[i], Source::Arp, Some(*mac), None, None),
                    progress,
                );
            }
            Some(Verdict::Absent) => absent[i] = true,
            _ => {}
        }
    }
}

/// Read the table until no target is still being resolved, or `limit`.
fn settle(
    targets: &[Target],
    table: Table<'_>,
    cancel: &AtomicBool,
    limit: Duration,
) -> HashMap<Ipv4Addr, Verdict> {
    let start = Instant::now();
    loop {
        let verdicts = verdicts(&table(), targets);
        let resolving = verdicts.values().any(|v| *v == Verdict::Resolving);
        if !resolving || start.elapsed() >= limit || cancel.load(Ordering::Relaxed) {
            return verdicts;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Blocking ARP requests, a bounded number of threads at once: Windows
/// has no asynchronous form of `SendARP`. Mostly used for the few
/// addresses the neighbour table had no answer for.
fn arp_pass(
    targets: &[Target],
    items: &[usize],
    options: &SweepOptions,
    pacer: &Pacer,
    cancel: &AtomicBool,
    progress: &JobProgress,
    found: &mut [Option<Observation>],
) {
    let answers: Mutex<Vec<(usize, Mac)>> = Mutex::new(Vec::new());
    let threads = options.in_flight.clamp(1, MAX_ARP_THREADS);
    for_each(items, threads, cancel, |&i| {
        pacer.wait(cancel);
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let target = &targets[i];
        if let Ok(mac) = wiresight_win::arp_request(target.ip, Some(target.local)) {
            let mac = Mac(mac);
            if mac.is_unicast() {
                answers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((i, mac));
            }
        }
        progress.step();
    });
    for (i, mac) in answers.into_inner().unwrap_or_else(|e| e.into_inner()) {
        mark(
            found,
            i,
            observation(&targets[i], Source::Arp, Some(mac), None, None),
            progress,
        );
    }
}

/// Try [`PROBE_PORTS`] on `items`, port by port across all of them,
/// without blocking. A device that answers (or refuses) is found and its
/// remaining ports are skipped.
fn tcp_pass(
    targets: &[Target],
    items: &[usize],
    options: &SweepOptions,
    pacer: &Pacer,
    cancel: &AtomicBool,
    progress: &JobProgress,
    found: &mut [Option<Observation>],
) {
    let m = items.len();
    if m == 0 {
        return;
    }
    let mut connects = Connects {
        batch: wiresight_win::ConnectBatch::new(options.in_flight),
        target: |item: usize| {
            let host = &targets[items[item % m]];
            let port = PROBE_PORTS[item / m];
            (SocketAddr::new(IpAddr::V4(host.ip), port), options.timeout)
        },
    };
    // `skip` and `done` both need the results; keep them apart and merge.
    let hits: std::cell::RefCell<Vec<bool>> = std::cell::RefCell::new(vec![false; m]);
    inflight::run(
        &mut connects,
        m * PROBE_PORTS.len(),
        pacer,
        cancel,
        |item| {
            let skip = hits.borrow()[item % m];
            if skip {
                progress.step();
            }
            skip
        },
        |item, outcome| {
            if matches!(
                outcome,
                wiresight_win::ConnectOutcome::Open | wiresight_win::ConnectOutcome::Refused
            ) {
                // A refusal also proves something is there.
                hits.borrow_mut()[item % m] = true;
            }
            progress.step();
        },
    );
    for (k, hit) in hits.into_inner().into_iter().enumerate() {
        if hit {
            let i = items[k];
            mark(
                found,
                i,
                observation(&targets[i], Source::Tcp, None, None, None),
                progress,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiresight_win::{Neighbor, NeighborState};

    fn options() -> SweepOptions {
        SweepOptions {
            ping: true,
            arp: false,
            tcp: false,
            in_flight: 4,
            rate: 100,
            timeout: Duration::from_millis(500),
            neighbour_table: false,
            second_pass: None,
        }
    }

    #[test]
    fn finds_loopback_by_ping() {
        // Loopback only; nothing leaves this PC.
        let target = Target {
            ip: Ipv4Addr::LOCALHOST,
            local: Ipv4Addr::LOCALHOST,
            if_index: 1,
        };
        let cancel = AtomicBool::new(false);
        let progress = JobProgress::new("test");
        let found = sweep(&[target], &options(), &cancel, &progress);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].source, Source::Ping);
        assert!(found[0].rtt_ms.is_some());
        assert_eq!(progress.done.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn ping_answers_win_over_the_neighbour_table() {
        // Ping goes to loopback only; the table is made up.
        let a = Target {
            ip: Ipv4Addr::new(127, 0, 0, 1),
            local: Ipv4Addr::LOCALHOST,
            if_index: 1,
        };
        let table = || {
            vec![Neighbor {
                ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                mac: Some([0x02, 0, 0, 0, 0, 1]),
                if_index: 1,
                state: NeighborState::Reachable,
                is_router: false,
            }]
        };
        let cancel = AtomicBool::new(false);
        let progress = JobProgress::new("test");
        let opts = SweepOptions {
            neighbour_table: true,
            ..options()
        };
        let found = sweep_with(&[a], &opts, &cancel, &progress, &table);
        // Answered ping; the table is only used for silent addresses.
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].source, Source::Ping);
        assert!(
            progress
                .phase
                .lock()
                .expect("lock")
                .starts_with("Step 2 of 2")
        );
    }

    #[test]
    fn verdicts_fill_in_silent_targets() {
        let t = |last| Target {
            ip: Ipv4Addr::new(192, 0, 2, last),
            local: Ipv4Addr::new(192, 0, 2, 100),
            if_index: 5,
        };
        let targets = [t(1), t(2), t(3)];
        let reads = std::sync::atomic::AtomicUsize::new(0);
        // The first read still shows .2 being resolved; the second has
        // the answer.
        let table = || {
            let n = reads.fetch_add(1, Ordering::Relaxed);
            vec![
                Neighbor {
                    ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                    mac: Some([0x02, 0, 0, 0, 0, 1]),
                    if_index: 5,
                    state: NeighborState::Reachable,
                    is_router: false,
                },
                Neighbor {
                    ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                    mac: None,
                    if_index: 5,
                    state: if n == 0 {
                        NeighborState::Incomplete
                    } else {
                        NeighborState::Unreachable
                    },
                    is_router: false,
                },
            ]
        };
        let cancel = AtomicBool::new(false);
        let progress = JobProgress::new("test");
        let mut found = vec![None; 3];
        let mut absent = vec![false; 3];
        apply_verdicts(
            &targets,
            &[0, 1, 2],
            &table,
            &cancel,
            &progress,
            &mut found,
            &mut absent,
        );
        assert!(reads.load(Ordering::Relaxed) >= 2, "waited for the lookup");
        assert_eq!(found[0].as_ref().map(|o| o.source), Some(Source::Arp));
        assert!(found[0].as_ref().is_some_and(|o| o.mac.is_some()));
        assert!(found[1].is_none() && absent[1]);
        assert!(found[2].is_none() && !absent[2], "no row: no verdict");
        assert_eq!(progress.found.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn tcp_fallback_finds_a_listener_on_loopback() {
        // A refused or accepted connection on 127.0.0.1 proves a host.
        let target = Target {
            ip: Ipv4Addr::LOCALHOST,
            local: Ipv4Addr::LOCALHOST,
            if_index: 1,
        };
        let cancel = AtomicBool::new(false);
        let progress = JobProgress::new("test");
        let opts = SweepOptions {
            ping: false,
            tcp: true,
            timeout: Duration::from_secs(3),
            ..options()
        };
        let found = sweep(&[target], &opts, &cancel, &progress);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].source, Source::Tcp);
        // Once found, its other ports are skipped but still counted.
        assert_eq!(
            progress.done.load(Ordering::Relaxed),
            PROBE_PORTS.len() as u64
        );
    }

    #[test]
    fn steps_are_numbered() {
        let progress = JobProgress::new("test");
        let mut steps = Steps {
            progress: &progress,
            count: 3,
            at: 0,
        };
        steps.next("Pinging".into(), 10);
        assert_eq!(
            *progress.phase.lock().expect("lock"),
            "Step 1 of 3: Pinging"
        );
        assert_eq!(progress.total.load(Ordering::Relaxed), 10);
    }
}
