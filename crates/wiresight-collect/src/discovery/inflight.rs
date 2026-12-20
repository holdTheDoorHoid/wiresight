//! Drives many probes in flight from one thread: start probes while there
//! is room and the rate allows, collect answers as they come. Used for
//! asynchronous pings and non-blocking TCP connects.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::pool::Pacer;

/// Longest single wait for answers; also how often cancel is checked.
const TICK: Duration = Duration::from_millis(25);

/// Probes that can be started without blocking and collected later.
pub(crate) trait Probes {
    type Outcome;
    /// Room for more probes now.
    fn free(&self) -> usize;
    /// Start probe `item`. `Some` when its outcome is known at once.
    fn start(&mut self, item: usize) -> Option<Self::Outcome>;
    /// Wait up to `wait` and return finished probes by item.
    fn poll(&mut self, wait: Duration) -> Vec<(usize, Self::Outcome)>;
}

/// Run items `0..count` through `probes`, at most `pacer`'s rate, with at
/// most the probes' own room in flight. `skip` is asked just before an
/// item starts and can drop it (for example a port of a device already
/// found); `done` gets every outcome. Stops starting new probes when
/// `cancel` is set, then collects those still in flight.
pub(crate) fn run<P: Probes>(
    probes: &mut P,
    count: usize,
    pacer: &Pacer,
    cancel: &AtomicBool,
    mut skip: impl FnMut(usize) -> bool,
    mut done: impl FnMut(usize, P::Outcome),
) {
    let mut next = 0;
    let mut outstanding = 0usize;
    loop {
        let cancelled = cancel.load(Ordering::Relaxed);
        let mut wait = TICK;
        while !cancelled && next < count && probes.free() > 0 {
            if skip(next) {
                next += 1;
                continue;
            }
            match pacer.try_take() {
                Ok(()) => {
                    let item = next;
                    next += 1;
                    match probes.start(item) {
                        Some(outcome) => done(item, outcome),
                        None => outstanding += 1,
                    }
                }
                Err(until) => {
                    wait = wait.min(until.max(Duration::from_millis(1)));
                    break;
                }
            }
        }
        if outstanding == 0 && (cancelled || next >= count) {
            return;
        }
        if outstanding == 0 {
            // Only waiting for the rate.
            std::thread::sleep(wait);
            continue;
        }
        for (item, outcome) in probes.poll(wait) {
            outstanding = outstanding.saturating_sub(1);
            done(item, outcome);
        }
    }
}

/// Asynchronous IPv4 pings. `target(item)` gives the address and the
/// local address to send from.
pub(crate) struct Pings<F> {
    pub batch: wiresight_win::PingBatch,
    pub target: F,
    pub timeout: Duration,
}

impl<F> Probes for Pings<F>
where
    F: Fn(usize) -> (std::net::Ipv4Addr, Option<std::net::Ipv4Addr>),
{
    type Outcome = wiresight_win::PingOutcome;
    fn free(&self) -> usize {
        self.batch.free()
    }
    fn start(&mut self, item: usize) -> Option<Self::Outcome> {
        let (ip, source) = (self.target)(item);
        self.batch.send(item as u64, ip, source, self.timeout)
    }
    fn poll(&mut self, wait: Duration) -> Vec<(usize, Self::Outcome)> {
        self.batch
            .poll(wait)
            .into_iter()
            .map(|(tag, outcome)| (tag as usize, outcome))
            .collect()
    }
}

/// Non-blocking TCP connects. `target(item)` gives the address and the
/// wait for it.
pub(crate) struct Connects<F> {
    pub batch: wiresight_win::ConnectBatch,
    pub target: F,
}

impl<F> Probes for Connects<F>
where
    F: Fn(usize) -> (std::net::SocketAddr, Duration),
{
    type Outcome = wiresight_win::ConnectOutcome;
    fn free(&self) -> usize {
        self.batch.free()
    }
    fn start(&mut self, item: usize) -> Option<Self::Outcome> {
        let (addr, timeout) = (self.target)(item);
        self.batch.start(item as u64, addr, timeout)
    }
    fn poll(&mut self, wait: Duration) -> Vec<(usize, Self::Outcome)> {
        self.batch
            .poll(wait)
            .into_iter()
            .map(|(tag, outcome)| (tag as usize, outcome))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    /// Answers each probe after a fixed delay, and records how many were
    /// in flight at most.
    struct Fake {
        room: usize,
        delay: Duration,
        flying: Vec<(usize, Instant)>,
        most: usize,
        started: Vec<usize>,
    }

    impl Probes for Fake {
        type Outcome = bool;
        fn free(&self) -> usize {
            self.room - self.flying.len()
        }
        fn start(&mut self, item: usize) -> Option<bool> {
            self.started.push(item);
            if item % 10 == 9 {
                // Known at once.
                return Some(false);
            }
            self.flying.push((item, Instant::now() + self.delay));
            self.most = self.most.max(self.flying.len());
            None
        }
        fn poll(&mut self, wait: Duration) -> Vec<(usize, bool)> {
            std::thread::sleep(wait.min(Duration::from_millis(2)));
            let now = Instant::now();
            let (ready, left): (Vec<_>, Vec<_>) =
                self.flying.iter().partition(|(_, at)| *at <= now);
            self.flying = left;
            ready.into_iter().map(|(i, _)| (i, true)).collect()
        }
    }

    fn fake(room: usize) -> Fake {
        Fake {
            room,
            delay: Duration::from_millis(20),
            flying: Vec::new(),
            most: 0,
            started: Vec::new(),
        }
    }

    #[test]
    fn every_item_once_within_the_in_flight_cap() {
        let mut probes = fake(8);
        let pacer = Pacer::new(5000);
        let cancel = AtomicBool::new(false);
        let mut seen = vec![0u32; 100];
        run(
            &mut probes,
            100,
            &pacer,
            &cancel,
            |i| i == 50,
            |i, _| seen[i] += 1,
        );
        assert!(probes.most <= 8);
        assert_eq!(probes.most, 8, "the cap is used");
        assert_eq!(seen[50], 0, "skipped");
        assert!(
            seen.iter()
                .enumerate()
                .all(|(i, &n)| n == u32::from(i != 50))
        );
        // Started in order.
        assert!(probes.started.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn keeps_to_the_rate() {
        let mut probes = fake(64);
        probes.delay = Duration::ZERO;
        let pacer = Pacer::new(200);
        let cancel = AtomicBool::new(false);
        let start = Instant::now();
        let mut n = 0;
        run(&mut probes, 60, &pacer, &cancel, |_| false, |_, _| n += 1);
        assert_eq!(n, 60);
        // 60 at 200 per second is 300 ms, less one burst of catch-up.
        assert!(
            start.elapsed() >= Duration::from_millis(300) - super::super::pool::BURST,
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn cancel_stops_new_probes_and_collects_the_rest() {
        let mut probes = fake(4);
        let pacer = Pacer::new(5000);
        let cancel = AtomicBool::new(false);
        let mut finished = 0;
        run(
            &mut probes,
            1000,
            &pacer,
            &cancel,
            |_| false,
            |i, _| {
                finished += 1;
                if i == 20 {
                    cancel.store(true, Ordering::Relaxed);
                }
            },
        );
        assert!(probes.started.len() < 40, "{}", probes.started.len());
        assert_eq!(finished, probes.started.len(), "nothing left in flight");
        assert!(probes.flying.is_empty());
    }
}
