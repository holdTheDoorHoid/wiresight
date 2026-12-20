//! Bounded parallel work and pacing for probes.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Most worker threads any job uses.
pub const MAX_WORKERS: usize = 512;

/// Stack for probe threads; they only hold sockets and small buffers.
const STACK: usize = 128 * 1024;

/// Run `work` on every item with at most `workers` threads, stopping early
/// when `cancel` is set. Returns when all started items are done.
pub(crate) fn for_each<T: Sync>(
    items: &[T],
    workers: usize,
    cancel: &AtomicBool,
    work: impl Fn(&T) + Sync,
) {
    for_each_index(items.len(), workers, cancel, |i| work(&items[i]));
}

/// Run `work` for every index below `count`, as [`for_each`] does, without
/// building a list first.
pub(crate) fn for_each_index(
    count: usize,
    workers: usize,
    cancel: &AtomicBool,
    work: impl Fn(usize) + Sync,
) {
    let workers = workers.clamp(1, MAX_WORKERS).min(count);
    if workers == 0 {
        return;
    }
    let next = AtomicUsize::new(0);
    let run = || {
        while !cancel.load(Ordering::Relaxed) {
            let i = next.fetch_add(1, Ordering::Relaxed);
            if i >= count {
                break;
            }
            work(i);
        }
    };
    std::thread::scope(|scope| {
        let mut started = 0;
        for i in 0..workers {
            let spawned = std::thread::Builder::new()
                .name(format!("wiresight-probe-{i}"))
                .stack_size(STACK)
                .spawn_scoped(scope, run);
            if spawned.is_ok() {
                started += 1;
            } else {
                break;
            }
        }
        if started == 0 {
            run();
        }
    });
}

/// How far a running job has got. Shared between the job's threads and
/// the interface.
#[derive(Debug)]
pub(crate) struct JobProgress {
    pub title: String,
    pub phase: Mutex<String>,
    pub done: AtomicU64,
    pub total: AtomicU64,
    pub found: AtomicU64,
    pub started: Instant,
}

impl JobProgress {
    pub fn new(title: impl Into<String>) -> Self {
        JobProgress {
            title: title.into(),
            phase: Mutex::new(String::new()),
            done: AtomicU64::new(0),
            total: AtomicU64::new(0),
            found: AtomicU64::new(0),
            started: Instant::now(),
        }
    }

    /// Start a new step with `total` pieces of work.
    pub fn phase(&self, text: impl Into<String>, total: u64) {
        *self.phase.lock().unwrap_or_else(|e| e.into_inner()) = text.into();
        self.done.store(0, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
    }

    pub fn step(&self) {
        self.done.fetch_add(1, Ordering::Relaxed);
    }
}

/// Missed slots [`Pacer::try_take`] may catch up on at once.
pub(crate) const BURST: Duration = Duration::from_millis(32);

/// Spaces events out to at most a given rate, across threads.
#[derive(Debug)]
pub(crate) struct Pacer {
    interval: Duration,
    next: Mutex<Instant>,
}

impl Pacer {
    pub fn new(per_second: u32) -> Self {
        Pacer {
            interval: Duration::from_secs(1) / per_second.max(1),
            next: Mutex::new(Instant::now()),
        }
    }

    /// Take the next slot if it is due now; otherwise say how long until
    /// it is. Never blocks.
    ///
    /// Slots missed in the last [`BURST`] may be taken at once, so a loop
    /// woken only every timer tick (about 16 ms on Windows) still reaches
    /// the full rate; over any longer stretch the rate is never exceeded
    /// by more than one burst.
    pub fn try_take(&self) -> Result<(), Duration> {
        let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let floor = now.checked_sub(BURST).unwrap_or(now);
        let slot = (*next).max(floor);
        if slot <= now {
            *next = slot + self.interval;
            Ok(())
        } else {
            Err(slot - now)
        }
    }

    /// Wait for the next free slot, or until `cancel` is set.
    pub fn wait(&self, cancel: &AtomicBool) {
        let slot = {
            let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let slot = (*next).max(now);
            *next = slot + self.interval;
            slot
        };
        loop {
            let now = Instant::now();
            if now >= slot || cancel.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep((slot - now).min(Duration::from_millis(50)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_every_item_with_bounded_threads() {
        let items: Vec<usize> = (0..1000).collect();
        let sum = AtomicUsize::new(0);
        let cancel = AtomicBool::new(false);
        for_each(&items, 16, &cancel, |&i| {
            sum.fetch_add(i, Ordering::Relaxed);
        });
        assert_eq!(sum.load(Ordering::Relaxed), 999 * 1000 / 2);
        for_each(&[] as &[u8], 4, &cancel, |_| {});
    }

    #[test]
    fn stops_when_cancelled() {
        let items: Vec<usize> = (0..1000).collect();
        let count = AtomicUsize::new(0);
        let cancel = AtomicBool::new(false);
        for_each(&items, 4, &cancel, |_| {
            if count.fetch_add(1, Ordering::Relaxed) == 10 {
                cancel.store(true, Ordering::Relaxed);
            }
        });
        assert!(count.load(Ordering::Relaxed) < 100);
    }

    #[test]
    fn paces() {
        let pacer = Pacer::new(100);
        let cancel = AtomicBool::new(false);
        let start = Instant::now();
        for _ in 0..11 {
            pacer.wait(&cancel);
        }
        assert!(start.elapsed() >= Duration::from_millis(95));
    }
}
