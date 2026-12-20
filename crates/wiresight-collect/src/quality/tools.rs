//! Background jobs for the on-demand DNS tools (DNS check, provider speed
//! test): one thread per run, progress and the last result shared with
//! the interface, which only ever reads a copy.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a job is doing, and its last result.
#[derive(Debug)]
pub struct JobState<T> {
    pub running: bool,
    pub step: String,
    /// 0 to 1.
    pub fraction: f32,
    pub result: Option<Arc<T>>,
}

impl<T> Clone for JobState<T> {
    fn clone(&self) -> Self {
        JobState {
            running: self.running,
            step: self.step.clone(),
            fraction: self.fraction,
            result: self.result.clone(),
        }
    }
}

struct Shared<T> {
    state: Mutex<JobState<T>>,
    cancel: AtomicBool,
}

/// A job that runs on its own thread when started; at most one run at a
/// time.
pub struct Job<T> {
    shared: Arc<Shared<T>>,
}

impl<T> std::fmt::Debug for Job<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Job").finish_non_exhaustive()
    }
}

impl<T> Default for Job<T> {
    fn default() -> Self {
        Job::new(None)
    }
}

/// Reports a step and how far along the job is (0 to 1).
pub type Progress<'a> = &'a (dyn Fn(&str, f32) + Sync);

impl<T> Job<T> {
    /// A job, idle, showing `result` (for example one loaded from disk).
    pub fn new(result: Option<T>) -> Self {
        Job {
            shared: Arc::new(Shared {
                state: Mutex::new(JobState {
                    running: false,
                    step: String::new(),
                    fraction: 0.0,
                    result: result.map(Arc::new),
                }),
                cancel: AtomicBool::new(false),
            }),
        }
    }

    pub fn state(&self) -> JobState<T> {
        lock(&self.shared.state).clone()
    }

    pub fn running(&self) -> bool {
        lock(&self.shared.state).running
    }

    /// Ask the running job to stop soon.
    pub fn cancel(&self) {
        self.shared.cancel.store(true, Ordering::Relaxed);
    }
}

impl<T: Send + Sync + 'static> Job<T> {
    /// Run `work` on a new thread unless a run is already going. `wake`
    /// is called on every progress step and when the run ends. Returns
    /// whether a run started.
    pub fn start<F>(&self, wake: Arc<dyn Fn() + Send + Sync>, work: F) -> bool
    where
        F: FnOnce(&AtomicBool, Progress<'_>) -> T + Send + 'static,
    {
        {
            let mut state = lock(&self.shared.state);
            if state.running {
                return false;
            }
            state.running = true;
            state.step = "Starting".into();
            state.fraction = 0.0;
        }
        self.shared.cancel.store(false, Ordering::Relaxed);
        let shared = self.shared.clone();
        let wake_thread = wake.clone();
        let spawned = std::thread::Builder::new()
            .name("dns-tool".into())
            .spawn(move || {
                let progress = |step: &str, fraction: f32| {
                    {
                        let mut state = lock(&shared.state);
                        state.step = step.to_owned();
                        state.fraction = fraction.clamp(0.0, 1.0);
                    }
                    wake_thread();
                };
                let result = work(&shared.cancel, &progress);
                {
                    let mut state = lock(&shared.state);
                    state.running = false;
                    state.step.clear();
                    state.fraction = 1.0;
                    state.result = Some(Arc::new(result));
                }
                wake_thread();
            });
        if spawned.is_err() {
            lock(&self.shared.state).running = false;
            wake();
            return false;
        }
        true
    }
}

/// `f` applied to every item on at most `threads` threads, results in the
/// items' order. `None` where `f` panicked.
pub(crate) fn par_map<T: Sync, R: Send>(
    items: &[T],
    threads: usize,
    f: impl Fn(&T) -> R + Sync,
) -> Vec<Option<R>> {
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<R>>> = Mutex::new((0..items.len()).map(|_| None).collect());
    std::thread::scope(|scope| {
        for _ in 0..threads.clamp(1, 16).min(items.len().max(1)) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(i) else { break };
                    let r = f(item);
                    lock(&results)[i] = Some(r);
                }
            });
        }
    });
    results.into_inner().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn maps_in_order_on_threads() {
        let items: Vec<u32> = (0..50).collect();
        let out = par_map(&items, 4, |x| x * 2);
        assert_eq!(out.len(), 50);
        assert!(
            out.iter()
                .enumerate()
                .all(|(i, r)| *r == Some(i as u32 * 2))
        );
        assert!(par_map(&[] as &[u32], 4, |x| *x).is_empty());
    }

    #[test]
    fn runs_one_at_a_time_and_cancels() {
        let job: Job<u32> = Job::default();
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
        assert!(job.start(wake.clone(), |cancel, progress| {
            progress("working", 0.5);
            let deadline = Instant::now() + Duration::from_secs(10);
            while !cancel.load(Ordering::Relaxed) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            7
        }));
        assert!(!job.start(wake, |_, _| 8));
        job.cancel();
        let deadline = Instant::now() + Duration::from_secs(5);
        while job.running() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let state = job.state();
        assert!(!state.running);
        assert_eq!(state.result.as_deref(), Some(&7));
    }
}
