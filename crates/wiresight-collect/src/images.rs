//! Facts about executable files, gathered in the background.
//!
//! Signature checks and hashing take from milliseconds to seconds per file,
//! so they run on worker threads. The collector reads whatever is known so
//! far and fills in the rest on a later snapshot.
//!
//! VirusTotal lookups go through one queue on their own thread. Checks the
//! user asks for jump the queue; automatic checks follow the user's policy.
//! Every request respects the per-minute limit, and answers are remembered
//! (optionally on disk) so a file is not looked up again until the answer is
//! older than the user's re-check period.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use wiresight_core::{ImageFacts, SignatureStatus, VtLookup, VtState};

use crate::config::{VtAuto, write_atomic};
use crate::hash::sha256_file;
use crate::virustotal::{Client, LookupError};

/// Size and modification time; a change means the file was replaced.
type Stamp = (u64, Option<SystemTime>);

/// A check the user asked for reuses an answer younger than this.
const MANUAL_REUSE: u64 = 3600;
/// After VirusTotal says "too many requests", wait this long.
const RATE_LIMIT_BACKOFF: u64 = 65;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Debug, Default)]
struct Record {
    facts: ImageFacts,
    stamp: Option<Stamp>,
    virustotal: VtState,
    signature_queued: bool,
    hash_queued: bool,
}

#[derive(Debug)]
enum Job {
    Signature(PathBuf),
    Hash(PathBuf),
}

/// Lock order, to rule out deadlock: the VirusTotal queue first, then the
/// records. Never take the queue while holding the records.
type Records = Arc<Mutex<HashMap<PathBuf, Record>>>;

/// A poisoned lock only means a worker panicked mid-update; the data is
/// still usable, and a stale entry is better than taking the monitor down.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A remembered VirusTotal answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Answer {
    lookup: VtLookup,
    /// Unix seconds.
    checked_at: u64,
}

/// What is saved to disk between runs.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Saved {
    answers: HashMap<String, Answer>,
    /// Unix day of `used_today`.
    day: u64,
    used_today: u32,
}

/// How the VirusTotal queue is doing, for the settings page.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VtStatus {
    pub has_key: bool,
    /// Files waiting for a check.
    pub queued: usize,
    /// Requests sent today (automatic and manual).
    pub used_today: u32,
    /// Requests sent since the app started.
    pub sent_this_run: u32,
    /// Answers remembered.
    pub saved_answers: usize,
    /// Most recent problem, if any.
    pub last_error: Option<String>,
    /// Unix seconds until which requests are on hold (rate limit).
    pub waiting_until: Option<u64>,
    /// Automatic checks stopped for today because the daily cap was reached.
    pub daily_cap_reached: bool,
    /// Automatic checks stopped because VirusTotal refused the key.
    pub key_refused: bool,
}

#[derive(Debug, Default)]
struct VtQueue {
    manual: VecDeque<PathBuf>,
    auto: VecDeque<PathBuf>,
    queued: HashSet<PathBuf>,
    /// Files the automatic check already handled this run, so a failure is
    /// not retried every snapshot.
    auto_done: HashSet<PathBuf>,
    policy: VtAuto,
    saved: Saved,
    /// Unix seconds of requests in the last minute.
    recent: VecDeque<u64>,
    status: VtStatus,
    save_file: Option<PathBuf>,
    stop: bool,
}

impl VtQueue {
    fn roll_day(&mut self, now: u64) {
        let today = now / 86_400;
        if self.saved.day != today {
            self.saved.day = today;
            self.saved.used_today = 0;
            self.status.daily_cap_reached = false;
        }
    }

    /// A remembered answer for `hash` no older than `max_age` seconds;
    /// `None` for `max_age` means any age.
    fn answer(&self, hash: &str, max_age: Option<u64>, now: u64) -> Option<VtLookup> {
        let answer = self.saved.answers.get(hash)?;
        match max_age {
            Some(max) if now.saturating_sub(answer.checked_at) > max => None,
            _ => Some(answer.lookup.clone()),
        }
    }

    fn fresh_for_auto(&self, hash: &str, now: u64) -> Option<VtLookup> {
        let max_age = match self.policy.recheck_days {
            0 => None,
            days => Some(u64::from(days) * 86_400),
        };
        self.answer(hash, max_age, now)
    }

    fn persist(&self) {
        let Some(file) = self.save_file.as_deref() else {
            return;
        };
        if !self.policy.save_results {
            return;
        }
        if let Ok(bytes) = serde_json::to_vec(&self.saved) {
            let _ = write_atomic(file, &bytes);
        }
    }
}

#[derive(Debug)]
struct VtShared {
    queue: Mutex<VtQueue>,
    ready: Condvar,
}

#[derive(Debug)]
pub(crate) struct ImageStore {
    records: Records,
    jobs: Sender<Job>,
    vt: Arc<VtShared>,
}

impl Drop for ImageStore {
    fn drop(&mut self) {
        lock(&self.vt.queue).stop = true;
        self.vt.ready.notify_all();
    }
}

fn stat(path: &Path) -> Result<Stamp, std::io::Error> {
    let meta = std::fs::metadata(path)?;
    Ok((meta.len(), meta.modified().ok()))
}

impl ImageStore {
    /// Start the worker threads. `wake` is called whenever new facts are
    /// available so the collector can publish a fresh snapshot. Saved
    /// VirusTotal answers are read from `vt_file` when given.
    pub(crate) fn start(
        wake: impl Fn() + Send + Clone + 'static,
        vt_file: Option<PathBuf>,
        policy: VtAuto,
    ) -> std::io::Result<Self> {
        let records: Records = Arc::default();
        let (jobs, job_rx) = mpsc::channel();

        let saved = vt_file
            .as_deref()
            .filter(|_| policy.save_results)
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|bytes| serde_json::from_slice::<Saved>(&bytes).ok())
            .unwrap_or_default();
        let vt = Arc::new(VtShared {
            queue: Mutex::new(VtQueue {
                policy,
                saved,
                save_file: vt_file,
                ..VtQueue::default()
            }),
            ready: Condvar::new(),
        });

        let worker_records = records.clone();
        let worker_wake = wake.clone();
        let worker_vt = vt.clone();
        thread::Builder::new()
            .name("wiresight-images".into())
            .spawn(move || image_worker(job_rx, worker_records, worker_vt, worker_wake))?;

        let vt_records = records.clone();
        let vt_shared = vt.clone();
        thread::Builder::new()
            .name("wiresight-virustotal".into())
            .spawn(move || virustotal_worker(vt_shared, vt_records, wake))?;

        Ok(ImageStore { records, jobs, vt })
    }

    /// Make sure every path is known and its signature check is queued.
    /// With `recheck`, also notice files that were replaced on disk.
    pub(crate) fn track<'a>(&self, paths: impl Iterator<Item = &'a Path>, recheck: bool) {
        let to_stat: Vec<PathBuf> = {
            let records = lock(&self.records);
            paths
                .filter(|p| recheck || !records.contains_key(*p))
                .map(Path::to_path_buf)
                .collect()
        };
        if to_stat.is_empty() {
            return;
        }
        // File metadata is read without holding the lock.
        let stats: Vec<(PathBuf, Result<Stamp, std::io::Error>)> = to_stat
            .into_iter()
            .map(|p| {
                let s = stat(&p);
                (p, s)
            })
            .collect();

        let mut replaced_files = Vec::new();
        let mut records = lock(&self.records);
        for (path, result) in stats {
            let record = records.entry(path.clone()).or_default();
            match result {
                Ok(stamp) => {
                    let replaced = record.stamp.is_some_and(|old| old != stamp);
                    if replaced || record.facts.missing {
                        *record = Record::default();
                        replaced_files.push(path.clone());
                    }
                    record.stamp = Some(stamp);
                    record.facts.size = Some(stamp.0);
                    if record.facts.signature == SignatureStatus::Pending
                        && !record.signature_queued
                    {
                        record.signature_queued = self.jobs.send(Job::Signature(path)).is_ok();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    record.facts.missing = true;
                    record.facts.signature = SignatureStatus::Unavailable {
                        reason: "the file is no longer on disk".into(),
                    };
                }
                Err(e) => {
                    if record.facts.signature == SignatureStatus::Pending {
                        record.facts.signature = SignatureStatus::Unavailable {
                            reason: e.to_string(),
                        };
                    }
                }
            }
        }
        drop(records);
        if !replaced_files.is_empty() {
            let mut queue = lock(&self.vt.queue);
            for path in replaced_files {
                queue.auto_done.remove(&path);
            }
        }
    }

    pub(crate) fn get(&self, path: &Path) -> (ImageFacts, VtState) {
        lock(&self.records)
            .get(path)
            .map(|r| (r.facts.clone(), r.virustotal.clone()))
            .unwrap_or_default()
    }

    pub(crate) fn request_hash(&self, path: &Path) {
        let mut records = lock(&self.records);
        let record = records.entry(path.to_path_buf()).or_default();
        if record.facts.sha256.is_none() && !record.hash_queued {
            record.hash_queued = self.jobs.send(Job::Hash(path.to_path_buf())).is_ok();
        }
    }

    /// A check the user asked for: goes to the front of the queue.
    pub(crate) fn request_virustotal(&self, path: &Path) {
        let mut records = lock(&self.records);
        let record = records.entry(path.to_path_buf()).or_default();
        if matches!(record.virustotal, VtState::Checking) {
            return;
        }
        record.virustotal = VtState::Queued;
        drop(records);
        let mut queue = lock(&self.vt.queue);
        queue.auto.retain(|p| p != path);
        queue.queued.insert(path.to_path_buf());
        queue.manual.push_back(path.to_path_buf());
        drop(queue);
        self.vt.ready.notify_all();
    }

    pub(crate) fn set_policy(&self, policy: VtAuto) {
        let mut queue = lock(&self.vt.queue);
        if !policy.enabled {
            // Leave manual requests alone; drop automatic ones.
            let auto: Vec<PathBuf> = queue.auto.drain(..).collect();
            let mut records = lock(&self.records);
            for path in auto {
                queue.queued.remove(&path);
                if let Some(record) = records.get_mut(&path)
                    && record.virustotal == VtState::Queued
                {
                    record.virustotal = VtState::NotChecked;
                }
            }
        }
        if policy.recheck_days != queue.policy.recheck_days {
            queue.auto_done.clear();
        }
        queue.policy = policy;
        queue.status.key_refused = false;
        drop(queue);
        self.vt.ready.notify_all();
    }

    /// The API key was saved or removed.
    pub(crate) fn key_changed(&self) {
        let mut queue = lock(&self.vt.queue);
        queue.status.key_refused = false;
        queue.status.last_error = None;
        queue.auto_done.clear();
        drop(queue);
        self.vt.ready.notify_all();
    }

    /// Apply remembered answers to files whose hash is known, and queue the
    /// automatic candidates that need a fresh check. `candidates` are the
    /// files the user's policy covers; the caller has already filtered them.
    pub(crate) fn consider(&self, all: &[PathBuf], candidates: &[PathBuf]) {
        let now = unix_now();
        let mut queue = lock(&self.vt.queue);
        queue.roll_day(now);
        let mut records = lock(&self.records);

        // Known answers cost nothing to show, whatever the policy.
        for path in all {
            if let Some(record) = records.get_mut(path)
                && record.virustotal == VtState::NotChecked
                && let Some(hash) = record.facts.sha256.as_deref()
                && let Some(answer) = queue.answer(hash, None, now)
            {
                record.virustotal = VtState::Done(answer);
            }
        }

        if !queue.policy.enabled {
            return;
        }
        let mut added = false;
        for path in candidates {
            if queue.queued.contains(path) || queue.auto_done.contains(path) {
                continue;
            }
            let record = records.entry(path.clone()).or_default();
            let Some(hash) = record.facts.sha256.clone() else {
                if !record.hash_queued {
                    record.hash_queued = self.jobs.send(Job::Hash(path.clone())).is_ok();
                }
                continue;
            };
            if let Some(answer) = queue.fresh_for_auto(&hash, now) {
                record.virustotal = VtState::Done(answer);
                queue.auto_done.insert(path.clone());
                continue;
            }
            if matches!(record.virustotal, VtState::Checking) {
                continue;
            }
            record.virustotal = VtState::Queued;
            queue.queued.insert(path.clone());
            queue.auto.push_back(path.clone());
            added = true;
        }
        drop(records);
        drop(queue);
        if added {
            self.vt.ready.notify_all();
        }
    }

    pub(crate) fn vt_status(&self) -> VtStatus {
        let queue = lock(&self.vt.queue);
        let mut status = queue.status.clone();
        status.queued = queue.manual.len() + queue.auto.len();
        status.used_today = queue.saved.used_today;
        status.saved_answers = queue.saved.answers.len();
        status.has_key = crate::virustotal::has_api_key();
        status
    }

    /// Forget every remembered answer, in memory and on disk.
    pub(crate) fn clear_answers(&self) {
        let mut queue = lock(&self.vt.queue);
        queue.saved.answers.clear();
        queue.auto_done.clear();
        if let Some(file) = queue.save_file.as_deref() {
            let _ = std::fs::remove_file(file);
        }
        drop(queue);
        for record in lock(&self.records).values_mut() {
            if matches!(record.virustotal, VtState::Done(_) | VtState::Failed(_)) {
                record.virustotal = VtState::NotChecked;
            }
        }
    }
}

fn image_worker(jobs: Receiver<Job>, records: Records, vt: Arc<VtShared>, wake: impl Fn()) {
    for job in jobs {
        match job {
            Job::Signature(path) => {
                let status = wiresight_win::verify_signature(&path);
                if let Some(record) = lock(&records).get_mut(&path) {
                    record.facts.signature = status;
                    record.signature_queued = false;
                }
            }
            Job::Hash(path) => {
                let result = sha256_file(&path);
                let answer = result
                    .as_ref()
                    .ok()
                    .and_then(|(hex, _)| lock(&vt.queue).answer(hex, None, unix_now()));
                if let Some(record) = lock(&records).get_mut(&path) {
                    record.hash_queued = false;
                    if let Ok((hex, len)) = result {
                        if record.virustotal == VtState::NotChecked
                            && let Some(answer) = answer
                        {
                            record.virustotal = VtState::Done(answer);
                        }
                        record.facts.sha256 = Some(hex);
                        record.facts.size = Some(len);
                    }
                }
            }
        }
        wake();
    }
}

/// Take the next file to check, waiting until there is one and the rate
/// limit allows a request. Returns `None` when the store is dropped.
fn next_job(vt: &VtShared) -> Option<(PathBuf, bool)> {
    let mut queue = lock(&vt.queue);
    loop {
        if queue.stop {
            return None;
        }
        let now = unix_now();
        queue.roll_day(now);
        while queue
            .recent
            .front()
            .is_some_and(|&t| now.saturating_sub(t) >= 60)
        {
            queue.recent.pop_front();
        }
        let per_minute = queue.policy.per_minute.clamp(1, 1000) as usize;
        let hold = queue.status.waiting_until.filter(|&until| until > now);
        let slot_free = hold.is_none() && queue.recent.len() < per_minute;
        let auto_allowed = queue.policy.enabled
            && !queue.status.key_refused
            && queue.saved.used_today < queue.policy.daily_cap;
        queue.status.daily_cap_reached =
            queue.policy.enabled && queue.saved.used_today >= queue.policy.daily_cap;

        if slot_free {
            if let Some(path) = queue.manual.pop_front() {
                queue.queued.remove(&path);
                return Some((path, true));
            }
            if auto_allowed && let Some(path) = queue.auto.pop_front() {
                queue.queued.remove(&path);
                return Some((path, false));
            }
            queue.status.waiting_until = None;
        } else if hold.is_none() {
            // Wait for the oldest request in the last minute to age out.
            let oldest = queue.recent.front().copied().unwrap_or(now);
            queue.status.waiting_until = Some(oldest + 60);
        }
        let wait = match queue.status.waiting_until {
            Some(until) if until > now => Duration::from_secs(until - now),
            _ => Duration::from_secs(5),
        };
        queue = vt
            .ready
            .wait_timeout(queue, wait.min(Duration::from_secs(5)))
            .unwrap_or_else(|e| e.into_inner())
            .0;
    }
}

fn virustotal_worker(vt: Arc<VtShared>, records: Records, wake: impl Fn()) {
    let client = Client::new();
    while let Some((path, manual)) = next_job(&vt) {
        let known = lock(&records)
            .get(&path)
            .and_then(|r| r.facts.sha256.clone());
        let hashed = match known {
            Some(hex) => Ok(hex),
            None => sha256_file(&path)
                .map(|(hex, _)| hex)
                .map_err(|e| format!("Could not read the file to hash it: {e}")),
        };
        let hex = match hashed {
            Ok(hex) => hex,
            Err(why) => {
                if let Some(record) = lock(&records).get_mut(&path) {
                    record.virustotal = VtState::Failed(why);
                }
                lock(&vt.queue).auto_done.insert(path);
                wake();
                continue;
            }
        };

        let now = unix_now();
        let reuse = {
            let queue = lock(&vt.queue);
            if manual {
                queue.answer(&hex, Some(MANUAL_REUSE), now)
            } else {
                queue.fresh_for_auto(&hex, now)
            }
        };
        let outcome = match reuse {
            Some(answer) => Ok(answer),
            None => {
                if let Some(record) = lock(&records).get_mut(&path) {
                    record.virustotal = VtState::Checking;
                }
                wake();
                {
                    let mut queue = lock(&vt.queue);
                    queue.recent.push_back(now);
                    queue.saved.used_today += 1;
                    queue.status.sent_this_run += 1;
                }
                client.lookup(&hex)
            }
        };

        let mut queue = lock(&vt.queue);
        let state = match outcome {
            Ok(answer) => {
                queue.saved.answers.insert(
                    hex.clone(),
                    Answer {
                        lookup: answer.clone(),
                        checked_at: unix_now(),
                    },
                );
                queue.status.last_error = None;
                queue.persist();
                VtState::Done(answer)
            }
            Err(LookupError::RateLimited) => {
                // Put it back and pause; it was not this file's fault.
                queue.status.waiting_until = Some(unix_now() + RATE_LIMIT_BACKOFF);
                queue.status.last_error = Some(LookupError::RateLimited.to_string());
                queue.queued.insert(path.clone());
                if manual {
                    queue.manual.push_front(path.clone());
                } else {
                    queue.auto.push_front(path.clone());
                }
                VtState::Queued
            }
            Err(LookupError::BadKey) => {
                queue.status.key_refused = true;
                queue.status.last_error = Some(LookupError::BadKey.to_string());
                VtState::Failed(LookupError::BadKey.to_string())
            }
            Err(e) => {
                queue.status.last_error = Some(e.to_string());
                VtState::Failed(e.to_string())
            }
        };
        if !manual && !matches!(state, VtState::Queued) {
            queue.auto_done.insert(path.clone());
        }
        drop(queue);
        if let Some(record) = lock(&records).get_mut(&path) {
            record.facts.sha256.get_or_insert(hex);
            record.virustotal = state;
        }
        wake();
    }
}
