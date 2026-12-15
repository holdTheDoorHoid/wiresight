//! Facts about executable files, gathered in the background.
//!
//! Signature checks and hashing take from milliseconds to seconds per file,
//! so they run on worker threads. The collector reads whatever is known so
//! far and fills in the rest on a later snapshot.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::SystemTime;

use wiresight_core::{ImageFacts, SignatureStatus, VtLookup, VtState};

use crate::hash::sha256_file;
use crate::virustotal::Client;

/// Size and modification time; a change means the file was replaced.
type Stamp = (u64, Option<SystemTime>);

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

type Records = Arc<Mutex<HashMap<PathBuf, Record>>>;

/// A poisoned lock only means a worker panicked mid-update; the map is still
/// usable, and a stale entry is better than taking the whole monitor down.
fn lock(records: &Records) -> MutexGuard<'_, HashMap<PathBuf, Record>> {
    records.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug)]
pub(crate) struct ImageStore {
    records: Records,
    jobs: Sender<Job>,
    vt_jobs: Sender<PathBuf>,
}

fn stat(path: &Path) -> Result<Stamp, std::io::Error> {
    let meta = std::fs::metadata(path)?;
    Ok((meta.len(), meta.modified().ok()))
}

impl ImageStore {
    /// Start the worker threads. `wake` is called whenever new facts are
    /// available so the collector can publish a fresh snapshot.
    pub(crate) fn start(wake: impl Fn() + Send + Clone + 'static) -> std::io::Result<Self> {
        let records: Records = Arc::default();
        let (jobs, job_rx) = mpsc::channel();
        let (vt_jobs, vt_rx) = mpsc::channel();

        let worker_records = records.clone();
        let worker_wake = wake.clone();
        thread::Builder::new()
            .name("wiresight-images".into())
            .spawn(move || image_worker(job_rx, worker_records, worker_wake))?;

        let vt_records = records.clone();
        thread::Builder::new()
            .name("wiresight-virustotal".into())
            .spawn(move || virustotal_worker(vt_rx, vt_records, wake))?;

        Ok(ImageStore {
            records,
            jobs,
            vt_jobs,
        })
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

        let mut records = lock(&self.records);
        for (path, result) in stats {
            let record = records.entry(path.clone()).or_default();
            match result {
                Ok(stamp) => {
                    let replaced = record.stamp.is_some_and(|old| old != stamp);
                    if replaced || record.facts.missing {
                        *record = Record::default();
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

    pub(crate) fn request_virustotal(&self, path: &Path) {
        let mut records = lock(&self.records);
        let record = records.entry(path.to_path_buf()).or_default();
        if record.virustotal != VtState::Checking {
            record.virustotal = if self.vt_jobs.send(path.to_path_buf()).is_ok() {
                VtState::Checking
            } else {
                VtState::Failed("the VirusTotal worker is not running".into())
            };
        }
    }
}

fn image_worker(jobs: Receiver<Job>, records: Records, wake: impl Fn()) {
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
                if let Some(record) = lock(&records).get_mut(&path) {
                    record.hash_queued = false;
                    if let Ok((hex, len)) = result {
                        record.facts.sha256 = Some(hex);
                        record.facts.size = Some(len);
                    }
                }
            }
        }
        wake();
    }
}

fn virustotal_worker(jobs: Receiver<PathBuf>, records: Records, wake: impl Fn()) {
    let client = Client::new();
    // Answers are remembered for the life of the process, so asking about the
    // same file twice does not spend the user's request quota.
    let mut answers: HashMap<String, VtLookup> = HashMap::new();
    for path in jobs {
        let known = lock(&records)
            .get(&path)
            .and_then(|r| r.facts.sha256.clone());
        let hashed = match known {
            Some(hex) => Ok(hex),
            None => sha256_file(&path)
                .map(|(hex, _)| hex)
                .map_err(|e| format!("Could not read the file to hash it: {e}")),
        };
        let outcome = hashed.clone().and_then(|hex| match answers.get(&hex) {
            Some(answer) => Ok(answer.clone()),
            None => {
                let answer = client.lookup(&hex)?;
                answers.insert(hex, answer.clone());
                Ok(answer)
            }
        });
        if let Some(record) = lock(&records).get_mut(&path) {
            if let Ok(hex) = hashed {
                record.facts.sha256 = Some(hex);
            }
            record.virustotal = match outcome {
                Ok(answer) => VtState::Done(answer),
                Err(why) => VtState::Failed(why),
            };
        }
        wake();
    }
}
