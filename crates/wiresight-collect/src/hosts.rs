//! Host names for remote addresses.
//!
//! By default names come from the Windows DNS cache, which costs nothing and
//! sends nothing: they are the names programs on this PC looked up. If the
//! user allows reverse lookups, addresses not in the cache are sent to the
//! DNS server one at a time on a background thread.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use wiresight_core::AddrScope;

use crate::config::HostNames;

/// How often the DNS cache is read again.
const CACHE_REFRESH: Duration = Duration::from_secs(15);
/// Pause between reverse lookups, so a burst of new addresses does not
/// become a burst of DNS traffic.
const REVERSE_SPACING: Duration = Duration::from_millis(200);
/// Upper bound on remembered reverse answers.
const MAX_REVERSE: usize = 20_000;

type Answers = Arc<Mutex<HashMap<IpAddr, Option<String>>>>;

#[derive(Debug)]
pub(crate) struct Hosts {
    from_cache: HashMap<IpAddr, String>,
    refreshed: Option<Instant>,
    reverse: Answers,
    asked: HashSet<IpAddr>,
    queue: Option<Sender<IpAddr>>,
}

impl Hosts {
    pub(crate) fn new() -> Self {
        Hosts {
            from_cache: HashMap::new(),
            refreshed: None,
            reverse: Arc::default(),
            asked: HashSet::new(),
            queue: None,
        }
    }

    /// Re-read the DNS cache when it is due.
    pub(crate) fn refresh(&mut self, mode: HostNames) {
        if mode == HostNames::Off {
            self.from_cache.clear();
            self.refreshed = None;
            return;
        }
        if self.refreshed.is_none_or(|t| t.elapsed() >= CACHE_REFRESH) {
            // Merge rather than replace: cache entries expire, but the name
            // an address had a minute ago is still the best label for it.
            for (ip, name) in wiresight_win::names_from_cache() {
                self.from_cache.insert(ip, name);
            }
            if self.from_cache.len() > 50_000 {
                self.from_cache.clear();
            }
            self.refreshed = Some(Instant::now());
        }
    }

    /// Name for `ip`, if known. With reverse lookups on, an unknown public
    /// or local-network address is queued for one.
    pub(crate) fn name(&mut self, ip: IpAddr, mode: HostNames) -> Option<String> {
        if mode == HostNames::Off {
            return None;
        }
        if let Some(name) = self.from_cache.get(&ip) {
            return Some(name.clone());
        }
        if mode != HostNames::CacheAndReverse {
            return None;
        }
        if let Some(answer) = self
            .reverse
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ip)
        {
            return answer.clone();
        }
        if matches!(AddrScope::of(ip), AddrScope::Public | AddrScope::Local)
            && self.asked.len() < MAX_REVERSE
            && self.asked.insert(ip)
        {
            let queue = self
                .queue
                .get_or_insert_with(|| start_worker(self.reverse.clone()));
            let _ = queue.send(ip);
        }
        None
    }
}

fn start_worker(answers: Answers) -> Sender<IpAddr> {
    let (tx, rx) = mpsc::channel();
    let _ = thread::Builder::new()
        .name("wiresight-reverse-dns".into())
        .spawn(move || reverse_worker(rx, answers));
    tx
}

fn reverse_worker(queue: Receiver<IpAddr>, answers: Answers) {
    for ip in queue {
        let name = wiresight_win::reverse_lookup(ip);
        let mut map = answers.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() < MAX_REVERSE {
            map.insert(ip, name);
        }
        drop(map);
        thread::sleep(REVERSE_SPACING);
    }
}
