//! Facts about remote addresses: location, network owner (ISP, organisation,
//! ASN) and registration details.
//!
//! Three sources, from most private to least:
//!
//! 1. [`special`]: reserved and special-purpose ranges (private networks,
//!    carrier-grade NAT, multicast, documentation…), explained from a
//!    built-in table. Never sends anything.
//! 2. [`geo`]: DB-IP's free Lite databases, downloaded only when the user
//!    asks, then read offline.
//! 3. [`rdap`]: registration records from the regional internet registries.
//!    Sends the address to the registry, so it runs when the user asks or,
//!    if they turn it on, automatically for internet addresses at a limited
//!    rate. Answers are cached on disk for a number of days.
//!
//! [`Intel`] ties these together behind a non-blocking interface: callers
//! ask for an address and get what is known now; lookups run on background
//! threads and a callback asks the interface to repaint when they finish.

pub mod geo;
pub mod kind;
mod lru;
pub mod mmdb;
pub mod rdap;
pub mod special;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub use geo::{AsInfo, DbKind, Location};
pub use kind::NetworkKind;
pub use rdap::{AsRegistration, Registration};
pub use special::SpecialRange;

use lru::Lru;

/// Remote address information settings. Saved with the app's preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Use the offline databases when they are installed.
    pub use_databases: bool,
    /// Check for newer releases of installed databases every
    /// `update_days` days, and download one when it exists. Settings saved
    /// before this had a monthly tick box, read here as the same choice.
    #[serde(alias = "monthly_update")]
    pub auto_update: bool,
    /// Days between checks, 1 to 90.
    pub update_days: u32,
    /// Allow registration (RDAP) lookups at all.
    pub rdap: bool,
    /// Look up internet addresses automatically, not only on request.
    pub rdap_auto: bool,
    /// Automatic lookups per minute.
    pub rdap_per_minute: u32,
    /// Keep registration answers this many days before asking again.
    pub rdap_cache_days: u32,
    /// Most registration answers kept, in memory and on disk.
    pub cache_entries: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            use_databases: true,
            auto_update: false,
            update_days: 30,
            rdap: true,
            rdap_auto: false,
            rdap_per_minute: 6,
            rdap_cache_days: 30,
            cache_entries: 2000,
        }
    }
}

impl Config {
    /// Values clamped into their allowed ranges.
    pub fn repaired(mut self) -> Self {
        self.rdap_per_minute = self.rdap_per_minute.clamp(1, 60);
        self.rdap_cache_days = self.rdap_cache_days.clamp(1, 365);
        self.cache_entries = self.cache_entries.clamp(100, 50_000);
        self.update_days = self.update_days.clamp(1, 90);
        self
    }

    /// When the next automatic check is due after one at `last` (zero:
    /// never checked). A check that failed is retried within a day.
    pub fn next_update_check(&self, last: u64, failed: bool) -> Option<u64> {
        if !self.auto_update {
            return None;
        }
        let days = u64::from(self.update_days.clamp(1, 90));
        let days = if failed { days.min(1) } else { days };
        Some(last.saturating_add(days * 86_400))
    }
}

/// The last check for newer database releases.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UpdateCheck {
    /// Unix seconds; zero when never checked.
    pub at: u64,
    pub failed: bool,
    /// What it found, in plain words.
    pub note: String,
    /// A check is running now.
    pub running: bool,
}

/// Everything known locally about one address: no network needed.
#[derive(Debug, Clone, PartialEq)]
pub struct AddressInfo {
    pub ip: IpAddr,
    /// The reserved or special range it is in, if any.
    pub special: Option<SpecialRange>,
    /// A widely used public service at this exact address.
    pub well_known: Option<&'static str>,
    /// From the offline city database.
    pub location: Option<Location>,
    /// From the offline ASN database.
    pub network: Option<AsInfo>,
    /// Best guess at the kind of network, from the ASN.
    pub kind: NetworkKind,
}

impl AddressInfo {
    /// Two-letter country code, upper case.
    pub fn country_code(&self) -> Option<&str> {
        self.location
            .as_ref()
            .map(|l| l.country_code.as_str())
            .filter(|c| !c.is_empty())
    }

    pub fn asn(&self) -> Option<u32> {
        self.network.as_ref().map(|n| n.number)
    }

    pub fn organisation(&self) -> Option<&str> {
        self.network
            .as_ref()
            .map(|n| n.organisation.as_str())
            .filter(|o| !o.is_empty())
    }

    /// An ordinary internet address (not private, reserved, multicast…).
    pub fn is_internet(&self) -> bool {
        self.special.as_ref().is_none_or(|s| s.global)
    }
}

/// State of a registration lookup for one address.
#[derive(Debug, Clone, PartialEq)]
pub enum RdapState {
    /// Nothing asked yet.
    None,
    Queued,
    Running,
    Done(Arc<Registration>),
    Failed(String),
}

/// Status of one offline database.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DbStatus {
    pub installed: bool,
    pub size: u64,
    /// Release month, such as "2026-12".
    pub release: String,
    pub downloaded_at: u64,
    /// When the file says it was built.
    pub build_epoch: u64,
    /// Why it could not be opened, if it could not.
    pub error: Option<String>,
}

/// A download in progress.
#[derive(Debug, Clone, PartialEq)]
pub struct DownloadStatus {
    pub kind: DbKind,
    pub received: u64,
    /// Zero when unknown.
    pub total: u64,
}

/// Overall status for Settings.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Status {
    pub city: DbStatus,
    pub asn: DbStatus,
    pub download: Option<DownloadStatus>,
    /// Result of the last finished download: kind and error, if any.
    pub last_download: Option<(DbKind, Option<String>)>,
    pub rdap_queued: usize,
    pub rdap_sent: u64,
    pub rdap_cached: usize,
    pub local_cached: usize,
    pub last_rdap_error: Option<String>,
    /// Automatic lookups wait until this Unix time after a rate limit.
    pub rdap_paused_until: Option<u64>,
    /// The last check for newer database releases.
    pub update_check: UpdateCheck,
}

impl Status {
    pub fn db(&self, kind: DbKind) -> &DbStatus {
        match kind {
            DbKind::City => &self.city,
            DbKind::Asn => &self.asn,
        }
    }
}

/// Most addresses remembered with their local facts.
const LOCAL_CACHE: usize = 8192;
/// Most addresses waiting for a local lookup.
const LOCAL_QUEUE: usize = 4096;
/// Most registration lookups waiting.
const RDAP_QUEUE: usize = 256;
/// Wait this long before retrying an address whose lookup failed.
const RETRY_FAILED: Duration = Duration::from_secs(3600);
/// Least time between any two registration requests.
const RDAP_SPACING: Duration = Duration::from_millis(1500);
/// Bootstrap files are fetched again after this long.
const BOOTSTRAP_DAYS: u64 = 30;
/// Most remembered "this address is in that block" answers.
const MEMO: usize = 8192;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// True while a cached answer fetched at `fetched_at` is still usable.
pub fn fresh(fetched_at: u64, now: u64, days: u32) -> bool {
    now.saturating_sub(fetched_at) < u64::from(days) * 86_400
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug, Default)]
struct Databases {
    city: Option<mmdb::Reader>,
    asn: Option<mmdb::Reader>,
    status: [DbStatus; 2],
}

impl Databases {
    fn slot(&mut self, kind: DbKind) -> &mut Option<mmdb::Reader> {
        match kind {
            DbKind::City => &mut self.city,
            DbKind::Asn => &mut self.asn,
        }
    }

    fn index(kind: DbKind) -> usize {
        match kind {
            DbKind::City => 0,
            DbKind::Asn => 1,
        }
    }

    /// (Re)open both files from `dir`.
    fn open(&mut self, dir: &Path) {
        let manifest = geo::Manifest::load(dir);
        for kind in DbKind::ALL {
            let path = dir.join(kind.file_name());
            let mut status = DbStatus::default();
            *self.slot(kind) = None;
            if let Ok(meta) = std::fs::metadata(&path) {
                status.installed = true;
                status.size = meta.len();
                if let Some(installed) = manifest.get(kind) {
                    status.release = installed.release.clone();
                    status.downloaded_at = installed.downloaded_at;
                }
                match mmdb::Reader::open(&path) {
                    Ok(reader) => {
                        status.build_epoch = reader.metadata().build_epoch;
                        *self.slot(kind) = Some(reader);
                    }
                    Err(e) => status.error = Some(e.to_string()),
                }
            }
            self.status[Self::index(kind)] = status;
        }
    }

    fn lookup(&mut self, ip: IpAddr) -> (Option<Location>, Option<AsInfo>) {
        let location = self.city.as_mut().and_then(|db| match db.lookup(ip) {
            Ok(Some((value, prefix))) => Some(geo::location_from(&value, ip, prefix)),
            _ => None,
        });
        let network = self.asn.as_mut().and_then(|db| match db.lookup(ip) {
            Ok(Some((value, prefix))) => geo::as_from(&value, ip, prefix),
            _ => None,
        });
        (location, network)
    }
}

/// A registration lookup to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Job {
    Address(IpAddr),
    As(u32),
}

/// Registration answers and the lookup queue.
#[derive(Debug)]
struct RdapStore {
    networks: Lru<String, Arc<Registration>>,
    autnums: Lru<u32, Arc<AsRegistration>>,
    /// Address to the key of the block it is in (or none known).
    memo: Lru<IpAddr, Option<String>>,
    queue: VecDeque<(Job, bool)>,
    running: Option<Job>,
    failed: HashMap<Job, (Instant, String)>,
    /// Automatic lookups sent in the last minute.
    recent: VecDeque<Instant>,
    sent: u64,
    last_error: Option<String>,
    paused_until: Option<u64>,
    bootstrap: Option<(rdap::Bootstrap, u64)>,
    dirty: bool,
}

impl RdapStore {
    fn new(capacity: usize) -> Self {
        RdapStore {
            networks: Lru::new(capacity),
            autnums: Lru::new(capacity),
            memo: Lru::new(MEMO),
            queue: VecDeque::new(),
            running: None,
            failed: HashMap::new(),
            recent: VecDeque::new(),
            sent: 0,
            last_error: None,
            paused_until: None,
            bootstrap: None,
            dirty: false,
        }
    }

    fn network_key(r: &Registration) -> String {
        match (r.start, r.end) {
            (Some(s), Some(e)) => format!("{s}-{e}"),
            _ => r.handle.clone(),
        }
    }

    /// The most specific fresh block containing `ip`.
    fn find(&mut self, ip: IpAddr, days: u32, now: u64) -> Option<Arc<Registration>> {
        if let Some(memo) = self.memo.get(&ip) {
            let key = memo.clone()?;
            if let Some(r) = self.networks.get(&key)
                && fresh(r.fetched_at, now, days)
            {
                return Some(r.clone());
            }
        }
        let best = self
            .networks
            .values()
            .filter(|r| r.contains(ip) && fresh(r.fetched_at, now, days))
            .min_by_key(|r| r.span())
            .cloned();
        self.memo
            .insert(ip, best.as_ref().map(|r| Self::network_key(r)));
        if let Some(r) = &best {
            // Mark it used.
            let _ = self.networks.get(&Self::network_key(r));
        }
        best
    }

    fn insert_network(&mut self, r: Registration) -> Arc<Registration> {
        let r = Arc::new(r);
        self.networks.insert(Self::network_key(&r), r.clone());
        self.memo.clear();
        self.dirty = true;
        r
    }

    fn enqueue(&mut self, job: Job, manual: bool) -> bool {
        if self.running == Some(job) {
            return false;
        }
        if let Some(pos) = self.queue.iter().position(|(j, _)| *j == job) {
            if manual {
                // Move a waiting automatic lookup to the front.
                self.queue.remove(pos);
                self.queue.push_front((job, true));
                return true;
            }
            return false;
        }
        if !manual
            && self
                .failed
                .get(&job)
                .is_some_and(|(at, _)| at.elapsed() < RETRY_FAILED)
        {
            return false;
        }
        if self.queue.len() >= RDAP_QUEUE {
            if !manual {
                return false;
            }
            // Drop the newest automatic job to make room.
            if let Some(pos) = self.queue.iter().rposition(|(_, m)| !m) {
                self.queue.remove(pos);
            } else {
                return false;
            }
        }
        if manual {
            self.failed.remove(&job);
            let at = self.queue.iter().take_while(|(_, m)| *m).count();
            self.queue.insert(at, (job, true));
        } else {
            self.queue.push_back((job, false));
        }
        true
    }
}

/// What is kept on disk.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct DiskCache {
    networks: Vec<Registration>,
    autnums: Vec<AsRegistration>,
}

#[derive(Debug)]
struct Download {
    kind: DbKind,
    progress: Arc<geo::Progress>,
}

struct Shared {
    dir: Option<PathBuf>,
    config: Mutex<Config>,
    dbs: Mutex<Databases>,
    local: Mutex<Lru<IpAddr, Arc<AddressInfo>>>,
    local_pending: Mutex<HashSet<IpAddr>>,
    local_tx: Mutex<Option<Sender<IpAddr>>>,
    rdap: Mutex<RdapStore>,
    rdap_wake: Condvar,
    rdap_started: Mutex<bool>,
    download: Mutex<Option<Download>>,
    last_download: Mutex<Option<(DbKind, Option<String>)>>,
    last_update_check: Mutex<Option<Instant>>,
    /// Copy of what the manifest says about the last release check.
    update_check: Mutex<UpdateCheck>,
    repaint: Box<dyn Fn() + Send + Sync>,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").field("dir", &self.dir).finish()
    }
}

/// Address information service. Cheap to clone; all clones share state.
#[derive(Debug, Clone)]
pub struct Intel {
    shared: Arc<Shared>,
}

impl Intel {
    /// Start the service with files in the app's data folder.
    /// `repaint` is called from background threads when new answers arrive.
    pub fn new(config: Config, repaint: impl Fn() + Send + Sync + 'static) -> Intel {
        Intel::with_dir(
            crate::config::data_dir().map(|d| d.join("intel")),
            config,
            repaint,
        )
    }

    /// Start the service with files in `dir` (or nowhere, keeping nothing
    /// on disk, if `None`).
    pub fn with_dir(
        dir: Option<PathBuf>,
        config: Config,
        repaint: impl Fn() + Send + Sync + 'static,
    ) -> Intel {
        let config = config.repaired();
        let mut store = RdapStore::new(config.cache_entries as usize);
        let mut dbs = Databases::default();
        let mut update_check = UpdateCheck::default();
        if let Some(dir) = &dir {
            let manifest = geo::Manifest::load(dir);
            update_check = UpdateCheck {
                at: manifest.last_update_check,
                failed: manifest.last_check_failed,
                note: manifest.last_check_note.chars().take(300).collect(),
                running: false,
            };
            // Opened even when not in use, to report what is installed.
            dbs.open(dir);
            if !config.use_databases {
                dbs.city = None;
                dbs.asn = None;
            }
            load_disk_cache(dir, &mut store, &config);
        }
        Intel {
            shared: Arc::new(Shared {
                dir,
                config: Mutex::new(config),
                dbs: Mutex::new(dbs),
                local: Mutex::new(Lru::new(LOCAL_CACHE)),
                local_pending: Mutex::new(HashSet::new()),
                local_tx: Mutex::new(None),
                rdap: Mutex::new(store),
                rdap_wake: Condvar::new(),
                rdap_started: Mutex::new(false),
                download: Mutex::new(None),
                last_download: Mutex::new(None),
                last_update_check: Mutex::new(None),
                update_check: Mutex::new(update_check),
                repaint: Box::new(repaint),
            }),
        }
    }

    pub fn config(&self) -> Config {
        lock(&self.shared.config).clone()
    }

    /// Apply changed settings.
    pub fn set_config(&self, config: Config) {
        let config = config.repaired();
        let old = std::mem::replace(&mut *lock(&self.shared.config), config.clone());
        if old.use_databases != config.use_databases {
            self.reopen_databases();
        }
        let mut store = lock(&self.shared.rdap);
        if old.cache_entries != config.cache_entries {
            store.networks.set_capacity(config.cache_entries as usize);
            store.autnums.set_capacity(config.cache_entries as usize);
            store.memo.clear();
            store.dirty = true;
        }
        if old.rdap_cache_days != config.rdap_cache_days {
            store.memo.clear();
        }
        if !config.rdap {
            store.queue.clear();
        } else if !config.rdap_auto {
            store.queue.retain(|(_, manual)| *manual);
        }
        drop(store);
        self.shared.rdap_wake.notify_all();
    }

    fn reopen_databases(&self) {
        let use_dbs = lock(&self.shared.config).use_databases;
        let mut dbs = lock(&self.shared.dbs);
        if let Some(dir) = &self.shared.dir {
            dbs.open(dir);
        }
        if !use_dbs {
            dbs.city = None;
            dbs.asn = None;
        }
        drop(dbs);
        lock(&self.shared.local).clear();
        (self.shared.repaint)();
    }

    // -----------------------------------------------------------------------
    // Local facts

    /// What is known locally about `ip`, without waiting. If nothing is
    /// known yet a lookup is queued and `None` returned; the repaint
    /// callback runs when the answer is ready.
    pub fn get(&self, ip: IpAddr) -> Option<Arc<AddressInfo>> {
        if let Some(info) = lock(&self.shared.local).get(&ip) {
            return Some(info.clone());
        }
        self.queue_local(ip);
        None
    }

    /// What is known locally about `ip`, looking it up now if needed.
    /// May read the database files: call from a background thread, not
    /// the interface.
    pub fn lookup_now(&self, ip: IpAddr) -> Arc<AddressInfo> {
        if let Some(info) = lock(&self.shared.local).get(&ip) {
            return info.clone();
        }
        self.compute_local(ip)
    }

    /// Two-letter country code of `ip`, if known yet.
    pub fn country(&self, ip: IpAddr) -> Option<String> {
        self.get(ip)
            .and_then(|i| i.country_code().map(str::to_owned))
            .or_else(|| {
                self.registration(ip)
                    .map(|r| r.country.to_ascii_uppercase())
                    .filter(|c| c.len() == 2)
            })
    }

    /// AS number of `ip`, if known yet.
    pub fn asn(&self, ip: IpAddr) -> Option<u32> {
        self.get(ip).and_then(|i| i.asn())
    }

    /// Organisation that runs the network of `ip`, if known yet: from the
    /// ASN database, or else from a registration record.
    pub fn organisation(&self, ip: IpAddr) -> Option<String> {
        self.get(ip)
            .and_then(|i| i.organisation().map(str::to_owned))
            .or_else(|| {
                self.registration(ip)
                    .map(|r| r.organisation.clone())
                    .filter(|o| !o.is_empty())
            })
    }

    fn compute_local(&self, ip: IpAddr) -> Arc<AddressInfo> {
        let special = special::classify(ip);
        let global = special.as_ref().is_none_or(|s| s.global);
        let (location, network) = if global {
            lock(&self.shared.dbs).lookup(ip)
        } else {
            (None, None)
        };
        let kind = match &network {
            Some(n) => kind::guess(Some(n.number), &n.organisation),
            None => NetworkKind::Unknown,
        };
        let info = Arc::new(AddressInfo {
            ip,
            special,
            well_known: special::well_known(ip),
            location,
            network,
            kind,
        });
        lock(&self.shared.local).insert(ip, info.clone());
        info
    }

    fn queue_local(&self, ip: IpAddr) {
        {
            let mut pending = lock(&self.shared.local_pending);
            if pending.len() >= LOCAL_QUEUE || !pending.insert(ip) {
                return;
            }
        }
        let mut tx = lock(&self.shared.local_tx);
        let sender = tx.get_or_insert_with(|| self.start_local_worker());
        if sender.send(ip).is_err() {
            *tx = None;
            lock(&self.shared.local_pending).remove(&ip);
        }
    }

    fn start_local_worker(&self) -> Sender<IpAddr> {
        let (tx, rx): (Sender<IpAddr>, Receiver<IpAddr>) = mpsc::channel();
        let me = self.clone();
        let _ = thread::Builder::new()
            .name("wiresight-address-info".into())
            .spawn(move || {
                while let Ok(ip) = rx.recv() {
                    me.compute_local(ip);
                    lock(&me.shared.local_pending).remove(&ip);
                    // Batch repaints: one per burst.
                    if lock(&me.shared.local_pending).is_empty() {
                        (me.shared.repaint)();
                    }
                }
            });
        tx
    }

    /// Note the addresses currently in use: looks them up locally ahead of
    /// display, and queues automatic registration lookups if enabled.
    pub fn want(&self, ips: impl IntoIterator<Item = IpAddr>) {
        let config = self.config();
        let auto = config.rdap && config.rdap_auto;
        let at = now();
        let mut jobs = Vec::new();
        for ip in ips {
            let _ = self.get(ip);
            if auto && special::is_internet(ip) {
                jobs.push(ip);
            }
        }
        if !jobs.is_empty() {
            let mut store = lock(&self.shared.rdap);
            let mut added = false;
            for ip in jobs {
                if store.find(ip, config.rdap_cache_days, at).is_none() {
                    added |= store.enqueue(Job::Address(ip), false);
                }
            }
            drop(store);
            if added {
                self.start_rdap_worker();
                self.shared.rdap_wake.notify_all();
            }
        }
        self.maybe_update();
    }

    // -----------------------------------------------------------------------
    // Registration

    /// The cached registration record of the block `ip` is in.
    pub fn registration(&self, ip: IpAddr) -> Option<Arc<Registration>> {
        let days = lock(&self.shared.config).rdap_cache_days;
        lock(&self.shared.rdap).find(ip, days, now())
    }

    /// The cached registration record of an AS number.
    pub fn as_registration(&self, asn: u32) -> Option<Arc<AsRegistration>> {
        let days = lock(&self.shared.config).rdap_cache_days;
        let mut store = lock(&self.shared.rdap);
        store
            .autnums
            .get(&asn)
            .filter(|r| fresh(r.fetched_at, now(), days))
            .cloned()
    }

    /// Where a registration lookup for `ip` stands.
    pub fn rdap_state(&self, ip: IpAddr) -> RdapState {
        let days = lock(&self.shared.config).rdap_cache_days;
        let mut store = lock(&self.shared.rdap);
        let job = Job::Address(ip);
        if store.running == Some(job) {
            return RdapState::Running;
        }
        if store.queue.iter().any(|(j, _)| *j == job) {
            return RdapState::Queued;
        }
        if let Some(r) = store.find(ip, days, now()) {
            return RdapState::Done(r);
        }
        match store.failed.get(&job) {
            Some((_, e)) => RdapState::Failed(e.clone()),
            None => RdapState::None,
        }
    }

    /// Look up the registration of `ip` (and of `asn`, if given) now,
    /// ahead of automatic lookups. `refresh` ignores a cached answer.
    /// Returns false if registration lookups are turned off.
    pub fn request_registration(&self, ip: IpAddr, asn: Option<u32>, refresh: bool) -> bool {
        if !lock(&self.shared.config).rdap {
            return false;
        }
        let mut store = lock(&self.shared.rdap);
        if refresh {
            let keys: Vec<String> = store
                .networks
                .values()
                .filter(|r| r.contains(ip))
                .map(|r| RdapStore::network_key(r))
                .collect();
            for k in keys {
                store.networks.remove(&k);
            }
            store.memo.clear();
            if let Some(n) = asn {
                store.autnums.remove(&n);
            }
        }
        store.enqueue(Job::Address(ip), true);
        if let Some(n) = asn {
            store.enqueue(Job::As(n), true);
        }
        drop(store);
        self.start_rdap_worker();
        self.shared.rdap_wake.notify_all();
        true
    }

    /// Forget every cached registration answer, in memory and on disk.
    pub fn clear_cache(&self) {
        let mut store = lock(&self.shared.rdap);
        store.networks.clear();
        store.autnums.clear();
        store.memo.clear();
        store.failed.clear();
        store.dirty = true;
        drop(store);
        lock(&self.shared.local).clear();
        self.save_disk_cache();
        (self.shared.repaint)();
    }

    fn start_rdap_worker(&self) {
        let mut started = lock(&self.shared.rdap_started);
        if *started {
            return;
        }
        let me = self.clone();
        if thread::Builder::new()
            .name("wiresight-rdap".into())
            .spawn(move || me.rdap_worker())
            .is_ok()
        {
            *started = true;
        }
    }

    /// Takes the next job that may run now, waiting as needed.
    fn next_job(&self) -> (Job, bool) {
        let mut store = lock(&self.shared.rdap);
        loop {
            let config = lock(&self.shared.config).clone();
            store
                .recent
                .retain(|t| t.elapsed() < Duration::from_secs(60));
            let paused = store.paused_until.is_some_and(|until| now() < until);
            let can_auto = config.rdap
                && config.rdap_auto
                && !paused
                && store.recent.len() < config.rdap_per_minute as usize;
            let pick = store
                .queue
                .iter()
                .position(|(_, manual)| (*manual && config.rdap) || can_auto);
            if let Some(i) = pick
                && let Some((job, manual)) = store.queue.remove(i)
            {
                store.running = Some(job);
                if !manual {
                    store.recent.push_back(Instant::now());
                }
                return (job, manual);
            }
            let wait = if store.queue.is_empty() {
                Duration::from_secs(3600)
            } else {
                Duration::from_secs(2)
            };
            store = self
                .shared
                .rdap_wake
                .wait_timeout(store, wait)
                .map(|(g, _)| g)
                .unwrap_or_else(|e| e.into_inner().0);
        }
    }

    fn rdap_worker(&self) {
        let client = rdap::Client::new();
        loop {
            let (job, manual) = self.next_job();
            let days = lock(&self.shared.config).rdap_cache_days;
            // Another lookup may have covered this address meanwhile.
            let cached = match job {
                Job::Address(ip) => lock(&self.shared.rdap).find(ip, days, now()).is_some(),
                Job::As(n) => self.as_registration(n).is_some(),
            };
            let result = if cached {
                Ok(())
            } else {
                self.fetch(&client, job)
            };
            let mut store = lock(&self.shared.rdap);
            store.running = None;
            match result {
                Ok(()) => {
                    store.failed.remove(&job);
                }
                Err(e) => {
                    if let rdap::FetchError::RateLimited(wait) = e {
                        store.paused_until = Some(now() + wait);
                        if !manual {
                            // Try again after the pause.
                            store.queue.push_back((job, false));
                        }
                    }
                    let text = e.to_string();
                    store.last_error = Some(text.clone());
                    store.failed.insert(job, (Instant::now(), text));
                    if store.failed.len() > 4096 {
                        store.failed.clear();
                    }
                }
            }
            let dirty = std::mem::take(&mut store.dirty);
            drop(store);
            if dirty {
                self.save_disk_cache();
            }
            (self.shared.repaint)();
            if !cached {
                thread::sleep(RDAP_SPACING);
            }
        }
    }

    fn fetch(&self, client: &rdap::Client, job: Job) -> Result<(), rdap::FetchError> {
        let bootstrap = self.bootstrap(client);
        let base = match job {
            Job::Address(ip) => bootstrap.server_for_ip(ip).map(str::to_owned),
            Job::As(n) => bootstrap.server_for_asn(n).map(str::to_owned),
        }
        .unwrap_or_else(|| rdap::FALLBACK_BASE.to_owned());
        let url = match job {
            Job::Address(ip) => format!("{base}ip/{ip}"),
            Job::As(n) => format!("{base}autnum/{n}"),
        };
        lock(&self.shared.rdap).sent += 1;
        let (body, source) = client.rdap(&url)?;
        let at = now();
        match job {
            Job::Address(_) => {
                let r = rdap::parse_network(&body, &source, at).map_err(rdap::FetchError::Other)?;
                lock(&self.shared.rdap).insert_network(r);
            }
            Job::As(_) => {
                let r = rdap::parse_autnum(&body, &source, at).map_err(rdap::FetchError::Other)?;
                let mut store = lock(&self.shared.rdap);
                store.autnums.insert(r.number, Arc::new(r));
                store.dirty = true;
            }
        }
        Ok(())
    }

    /// The bootstrap, from memory, disk or IANA. Empty if unavailable.
    fn bootstrap(&self, client: &rdap::Client) -> rdap::Bootstrap {
        if let Some((b, at)) = &lock(&self.shared.rdap).bootstrap
            && fresh(*at, now(), BOOTSTRAP_DAYS as u32)
        {
            return b.clone();
        }
        let mut b = rdap::Bootstrap::default();
        let mut oldest = now();
        for (name, url) in rdap::BOOTSTRAP_FILES {
            let file = self
                .shared
                .dir
                .as_ref()
                .map(|d| d.join(format!("rdap-bootstrap-{name}.json")));
            let cached = file.as_ref().and_then(|f| {
                let age = std::fs::metadata(f)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())?;
                if age > Duration::from_secs(BOOTSTRAP_DAYS * 86_400) {
                    return None;
                }
                let text = std::fs::read_to_string(f).ok()?;
                Some((text, now().saturating_sub(age.as_secs())))
            });
            let text = match cached {
                Some((text, at)) => {
                    oldest = oldest.min(at);
                    Some(text)
                }
                None => match client.bootstrap(url) {
                    Ok(text) => {
                        if let Some(f) = &file {
                            let _ = crate::config::write_atomic(f, text.as_bytes());
                        }
                        Some(text)
                    }
                    Err(_) => None,
                },
            };
            if let Some(text) = text {
                b.add_file(&text);
            }
        }
        if !b.is_empty() {
            lock(&self.shared.rdap).bootstrap = Some((b.clone(), oldest));
        }
        b
    }

    fn save_disk_cache(&self) {
        let Some(dir) = &self.shared.dir else { return };
        let store = lock(&self.shared.rdap);
        let cache = DiskCache {
            networks: store
                .networks
                .iter_by_age()
                .into_iter()
                .map(|(_, r)| (**r).clone())
                .collect(),
            autnums: store
                .autnums
                .iter_by_age()
                .into_iter()
                .map(|(_, r)| (**r).clone())
                .collect(),
        };
        drop(store);
        if let Ok(json) = serde_json::to_vec(&cache) {
            let _ = crate::config::write_atomic(&dir.join("rdap-cache.json"), &json);
        }
    }

    // -----------------------------------------------------------------------
    // Databases

    /// Status of the databases, downloads and lookups, for Settings.
    pub fn status(&self) -> Status {
        let dbs = lock(&self.shared.dbs);
        let (city, asn) = (dbs.status[0].clone(), dbs.status[1].clone());
        drop(dbs);
        let download = lock(&self.shared.download)
            .as_ref()
            .map(|d| DownloadStatus {
                kind: d.kind,
                received: d.progress.received.load(Ordering::Relaxed),
                total: d.progress.total.load(Ordering::Relaxed),
            });
        let store = lock(&self.shared.rdap);
        Status {
            city,
            asn,
            download,
            last_download: lock(&self.shared.last_download).clone(),
            rdap_queued: store.queue.len() + usize::from(store.running.is_some()),
            rdap_sent: store.sent,
            rdap_cached: store.networks.len() + store.autnums.len(),
            local_cached: lock(&self.shared.local).len(),
            last_rdap_error: store.last_error.clone(),
            rdap_paused_until: store.paused_until.filter(|u| *u > now()),
            update_check: lock(&self.shared.update_check).clone(),
        }
    }

    /// True if either database is installed and in use.
    pub fn has_databases(&self) -> bool {
        let dbs = lock(&self.shared.dbs);
        dbs.city.is_some() || dbs.asn.is_some()
    }

    pub fn has_database(&self, kind: DbKind) -> bool {
        let mut dbs = lock(&self.shared.dbs);
        dbs.slot(kind).is_some()
    }

    /// Download the latest release of `kind` from db-ip.com on a
    /// background thread. Returns false if a download is already running
    /// or there is no data folder.
    pub fn download(&self, kind: DbKind) -> bool {
        let Some(dir) = self.shared.dir.clone() else {
            return false;
        };
        let mut slot = lock(&self.shared.download);
        if slot.is_some() {
            return false;
        }
        let progress = Arc::new(geo::Progress::default());
        *slot = Some(Download {
            kind,
            progress: progress.clone(),
        });
        drop(slot);
        *lock(&self.shared.last_download) = None;
        let me = self.clone();
        let spawned = thread::Builder::new()
            .name("wiresight-db-download".into())
            .spawn(move || {
                let result = me.download_now(kind, &dir, progress);
                *lock(&me.shared.download) = None;
                *lock(&me.shared.last_download) = Some((kind, result.err()));
                (me.shared.repaint)();
            });
        if spawned.is_err() {
            *lock(&self.shared.download) = None;
            return false;
        }
        true
    }

    fn download_now(
        &self,
        kind: DbKind,
        dir: &Path,
        progress: Arc<geo::Progress>,
    ) -> Result<(), String> {
        let (temp, release) = geo::download(kind, dir, now(), progress)?;
        self.install(kind, dir, &temp, &release)
    }

    /// Move a verified file into place and start using it.
    fn install(&self, kind: DbKind, dir: &Path, temp: &Path, release: &str) -> Result<(), String> {
        let path = dir.join(kind.file_name());
        {
            // Close the old file first: Windows will not replace an open one.
            let mut dbs = lock(&self.shared.dbs);
            *dbs.slot(kind) = None;
            let moved = std::fs::rename(temp, &path);
            if let Err(e) = moved {
                let _ = std::fs::remove_file(temp);
                drop(dbs);
                self.reopen_databases();
                return Err(format!("Could not put the file in place: {e}"));
            }
        }
        let mut manifest = geo::Manifest::load(dir);
        manifest.set(
            kind,
            Some(geo::Installed {
                release: release.to_owned(),
                downloaded_at: now(),
            }),
        );
        let saved = manifest.save(dir);
        self.reopen_databases();
        saved.map_err(|e| format!("Installed, but could not save its details: {e}"))
    }

    /// Stop a running download.
    pub fn cancel_download(&self) {
        if let Some(d) = lock(&self.shared.download).as_ref() {
            d.progress.cancel.store(true, Ordering::Relaxed);
        }
    }

    /// Delete an installed database.
    pub fn delete(&self, kind: DbKind) -> Result<(), String> {
        let Some(dir) = &self.shared.dir else {
            return Ok(());
        };
        {
            let mut dbs = lock(&self.shared.dbs);
            *dbs.slot(kind) = None;
            match std::fs::remove_file(dir.join(kind.file_name())) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    drop(dbs);
                    self.reopen_databases();
                    return Err(format!("Could not delete it: {e}"));
                }
            }
        }
        let mut manifest = geo::Manifest::load(dir);
        manifest.set(kind, None);
        let _ = manifest.save(dir);
        self.reopen_databases();
        Ok(())
    }

    /// With automatic updates on, check for newer releases once the chosen
    /// number of days has passed since the last check. Looks at most once
    /// a minute; does nothing until a database is installed.
    fn maybe_update(&self) {
        let config = self.config();
        if !config.auto_update || self.shared.dir.is_none() {
            return;
        }
        {
            let mut last = lock(&self.shared.last_update_check);
            if last.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
                return;
            }
            *last = Some(Instant::now());
        }
        let check = lock(&self.shared.update_check).clone();
        let due = config
            .next_update_check(check.at, check.failed)
            .is_some_and(|next| now() >= next);
        let installed = {
            let dbs = lock(&self.shared.dbs);
            dbs.status.iter().any(|s| s.installed)
        };
        if due && installed && !check.running {
            self.check_for_updates();
        }
    }

    /// Look for a newer release of each installed database now, and
    /// download it if there is one. DB-IP publishes once a month, so a file
    /// is only fetched when a later month's release exists. Returns false
    /// when a download or check is already running, or there is no data
    /// folder.
    pub fn check_for_updates(&self) -> bool {
        let Some(dir) = self.shared.dir.clone() else {
            return false;
        };
        let progress = Arc::new(geo::Progress::default());
        {
            let mut slot = lock(&self.shared.download);
            let mut check = lock(&self.shared.update_check);
            if slot.is_some() || check.running {
                return false;
            }
            check.running = true;
            *slot = Some(Download {
                kind: DbKind::City,
                progress: progress.clone(),
            });
        }
        let me = self.clone();
        let spawned = thread::Builder::new()
            .name("wiresight-db-check".into())
            .spawn(move || me.run_update_check(&dir, progress));
        if spawned.is_err() {
            *lock(&self.shared.download) = None;
            lock(&self.shared.update_check).running = false;
            return false;
        }
        (self.shared.repaint)();
        true
    }

    fn run_update_check(&self, dir: &Path, progress: Arc<geo::Progress>) {
        let at = now();
        let manifest = geo::Manifest::load(dir);
        let installed: Vec<(DbKind, String)> = DbKind::ALL
            .into_iter()
            .filter(|k| dir.join(k.file_name()).exists())
            .map(|k| {
                (
                    k,
                    manifest
                        .get(k)
                        .map(|i| i.release.clone())
                        .unwrap_or_default(),
                )
            })
            .collect();
        let mut notes = Vec::new();
        let mut failed = false;
        for (kind, release) in installed {
            if let Some(d) = lock(&self.shared.download).as_mut() {
                d.kind = kind;
            }
            progress.received.store(0, Ordering::Relaxed);
            progress.total.store(0, Ordering::Relaxed);
            // A file without a known release counts as old.
            let result =
                geo::download_newer(kind, dir, at, progress.clone(), &release).and_then(|found| {
                    match found {
                        Some((temp, new)) => {
                            self.install(kind, dir, &temp, &new).map(|()| Some(new))
                        }
                        None => Ok(None),
                    }
                });
            match result {
                Ok(Some(new)) => notes.push(format!("{}: downloaded release {new}.", kind.label())),
                Ok(None) if release.is_empty() => {
                    notes.push(format!("{}: no newer release found.", kind.label()));
                }
                Ok(None) => notes.push(format!(
                    "{}: release {release} is the latest.",
                    kind.label()
                )),
                Err(e) => {
                    failed = true;
                    notes.push(format!("{}: {e}", kind.label()));
                    *lock(&self.shared.last_download) = Some((kind, Some(e)));
                }
            }
            if progress.cancel.load(Ordering::Relaxed) {
                break;
            }
        }
        let note: String = notes.join(" ").chars().take(300).collect();
        // Installing rewrote the manifest: read it again before saving.
        let mut manifest = geo::Manifest::load(dir);
        manifest.last_update_check = at;
        manifest.last_check_failed = failed;
        manifest.last_check_note = note.clone();
        let _ = manifest.save(dir);
        *lock(&self.shared.update_check) = UpdateCheck {
            at,
            failed,
            note,
            running: false,
        };
        *lock(&self.shared.download) = None;
        (self.shared.repaint)();
    }
}

fn load_disk_cache(dir: &Path, store: &mut RdapStore, config: &Config) {
    let Ok(bytes) = std::fs::read(dir.join("rdap-cache.json")) else {
        return;
    };
    // A damaged or hostile cache file is ignored.
    if bytes.len() > 64 * 1024 * 1024 {
        return;
    }
    let Ok(cache) = serde_json::from_slice::<DiskCache>(&bytes) else {
        return;
    };
    let at = now();
    // Stored oldest use first, so inserting in order keeps recency.
    for r in cache.networks {
        if fresh(r.fetched_at, at, config.rdap_cache_days) && r.start.is_some() {
            let key = RdapStore::network_key(&r);
            store.networks.insert(key, Arc::new(r));
        }
    }
    for r in cache.autnums {
        if fresh(r.fetched_at, at, config.rdap_cache_days) {
            store.autnums.insert(r.number, Arc::new(r));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mmdb::Value;
    use super::mmdb::writer::{build, map, text};
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("wiresight-intel-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    fn registration(start: &str, end: &str, fetched_at: u64) -> Registration {
        Registration {
            handle: format!("{start}-{end}"),
            organisation: "Example Org".into(),
            country: "nl".into(),
            start: start.parse().ok(),
            end: end.parse().ok(),
            fetched_at,
            ..Registration::default()
        }
    }

    #[test]
    fn freshness_follows_the_ttl() {
        assert!(fresh(1000, 1000, 1));
        assert!(fresh(1000, 1000 + 86_399, 1));
        assert!(!fresh(1000, 1000 + 86_400, 1));
        // A clock that went backwards does not expire everything.
        assert!(fresh(5000, 1000, 1));
    }

    #[test]
    fn store_finds_most_specific_fresh_block() {
        let t = now();
        let mut store = RdapStore::new(100);
        store.insert_network(registration("10.0.0.0", "10.255.255.255", t));
        store.insert_network(registration("10.1.0.0", "10.1.255.255", t));
        store.insert_network(registration("192.0.2.0", "192.0.2.255", t - 40 * 86_400));
        let ip: IpAddr = "10.1.2.3".parse().expect("ip");
        let found = store.find(ip, 30, t).expect("found");
        assert_eq!(found.handle, "10.1.0.0-10.1.255.255");
        // Memoised answer is the same.
        assert_eq!(store.find(ip, 30, t).expect("found").handle, found.handle);
        // Expired entries are not used.
        assert!(
            store
                .find("192.0.2.1".parse().expect("ip"), 30, t)
                .is_none()
        );
        // A longer lifetime (set_config clears the memo) makes it usable.
        store.memo.clear();
        assert!(
            store
                .find("192.0.2.1".parse().expect("ip"), 60, t)
                .is_some()
        );
    }

    #[test]
    fn store_cache_is_bounded() {
        let t = now();
        let mut store = RdapStore::new(100);
        for i in 0..1000u32 {
            let a = std::net::Ipv4Addr::from(i << 8);
            let b = std::net::Ipv4Addr::from((i << 8) | 255);
            store.insert_network(registration(&a.to_string(), &b.to_string(), t));
        }
        assert!(store.networks.len() <= 100);
    }

    #[test]
    fn queue_prefers_manual_and_skips_recent_failures() {
        let mut store = RdapStore::new(10);
        let a = Job::Address("1.1.1.1".parse().expect("ip"));
        let b = Job::Address("2.2.2.2".parse().expect("ip"));
        assert!(store.enqueue(a, false));
        assert!(!store.enqueue(a, false));
        assert!(store.enqueue(b, true));
        assert_eq!(store.queue.front(), Some(&(b, true)));
        // A manual request moves a waiting automatic one forward.
        assert!(store.enqueue(a, true));
        assert_eq!(store.queue.front(), Some(&(a, true)));
        store.queue.clear();
        store.failed.insert(a, (Instant::now(), "x".into()));
        assert!(!store.enqueue(a, false));
        assert!(store.enqueue(a, true));
        for i in 0..1000u32 {
            store.enqueue(Job::As(i), false);
        }
        assert!(store.queue.len() <= RDAP_QUEUE);
    }

    #[test]
    fn disk_cache_round_trips_and_drops_expired() {
        let dir = temp_dir("cache");
        let t = now();
        let config = Config::default();
        let intel = Intel::with_dir(Some(dir.clone()), config.clone(), || {});
        {
            let mut store = lock(&intel.shared.rdap);
            store.insert_network(registration("198.51.100.0", "198.51.100.255", t));
            store.insert_network(registration(
                "203.0.113.0",
                "203.0.113.255",
                t - 400 * 86_400,
            ));
        }
        intel.save_disk_cache();
        let again = Intel::with_dir(Some(dir.clone()), config, || {});
        let r = again
            .registration("198.51.100.7".parse().expect("ip"))
            .expect("cached");
        assert_eq!(r.organisation, "Example Org");
        assert!(
            again
                .registration("203.0.113.7".parse().expect("ip"))
                .is_none()
        );
        assert_eq!(
            again.country("198.51.100.7".parse().expect("ip")),
            Some("NL".into())
        );
        again.clear_cache();
        let third = Intel::with_dir(Some(dir.clone()), Config::default(), || {});
        assert!(
            third
                .registration("198.51.100.7".parse().expect("ip"))
                .is_none()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_lookups_use_installed_databases() {
        let dir = temp_dir("local");
        let city = map(&[(
            "country",
            map(&[
                ("iso_code", text("JP")),
                ("names", map(&[("en", text("Japan"))])),
            ]),
        )]);
        std::fs::write(
            dir.join(DbKind::City.file_name()),
            build(&[("1.0.0.0/8", city)], 24, "DBIP-City-Lite"),
        )
        .expect("write");
        let asn = map(&[
            ("autonomous_system_number", Value::Uint(13335)),
            ("autonomous_system_organization", text("Cloudflare, Inc.")),
        ]);
        std::fs::write(
            dir.join(DbKind::Asn.file_name()),
            build(&[("1.1.1.0/24", asn)], 32, "DBIP-ASN-Lite"),
        )
        .expect("write");
        let intel = Intel::with_dir(Some(dir.clone()), Config::default(), || {});
        assert!(intel.has_databases());
        let info = intel.lookup_now("1.1.1.1".parse().expect("ip"));
        assert_eq!(info.country_code(), Some("JP"));
        assert_eq!(info.asn(), Some(13335));
        assert_eq!(info.organisation(), Some("Cloudflare, Inc."));
        assert_eq!(info.kind, NetworkKind::Cdn);
        assert_eq!(info.well_known, Some("Cloudflare DNS (1.1.1.1)"));
        assert!(info.is_internet());
        // Private addresses are explained, not looked up.
        let private = intel.lookup_now("192.168.1.10".parse().expect("ip"));
        assert_eq!(
            private.special.as_ref().map(|s| s.name),
            Some("Private network")
        );
        assert!(private.location.is_none());
        let status = intel.status();
        assert!(status.city.installed && status.asn.installed);
        assert!(status.city.size > 0);

        // The background path gets the same answer.
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let bg = Intel::with_dir(Some(dir.clone()), Config::default(), move || {
            let _ = lock(&tx).send(());
        });
        let ip: IpAddr = "1.2.3.4".parse().expect("ip");
        assert!(bg.get(ip).is_none());
        rx.recv_timeout(Duration::from_secs(10)).expect("repaint");
        assert_eq!(
            bg.get(ip).and_then(|i| i.country_code().map(str::to_owned)),
            Some("JP".into())
        );

        // Turning the databases off stops using them; deleting removes them.
        intel.set_config(Config {
            use_databases: false,
            ..Config::default()
        });
        assert!(!intel.has_databases());
        assert!(
            intel
                .lookup_now("1.1.1.1".parse().expect("ip"))
                .location
                .is_none()
        );
        intel.set_config(Config::default());
        assert!(intel.has_database(DbKind::City));
        intel.delete(DbKind::City).expect("delete");
        assert!(!intel.has_database(DbKind::City));
        assert!(!dir.join(DbKind::City.file_name()).exists());
        assert!(intel.has_database(DbKind::Asn));
        drop((intel, bg));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_replaces_an_open_database() {
        let dir = temp_dir("install");
        let asn = |n: u128| map(&[("autonomous_system_number", Value::Uint(n))]);
        std::fs::write(
            dir.join(DbKind::Asn.file_name()),
            build(&[("1.0.0.0/8", asn(1))], 24, "DBIP-ASN-Lite"),
        )
        .expect("write");
        let intel = Intel::with_dir(Some(dir.clone()), Config::default(), || {});
        assert_eq!(
            intel.lookup_now("1.2.3.4".parse().expect("ip")).asn(),
            Some(1)
        );
        let temp = dir.join("new.download");
        std::fs::write(&temp, build(&[("1.0.0.0/8", asn(2))], 24, "DBIP-ASN-Lite")).expect("write");
        intel
            .install(DbKind::Asn, &dir, &temp, "2026-12")
            .expect("install");
        assert_eq!(
            intel.lookup_now("1.2.3.4".parse().expect("ip")).asn(),
            Some(2)
        );
        assert_eq!(intel.status().asn.release, "2026-12");
        drop(intel);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_folder_means_nothing_on_disk() {
        let intel = Intel::with_dir(None, Config::default(), || {});
        assert!(!intel.download(DbKind::City));
        assert!(intel.delete(DbKind::City).is_ok());
        let info = intel.lookup_now("8.8.8.8".parse().expect("ip"));
        assert_eq!(info.well_known, Some("Google Public DNS"));
        assert!(info.location.is_none());
    }

    #[test]
    fn config_is_clamped() {
        let c = Config {
            rdap_per_minute: 0,
            rdap_cache_days: 9999,
            cache_entries: 1,
            ..Config::default()
        }
        .repaired();
        assert_eq!(c.rdap_per_minute, 1);
        assert_eq!(c.rdap_cache_days, 365);
        assert_eq!(c.cache_entries, 100);
        assert_eq!(c.update_days, 30);
        let c = Config {
            update_days: 500,
            ..Config::default()
        }
        .repaired();
        assert_eq!(c.update_days, 90);
    }

    #[test]
    fn old_monthly_setting_becomes_a_30_day_check() {
        let on: Config = serde_json::from_str(r#"{"monthly_update":true}"#).expect("json");
        assert!(on.auto_update);
        assert_eq!(on.update_days, 30);
        let off: Config = serde_json::from_str(r#"{"monthly_update":false}"#).expect("json");
        assert!(!off.auto_update);
        let saved = serde_json::to_string(&on).expect("json");
        assert!(!saved.contains("monthly_update"), "{saved}");
        assert!(saved.contains("\"auto_update\":true"), "{saved}");
    }

    #[test]
    fn checks_fall_due_after_the_chosen_days() {
        let day = 86_400;
        let mut c = Config::default();
        assert_eq!(c.next_update_check(0, false), None);
        c.auto_update = true;
        c.update_days = 7;
        // Never checked: due at once.
        assert_eq!(c.next_update_check(0, false), Some(7 * day));
        assert_eq!(c.next_update_check(10 * day, false), Some(17 * day));
        // A failed check is tried again the next day.
        assert_eq!(c.next_update_check(10 * day, true), Some(11 * day));
    }

    #[test]
    fn check_finds_the_installed_release_is_the_latest_without_asking() {
        let dir = temp_dir("check");
        let asn = map(&[("autonomous_system_number", Value::Uint(1))]);
        std::fs::write(
            dir.join(DbKind::Asn.file_name()),
            build(&[("1.0.0.0/8", asn)], 24, "DBIP-ASN-Lite"),
        )
        .expect("write");
        let (y, m) = geo::year_month(now());
        let current = format!("{y:04}-{m:02}");
        let mut manifest = geo::Manifest::default();
        manifest.set(
            DbKind::Asn,
            Some(geo::Installed {
                release: current.clone(),
                downloaded_at: 1,
            }),
        );
        manifest.save(&dir).expect("manifest");
        let intel = Intel::with_dir(Some(dir.clone()), Config::default(), || {});
        assert_eq!(intel.status().update_check.at, 0);
        assert!(intel.check_for_updates());
        let deadline = Instant::now() + Duration::from_secs(20);
        while intel.status().update_check.running {
            assert!(Instant::now() < deadline, "check did not finish");
            thread::sleep(Duration::from_millis(20));
        }
        let check = intel.status().update_check;
        assert!(check.at > 0);
        assert!(!check.failed, "{}", check.note);
        assert!(check.note.contains("is the latest"), "{}", check.note);
        assert!(intel.status().download.is_none());
        // Kept on disk for the next start.
        let again = Intel::with_dir(Some(dir.clone()), Config::default(), || {});
        assert_eq!(again.status().update_check.at, check.at);
        assert_eq!(again.status().asn.release, current);
        drop((intel, again));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
