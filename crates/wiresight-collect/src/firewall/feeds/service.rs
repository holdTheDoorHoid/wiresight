//! The threat-list thread: downloads lists that are on when they are due,
//! keeps a copy of each under `%LOCALAPPDATA%\Wiresight\threat-lists`, and
//! rebuilds the lookup index and the block set.
//!
//! Nothing is downloaded unless the user turned a list on. Downloads go
//! straight to the list's provider over HTTPS, never follow redirects,
//! stop at a size cap and are read as hostile input. Only the request
//! itself (and a `Last-Modified` date to skip unchanged lists) is sent.

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

use super::custom::{self, CUSTOM};
use super::parse::{parse_hosts, parse_ip_list};
use super::{
    BlockSet, FEEDS, Feed, FeedStatus, Format, ListData, Settings, ThreatIndex, block_set, feed,
};
use crate::config::{data_dir, write_atomic};
use crate::crowdsec::{self, BLOCKLIST};

/// How often the thread looks for lists that are due.
const TICK: Duration = Duration::from_secs(60);
/// After a failed download, try again after this long (or the list's own
/// interval, if shorter).
const RETRY_SECS: u64 = 3 * 3600;
/// After a manual "update now", the soonest another manual one is sent.
const MANUAL_GAP_SECS: u64 = 60;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Folder the lists are kept in.
pub fn lists_dir() -> Option<PathBuf> {
    data_dir().map(|d| d.join("threat-lists"))
}

enum Msg {
    Settings(Settings),
    UpdateNow(&'static str),
    Delete(&'static str),
    /// A list kept by another service (the CrowdSec engine link); `None`
    /// takes it away.
    External(&'static Feed, Option<Arc<ListData>>, Box<FeedStatus>),
    Wake,
}

struct Shared {
    settings: Mutex<Settings>,
    status: Mutex<BTreeMap<&'static str, FeedStatus>>,
    index: Mutex<Arc<ThreatIndex>>,
    /// `None` until saved lists have been read at start-up.
    blocks: Mutex<Option<Arc<BlockSet>>>,
    revision: AtomicU64,
    stop: std::sync::atomic::AtomicBool,
    dir: Option<PathBuf>,
    /// The address-lookup databases' folder, for your own list's countries
    /// and network owners.
    intel: Option<PathBuf>,
    on_change: Box<dyn Fn() + Send + Sync>,
}

impl Shared {
    fn changed(&self) {
        self.revision.fetch_add(1, Ordering::Relaxed);
        (self.on_change)();
    }

    fn save_status(&self) {
        let Some(dir) = &self.dir else { return };
        let status = lock(&self.status).clone();
        if let Ok(json) = serde_json::to_vec_pretty(&status) {
            let _ = write_atomic(&dir.join("status.json"), &json);
        }
    }

    fn set_status(&self, id: &'static str, change: impl FnOnce(&mut FeedStatus)) {
        change(lock(&self.status).entry(id).or_default());
        self.changed();
    }
}

/// The interface's handle to the threat-list thread. Dropping it stops
/// the thread.
pub struct FeedService {
    shared: Arc<Shared>,
    tx: SyncSender<Msg>,
}

impl std::fmt::Debug for FeedService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FeedService").finish_non_exhaustive()
    }
}

impl FeedService {
    /// Start the thread. Saved lists are read in the background; until
    /// then [`FeedService::blocks`] is `None`. `on_change` runs on the
    /// thread whenever something shown has changed.
    pub fn start(
        settings: Settings,
        on_change: impl Fn() + Send + Sync + 'static,
    ) -> Result<FeedService, crate::Error> {
        Self::start_in(lists_dir(), settings, on_change)
    }

    fn start_in(
        dir: Option<PathBuf>,
        settings: Settings,
        on_change: impl Fn() + Send + Sync + 'static,
    ) -> Result<FeedService, crate::Error> {
        let status: BTreeMap<String, FeedStatus> = dir
            .as_ref()
            .and_then(|d| std::fs::read(d.join("status.json")).ok())
            .filter(|bytes| bytes.len() < 1024 * 1024)
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        // Only known lists; anything else in the file is ignored.
        let status = status
            .into_iter()
            .filter_map(|(id, s)| feed(&id).map(|f| (f.id, s)))
            .collect();
        let shared = Arc::new(Shared {
            settings: Mutex::new(settings),
            status: Mutex::new(status),
            index: Mutex::new(Arc::new(ThreatIndex::default())),
            blocks: Mutex::new(None),
            revision: AtomicU64::new(1),
            stop: std::sync::atomic::AtomicBool::new(false),
            intel: dir
                .as_ref()
                .and_then(|d| d.parent())
                .map(|p| p.join("intel")),
            dir,
            on_change: Box::new(on_change),
        });
        let (tx, rx) = sync_channel(64);
        let thread_shared = shared.clone();
        thread::Builder::new()
            .name("wiresight-threat-lists".into())
            .spawn(move || run(thread_shared, rx))?;
        Ok(FeedService { shared, tx })
    }

    fn send(&self, msg: Msg) {
        match self.tx.try_send(msg) {
            Ok(()) | Err(TrySendError::Disconnected(_) | TrySendError::Full(_)) => {}
        }
    }

    /// Changes bump this number.
    pub fn revision(&self) -> u64 {
        self.shared.revision.load(Ordering::Relaxed)
    }

    pub fn set_settings(&self, settings: Settings) {
        *lock(&self.shared.settings) = settings.clone();
        self.send(Msg::Settings(settings));
    }

    /// Download a list now (if the provider's minimum gap allows).
    pub fn update_now(&self, id: &str) {
        if let Some(feed) = feed(id) {
            self.send(Msg::UpdateNow(feed.id));
        }
    }

    /// Hand over a list kept elsewhere (the CrowdSec engine link), or
    /// take it away with `None`. It is used as if turned on.
    pub fn set_external(
        &self,
        feed: &'static Feed,
        data: Option<Arc<ListData>>,
        status: FeedStatus,
    ) {
        self.send(Msg::External(feed, data, Box::new(status)));
    }

    /// Delete a list's saved copy and status.
    pub fn delete(&self, id: &str) {
        if let Some(feed) = feed(id) {
            self.send(Msg::Delete(feed.id));
        }
    }

    pub fn status(&self) -> BTreeMap<&'static str, FeedStatus> {
        lock(&self.shared.status).clone()
    }

    pub fn index(&self) -> Arc<ThreatIndex> {
        lock(&self.shared.index).clone()
    }

    /// Addresses to block; `None` until saved lists have been read.
    pub fn blocks(&self) -> Option<Arc<BlockSet>> {
        lock(&self.shared.blocks).clone()
    }

    /// Where the lists are kept.
    pub fn folder(&self) -> Option<PathBuf> {
        self.shared.dir.clone()
    }
}

impl Drop for FeedService {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        self.send(Msg::Wake);
    }
}

fn file_for(dir: &Path, feed: &Feed) -> PathBuf {
    dir.join(format!("{}.txt", feed.id))
}

/// Read a downloaded (or saved) list.
pub(crate) fn read_list(feed: &Feed, bytes: &[u8]) -> Result<(ListData, FeedStatus), String> {
    if bytes.len() as u64 > feed.max_bytes {
        return Err("The list is larger than expected.".into());
    }
    let text = String::from_utf8_lossy(bytes);
    let mut status = FeedStatus {
        bytes: bytes.len() as u64,
        ..FeedStatus::default()
    };
    let data = match feed.format {
        Format::Addresses => {
            let list = parse_ip_list(&text, feed.max_entries)?;
            status.entries = list.entries;
            status.addresses = list.set.v4_addresses();
            status.private = list.private;
            status.skipped = list.skipped;
            ListData {
                ranges: list.set,
                ..ListData::default()
            }
        }
        Format::HostNames => {
            let list = parse_hosts(&text, feed.max_entries)?;
            status.entries = list.domains.len();
            status.skipped = list.skipped;
            ListData {
                domains: list.domains,
                ..ListData::default()
            }
        }
    };
    if status.entries == 0 && !feed.may_be_empty {
        return Err("The list came back empty.".into());
    }
    Ok((data, status))
}

fn agent() -> Agent {
    Agent::config_builder()
        .https_only(true)
        // Lists are fetched from the exact URL; a redirect is an error.
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(20)))
        .timeout_global(Some(Duration::from_secs(5 * 60)))
        .user_agent("Wiresight")
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .into()
}

enum Fetched {
    NotModified,
    Body {
        bytes: Vec<u8>,
        last_modified: Option<String>,
    },
}

/// Where a list is downloaded from.
struct Source {
    urls: Vec<String>,
    /// An `Authorization` header value (HTTP basic authentication).
    auth: Option<String>,
}

/// The URLs of `feed`, and its login if it needs one.
fn source(feed: &Feed, settings: &Settings) -> Result<Source, String> {
    if feed.id != BLOCKLIST.id {
        return Ok(Source {
            urls: feed.urls.iter().map(|u| (*u).to_owned()).collect(),
            auth: None,
        });
    }
    let url = settings.crowdsec_url.trim();
    if url.is_empty() {
        return Err(
            "Give the blocklist integration's address in Settings › Firewall › CrowdSec.".into(),
        );
    }
    crowdsec::check_blocklist_url(url)?;
    let (user, password) = crowdsec::blocklist_login().ok_or(
        "Save the blocklist integration's username and password in Settings › Firewall › \
         CrowdSec.",
    )?;
    Ok(Source {
        urls: vec![url.to_owned()],
        auth: Some(crowdsec::basic_auth(&user, &password)),
    })
}

/// Download every URL of `feed`. Returns an error and whether automatic
/// updates should pause (the provider refused).
fn fetch(
    feed: &Feed,
    source: &Source,
    last_modified: Option<&str>,
) -> Result<Fetched, (String, bool)> {
    let agent = agent();
    let mut bytes = Vec::new();
    let mut modified = None;
    // Conditional requests only make sense when there is one file.
    let conditional = source.urls.len() == 1;
    for url in &source.urls {
        let url = url.as_str();
        let mut request = agent.get(url);
        if conditional && let Some(date) = last_modified {
            request = request.header("if-modified-since", date);
        }
        if let Some(auth) = &source.auth {
            request = request.header("authorization", auth.as_str());
        }
        let host = url
            .strip_prefix("https://")
            .and_then(|r| r.split('/').next())
            .unwrap_or(url);
        let mut response = request
            .call()
            .map_err(|e| (format!("Could not reach {host}: {e}"), false))?;
        let status = response.status().as_u16();
        match status {
            200 => {}
            304 if conditional => return Ok(Fetched::NotModified),
            401 | 403 if source.auth.is_some() => {
                return Err((
                    format!(
                        "{host} refused the username or password (HTTP {status}). Check them in \
                         Settings › Firewall › CrowdSec. Automatic updates are paused."
                    ),
                    true,
                ));
            }
            401 | 403 | 404 | 410 | 451 => {
                return Err((
                    format!(
                        "{host} refused the download (HTTP {status}). The list may have moved \
                         or now needs an account. Automatic updates are paused."
                    ),
                    true,
                ));
            }
            429 => {
                return Err((
                    format!(
                        "{host} asked Wiresight to slow down (HTTP 429). Automatic updates are \
                         paused."
                    ),
                    true,
                ));
            }
            300..=399 => {
                return Err((
                    format!("{host} sent the download elsewhere (HTTP {status}); not followed."),
                    false,
                ));
            }
            code => return Err((format!("{host} answered with HTTP {code}."), false)),
        }
        if modified.is_none() {
            modified = response
                .headers()
                .get("last-modified")
                .and_then(|v| v.to_str().ok())
                .filter(|v| v.len() < 64 && v.is_ascii())
                .map(str::to_owned);
        }
        let room = feed.max_bytes.saturating_sub(bytes.len() as u64);
        let mut part = Vec::new();
        response
            .body_mut()
            .with_config()
            .limit(room.saturating_add(1))
            .reader()
            .take(room.saturating_add(1))
            .read_to_end(&mut part)
            .map_err(|e| (format!("The download from {host} broke off: {e}"), false))?;
        if part.len() as u64 > room {
            return Err(("The list is larger than expected; not used.".into(), false));
        }
        bytes.extend_from_slice(&part);
        bytes.push(b'\n');
    }
    Ok(Fetched::Body {
        bytes,
        last_modified: modified,
    })
}

/// Thread state: the lists read so far.
struct Lists {
    data: HashMap<&'static str, Arc<ListData>>,
    /// Your own list, with what it was read from.
    custom: Option<(custom::Key, Arc<ListData>)>,
    /// Lists kept by other services (the CrowdSec engine link).
    external: BTreeMap<&'static str, (&'static Feed, Arc<ListData>)>,
}

impl Lists {
    /// Read your own list again if it is on and its file (or the
    /// databases) changed, or forget it if it is off. Returns true if
    /// anything changed.
    fn refresh_custom(&mut self, shared: &Shared, force: bool) -> bool {
        let settings = lock(&shared.settings).clone();
        if !settings.choice(&CUSTOM).on {
            let had = self.custom.take().is_some();
            let status = lock(&shared.status).remove(CUSTOM.id).is_some();
            return had || status;
        }
        let path = settings.custom_file();
        let key = custom::Key::of(&path, shared.intel.as_deref());
        if !force && self.custom.as_ref().is_some_and(|(k, _)| *k == key) {
            return false;
        }
        let now = unix_now();
        let (data, status) = match custom::load(&path, shared.intel.as_deref()) {
            Ok((data, status)) => (
                data,
                FeedStatus {
                    last_try: Some(now),
                    last_ok: Some(now),
                    ..status
                },
            ),
            Err(error) => (
                ListData::default(),
                FeedStatus {
                    last_try: Some(now),
                    error: Some(error),
                    ..FeedStatus::default()
                },
            ),
        };
        self.custom = Some((key, Arc::new(data)));
        lock(&shared.status).insert(CUSTOM.id, status);
        true
    }

    fn load(&mut self, shared: &Shared, feed: &'static Feed) {
        if self.data.contains_key(feed.id) {
            return;
        }
        let Some(dir) = &shared.dir else { return };
        let path = file_for(dir, feed);
        let Ok(bytes) = std::fs::read(&path) else {
            return;
        };
        match read_list(feed, &bytes) {
            Ok((data, counts)) => {
                self.data.insert(feed.id, Arc::new(data));
                let mut status = lock(&shared.status);
                let s = status.entry(feed.id).or_default();
                s.entries = counts.entries;
                s.addresses = counts.addresses;
                s.bytes = counts.bytes;
                s.private = counts.private;
                s.skipped = counts.skipped;
                s.loaded = true;
            }
            Err(e) => {
                let mut status = lock(&shared.status);
                let s = status.entry(feed.id).or_default();
                s.loaded = false;
                s.error = Some(format!("The saved copy could not be read: {e}"));
            }
        }
    }

    /// Rebuild the index and block set from the current settings.
    fn publish(&mut self, shared: &Shared) {
        let settings = lock(&shared.settings).clone();
        for feed in FEEDS.iter().chain([&BLOCKLIST]) {
            if settings.choice(feed).on {
                self.load(shared, feed);
            } else {
                // Free the memory of lists that are off.
                self.data.remove(feed.id);
            }
        }
        self.refresh_custom(shared, false);
        let exceptions = settings.exception_set();
        // Your own list comes first, so it keeps its entries if the block
        // limit is reached, then the CrowdSec engine's decisions and
        // blocklist.
        let custom = self.custom.as_ref().map(|(_, d)| (&CUSTOM, d.clone()));
        let all: Vec<(&'static Feed, Arc<ListData>)> = custom
            .into_iter()
            .chain(self.external.values().map(|(f, d)| (*f, d.clone())))
            .chain(
                std::iter::once(&BLOCKLIST)
                    .chain(FEEDS.iter())
                    .filter_map(|feed| self.data.get(feed.id).map(|d| (feed, d.clone()))),
            )
            .collect();
        let choice = |feed: &Feed| {
            let mut choice = settings.choice(feed);
            // Lists from other services are on while they are handed over.
            if self.external.contains_key(feed.id) {
                choice.on = true;
            }
            choice
        };
        let index = ThreatIndex::new(
            all.iter().map(|(feed, d)| (*feed, choice(feed), d.clone())),
            exceptions.clone(),
        );
        let blocks = block_set(
            all.iter().filter_map(|(feed, d)| {
                let choice = choice(feed);
                (choice.on && choice.block).then_some((*feed, &**d))
            }),
            &exceptions,
        );
        *lock(&shared.index) = Arc::new(index);
        let changed = lock(&shared.blocks).as_deref() != Some(&blocks);
        if changed {
            *lock(&shared.blocks) = Some(Arc::new(blocks));
        }
        shared.changed();
    }
}

/// Whether `feed` should be downloaded now.
pub(crate) fn due(feed: &Feed, settings: &Settings, status: &FeedStatus, now: u64) -> bool {
    if !settings.choice(feed).on || status.paused {
        return false;
    }
    let Some(last) = status.last_try else {
        return true;
    };
    let interval = u64::from(settings.interval_hours(feed)) * 3600;
    let wait = if status.error.is_some() {
        interval.min(RETRY_SECS)
    } else {
        interval
    };
    // Never closer together than the provider allows.
    let wait = wait.max(u64::from(feed.min_hours) * 3600);
    now >= last.saturating_add(wait) || now < last
}

fn download(shared: &Shared, lists: &mut Lists, feed: &'static Feed) {
    let now = unix_now();
    let last_modified = lock(&shared.status)
        .get(feed.id)
        .filter(|s| s.loaded)
        .and_then(|s| s.last_modified.clone());
    shared.set_status(feed.id, |s| {
        s.downloading = true;
        s.last_try = Some(now);
    });
    let settings = lock(&shared.settings).clone();
    let result = source(feed, &settings)
        .map_err(|e| (e, false))
        .and_then(|src| fetch(feed, &src, last_modified.as_deref()));
    // Ok(None): not modified. Err((message, pause updates)).
    type Outcome = Result<Option<(ListData, FeedStatus, Option<String>)>, (String, bool)>;
    let outcome: Outcome = match result {
        Ok(Fetched::NotModified) => Ok(None),
        Ok(Fetched::Body {
            bytes,
            last_modified,
        }) => read_list(feed, &bytes)
            .map_err(|e| (e, false))
            .and_then(|(data, counts)| {
                if let Some(dir) = &shared.dir {
                    write_atomic(&file_for(dir, feed), &bytes)
                        .map_err(|e| (format!("Could not save the list: {e}"), false))?;
                }
                Ok(Some((data, counts, last_modified)))
            }),
        Err(e) => Err(e),
    };
    match outcome {
        Ok(Some((data, counts, last_modified))) => {
            lists.data.insert(feed.id, Arc::new(data));
            shared.set_status(feed.id, |s| {
                *s = FeedStatus {
                    last_try: Some(now),
                    last_ok: Some(now),
                    last_modified,
                    loaded: true,
                    ..counts
                };
            });
        }
        Ok(None) => shared.set_status(feed.id, |s| {
            s.last_ok = Some(now);
            s.error = None;
            s.paused = false;
        }),
        Err((error, pause)) => shared.set_status(feed.id, |s| {
            s.error = Some(error);
            s.paused = pause;
        }),
    }
    shared.set_status(feed.id, |s| s.downloading = false);
    shared.save_status();
}

fn run(shared: Arc<Shared>, rx: Receiver<Msg>) {
    let mut lists = Lists {
        data: HashMap::new(),
        custom: None,
        external: BTreeMap::new(),
    };
    lists.publish(&shared);
    loop {
        if shared.stop.load(Ordering::Relaxed) {
            break;
        }
        let mut manual = Vec::new();
        let mut republish = false;
        match rx.recv_timeout(TICK) {
            Ok(msg) => {
                let mut msgs = vec![msg];
                while let Ok(more) = rx.try_recv() {
                    msgs.push(more);
                }
                for msg in msgs {
                    match msg {
                        Msg::Settings(s) => {
                            *lock(&shared.settings) = s;
                            republish = true;
                        }
                        Msg::UpdateNow(id) => manual.push(id),
                        Msg::Delete(id) => {
                            lists.data.remove(id);
                            if let (Some(dir), Some(feed)) = (&shared.dir, feed(id)) {
                                let _ = std::fs::remove_file(file_for(dir, feed));
                            }
                            lock(&shared.status).remove(id);
                            shared.save_status();
                            republish = true;
                        }
                        Msg::External(feed, data, status) => {
                            match data {
                                Some(d) => {
                                    lists.external.insert(feed.id, (feed, d));
                                    lock(&shared.status).insert(feed.id, *status);
                                }
                                None => {
                                    lists.external.remove(feed.id);
                                    lock(&shared.status).remove(feed.id);
                                }
                            }
                            republish = true;
                        }
                        Msg::Wake => {}
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if shared.stop.load(Ordering::Relaxed) {
            break;
        }
        let force_custom = manual.contains(&CUSTOM.id);
        if lists.refresh_custom(&shared, force_custom) {
            republish = true;
        }
        if republish {
            lists.publish(&shared);
        }
        let settings = lock(&shared.settings).clone();
        let mut downloaded = false;
        for feed in FEEDS.iter().chain([&BLOCKLIST]) {
            if shared.stop.load(Ordering::Relaxed) {
                break;
            }
            let status = lock(&shared.status)
                .get(feed.id)
                .cloned()
                .unwrap_or_default();
            let now = unix_now();
            let wanted = if manual.contains(&feed.id) {
                // The user asked; still respect the provider's minimum gap,
                // and do not resend a click within a minute.
                let gap = (u64::from(feed.min_hours) * 3600).max(MANUAL_GAP_SECS);
                let recent = status.last_ok.is_some_and(|t| now.saturating_sub(t) < gap);
                if recent {
                    shared.set_status(feed.id, |s| {
                        s.error = Some(format!(
                            "Updated less than {} ago; {} asks for no more often than that.",
                            if feed.min_hours <= 1 {
                                "an hour".to_owned()
                            } else {
                                format!("{} hours", feed.min_hours)
                            },
                            feed.provider
                        ));
                    });
                }
                !recent && settings.choice(feed).on
            } else {
                due(feed, &settings, &status, now)
            };
            if wanted {
                if manual.contains(&feed.id) {
                    shared.set_status(feed.id, |s| s.paused = false);
                }
                download(&shared, &mut lists, feed);
                downloaded = true;
            }
        }
        if downloaded {
            lists.publish(&shared);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::feeds::FeedChoice;
    use crate::firewall::ranges::RangeSet;

    #[test]
    fn blocklist_source_needs_an_address() {
        let settings = Settings::default();
        assert!(source(&BLOCKLIST, &settings).is_err());
        let http = Settings {
            crowdsec_url: "http://admin.api.crowdsec.net/x".into(),
            ..Settings::default()
        };
        assert!(source(&BLOCKLIST, &http).is_err());
        let spamhaus = source(&FEEDS[0], &settings);
        assert!(matches!(spamhaus, Ok(s) if s.urls.len() == 2 && s.auth.is_none()));
    }

    fn on(settings: &mut Settings, feed: &Feed) {
        settings.set_choice(
            feed,
            FeedChoice {
                on: true,
                block: true,
                ..FeedChoice::default()
            },
        );
    }

    #[test]
    fn schedules_downloads() {
        let feed = &FEEDS[0];
        let mut settings = Settings::default();
        let fresh = FeedStatus::default();
        // Off: never.
        assert!(!due(feed, &settings, &fresh, 1000));
        on(&mut settings, feed);
        assert!(due(feed, &settings, &fresh, 1000));
        let done = FeedStatus {
            last_try: Some(1000),
            last_ok: Some(1000),
            ..FeedStatus::default()
        };
        assert!(!due(feed, &settings, &done, 1000 + 23 * 3600));
        assert!(due(feed, &settings, &done, 1000 + 24 * 3600));
        // After an error, retry sooner.
        let failed = FeedStatus {
            error: Some("x".into()),
            ..done.clone()
        };
        assert!(due(feed, &settings, &failed, 1000 + 3 * 3600));
        // Paused: wait for the user.
        let paused = FeedStatus {
            paused: true,
            ..failed
        };
        assert!(!due(feed, &settings, &paused, u64::MAX));
        // A clock that went backwards does not stall updates.
        assert!(due(feed, &settings, &done, 10));
    }

    #[test]
    fn reads_lists_and_rejects_empty_ones() {
        let spamhaus = &FEEDS[0];
        let body = b"{\"cidr\":\"1.10.16.0/20\",\"sblid\":\"SBL1\"}\n";
        let read = read_list(spamhaus, body);
        assert!(matches!(&read, Ok((_, s)) if s.entries == 1 && s.addresses == 4096));
        assert!(read_list(spamhaus, b"; nothing here\n").is_err());
        // Feodo may legitimately be empty.
        assert!(read_list(&FEEDS[1], b"# DstIP\n# END 0 entries\n").is_ok());
        let too_big = vec![b'#'; (spamhaus.max_bytes + 1) as usize];
        assert!(read_list(spamhaus, &too_big).is_err());
        let hosts = read_list(&FEEDS[4], b"0.0.0.0 ads.example.com\n");
        assert!(
            matches!(&hosts, Ok((d, s)) if s.entries == 1 && d.domains.contains("ads.example.com"))
        );
    }

    #[test]
    fn loads_saved_lists_and_builds_blocks() {
        let dir = std::env::temp_dir().join(format!("wiresight-feeds-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let spamhaus = &FEEDS[0];
        let _ = std::fs::write(
            file_for(&dir, spamhaus),
            b"{\"cidr\":\"1.10.16.0/20\",\"sblid\":\"SBL1\"}\n{\"cidr\":\"10.0.0.0/8\"}\n",
        );
        let mut settings = Settings::default();
        on(&mut settings, spamhaus);
        let shared = Shared {
            settings: Mutex::new(settings),
            status: Mutex::new(BTreeMap::new()),
            index: Mutex::new(Arc::new(ThreatIndex::default())),
            blocks: Mutex::new(None),
            revision: AtomicU64::new(0),
            stop: std::sync::atomic::AtomicBool::new(false),
            dir: Some(dir.clone()),
            intel: None,
            on_change: Box::new(|| {}),
        };
        let mut lists = Lists {
            data: HashMap::new(),
            custom: None,
            external: BTreeMap::new(),
        };
        lists.publish(&shared);
        let blocks = lock(&shared.blocks).clone().unwrap_or_default();
        assert_eq!(blocks.feeds, vec!["spamhaus-drop"]);
        assert!(
            blocks.ranges.contains(
                "1.10.16.9"
                    .parse()
                    .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
            )
        );
        let index = lock(&shared.index).clone();
        assert_eq!(index.lookup("1.10.20.1".parse().ok(), None).len(), 1);
        assert!(
            lock(&shared.status)
                .get(spamhaus.id)
                .is_some_and(|s| s.loaded)
        );
        // Turning the list off empties both.
        lock(&shared.settings).lists.clear();
        lists.publish(&shared);
        assert!(
            lock(&shared.blocks)
                .as_ref()
                .is_some_and(|b| b.ranges.is_empty())
        );
        assert!(lock(&shared.index).is_empty());

        // Your own list: read from its file, blocks first, matches names
        // under a listed domain, and is read again when the file changes.
        let own = dir.join("own.txt");
        let _ = std::fs::write(&own, "203.0.113.7\n.example.net\n");
        {
            let mut settings = lock(&shared.settings);
            settings.custom_path = own.display().to_string();
            on(&mut settings, &CUSTOM);
            let mut choice = settings.choice(&CUSTOM);
            choice.block = true;
            settings.set_choice(&CUSTOM, choice);
            on(&mut settings, spamhaus);
        }
        lists.publish(&shared);
        let blocks = lock(&shared.blocks).clone().unwrap_or_default();
        assert_eq!(blocks.feeds, vec!["custom", "spamhaus-drop"]);
        let index = lock(&shared.index).clone();
        let hits = index.lookup(None, Some("a.b.example.net"));
        assert_eq!(
            hits.iter().map(|h| h.feed.id).collect::<Vec<_>>(),
            vec!["custom"]
        );
        assert!(index.lookup(None, Some("example.org")).is_empty());
        assert!(!lists.refresh_custom(&shared, false));
        let _ = std::fs::write(&own, "198.51.100.1\n# changed\n");
        assert!(lists.refresh_custom(&shared, true));
        lists.publish(&shared);
        let index = lock(&shared.index).clone();
        assert_eq!(index.lookup("198.51.100.1".parse().ok(), None).len(), 1);
        assert_eq!(
            lock(&shared.status).get(CUSTOM.id).map(|s| s.entries),
            Some(1)
        );

        // The CrowdSec engine's decisions: on while handed over, blocked by
        // default, and first after your own list.
        let mut engine = RangeSet::new();
        engine.push_addr(
            "192.0.2.200"
                .parse()
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
        );
        engine.push_addr(
            "203.0.113.50"
                .parse()
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
        );
        engine.normalize();
        lists.external.insert(
            crowdsec::LAPI.id,
            (
                &crowdsec::LAPI,
                Arc::new(ListData {
                    ranges: engine,
                    ..ListData::default()
                }),
            ),
        );
        lists.publish(&shared);
        let blocks = lock(&shared.blocks).clone().unwrap_or_default();
        assert_eq!(
            blocks.feeds,
            vec!["custom", "crowdsec-lapi", "spamhaus-drop"]
        );
        assert!(
            blocks.ranges.contains(
                "203.0.113.50"
                    .parse()
                    .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
            )
        );
        lists.external.clear();
        lists.publish(&shared);
        let blocks = lock(&shared.blocks).clone().unwrap_or_default();
        assert!(
            !blocks.ranges.contains(
                "203.0.113.50"
                    .parse()
                    .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
            )
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "contacts the list providers over the internet"]
    fn downloads_real_lists() {
        for feed in &FEEDS {
            let src = source(feed, &Settings::default()).unwrap_or(Source {
                urls: Vec::new(),
                auth: None,
            });
            match fetch(feed, &src, None) {
                Ok(Fetched::Body { bytes, .. }) => {
                    assert!(read_list(feed, &bytes).is_ok(), "{}", feed.id);
                }
                Ok(Fetched::NotModified) => {}
                Err((e, _)) => panic!("{}: {e}", feed.id),
            }
        }
    }
}
