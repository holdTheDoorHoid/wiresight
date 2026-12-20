//! Security monitors: watch settings and files that malware likes to
//! change, and report changes to the alert rules.
//!
//! Every monitor only reads. None of them changes a setting, contacts the
//! network or needs administrator rights. The checks that touch the
//! registry, files or the WLAN service run on one background thread
//! ([`Monitors`]); the few that need the app's own state (its settings file,
//! idle time, watched devices) are plain logic the app drives.

pub mod away;
pub mod devices;
pub mod dns;
pub mod names;
pub mod programs;
pub mod proxy;
pub mod rdp;
pub mod sysfiles;
pub mod tamper;
pub mod wifi;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use wiresight_core::{Finding, Snapshot};

use crate::alerting::{External, Monitors as Settings};
use crate::config::write_atomic;

/// How often the registry, adapters and system files are read.
const POLL_EVERY: Duration = Duration::from_secs(10);
/// How often the WiFi list is read.
const WIFI_EVERY: Duration = Duration::from_secs(30);
/// How often each running program's file is looked at again.
const PROGRAM_RECHECK: Duration = Duration::from_secs(60);
/// Program files hashed per pass, so start-up does not hog the disk.
const HASHES_PER_PASS: usize = 4;

/// What the monitors last saw, for the settings page.
#[derive(Debug, Clone, Default)]
pub struct Status {
    pub proxy: Option<String>,
    pub proxy_error: Option<String>,
    /// Adapter name → DNS servers.
    pub dns: Vec<(String, Vec<std::net::IpAddr>)>,
    pub wifi: wifi::WifiStatus,
    /// File name → exists.
    pub system_files: Vec<(String, bool)>,
    pub system_files_error: Option<String>,
    pub programs_known: usize,
    pub programs_waiting: usize,
    pub rdp_port: u16,
    pub rdp_sessions: usize,
    /// Unix time of the last check.
    pub checked_at: u64,
}

/// What is remembered between runs (`monitors.json`).
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    proxy: Option<proxy::ProxyState>,
    dns: dns::DnsState,
    system_files: sysfiles::SystemFiles,
    wifi_known: wifi::KnownNetworks,
}

enum Message {
    Snapshot(Arc<Snapshot>),
    Settings(Settings),
}

#[derive(Debug, Default)]
struct Shared {
    status: Status,
    events: Vec<External>,
    findings: Arc<HashMap<String, Finding>>,
    revision: u64,
}

/// The background monitors. Dropping it stops the thread.
#[derive(Debug)]
pub struct Monitors {
    tx: Sender<Message>,
    shared: Arc<Mutex<Shared>>,
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(|e| e.into_inner())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Monitors {
    /// Start the thread. `data_dir` holds what is remembered between runs;
    /// `wake` is called when there is something to collect.
    pub fn spawn(
        settings: Settings,
        data_dir: Option<PathBuf>,
        wake: impl Fn() + Send + 'static,
    ) -> Result<Self, crate::Error> {
        let (tx, rx) = mpsc::channel();
        let shared = Arc::new(Mutex::new(Shared::default()));
        let worker = Worker::new(settings, data_dir, shared.clone(), Box::new(wake));
        thread::Builder::new()
            .name("wiresight-monitors".into())
            .spawn(move || worker.run(rx))?;
        Ok(Monitors { tx, shared })
    }

    pub fn set_settings(&self, settings: Settings) {
        let _ = self.tx.send(Message::Settings(settings));
    }

    /// Hand over a new snapshot (for programs, Remote Desktop and names).
    pub fn snapshot(&self, snapshot: Arc<Snapshot>) {
        let _ = self.tx.send(Message::Snapshot(snapshot));
    }

    /// Alerts raised since the last call.
    pub fn take_events(&self) -> Vec<External> {
        std::mem::take(&mut lock(&self.shared).events)
    }

    pub fn status(&self) -> Status {
        lock(&self.shared).status.clone()
    }

    /// Warning signs from the domain heuristics, by lower-case program
    /// path, and a number that changes whenever they do.
    pub fn findings(&self) -> (u64, Arc<HashMap<String, Finding>>) {
        let shared = lock(&self.shared);
        (shared.revision, shared.findings.clone())
    }
}

struct Worker {
    settings: Settings,
    file: Option<PathBuf>,
    saved: Saved,
    dirty: bool,
    shared: Arc<Mutex<Shared>>,
    wake: Box<dyn Fn() + Send>,
    programs: programs::ProgramStore,
    /// Program path → when it was last looked at.
    looked_at: HashMap<PathBuf, Instant>,
    wifi: wifi::WifiWatch,
    rdp: rdp::RdpWatch,
    rdp_port: Option<u16>,
    names: names::NameWatch,
    next_poll: Instant,
    next_wifi: Instant,
}

impl Worker {
    fn new(
        settings: Settings,
        data_dir: Option<PathBuf>,
        shared: Arc<Mutex<Shared>>,
        wake: Box<dyn Fn() + Send>,
    ) -> Self {
        let file = data_dir.as_ref().map(|d| d.join("monitors.json"));
        let saved = file
            .as_deref()
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Worker {
            settings,
            file,
            saved,
            dirty: false,
            shared,
            wake,
            programs: programs::ProgramStore::load(
                data_dir.as_ref().map(|d| d.join("programs.json")),
            ),
            looked_at: HashMap::new(),
            wifi: wifi::WifiWatch::default(),
            rdp: rdp::RdpWatch::default(),
            rdp_port: None,
            names: names::NameWatch::default(),
            next_poll: Instant::now(),
            next_wifi: Instant::now(),
        }
    }

    fn run(mut self, rx: Receiver<Message>) {
        loop {
            let mut latest = None;
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(message) => self.handle(message, &mut latest),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            // Only the newest snapshot matters.
            while let Ok(message) = rx.try_recv() {
                self.handle(message, &mut latest);
            }
            let mut events = Vec::new();
            if let Some(snapshot) = latest {
                self.on_snapshot(&snapshot, &mut events);
            }
            if Instant::now() >= self.next_poll {
                self.next_poll = Instant::now() + POLL_EVERY;
                self.poll(&mut events);
            }
            if Instant::now() >= self.next_wifi {
                self.next_wifi = Instant::now() + WIFI_EVERY;
                self.check_wifi(&mut events);
            }
            if self.dirty {
                self.save();
            }
            self.programs.save();
            let mut shared = lock(&self.shared);
            shared.status.programs_known = self.programs.len();
            shared.status.checked_at = unix_now();
            if !events.is_empty() {
                shared.events.extend(events);
                drop(shared);
                (self.wake)();
            }
        }
        self.programs.save();
    }

    fn handle(&mut self, message: Message, latest: &mut Option<Arc<Snapshot>>) {
        match message {
            Message::Snapshot(s) => *latest = Some(s),
            Message::Settings(s) => {
                let wifi_on = s.wifi && !self.settings.wifi;
                self.settings = s;
                // A monitor switched off forgets its baseline, so turning it
                // back on learns afresh instead of reporting old changes.
                let settings = self.settings.clone();
                if !settings.proxy {
                    self.saved.proxy = None;
                }
                if !settings.dns {
                    self.saved.dns.clear();
                }
                if !settings.system_files {
                    self.saved.system_files.clear();
                }
                if !settings.remote_desktop {
                    self.rdp = rdp::RdpWatch::default();
                }
                if !settings.domain_names {
                    self.names = names::NameWatch::default();
                    let mut shared = lock(&self.shared);
                    if !shared.findings.is_empty() {
                        shared.findings = Arc::default();
                        shared.revision += 1;
                    }
                }
                if wifi_on {
                    self.next_wifi = Instant::now();
                } else if !settings.wifi {
                    lock(&self.shared).status.wifi = wifi::WifiStatus::Off;
                }
                self.dirty = true;
                self.next_poll = Instant::now();
            }
        }
    }

    fn on_snapshot(&mut self, snapshot: &Snapshot, events: &mut Vec<External>) {
        let now = unix_now();
        if self.settings.remote_desktop {
            let port = *self.rdp_port.get_or_insert_with(rdp::listener_port);
            events.extend(self.rdp.update(rdp::sessions(snapshot, port), port));
            let mut shared = lock(&self.shared);
            shared.status.rdp_port = port;
            shared.status.rdp_sessions = self.rdp.active();
        }
        if self.settings.domain_names {
            self.names.observe(snapshot, now);
            if self.names.evaluate(now) {
                let findings = Arc::new(self.names.findings().clone());
                let mut shared = lock(&self.shared);
                shared.findings = findings;
                shared.revision += 1;
            }
        }
        if self.settings.programs {
            self.check_programs(snapshot, now, events);
        }
    }

    /// Look at the files of running programs: unchanged ones by size and
    /// time only; new or changed ones are hashed, a few per pass.
    fn check_programs(&mut self, snapshot: &Snapshot, now: u64, events: &mut Vec<External>) {
        let mut seen = HashSet::new();
        let mut waiting = 0;
        let mut hashed = 0;
        for process in &snapshot.processes {
            let Some(exe) = &process.info.exe else {
                continue;
            };
            if process.image.missing || !seen.insert(exe.clone()) {
                continue;
            }
            if self
                .looked_at
                .get(exe)
                .is_some_and(|t| t.elapsed() < PROGRAM_RECHECK)
            {
                continue;
            }
            let Some((size, modified)) = programs::stat(exe) else {
                self.looked_at.insert(exe.clone(), Instant::now());
                continue;
            };
            if self.programs.unchanged(exe, size, modified) {
                self.programs.touch(exe, now);
                self.looked_at.insert(exe.clone(), Instant::now());
                continue;
            }
            if hashed >= HASHES_PER_PASS {
                waiting += 1;
                continue;
            }
            hashed += 1;
            // A known file that changed is verified afresh; a new one can
            // use the check the collector already made.
            let known = self.programs.get(exe).is_some();
            let signer = if known {
                None
            } else {
                programs::Signer::from_status(&process.image.signature)
            };
            if let Some(facts) = programs::facts(exe, signer) {
                events.extend(self.programs.observe(exe, facts, now));
            }
            self.looked_at.insert(exe.clone(), Instant::now());
        }
        self.looked_at.retain(|p, _| seen.contains(p));
        lock(&self.shared).status.programs_waiting = waiting;
    }

    fn poll(&mut self, events: &mut Vec<External>) {
        if self.settings.proxy {
            match proxy::read() {
                Ok(state) => {
                    if let Some(old) = &self.saved.proxy
                        && let Some(message) = proxy::change_message(old, &state)
                    {
                        events.push(External {
                            kind: crate::alerting::ExternalKind::ProxyChanged,
                            subject: "Proxy settings".to_owned(),
                            message,
                            pid: None,
                            exe: None,
                        });
                    }
                    let mut shared = lock(&self.shared);
                    shared.status.proxy = Some(state.summary());
                    shared.status.proxy_error = None;
                    drop(shared);
                    if self.saved.proxy.as_ref() != Some(&state) {
                        self.saved.proxy = Some(state);
                        self.dirty = true;
                    }
                }
                Err(e) => lock(&self.shared).status.proxy_error = Some(e),
            }
        }
        if self.settings.dns
            && let Ok(adapters) = dns::observe()
        {
            let before = self.saved.dns.clone();
            for change in dns::compare(&mut self.saved.dns, &adapters) {
                events.push(External {
                    kind: crate::alerting::ExternalKind::DnsChanged,
                    subject: format!("DNS servers of {}", change.adapter),
                    message: change.message(),
                    pid: None,
                    exe: None,
                });
            }
            self.dirty |= before != self.saved.dns;
            lock(&self.shared).status.dns = adapters
                .iter()
                .filter(|a| !a.servers.is_empty())
                .map(|a| (a.name.clone(), a.servers.clone()))
                .collect();
        }
        if self.settings.system_files {
            self.check_system_files(events);
        }
    }

    fn check_system_files(&mut self, events: &mut Vec<External>) {
        let Some(dir) = sysfiles::etc_dir() else {
            lock(&self.shared).status.system_files_error =
                Some("the Windows folder is not known".into());
            return;
        };
        let mut present = Vec::new();
        let mut error = None;
        let mut states = BTreeMap::new();
        for name in sysfiles::FILES {
            match sysfiles::read_state(&dir, name) {
                Ok(state) => {
                    present.push((name.to_owned(), state.sha256.is_some()));
                    states.insert(name.to_owned(), state);
                }
                Err(e) => error = Some(format!("{name}: {e}")),
            }
        }
        // The first look learns; files are compared from then on.
        let first = self.saved.system_files.is_empty();
        for (name, state) in states {
            if !first
                && let Some(old) = self.saved.system_files.get(&name)
                && let Some(message) = sysfiles::change_message(&dir, &name, old, &state)
            {
                events.push(External {
                    kind: crate::alerting::ExternalKind::SystemFileChanged,
                    subject: format!("{name} file"),
                    message,
                    pid: None,
                    exe: None,
                });
            }
            if self.saved.system_files.get(&name) != Some(&state) {
                self.saved.system_files.insert(name, state);
                self.dirty = true;
            }
        }
        let mut shared = lock(&self.shared);
        shared.status.system_files = present;
        shared.status.system_files_error = error;
    }

    fn check_wifi(&mut self, events: &mut Vec<External>) {
        if !self.settings.wifi {
            return;
        }
        let status = match wiresight_win::wifi_interfaces() {
            Ok(list) if list.is_empty() => wifi::WifiStatus::NoAdapter,
            Ok(list) => {
                let before = self.saved.wifi_known.clone();
                let (found, status) = self.wifi.check(&mut self.saved.wifi_known, &list);
                events.extend(found);
                self.dirty |= before != self.saved.wifi_known;
                status
            }
            Err(wiresight_win::Error::Unsupported) => wifi::WifiStatus::NoAdapter,
            Err(wiresight_win::Error::AccessDenied) => wifi::WifiStatus::Denied,
            Err(e) => wifi::WifiStatus::Failed(e.to_string()),
        };
        lock(&self.shared).status.wifi = status;
    }

    fn save(&mut self) {
        match &self.file {
            Some(file) => {
                if let Ok(json) = serde_json::to_vec(&self.saved)
                    && write_atomic(file, &json).is_ok()
                {
                    self.dirty = false;
                }
            }
            None => self.dirty = false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_reports_status_and_stops() {
        let dir = std::env::temp_dir().join(format!("wiresight-monitors-{}", std::process::id()));
        let settings = Settings {
            wifi: false,
            ..Settings::default()
        };
        let monitors = Monitors::spawn(settings, Some(dir.clone()), || {}).expect("spawn");
        monitors.snapshot(Arc::new(Snapshot::default()));
        let deadline = Instant::now() + Duration::from_secs(20);
        while monitors.status().checked_at == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        let status = monitors.status();
        assert!(status.checked_at > 0);
        // A first look learns and raises nothing.
        assert!(monitors.take_events().is_empty());
        drop(monitors);
        thread::sleep(Duration::from_millis(1200));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
