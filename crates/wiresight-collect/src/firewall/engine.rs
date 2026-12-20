//! The firewall's background thread: keeps Windows' filters in step with
//! the rules file, removes rules that run out, notices filters changed by
//! someone else, and records connections the filters block.
//!
//! Nothing here touches Windows unless the app runs as administrator.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wiresight_win::wfp::{DeviceMap, DropEvent, Engine, FilterSpec, InstalledFilter, Layer};

use super::Config;
use super::cleanup;
use super::log::{BlockLog, Blocked};
use super::netprofile::{self, NetworkId};
use super::places::{self, Expansions};
use super::plan::{self, Builtin, Cause, Inputs, Mode, Planned, is_threat_key};
use super::ranges::RangeSet;
use super::reconcile::diff;
use super::rule::{Action, Attempt, Rule, SYSTEM_PROGRAM};
use super::store::{BlockAll, RuleFile};
use super::tamper::{self, HostsChange, HostsWatch};
use crate::config::data_dir;

/// How often Windows' filters are compared with the plan, to notice and
/// undo changes made by someone else.
const CHECK_EVERY: Duration = Duration::from_secs(60);
/// How often a changed blocked-connection log is written to disk.
const LOG_SAVE_EVERY: Duration = Duration::from_secs(60);
/// Messages waiting for the thread; blocked-connection events beyond this
/// are dropped rather than queued without bound.
const QUEUE: usize = 4096;
/// Notices waiting for the interface.
const MAX_EVENTS: usize = 50;
/// How often the network this PC is on is looked at, for profiles.
const NETWORK_EVERY: Duration = Duration::from_secs(15);
/// How often automatic cleanup looks at the rules.
const CLEANUP_EVERY: Duration = Duration::from_secs(15 * 60);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn rules_path() -> Option<PathBuf> {
    data_dir().map(|d| d.join("firewall-rules.json"))
}

fn log_path() -> Option<PathBuf> {
    data_dir().map(|d| d.join("firewall-log.json"))
}

/// Whether Wiresight can change Windows' filters.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum EngineState {
    #[default]
    Starting,
    /// Rules are saved and will be applied when Wiresight runs as
    /// administrator.
    NotElevated,
    Unsupported,
    Ready,
    Failed(String),
}

/// What the firewall is doing, for the interface.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Status {
    pub engine: EngineState,
    /// Wiresight filters in Windows after the last sync.
    pub filters: usize,
    /// Unix time of the last successful sync with Windows.
    pub last_sync: Option<u64>,
    /// The last sync failed with this message.
    pub error: Option<String>,
    /// Rules that could not be applied, with the reason.
    pub rule_errors: Vec<(u64, String)>,
    /// Blocked connections are being recorded.
    pub logging: bool,
    /// Why they are not, if they should be.
    pub logging_error: Option<String>,
    /// The rules file could not be read; Windows is left as it is until a
    /// rule is changed.
    pub file_error: Option<String>,
    /// Times Wiresight found and undid changes made by someone else.
    pub outside_changes: u32,
}

/// Something the interface may want to tell the user about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A new kind of connection was blocked.
    Blocked(Blocked),
    /// In lockdown, a program tried to go out for the first time.
    NewProgram(Blocked),
    /// A program was held back to ask the user (Ask mode, or a program
    /// set to ask).
    Ask(Blocked),
    /// Wiresight's filters in Windows were changed by someone else and
    /// have been put back.
    ChangedOutside { missing: usize, unexpected: usize },
    /// Rules could not be applied.
    Failed(String),
    /// Temporary rules ran out and were removed.
    Expired(usize),
    /// Learning mode ended; `lockdown` tells whether lockdown is now on.
    LearningEnded { since: u64, lockdown: bool },
    /// The Windows hosts file changed.
    HostsChanged(HostsChange),
    /// Another program changed Wiresight's rules file; Wiresight's own
    /// copy was written back (`restored`) or kept in memory only.
    RulesFileChanged { restored: bool },
    /// The network changed and another firewall profile is now in force.
    /// `network` describes the network that chose it; `None` means it is
    /// the profile for unknown networks.
    ProfileSwitched {
        name: String,
        network: Option<String>,
    },
    /// Automatic cleanup removed this many rules.
    CleanedUp(usize),
}

enum Msg {
    Changed,
    Emergency,
    Config,
    Threats,
    Drop(DropEvent),
    Wake,
    Network,
}

struct Shared {
    file: Mutex<RuleFile>,
    config: Mutex<Config>,
    status: Mutex<Status>,
    log: Mutex<BlockLog>,
    events: Mutex<VecDeque<Event>>,
    /// Addresses to block from threat lists; `None` until the lists have
    /// been read.
    threats: Mutex<Option<Arc<RangeSet>>>,
    /// Hash of the rules file as Wiresight last read or wrote it.
    rules_hash: Mutex<Option<tamper::Hash>>,
    revision: AtomicU64,
    stop: AtomicBool,
    /// The interface changed the rules and the thread has not saved them.
    unsaved: AtomicBool,
    rules_path: Option<PathBuf>,
    log_path: Option<PathBuf>,
    self_exe: Option<PathBuf>,
    windows_dir: PathBuf,
    boot: Option<u64>,
    on_change: Box<dyn Fn() + Send + Sync>,
    /// The networks this PC is on, as last seen.
    networks: Mutex<Vec<NetworkId>>,
    /// Choose the profile for the current network on the next check.
    network_recheck: AtomicBool,
    /// Countries, host names and the like as address ranges.
    expansions: Mutex<Option<Arc<Expansions>>>,
    /// Wakes the thread that works them out.
    places_wake: Mutex<Option<SyncSender<()>>>,
    /// Automatic cleanup: programs seen, programs missing, removals.
    memory: Mutex<cleanup::Memory>,
    memory_dirty: AtomicBool,
    memory_path: Option<PathBuf>,
}

impl Shared {
    fn changed(&self) {
        self.revision.fetch_add(1, Ordering::Relaxed);
        (self.on_change)();
    }

    fn push_event(&self, event: Event) {
        let mut events = lock(&self.events);
        if events.len() >= MAX_EVENTS {
            events.pop_front();
        }
        events.push_back(event);
    }

    fn save_rules(&self) {
        let Some(path) = &self.rules_path else { return };
        let file = lock(&self.file).clone();
        let result = file.save(path);
        self.unsaved.store(false, Ordering::Relaxed);
        if result.is_ok() {
            *lock(&self.rules_hash) = std::fs::read(path).ok().map(|b| tamper::hash(&b));
        }
        let mut status = lock(&self.status);
        match result {
            Ok(()) => status.file_error = None,
            Err(e) => status.file_error = Some(format!("Rules could not be saved: {e}")),
        }
    }

    /// Whether the rules file on disk is still what Wiresight last read or
    /// wrote. `None` when there is nothing to compare.
    fn rules_file_intact(&self) -> Option<bool> {
        let path = self.rules_path.as_ref()?;
        let known = (*lock(&self.rules_hash))?;
        let now = std::fs::read(path).ok().map(|b| tamper::hash(&b));
        Some(now == Some(known))
    }

    fn save_log(&self) {
        let Some(path) = &self.log_path else { return };
        if let Ok(json) = serde_json::to_vec(&*lock(&self.log)) {
            let _ = crate::config::write_atomic(path, &json);
        }
    }

    /// Run `f` with what the plan depends on now.
    fn with_inputs<R>(&self, f: impl FnOnce(&Inputs) -> R) -> R {
        let file = lock(&self.file).clone();
        let config = lock(&self.config).clone();
        let threats = lock(&self.threats).clone();
        let expansions = lock(&self.expansions).clone();
        f(&Inputs {
            rules: &file.rules,
            mode: file.mode,
            block_all: file.block_all.is_some(),
            builtins: &config.lockdown_allow,
            self_exe: self.self_exe.as_deref(),
            windows_dir: &self.windows_dir,
            now: unix_now(),
            boot: self.boot,
            threats: threats.as_deref(),
            malware_ports: config.block_malware_ports,
            profile: Some(file.profiles.active),
            expanded: expansions.as_deref(),
            paused: file.paused.is_some(),
        })
    }

    /// The filters Windows should have now.
    fn plan(&self) -> Vec<Planned> {
        self.with_inputs(plan::plan)
    }

    fn save_memory(&self) {
        if !self.memory_dirty.swap(false, Ordering::Relaxed) {
            return;
        }
        let Some(path) = &self.memory_path else {
            return;
        };
        if let Ok(json) = serde_json::to_vec(&*lock(&self.memory)) {
            let _ = crate::config::write_atomic(path, &json);
        }
    }

    /// Remove rules automatic cleanup picks now. Returns how many.
    fn clean_up(&self) -> usize {
        let config = lock(&self.config).clone();
        let settings = cleanup::Settings {
            missing: config.cleanup_missing,
            unseen_days: config.cleanup_unseen.then_some(config.cleanup_days),
        };
        if !settings.missing && settings.unseen_days.is_none() {
            return 0;
        }
        let rules = lock(&self.file).rules.clone();
        let now = unix_now();
        let chosen = {
            let mut memory = lock(&self.memory);
            let before = memory.missing.clone();
            let chosen = cleanup::select(
                &rules,
                settings,
                &mut memory,
                now,
                &self.windows_dir,
                cleanup::presence,
            );
            if memory.missing != before {
                self.memory_dirty.store(true, Ordering::Relaxed);
            }
            chosen
        };
        if chosen.is_empty() {
            return 0;
        }
        let mut removed = Vec::new();
        {
            let mut file = lock(&self.file);
            for (id, reason) in &chosen {
                if let Some(rule) = file.rule(*id).cloned()
                    && file.remove(*id)
                {
                    removed.push(cleanup::Removal {
                        at: now,
                        rule,
                        reason: *reason,
                    });
                }
            }
        }
        let count = removed.len();
        {
            let mut log = lock(&self.log);
            for r in &removed {
                log.forget_cause(Cause::Rule(r.rule.id));
            }
        }
        let mut memory = lock(&self.memory);
        for r in removed {
            memory.record(r);
        }
        drop(memory);
        self.memory_dirty.store(true, Ordering::Relaxed);
        if count > 0 {
            self.save_rules();
            self.revision.fetch_add(1, Ordering::Relaxed);
            self.push_event(Event::CleanedUp(count));
        }
        count
    }

    fn wake_places(&self) {
        if let Some(wake) = lock(&self.places_wake).as_ref() {
            let _ = wake.try_send(());
        }
    }

    fn threats_known(&self) -> bool {
        lock(&self.threats).is_some()
    }
}

/// The interface's handle to the firewall. Dropping it stops the thread;
/// filters Windows keeps (all but "until Wiresight closes" ones) stay in
/// force.
pub struct Firewall {
    shared: Arc<Shared>,
    tx: SyncSender<Msg>,
}

impl std::fmt::Debug for Firewall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Firewall").finish_non_exhaustive()
    }
}

impl Firewall {
    /// Load the rules and start the background thread. `on_change` runs on
    /// that thread whenever something the interface shows has changed.
    pub fn start(
        config: Config,
        on_change: impl Fn() + Send + Sync + 'static,
    ) -> Result<Firewall, crate::Error> {
        let rules_path = rules_path();
        let boot = wiresight_win::wfp::boot_time();
        let now = unix_now();
        let mut status = Status::default();
        let mut hold = false;
        let mut file = match rules_path.as_deref().map(RuleFile::load) {
            Some(Ok(Some(file))) => file,
            Some(Ok(None)) | None => RuleFile::default(),
            Some(Err(e)) => {
                // Keep a copy and leave Windows alone: an unreadable file
                // must not be taken as "no rules".
                if let Some(path) = &rules_path {
                    let _ = std::fs::copy(path, path.with_extension("damaged.json"));
                }
                status.file_error = Some(format!(
                    "{e}. A copy was saved as firewall-rules.damaged.json. Filters already in \
                     Windows stay as they are until you change a rule."
                ));
                hold = true;
                RuleFile::default()
            }
        };
        let rules_hash = rules_path
            .as_deref()
            .and_then(|p| std::fs::read(p).ok())
            .map(|b| tamper::hash(&b));
        let mut file_changed = file.drop_session_rules() > 0;
        file_changed |= file.prune(now, boot) > 0;
        let mut learning_ended = None;
        if let Some(learning) = file.finish_learning(now, false, true) {
            learning_ended = Some(learning);
            file_changed = true;
        }
        // Learning decides the mode while it runs.
        if file.learning.is_none()
            && let Some(mode) = config.start_mode.mode()
        {
            file_changed |= file.mode != mode;
            file.mode = mode;
        }

        let log_path = log_path();
        let mut log: BlockLog = log_path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|bytes| serde_json::from_slice::<BlockLog>(&bytes).ok())
            .map(BlockLog::repaired)
            .unwrap_or_default();
        log.prune(now, config.log_secs());
        let memory_path = data_dir().map(|d| d.join("firewall-seen.json"));
        let mut memory: cleanup::Memory = memory_path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        if memory.since == 0 {
            memory.since = now;
        }

        let windows_dir =
            PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()));
        let shared = Arc::new(Shared {
            file: Mutex::new(file),
            config: Mutex::new(config),
            status: Mutex::new(status),
            log: Mutex::new(log),
            events: Mutex::new(VecDeque::new()),
            threats: Mutex::new(None),
            rules_hash: Mutex::new(rules_hash),
            revision: AtomicU64::new(1),
            stop: AtomicBool::new(false),
            unsaved: AtomicBool::new(false),
            rules_path,
            log_path,
            self_exe: std::env::current_exe().ok(),
            windows_dir,
            boot,
            on_change: Box::new(on_change),
            networks: Mutex::new(Vec::new()),
            network_recheck: AtomicBool::new(false),
            expansions: Mutex::new(None),
            places_wake: Mutex::new(None),
            memory: Mutex::new(memory),
            memory_dirty: AtomicBool::new(true),
            memory_path,
        });
        if file_changed && !hold {
            shared.save_rules();
        }
        if let Some(learning) = learning_ended {
            shared.push_event(Event::LearningEnded {
                since: learning.since,
                lockdown: learning.then_lockdown,
            });
        }
        let (tx, rx) = sync_channel(QUEUE);
        let thread_shared = shared.clone();
        let thread_tx = tx.clone();
        thread::Builder::new()
            .name("wiresight-firewall".into())
            .spawn(move || run(thread_shared, rx, thread_tx, hold))?;
        let (wake, places_rx) = sync_channel(1);
        *lock(&shared.places_wake) = Some(wake);
        let places_shared = shared.clone();
        let places_tx = tx.clone();
        thread::Builder::new()
            .name("wiresight-firewall-places".into())
            .spawn(move || run_places(places_shared, places_rx, places_tx))?;
        Ok(Firewall { shared, tx })
    }

    /// Note programs seen using the network (from a snapshot), for
    /// automatic cleanup.
    pub fn note_seen<'a>(&self, programs: impl IntoIterator<Item = &'a Path>) {
        let now = unix_now();
        let mut memory = lock(&self.shared.memory);
        for program in programs {
            memory.saw(program, now);
        }
        self.shared.memory_dirty.store(true, Ordering::Relaxed);
    }

    /// Rules automatic cleanup removed, newest last.
    pub fn cleanups(&self) -> Vec<super::cleanup::Removal> {
        lock(&self.shared.memory).log.iter().cloned().collect()
    }

    /// Run automatic cleanup now (it also runs every 15 minutes). Returns
    /// how many rules were removed.
    pub fn clean_up_now(&self) -> usize {
        let n = self.shared.clean_up();
        if n > 0 {
            self.send(Msg::Changed);
        }
        n
    }

    /// Have countries, host names and the like worked out again now.
    pub fn refresh_places(&self) {
        self.shared.wake_places();
    }

    /// Why a rule's remote (a country, a host name…) is not in force, if
    /// it is not.
    pub fn place_problem(&self, remote: &super::rule::Remote) -> Option<String> {
        if !remote.needs_expansion() {
            return None;
        }
        match lock(&self.shared.expansions).as_deref() {
            Some(e) => e.problem(remote),
            None => Some("Still being worked out.".to_owned()),
        }
    }

    /// How many addresses' names the DNS cache had at the last refresh.
    pub fn dns_names(&self) -> usize {
        lock(&self.shared.expansions)
            .as_deref()
            .map_or(0, |e| e.dns_names)
    }

    fn send(&self, msg: Msg) {
        match self.tx.try_send(msg) {
            Ok(()) | Err(TrySendError::Disconnected(_)) => {}
            // The queue is full of blocked-connection events; the thread
            // re-reads everything on its next pass anyway.
            Err(TrySendError::Full(_)) => {}
        }
    }

    /// Changes to the rules or settings bump this number.
    pub fn revision(&self) -> u64 {
        self.shared.revision.load(Ordering::Relaxed)
    }

    pub fn rules(&self) -> RuleFile {
        lock(&self.shared.file).clone()
    }

    pub fn status(&self) -> Status {
        lock(&self.shared.status).clone()
    }

    pub fn blocked(&self) -> Vec<Blocked> {
        lock(&self.shared.log).entries().to_vec()
    }

    /// Blocked attempts in the last hour.
    pub fn blocked_last_hour(&self) -> u64 {
        lock(&self.shared.log).last_hour(unix_now())
    }

    /// Notices raised since the last call, oldest first.
    pub fn take_events(&self) -> Vec<Event> {
        lock(&self.shared.events).drain(..).collect()
    }

    /// Change the rules file and apply the result.
    pub fn update(&self, change: impl FnOnce(&mut RuleFile)) {
        change(&mut lock(&self.shared.file));
        self.shared.unsaved.store(true, Ordering::Relaxed);
        self.shared.revision.fetch_add(1, Ordering::Relaxed);
        self.send(Msg::Changed);
        self.shared.wake_places();
    }

    /// Add a rule; returns its ID.
    pub fn add_rule(&self, rule: Rule) -> u64 {
        let mut id = 0;
        self.update(|file| id = file.add(rule, unix_now()));
        id
    }

    /// Save an edited rule, or add it if it is new (ID 0).
    pub fn save_rule(&self, rule: Rule) -> u64 {
        if rule.id == 0 {
            return self.add_rule(rule);
        }
        let id = rule.id;
        self.update(|file| {
            if !file.replace(rule.clone()) {
                file.add(rule, unix_now());
            }
        });
        id
    }

    pub fn remove_rule(&self, id: u64) {
        self.update(|file| {
            file.remove(id);
        });
        lock(&self.shared.log).forget_cause(Cause::Rule(id));
    }

    pub fn set_enabled(&self, id: u64, enabled: bool) {
        self.update(|file| {
            if let Some(rule) = file.rule_mut(id) {
                rule.enabled = enabled;
            }
        });
    }

    pub fn set_mode(&self, mode: Mode) {
        self.update(|file| {
            file.mode = mode;
            // Choosing a mode by hand ends learning.
            file.learning = None;
        });
    }

    /// Replace a program's settings (see [`super::program`]).
    pub fn set_program_settings(&self, program: &Path, settings: super::program::Settings) {
        let mut removed = Vec::new();
        self.update(|file| {
            removed = super::program::apply(file, program, &settings, unix_now()).0;
        });
        let mut log = lock(&self.shared.log);
        for id in removed {
            log.forget_cause(Cause::Rule(id));
        }
    }

    /// The networks this PC is on, as last seen (every 15 seconds).
    pub fn networks(&self) -> Vec<NetworkId> {
        lock(&self.shared.networks).clone()
    }

    /// Put firewall profile `id` in force by hand. With automatic
    /// switching on, the next change of network may switch again.
    pub fn switch_profile(&self, id: u32) {
        self.update(|file| {
            file.switch_profile(id);
        });
    }

    /// Turn automatic switching by network on or off; turning it on
    /// chooses the profile for the current network straight away.
    pub fn set_profiles_automatic(&self, on: bool) {
        self.update(|file| file.profiles.automatic = on);
        if on {
            self.recheck_network();
        }
    }

    /// Choose the profile for the current network on the next check, now.
    pub fn recheck_network(&self) {
        self.shared.network_recheck.store(true, Ordering::Relaxed);
        self.send(Msg::Network);
    }

    /// Add several rules in one change; returns their IDs.
    pub fn add_rules(&self, rules: Vec<Rule>) -> Vec<u64> {
        let mut ids = Vec::new();
        self.update(|file| ids = file.add_all(rules, unix_now()));
        ids
    }

    /// Start learning mode for `minutes`.
    pub fn start_learning(&self, minutes: u32, then_lockdown: bool) {
        self.update(|file| file.start_learning(unix_now(), minutes, then_lockdown));
    }

    /// End learning mode now; `lockdown` switches to lockdown if learning
    /// was set to.
    pub fn stop_learning(&self, lockdown: bool) {
        self.update(|file| {
            file.finish_learning(unix_now(), true, lockdown);
        });
    }

    /// Addresses to block from threat lists (`None` while unknown).
    pub fn set_threats(&self, threats: Option<Arc<RangeSet>>) {
        *lock(&self.shared.threats) = threats;
        self.shared.revision.fetch_add(1, Ordering::Relaxed);
        self.send(Msg::Threats);
    }

    /// Pause firewall control (every Wiresight filter comes out of Windows,
    /// the rules stay) or resume it (the filters go back).
    pub fn set_paused(&self, on: bool) {
        self.update(|file| {
            file.paused = on.then(unix_now);
        });
    }

    /// Turn "Block all" on or off.
    pub fn set_block_all(&self, on: bool) {
        let boot = self.shared.boot;
        self.update(|file| {
            file.block_all = on.then(|| BlockAll {
                since: unix_now(),
                boot,
            });
        });
    }

    pub fn set_config(&self, config: Config) {
        *lock(&self.shared.config) = config;
        self.shared.revision.fetch_add(1, Ordering::Relaxed);
        self.send(Msg::Config);
    }

    /// Remove every Wiresight filter from Windows, switch to normal mode
    /// and turn every rule off (rules stay in the list).
    pub fn emergency_off(&self) {
        self.update(RuleFile::switch_off);
        self.send(Msg::Emergency);
    }

    /// Forget every blocked connection.
    pub fn clear_log(&self) {
        lock(&self.shared.log).clear();
        self.shared.changed();
    }

    /// Forget these lines of the blocked-connection list.
    pub fn forget_entries(&self, entries: &[Blocked]) {
        lock(&self.shared.log).forget_entries(entries);
        self.shared.changed();
    }

    /// Change several rules at once: `change` runs on each rule in `ids`.
    pub fn update_rules(&self, ids: &[u64], mut change: impl FnMut(&mut Rule)) {
        self.update(|file| {
            for id in ids {
                if let Some(rule) = file.rule_mut(*id) {
                    change(rule);
                }
            }
        });
    }

    /// Import an export: add its rules to the current ones, or replace the
    /// rules, profiles and mode with the file's. Worked out against the
    /// rules as they are now.
    pub fn import(
        &self,
        import: &super::transfer::Export,
        replace: bool,
    ) -> super::transfer::Outcome {
        let mut outcome = super::transfer::Outcome::default();
        let mut old_ids = Vec::new();
        self.update(|file| {
            let now = unix_now();
            let (new, result) = if replace {
                old_ids = file.rules.iter().map(|r| r.id).collect();
                super::transfer::replace(file, import, now)
            } else {
                super::transfer::merge(file, import, now)
            };
            *file = new;
            outcome = result;
        });
        if !old_ids.is_empty() {
            let mut log = lock(&self.shared.log);
            for id in old_ids {
                log.forget_cause(Cause::Rule(id));
            }
        }
        outcome
    }

    /// Remove several rules at once.
    pub fn remove_rules(&self, ids: &[u64]) {
        self.update(|file| {
            for id in ids {
                file.remove(*id);
            }
        });
        let mut log = lock(&self.shared.log);
        for id in ids {
            log.forget_cause(Cause::Rule(*id));
        }
    }

    /// Forget a program's blocked connections (for example once allowed).
    pub fn forget_blocked(&self, program: &Path) {
        lock(&self.shared.log).forget_program(program);
        self.shared.changed();
    }

    /// What Wiresight's rules would do with a connection, and why.
    pub fn decide(&self, attempt: &Attempt, loopback: bool) -> (Action, Option<Cause>) {
        self.shared
            .with_inputs(|inputs| plan::decide(inputs, attempt, loopback))
    }

    /// Whether anything can lead to an "ask to connect" question now.
    pub fn may_ask(&self) -> bool {
        self.shared.with_inputs(super::ask::may_ask)
    }

    /// Connections in `snapshot` that are held back to ask about.
    pub fn ask_requests(&self, snapshot: &wiresight_core::Snapshot) -> Vec<super::ask::Request> {
        self.shared
            .with_inputs(|inputs| super::ask::from_snapshot(snapshot, inputs))
    }

    /// Whether a question about `program` still stands: no rule decides
    /// its first attempt yet.
    pub fn still_asks(&self, question: &super::ask::Question) -> bool {
        let attempt = Attempt {
            program: Some(&question.program),
            remote: question.remote,
            remote_port: question.port,
            local_port: 0,
            protocol: question.protocol,
            outbound: true,
        };
        self.shared
            .with_inputs(|inputs| super::ask::asks(inputs, &attempt))
    }

    /// What learning mode would add for the programs in `snapshot`.
    pub fn learn(&self, snapshot: &wiresight_core::Snapshot) -> Vec<Rule> {
        let file = lock(&self.shared.file).clone();
        let Some(learning) = file.learning else {
            return Vec::new();
        };
        let room = super::learn::MAX_PER_SESSION
            .saturating_sub(file.learned_since(learning.since).count());
        let config = lock(&self.shared.config).clone();
        let mut rules = super::learn::learn(
            snapshot,
            &super::learn::Context {
                rules: &file.rules,
                builtins: &config.lockdown_allow,
                self_exe: self.shared.self_exe.as_deref(),
                windows_dir: &self.shared.windows_dir,
                now: unix_now(),
                boot: self.shared.boot,
            },
        );
        rules.truncate(room);
        rules
    }

    /// The Windows folder.
    pub fn windows_dir(&self) -> PathBuf {
        self.shared.windows_dir.clone()
    }

    /// The built-in lockdown exceptions in force with the current settings.
    pub fn builtin_rules(&self) -> Vec<(Builtin, Rule)> {
        let config = lock(&self.shared.config).clone();
        plan::builtin_rules(
            &config.lockdown_allow,
            self.shared.self_exe.as_deref(),
            &self.shared.windows_dir,
        )
    }

    /// When Windows last started, if known.
    pub fn boot_time(&self) -> Option<u64> {
        self.shared.boot
    }
}

impl Drop for Firewall {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        self.send(Msg::Wake);
        self.shared.wake_places();
        if self.shared.unsaved.load(Ordering::Relaxed) {
            self.shared.save_rules();
        }
        self.shared.save_log();
    }
}

/// State kept by the thread between passes.
struct SyncState {
    /// Filter run-time ID to why it exists and where it sits.
    ids: HashMap<u64, (Cause, Layer)>,
    /// The last sync succeeded, so later differences are someone else's.
    in_step: bool,
    last_check: Instant,
    devices: DeviceMap,
    devices_loaded: Instant,
    last_error: Option<String>,
}

fn apply_all(
    engine: &Engine,
    remove: &[InstalledFilter],
    add: &[FilterSpec],
    planned: &[Planned],
) -> Result<Vec<(u64, String)>, String> {
    if engine.apply(remove, add).is_ok() {
        return Ok(Vec::new());
    }
    // One bad rule (say, a program on a drive that is gone) must not stop
    // the rest: remove what should go, then add filters one by one.
    engine.apply(remove, &[]).map_err(|e| e.to_string())?;
    let mut failed: Vec<(u64, String)> = Vec::new();
    for spec in add {
        if let Err(e) = engine.apply(&[], std::slice::from_ref(spec)) {
            let cause = planned
                .iter()
                .find(|p| p.spec.key == spec.key)
                .map(|p| p.cause);
            match cause {
                Some(Cause::Rule(id)) => {
                    if !failed.iter().any(|(r, _)| *r == id) {
                        failed.push((id, e.to_string()));
                    }
                }
                _ => return Err(e.to_string()),
            }
        }
    }
    Ok(failed)
}

/// Make Windows match the plan. `periodic` passes report differences as
/// changes made by someone else.
fn sync(engine: &Engine, shared: &Shared, state: &mut SyncState, periodic: bool) {
    state.last_check = Instant::now();
    let planned = shared.plan();
    let threats_known = shared.threats_known();
    let result = (|| -> Result<(usize, Vec<(u64, String)>), String> {
        let installed = engine.installed().map_err(|e| e.to_string())?;
        let desired: Vec<FilterSpec> = planned.iter().map(|p| p.spec.clone()).collect();
        let mut changes = diff(&desired, &installed);
        if !threats_known {
            // The lists are still being read: keep the threat filters
            // already in Windows rather than drop and re-add them.
            changes.remove.retain(|f| !is_threat_key(f.key));
        }
        let mut rule_errors = Vec::new();
        let installed = if changes.is_empty() {
            installed
        } else {
            if periodic && state.in_step {
                let missing = changes.add.len();
                let unexpected = changes.remove.len();
                shared.push_event(Event::ChangedOutside {
                    missing,
                    unexpected,
                });
                lock(&shared.status).outside_changes += 1;
            }
            rule_errors = apply_all(engine, &changes.remove, &changes.add, &planned)?;
            engine.installed().map_err(|e| e.to_string())?
        };
        let causes: HashMap<u128, Cause> = planned.iter().map(|p| (p.spec.key, p.cause)).collect();
        state.ids = installed
            .iter()
            .filter_map(|f| {
                let cause = causes
                    .get(&f.key)
                    .copied()
                    .or_else(|| is_threat_key(f.key).then_some(Cause::ThreatList))?;
                Some((f.id, (cause, f.layer)))
            })
            .collect();
        Ok((installed.len(), rule_errors))
    })();
    let mut notice = None;
    {
        let mut status = lock(&shared.status);
        match result {
            Ok((filters, rule_errors)) => {
                status.filters = filters;
                status.last_sync = Some(unix_now());
                status.error = None;
                // Only failed rules stay out of step; the rest is in force.
                state.in_step = rule_errors.is_empty();
                status.rule_errors = rule_errors;
                state.last_error = None;
            }
            Err(e) => {
                state.in_step = false;
                status.error = Some(e.clone());
                if state.last_error.as_ref() != Some(&e) {
                    state.last_error = Some(e.clone());
                    notice = Some(Event::Failed(e));
                }
            }
        }
    }
    if let Some(event) = notice {
        shared.push_event(event);
    }
    shared.changed();
}

/// Subscribe to blocked-connection events if the settings ask for it.
fn start_logging(engine: &Engine, shared: &Shared, tx: &SyncSender<Msg>) {
    if !lock(&shared.config).log_blocked {
        lock(&shared.status).logging = false;
        return;
    }
    if lock(&shared.status).logging {
        return;
    }
    let tx = tx.clone();
    let result = engine.enable_drop_events().and_then(|_| {
        engine.subscribe_drops(Box::new(move |event| {
            // Never wait on Windows' thread: drop the event if the queue
            // is full.
            let _ = tx.try_send(Msg::Drop(event));
        }))
    });
    let mut status = lock(&shared.status);
    match result {
        Ok(()) => {
            status.logging = true;
            status.logging_error = None;
        }
        Err(e) => {
            status.logging = false;
            status.logging_error = Some(e.to_string());
        }
    }
}

fn program_of(state: &mut SyncState, app: Option<&str>) -> Option<PathBuf> {
    let app = app?;
    if app.eq_ignore_ascii_case(SYSTEM_PROGRAM) {
        return Some(PathBuf::from(SYSTEM_PROGRAM));
    }
    if let Some(path) = state.devices.to_dos(app) {
        return Some(path);
    }
    // A drive may have been added since; look again, at most once a minute.
    if state.devices_loaded.elapsed() > Duration::from_secs(60) {
        state.devices = DeviceMap::load();
        state.devices_loaded = Instant::now();
        if let Some(path) = state.devices.to_dos(app) {
            return Some(path);
        }
    }
    Some(PathBuf::from(app))
}

fn record(shared: &Shared, state: &mut SyncState, event: DropEvent) -> bool {
    let Some(&(cause, layer)) = state.ids.get(&event.filter_id) else {
        // Not one of Wiresight's filters.
        return false;
    };
    let config = lock(&shared.config).clone();
    if !config.log_blocked {
        return false;
    }
    let outbound = layer.outbound();
    let entry = Blocked {
        program: program_of(state, event.app.as_deref()),
        remote: event.remote,
        port: if outbound {
            event.remote_port
        } else {
            event.local_port
        },
        protocol: event.protocol,
        outbound,
        first: event.time,
        last: event.time,
        count: 1,
        cause,
    };
    if let Some(program) = &entry.program {
        lock(&shared.memory).saw(program, event.time);
        shared.memory_dirty.store(true, Ordering::Relaxed);
    }
    let recorded = lock(&shared.log).record(entry.clone());
    let asking = match cause {
        Cause::Ask => true,
        Cause::Rule(id) => lock(&shared.file).rule(id).is_some_and(|r| {
            r.origin == super::rule::Origin::ProgramSetting(super::rule::ProgramSetting::DefaultAsk)
        }),
        _ => false,
    };
    if asking {
        // The interface keeps one question per program.
        if recorded.new_entry {
            shared.push_event(Event::Ask(entry));
        }
    } else if cause == Cause::Lockdown && recorded.new_program && config.notify_new_program {
        shared.push_event(Event::NewProgram(entry));
    } else if recorded.new_entry && config.notify_blocked {
        shared.push_event(Event::Blocked(entry));
    }
    true
}

/// Periodic look for changes made behind Wiresight's back: the hosts file
/// (reported) and the rules file (reported and, if the settings say so,
/// written back). Works without administrator rights.
fn guard(shared: &Shared, hosts: &mut HostsWatch, hosts_path: &Path, hold: bool) {
    let config = lock(&shared.config).clone();
    if config.watch_hosts {
        if let Some(change) = hosts.check(hosts_path) {
            shared.push_event(Event::HostsChanged(change));
            shared.changed();
        }
    } else {
        *hosts = HostsWatch::default();
    }
    // While the file is held (it could not be read at start), it is the
    // user's to fix; never overwrite it.
    if hold || shared.unsaved.load(Ordering::Relaxed) {
        return;
    }
    if shared.rules_file_intact() == Some(false) {
        let restored = config.guard_rules_file;
        if restored {
            shared.save_rules();
        } else {
            // Accept the outside version as the new baseline, so the
            // notice is not repeated every minute.
            if let Some(path) = &shared.rules_path {
                *lock(&shared.rules_hash) = std::fs::read(path).ok().map(|b| tamper::hash(&b));
            }
        }
        shared.push_event(Event::RulesFileChanged { restored });
        shared.changed();
    }
}

fn run(shared: Arc<Shared>, rx: Receiver<Msg>, tx: SyncSender<Msg>, mut hold: bool) {
    let engine = if !wiresight_win::is_elevated() {
        lock(&shared.status).engine = EngineState::NotElevated;
        None
    } else {
        match Engine::open() {
            Ok(engine) => {
                lock(&shared.status).engine = EngineState::Ready;
                Some(engine)
            }
            Err(wiresight_win::Error::Unsupported) => {
                lock(&shared.status).engine = EngineState::Unsupported;
                None
            }
            Err(e) => {
                lock(&shared.status).engine = EngineState::Failed(e.to_string());
                None
            }
        }
    };
    let mut state = SyncState {
        ids: HashMap::new(),
        in_step: false,
        last_check: Instant::now(),
        devices: DeviceMap::load(),
        devices_loaded: Instant::now(),
        last_error: None,
    };
    if let Some(engine) = &engine {
        start_logging(engine, &shared, &tx);
        if !hold {
            sync(engine, &shared, &mut state, false);
        }
    }
    shared.changed();

    let mut log_dirty = false;
    let mut log_saved = Instant::now();
    let mut hosts = HostsWatch::default();
    let hosts_path = tamper::hosts_path(&shared.windows_dir);
    if lock(&shared.config).watch_hosts {
        hosts.check(&hosts_path);
    }
    let mut last_guard = Instant::now();
    let mut networks_seen: Option<Vec<NetworkId>> = None;
    let mut last_network = Instant::now();
    // The first cleanup runs a minute after start, when snapshots have
    // been seen.
    let mut last_cleanup = Instant::now()
        .checked_sub(CLEANUP_EVERY - Duration::from_secs(60))
        .unwrap_or_else(Instant::now);
    if check_network(&shared, &mut networks_seen) {
        shared.save_rules();
        if let Some(engine) = &engine
            && !hold
        {
            sync(engine, &shared, &mut state, false);
        }
        shared.changed();
    }
    loop {
        if shared.stop.load(Ordering::Relaxed) {
            break;
        }
        let now = unix_now();
        let mut timeout = CHECK_EVERY.saturating_sub(state.last_check.elapsed());
        if let Some(end) = lock(&shared.file).next_expiry() {
            timeout = timeout.min(Duration::from_secs(end.saturating_sub(now)));
        }
        if let Some(learning) = lock(&shared.file).learning {
            timeout = timeout.min(Duration::from_secs(learning.until.saturating_sub(now)));
        }
        timeout = timeout.min(CHECK_EVERY.saturating_sub(last_guard.elapsed()));
        timeout = timeout.min(NETWORK_EVERY.saturating_sub(last_network.elapsed()));
        if log_dirty {
            timeout = timeout.min(LOG_SAVE_EVERY.saturating_sub(log_saved.elapsed()));
        }
        let timeout = timeout.max(Duration::from_millis(200));

        let mut messages = Vec::new();
        match rx.recv_timeout(timeout) {
            Ok(msg) => messages.push(msg),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        while messages.len() < QUEUE {
            match rx.try_recv() {
                Ok(msg) => messages.push(msg),
                Err(_) => break,
            }
        }
        let (mut changed, mut emergency, mut config) = (false, false, false);
        let mut recorded = false;
        let mut network_now = last_network.elapsed() >= NETWORK_EVERY;
        for msg in messages {
            match msg {
                Msg::Changed => changed = true,
                Msg::Emergency => emergency = true,
                Msg::Config | Msg::Threats => config = true,
                Msg::Drop(event) => recorded |= record(&shared, &mut state, event),
                Msg::Wake => {}
                Msg::Network => network_now = true,
            }
        }
        if shared.stop.load(Ordering::Relaxed) {
            break;
        }
        if recorded {
            log_dirty = true;
            shared.changed();
        }
        if changed || emergency {
            hold = false;
            shared.save_rules();
        }
        if config {
            let keep = lock(&shared.config).log_secs();
            if lock(&shared.log).prune(unix_now(), keep) {
                log_dirty = true;
            }
            if let Some(engine) = &engine {
                start_logging(engine, &shared, &tx);
            }
        }

        let expired = lock(&shared.file).prune(unix_now(), shared.boot);
        if expired > 0 {
            shared.save_rules();
            shared.push_event(Event::Expired(expired));
            changed = true;
        }
        if last_cleanup.elapsed() >= CLEANUP_EVERY {
            last_cleanup = Instant::now();
            if shared.clean_up() > 0 {
                changed = true;
            }
            shared.save_memory();
        }
        if network_now {
            last_network = Instant::now();
            changed |= check_network(&shared, &mut networks_seen);
        }
        let ended = lock(&shared.file).finish_learning(unix_now(), false, true);
        if let Some(learning) = ended {
            shared.save_rules();
            shared.push_event(Event::LearningEnded {
                since: learning.since,
                lockdown: learning.then_lockdown,
            });
            changed = true;
        }
        if last_guard.elapsed() >= CHECK_EVERY {
            last_guard = Instant::now();
            guard(&shared, &mut hosts, &hosts_path, hold);
        }

        if let Some(engine) = &engine {
            if emergency {
                match engine.remove_all() {
                    Ok(_) => {
                        let mut status = lock(&shared.status);
                        status.filters = 0;
                        status.error = None;
                        status.rule_errors.clear();
                        state.ids.clear();
                        state.in_step = true;
                    }
                    Err(e) => lock(&shared.status).error = Some(e.to_string()),
                }
                state.last_check = Instant::now();
                shared.changed();
            } else if !hold && (changed || config) {
                sync(engine, &shared, &mut state, false);
            } else if !hold && state.last_check.elapsed() >= CHECK_EVERY {
                sync(engine, &shared, &mut state, true);
            }
        } else if changed || config {
            shared.changed();
        } else if state.last_check.elapsed() >= CHECK_EVERY {
            state.last_check = Instant::now();
        }

        if log_dirty && log_saved.elapsed() >= LOG_SAVE_EVERY {
            let keep = lock(&shared.config).log_secs();
            lock(&shared.log).prune(unix_now(), keep);
            shared.save_log();
            shared.save_memory();
            log_dirty = false;
            log_saved = Instant::now();
        }
    }
    shared.save_log();
    shared.save_memory();
    // Dropping the engine closes the dynamic session: Windows removes the
    // "until Wiresight closes" filters.
    drop(engine);
}

/// How often host names are looked for again in the DNS cache.
const PLACES_EVERY: Duration = Duration::from_secs(60);

/// The thread that turns countries, continents, AS numbers and host names
/// into address ranges. Location databases are walked again only when the
/// wanted remotes or the files change; the DNS cache is read every
/// minute while a host-name rule exists.
fn run_places(shared: Arc<Shared>, wake: Receiver<()>, tx: SyncSender<Msg>) {
    let dir = data_dir().map(|d| d.join("intel"));
    let mut geo_key: Option<(Vec<super::rule::Remote>, places::Sources)> = None;
    let mut geo: HashMap<super::rule::Remote, places::Expansion> = HashMap::new();
    loop {
        if shared.stop.load(Ordering::Relaxed) {
            break;
        }
        let wanted = places::wanted(lock(&shared.file).rules.iter());
        let mut expansions = Expansions::default();
        if !wanted.is_empty() {
            let geo_wanted: Vec<_> = wanted
                .iter()
                .filter(|r| !matches!(r, super::rule::Remote::Domain(_)))
                .cloned()
                .collect();
            let sources = places::Sources::find(dir.as_deref());
            let key = (geo_wanted.clone(), sources.clone());
            if geo_key.as_ref() != Some(&key) {
                geo = places::expand_geo(&geo_wanted, &sources);
                geo_key = Some(key);
            }
            expansions.sets.extend(geo.clone());
            if wanted
                .iter()
                .any(|r| matches!(r, super::rule::Remote::Domain(_)))
            {
                let names = wiresight_win::names_from_cache();
                expansions.dns_names = names.len();
                expansions
                    .sets
                    .extend(places::expand_domains(&wanted, &names));
            }
        }
        let changed = lock(&shared.expansions).as_deref() != Some(&expansions);
        if changed {
            *lock(&shared.expansions) = Some(Arc::new(expansions));
            shared.revision.fetch_add(1, Ordering::Relaxed);
            let _ = tx.try_send(Msg::Threats);
        }
        match wake.recv_timeout(PLACES_EVERY) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

/// Look at the networks this PC is on. When they changed (or `seen` is
/// `None`, or a check was asked for) and automatic switching is on, put
/// the profile for them in force. Returns true if the profile changed.
fn check_network(shared: &Shared, seen: &mut Option<Vec<NetworkId>>) -> bool {
    let networks = netprofile::current();
    let force = shared.network_recheck.swap(false, Ordering::Relaxed);
    let moved = seen.as_ref() != Some(&networks);
    *lock(&shared.networks) = networks.clone();
    *seen = Some(networks.clone());
    if !moved && !force {
        return false;
    }
    shared.revision.fetch_add(1, Ordering::Relaxed);
    let mut file = lock(&shared.file);
    if !file.profiles.automatic {
        return false;
    }
    let (id, network) = file.profiles.select(&networks);
    if !file.switch_profile(id) {
        return false;
    }
    let name = file.profiles.name(id);
    drop(file);
    shared.unsaved.store(true, Ordering::Relaxed);
    shared.push_event(Event::ProfileSwitched {
        name,
        network: network.map(NetworkId::describe),
    });
    true
}

/// Emergency stop without the window, for the command line: switch every
/// rule off in the rules file and remove all Wiresight filters from
/// Windows. Needs administrator rights for the second part.
pub fn emergency_off() -> Result<String, String> {
    let mut notes = Vec::new();
    if let Some(path) = rules_path() {
        match RuleFile::load(&path) {
            Ok(Some(mut file)) => {
                file.switch_off();
                file.save(&path)
                    .map_err(|e| format!("Could not save {}: {e}", path.display()))?;
                notes.push("Every rule is switched off and the mode is back to normal.".to_owned());
            }
            Ok(None) => {}
            Err(e) => notes.push(format!("The rules file was left alone: {e}")),
        }
    }
    if !wiresight_win::is_elevated() {
        return Err(format!(
            "{}Run this again as administrator to remove Wiresight's filters from Windows.",
            notes.iter().map(|n| format!("{n}\n")).collect::<String>()
        ));
    }
    let engine = Engine::open().map_err(|e| e.to_string())?;
    let removed = engine.remove_all().map_err(|e| e.to_string())?;
    notes.push(format!("Removed {removed} Wiresight filters from Windows."));
    Ok(notes.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_puts_the_rules_file_back() {
        let dir = std::env::temp_dir().join(format!("wiresight-fw-guard-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("firewall-rules.json");
        let mut shared = shared_for_tests();
        shared.rules_path = Some(path.clone());
        lock(&shared.file).add(
            Rule {
                program: Some(PathBuf::from(r"C:\a.exe")),
                ..Rule::default()
            },
            1,
        );
        shared.save_rules();
        let ours = std::fs::read(&path).unwrap_or_default();
        let mut hosts = HostsWatch::default();
        let no_hosts = dir.join("no-hosts");
        guard(&shared, &mut hosts, &no_hosts, false);
        assert!(lock(&shared.events).is_empty());
        // Someone slips in another version.
        let _ = std::fs::write(&path, br#"{"rules":[{"id":9,"action":"Allow"}]}"#);
        guard(&shared, &mut hosts, &no_hosts, false);
        assert_eq!(std::fs::read(&path).unwrap_or_default(), ours);
        assert_eq!(
            lock(&shared.events).pop_back(),
            Some(Event::RulesFileChanged { restored: true })
        );
        // Not while the file is held.
        let _ = std::fs::write(&path, b"x");
        guard(&shared, &mut hosts, &no_hosts, true);
        assert!(lock(&shared.events).is_empty());
        // With the guard off, the change is reported once and accepted.
        lock(&shared.config).guard_rules_file = false;
        guard(&shared, &mut hosts, &no_hosts, false);
        guard(&shared, &mut hosts, &no_hosts, false);
        assert_eq!(lock(&shared.events).len(), 1);
        assert_eq!(std::fs::read(&path).unwrap_or_default(), b"x");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn shared_for_tests() -> Shared {
        Shared {
            file: Mutex::new(RuleFile::default()),
            config: Mutex::new(Config::default()),
            status: Mutex::new(Status::default()),
            log: Mutex::new(BlockLog::default()),
            events: Mutex::new(VecDeque::new()),
            threats: Mutex::new(None),
            rules_hash: Mutex::new(None),
            revision: AtomicU64::new(0),
            stop: AtomicBool::new(false),
            unsaved: AtomicBool::new(false),
            rules_path: None,
            log_path: None,
            self_exe: None,
            windows_dir: PathBuf::from(r"C:\Windows"),
            boot: None,
            on_change: Box::new(|| {}),
            networks: Mutex::new(Vec::new()),
            network_recheck: AtomicBool::new(false),
            expansions: Mutex::new(None),
            places_wake: Mutex::new(None),
            memory: Mutex::new(cleanup::Memory::default()),
            memory_dirty: AtomicBool::new(false),
            memory_path: None,
        }
    }

    #[test]
    fn event_queue_is_bounded() {
        let shared = Shared {
            file: Mutex::new(RuleFile::default()),
            config: Mutex::new(Config::default()),
            status: Mutex::new(Status::default()),
            log: Mutex::new(BlockLog::default()),
            events: Mutex::new(VecDeque::new()),
            threats: Mutex::new(None),
            rules_hash: Mutex::new(None),
            revision: AtomicU64::new(0),
            stop: AtomicBool::new(false),
            unsaved: AtomicBool::new(false),
            rules_path: None,
            log_path: None,
            self_exe: None,
            windows_dir: PathBuf::from(r"C:\Windows"),
            boot: None,
            on_change: Box::new(|| {}),
            networks: Mutex::new(Vec::new()),
            network_recheck: AtomicBool::new(false),
            expansions: Mutex::new(None),
            places_wake: Mutex::new(None),
            memory: Mutex::new(cleanup::Memory::default()),
            memory_dirty: AtomicBool::new(false),
            memory_path: None,
        };
        for i in 0..(MAX_EVENTS + 10) {
            shared.push_event(Event::Expired(i));
        }
        let events = lock(&shared.events);
        assert_eq!(events.len(), MAX_EVENTS);
        assert_eq!(events.front(), Some(&Event::Expired(10)));
    }

    #[test]
    fn records_only_drops_from_known_filters() {
        let shared = shared_for_tests();
        let mut state = SyncState {
            ids: HashMap::from([(77, (Cause::Lockdown, Layer::ConnectV4))]),
            in_step: true,
            last_check: Instant::now(),
            devices: DeviceMap::default(),
            devices_loaded: Instant::now(),
            last_error: None,
        };
        let event = |filter_id| DropEvent {
            time: 1000,
            filter_id,
            app: Some("System".into()),
            protocol: 6,
            local: None,
            remote: "8.8.8.8".parse().ok(),
            local_port: 50_000,
            remote_port: 443,
        };
        assert!(!record(&shared, &mut state, event(5)));
        assert!(record(&shared, &mut state, event(77)));
        assert!(record(&shared, &mut state, event(77)));
        let log = lock(&shared.log);
        assert_eq!(log.entries().len(), 1);
        assert_eq!(log.entries()[0].count, 2);
        assert_eq!(log.entries()[0].port, 443);
        assert_eq!(
            log.entries()[0].program.as_deref(),
            Some(Path::new(SYSTEM_PROGRAM))
        );
        // A program's first block in lockdown raises one notice.
        let events = lock(&shared.events);
        assert_eq!(events.len(), 1);
        assert!(matches!(events[0], Event::NewProgram(_)));
    }
}
