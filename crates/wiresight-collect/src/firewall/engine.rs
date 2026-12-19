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

use super::log::{BlockLog, Blocked};
use super::plan::{self, Builtin, Cause, Inputs, Mode, Planned};
use super::reconcile::diff;
use super::rule::{Action, Attempt, Rule, SYSTEM_PROGRAM};
use super::store::{BlockAll, RuleFile};
use super::{Config, StartMode};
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
    /// Wiresight's filters in Windows were changed by someone else and
    /// have been put back.
    ChangedOutside { missing: usize, unexpected: usize },
    /// Rules could not be applied.
    Failed(String),
    /// Temporary rules ran out and were removed.
    Expired(usize),
}

enum Msg {
    Changed,
    Emergency,
    Config,
    Drop(DropEvent),
    Wake,
}

struct Shared {
    file: Mutex<RuleFile>,
    config: Mutex<Config>,
    status: Mutex<Status>,
    log: Mutex<BlockLog>,
    events: Mutex<VecDeque<Event>>,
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
        let mut status = lock(&self.status);
        match result {
            Ok(()) => status.file_error = None,
            Err(e) => status.file_error = Some(format!("Rules could not be saved: {e}")),
        }
    }

    fn save_log(&self) {
        let Some(path) = &self.log_path else { return };
        if let Ok(json) = serde_json::to_vec(&*lock(&self.log)) {
            let _ = crate::config::write_atomic(path, &json);
        }
    }

    /// The filters Windows should have now.
    fn plan(&self) -> Vec<Planned> {
        let file = lock(&self.file).clone();
        let config = lock(&self.config).clone();
        plan::plan(&Inputs {
            rules: &file.rules,
            mode: file.mode,
            block_all: file.block_all.is_some(),
            builtins: &config.lockdown_allow,
            self_exe: self.self_exe.as_deref(),
            windows_dir: &self.windows_dir,
            now: unix_now(),
            boot: self.boot,
        })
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
        let mut file_changed = file.drop_session_rules() > 0;
        file_changed |= file.prune(now, boot) > 0;
        match config.start_mode {
            StartMode::Keep => {}
            StartMode::Normal => {
                file_changed |= file.mode != Mode::Normal;
                file.mode = Mode::Normal;
            }
            StartMode::Lockdown => {
                file_changed |= file.mode != Mode::Lockdown;
                file.mode = Mode::Lockdown;
            }
        }

        let log_path = log_path();
        let mut log: BlockLog = log_path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|bytes| serde_json::from_slice::<BlockLog>(&bytes).ok())
            .map(BlockLog::repaired)
            .unwrap_or_default();
        log.prune(now, config.log_secs());

        let windows_dir =
            PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()));
        let shared = Arc::new(Shared {
            file: Mutex::new(file),
            config: Mutex::new(config),
            status: Mutex::new(status),
            log: Mutex::new(log),
            events: Mutex::new(VecDeque::new()),
            revision: AtomicU64::new(1),
            stop: AtomicBool::new(false),
            unsaved: AtomicBool::new(false),
            rules_path,
            log_path,
            self_exe: std::env::current_exe().ok(),
            windows_dir,
            boot,
            on_change: Box::new(on_change),
        });
        if file_changed && !hold {
            shared.save_rules();
        }
        let (tx, rx) = sync_channel(QUEUE);
        let thread_shared = shared.clone();
        let thread_tx = tx.clone();
        thread::Builder::new()
            .name("wiresight-firewall".into())
            .spawn(move || run(thread_shared, rx, thread_tx, hold))?;
        Ok(Firewall { shared, tx })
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
        self.update(|file| file.mode = mode);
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

    /// Forget a program's blocked connections (for example once allowed).
    pub fn forget_blocked(&self, program: &Path) {
        lock(&self.shared.log).forget_program(program);
        self.shared.changed();
    }

    /// What Wiresight's rules would do with a connection, and why.
    pub fn decide(&self, attempt: &Attempt, loopback: bool) -> (Action, Option<Cause>) {
        let file = lock(&self.shared.file).clone();
        let config = lock(&self.shared.config).clone();
        plan::decide(
            &Inputs {
                rules: &file.rules,
                mode: file.mode,
                block_all: file.block_all.is_some(),
                builtins: &config.lockdown_allow,
                self_exe: self.shared.self_exe.as_deref(),
                windows_dir: &self.shared.windows_dir,
                now: unix_now(),
                boot: self.shared.boot,
            },
            attempt,
            loopback,
        )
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
    let result = (|| -> Result<(usize, Vec<(u64, String)>), String> {
        let installed = engine.installed().map_err(|e| e.to_string())?;
        let desired: Vec<FilterSpec> = planned.iter().map(|p| p.spec.clone()).collect();
        let changes = diff(&desired, &installed);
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
            .filter_map(|f| causes.get(&f.key).map(|c| (f.id, (*c, f.layer))))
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
    let recorded = lock(&shared.log).record(entry.clone());
    if cause == Cause::Lockdown && recorded.new_program && config.notify_new_program {
        shared.push_event(Event::NewProgram(entry));
    } else if recorded.new_entry && config.notify_blocked {
        shared.push_event(Event::Blocked(entry));
    }
    true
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
    loop {
        if shared.stop.load(Ordering::Relaxed) {
            break;
        }
        let now = unix_now();
        let mut timeout = CHECK_EVERY.saturating_sub(state.last_check.elapsed());
        if let Some(end) = lock(&shared.file).next_expiry() {
            timeout = timeout.min(Duration::from_secs(end.saturating_sub(now)));
        }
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
        for msg in messages {
            match msg {
                Msg::Changed => changed = true,
                Msg::Emergency => emergency = true,
                Msg::Config => config = true,
                Msg::Drop(event) => recorded |= record(&shared, &mut state, event),
                Msg::Wake => {}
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
            log_dirty = false;
            log_saved = Instant::now();
        }
    }
    shared.save_log();
    // Dropping the engine closes the dynamic session: Windows removes the
    // "until Wiresight closes" filters.
    drop(engine);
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
    fn event_queue_is_bounded() {
        let shared = Shared {
            file: Mutex::new(RuleFile::default()),
            config: Mutex::new(Config::default()),
            status: Mutex::new(Status::default()),
            log: Mutex::new(BlockLog::default()),
            events: Mutex::new(VecDeque::new()),
            revision: AtomicU64::new(0),
            stop: AtomicBool::new(false),
            unsaved: AtomicBool::new(false),
            rules_path: None,
            log_path: None,
            self_exe: None,
            windows_dir: PathBuf::from(r"C:\Windows"),
            boot: None,
            on_change: Box::new(|| {}),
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
        let shared = Shared {
            file: Mutex::new(RuleFile::default()),
            config: Mutex::new(Config::default()),
            status: Mutex::new(Status::default()),
            log: Mutex::new(BlockLog::default()),
            events: Mutex::new(VecDeque::new()),
            revision: AtomicU64::new(0),
            stop: AtomicBool::new(false),
            unsaved: AtomicBool::new(false),
            rules_path: None,
            log_path: None,
            self_exe: None,
            windows_dir: PathBuf::from(r"C:\Windows"),
            boot: None,
            on_change: Box::new(|| {}),
        };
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
