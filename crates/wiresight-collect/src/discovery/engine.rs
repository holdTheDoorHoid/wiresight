//! The discovery service: one background thread that owns the device
//! store, runs scans one at a time, and publishes results for the
//! interface.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::classify::{Guess, classify};
use super::net::{IpNet, Mac, check_target, is_private_scope};
use super::oui::{self, OuiDb, OuiSource};
use super::pool::{JobProgress, Pacer};
use super::schedule::{self, Cadence, NetworkWatch, Priority, RoundKind};
use super::services::PortPreset;
use super::store::{Device, Event, NameFacts, Observation, Round, Session, Source, Store};
use super::sweep::{SweepOptions, Target, sweep};
use super::{
    AutoMode, Config, computer, device_api, identity, ipv6, lookup, mdns, netbios, osguess,
    passive, portscan, ssdp,
};

/// A network this PC is attached to, through one adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalNetwork {
    pub adapter: String,
    pub description: String,
    /// "Wi-Fi", "Ethernet", "VPN or tunnel" and so on.
    pub kind: &'static str,
    pub if_index: u32,
    pub ipv6_index: u32,
    pub mac: Option<Mac>,
    pub up: bool,
    /// This PC's addresses with their prefix lengths.
    pub addresses: Vec<(IpAddr, u8)>,
    /// The on-link networks.
    pub subnets: Vec<IpNet>,
    pub gateways: Vec<IpAddr>,
    pub dns_servers: Vec<IpAddr>,
    pub dns_suffix: String,
    pub dhcp_server: Option<IpAddr>,
    pub speed_bps: u64,
    /// Identity used by the "which networks" setting: the first IPv4
    /// subnet, or the adapter name.
    pub id: String,
    /// Not left out in Settings.
    pub included: bool,
    /// Has a private IPv4 network that can be swept.
    pub scannable: bool,
    /// The part swept when the network is larger than the limit.
    pub sweep: Option<IpNet>,
}

impl LocalNetwork {
    /// IPv4 networks with this PC's address on each.
    fn v4(&self) -> impl Iterator<Item = (IpNet, Ipv4Addr)> + '_ {
        self.addresses.iter().filter_map(|&(ip, prefix)| match ip {
            IpAddr::V4(v4) => IpNet::new(ip, prefix).map(|net| (net, v4)),
            IpAddr::V6(_) => None,
        })
    }
}

fn adapter_kind(if_type: u32) -> &'static str {
    match if_type {
        6 => "Ethernet",
        71 => "Wi-Fi",
        24 => "Loopback",
        23 | 131 => "VPN or tunnel",
        53 => "Virtual",
        243 | 244 => "Mobile broadband",
        _ => "Other",
    }
}

/// Largest prefix whose network holds at most `hosts` addresses.
fn prefix_for(hosts: u32) -> u8 {
    let hosts = hosts.clamp(4, 65_536);
    let bits = 32 - hosts.leading_zeros() - 1;
    (32 - bits) as u8
}

pub(super) fn read_networks(config: &Config) -> Vec<LocalNetwork> {
    let adapters = wiresight_win::list_adapters().unwrap_or_default();
    let mut out = Vec::new();
    for adapter in adapters {
        if adapter.if_type == 24 || !adapter.up || adapter.addresses.is_empty() {
            continue;
        }
        let addresses: Vec<(IpAddr, u8)> = adapter
            .addresses
            .iter()
            .map(|a| (a.ip, a.prefix_len))
            .collect();
        let mut subnets: Vec<IpNet> = Vec::new();
        for &(ip, prefix) in &addresses {
            if let Some(net) = IpNet::new(ip, prefix)
                && !subnets.contains(&net)
            {
                subnets.push(net);
            }
        }
        let v4: Vec<(IpNet, Ipv4Addr)> = addresses
            .iter()
            .filter_map(|&(ip, p)| match ip {
                IpAddr::V4(v4) => IpNet::new(ip, p).map(|n| (n, v4)),
                IpAddr::V6(_) => None,
            })
            .collect();
        let id = v4
            .first()
            .map_or_else(|| adapter.name.clone(), |(net, _)| net.to_string());
        let scannable = v4
            .iter()
            .any(|(net, ip)| is_private_scope(IpAddr::V4(*ip)) && net.prefix() <= 30);
        let sweep = v4.iter().find_map(|(net, ip)| {
            (net.size() > u64::from(config.max_hosts.clamp(4, 65_536)) + 2)
                .then(|| net.narrowed(IpAddr::V4(*ip), prefix_for(config.max_hosts)))
        });
        out.push(LocalNetwork {
            kind: adapter_kind(adapter.if_type),
            adapter: adapter.name,
            description: adapter.description,
            if_index: adapter.index,
            ipv6_index: adapter.ipv6_index,
            mac: adapter.mac.map(Mac).filter(Mac::is_unicast),
            up: adapter.up,
            addresses,
            subnets,
            gateways: adapter
                .gateways
                .into_iter()
                .filter(|g| !g.is_unspecified())
                .collect(),
            dns_servers: adapter.dns_servers,
            dns_suffix: adapter.dns_suffix,
            dhcp_server: adapter.dhcp_server,
            speed_bps: adapter.speed_bps,
            included: !config.excluded_networks.contains(&id),
            id,
            scannable,
            sweep,
        });
    }
    out
}

/// A device with what is worked out from it.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceView {
    pub device: Device,
    pub vendor: Option<String>,
    pub guess: Guess,
    pub online: bool,
    /// The name to show, by the order chosen in Settings.
    pub name: Option<String>,
}

impl DeviceView {
    /// Uses a private (randomised) hardware address.
    pub fn randomised(&self) -> bool {
        self.device.mac.is_some_and(|m| m.is_locally_administered())
    }
}

/// Everything the interface shows, published after each change.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NetworkView {
    /// Increases with every publish.
    pub generation: u64,
    pub devices: Vec<DeviceView>,
    pub networks: Vec<LocalNetwork>,
    /// Oldest first.
    pub events: Vec<Event>,
    /// When the last discovery round finished, and whether it was active.
    pub last_round: Option<(u64, bool)>,
    pub oui: Option<OuiSource>,
    pub error: Option<String>,
    /// When Wiresight was looking at the network, oldest first.
    pub watched: Vec<Session>,
    /// A device not seen for this many seconds counts as offline.
    pub online_window: u64,
    /// The passive listener.
    pub listening: passive::ListenStatus,
}

impl NetworkView {
    /// Networks that may be probed: the included networks plus loopback.
    pub fn attached(&self) -> Vec<IpNet> {
        attached(&self.networks)
    }

    pub fn device(&self, key: &str) -> Option<&DeviceView> {
        self.devices.iter().find(|d| d.device.key == key)
    }
}

fn attached(networks: &[LocalNetwork]) -> Vec<IpNet> {
    networks
        .iter()
        .filter(|n| n.included)
        .flat_map(|n| n.subnets.iter().copied())
        .collect()
}

/// How far the running job has got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressView {
    pub title: String,
    pub phase: String,
    pub done: u64,
    pub total: u64,
    pub found: u64,
    pub elapsed: Duration,
}

impl ProgressView {
    pub fn fraction(&self) -> f32 {
        if self.total == 0 {
            0.0
        } else {
            (self.done as f32 / self.total as f32).clamp(0.0, 1.0)
        }
    }
}

enum Command {
    Config(Box<Config>),
    Discover {
        active: bool,
    },
    ScanPorts {
        targets: Vec<IpAddr>,
        preset: PortPreset,
        custom: String,
    },
    Rename(String, Option<String>),
    Forget(String),
    /// Fold the second device into the first.
    Merge(String, String),
    /// Split the device merged in under the second key out of the first.
    Unmerge(String, String),
    ClearHistory,
    ReloadOui,
    /// Keep events noticed elsewhere in the history.
    Record(Vec<(Option<String>, super::EventKind)>),
}

struct Shared {
    view: Mutex<Arc<NetworkView>>,
    job: Mutex<Option<Arc<JobProgress>>>,
    cancel: AtomicBool,
    queued: AtomicUsize,
    oui_busy: AtomicBool,
    /// A registry download finished: the service should re-read it.
    oui_reload: AtomicBool,
    oui_message: Mutex<Option<(bool, String)>>,
    wake: Box<dyn Fn() + Send + Sync>,
}

/// After a failed automatic registry download, wait this long before
/// trying again.
const OUI_RETRY: Duration = Duration::from_secs(6 * 3600);

/// Download the IEEE registry into `dir` on a thread of its own. The file
/// on disk is only replaced by a download that checks out, so a failure
/// keeps the previous copy. Returns false if one is already running.
fn start_oui_download(
    shared: &Arc<Shared>,
    dir: PathBuf,
    commands: Option<mpsc::Sender<Command>>,
    automatic: bool,
) -> bool {
    if shared.oui_busy.swap(true, Ordering::SeqCst) {
        return false;
    }
    if !automatic {
        *lock(&shared.oui_message) = None;
    }
    let shared = shared.clone();
    let busy = shared.clone();
    let started = std::thread::Builder::new()
        .name("wiresight-oui".into())
        .spawn(move || {
            let result = oui::download(&oui::registry_file(&dir));
            *lock(&shared.oui_message) = Some(match (result, automatic) {
                (Ok(n), false) => (true, format!("Downloaded {n} manufacturers.")),
                (Ok(n), true) => (true, format!("Updated automatically: {n} manufacturers.")),
                (Err(e), false) => (false, e),
                (Err(e), true) => (
                    false,
                    format!("The automatic update failed; the previous copy is kept. {e}"),
                ),
            });
            shared.oui_reload.store(true, Ordering::SeqCst);
            shared.oui_busy.store(false, Ordering::SeqCst);
            if let Some(commands) = commands {
                shared.queued.fetch_add(1, Ordering::Relaxed);
                if commands.send(Command::ReloadOui).is_err() {
                    shared.queued.fetch_sub(1, Ordering::Relaxed);
                }
            }
            (shared.wake)();
        });
    if started.is_err() {
        busy.oui_busy.store(false, Ordering::SeqCst);
        return false;
    }
    true
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

/// Handle to the discovery service. Dropping it stops the service after
/// the current step and saves the device history.
#[derive(Debug)]
pub struct Discovery {
    shared: Arc<Shared>,
    commands: mpsc::Sender<Command>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Discovery {
    /// Start the service. `on_update` is called (from the service thread)
    /// whenever there is something new to show.
    pub fn spawn(
        config: Config,
        on_update: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, crate::Error> {
        Self::spawn_in(config, crate::data_dir(), on_update)
    }

    /// As [`Discovery::spawn`], keeping files in `data_dir` (none: memory
    /// only).
    pub fn spawn_in(
        config: Config,
        data_dir: Option<PathBuf>,
        on_update: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, crate::Error> {
        let shared = Arc::new(Shared {
            view: Mutex::new(Arc::new(NetworkView::default())),
            job: Mutex::new(None),
            cancel: AtomicBool::new(false),
            queued: AtomicUsize::new(0),
            oui_busy: AtomicBool::new(false),
            oui_reload: AtomicBool::new(false),
            oui_message: Mutex::new(None),
            wake: Box::new(on_update),
        });
        let (tx, rx) = mpsc::channel();
        let worker = Worker::new(config, data_dir, shared.clone());
        std::thread::Builder::new()
            .name("wiresight-discovery".into())
            .spawn(move || worker.run(rx))?;
        Ok(Discovery {
            shared,
            commands: tx,
        })
    }

    fn send(&self, command: Command) {
        self.shared.queued.fetch_add(1, Ordering::Relaxed);
        if self.commands.send(command).is_err() {
            self.shared.queued.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// The latest results.
    pub fn view(&self) -> Arc<NetworkView> {
        lock(&self.shared.view).clone()
    }

    /// The running job, if any.
    pub fn progress(&self) -> Option<ProgressView> {
        let job = lock(&self.shared.job).clone()?;
        let phase = lock(&job.phase).clone();
        Some(ProgressView {
            title: job.title.clone(),
            phase,
            done: job.done.load(Ordering::Relaxed),
            total: job.total.load(Ordering::Relaxed),
            found: job.found.load(Ordering::Relaxed),
            elapsed: job.started.elapsed(),
        })
    }

    /// Requests waiting behind the running job.
    pub fn queued(&self) -> usize {
        self.shared.queued.load(Ordering::Relaxed)
    }

    pub fn set_config(&self, config: Config) {
        self.send(Command::Config(Box::new(config)));
    }

    /// Look for every device now: ping, ARP, names.
    pub fn scan_network(&self) {
        self.send(Command::Discover { active: true });
    }

    /// Re-read what Windows already knows. Sends nothing.
    pub fn refresh(&self) {
        self.send(Command::Discover { active: false });
    }

    /// Scan the ports of `targets`. Each is checked again against the
    /// networks this PC is on; others are refused.
    pub fn scan_ports(&self, targets: Vec<IpAddr>, preset: PortPreset, custom: String) {
        self.send(Command::ScanPorts {
            targets,
            preset,
            custom,
        });
    }

    /// Stop the running job and drop queued ones.
    pub fn cancel(&self) {
        self.shared.cancel.store(true, Ordering::Relaxed);
    }

    pub fn rename(&self, key: &str, label: Option<String>) {
        self.send(Command::Rename(key.to_owned(), label));
    }

    pub fn forget(&self, key: &str) {
        self.send(Command::Forget(key.to_owned()));
    }

    /// Treat `other` as the same device as `keep`: its history and names
    /// join `keep`.
    pub fn merge_devices(&self, keep: &str, other: &str) {
        self.send(Command::Merge(keep.to_owned(), other.to_owned()));
    }

    /// Undo a merge: split the device once known as `merged_key` back out
    /// of `key`. They are not merged automatically again.
    pub fn unmerge_device(&self, key: &str, merged_key: &str) {
        self.send(Command::Unmerge(key.to_owned(), merged_key.to_owned()));
    }

    /// Delete all devices and events, in memory and on disk.
    pub fn clear_history(&self) {
        self.send(Command::ClearHistory);
    }

    /// Events newer than `id`, oldest first. Each reader keeps the id of
    /// the last event it handled; start from 0 for everything kept.
    pub fn events_since(&self, id: u64) -> Vec<Event> {
        self.view()
            .events
            .iter()
            .filter(|e| e.id > id)
            .cloned()
            .collect()
    }

    /// Keep events noticed by the [`super::Guard`] in the device history,
    /// so they show under Changes.
    pub fn record_events(&self, events: Vec<(Option<String>, super::GuardEvent)>) {
        if !events.is_empty() {
            let kinds = events
                .into_iter()
                .map(|(device, e)| (device, super::EventKind::Guard(e)))
                .collect();
            self.send(Command::Record(kinds));
        }
    }

    /// Download the IEEE manufacturer registry in the background.
    pub fn download_oui(&self) {
        let Some(dir) = crate::data_dir() else {
            *lock(&self.shared.oui_message) = Some((false, "No data folder.".into()));
            return;
        };
        start_oui_download(&self.shared, dir, Some(self.commands.clone()), false);
    }

    /// Delete the downloaded registry and go back to the built-in table.
    pub fn delete_oui(&self) {
        if let Some(dir) = crate::data_dir() {
            let result = match std::fs::remove_file(oui::registry_file(&dir)) {
                Ok(()) => (true, "Deleted. Using the built-in list.".to_owned()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    (true, "Nothing to delete.".to_owned())
                }
                Err(e) => (false, format!("Could not delete: {e}")),
            };
            *lock(&self.shared.oui_message) = Some(result);
        }
        self.send(Command::ReloadOui);
    }

    /// Whether a download is running, and the result of the last one.
    pub fn oui_status(&self) -> (bool, Option<(bool, String)>) {
        (
            self.shared.oui_busy.load(Ordering::Relaxed),
            lock(&self.shared.oui_message).clone(),
        )
    }
}

impl Drop for Discovery {
    fn drop(&mut self) {
        self.shared.cancel.store(true, Ordering::Relaxed);
    }
}

struct Worker {
    config: Config,
    store: Store,
    oui: OuiDb,
    networks: Vec<LocalNetwork>,
    data_dir: Option<PathBuf>,
    shared: Arc<Shared>,
    last_round: Option<(u64, bool)>,
    error: Option<String>,
    generation: u64,
    /// When an automatic registry download was last started.
    oui_attempt: Option<Instant>,
    /// Quick rescans between full sweeps.
    cadence: Cadence,
    /// Notices when this PC joins a different network.
    watch: NetworkWatch,
    /// Passive listening and neighbour watching.
    live: passive::Live,
}

/// How often to check whether this PC joined a different network.
const NETWORK_CHECK: Duration = Duration::from_secs(10);

impl Worker {
    fn new(config: Config, data_dir: Option<PathBuf>, shared: Arc<Shared>) -> Self {
        let mut store = match (&data_dir, config.history_days) {
            (Some(dir), days) if days > 0 => Store::load(&dir.join("network").join("devices.json")),
            _ => Store::default(),
        };
        store.set_gap(config.online_window());
        Worker {
            config,
            store,
            oui: OuiDb::default(),
            networks: Vec::new(),
            data_dir,
            shared,
            last_round: None,
            error: None,
            generation: 0,
            oui_attempt: None,
            cadence: Cadence::default(),
            watch: NetworkWatch::default(),
            live: passive::Live::default(),
        }
    }

    /// Re-read the adapters; true when this PC has settled on a different
    /// network and a rescan is wanted.
    fn joined_new_network(&mut self) -> bool {
        let networks = read_networks(&self.config);
        let joined = self.watch.observe(schedule::fingerprint(&networks));
        if networks != self.networks {
            self.networks = networks;
            self.publish();
        }
        joined && self.config.engine.rescan_on_network_change && self.config.auto != AutoMode::Off
    }

    /// Start an automatic registry download when one is due: turned on,
    /// downloaded by the user before, and older than the chosen days.
    fn maybe_update_oui(&mut self) {
        if !self.config.oui_auto_update || self.shared.oui_busy.load(Ordering::Relaxed) {
            return;
        }
        let Some(dir) = self.data_dir.clone() else {
            return;
        };
        let OuiSource::Registry { at, .. } = *self.oui.source() else {
            return;
        };
        if !oui_due(at, now(), &self.config)
            || self.oui_attempt.is_some_and(|t| t.elapsed() < OUI_RETRY)
        {
            return;
        }
        self.oui_attempt = Some(Instant::now());
        start_oui_download(&self.shared, dir, None, true);
    }

    fn store_file(&self) -> Option<PathBuf> {
        self.data_dir
            .as_ref()
            .map(|d| d.join("network").join("devices.json"))
    }

    fn save(&mut self) {
        self.store.prune(now(), self.config.history_days);
        if self.config.history_days == 0 {
            return;
        }
        if let Some(file) = self.store_file()
            && let Err(e) = self.store.save(&file)
        {
            self.error = Some(format!("Could not save device history: {e}"));
        }
    }

    fn publish(&mut self) {
        self.generation += 1;
        let now = now();
        let window = self.config.online_window();
        let own: Vec<Mac> = self.networks.iter().filter_map(|n| n.mac).collect();
        let order = self.config.identity.order();
        let devices = self
            .store
            .devices
            .iter()
            .map(|d| {
                let vendor = d.mac.and_then(|m| self.oui.lookup(m));
                let mut device = d.clone();
                if device.mac.is_some_and(|m| own.contains(&m)) {
                    device.this_pc = true;
                }
                device.computer.os = self
                    .config
                    .computer
                    .os_guess
                    .then(|| osguess::guess(&device))
                    .flatten();
                DeviceView {
                    guess: classify(&device, vendor.as_deref()),
                    name: identity::best_name(&device, &order).map(|(_, n)| n.to_owned()),
                    online: device.this_pc || device.online(now, window),
                    vendor,
                    device,
                }
            })
            .collect();
        let view = NetworkView {
            generation: self.generation,
            devices,
            networks: self.networks.clone(),
            events: self.store.events.iter().cloned().collect(),
            last_round: self.last_round,
            oui: Some(self.oui.source().clone()),
            error: self.error.clone(),
            watched: self.store.watched.clone(),
            online_window: window,
            listening: self.live.status(),
        };
        *lock(&self.shared.view) = Arc::new(view);
        (self.shared.wake)();
    }

    fn reload_oui(&mut self) {
        let file = self.data_dir.as_ref().map(|d| oui::registry_file(d));
        self.oui = OuiDb::load(file.as_deref());
    }

    fn run(mut self, rx: mpsc::Receiver<Command>) {
        self.reload_oui();
        self.networks = read_networks(&self.config);
        self.watch.observe(schedule::fingerprint(&self.networks));
        self.store.prune(now(), self.config.history_days);
        self.publish();
        let mut next_auto = Instant::now();
        let mut next_check = Instant::now() + NETWORK_CHECK;
        loop {
            if self.shared.oui_reload.swap(false, Ordering::SeqCst) {
                self.reload_oui();
                self.publish();
            }
            self.maybe_update_oui();
            self.tick_live();
            let mut wait = if self.config.auto == AutoMode::Off {
                Duration::from_secs(3600)
            } else {
                next_auto.saturating_duration_since(Instant::now())
            };
            if self.shared.oui_busy.load(Ordering::Relaxed) {
                // Pick up the finished download soon.
                wait = wait.min(Duration::from_secs(1));
            }
            if self.config.engine.rescan_on_network_change {
                wait = wait.min(next_check.saturating_duration_since(Instant::now()));
            }
            if self.live.active(&self.config) {
                wait = wait.min(passive::TICK);
            }
            match rx.recv_timeout(wait) {
                Ok(command) => {
                    self.shared.queued.fetch_sub(1, Ordering::Relaxed);
                    // A cancel applies to the running job and to anything
                    // queued before it was pressed.
                    if self.shared.cancel.load(Ordering::Relaxed)
                        && matches!(
                            command,
                            Command::Discover { .. } | Command::ScanPorts { .. }
                        )
                    {
                        if self.shared.queued.load(Ordering::Relaxed) == 0 {
                            self.shared.cancel.store(false, Ordering::Relaxed);
                        }
                        continue;
                    }
                    self.shared.cancel.store(false, Ordering::Relaxed);
                    self.handle(command, &mut next_auto);
                }
                Err(RecvTimeoutError::Timeout) => {
                    if self.config.engine.rescan_on_network_change && Instant::now() >= next_check {
                        next_check = Instant::now() + NETWORK_CHECK;
                        if self.joined_new_network() {
                            self.shared.cancel.store(false, Ordering::Relaxed);
                            self.discover(self.config.auto == AutoMode::Active, false);
                            next_auto = Instant::now() + self.config.interval();
                            continue;
                        }
                    }
                    if Instant::now() < next_auto {
                        // Woken early to check on a download.
                        continue;
                    }
                    if self.config.auto != AutoMode::Off {
                        self.shared.cancel.store(false, Ordering::Relaxed);
                        self.discover(self.config.auto == AutoMode::Active, false);
                    }
                    next_auto = Instant::now() + self.config.interval();
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        self.save();
    }

    /// Passive listening and neighbour watching between rounds.
    fn tick_live(&mut self) {
        let oui = &self.oui;
        let tick = self
            .live
            .tick(&self.config, &mut self.networks, &mut self.store, |m| {
                oui.lookup(m)
            });
        if tick.save {
            self.save();
        }
        if tick.changed {
            self.publish();
        }
    }

    fn handle(&mut self, command: Command, next_auto: &mut Instant) {
        match command {
            Command::Config(config) => {
                let config = *config;
                let schedule_changed = config.auto != self.config.auto
                    || config.interval_minutes != self.config.interval_minutes;
                let networks_changed = config.excluded_networks != self.config.excluded_networks
                    || config.max_hosts != self.config.max_hosts;
                if config.oui_auto_update != self.config.oui_auto_update
                    || config.oui_update_days != self.config.oui_update_days
                {
                    self.oui_attempt = None;
                }
                self.config = config;
                self.store.set_gap(self.config.online_window());
                if schedule_changed {
                    *next_auto = Instant::now() + self.config.interval();
                }
                if networks_changed {
                    self.networks = read_networks(&self.config);
                }
                self.publish();
            }
            Command::Discover { active } => {
                self.discover(active, true);
                *next_auto = Instant::now() + self.config.interval();
            }
            Command::ScanPorts {
                targets,
                preset,
                custom,
            } => self.scan_ports(&targets, preset, &custom),
            Command::Rename(key, label) => {
                self.store.rename(&key, label);
                self.save();
                self.publish();
            }
            Command::Forget(key) => {
                self.store.forget(&key);
                self.save();
                self.publish();
            }
            Command::Merge(keep, other) => {
                self.store
                    .merge(&keep, &other, now(), false, "You merged them".into());
                self.save();
                self.publish();
            }
            Command::Unmerge(key, merged) => {
                self.store.unmerge(&key, &merged);
                self.save();
                self.publish();
            }
            Command::ClearHistory => {
                self.store = Store::default();
                self.store.set_gap(self.config.online_window());
                if let Some(file) = self.store_file() {
                    let _ = std::fs::remove_file(file);
                }
                self.publish();
            }
            Command::Record(events) => {
                self.store.record(now(), events);
                self.save();
                self.publish();
            }
            Command::ReloadOui => {
                self.shared.oui_reload.store(false, Ordering::SeqCst);
                self.reload_oui();
                self.publish();
            }
        }
    }

    fn begin(&self, title: &str) -> Arc<JobProgress> {
        let job = Arc::new(JobProgress::new(title));
        *lock(&self.shared.job) = Some(job.clone());
        (self.shared.wake)();
        job
    }

    fn end(&self) {
        *lock(&self.shared.job) = None;
    }

    /// One discovery round: the neighbour table always; with `active`, a
    /// sweep and name queries too. `manual`: the user asked for it, so it
    /// is never a quick rescan.
    fn discover(&mut self, active: bool, manual: bool) {
        self.networks = read_networks(&self.config);
        let network = schedule::fingerprint(&self.networks);
        let kind = self.cadence.plan(&self.config.engine, manual, &network);
        let job = self.begin(match (active, kind) {
            (false, _) => "Reading the neighbour table",
            (true, RoundKind::Full) => "Scanning the network",
            (true, RoundKind::Quick) => "Quick rescan of known devices",
        });
        job.phase("Reading network adapters", 0);
        let included: Vec<LocalNetwork> = self
            .networks
            .iter()
            .filter(|n| n.included)
            .cloned()
            .collect();
        let attached = attached(&self.networks);
        let mut round = Round {
            gateways: included
                .iter()
                .flat_map(|n| n.gateways.iter().copied())
                .collect(),
            own_macs: included.iter().filter_map(|n| n.mac).collect(),
            merge: self.config.identity.merge_rule(),
            ..Default::default()
        };
        // This PC itself.
        for network in &included {
            for &(ip, _) in &network.addresses {
                if ip.is_ipv4() && is_private_scope(ip) {
                    round.observations.push(Observation {
                        ip,
                        mac: network.mac,
                        source: Source::ThisPc,
                        rtt_ms: None,
                        ttl: None,
                        if_index: network.if_index,
                    });
                }
            }
        }
        let cancel = &self.shared.cancel;
        let known = neighbours(&included, &attached);
        let priority = Priority::new(
            round.gateways.iter().copied(),
            known.iter().map(|o| o.ip),
            self.store
                .devices
                .iter()
                .filter(|d| !d.this_pc)
                .filter_map(|d| d.ip.map(|ip| (ip, d.last_seen))),
        );
        round.observations.extend(known);

        if active && !cancel.load(Ordering::Relaxed) {
            let tuning = self.config.tuning();
            let mut targets: Vec<Target> = Vec::new();
            let own: BTreeSet<IpAddr> = included
                .iter()
                .flat_map(|n| n.addresses.iter().map(|a| a.0))
                .collect();
            for network in included.iter().filter(|n| n.scannable) {
                for (net, local) in network.v4() {
                    if !is_private_scope(IpAddr::V4(local)) {
                        continue;
                    }
                    let range = network
                        .sweep
                        .filter(|s| net.contains(s.network()))
                        .unwrap_or(net);
                    for host in range.hosts() {
                        if own.contains(&IpAddr::V4(host)) || targets.len() >= 65_536 {
                            continue;
                        }
                        if check_target(IpAddr::V4(host), &attached).is_ok() {
                            targets.push(Target {
                                ip: host,
                                local,
                                if_index: network.if_index,
                            });
                        }
                    }
                }
            }
            if kind == RoundKind::Quick {
                targets = schedule::quick_targets(targets, &priority);
            }
            if self.config.engine.smart_order {
                schedule::order(&mut targets, &priority);
            }
            let options = SweepOptions {
                ping: self.config.ping,
                arp: self.config.arp,
                tcp: self.config.tcp_probe,
                in_flight: tuning.workers,
                rate: tuning.rate,
                timeout: tuning.min_timeout.max(Duration::from_millis(300)),
                neighbour_table: self.config.engine.use_neighbour_table,
                second_pass: self.config.engine.second_pass_timeout(),
            };
            round
                .observations
                .extend(sweep(&targets, &options, cancel, &job));
            ipv6::ping_all_nodes(&included, &self.config.listen, cancel);
            // The sweep filled the neighbour table with hardware addresses.
            round.observations.extend(neighbours(&included, &attached));

            if !cancel.load(Ordering::Relaxed) {
                let found: Vec<IpAddr> = round
                    .observations
                    .iter()
                    .map(|o| o.ip)
                    .filter(|ip| !own.contains(ip))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                round.names = self.names(&included, &attached, &found, &job);
                for (&ip, facts) in &round.names {
                    let mac = facts.netbios.as_ref().and_then(|n| n.mac);
                    let source = if facts.mdns.is_some() {
                        Source::Mdns
                    } else if facts.ssdp.is_some() {
                        Source::Ssdp
                    } else if facts.netbios.is_some() {
                        Source::NetBios
                    } else {
                        continue;
                    };
                    round.observations.push(Observation {
                        ip,
                        mac,
                        source,
                        rtt_ms: None,
                        ttl: None,
                        if_index: 0,
                    });
                }
            }
        }

        if active {
            let done = !self.shared.cancel.load(Ordering::Relaxed);
            self.cadence.record(kind, &network, done);
        }
        let rows = wiresight_win::neighbor_table().unwrap_or_default();
        ipv6::prepare(&mut round, &rows, &included, &self.config.listen);
        let finished = now();
        let oui = &self.oui;
        let events = self.store.apply_round(finished, &round, |m| oui.lookup(m));
        let _ = events;
        if active && !self.shared.cancel.load(Ordering::Relaxed) {
            self.ask_devices(None, manual, &job);
        }
        self.last_round = Some((finished, active));
        let scan_after = active
            && self.config.ports_with_network_scan
            && !self.shared.cancel.load(Ordering::Relaxed);
        self.save();
        self.end();
        self.publish();
        if scan_after {
            let window = self.config.online_window();
            let targets: Vec<IpAddr> = self
                .store
                .devices
                .iter()
                .filter(|d| !d.this_pc && d.online(finished, window))
                .filter_map(|d| d.ip)
                .collect();
            let (preset, custom) = (self.config.preset, self.config.custom_ports.clone());
            self.scan_ports(&targets, preset, &custom);
        }
    }

    /// Ask the found devices their names, all methods at once.
    fn names(
        &self,
        included: &[LocalNetwork],
        attached: &[IpNet],
        found: &[IpAddr],
        job: &JobProgress,
    ) -> HashMap<IpAddr, NameFacts> {
        job.phase("Asking devices their names", 0);
        let cancel = &self.shared.cancel;
        let locals: Vec<Ipv4Addr> = included
            .iter()
            .filter(|n| n.scannable)
            .flat_map(|n| n.v4().map(|(_, ip)| ip).collect::<Vec<_>>())
            .filter(|ip| is_private_scope(IpAddr::V4(*ip)))
            .collect();
        let hosts_v4: Vec<Ipv4Addr> = found
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            })
            .take(1024)
            .collect();
        // Reverse DNS goes straight to the network's own DNS server, and
        // only when that server is on a network this PC is attached to, so
        // the addresses of local devices never go to an outside resolver.
        let dns_server = included
            .iter()
            .flat_map(|n| n.dns_servers.iter())
            .find_map(|s| match s {
                IpAddr::V4(v4) if check_target(*s, attached).is_ok() => Some(*v4),
                _ => None,
            });
        let config = &self.config;
        let tuning = config.tuning();
        let mut mdns_out = HashMap::new();
        let mut ssdp_out = HashMap::new();
        let mut netbios_out = HashMap::new();
        let mut dns_out = HashMap::new();
        let mut llmnr_out = HashMap::new();
        let mut unicast_out = HashMap::new();
        let ask = |via: lookup::Via| {
            let pacer = Pacer::new(tuning.rate.min(200));
            lookup::reverse_lookup(
                &hosts_v4,
                via,
                attached,
                &pacer,
                Duration::from_millis(1500),
                cancel,
            )
        };
        std::thread::scope(|scope| {
            let mdns = config.mdns.then(|| {
                scope.spawn(|| {
                    let reverse: &[Ipv4Addr] = if config.identity.mdns_reverse {
                        &hosts_v4
                    } else {
                        &[]
                    };
                    mdns::browse(&locals, attached, reverse, Duration::from_secs(3), cancel)
                })
            });
            let ssdp = config.ssdp.then(|| {
                scope.spawn(|| {
                    ssdp::discover(
                        &locals,
                        attached,
                        Duration::from_secs(3),
                        config.upnp_details,
                        cancel,
                    )
                })
            });
            let nb = config.netbios.then(|| {
                scope.spawn(|| {
                    let pacer = Pacer::new(tuning.rate.min(200));
                    netbios::query(&hosts_v4, &pacer, Duration::from_millis(1500), cancel)
                })
            });
            let dns = dns_server
                .filter(|_| config.reverse_dns)
                .map(|server| scope.spawn(move || ask(lookup::Via::Dns(server))));
            let llmnr = config
                .identity
                .llmnr
                .then(|| scope.spawn(|| ask(lookup::Via::Llmnr)));
            let unicast = (config.mdns && config.identity.mdns_reverse)
                .then(|| scope.spawn(|| ask(lookup::Via::Mdns)));
            if let Some(h) = dns {
                dns_out = h.join().unwrap_or_default();
            }
            if let Some(h) = llmnr {
                llmnr_out = h.join().unwrap_or_default();
            }
            if let Some(h) = unicast {
                unicast_out = h.join().unwrap_or_default();
            }
            if let Some(h) = mdns {
                mdns_out = h.join().unwrap_or_default();
            }
            if let Some(h) = ssdp {
                ssdp_out = h.join().unwrap_or_default();
            }
            if let Some(h) = nb {
                netbios_out = h.join().unwrap_or_default();
            }
        });
        let mut names: HashMap<IpAddr, NameFacts> = HashMap::new();
        for (ip, name) in dns_out {
            names.entry(IpAddr::V4(ip)).or_default().dns = Some(name);
        }
        for (ip, name) in llmnr_out {
            names.entry(IpAddr::V4(ip)).or_default().llmnr = Some(name);
        }
        for (ip, facts) in mdns_out {
            names.entry(ip).or_default().mdns = Some(facts);
        }
        // Names from direct mDNS questions fill in what the multicast
        // round missed.
        for (ip, name) in unicast_out {
            let facts = names
                .entry(IpAddr::V4(ip))
                .or_default()
                .mdns
                .get_or_insert_with(Default::default);
            if facts.hostname.is_none() {
                facts.hostname = Some(name);
            }
        }
        for (ip, facts) in ssdp_out {
            names.entry(ip).or_default().ssdp = Some(facts);
        }
        for (ip, status) in netbios_out {
            names.entry(IpAddr::V4(ip)).or_default().netbios = Some(status);
        }
        names.retain(|ip, _| check_target(*ip, attached).is_ok());
        names
    }

    /// Ask devices that gave a clue about themselves (smart-device
    /// information pages); see [`device_api::run`].
    fn ask_devices(&mut self, only: Option<&[IpAddr]>, force: bool, job: &JobProgress) {
        let attached = attached(&self.networks);
        let oui = &self.oui;
        device_api::run(
            &mut self.store,
            &self.config.ask,
            &attached,
            only,
            force,
            now(),
            |m| oui.lookup(m),
            &self.shared.cancel,
            job,
        );
    }

    fn scan_ports(&mut self, targets: &[IpAddr], preset: PortPreset, custom: &str) {
        let ports = match preset.ports(custom) {
            Ok(p) => p,
            Err(e) => {
                self.error = Some(e);
                self.publish();
                return;
            }
        };
        if self.networks.is_empty() {
            self.networks = read_networks(&self.config);
        }
        let attached = attached(&self.networks);
        let mut allowed = Vec::new();
        for &ip in targets {
            match check_target(ip, &attached) {
                Ok(()) => {
                    if !allowed.contains(&ip) {
                        allowed.push(ip);
                    }
                }
                Err(e) => self.error = Some(e.to_string()),
            }
        }
        if allowed.is_empty() {
            self.publish();
            return;
        }
        let title = if allowed.len() == 1 {
            format!("Scanning ports on {}", allowed[0])
        } else {
            format!("Scanning ports on {} devices", allowed.len())
        };
        let job = self.begin(&title);
        let tuning = self.config.tuning();
        let results = portscan::scan(&allowed, &ports, &tuning, &self.shared.cancel, &job);
        let at = now();
        let details = computer::probe(
            &results,
            &attached,
            &self.config.computer,
            at,
            &self.shared.cancel,
            &job,
        );
        for host in results {
            self.store.apply_scan(
                at,
                host.ip,
                preset.short(),
                &ports,
                host.open,
                host.complete,
            );
        }
        computer::apply(&mut self.store, &ports, details);
        self.ask_devices(Some(&allowed), true, &job);
        self.error = None;
        self.save();
        self.end();
        self.publish();
    }
}

/// The registry downloaded at `at` is due for an automatic download.
fn oui_due(at: u64, now: u64, config: &Config) -> bool {
    config.oui_next_update(at).is_some_and(|next| now >= next)
}

/// Rows of the neighbour table that are devices on the included networks.
fn neighbours(included: &[LocalNetwork], attached: &[IpNet]) -> Vec<Observation> {
    let Ok(rows) = wiresight_win::neighbor_table() else {
        return Vec::new();
    };
    let interfaces: BTreeSet<u32> = included
        .iter()
        .flat_map(|n| [n.if_index, n.ipv6_index])
        .filter(|&i| i != 0)
        .collect();
    rows.into_iter()
        .filter(|row| interfaces.contains(&row.if_index))
        .filter(|row| {
            !matches!(
                row.state,
                wiresight_win::NeighborState::Unreachable
                    | wiresight_win::NeighborState::Incomplete
            )
        })
        .filter_map(|row| {
            let mac = Mac(row.mac?);
            (mac.is_unicast() && check_target(row.ip, attached).is_ok() && !row.ip.is_loopback())
                .then_some(Observation {
                    ip: row.ip,
                    mac: Some(mac),
                    source: Source::Neighbors,
                    rtt_ms: None,
                    ttl: None,
                    if_index: row.if_index,
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_for_host_limits() {
        assert_eq!(prefix_for(1024), 22);
        assert_eq!(prefix_for(256), 24);
        assert_eq!(prefix_for(1000), 23);
        assert_eq!(prefix_for(1), 30);
        assert_eq!(prefix_for(1_000_000), 16);
    }

    #[test]
    fn registry_updates_fall_due_after_the_chosen_days() {
        let day = 86_400;
        let mut config = Config::default();
        // Off by default: never due.
        assert!(!oui_due(0, 1000 * day, &config));
        config.oui_auto_update = true;
        config.oui_update_days = 7;
        assert!(!oui_due(10 * day, 16 * day, &config));
        assert!(oui_due(10 * day, 17 * day, &config));
        config.oui_update_days = 1000;
        assert!(!oui_due(0, 364 * day, &config));
        assert!(oui_due(0, 365 * day, &config));
    }

    #[test]
    fn automatic_registry_update_needs_a_downloaded_copy() {
        // With only the built-in list, nothing is downloaded even when on.
        let config = Config {
            auto: AutoMode::Off,
            history_days: 0,
            oui_auto_update: true,
            oui_update_days: 1,
            ..Config::default()
        };
        let dir = std::env::temp_dir().join(format!("wiresight-oui-auto-{}", std::process::id()));
        let shared = Arc::new(Shared {
            view: Mutex::new(Arc::new(NetworkView::default())),
            job: Mutex::new(None),
            cancel: AtomicBool::new(false),
            queued: AtomicUsize::new(0),
            oui_busy: AtomicBool::new(false),
            oui_reload: AtomicBool::new(false),
            oui_message: Mutex::new(None),
            wake: Box::new(|| {}),
        });
        let mut worker = Worker::new(config, Some(dir), shared.clone());
        worker.maybe_update_oui();
        assert!(!shared.oui_busy.load(Ordering::SeqCst));
        assert!(worker.oui_attempt.is_none());
    }

    #[test]
    fn service_starts_reads_passively_and_refuses_public_targets() {
        // Passive only: reads adapters and the neighbour table, sends
        // nothing. A port scan of a public address is refused.
        let config = Config {
            auto: AutoMode::Off,
            history_days: 0,
            ..Config::default()
        };
        let discovery = Discovery::spawn_in(config, None, || {}).expect("spawn");
        discovery.scan_ports(
            vec!["8.8.8.8".parse().expect("ip")],
            PortPreset::Quick,
            String::new(),
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let view = discovery.view();
            if view
                .error
                .as_deref()
                .is_some_and(|e| e.contains("internet address"))
            {
                break;
            }
            assert!(Instant::now() < deadline, "no refusal: {:?}", view.error);
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(discovery.progress().is_none());
        assert_eq!(discovery.events_since(0), Vec::new());
    }

    #[test]
    fn scans_loopback_ports_through_the_service() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(4).flatten() {
                drop(stream);
            }
        });
        let config = Config {
            auto: AutoMode::Off,
            history_days: 0,
            banners: false,
            ..Config::default()
        };
        let discovery = Discovery::spawn_in(config, None, || {}).expect("spawn");
        discovery.scan_ports(
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            PortPreset::Custom,
            port.to_string(),
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let view = discovery.view();
            if let Some(device) = view
                .devices
                .iter()
                .find(|d| d.device.ip == Some(IpAddr::V4(Ipv4Addr::LOCALHOST)))
            {
                assert!(device.device.ports.contains_key(&port));
                break;
            }
            assert!(Instant::now() < deadline, "scan did not finish");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    #[ignore = "probes the real local network; run by hand"]
    fn active_discovery_on_the_lan() {
        let discovery = Discovery::spawn_in(
            Config {
                auto: AutoMode::Off,
                history_days: 0,
                ..Config::default()
            },
            None,
            || {},
        )
        .expect("spawn");
        let start = Instant::now();
        discovery.scan_network();
        // Time the sweep (until names are asked for) and the whole round.
        let mut sweep_done = None;
        let mut last_phase = String::new();
        loop {
            match discovery.progress() {
                Some(p) => {
                    if p.phase != last_phase {
                        println!("{:>6} ms  {}", start.elapsed().as_millis(), p.phase);
                        last_phase = p.phase.clone();
                    }
                    if sweep_done.is_none() && p.phase.contains("names") {
                        sweep_done = Some(start.elapsed());
                    }
                }
                None if start.elapsed() > Duration::from_secs(2) && discovery.queued() == 0 => {
                    break;
                }
                None => {}
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        println!("sweep {:?}, whole round {:?}", sweep_done, start.elapsed());
        for d in &discovery.view().devices {
            println!(
                "{:?} {:?} {:?} {}",
                d.device.ip,
                d.device.mac,
                d.vendor,
                d.guess.describe()
            );
        }
    }
}
