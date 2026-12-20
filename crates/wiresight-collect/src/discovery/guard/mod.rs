//! Keeping an eye on the network between scans:
//!
//! - [`igd`] reads the ports the router opened to the internet (UPnP);
//! - [`pings`] keeps the ping history and uptime of watched devices;
//! - [`risks`] points out risky services in plain language;
//! - [`wol`] wakes devices up (Wake-on-LAN).
//!
//! [`Guard`] runs on its own thread, so pings keep their rhythm while a
//! long scan runs. It is fed the latest [`NetworkView`] and the devices the
//! user watches, and publishes a [`GuardView`]. Changes worth telling the
//! user about come out of [`Guard::take_events`] as [`GuardEvent`]s, ready
//! to be kept in the device history ([`super::Discovery::record_events`])
//! and raised as alerts.

pub mod igd;
pub mod pings;
pub mod risks;
pub mod wol;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use wiresight_core::Severity;

use super::engine::{LocalNetwork, NetworkView};
use super::net::{IpNet, check_target, is_private_scope};
use super::store::Device;
use igd::{PortMapping, RouterReport, UpnpState};
use pings::{Change, LinkState, PingBook, PingHistory, Sample};
use risks::Finding;

/// Which devices the ping monitor watches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchScope {
    /// The router, and the devices marked "Watch this device".
    RouterAndMarked,
    /// Only the devices marked "Watch this device".
    Marked,
    /// Every device online now, as well as the router and marked ones.
    AllOnline,
}

impl WatchScope {
    pub const ALL: [WatchScope; 3] = [
        WatchScope::RouterAndMarked,
        WatchScope::Marked,
        WatchScope::AllOnline,
    ];

    pub fn label(self) -> &'static str {
        match self {
            WatchScope::RouterAndMarked => "The router and the devices you watch",
            WatchScope::Marked => "Only the devices you watch",
            WatchScope::AllOnline => "Every device that is online (more pings)",
        }
    }
}

/// Settings for the router check, the ping monitor, risk checks and
/// Wake-on-LAN. One field of [`super::Config`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardConfig {
    /// Ask the router (UPnP) which ports it opened to the internet.
    pub router_check: bool,
    pub router_every_minutes: u32,
    /// Alert when the router opens a new port to the internet.
    pub notify_new_mapping: bool,
    /// Ping watched devices on a timer.
    pub monitor: bool,
    pub monitor_every_secs: u32,
    pub watch: WatchScope,
    /// Days of hourly ping summaries kept.
    pub monitor_days: u32,
    /// Alert when a watched device stops answering or comes back.
    pub notify_down_up: bool,
    /// Missed pings in a row before a device counts as down.
    pub down_after: u32,
    /// Answers in a row before it counts as back.
    pub up_after: u32,
    /// Look for risky services.
    pub risks: bool,
    /// Rules switched off, by id. New rules start on.
    pub disabled_rules: BTreeSet<String>,
    /// Alert when a new risk is found.
    pub notify_risks: bool,
    /// UDP port for Wake-on-LAN: 9 or 7.
    pub wol_port: u16,
}

impl Default for GuardConfig {
    fn default() -> Self {
        GuardConfig {
            router_check: true,
            router_every_minutes: 60,
            notify_new_mapping: true,
            monitor: true,
            monitor_every_secs: 60,
            watch: WatchScope::RouterAndMarked,
            monitor_days: 30,
            notify_down_up: true,
            down_after: 3,
            up_after: 2,
            risks: true,
            disabled_rules: BTreeSet::new(),
            notify_risks: true,
            wol_port: 9,
        }
    }
}

impl GuardConfig {
    pub const MONITOR_SECS: (u32, u32) = (10, 3600);
    pub const ROUTER_MINUTES: (u32, u32) = (5, 1440);

    /// Whether the rule `id` runs.
    pub fn rule_on(&self, id: &str) -> bool {
        self.risks && !self.disabled_rules.contains(id)
    }

    pub fn monitor_every(&self) -> Duration {
        let (low, high) = Self::MONITOR_SECS;
        Duration::from_secs(u64::from(self.monitor_every_secs.clamp(low, high)))
    }

    pub fn router_every(&self) -> Duration {
        let (low, high) = Self::ROUTER_MINUTES;
        Duration::from_secs(u64::from(self.router_every_minutes.clamp(low, high)) * 60)
    }

    pub fn keep_days(&self) -> u32 {
        self.monitor_days.clamp(1, 366)
    }

    pub fn wake_port(&self) -> u16 {
        if wol::PORTS.contains(&self.wol_port) {
            self.wol_port
        } else {
            9
        }
    }
}

/// Something the guard noticed, kept in the device history as
/// [`super::EventKind::Guard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuardEvent {
    /// The router opened a new port to the internet.
    PortMappingAdded {
        gateway: IpAddr,
        mapping: PortMapping,
        /// Why the port is dangerous, when it is.
        risk: Option<String>,
    },
    /// A watched device stopped answering pings.
    DeviceDown { ip: IpAddr, name: String },
    /// A watched device answers again.
    DeviceUp {
        ip: IpAddr,
        name: String,
        after_secs: u64,
    },
    /// A risky service was found on a device.
    RiskFound {
        rule: String,
        severity: Severity,
        name: String,
        title: String,
        why: String,
        todo: String,
    },
}

fn span_words(secs: u64) -> String {
    match secs {
        0..=89 => format!("{secs} seconds"),
        90..=5399 => format!("{} minutes", (secs + 30) / 60),
        5400..=172_799 => format!("{} hours", (secs + 1800) / 3600),
        _ => format!("{} days", (secs + 43_200) / 86_400),
    }
}

impl GuardEvent {
    pub fn severity(&self) -> Option<Severity> {
        match self {
            GuardEvent::PortMappingAdded { risk: Some(_), .. } => Some(Severity::Alert),
            GuardEvent::PortMappingAdded { .. } => Some(Severity::Warning),
            GuardEvent::DeviceDown { .. } => Some(Severity::Notice),
            GuardEvent::DeviceUp { .. } => None,
            GuardEvent::RiskFound { severity, .. } => Some(*severity),
        }
    }

    pub fn title(&self) -> String {
        match self {
            GuardEvent::PortMappingAdded { mapping, .. } => format!(
                "Router opened internet port {} ({}) to {}",
                mapping.external_port, mapping.protocol, mapping.internal_client
            ),
            GuardEvent::DeviceDown { name, .. } => format!("{name} stopped answering"),
            GuardEvent::DeviceUp { name, .. } => format!("{name} answers again"),
            GuardEvent::RiskFound { name, title, .. } => format!("{title} on {name}"),
        }
    }

    pub fn detail(&self) -> String {
        match self {
            GuardEvent::PortMappingAdded { mapping, risk, .. } => {
                let what = if mapping.description.is_empty() {
                    String::new()
                } else {
                    format!(" It calls itself \u{201c}{}\u{201d}.", mapping.description)
                };
                let risk = risk
                    .as_deref()
                    .map_or(String::new(), |r| format!(" This is risky: {r}."));
                format!(
                    "A device asked the router (through UPnP) to forward internet port {} to \
                     port {} on {}, so anyone on the internet can now reach it.{what}{risk} If \
                     you did not expect this, remove it in the router's settings.",
                    mapping.external_port, mapping.internal_port, mapping.internal_client
                )
            }
            GuardEvent::DeviceDown { ip, .. } => format!(
                "{ip} has stopped answering pings. It may be switched off, asleep, or \
                 disconnected."
            ),
            GuardEvent::DeviceUp { ip, after_secs, .. } => format!(
                "{ip} answers pings again after {} without answering.",
                span_words(*after_secs)
            ),
            GuardEvent::RiskFound { why, todo, .. } => format!("{why} What to do: {todo}"),
        }
    }
}

/// A watched device as the monitor sees it now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkView {
    /// `None` until a few pings settle it.
    pub up: Option<bool>,
    pub since: u64,
    pub last: Option<Sample>,
    /// Alerts are raised for it (the router and marked devices).
    pub alerting: bool,
    /// It answered at least one ping in the last day, so pings tell
    /// whether it is there.
    pub answering: bool,
}

/// What the guard publishes.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GuardView {
    pub generation: u64,
    /// The latest router checks, one per router.
    pub routers: Vec<RouterReport>,
    pub router_busy: bool,
    /// Every finding, the dismissed ones flagged.
    pub findings: Vec<Finding>,
    /// Devices being pinged, by key.
    pub links: BTreeMap<String, LinkView>,
    /// Devices the user woke, and when.
    pub woken: BTreeMap<String, u64>,
}

impl GuardView {
    pub fn findings_for<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a Finding> + 'a {
        self.findings.iter().filter(move |f| f.device == key)
    }
}

/// Saved between runs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    /// Finding keys the user dismissed.
    dismissed: BTreeSet<String>,
    known_findings: BTreeSet<String>,
    findings_baseline: bool,
    /// Mappings already seen, as `gateway|key`.
    known_mappings: BTreeSet<String>,
    mappings_baseline: bool,
    routers: Vec<RouterReport>,
    woken: BTreeMap<String, u64>,
}

/// Most dismissals and woken devices remembered.
const MAX_REMEMBERED: usize = 4096;
/// Most devices pinged in one round.
pub const MAX_TARGETS: usize = 256;
/// How often the ping history is written to disk.
const SAVE_PINGS: Duration = Duration::from_secs(10 * 60);
/// The first router check waits this long after start.
const FIRST_ROUTER_CHECK: Duration = Duration::from_secs(20);

enum Command {
    Config(GuardConfig),
    Inputs {
        view: Arc<NetworkView>,
        watched: Vec<String>,
    },
    CheckRouter,
    Dismiss(String, bool),
    Woken(String, u64),
}

struct Shared {
    view: Mutex<Arc<GuardView>>,
    book: Mutex<PingBook>,
    outbox: Mutex<Vec<(Option<String>, GuardEvent)>>,
    router_result: Mutex<Option<Vec<RouterReport>>>,
    router_busy: AtomicBool,
    cancel: AtomicBool,
    wake: Box<dyn Fn() + Send + Sync>,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Handle to the guard service. Dropping it stops the service and saves.
#[derive(Debug)]
pub struct Guard {
    shared: Arc<Shared>,
    commands: mpsc::Sender<Command>,
}

impl Guard {
    /// Start the service, keeping its files in `data_dir` (none: memory
    /// only). `on_update` is called from the service thread when there is
    /// something new.
    pub fn spawn_in(
        config: GuardConfig,
        data_dir: Option<PathBuf>,
        on_update: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, crate::Error> {
        let dir = data_dir.map(|d| d.join("network"));
        let book = dir
            .as_ref()
            .map(|d| PingBook::load(&d.join("pings.json")))
            .unwrap_or_default();
        let saved: Saved = dir
            .as_ref()
            .and_then(|d| std::fs::read(d.join("guard.json")).ok())
            .filter(|b| b.len() <= 16 * 1024 * 1024)
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let shared = Arc::new(Shared {
            view: Mutex::new(Arc::new(GuardView::default())),
            book: Mutex::new(book),
            outbox: Mutex::new(Vec::new()),
            router_result: Mutex::new(None),
            router_busy: AtomicBool::new(false),
            cancel: AtomicBool::new(false),
            wake: Box::new(on_update),
        });
        let (tx, rx) = mpsc::channel();
        let mut worker = Worker {
            config,
            saved,
            dir,
            shared: shared.clone(),
            view: Arc::new(NetworkView::default()),
            watched: Vec::new(),
            links: HashMap::new(),
            findings: Vec::new(),
            generation: 0,
            started: Instant::now(),
            last_ping: None,
            inputs_changed: false,
            last_router: None,
            pings_saved: Instant::now(),
        };
        std::thread::Builder::new()
            .name("wiresight-guard".into())
            .spawn(move || {
                worker.publish();
                worker.run(rx);
            })?;
        Ok(Guard {
            shared,
            commands: tx,
        })
    }

    fn send(&self, command: Command) {
        let _ = self.commands.send(command);
    }

    pub fn view(&self) -> Arc<GuardView> {
        lock(&self.shared.view).clone()
    }

    pub fn set_config(&self, config: GuardConfig) {
        self.send(Command::Config(config));
    }

    /// The latest devices and networks, and the keys of devices the user
    /// watches.
    pub fn set_inputs(&self, view: Arc<NetworkView>, watched: Vec<String>) {
        self.send(Command::Inputs { view, watched });
    }

    /// Check the router now.
    pub fn check_router(&self) {
        self.send(Command::CheckRouter);
    }

    /// Ignore a finding (by [`Finding::key`]), or show it again.
    pub fn dismiss(&self, finding: &str, dismissed: bool) {
        self.send(Command::Dismiss(finding.to_owned(), dismissed));
    }

    /// Changes noticed since the last call, with the key of the device
    /// each concerns.
    pub fn take_events(&self) -> Vec<(Option<String>, GuardEvent)> {
        std::mem::take(&mut *lock(&self.shared.outbox))
    }

    /// The ping history of one device.
    pub fn history(&self, key: &str) -> Option<PingHistory> {
        lock(&self.shared.book).devices.get(key).cloned()
    }

    /// Send a Wake-on-LAN packet to `device`, on the network it was seen
    /// on, to UDP `port` (9 or 7). Returns what was done.
    pub fn wake(
        &self,
        device: &Device,
        networks: &[LocalNetwork],
        port: u16,
    ) -> Result<String, String> {
        let (local, broadcast) = wol::wake_target(device, networks)?;
        let Some(mac) = device.mac else {
            return Err("Its hardware address is not known.".into());
        };
        let port = if wol::PORTS.contains(&port) { port } else { 9 };
        wol::send(mac, local, broadcast, port)
            .map_err(|e| format!("Could not send the wake-up packet: {e}"))?;
        self.send(Command::Woken(device.key.clone(), now()));
        Ok(format!(
            "Wake-up packet sent to {mac} through {broadcast}, port {port}"
        ))
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.shared.cancel.store(true, Ordering::Relaxed);
    }
}

/// One device to ping.
#[derive(Debug, Clone, PartialEq)]
struct Target {
    key: String,
    name: String,
    ip: Ipv4Addr,
    source: Option<Ipv4Addr>,
    alerting: bool,
}

struct Worker {
    config: GuardConfig,
    saved: Saved,
    dir: Option<PathBuf>,
    shared: Arc<Shared>,
    view: Arc<NetworkView>,
    watched: Vec<String>,
    links: HashMap<String, (LinkState, bool)>,
    findings: Vec<Finding>,
    generation: u64,
    started: Instant,
    last_ping: Option<Instant>,
    /// New devices or watch choices came in since the last ping round.
    inputs_changed: bool,
    last_router: Option<Instant>,
    pings_saved: Instant,
}

/// This PC's address on the network holding `ip`.
fn source_for(networks: &[LocalNetwork], ip: Ipv4Addr) -> Option<Ipv4Addr> {
    networks
        .iter()
        .filter(|n| n.included)
        .flat_map(|n| n.addresses.iter())
        .find_map(|&(addr, prefix)| match addr {
            IpAddr::V4(local) => IpNet::new(addr, prefix)
                .filter(|net| net.contains(IpAddr::V4(ip)))
                .map(|_| local),
            IpAddr::V6(_) => None,
        })
}

/// The devices to ping: the router and marked devices first.
fn targets(view: &NetworkView, watched: &[String], scope: WatchScope) -> Vec<Target> {
    let attached = view.attached();
    let mut out: Vec<Target> = Vec::new();
    for pass in 0..2 {
        for d in &view.devices {
            if d.device.this_pc || out.len() >= MAX_TARGETS {
                continue;
            }
            let marked = watched.contains(&d.device.key);
            let router = d.device.gateway && scope != WatchScope::Marked;
            let alerting = marked || router;
            let wanted = match pass {
                0 => alerting,
                _ => !alerting && scope == WatchScope::AllOnline && d.online,
            };
            if !wanted {
                continue;
            }
            let Some(IpAddr::V4(ip)) = d.device.ip else {
                continue;
            };
            if check_target(IpAddr::V4(ip), &attached).is_err() || ip.is_loopback() {
                continue;
            }
            let name = d.name.clone().unwrap_or_else(|| ip.to_string());
            out.push(Target {
                key: d.device.key.clone(),
                name,
                ip,
                source: source_for(&view.networks, ip),
                alerting,
            });
        }
    }
    out
}

/// Ping every target once; the round trip of each, or `None` when lost.
fn ping_all(targets: &[Target]) -> Vec<Option<u16>> {
    let mut out = vec![None; targets.len()];
    if targets.is_empty() {
        return out;
    }
    let timeout = Duration::from_secs(1);
    let Ok(mut batch) = wiresight_win::PingBatch::new(
        targets.len().min(MAX_TARGETS),
        &wiresight_win::PingOptions::default(),
    ) else {
        return out;
    };
    let rtt = |outcome: wiresight_win::PingOutcome, ip: Ipv4Addr| match outcome {
        wiresight_win::PingOutcome::Reply { rtt, from, .. } if from == IpAddr::V4(ip) => {
            Some(rtt.as_millis().min(60_000) as u16)
        }
        _ => None,
    };
    for (i, t) in targets.iter().enumerate() {
        if let Some(outcome) = batch.send(i as u64, t.ip, t.source, timeout) {
            out[i] = rtt(outcome, t.ip);
        }
    }
    let deadline = Instant::now() + timeout + Duration::from_millis(1500);
    while batch.in_flight() > 0 && Instant::now() < deadline {
        for (tag, outcome) in batch.poll(Duration::from_millis(200)) {
            if let Some(t) = targets.get(tag as usize) {
                out[tag as usize] = rtt(outcome, t.ip);
            }
        }
    }
    out
}

/// The routers to check: private IPv4 gateways of included networks, with
/// this PC's address on each.
fn routers(view: &NetworkView) -> Vec<(Ipv4Addr, Ipv4Addr)> {
    let attached = view.attached();
    let mut out = Vec::new();
    for network in view.networks.iter().filter(|n| n.included) {
        for gateway in &network.gateways {
            let IpAddr::V4(g) = *gateway else { continue };
            if !is_private_scope(*gateway) || check_target(*gateway, &attached).is_err() {
                continue;
            }
            if let Some(local) = source_for(std::slice::from_ref(network), g)
                && !out.iter().any(|(o, _)| *o == g)
                && out.len() < 4
            {
                out.push((g, local));
            }
        }
    }
    out
}

impl Worker {
    fn run(mut self, rx: mpsc::Receiver<Command>) {
        loop {
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(command) => self.handle(command),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            if self.shared.cancel.load(Ordering::Relaxed) {
                break;
            }
            self.collect_router();
            self.maybe_ping();
            self.maybe_check_router(false);
            if self.pings_saved.elapsed() >= SAVE_PINGS {
                self.save_pings();
            }
        }
        self.save_pings();
        self.save();
    }

    fn handle(&mut self, command: Command) {
        match command {
            Command::Config(config) => {
                let risks_changed = config.risks != self.config.risks
                    || config.disabled_rules != self.config.disabled_rules;
                self.config = config;
                self.inputs_changed = true;
                if risks_changed {
                    self.evaluate();
                }
                self.publish();
            }
            Command::Inputs { view, watched } => {
                let changed = view.generation != self.view.generation || watched != self.watched;
                self.view = view;
                self.watched = watched;
                if changed {
                    self.inputs_changed = true;
                    self.evaluate();
                    self.publish();
                }
            }
            Command::CheckRouter => self.maybe_check_router(true),
            Command::Dismiss(key, on) => {
                if on {
                    if self.saved.dismissed.len() < MAX_REMEMBERED {
                        self.saved.dismissed.insert(key);
                    }
                } else {
                    self.saved.dismissed.remove(&key);
                }
                self.evaluate();
                self.save();
                self.publish();
            }
            Command::Woken(key, at) => {
                self.saved.woken.insert(key, at);
                while self.saved.woken.len() > MAX_REMEMBERED {
                    let oldest = self
                        .saved
                        .woken
                        .iter()
                        .min_by_key(|(_, at)| **at)
                        .map(|(k, _)| k.clone());
                    match oldest {
                        Some(k) => self.saved.woken.remove(&k),
                        None => break,
                    };
                }
                self.save();
                self.publish();
            }
        }
    }

    fn emit(&self, device: Option<String>, event: GuardEvent) {
        lock(&self.shared.outbox).push((device, event));
    }

    fn publish(&mut self) {
        self.generation += 1;
        let day_ago = now().saturating_sub(pings::RECENT_SECS);
        let links = self
            .links
            .iter()
            .map(|(key, (state, alerting))| {
                let book = lock(&self.shared.book);
                let history = book.devices.get(key);
                let last = history.and_then(PingHistory::last);
                let answering = history.is_some_and(|h| h.tally(day_ago).answered > 0);
                (
                    key.clone(),
                    LinkView {
                        up: state.up,
                        since: state.since,
                        last,
                        alerting: *alerting,
                        answering,
                    },
                )
            })
            .collect();
        let view = GuardView {
            generation: self.generation,
            routers: self.saved.routers.clone(),
            router_busy: self.shared.router_busy.load(Ordering::Relaxed),
            findings: self.findings.clone(),
            links,
            woken: self.saved.woken.clone(),
        };
        *lock(&self.shared.view) = Arc::new(view);
        (self.shared.wake)();
    }

    fn maybe_ping(&mut self) {
        if !self.config.monitor {
            if !self.links.is_empty() {
                self.links.clear();
                self.publish();
            }
            return;
        }
        let due = self
            .last_ping
            .is_none_or(|t| t.elapsed() >= self.config.monitor_every());
        let fresh = std::mem::take(&mut self.inputs_changed);
        if !due && !fresh {
            return;
        }
        let targets = targets(&self.view, &self.watched, self.config.watch);
        let before = self.links.len();
        self.links
            .retain(|key, _| targets.iter().any(|t| t.key == *key));
        // A device newly watched is pinged at once; otherwise wait.
        if !due && targets.iter().all(|t| self.links.contains_key(&t.key)) {
            if self.links.len() != before {
                self.publish();
            }
            return;
        }
        if targets.is_empty() {
            if self.links.len() != before {
                self.publish();
            }
            return;
        }
        self.last_ping = Some(Instant::now());
        let results = ping_all(&targets);
        let at = now();
        let keep = self.config.keep_days();
        {
            let mut book = lock(&self.shared.book);
            for (t, rtt) in targets.iter().zip(&results) {
                book.record(&t.key, Sample(at, *rtt), keep);
            }
        }
        for (t, rtt) in targets.iter().zip(&results) {
            let (state, alerting) = self
                .links
                .entry(t.key.clone())
                .or_insert((LinkState::default(), t.alerting));
            *alerting = t.alerting;
            let change = state.note(
                rtt.is_some(),
                at,
                self.config.down_after.clamp(1, 60),
                self.config.up_after.clamp(1, 60),
            );
            if !t.alerting {
                continue;
            }
            match change {
                Some(Change::Down) => self.emit(
                    Some(t.key.clone()),
                    GuardEvent::DeviceDown {
                        ip: IpAddr::V4(t.ip),
                        name: t.name.clone(),
                    },
                ),
                Some(Change::Up(after)) => self.emit(
                    Some(t.key.clone()),
                    GuardEvent::DeviceUp {
                        ip: IpAddr::V4(t.ip),
                        name: t.name.clone(),
                        after_secs: after,
                    },
                ),
                None => {}
            }
        }
        self.publish();
    }

    fn save_pings(&mut self) {
        self.pings_saved = Instant::now();
        let at = now();
        let keep = self.config.keep_days();
        let book = {
            let mut book = lock(&self.shared.book);
            book.prune(at, keep);
            book.clone()
        };
        if let Some(dir) = &self.dir {
            let _ = book.save(&dir.join("pings.json"));
        }
    }

    fn save(&self) {
        if let Some(dir) = &self.dir
            && let Ok(bytes) = serde_json::to_vec(&self.saved)
        {
            let _ = crate::config::write_atomic(&dir.join("guard.json"), &bytes);
        }
    }

    /// Start a router check when one is due (or `now` is set) and none is
    /// running. The check runs on a thread of its own.
    fn maybe_check_router(&mut self, now_please: bool) {
        if self.shared.router_busy.load(Ordering::Relaxed) || self.view.networks.is_empty() {
            return;
        }
        if !now_please {
            if !self.config.router_check || self.started.elapsed() < FIRST_ROUTER_CHECK {
                return;
            }
            if self
                .last_router
                .is_some_and(|t| t.elapsed() < self.config.router_every())
            {
                return;
            }
        }
        self.last_router = Some(Instant::now());
        let list = routers(&self.view);
        if list.is_empty() {
            return;
        }
        let attached = self.view.attached();
        let shared = self.shared.clone();
        shared.router_busy.store(true, Ordering::Relaxed);
        let started = std::thread::Builder::new()
            .name("wiresight-router-check".into())
            .spawn(move || {
                let reports: Vec<RouterReport> = list
                    .iter()
                    .map(|&(g, local)| {
                        igd::check_router(g, local, &attached, now(), &shared.cancel)
                    })
                    .collect();
                *lock(&shared.router_result) = Some(reports);
                shared.router_busy.store(false, Ordering::Relaxed);
                (shared.wake)();
            });
        if started.is_err() {
            self.shared.router_busy.store(false, Ordering::Relaxed);
        }
        self.publish();
    }

    /// Take a finished router check: note new mappings, re-check risks.
    fn collect_router(&mut self) {
        let Some(reports) = lock(&self.shared.router_result).take() else {
            return;
        };
        for report in &reports {
            let Some(gateway) = report.gateway else {
                continue;
            };
            if report.state != UpnpState::On || !report.complete {
                continue;
            }
            let prefix = format!("{gateway}|");
            let current: BTreeSet<String> = report
                .mappings
                .iter()
                .map(|m| format!("{prefix}{}", m.key()))
                .collect();
            if self.saved.mappings_baseline {
                for m in &report.mappings {
                    if self
                        .saved
                        .known_mappings
                        .contains(&format!("{prefix}{}", m.key()))
                    {
                        continue;
                    }
                    let device = m.internal_ip.and_then(|ip| {
                        self.view
                            .devices
                            .iter()
                            .find(|d| d.device.has_ip(ip))
                            .map(|d| d.device.key.clone())
                    });
                    self.emit(
                        device,
                        GuardEvent::PortMappingAdded {
                            gateway,
                            mapping: m.clone(),
                            risk: m.risk().map(str::to_owned),
                        },
                    );
                }
            }
            self.saved
                .known_mappings
                .retain(|k| !k.starts_with(&prefix));
            self.saved.known_mappings.extend(current);
        }
        if reports.iter().any(|r| r.state != UpnpState::Unknown) {
            self.saved.mappings_baseline = true;
        }
        // The latest report of each router replaces the one before.
        for report in reports {
            match self
                .saved
                .routers
                .iter_mut()
                .find(|r| r.gateway == report.gateway)
            {
                Some(old) => *old = report,
                None => self.saved.routers.push(report),
            }
        }
        let gateways: Vec<IpAddr> = routers(&self.view)
            .into_iter()
            .map(|(g, _)| IpAddr::V4(g))
            .collect();
        if !gateways.is_empty() {
            self.saved
                .routers
                .retain(|r| r.gateway.is_some_and(|g| gateways.contains(&g)));
        }
        self.evaluate();
        self.save();
        self.publish();
    }

    /// Run the risk rules on every device; raise new findings.
    fn evaluate(&mut self) {
        if !self.config.risks {
            self.findings.clear();
            return;
        }
        let mut all = Vec::new();
        for d in self.view.devices.iter().filter(|d| !d.device.this_pc) {
            let router = self
                .saved
                .routers
                .iter()
                .find(|r| r.gateway.is_some_and(|g| d.device.has_ip(g)));
            let facts = risks::facts(&d.device);
            let input = risks::Input {
                device: &d.device,
                facts: &facts,
                router,
                routers: &self.saved.routers,
            };
            for mut finding in risks::evaluate(&input, |id| self.config.rule_on(id)) {
                finding.dismissed = self.saved.dismissed.contains(&finding.key());
                let name = d
                    .name
                    .clone()
                    .or_else(|| d.device.ip.map(|ip| ip.to_string()))
                    .unwrap_or_else(|| d.device.key.clone());
                all.push((finding, name));
            }
        }
        if self.view.devices.is_empty() {
            // Nothing loaded yet: keep what is known.
            self.findings = all.into_iter().map(|(f, _)| f).collect();
            return;
        }
        if self.saved.findings_baseline {
            for (f, name) in &all {
                if f.dismissed || self.saved.known_findings.contains(&f.key()) {
                    continue;
                }
                self.emit(
                    Some(f.device.clone()),
                    GuardEvent::RiskFound {
                        rule: f.rule.clone(),
                        severity: f.severity,
                        name: name.clone(),
                        title: f.title.clone(),
                        why: f.why.clone(),
                        todo: f.todo.clone(),
                    },
                );
            }
        }
        // Rules switched off keep their findings known, so switching them
        // back on raises nothing.
        let config = &self.config;
        let mut known: BTreeSet<String> = self
            .saved
            .known_findings
            .iter()
            .filter(|k| {
                k.rsplit('|')
                    .next()
                    .is_some_and(|rule| !config.rule_on(rule))
            })
            .cloned()
            .collect();
        known.extend(all.iter().map(|(f, _)| f.key()));
        let changed = known != self.saved.known_findings || !self.saved.findings_baseline;
        self.saved.known_findings = known;
        self.saved.findings_baseline = true;
        self.findings = all.into_iter().map(|(f, _)| f).collect();
        if changed {
            self.save();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::engine::DeviceView;
    use crate::discovery::store::OpenPort;
    use crate::discovery::{Confidence, DeviceKind, Guess};

    fn view_with(ports: &[u16]) -> Arc<NetworkView> {
        let mut device = Device {
            key: "mac:00:11:22:33:44:55".into(),
            ip: Some("192.168.1.20".parse().expect("ip")),
            ..Default::default()
        };
        for &p in ports {
            device.ports.insert(
                p,
                OpenPort {
                    port: p,
                    ..Default::default()
                },
            );
        }
        Arc::new(NetworkView {
            generation: ports.len() as u64 + 1,
            devices: vec![DeviceView {
                device,
                vendor: None,
                guess: Guess {
                    kind: DeviceKind::Unknown,
                    confidence: Confidence::Possible,
                    reasons: Vec::new(),
                },
                online: true,
                name: Some("Camera".into()),
            }],
            ..Default::default()
        })
    }

    fn worker(config: GuardConfig) -> Worker {
        Worker {
            config,
            saved: Saved::default(),
            dir: None,
            shared: Arc::new(Shared {
                view: Mutex::new(Arc::new(GuardView::default())),
                book: Mutex::new(PingBook::default()),
                outbox: Mutex::new(Vec::new()),
                router_result: Mutex::new(None),
                router_busy: AtomicBool::new(false),
                cancel: AtomicBool::new(false),
                wake: Box::new(|| {}),
            }),
            view: Arc::new(NetworkView::default()),
            watched: Vec::new(),
            links: HashMap::new(),
            findings: Vec::new(),
            generation: 0,
            started: Instant::now(),
            last_ping: None,
            inputs_changed: false,
            last_router: None,
            pings_saved: Instant::now(),
        }
    }

    fn outbox(w: &Worker) -> Vec<GuardEvent> {
        std::mem::take(&mut *lock(&w.shared.outbox))
            .into_iter()
            .map(|(_, e)| e)
            .collect()
    }

    #[test]
    fn old_settings_load_with_defaults() {
        let config: crate::discovery::Config =
            serde_json::from_str("{\"auto\":\"Passive\"}").expect("json");
        assert_eq!(config.guard, GuardConfig::default());
        assert!(config.guard.router_check && config.guard.monitor && config.guard.risks);
        assert_eq!(config.guard.watch, WatchScope::RouterAndMarked);
        let partial: GuardConfig =
            serde_json::from_str("{\"monitor_every_secs\":5,\"wol_port\":1234}").expect("json");
        assert_eq!(partial.monitor_every(), Duration::from_secs(10));
        assert_eq!(partial.wake_port(), 9);
        assert!(partial.rule_on("telnet"));
        let off = GuardConfig {
            disabled_rules: ["telnet".to_owned()].into(),
            ..GuardConfig::default()
        };
        assert!(!off.rule_on("telnet") && off.rule_on("database"));
    }

    #[test]
    fn new_findings_are_raised_once_and_dismissals_stick() {
        let mut w = worker(GuardConfig::default());
        // The first look is the baseline: nothing raised.
        w.view = view_with(&[554]);
        w.evaluate();
        assert_eq!(w.findings.len(), 1);
        assert!(outbox(&w).is_empty());
        // Telnet appears: raised once.
        w.view = view_with(&[554, 23]);
        w.evaluate();
        let raised = outbox(&w);
        assert_eq!(raised.len(), 1, "{raised:?}");
        assert!(matches!(&raised[0], GuardEvent::RiskFound { rule, .. } if rule == "telnet"));
        assert!(raised[0].title().contains("Camera"));
        w.evaluate();
        assert!(outbox(&w).is_empty());
        // Dismissed: flagged, and not raised again when it comes back.
        let key = w.findings[0].key();
        w.saved.dismissed.insert(key.clone());
        w.evaluate();
        assert!(w.findings.iter().any(|f| f.key() == key && f.dismissed));
        w.saved.dismissed.clear();
        w.evaluate();
        assert!(outbox(&w).is_empty());
        // A rule switched off and on again raises nothing.
        w.config.disabled_rules.insert("telnet".into());
        w.evaluate();
        assert!(w.findings.iter().all(|f| f.rule != "telnet"));
        w.config.disabled_rules.clear();
        w.evaluate();
        assert!(outbox(&w).is_empty());
        // Everything off: no findings.
        w.config.risks = false;
        w.evaluate();
        assert!(w.findings.is_empty());
    }

    #[test]
    fn new_router_mappings_are_raised_after_the_first_check() {
        let mut w = worker(GuardConfig::default());
        w.view = view_with(&[]);
        let mapping = |port: u16| PortMapping {
            external_port: port,
            internal_port: port,
            protocol: "TCP".into(),
            internal_client: "192.168.1.20".into(),
            internal_ip: "192.168.1.20".parse().ok(),
            enabled: true,
            ..Default::default()
        };
        let report = |ports: &[u16]| RouterReport {
            gateway: Some("192.168.1.1".parse().expect("ip")),
            state: UpnpState::On,
            complete: true,
            mappings: ports.iter().map(|&p| mapping(p)).collect(),
            ..Default::default()
        };
        *lock(&w.shared.router_result) = Some(vec![report(&[50000])]);
        w.collect_router();
        assert!(outbox(&w).is_empty());
        *lock(&w.shared.router_result) = Some(vec![report(&[50000, 3389])]);
        w.collect_router();
        let raised = outbox(&w);
        // The new mapping, and the risk it brings to the device.
        assert!(raised.iter().any(|e| matches!(
            e,
            GuardEvent::PortMappingAdded { mapping, risk: Some(_), .. } if mapping.external_port == 3389
        )));
        assert!(
            raised.iter().any(
                |e| matches!(e, GuardEvent::RiskFound { rule, .. } if rule == "risky_forward")
            )
        );
        // An incomplete read changes nothing.
        let mut partial = report(&[50000]);
        partial.complete = false;
        *lock(&w.shared.router_result) = Some(vec![partial]);
        w.collect_router();
        *lock(&w.shared.router_result) = Some(vec![report(&[50000, 3389])]);
        w.collect_router();
        assert!(
            outbox(&w)
                .iter()
                .all(|e| !matches!(e, GuardEvent::PortMappingAdded { .. }))
        );
    }

    #[test]
    fn targets_follow_the_watch_setting() {
        let mut view = (*view_with(&[])).clone();
        let mut router = view.devices[0].clone();
        router.device.key = "mac:00:00:00:00:00:01".into();
        router.device.ip = Some("192.168.1.1".parse().expect("ip"));
        router.device.gateway = true;
        view.devices.push(router);
        view.networks = vec![LocalNetwork {
            adapter: "Ethernet".into(),
            description: String::new(),
            kind: "Ethernet",
            if_index: 7,
            ipv6_index: 7,
            mac: None,
            up: true,
            addresses: vec![("192.168.1.10".parse().expect("ip"), 24)],
            subnets: vec!["192.168.1.0/24".parse().expect("net")],
            gateways: vec!["192.168.1.1".parse().expect("ip")],
            dns_servers: Vec::new(),
            dns_suffix: String::new(),
            dhcp_server: None,
            speed_bps: 0,
            id: "192.168.1.0/24".into(),
            included: true,
            scannable: true,
            sweep: None,
        }];
        let keys = |scope, watched: &[String]| -> Vec<String> {
            targets(&view, watched, scope)
                .into_iter()
                .map(|t| t.key)
                .collect()
        };
        assert_eq!(
            keys(WatchScope::RouterAndMarked, &[]),
            vec!["mac:00:00:00:00:00:01"]
        );
        assert!(keys(WatchScope::Marked, &[]).is_empty());
        let marked = vec!["mac:00:11:22:33:44:55".to_owned()];
        assert_eq!(keys(WatchScope::Marked, &marked), marked);
        assert_eq!(keys(WatchScope::AllOnline, &[]).len(), 2);
        let all = targets(&view, &[], WatchScope::AllOnline);
        assert!(all.iter().any(|t| t.alerting) && all.iter().any(|t| !t.alerting));
        assert_eq!(all[0].source, Some(Ipv4Addr::new(192, 168, 1, 10)));
        assert_eq!(
            routers(&view),
            vec![(
                Ipv4Addr::new(192, 168, 1, 1),
                Ipv4Addr::new(192, 168, 1, 10)
            )]
        );
        // A public address is never a target.
        view.devices[0].device.ip = Some("8.8.8.8".parse().expect("ip"));
        assert!(targets(&view, &marked, WatchScope::Marked).is_empty());
    }

    #[test]
    fn events_read_plainly() {
        let up = GuardEvent::DeviceUp {
            ip: "192.168.1.5".parse().expect("ip"),
            name: "NAS".into(),
            after_secs: 600,
        };
        assert_eq!(up.title(), "NAS answers again");
        assert!(up.detail().contains("10 minutes"));
        let down = GuardEvent::DeviceDown {
            ip: "192.168.1.5".parse().expect("ip"),
            name: "NAS".into(),
        };
        assert_eq!(down.severity(), Some(Severity::Notice));
        // Saved events load back.
        let json = serde_json::to_string(&down).expect("json");
        assert_eq!(
            serde_json::from_str::<GuardEvent>(&json).expect("back"),
            down
        );
        // Kept in the device history, which saves and loads them.
        let mut store = crate::discovery::store::Store::default();
        let kept = store.record(
            100,
            vec![(
                Some("mac:aa".into()),
                crate::discovery::EventKind::Guard(down.clone()),
            )],
        );
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].title(), "NAS stopped answering");
        assert_eq!(kept[0].severity(), Some(Severity::Notice));
        assert!(!kept[0].is_anomaly());
        let json = serde_json::to_vec(&store).expect("json");
        let back: crate::discovery::store::Store = serde_json::from_slice(&json).expect("back");
        assert_eq!(back.events, store.events);
    }

    #[test]
    #[ignore = "asks the real router; run by hand"]
    fn live_router_check() {
        let config = crate::discovery::Config::default();
        let networks = crate::discovery::engine::read_networks(&config);
        let view = NetworkView {
            networks,
            ..Default::default()
        };
        let attached = view.attached();
        for (gateway, local) in routers(&view) {
            let report =
                igd::check_router(gateway, local, &attached, now(), &AtomicBool::new(false));
            println!("{report:#?}");
        }
    }

    #[test]
    fn service_runs_and_stops_in_memory() {
        let guard = Guard::spawn_in(
            GuardConfig {
                router_check: false,
                ..GuardConfig::default()
            },
            None,
            || {},
        )
        .expect("spawn");
        guard.set_inputs(view_with(&[23]), Vec::new());
        let deadline = Instant::now() + Duration::from_secs(10);
        while guard.view().findings.is_empty() {
            assert!(Instant::now() < deadline, "no findings");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(guard.view().findings[0].rule, "telnet");
        assert!(guard.take_events().is_empty());
        assert!(guard.history("nothing").is_none());
    }
}
