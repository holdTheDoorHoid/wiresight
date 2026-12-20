//! Builds a [`Snapshot`] of the machine at a regular interval on its own thread.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, get_sockets_info};
use sysinfo::Networks;
use wiresight_core::rules::{self, Environment};
use wiresight_core::{
    Adapter, AddrScope, ImageFacts, NetRate, ProcessEntry, ProcessInfo, Protocol, RemoteHost,
    Service, SignatureStatus, Snapshot, Socket, SocketInfo, TcpState, Traffic, TrafficSource,
    VtState,
};
use wiresight_win::{FlowProtocol, NetTrace, ProcessRow};

use crate::Error;
use crate::config::{Config, SkipSigned, VtScope, data_dir};
use crate::hosts::Hosts;
use crate::images::{ImageStore, VtStatus};
use crate::usage::{Delta, UsageHistory, UsageRow};
// Connection history and usage breakdowns.
use crate::history::{ConnHistory, History, Reach, Sighting};
use crate::usage::EndpointDelta;

/// After background work finishes, wait this long before rebuilding so a
/// burst of results (for example at start-up) produces one snapshot, not many.
const SETTLE: Duration = Duration::from_millis(350);

/// Every this many snapshots, look for executables that changed on disk.
const RECHECK_EVERY: u64 = 15;

const MIN_INTERVAL: Duration = Duration::from_millis(500);

/// How often the list of running services is read again.
const SERVICES_EVERY: Duration = Duration::from_secs(10);

/// How often usage history is written to disk.
const SAVE_EVERY: Duration = Duration::from_secs(300);

/// Remote addresses stay listed this long after their last traffic.
const REMOTE_LINGER: u64 = 600;

/// At most this many remote addresses are listed.
const MAX_REMOTE_HOSTS: usize = 500;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

struct Shared {
    snapshot: Mutex<Arc<Snapshot>>,
    stop: AtomicBool,
    interval_ms: AtomicU64,
    config: Mutex<Config>,
    usage: Arc<Mutex<UsageHistory>>,
    /// Every connection seen, for the connection history.
    connections: Arc<Mutex<ConnHistory>>,
    /// Held here rather than in the collector thread so dropping the handle
    /// stops the trace session even if that thread is mid-snapshot.
    trace: Mutex<Option<NetTrace>>,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

/// Owner's handle to the running collector. Dropping it stops the collector.
#[derive(Debug)]
pub struct Handle {
    shared: Arc<Shared>,
    images: Arc<ImageStore>,
    wake: Sender<()>,
}

impl Handle {
    /// The most recent snapshot. Cheap; the snapshot is shared, not copied.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        lock(&self.shared.snapshot).clone()
    }

    /// Compute the SHA-256 of an executable in the background.
    pub fn request_hash(&self, path: &Path) {
        self.images.request_hash(path);
    }

    /// Look an executable up on VirusTotal by hash, in the background,
    /// ahead of any automatic checks.
    pub fn check_virustotal(&self, path: &Path) {
        self.images.request_virustotal(path);
        let _ = self.wake.send(());
    }

    pub fn interval(&self) -> Duration {
        Duration::from_millis(self.shared.interval_ms.load(Ordering::Relaxed))
    }

    pub fn set_interval(&self, interval: Duration) {
        let interval = interval.max(MIN_INTERVAL);
        self.shared
            .interval_ms
            .store(interval.as_millis() as u64, Ordering::Relaxed);
        let _ = self.wake.send(());
    }

    pub fn config(&self) -> Config {
        lock(&self.shared.config).clone()
    }

    pub fn set_config(&self, config: Config) {
        self.images.set_policy(config.virustotal.clone());
        lock(&self.shared.usage).set_retention(config.history_days);
        lock(&self.shared.connections).set_settings(config.connection_history.clone());
        *lock(&self.shared.config) = config;
        let _ = self.wake.send(());
    }

    /// Every program's network use over the last `window`, busiest first.
    pub fn usage(&self, window: Duration) -> Vec<UsageRow> {
        lock(&self.shared.usage).report(unix_now(), window)
    }

    /// Search connection history, usage over any range, breakdowns and
    /// reports. Can be cloned into other threads.
    pub fn history(&self) -> History {
        History {
            connections: self.shared.connections.clone(),
            usage: self.shared.usage.clone(),
        }
    }

    /// Forget all usage history, including what was saved to disk.
    pub fn clear_usage(&self) {
        lock(&self.shared.usage).clear();
    }

    pub fn vt_status(&self) -> VtStatus {
        self.images.vt_status()
    }

    /// Forget every saved VirusTotal answer.
    pub fn clear_vt_answers(&self) {
        self.images.clear_answers();
        let _ = self.wake.send(());
    }

    /// Call after the API key was saved or removed.
    pub fn vt_key_changed(&self) {
        self.images.key_changed();
        let _ = self.wake.send(());
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        let _ = self.wake.send(());
        lock(&self.shared.usage).save();
        lock(&self.shared.connections).flush(unix_now());
        drop(lock(&self.shared.trace).take());
    }
}

/// Start collecting. `on_update` runs on the collector thread after each new
/// snapshot is published; use it to ask the interface to repaint.
///
/// With `measure_traffic`, a traffic trace is started (it needs
/// administrator rights). Only one trace session exists per machine, so a
/// second program starting one takes it over; short-lived uses such as the
/// command line should pass `false`.
pub fn spawn(
    interval: Duration,
    config: Config,
    measure_traffic: bool,
    on_update: impl Fn() + Send + 'static,
) -> Result<Handle, Error> {
    let (wake, wake_rx) = mpsc::channel();
    let worker_wake = wake.clone();
    let data = data_dir();
    let images = Arc::new(ImageStore::start(
        move || {
            let _ = worker_wake.send(());
        },
        data.as_ref().map(|d| d.join("virustotal.json")),
        config.virustotal.clone(),
    )?);

    let started = if measure_traffic {
        NetTrace::start()
    } else {
        Err(wiresight_win::Error::Os(
            "Traffic measurement is turned off.".into(),
        ))
    };
    let (trace, traffic_source) = match started {
        Ok(trace) => (Some(trace), TrafficSource::Measuring),
        Err(wiresight_win::Error::AccessDenied) => (
            None,
            TrafficSource::Unavailable {
                reason: "Per-program traffic needs administrator rights.".into(),
            },
        ),
        Err(e) => (
            None,
            TrafficSource::Unavailable {
                reason: if measure_traffic {
                    format!("Traffic measurement could not start: {e}")
                } else {
                    e.to_string()
                },
            },
        ),
    };

    let usage = UsageHistory::load(
        data.as_ref().map(|d| d.join("usage.json")),
        config.history_days,
    );
    let connections = ConnHistory::new(
        data.as_deref(),
        config.connection_history.clone(),
        unix_now(),
    );
    let shared = Arc::new(Shared {
        snapshot: Mutex::new(Arc::new(Snapshot::default())),
        stop: AtomicBool::new(false),
        interval_ms: AtomicU64::new(interval.max(MIN_INTERVAL).as_millis() as u64),
        config: Mutex::new(config),
        usage: Arc::new(Mutex::new(usage)),
        connections: Arc::new(Mutex::new(connections)),
        trace: Mutex::new(trace),
    });

    let mut state = State::new(images.clone(), traffic_source)?;
    // Publish a first snapshot before returning so callers never see an
    // empty machine.
    *lock(&shared.snapshot) = Arc::new(state.refresh(&shared));

    let thread_shared = shared.clone();
    thread::Builder::new()
        .name("wiresight-collector".into())
        .spawn(move || run(state, thread_shared, wake_rx, on_update))?;

    Ok(Handle {
        shared,
        images,
        wake,
    })
}

/// Start this program again with administrator rights. The caller should
/// close itself once this returns `Ok`.
pub fn restart_elevated(arguments: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    wiresight_win::run_elevated(&exe, arguments).map_err(|e| e.to_string())
}

fn run(mut state: State, shared: Arc<Shared>, wake: Receiver<()>, on_update: impl Fn()) {
    loop {
        let interval = Duration::from_millis(shared.interval_ms.load(Ordering::Relaxed));
        match wake.recv_timeout(interval) {
            Ok(()) => {
                thread::sleep(SETTLE);
                while wake.try_recv().is_ok() {}
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if shared.stop.load(Ordering::Relaxed) {
            break;
        }
        let snapshot = Arc::new(state.refresh(&shared));
        *lock(&shared.snapshot) = snapshot;
        on_update();
    }
}

/// What is remembered about a process between snapshots.
#[derive(Debug, Default)]
struct Known {
    /// Start time, which together with the PID identifies a process: PIDs are
    /// reused, but not by a process with the same start time.
    started: u64,
    exe: Option<PathBuf>,
    user: Option<String>,
    cpu_100ns: u64,
    read_bytes: u64,
    written_bytes: u64,
    total_down: u64,
    total_up: u64,
}

/// Bytes counted against a remote address.
#[derive(Debug, Default)]
struct RemoteAcc {
    total_down: u64,
    total_up: u64,
    last_active: u64,
    programs: BTreeSet<String>,
}

struct State {
    networks: Networks,
    env: Environment,
    images: Arc<ImageStore>,
    known: HashMap<u32, Known>,
    cpu_count: f32,
    last_refresh: Option<Instant>,
    tick: u64,
    traffic_source: TrafficSource,
    hosts: Hosts,
    services: HashMap<u32, Vec<Service>>,
    services_read: Option<Instant>,
    first_seen: HashMap<Socket, u64>,
    socket_totals: HashMap<Socket, (u64, u64)>,
    remotes: HashMap<IpAddr, RemoteAcc>,
    elevated: bool,
    last_save: Instant,
    // Hardware use (resources.rs): sampled on its own thread.
    resources: crate::resources::ResourceSampler,
}

fn environment() -> Environment {
    let var = |name: &str| std::env::var_os(name).map(PathBuf::from);
    let system_root = var("SystemRoot").unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let mut risky = vec![std::env::temp_dir(), system_root.join("Temp")];
    if let Some(profile) = var("USERPROFILE") {
        risky.push(profile.join("Downloads"));
    }
    if let Some(public) = var("PUBLIC") {
        risky.push(public);
    }
    Environment {
        system_root,
        risky_dirs: risky,
        ..Environment::default()
    }
}

fn convert_state(state: netstat2::TcpState) -> TcpState {
    use netstat2::TcpState as N;
    match state {
        N::Closed => TcpState::Closed,
        N::Listen => TcpState::Listen,
        N::SynSent => TcpState::SynSent,
        N::SynReceived => TcpState::SynReceived,
        N::Established => TcpState::Established,
        N::FinWait1 => TcpState::FinWait1,
        N::FinWait2 => TcpState::FinWait2,
        N::CloseWait => TcpState::CloseWait,
        N::Closing => TcpState::Closing,
        N::LastAck => TcpState::LastAck,
        N::TimeWait => TcpState::TimeWait,
        N::DeleteTcb => TcpState::DeleteTcb,
        N::Unknown => TcpState::Unknown,
    }
}

/// Every TCP and UDP socket on the machine with its owning process.
fn read_sockets() -> Vec<Socket> {
    let families = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let protocols = ProtocolFlags::TCP | ProtocolFlags::UDP;
    let Ok(infos) = get_sockets_info(families, protocols) else {
        return Vec::new();
    };
    let mut sockets = Vec::with_capacity(infos.len());
    for info in infos {
        let pid = info.associated_pids.first().copied().unwrap_or(0);
        sockets.push(match info.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp) => {
                let state = convert_state(tcp.state);
                Socket {
                    protocol: Protocol::Tcp,
                    local: SocketAddr::new(tcp.local_addr, tcp.local_port),
                    remote: (state != TcpState::Listen)
                        .then(|| SocketAddr::new(tcp.remote_addr, tcp.remote_port)),
                    state: Some(state),
                    pid,
                }
            }
            ProtocolSocketInfo::Udp(udp) => Socket {
                protocol: Protocol::Udp,
                local: SocketAddr::new(udp.local_addr, udp.local_port),
                remote: None,
                state: None,
                pid,
            },
        });
    }
    sockets.sort_by(|a, b| {
        (a.pid, a.protocol, a.local.port(), a.local.ip(), a.remote).cmp(&(
            b.pid,
            b.protocol,
            b.local.port(),
            b.local.ip(),
            b.remote,
        ))
    });
    sockets.dedup();
    sockets
}

/// Interfaces left out of the total so the same bytes are not counted twice:
///
/// - loopback;
/// - Hyper-V virtual switch ports, whose traffic also crosses a physical
///   adapter;
/// - the per-filter-driver views Windows lists beside each adapter, such as
///   `Ethernet-WFP Native MAC Layer LightWeight Filter-0000`, which repeat
///   the adapter's own counters.
///
/// Traffic inside a VPN tunnel is still counted on both the tunnel adapter
/// and the physical one.
fn counts_toward_total(interface: &str) -> bool {
    let name = interface.to_ascii_lowercase();
    !(name.contains("loopback") || name.starts_with("vethernet") || is_filter_view(&name))
}

fn is_filter_view(name: &str) -> bool {
    name.rsplit_once('-')
        .is_some_and(|(_, tail)| tail.len() == 4 && tail.bytes().all(|b| b.is_ascii_digit()))
}

/// The usage-history identity of a program: its path, or its name when the
/// path is unknown.
fn program_key(name: &str, exe: Option<&Path>) -> String {
    match exe {
        Some(exe) => exe.to_string_lossy().to_lowercase(),
        None => format!("name:{}", name.to_lowercase()),
    }
}

/// Which endpoint of a traced flow is this machine.
fn orient(
    source: SocketAddr,
    destination: SocketAddr,
    local_ips: &HashSet<IpAddr>,
) -> (SocketAddr, SocketAddr) {
    if local_ips.contains(&source.ip()) {
        (source, destination)
    } else if local_ips.contains(&destination.ip()) {
        (destination, source)
    } else {
        (source, destination)
    }
}

fn is_microsoft(signature: &SignatureStatus) -> bool {
    signature
        .signer()
        .is_some_and(|s| s.to_ascii_lowercase().contains("microsoft"))
}

impl State {
    fn new(images: Arc<ImageStore>, traffic_source: TrafficSource) -> Result<Self, Error> {
        let networks =
            Networks::new_with_refreshed_list().map_err(|e| Error::System(e.to_string()))?;
        let cpu_count = thread::available_parallelism().map_or(1.0, |n| n.get() as f32);
        Ok(State {
            networks,
            env: environment(),
            images,
            known: HashMap::new(),
            cpu_count,
            last_refresh: None,
            tick: 0,
            traffic_source,
            hosts: Hosts::new(),
            services: HashMap::new(),
            services_read: None,
            first_seen: HashMap::new(),
            socket_totals: HashMap::new(),
            remotes: HashMap::new(),
            elevated: wiresight_win::is_elevated(),
            last_save: Instant::now(),
            resources: crate::resources::ResourceSampler::start(),
        })
    }

    fn refresh(&mut self, shared: &Shared) -> Snapshot {
        let config = lock(&shared.config).clone();
        self.env.vt_warn_at = config.virustotal.warn_at;
        self.env.vt_alert_at = config.virustotal.alert_at;
        let measuring = self.traffic_source.is_measuring();
        let flows = lock(&shared.trace)
            .as_ref()
            .map(NetTrace::take)
            .unwrap_or_default();

        let rows: Vec<ProcessRow> = wiresight_win::list_processes().unwrap_or_default();
        self.networks.refresh(true);
        let unix = unix_now();

        let now = Instant::now();
        let elapsed = self.last_refresh.map(|last| now.duration_since(last));
        self.last_refresh = Some(now);
        let seconds = elapsed.map(|e| e.as_secs_f64()).filter(|s| *s > 0.0);
        let per_sec = |bytes: u64| seconds.map_or(0.0, |s| bytes as f64 / s);

        // Adapters, the machine-wide rate, and this machine's own addresses.
        let mut local_ips: HashSet<IpAddr> = HashSet::new();
        let mut adapters = Vec::new();
        let (mut received, mut sent) = (0u64, 0u64);
        for (name, data) in self.networks.iter() {
            let name = name.to_string_lossy().into_owned();
            let counted = counts_toward_total(&name);
            for net in data.ip_networks() {
                local_ips.insert(net.addr);
            }
            if counted {
                received += data.received();
                sent += data.transmitted();
            }
            if is_filter_view(&name.to_ascii_lowercase()) {
                continue;
            }
            adapters.push(Adapter {
                down_per_sec: per_sec(data.received()),
                up_per_sec: per_sec(data.transmitted()),
                total_down: data.total_received(),
                total_up: data.total_transmitted(),
                addresses: data.ip_networks().iter().map(|n| n.addr).collect(),
                mac: data.mac_address().to_string(),
                counted,
                name,
            });
        }
        adapters.sort_by(|a, b| {
            b.counted
                .cmp(&a.counted)
                .then((b.total_down + b.total_up).cmp(&(a.total_down + a.total_up)))
        });
        let net = NetRate {
            received_per_sec: per_sec(received),
            sent_per_sec: per_sec(sent),
        };

        let sockets = read_sockets();
        let mut by_pid: HashMap<u32, Vec<usize>> = HashMap::new();
        for (index, socket) in sockets.iter().enumerate() {
            by_pid.entry(socket.pid).or_default().push(index);
        }

        // Match traced flows to processes, sockets and remote addresses.
        let mut socket_index: HashMap<(u32, Protocol, u16, Option<SocketAddr>), usize> =
            HashMap::new();
        for (i, s) in sockets.iter().enumerate() {
            socket_index.insert((s.pid, s.protocol, s.local.port(), s.remote), i);
        }
        let mut pid_bytes: HashMap<u32, (u64, u64)> = HashMap::new();
        let mut socket_bytes: HashMap<usize, (u64, u64)> = HashMap::new();
        let mut remote_bytes: HashMap<IpAddr, (u64, u64, u32)> = HashMap::new();
        for (key, bytes) in &flows {
            let (local, remote) = orient(key.source, key.destination, &local_ips);
            let internal = remote.ip().is_loopback() || local_ips.contains(&remote.ip());
            if internal && !config.count_loopback {
                continue;
            }
            let (down, up) = (bytes.received, bytes.sent);
            let entry = pid_bytes.entry(key.pid).or_default();
            entry.0 += down;
            entry.1 += up;

            let protocol = match key.protocol {
                FlowProtocol::Tcp => Protocol::Tcp,
                FlowProtocol::Udp => Protocol::Udp,
            };
            let found = match protocol {
                Protocol::Tcp => socket_index
                    .get(&(key.pid, protocol, local.port(), Some(remote)))
                    .or_else(|| socket_index.get(&(key.pid, protocol, remote.port(), Some(local)))),
                Protocol::Udp => socket_index
                    .get(&(key.pid, protocol, local.port(), None))
                    .or_else(|| socket_index.get(&(key.pid, protocol, remote.port(), None))),
            };
            if let Some(&i) = found {
                let entry = socket_bytes.entry(i).or_default();
                entry.0 += down;
                entry.1 += up;
            }
            if !internal {
                let entry = remote_bytes.entry(remote.ip()).or_insert((0, 0, key.pid));
                entry.0 += down;
                entry.1 += up;
            }
        }

        // Forget processes that ended, and PIDs that now name a new process.
        let alive: HashMap<u32, u64> = rows.iter().map(|r| (r.pid, r.started)).collect();
        self.known
            .retain(|pid, known| alive.get(pid) == Some(&known.started));

        let mut live: Vec<(ProcessRow, f32, f64, f64)> = Vec::with_capacity(rows.len());
        for row in rows {
            let first_sight = !self.known.contains_key(&row.pid);
            let known = self.known.entry(row.pid).or_default();
            if first_sight {
                *known = Known {
                    started: row.started,
                    exe: wiresight_win::image_path(row.pid),
                    user: wiresight_win::process_user(row.pid),
                    cpu_100ns: row.cpu_100ns,
                    read_bytes: row.read_bytes,
                    written_bytes: row.written_bytes,
                    ..Known::default()
                };
            }
            let (cpu, read, written) = match seconds {
                Some(seconds) if !first_sight => (
                    (row.cpu_100ns.saturating_sub(known.cpu_100ns) as f64 / 1e7 / seconds * 100.0
                        / f64::from(self.cpu_count)) as f32,
                    row.read_bytes.saturating_sub(known.read_bytes) as f64 / seconds,
                    row.written_bytes.saturating_sub(known.written_bytes) as f64 / seconds,
                ),
                _ => (0.0, 0.0, 0.0),
            };
            known.cpu_100ns = row.cpu_100ns;
            known.read_bytes = row.read_bytes;
            known.written_bytes = row.written_bytes;
            if let Some(&(down, up)) = pid_bytes.get(&row.pid) {
                known.total_down += down;
                known.total_up += up;
            }
            live.push((row, cpu, read, written));
        }

        // Usage history, grouped by program rather than by process.
        let mut deltas: HashMap<String, Delta> = HashMap::new();
        for (row, ..) in &live {
            let Some(&(down, up)) = pid_bytes.get(&row.pid) else {
                continue;
            };
            let exe = self.known.get(&row.pid).and_then(|k| k.exe.clone());
            let key = program_key(&row.name, exe.as_deref());
            let delta = deltas.entry(key.clone()).or_insert_with(|| Delta {
                key,
                name: row.name.clone(),
                exe,
                down: 0,
                up: 0,
            });
            delta.down += down;
            delta.up += up;
        }
        if measuring {
            let config = lock(&shared.config).clone();
            deltas.retain(|_, d| config.records(&d.name, d.exe.as_deref()));
            let mut usage = lock(&shared.usage);
            usage.record(unix, deltas.into_values());
            if self.last_save.elapsed() >= SAVE_EVERY {
                usage.save();
                self.last_save = Instant::now();
            }
        }

        if self
            .services_read
            .is_none_or(|t| t.elapsed() >= SERVICES_EVERY)
        {
            if let Ok(map) = wiresight_win::services_by_pid() {
                self.services = map
                    .into_iter()
                    .map(|(pid, list)| {
                        let list = list
                            .into_iter()
                            .map(|s| Service {
                                name: s.name,
                                display_name: s.display_name,
                            })
                            .collect();
                        (pid, list)
                    })
                    .collect();
            }
            self.services_read = Some(Instant::now());
        }

        let paths: BTreeSet<&Path> = self
            .known
            .values()
            .filter_map(|k| k.exe.as_deref())
            .collect();
        self.images
            .track(paths.into_iter(), self.tick.is_multiple_of(RECHECK_EVERY));
        self.tick += 1;

        // Which programs the automatic VirusTotal check should cover.
        let policy = &config.virustotal;
        let mut all_exes: Vec<PathBuf> = Vec::new();
        let mut candidates: BTreeSet<PathBuf> = BTreeSet::new();
        for (row, ..) in &live {
            let Some(exe) = self.known.get(&row.pid).and_then(|k| k.exe.clone()) else {
                continue;
            };
            if policy.enabled {
                let owned = by_pid.get(&row.pid).map_or(&[][..], Vec::as_slice);
                let in_scope = match policy.scope {
                    VtScope::AllPrograms => true,
                    VtScope::WithSockets => !owned.is_empty(),
                    VtScope::LeavingMachine => owned.iter().any(|&i| sockets[i].leaves_machine()),
                    VtScope::Internet => owned
                        .iter()
                        .any(|&i| sockets[i].remote_scope() == Some(AddrScope::Public)),
                };
                if in_scope {
                    let (facts, _) = self.images.get(&exe);
                    let skip = match policy.skip {
                        SkipSigned::Nothing => false,
                        _ if facts.signature == SignatureStatus::Pending => true,
                        SkipSigned::Microsoft => is_microsoft(&facts.signature),
                        SkipSigned::AnyValid => {
                            matches!(facts.signature, SignatureStatus::Signed { .. })
                        }
                    };
                    if !skip && !facts.missing {
                        candidates.insert(exe.clone());
                    }
                }
            }
            all_exes.push(exe);
        }
        let candidates: Vec<PathBuf> = candidates.into_iter().collect();
        self.images.consider(&all_exes, &candidates);

        // Facts about each socket: when it appeared, the remote name, and
        // its traffic.
        self.hosts.refresh(config.host_names);
        let current: HashSet<&Socket> = sockets.iter().collect();
        self.first_seen.retain(|s, _| current.contains(s));
        self.socket_totals.retain(|s, _| current.contains(s));
        let mut socket_info = Vec::with_capacity(sockets.len());
        for (i, socket) in sockets.iter().enumerate() {
            let first_seen = *self.first_seen.entry(socket.clone()).or_insert(unix);
            let host = socket
                .remote
                .filter(|r| !r.ip().is_loopback() && !r.ip().is_unspecified())
                .and_then(|r| self.hosts.name(r.ip(), config.host_names));
            let traffic = measuring.then(|| {
                let (down, up) = socket_bytes.get(&i).copied().unwrap_or_default();
                let totals = self.socket_totals.entry(socket.clone()).or_default();
                totals.0 += down;
                totals.1 += up;
                Traffic {
                    down_per_sec: per_sec(down),
                    up_per_sec: per_sec(up),
                    total_down: totals.0,
                    total_up: totals.1,
                }
            });
            socket_info.push(SocketInfo {
                first_seen,
                host,
                traffic,
            });
        }

        let mut processes: Vec<ProcessEntry> = live
            .into_iter()
            .map(|(row, cpu_percent, io_read_per_sec, io_write_per_sec)| {
                let pid = row.pid;
                let known = self.known.get(&pid);
                let info = ProcessInfo {
                    pid,
                    // The idle process lists itself as its own parent.
                    parent_pid: (row.parent_pid != pid).then_some(row.parent_pid),
                    name: row.name,
                    exe: known.and_then(|k| k.exe.clone()),
                    user: known.and_then(|k| k.user.clone()),
                    start_time: row.started,
                    cpu_percent,
                    memory_bytes: row.working_set,
                    private_bytes: row.private_bytes,
                    threads: row.threads,
                    handles: row.handles,
                    session_id: row.session_id,
                    io_read_per_sec,
                    io_write_per_sec,
                    services: self.services.get(&pid).cloned().unwrap_or_default(),
                };
                let (image, virustotal) = match &info.exe {
                    Some(exe) => self.images.get(exe),
                    None => (
                        ImageFacts {
                            signature: SignatureStatus::Unavailable {
                                reason: "this process has no executable file".into(),
                            },
                            ..ImageFacts::default()
                        },
                        VtState::NotChecked,
                    ),
                };
                let traffic = measuring.then(|| {
                    let (down, up) = pid_bytes.get(&pid).copied().unwrap_or_default();
                    Traffic {
                        down_per_sec: per_sec(down),
                        up_per_sec: per_sec(up),
                        total_down: known.map_or(0, |k| k.total_down),
                        total_up: known.map_or(0, |k| k.total_up),
                    }
                });
                let socket_indexes = by_pid.remove(&pid).unwrap_or_default();
                let owned: Vec<&Socket> = socket_indexes.iter().map(|&i| &sockets[i]).collect();
                let findings =
                    rules::evaluate(&info, &image, &owned, virustotal.lookup(), &self.env);
                ProcessEntry {
                    info,
                    image,
                    virustotal,
                    findings,
                    sockets: socket_indexes,
                    traffic,
                }
            })
            .collect();
        processes.sort_by(|a, b| {
            a.info
                .name
                .to_lowercase()
                .cmp(&b.info.name.to_lowercase())
                .then(a.info.pid.cmp(&b.info.pid))
        });

        let remote_hosts = self.remote_hosts(
            &sockets,
            &processes,
            &remote_bytes,
            unix,
            &per_sec,
            measuring,
            &config,
        );

        self.record_history(
            shared,
            &config,
            &flows,
            &local_ips,
            &sockets,
            &socket_info,
            &processes,
            unix,
        );

        Snapshot {
            taken_at: unix,
            processes,
            sockets,
            socket_info,
            net,
            traffic_source: self.traffic_source.clone(),
            adapters,
            remote_hosts,
            elevated: self.elevated,
            resources: self.resources.take(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn remote_hosts(
        &mut self,
        sockets: &[Socket],
        processes: &[ProcessEntry],
        remote_bytes: &HashMap<IpAddr, (u64, u64, u32)>,
        unix: u64,
        per_sec: &dyn Fn(u64) -> f64,
        measuring: bool,
        config: &Config,
    ) -> Vec<RemoteHost> {
        let name_of = |pid: u32| {
            processes
                .binary_search_by(|p| p.info.pid.cmp(&pid))
                .ok()
                .map(|i| processes[i].info.name.clone())
                .or_else(|| {
                    processes
                        .iter()
                        .find(|p| p.info.pid == pid)
                        .map(|p| p.info.name.clone())
                })
        };
        for (ip, &(down, up, pid)) in remote_bytes {
            let acc = self.remotes.entry(*ip).or_default();
            acc.total_down += down;
            acc.total_up += up;
            acc.last_active = unix;
            if let Some(name) = name_of(pid) {
                acc.programs.insert(name);
            }
        }

        let mut connections: HashMap<IpAddr, (usize, BTreeSet<String>)> = HashMap::new();
        for socket in sockets {
            let Some(remote) = socket.remote else {
                continue;
            };
            let ip = remote.ip();
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            if socket.state != Some(TcpState::Established) {
                continue;
            }
            let entry = connections.entry(ip).or_default();
            entry.0 += 1;
            if let Some(name) = processes
                .iter()
                .find(|p| p.info.pid == socket.pid)
                .map(|p| p.info.name.clone())
            {
                entry.1.insert(name);
            }
        }

        self.remotes.retain(|ip, acc| {
            connections.contains_key(ip) || unix.saturating_sub(acc.last_active) <= REMOTE_LINGER
        });

        let mut ips: BTreeSet<IpAddr> = connections.keys().copied().collect();
        ips.extend(self.remotes.keys().copied());
        let mut hosts: Vec<RemoteHost> = ips
            .into_iter()
            .map(|ip| {
                let (count, mut programs) = connections.remove(&ip).unwrap_or_default();
                let acc = self.remotes.get(&ip);
                if let Some(acc) = acc {
                    programs.extend(acc.programs.iter().cloned());
                }
                let traffic = measuring.then(|| {
                    let (down, up, _) = remote_bytes.get(&ip).copied().unwrap_or_default();
                    Traffic {
                        down_per_sec: per_sec(down),
                        up_per_sec: per_sec(up),
                        total_down: acc.map_or(0, |a| a.total_down),
                        total_up: acc.map_or(0, |a| a.total_up),
                    }
                });
                RemoteHost {
                    ip,
                    host: self.hosts.name(ip, config.host_names),
                    scope: AddrScope::of(ip),
                    connections: count,
                    programs: programs.into_iter().collect(),
                    traffic,
                }
            })
            .collect();
        hosts.sort_by(|a, b| {
            let total = |h: &RemoteHost| h.traffic.map_or(0, |t| t.total());
            total(b)
                .cmp(&total(a))
                .then(b.connections.cmp(&a.connections))
                .then(a.ip.cmp(&b.ip))
        });
        hosts.truncate(MAX_REMOTE_HOSTS);
        hosts
    }
}

// ---------------------------------------------------------------------------
// Connection history and usage breakdowns

impl State {
    /// Record every connection in the connection history, and add to usage
    /// history which part of each program's traffic stayed on the local
    /// network, who signed it, and which addresses and ports it went to.
    /// Programs the incognito settings exclude are left out.
    #[allow(clippy::too_many_arguments)]
    fn record_history(
        &mut self,
        shared: &Shared,
        config: &Config,
        flows: &HashMap<wiresight_win::FlowKey, wiresight_win::FlowBytes>,
        local_ips: &HashSet<IpAddr>,
        sockets: &[Socket],
        socket_info: &[SocketInfo],
        processes: &[ProcessEntry],
        unix: u64,
    ) {
        let measuring = self.traffic_source.is_measuring();
        let by_pid: HashMap<u32, &ProcessEntry> =
            processes.iter().map(|p| (p.info.pid, p)).collect();
        let allowed = |p: &ProcessEntry| config.records(&p.info.name, p.info.exe.as_deref());
        let mut sightings: Vec<Sighting> = Vec::new();
        let mut local_bytes: HashMap<String, (u64, u64)> = HashMap::new();
        let mut publishers: HashMap<String, String> = HashMap::new();
        let mut endpoints: Vec<EndpointDelta> = Vec::new();

        for (key, bytes) in flows {
            let (local, remote) = orient(key.source, key.destination, local_ips);
            let ip = remote.ip();
            let internal = ip.is_loopback() || local_ips.contains(&ip);
            if (internal && !config.count_loopback) || ip.is_unspecified() {
                continue;
            }
            let Some(process) = by_pid.get(&key.pid).filter(|p| allowed(p)) else {
                continue;
            };
            let protocol = match key.protocol {
                FlowProtocol::Tcp => Protocol::Tcp,
                FlowProtocol::Udp => Protocol::Udp,
            };
            let reach = if internal {
                Reach::ThisPc
            } else {
                Reach::of(ip)
            };
            let host = (!internal)
                .then(|| self.hosts.name(ip, config.host_names))
                .flatten();
            let program = program_key(&process.info.name, process.info.exe.as_deref());
            if reach != Reach::Internet {
                let entry = local_bytes.entry(program.clone()).or_default();
                entry.0 += bytes.received;
                entry.1 += bytes.sent;
            }
            if let Some(signer) = process.image.signature.signer() {
                publishers.insert(program, signer.to_owned());
            }
            endpoints.push(EndpointDelta {
                ip,
                port: remote.port(),
                protocol,
                host: host.clone(),
                program: process.info.name.clone(),
                down: bytes.received,
                up: bytes.sent,
            });
            sightings.push(Sighting {
                program: process.info.name.clone(),
                exe: process.info.exe.clone(),
                pid: key.pid,
                protocol,
                local: Some(local),
                remote,
                host,
                reach,
                at: unix,
                down: bytes.received,
                up: bytes.sent,
                blocked: 0,
                first: None,
            });
        }

        for (i, socket) in sockets.iter().enumerate() {
            let Some(remote) = socket.remote else {
                continue;
            };
            let ip = remote.ip();
            let internal = ip.is_loopback() || local_ips.contains(&ip);
            if socket.pid == 0
                || remote.port() == 0
                || ip.is_unspecified()
                || (internal && !config.count_loopback)
            {
                continue;
            }
            let Some(process) = by_pid.get(&socket.pid).filter(|p| allowed(p)) else {
                continue;
            };
            sightings.push(Sighting {
                program: process.info.name.clone(),
                exe: process.info.exe.clone(),
                pid: socket.pid,
                protocol: socket.protocol,
                local: Some(socket.local),
                remote,
                host: socket_info.get(i).and_then(|s| s.host.clone()),
                reach: if internal {
                    Reach::ThisPc
                } else {
                    Reach::of(ip)
                },
                at: unix,
                down: 0,
                up: 0,
                blocked: 0,
                first: None,
            });
        }

        if measuring {
            lock(&shared.usage).record_detail(
                unix,
                local_bytes.into_iter().map(|(k, (d, u))| (k, d, u)),
                publishers,
                endpoints,
            );
        }
        let mut history = lock(&shared.connections);
        for sighting in sightings {
            history.observe(sighting);
        }
        history.read_blocks(unix, |name, exe| config.records(name, exe));
        history.tick(unix);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_interfaces_that_would_double_count() {
        assert!(counts_toward_total("Ethernet"));
        assert!(counts_toward_total("Wi-Fi"));
        assert!(!counts_toward_total("Loopback Pseudo-Interface 1"));
        assert!(!counts_toward_total("vEthernet (WSL)"));
        assert!(counts_toward_total("Ethernet 2"));
        assert!(!counts_toward_total(
            "Ethernet-Npcap Packet Driver (NPCAP)-0000"
        ));
        assert!(!counts_toward_total(
            "Wi-Fi-WFP Native MAC Layer LightWeight Filter-0000"
        ));
    }

    #[test]
    fn orients_flows_by_local_address() {
        let local: HashSet<IpAddr> = ["192.168.1.47".parse().expect("ip")].into();
        let me: SocketAddr = "192.168.1.47:51000".parse().expect("addr");
        let them: SocketAddr = "93.184.216.34:443".parse().expect("addr");
        assert_eq!(orient(me, them, &local), (me, them));
        assert_eq!(orient(them, me, &local), (me, them));
    }

    #[test]
    fn program_keys_prefer_paths() {
        assert_eq!(
            program_key("Chrome.exe", Some(Path::new(r"C:\Apps\Chrome.exe"))),
            r"c:\apps\chrome.exe"
        );
        assert_eq!(program_key("System", None), "name:system");
    }

    #[test]
    #[ignore = "prints this machine's interfaces; run by hand with --ignored --nocapture"]
    fn show_interfaces() {
        let mut networks = Networks::new_with_refreshed_list().expect("networks");
        thread::sleep(Duration::from_secs(2));
        networks.refresh(true);
        for (name, data) in networks.iter() {
            let name = name.to_string_lossy();
            println!(
                "{:>12} B in {:>12} B out  counted={}  {name}",
                data.received(),
                data.transmitted(),
                counts_toward_total(&name)
            );
        }
    }

    #[test]
    fn snapshot_contains_this_process() {
        let handle = spawn(
            Duration::from_secs(2),
            Config {
                history_days: 0,
                ..Config::default()
            },
            false,
            || {},
        )
        .expect("collector starts");
        let snapshot = handle.snapshot();
        let me = snapshot
            .process(std::process::id())
            .expect("own process is listed");
        assert!(me.info.exe.is_some());
        assert!(me.info.memory_bytes > 0);
        assert!(snapshot.processes.len() > 10);
        assert_eq!(snapshot.sockets.len(), snapshot.socket_info.len());
        assert!(!snapshot.adapters.is_empty());
        for entry in &snapshot.processes {
            for &index in &entry.sockets {
                assert_eq!(snapshot.sockets[index].pid, entry.info.pid);
            }
        }
        // Service hosts carry the names of the services they run.
        assert!(
            snapshot
                .processes
                .iter()
                .any(|p| !p.info.services.is_empty())
        );
    }
}
