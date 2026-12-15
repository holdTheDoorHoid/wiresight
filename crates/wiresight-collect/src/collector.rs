//! Builds a [`Snapshot`] of the machine at a regular interval on its own thread.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, get_sockets_info};
use sysinfo::Networks;
use wiresight_core::rules::{self, Environment};
use wiresight_core::{
    ImageFacts, NetRate, ProcessEntry, ProcessInfo, Protocol, SignatureStatus, Snapshot, Socket,
    TcpState, VtState,
};
use wiresight_win::ProcessRow;

use crate::Error;
use crate::images::ImageStore;

/// After background work finishes, wait this long before rebuilding so a
/// burst of results (for example at start-up) produces one snapshot, not many.
const SETTLE: Duration = Duration::from_millis(350);

/// Every this many snapshots, look for executables that changed on disk.
const RECHECK_EVERY: u64 = 15;

const MIN_INTERVAL: Duration = Duration::from_millis(500);

#[derive(Debug)]
struct Shared {
    snapshot: Mutex<Arc<Snapshot>>,
    stop: AtomicBool,
    interval_ms: AtomicU64,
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
        self.shared
            .snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Compute the SHA-256 of an executable in the background.
    pub fn request_hash(&self, path: &Path) {
        self.images.request_hash(path);
    }

    /// Look an executable up on VirusTotal by hash, in the background.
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
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        let _ = self.wake.send(());
    }
}

/// Start collecting. `on_update` runs on the collector thread after each new
/// snapshot is published; use it to ask the interface to repaint.
pub fn spawn(interval: Duration, on_update: impl Fn() + Send + 'static) -> Result<Handle, Error> {
    let (wake, wake_rx) = mpsc::channel();
    let worker_wake = wake.clone();
    let images = Arc::new(ImageStore::start(move || {
        let _ = worker_wake.send(());
    })?);
    let mut state = State::new(images.clone())?;

    let shared = Arc::new(Shared {
        // Publish a first snapshot before returning so callers never see an
        // empty machine.
        snapshot: Mutex::new(Arc::new(state.refresh())),
        stop: AtomicBool::new(false),
        interval_ms: AtomicU64::new(interval.max(MIN_INTERVAL).as_millis() as u64),
    });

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
        let snapshot = Arc::new(state.refresh());
        *shared.snapshot.lock().unwrap_or_else(|e| e.into_inner()) = snapshot;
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
}

struct State {
    networks: Networks,
    env: Environment,
    images: Arc<ImageStore>,
    known: HashMap<u32, Known>,
    cpu_count: f32,
    last_refresh: Option<Instant>,
    tick: u64,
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
/// and the physical one; telling those apart needs per-flow accounting, which
/// belongs to the background service.
fn counts_toward_total(interface: &str) -> bool {
    let name = interface.to_ascii_lowercase();
    let filter_view = name
        .rsplit_once('-')
        .is_some_and(|(_, tail)| tail.len() == 4 && tail.bytes().all(|b| b.is_ascii_digit()));
    !(name.contains("loopback") || name.starts_with("vethernet") || filter_view)
}

impl State {
    fn new(images: Arc<ImageStore>) -> Result<Self, Error> {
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
        })
    }

    fn refresh(&mut self) -> Snapshot {
        let rows: Vec<ProcessRow> = wiresight_win::list_processes().unwrap_or_default();
        self.networks.refresh(true);

        let now = Instant::now();
        let elapsed = self.last_refresh.map(|last| now.duration_since(last));
        self.last_refresh = Some(now);
        let net = match elapsed {
            Some(elapsed) if elapsed > Duration::ZERO => {
                let (received, sent) = self
                    .networks
                    .iter()
                    .filter(|(name, _)| counts_toward_total(&name.to_string_lossy()))
                    .fold((0u64, 0u64), |(r, s), (_, data)| {
                        (r + data.received(), s + data.transmitted())
                    });
                NetRate {
                    received_per_sec: received as f64 / elapsed.as_secs_f64(),
                    sent_per_sec: sent as f64 / elapsed.as_secs_f64(),
                }
            }
            _ => NetRate::default(),
        };

        let sockets = read_sockets();
        let mut by_pid: HashMap<u32, Vec<usize>> = HashMap::new();
        for (index, socket) in sockets.iter().enumerate() {
            by_pid.entry(socket.pid).or_default().push(index);
        }

        // Forget processes that ended, and PIDs that now name a new process.
        let alive: HashMap<u32, u64> = rows.iter().map(|r| (r.pid, r.started)).collect();
        self.known
            .retain(|pid, known| alive.get(pid) == Some(&known.started));

        let seconds = elapsed.map(|e| e.as_secs_f64()).filter(|s| *s > 0.0);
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
            live.push((row, cpu, read, written));
        }

        let paths: BTreeSet<&Path> = self
            .known
            .values()
            .filter_map(|k| k.exe.as_deref())
            .collect();
        self.images
            .track(paths.into_iter(), self.tick.is_multiple_of(RECHECK_EVERY));
        self.tick += 1;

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

        Snapshot {
            taken_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            processes,
            sockets,
            net,
        }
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
        assert!(counts_toward_total("Wi-Fi"));
        assert!(!counts_toward_total(
            "Ethernet-Npcap Packet Driver (NPCAP)-0000"
        ));
        assert!(!counts_toward_total(
            "Wi-Fi-WFP Native MAC Layer LightWeight Filter-0000"
        ));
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
        let handle = spawn(Duration::from_secs(2), || {}).expect("collector starts");
        let snapshot = handle.snapshot();
        let me = snapshot
            .process(std::process::id())
            .expect("own process is listed");
        assert!(me.info.exe.is_some());
        assert!(me.info.memory_bytes > 0);
        assert!(snapshot.processes.len() > 10);
        for entry in &snapshot.processes {
            for &index in &entry.sockets {
                assert_eq!(snapshot.sockets[index].pid, entry.info.pid);
            }
        }
    }
}
