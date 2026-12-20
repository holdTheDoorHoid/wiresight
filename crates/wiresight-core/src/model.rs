//! Facts about processes, their executable images and their sockets.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::rules::{Finding, Severity};
use crate::vt::VtState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
    Unknown,
}

impl TcpState {
    pub fn label(self) -> &'static str {
        match self {
            TcpState::Closed => "Closed",
            TcpState::Listen => "Listening",
            TcpState::SynSent => "Connecting",
            TcpState::SynReceived => "Accepting",
            TcpState::Established => "Established",
            TcpState::FinWait1 | TcpState::FinWait2 | TcpState::Closing | TcpState::LastAck => {
                "Closing"
            }
            TcpState::CloseWait => "Close wait",
            TcpState::TimeWait => "Time wait",
            TcpState::DeleteTcb => "Deleted",
            TcpState::Unknown => "Unknown",
        }
    }
}

/// Where an address sits relative to this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AddrScope {
    /// `0.0.0.0` or `::`; for a listener this means "every interface".
    Unspecified,
    Loopback,
    /// Private, link-local, unique-local, multicast or broadcast.
    Local,
    Public,
}

impl AddrScope {
    pub fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                if v4.is_unspecified() {
                    AddrScope::Unspecified
                } else if v4.is_loopback() {
                    AddrScope::Loopback
                } else if v4.is_private()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    // Carrier-grade NAT, 100.64.0.0/10.
                    || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
                {
                    AddrScope::Local
                } else {
                    AddrScope::Public
                }
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return AddrScope::of(IpAddr::V4(v4));
                }
                let first = v6.segments()[0];
                if v6.is_unspecified() {
                    AddrScope::Unspecified
                } else if v6.is_loopback() {
                    AddrScope::Loopback
                } else if (first & 0xFE00) == 0xFC00   // unique local fc00::/7
                    || (first & 0xFFC0) == 0xFE80      // link-local fe80::/10
                    || v6.is_multicast()
                {
                    AddrScope::Local
                } else {
                    AddrScope::Public
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Socket {
    pub protocol: Protocol,
    pub local: SocketAddr,
    /// `None` for listeners and for UDP, which has no connection.
    pub remote: Option<SocketAddr>,
    /// `None` for UDP.
    pub state: Option<TcpState>,
    pub pid: u32,
}

impl Socket {
    pub fn is_listener(&self) -> bool {
        self.state == Some(TcpState::Listen)
    }

    pub fn local_scope(&self) -> AddrScope {
        AddrScope::of(self.local.ip())
    }

    pub fn remote_scope(&self) -> Option<AddrScope> {
        self.remote.map(|r| AddrScope::of(r.ip()))
    }

    /// True if this socket talks to, or accepts traffic from, something other
    /// than this machine.
    pub fn leaves_machine(&self) -> bool {
        match self.remote_scope() {
            Some(scope) => matches!(scope, AddrScope::Local | AddrScope::Public),
            None => self.local_scope() != AddrScope::Loopback,
        }
    }

    pub fn state_label(&self) -> &'static str {
        match self.state {
            Some(state) => state.label(),
            None => "Bound",
        }
    }
}

/// Outcome of checking an executable's Authenticode signature.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SignatureStatus {
    /// Not checked yet; the check runs in the background.
    #[default]
    Pending,
    /// Valid signature chaining to a trusted root.
    Signed {
        /// Display name of the signing certificate's subject.
        subject: String,
        /// Signed through a Windows security catalog rather than an embedded
        /// signature. Most files that ship with Windows are signed this way.
        via_catalog: bool,
    },
    Unsigned,
    /// A signature is present but does not verify.
    Invalid {
        reason: String,
    },
    /// The file could not be examined, for example because access was denied.
    Unavailable {
        reason: String,
    },
}

impl SignatureStatus {
    pub fn signer(&self) -> Option<&str> {
        match self {
            SignatureStatus::Signed { subject, .. } => Some(subject),
            _ => None,
        }
    }

    pub fn short_label(&self) -> &str {
        match self {
            SignatureStatus::Pending => "Checking…",
            SignatureStatus::Signed { subject, .. } => subject,
            SignatureStatus::Unsigned => "Unsigned",
            SignatureStatus::Invalid { .. } => "Invalid signature",
            SignatureStatus::Unavailable { .. } => "Unknown",
        }
    }
}

/// What is known about the executable file behind a process.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ImageFacts {
    pub signature: SignatureStatus,
    /// Lower-case hex SHA-256 of the file, once computed.
    pub sha256: Option<String>,
    pub size: Option<u64>,
    /// The process is running but its executable is no longer on disk.
    pub missing: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    /// `None` when the process does not allow its path to be read, which is
    /// normal for a few protected system processes when not elevated.
    pub exe: Option<PathBuf>,
    pub user: Option<String>,
    /// Seconds since the Unix epoch.
    pub start_time: u64,
    /// Share of the machine's total CPU capacity, 0–100.
    pub cpu_percent: f32,
    /// Physical memory in use.
    pub memory_bytes: u64,
    /// Memory committed to this process alone.
    pub private_bytes: u64,
    pub threads: u32,
    pub handles: u32,
    /// Session 0 hosts services; signed-in users get sessions 1 and up.
    pub session_id: u32,
    /// Bytes per second read and written through file and device handles.
    pub io_read_per_sec: f64,
    pub io_write_per_sec: f64,
    /// Windows services hosted by this process, for example inside svchost.
    pub services: Vec<Service>,
}

/// A running Windows service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    /// Short name, for example `Dnscache`.
    pub name: String,
    /// Name shown in the Services console, for example `DNS Client`.
    pub display_name: String,
}

/// Network bytes moved by a process, a connection or a remote host, measured
/// by the traffic trace. Totals count from when the app started watching.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct Traffic {
    pub down_per_sec: f64,
    pub up_per_sec: f64,
    pub total_down: u64,
    pub total_up: u64,
}

impl Traffic {
    /// Download plus upload rate.
    pub fn rate(&self) -> f64 {
        self.down_per_sec + self.up_per_sec
    }

    /// Download plus upload total.
    pub fn total(&self) -> u64 {
        self.total_down + self.total_up
    }

    pub fn add(&mut self, other: &Traffic) {
        self.down_per_sec += other.down_per_sec;
        self.up_per_sec += other.up_per_sec;
        self.total_down += other.total_down;
        self.total_up += other.total_up;
    }
}

/// Extra facts about one entry of [`Snapshot::sockets`], at the same index.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct SocketInfo {
    /// Seconds since the Unix epoch when this socket was first seen.
    pub first_seen: u64,
    /// Name of the remote address, when known.
    pub host: Option<String>,
    /// `None` when per-connection traffic cannot be measured.
    pub traffic: Option<Traffic>,
}

/// Whether per-program traffic is being measured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrafficSource {
    /// The traffic trace is running.
    Measuring,
    /// It is not; the text says why.
    Unavailable { reason: String },
}

impl Default for TrafficSource {
    fn default() -> Self {
        TrafficSource::Unavailable {
            reason: "not started".into(),
        }
    }
}

impl TrafficSource {
    pub fn is_measuring(&self) -> bool {
        matches!(self, TrafficSource::Measuring)
    }
}

/// One network adapter.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Adapter {
    pub name: String,
    pub down_per_sec: f64,
    pub up_per_sec: f64,
    /// Bytes since the adapter came up.
    pub total_down: u64,
    pub total_up: u64,
    pub addresses: Vec<IpAddr>,
    pub mac: String,
    /// Included in the machine-wide rate (loopback and duplicate filter
    /// views are not).
    pub counted: bool,
}

/// Everything this machine is talking to at one remote address.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteHost {
    pub ip: IpAddr,
    pub host: Option<String>,
    pub scope: AddrScope,
    /// Open connections to this address right now.
    pub connections: usize,
    /// Names of the programs talking to it.
    pub programs: Vec<String>,
    /// `None` when traffic cannot be measured.
    pub traffic: Option<Traffic>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub info: ProcessInfo,
    pub image: ImageFacts,
    pub virustotal: VtState,
    pub findings: Vec<Finding>,
    /// Indexes into [`Snapshot::sockets`].
    pub sockets: Vec<usize>,
    /// `None` when per-program traffic cannot be measured.
    pub traffic: Option<Traffic>,
}

impl ProcessEntry {
    pub fn worst(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }
}

/// Bytes moved across all network interfaces since the previous snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct NetRate {
    pub received_per_sec: f64,
    pub sent_per_sec: f64,
}

/// One consistent view of the machine.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Snapshot {
    /// Seconds since the Unix epoch.
    pub taken_at: u64,
    pub processes: Vec<ProcessEntry>,
    pub sockets: Vec<Socket>,
    /// Same length and order as `sockets`.
    pub socket_info: Vec<SocketInfo>,
    pub net: NetRate,
    pub traffic_source: TrafficSource,
    pub adapters: Vec<Adapter>,
    /// Remote addresses with open connections or recent traffic, busiest
    /// first.
    pub remote_hosts: Vec<RemoteHost>,
    /// The app runs with administrator rights.
    pub elevated: bool,
    /// Processor, memory, disk and graphics use.
    #[serde(default)]
    pub resources: crate::resources::Resources,
}

impl Snapshot {
    pub fn process(&self, pid: u32) -> Option<&ProcessEntry> {
        self.processes.iter().find(|p| p.info.pid == pid)
    }

    pub fn socket_info(&self, index: usize) -> Option<&SocketInfo> {
        self.socket_info.get(index)
    }

    pub fn count_at_least(&self, severity: Severity) -> usize {
        self.processes
            .iter()
            .filter(|p| p.worst().is_some_and(|w| w >= severity))
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(s: &str) -> AddrScope {
        AddrScope::of(s.parse().expect("test address"))
    }

    #[test]
    fn classifies_addresses() {
        assert_eq!(scope("0.0.0.0"), AddrScope::Unspecified);
        assert_eq!(scope("::"), AddrScope::Unspecified);
        assert_eq!(scope("127.0.0.1"), AddrScope::Loopback);
        assert_eq!(scope("::1"), AddrScope::Loopback);
        assert_eq!(scope("192.168.1.20"), AddrScope::Local);
        assert_eq!(scope("10.1.2.3"), AddrScope::Local);
        assert_eq!(scope("100.64.0.1"), AddrScope::Local);
        assert_eq!(scope("169.254.1.1"), AddrScope::Local);
        assert_eq!(scope("fe80::1"), AddrScope::Local);
        assert_eq!(scope("fd00::1"), AddrScope::Local);
        assert_eq!(scope("8.8.8.8"), AddrScope::Public);
        assert_eq!(scope("100.128.0.1"), AddrScope::Public);
        assert_eq!(scope("2606:4700::1111"), AddrScope::Public);
        assert_eq!(scope("::ffff:127.0.0.1"), AddrScope::Loopback);
        assert_eq!(scope("::ffff:8.8.8.8"), AddrScope::Public);
    }

    #[test]
    fn listener_on_loopback_stays_on_machine() {
        let s = Socket {
            protocol: Protocol::Tcp,
            local: "127.0.0.1:20000".parse().expect("addr"),
            remote: None,
            state: Some(TcpState::Listen),
            pid: 1,
        };
        assert!(s.is_listener());
        assert!(!s.leaves_machine());
    }

    #[test]
    fn wildcard_listener_leaves_machine() {
        let s = Socket {
            protocol: Protocol::Tcp,
            local: "0.0.0.0:445".parse().expect("addr"),
            remote: None,
            state: Some(TcpState::Listen),
            pid: 4,
        };
        assert!(s.leaves_machine());
    }
}
