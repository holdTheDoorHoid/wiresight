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
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub info: ProcessInfo,
    pub image: ImageFacts,
    pub virustotal: VtState,
    pub findings: Vec<Finding>,
    /// Indexes into [`Snapshot::sockets`].
    pub sockets: Vec<usize>,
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
    pub net: NetRate,
}

impl Snapshot {
    pub fn process(&self, pid: u32) -> Option<&ProcessEntry> {
        self.processes.iter().find(|p| p.info.pid == pid)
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
