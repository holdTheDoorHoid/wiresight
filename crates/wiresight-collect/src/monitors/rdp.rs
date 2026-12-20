//! Incoming Remote Desktop connections. Someone with a Remote Desktop
//! session controls the PC as if sitting at it.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use wiresight_core::{AddrScope, Protocol, Snapshot, TcpState};

use crate::alerting::{External, ExternalKind};

/// The standard Remote Desktop port.
pub const DEFAULT_PORT: u16 = 3389;

const RDP_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";

/// The port the Remote Desktop listener uses, from the registry.
pub fn listener_port() -> u16 {
    wiresight_win::read_reg_value(wiresight_win::RegRoot::LocalMachine, RDP_KEY, "PortNumber")
        .ok()
        .flatten()
        .and_then(|v| v.number())
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&p| p != 0)
        .unwrap_or(DEFAULT_PORT)
}

/// Remote ends of incoming Remote Desktop connections in `snapshot`: TCP
/// connections established to `port` on this PC while something listens
/// on that port.
pub fn sessions(snapshot: &Snapshot, port: u16) -> BTreeSet<SocketAddr> {
    let listening = snapshot
        .sockets
        .iter()
        .any(|s| s.protocol == Protocol::Tcp && s.is_listener() && s.local.port() == port);
    if !listening {
        return BTreeSet::new();
    }
    snapshot
        .sockets
        .iter()
        .filter(|s| {
            s.protocol == Protocol::Tcp
                && s.state == Some(TcpState::Established)
                && s.local.port() == port
        })
        .filter_map(|s| s.remote)
        .filter(|r| !matches!(AddrScope::of(r.ip()), AddrScope::Loopback))
        .collect()
}

/// Sessions already reported, so each is announced once.
#[derive(Debug, Default)]
pub struct RdpWatch {
    known: Option<BTreeSet<SocketAddr>>,
}

impl RdpWatch {
    /// New sessions since last time. Sessions open on the first look are
    /// learned, not reported (Wiresight may be running inside one).
    pub fn update(&mut self, now: BTreeSet<SocketAddr>, port: u16) -> Vec<External> {
        let Some(known) = &self.known else {
            self.known = Some(now);
            return Vec::new();
        };
        let fresh: Vec<SocketAddr> = now.difference(known).copied().collect();
        // One alert per address, however many connections it opens.
        let mut addresses = BTreeSet::new();
        let out = fresh
            .into_iter()
            .filter(|r| addresses.insert(r.ip()))
            .map(|remote| {
                let ip = remote.ip();
                let place = match AddrScope::of(ip) {
                    AddrScope::Public => {
                        "It comes from the internet. If you did not expect it, someone may be \
                         trying to take control of this PC: disconnect it and turn Remote \
                         Desktop off in Windows' settings."
                    }
                    _ => "It comes from a device on your local network.",
                };
                External {
                    kind: ExternalKind::RemoteDesktop,
                    subject: ip.to_string(),
                    message: format!(
                        "{ip} connected to this PC with Remote Desktop (port {port}). {place}"
                    ),
                    pid: None,
                    exe: None,
                }
            })
            .collect();
        self.known = Some(now);
        out
    }

    /// Open sessions at the last look.
    pub fn active(&self) -> usize {
        self.known.as_ref().map_or(0, BTreeSet::len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiresight_core::Socket;

    fn socket(local: &str, remote: Option<&str>, state: TcpState) -> Socket {
        Socket {
            protocol: Protocol::Tcp,
            local: local.parse().expect("addr"),
            remote: remote.map(|r| r.parse().expect("addr")),
            state: Some(state),
            pid: 1000,
        }
    }

    fn snapshot(sockets: Vec<Socket>) -> Snapshot {
        Snapshot {
            sockets,
            ..Snapshot::default()
        }
    }

    #[test]
    fn finds_incoming_sessions_on_the_listener_port() {
        let listen = socket("0.0.0.0:3389", None, TcpState::Listen);
        let session = socket(
            "192.168.1.5:3389",
            Some("203.0.113.9:51000"),
            TcpState::Established,
        );
        // An outgoing connection to someone else's 3389 is not incoming.
        let outgoing = socket(
            "192.168.1.5:50000",
            Some("192.168.1.9:3389"),
            TcpState::Established,
        );
        let s = snapshot(vec![listen.clone(), session.clone(), outgoing]);
        assert_eq!(sessions(&s, 3389).len(), 1);
        // No listener: nothing.
        assert!(sessions(&snapshot(vec![session]), 3389).is_empty());
        // Another port configured.
        assert!(sessions(&s, 3390).is_empty());
    }

    #[test]
    fn first_look_is_learned_then_new_sessions_alert() {
        let mut watch = RdpWatch::default();
        let first: BTreeSet<SocketAddr> = ["192.168.1.7:50000".parse().expect("addr")].into();
        assert!(watch.update(first.clone(), 3389).is_empty());
        assert!(watch.update(first.clone(), 3389).is_empty());
        let mut more = first;
        more.insert("203.0.113.9:51000".parse().expect("addr"));
        more.insert("203.0.113.9:51001".parse().expect("addr"));
        let alerts = watch.update(more, 3389);
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].message.contains("from the internet"));
        assert_eq!(alerts[0].subject, "203.0.113.9");
        assert_eq!(watch.active(), 3);
    }
}
