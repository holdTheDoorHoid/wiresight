//! Audit of the ports this PC leaves open: which program owns each, who
//! can reach it, and what the risk is in plain language.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use wiresight_core::{AddrScope, Protocol, Snapshot, TcpState};

use super::services;

/// How bad an open port could be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Risk {
    /// Only programs on this PC can reach it.
    None,
    Low,
    Medium,
    High,
}

impl Risk {
    pub fn label(self) -> &'static str {
        match self {
            Risk::None => "This PC only",
            Risk::Low => "Low",
            Risk::Medium => "Medium",
            Risk::High => "High",
        }
    }
}

/// Who can connect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Exposure {
    /// Listening on every network the PC is on (0.0.0.0 or ::).
    AllNetworks,
    /// Only on these addresses of this PC.
    Addresses(Vec<IpAddr>),
    /// Only on loopback: programs on this PC.
    ThisPcOnly,
}

impl Exposure {
    pub fn label(&self) -> String {
        match self {
            Exposure::AllNetworks => "Every network".into(),
            Exposure::ThisPcOnly => "This PC only".into(),
            Exposure::Addresses(list) => list
                .iter()
                .map(IpAddr::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        }
    }

    pub fn explain(&self) -> &'static str {
        match self {
            Exposure::AllNetworks => {
                "Listens on every network this PC joins, including public Wi-Fi, unless the \
                 firewall blocks it."
            }
            Exposure::ThisPcOnly => "Only programs on this PC can connect.",
            Exposure::Addresses(_) => "Listens on one network address only.",
        }
    }
}

/// Plain-language notes about a well-known risky port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortNote {
    pub risk: Risk,
    pub what: &'static str,
    pub why: &'static str,
    pub advice: &'static str,
}

const fn note(risk: Risk, what: &'static str, why: &'static str, advice: &'static str) -> PortNote {
    PortNote {
        risk,
        what,
        why,
        advice,
    }
}

/// Notes for well-known risky ports. TCP unless marked UDP below.
pub fn port_note(protocol: Protocol, port: u16) -> Option<PortNote> {
    use Risk::{High, Low, Medium};
    let udp = protocol == Protocol::Udp;
    Some(match (udp, port) {
        (false, 445) => note(
            High,
            "Windows file and printer sharing (SMB)",
            "Lets other computers open shared folders. SMB has had serious flaws that worms \
             spread through (WannaCry used it).",
            "Keep it off public and untrusted networks: set those networks to Public in \
             Windows settings and turn off sharing if you do not use it.",
        ),
        (_, 137..=139) => note(
            Medium,
            "NetBIOS (older Windows sharing and naming)",
            "Tells other devices this PC's name and shares; an old protocol attackers use to \
             map a network.",
            "Turn off NetBIOS over TCP/IP in the adapter's IPv4 settings if nothing on your \
             network needs it.",
        ),
        (false, 3389) => note(
            High,
            "Remote Desktop",
            "Anyone who can reach it can try passwords. Exposed Remote Desktop is a leading \
             way into hacked PCs.",
            "Turn it off if you do not use it. Otherwise require Network Level Authentication, \
             use strong passwords, and never forward it from your router.",
        ),
        (false, 5985 | 5986) => note(
            High,
            "Windows Remote Management (WinRM, PowerShell remoting)",
            "Lets administrators run commands on this PC remotely.",
            "Turn it off unless you manage this PC remotely (Disable-PSRemoting).",
        ),
        (false, 23) => note(
            High,
            "Telnet",
            "Remote login that sends passwords unencrypted.",
            "Turn it off; use SSH instead.",
        ),
        (false, 21) => note(
            Medium,
            "FTP file transfer",
            "Sends passwords and files unencrypted.",
            "Turn it off or use SFTP or FTPS instead.",
        ),
        (false, 22) => note(
            Medium,
            "SSH remote login",
            "Encrypted, but open to password guessing from anyone who can reach it.",
            "Use keys rather than passwords, or turn the OpenSSH server off if unused.",
        ),
        (false, 5900..=5910) | (false, 5800) => note(
            High,
            "VNC remote control",
            "Shows and controls this screen; many VNC servers have weak or no passwords and \
             no encryption.",
            "Turn it off when not needed and never expose it beyond your own network.",
        ),
        (false, 5938) => note(
            Medium,
            "TeamViewer",
            "Remote control of this PC.",
            "Fine if you use TeamViewer; otherwise uninstall it.",
        ),
        (true, 1900) | (false, 2869) | (false, 5357) => note(
            Low,
            "UPnP and device discovery",
            "Announces this PC and its shared media to other devices.",
            "Harmless at home; on public networks choose the Public network profile, which \
             turns discovery off.",
        ),
        (true, 5353) | (true, 5355) => note(
            Low,
            "Name discovery (mDNS or LLMNR)",
            "Answers name questions from the local network. LLMNR can be abused to capture \
             password hashes on untrusted networks.",
            "Normal on home networks.",
        ),
        (false, 135) => note(
            Medium,
            "Windows RPC endpoint mapper",
            "Used by many Windows services; a common target of past worms.",
            "Normal on Windows; keep the firewall on for public networks.",
        ),
        (
            false,
            1433 | 1434 | 3306 | 5432 | 1521 | 27017 | 27018 | 6379 | 9200 | 9300 | 5984 | 11211
            | 9042 | 8086,
        ) => note(
            High,
            "Database",
            "Databases reachable from the network are a common source of data leaks, \
             especially with default or no passwords.",
            "Bind it to 127.0.0.1 unless other machines need it, and set a password.",
        ),
        (false, 2375) => note(
            High,
            "Docker API without encryption",
            "Anyone who can reach it controls Docker and, through it, this PC.",
            "Turn off \"Expose daemon on tcp://localhost:2375\" unless you need it, and never \
             bind it beyond localhost.",
        ),
        (false, 2376 | 6443 | 10250 | 10255 | 2379 | 2380) => note(
            High,
            "Docker or Kubernetes control",
            "Controls containers and the machines running them.",
            "Bind it to localhost or protect it with certificates.",
        ),
        (
            false,
            3000 | 3001 | 4000 | 4200 | 5000 | 5173 | 8000 | 8080 | 8081 | 8888 | 9000 | 5555
            | 4711 | 8765,
        ) => note(
            Medium,
            "Development or web server",
            "Development servers often have debug features and no password, and are not \
             built to face a network.",
            "Bind it to localhost (127.0.0.1) unless you test from another device.",
        ),
        (false, 5037) => note(
            Medium,
            "Android debug bridge",
            "Can control connected Android devices.",
            "Bind it to localhost.",
        ),
        (false, 80 | 443 | 8443) => note(
            Low,
            "Web server",
            "Serves web pages to other devices.",
            "Fine if you meant to share something; otherwise stop the program.",
        ),
        (false, 1080 | 3128) => note(
            Medium,
            "Proxy",
            "Others on the network could send their traffic through this PC.",
            "Bind it to localhost or require a password.",
        ),
        (false, 1883) => note(
            Medium,
            "MQTT messaging without encryption",
            "Smart-home messages and controls, often without a password.",
            "Require a password or bind it to localhost.",
        ),
        (false, 11434) => note(
            Medium,
            "Ollama AI model server",
            "Has no password; anyone who can reach it can use and change models.",
            "Keep it on localhost (the default) unless you need it elsewhere.",
        ),
        (true, 161) => note(
            Medium,
            "SNMP device management",
            "Often uses default passwords (\"public\") that reveal system details.",
            "Turn the SNMP service off if you do not use it.",
        ),
        (true, 69) => note(
            Medium,
            "TFTP",
            "File transfer with no password at all.",
            "Turn it off when not in use.",
        ),
        _ => return None,
    })
}

/// One open port on this PC, combining every socket on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListeningPort {
    pub protocol: Protocol,
    pub port: u16,
    pub exposure: Exposure,
    /// Owning programs: process ID and name.
    pub programs: Vec<(u32, String)>,
    /// The usual service on this port.
    pub service: Option<&'static str>,
    pub note: Option<PortNote>,
    /// Risk after taking the exposure into account.
    pub risk: Risk,
}

/// UDP ports worth listing; others are mostly short-lived client sockets.
fn notable_udp(port: u16) -> bool {
    port < 1024
        || port_note(Protocol::Udp, port).is_some()
        || matches!(port, 1194 | 3702 | 4500 | 51820)
}

/// Every port this PC listens on, most risky first.
pub fn audit(snapshot: &Snapshot) -> Vec<ListeningPort> {
    struct Acc {
        all: bool,
        addresses: Vec<IpAddr>,
        loopback_only: bool,
        programs: BTreeMap<u32, String>,
    }
    let mut ports: BTreeMap<(u8, u16), Acc> = BTreeMap::new();
    for socket in &snapshot.sockets {
        let listening = match socket.protocol {
            Protocol::Tcp => socket.state == Some(TcpState::Listen),
            Protocol::Udp => socket.remote.is_none() && notable_udp(socket.local.port()),
        };
        if !listening {
            continue;
        }
        let proto = match socket.protocol {
            Protocol::Tcp => 0,
            Protocol::Udp => 1,
        };
        let acc = ports
            .entry((proto, socket.local.port()))
            .or_insert_with(|| Acc {
                all: false,
                addresses: Vec::new(),
                loopback_only: true,
                programs: BTreeMap::new(),
            });
        match socket.local_scope() {
            AddrScope::Unspecified => {
                acc.all = true;
                acc.loopback_only = false;
            }
            AddrScope::Loopback => {}
            AddrScope::Local | AddrScope::Public => {
                acc.loopback_only = false;
                if !acc.addresses.contains(&socket.local.ip()) && acc.addresses.len() < 8 {
                    acc.addresses.push(socket.local.ip());
                }
            }
        }
        let name = snapshot.process(socket.pid).map_or_else(
            || format!("process {}", socket.pid),
            |p| p.info.name.clone(),
        );
        acc.programs.insert(socket.pid, name);
    }
    let mut out: Vec<ListeningPort> = ports
        .into_iter()
        .map(|((proto, port), acc)| {
            let protocol = if proto == 0 {
                Protocol::Tcp
            } else {
                Protocol::Udp
            };
            let exposure = if acc.all {
                Exposure::AllNetworks
            } else if acc.loopback_only {
                Exposure::ThisPcOnly
            } else {
                Exposure::Addresses(acc.addresses)
            };
            let note = port_note(protocol, port);
            let base = note.map_or(Risk::Low, |n| n.risk);
            let risk = match exposure {
                Exposure::ThisPcOnly => Risk::None,
                Exposure::AllNetworks => base,
                // One address is a little less exposed, but still reachable.
                Exposure::Addresses(_) => base,
            };
            let service = if protocol == Protocol::Tcp {
                services::lookup(port).map(|s| s.description)
            } else {
                None
            };
            ListeningPort {
                protocol,
                port,
                exposure,
                programs: acc.programs.into_iter().collect(),
                service,
                note,
                risk,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        b.risk
            .cmp(&a.risk)
            .then(a.protocol.label().cmp(b.protocol.label()))
            .then(a.port.cmp(&b.port))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use wiresight_core::Socket;

    fn listener(addr: &str, pid: u32) -> Socket {
        Socket {
            protocol: Protocol::Tcp,
            local: addr.parse::<SocketAddr>().expect("addr"),
            remote: None,
            state: Some(TcpState::Listen),
            pid,
        }
    }

    #[test]
    fn audits_listening_ports() {
        let snapshot = Snapshot {
            sockets: vec![
                listener("0.0.0.0:445", 4),
                listener("[::]:445", 4),
                listener("127.0.0.1:5432", 900),
                listener("192.168.1.5:8080", 901),
                listener("0.0.0.0:49664", 700),
                Socket {
                    protocol: Protocol::Udp,
                    local: "0.0.0.0:5353".parse().expect("addr"),
                    remote: None,
                    state: None,
                    pid: 1200,
                },
                Socket {
                    protocol: Protocol::Udp,
                    local: "0.0.0.0:61234".parse().expect("addr"),
                    remote: None,
                    state: None,
                    pid: 1201,
                },
                Socket {
                    protocol: Protocol::Tcp,
                    local: "192.168.1.5:50000".parse().expect("addr"),
                    remote: Some("1.2.3.4:443".parse().expect("addr")),
                    state: Some(TcpState::Established),
                    pid: 1,
                },
            ],
            ..Default::default()
        };
        let ports = audit(&snapshot);
        assert_eq!(ports.len(), 5, "{ports:?}");
        let smb = &ports[0];
        assert_eq!((smb.port, smb.risk), (445, Risk::High));
        assert_eq!(smb.exposure, Exposure::AllNetworks);
        assert_eq!(smb.programs.len(), 1);
        let db = ports.iter().find(|p| p.port == 5432).expect("db");
        assert_eq!(db.risk, Risk::None);
        assert_eq!(db.exposure.label(), "This PC only");
        let dev = ports.iter().find(|p| p.port == 8080).expect("dev");
        assert_eq!(dev.risk, Risk::Medium);
        assert_eq!(dev.exposure.label(), "192.168.1.5");
        let unknown = ports.iter().find(|p| p.port == 49664).expect("rpc");
        assert_eq!(unknown.risk, Risk::Low);
        assert!(
            ports
                .iter()
                .any(|p| p.port == 5353 && p.protocol == Protocol::Udp)
        );
        assert!(!ports.iter().any(|p| p.port == 61234));
    }

    #[test]
    fn notes_cover_the_classics() {
        for (proto, port) in [
            (Protocol::Tcp, 445),
            (Protocol::Tcp, 139),
            (Protocol::Udp, 137),
            (Protocol::Tcp, 3389),
            (Protocol::Tcp, 5985),
            (Protocol::Tcp, 23),
            (Protocol::Tcp, 21),
            (Protocol::Tcp, 5901),
            (Protocol::Udp, 1900),
            (Protocol::Tcp, 2869),
            (Protocol::Tcp, 3306),
            (Protocol::Tcp, 2375),
            (Protocol::Tcp, 6443),
            (Protocol::Tcp, 3000),
        ] {
            assert!(port_note(proto, port).is_some(), "{proto:?} {port}");
        }
        assert!(port_note(Protocol::Udp, 445).is_none());
        assert!(port_note(Protocol::Tcp, 49664).is_none());
    }
}
