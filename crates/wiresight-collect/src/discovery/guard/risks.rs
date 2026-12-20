//! Risky services: a table of rules that turn what is known about a device
//! (open ports, what they answered, facts other checks found, the router's
//! port forwards) into plain-language findings, each with a severity, an
//! explanation and what to do.
//!
//! Adding a check is adding a [`Rule`] to [`RULES`]. A rule fires when any
//! of its ports is open, when any of its facts is known about the device,
//! or when its own test says so. Facts are short strings such as
//! `"smb.v1"`; checks that learn something from talking to a device (the
//! SMB, TLS and SNMP checks) add theirs in [`facts`], and the rules here
//! that wait for them start firing on their own.

use std::collections::BTreeSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use wiresight_core::Severity;

use super::super::store::Device;
use super::igd::RouterReport;

/// What a rule sees of one device.
#[derive(Debug, Clone, Copy)]
pub struct Input<'a> {
    pub device: &'a Device,
    /// Facts from [`facts`].
    pub facts: &'a BTreeSet<String>,
    /// The router check, when this device is the router.
    pub router: Option<&'a RouterReport>,
    /// Every router check, for port forwards to this device.
    pub routers: &'a [RouterReport],
}

impl Input<'_> {
    fn open(&self, port: u16) -> bool {
        self.device.ports.contains_key(&port)
    }

    /// An open port that answered TLS.
    fn tls_anywhere(&self) -> bool {
        self.device.ports.values().any(|p| p.detail.tls)
            || [443, 8443, 4443, 9443].iter().any(|&p| self.open(p))
    }
}

/// A rule's own test: the ports concerned and an extra sentence, when it
/// fires.
pub type Test = fn(&Input) -> Option<(Vec<u16>, String)>;

/// One check.
#[derive(Debug, Clone, Copy)]
pub struct Rule {
    /// Stable id, used for settings and dismissals.
    pub id: &'static str,
    /// Short name, for Settings.
    pub name: &'static str,
    pub severity: Severity,
    /// The finding's title.
    pub title: &'static str,
    /// Why it matters, in plain words.
    pub why: &'static str,
    /// What to do about it.
    pub todo: &'static str,
    /// Fires when any of these TCP ports is open.
    pub ports: &'static [u16],
    /// Fires when any of these facts is known.
    pub facts: &'static [&'static str],
    /// Fires when this says so; returns the ports concerned (may be empty)
    /// and an extra sentence.
    pub test: Option<Test>,
}

const DATABASES: &[u16] = &[
    3306, 5432, 1433, 27017, 27018, 6379, 9200, 9300, 5984, 11211,
];
const PLAIN_WEB: &[u16] = &[80, 8080, 8000, 8008, 8081, 8888];

fn ftp_plain(input: &Input) -> Option<(Vec<u16>, String)> {
    let port = input.device.ports.get(&21)?;
    if port.detail.tls || input.open(990) {
        return None;
    }
    Some((vec![21], String::new()))
}

fn web_plain(input: &Input) -> Option<(Vec<u16>, String)> {
    if input.tls_anywhere() {
        return None;
    }
    let ports: Vec<u16> = PLAIN_WEB
        .iter()
        .copied()
        .filter(|p| {
            input
                .device
                .ports
                .get(p)
                .is_some_and(|o| o.detail.http.is_some() || o.detail.is_empty())
        })
        .collect();
    (!ports.is_empty()).then(|| (ports, String::new()))
}

fn upnp_on(input: &Input) -> Option<(Vec<u16>, String)> {
    let router = input.router?;
    (router.state == super::igd::UpnpState::On).then(|| {
        let n = router.mappings.len();
        let extra = match n {
            0 => "It has no ports open to the internet right now.".to_owned(),
            1 => "It has 1 port open to the internet right now.".to_owned(),
            n => format!("It has {n} ports open to the internet right now."),
        };
        (Vec::new(), extra)
    })
}

fn risky_forwards(input: &Input) -> Option<(Vec<u16>, String)> {
    let mine = |ip: Option<IpAddr>| ip.is_some_and(|ip| input.device.has_ip(ip));
    let mut ports = Vec::new();
    let mut lines = Vec::new();
    for router in input.routers {
        let is_router = router.gateway.is_some_and(|g| input.device.has_ip(g));
        for (m, why) in router.risky() {
            // Shown on the device it forwards to; on the router when that
            // device is not given as an address.
            let here = mine(m.internal_ip) || (is_router && m.internal_ip.is_none());
            if here && !ports.contains(&m.external_port) && ports.len() < 32 {
                ports.push(m.external_port);
                lines.push(format!(
                    "Internet port {} ({}) goes to port {} here: {why}",
                    m.external_port, m.protocol, m.internal_port
                ));
            }
        }
    }
    (!ports.is_empty()).then(|| (ports, format!("{}.", lines.join("; "))))
}

/// Every check, in the order shown.
pub const RULES: &[Rule] = &[
    Rule {
        id: "risky_forward",
        name: "Risky ports opened to the internet by the router",
        severity: Severity::Alert,
        title: "Reachable from the internet",
        why: "The router forwards a port from the internet to this device, for a service \
              attackers look for all day.",
        todo: "Remove the port forward in the router's settings (often under NAT, Port \
               forwarding or UPnP), and turn off UPnP if you did not set it up yourself. Use a \
               VPN to reach the device from outside instead.",
        ports: &[],
        facts: &[],
        test: Some(risky_forwards),
    },
    Rule {
        id: "telnet",
        name: "Telnet",
        severity: Severity::Alert,
        title: "Telnet is on",
        why: "Telnet sends everything, passwords included, as plain text, and it is the \
              favourite way in for botnets that take over cameras and routers.",
        todo: "Turn Telnet off in the device's settings. Use SSH or its web page over HTTPS \
               instead, and change the password if it was ever the default.",
        ports: &[23, 2323],
        facts: &[],
        test: None,
    },
    Rule {
        id: "smb_v1",
        name: "Old file sharing (SMBv1)",
        severity: Severity::Alert,
        title: "Old, unsafe file sharing (SMBv1) is on",
        why: "SMB version 1 is the protocol the WannaCry and NotPetya worms spread through. \
              It has been switched off by default for years.",
        todo: "Turn SMBv1 off on the device (on a NAS, set the minimum SMB version to SMB2 or \
               SMB3), or update its software.",
        ports: &[],
        facts: &["smb.v1"],
        test: None,
    },
    Rule {
        id: "remote_control",
        name: "Remote Desktop or VNC open",
        severity: Severity::Warning,
        title: "Remote control is open on the network",
        why: "Remote Desktop or VNC lets someone use this device from another one. Anyone on \
              your network can try passwords on it.",
        todo: "If you do not use it, turn it off. If you do, use a strong password and make \
               sure the router does not forward it to the internet.",
        ports: &[3389, 5900, 5901, 5902, 5903],
        facts: &[],
        test: None,
    },
    Rule {
        id: "database",
        name: "Databases open",
        severity: Severity::Warning,
        title: "A database is open on the network",
        why: "Databases such as MySQL, PostgreSQL, SQL Server, MongoDB, Redis and \
              Elasticsearch are meant to be reached by the programs that use them, not by \
              every device. Some have no password by default.",
        todo: "Make the database listen only on the device itself (127.0.0.1) or block the \
               port in its firewall, and set a password.",
        ports: DATABASES,
        facts: &[],
        test: None,
    },
    Rule {
        id: "ftp_plain",
        name: "FTP without encryption",
        severity: Severity::Warning,
        title: "FTP without encryption",
        why: "Plain FTP sends the user name, password and files unencrypted, so anyone on \
              the network can read them.",
        todo: "Turn FTP off, or switch to SFTP or FTPS (FTP over TLS) in the device's \
               settings.",
        ports: &[],
        facts: &[],
        test: Some(ftp_plain),
    },
    Rule {
        id: "mqtt_plain",
        name: "MQTT without encryption",
        severity: Severity::Warning,
        title: "Smart-home messages (MQTT) without encryption",
        why: "MQTT on port 1883 is unencrypted, and many brokers accept anyone. Whoever can \
              reach it can read and send commands to your smart-home devices.",
        todo: "Require a user name and password in the broker's settings, and use MQTT over \
               TLS (port 8883) where your devices support it.",
        ports: &[1883],
        facts: &[],
        test: None,
    },
    Rule {
        id: "upnp_router",
        name: "UPnP on in the router",
        severity: Severity::Warning,
        title: "UPnP is on in the router",
        why: "UPnP lets any program or gadget on your network open ports to the internet by \
              itself, without asking you. Malware uses it to make devices reachable from \
              outside.",
        todo: "If nothing you use needs it (some game consoles and video calls do), turn UPnP \
               off in the router's settings. Otherwise check the list of open ports below now \
               and then.",
        ports: &[],
        facts: &[],
        test: Some(upnp_on),
    },
    Rule {
        id: "camera_stream",
        name: "Camera video stream (RTSP)",
        severity: Severity::Notice,
        title: "A camera video stream is open",
        why: "RTSP is how cameras send live video. Many cameras protect it with a weak or \
              default password, or none.",
        todo: "Set a strong password for the camera's video stream, update its firmware, and \
               never forward this port to the internet.",
        ports: &[554, 8554],
        facts: &[],
        test: None,
    },
    Rule {
        id: "smb",
        name: "File sharing (SMB) open",
        severity: Severity::Notice,
        title: "File sharing is open",
        why: "Windows file sharing (SMB) is normal on PCs and NAS boxes, but every shared \
              folder can be reached by every device on your network.",
        todo: "Share only the folders you need, with passwords, and never forward these ports \
               to the internet.",
        ports: &[445, 139],
        facts: &[],
        test: None,
    },
    Rule {
        id: "snmp",
        name: "SNMP open",
        severity: Severity::Notice,
        title: "Device management (SNMP) is open",
        why: "SNMP lets other devices read, and sometimes change, this device's settings. Old \
              versions use a shared password (\u{201c}public\u{201d}) that is rarely changed.",
        todo: "Turn SNMP off if you do not use it, or change its community string and switch \
               to SNMPv3.",
        ports: &[161, 199],
        facts: &["snmp.open"],
        test: None,
    },
    Rule {
        id: "web_plain",
        name: "Settings page without HTTPS",
        severity: Severity::Notice,
        title: "Its web page is not encrypted",
        why: "The device has a web page (usually its settings) only over plain HTTP, so the \
              password you type there travels unencrypted.",
        todo: "Turn on HTTPS in the device's settings if it offers it, and only log in to it \
               from your own network.",
        ports: &[],
        facts: &[],
        test: Some(web_plain),
    },
    Rule {
        id: "tls_weak",
        name: "Weak or outdated encryption",
        severity: Severity::Warning,
        title: "Weak or outdated encryption",
        why: "A service on this device uses a weak key or an old signature (SHA-1 or MD5) \
              in its certificate, which can be forged or broken.",
        todo: "Update the device's software; if it cannot be updated, keep it away from \
               anything sensitive.",
        ports: &[],
        facts: &["tls.weak"],
        test: None,
    },
    Rule {
        id: "tls_expired",
        name: "Expired certificate",
        severity: Severity::Notice,
        title: "Its certificate has expired",
        why: "The certificate that proves the device's identity has expired, so browsers warn \
              and you cannot tell it from an impostor.",
        todo: "Renew the certificate in the device's settings, or update its software.",
        ports: &[],
        facts: &["tls.expired"],
        test: None,
    },
];

pub fn rule(id: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.id == id)
}

/// Facts known about a device beyond its open ports. Checks that learn
/// something by talking to a device add theirs here (`"smb.v1"`,
/// `"tls.weak"`, `"tls.expired"`, `"snmp.open"`).
pub fn facts(device: &Device) -> BTreeSet<String> {
    use crate::discovery::cert::CertFlag;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let mut out = BTreeSet::new();
    for open in device.ports.values() {
        if open.detail.tls {
            out.insert(format!("tls.port.{}", open.port));
        }
        if let Some(cert) = &open.detail.cert {
            for flag in cert.flags(now) {
                match flag {
                    CertFlag::Expired => {
                        out.insert("tls.expired".to_string());
                    }
                    CertFlag::WeakKey | CertFlag::Sha1 | CertFlag::Md5 => {
                        out.insert("tls.weak".to_string());
                    }
                    CertFlag::NotYetValid | CertFlag::ExpiresSoon => {}
                }
            }
        }
    }
    if device.computer.smb.as_ref().and_then(|s| s.smb1) == Some(true) {
        out.insert("smb.v1".to_string());
    }
    if device.computer.snmp.is_some() {
        out.insert("snmp.open".to_string());
    }
    out
}

/// One finding about one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Key of the device.
    pub device: String,
    pub rule: String,
    pub severity: Severity,
    pub title: String,
    /// Why it matters, with the details of this device.
    pub why: String,
    pub todo: String,
    pub ports: Vec<u16>,
    /// The user said to ignore it.
    pub dismissed: bool,
}

impl Finding {
    /// Identity used to notice new findings and to dismiss them.
    pub fn key(&self) -> String {
        format!("{}|{}", self.device, self.rule)
    }
}

fn port_list(ports: &[u16]) -> String {
    let list: Vec<String> = ports.iter().map(u16::to_string).collect();
    match list.len() {
        0 => String::new(),
        1 => format!("Port {}.", list[0]),
        _ => format!("Ports {}.", list.join(", ")),
    }
}

/// Run every enabled rule on one device. `enabled` says whether a rule is
/// on.
pub fn evaluate(input: &Input, enabled: impl Fn(&str) -> bool) -> Vec<Finding> {
    let mut out = Vec::new();
    for rule in RULES.iter().filter(|r| enabled(r.id)) {
        let mut ports: Vec<u16> = rule
            .ports
            .iter()
            .copied()
            .filter(|&p| input.open(p))
            .collect();
        let mut hit = !ports.is_empty() || rule.facts.iter().any(|f| input.facts.contains(*f));
        let mut extra = String::new();
        if let Some(test) = rule.test
            && let Some((more, sentence)) = test(input)
        {
            hit = true;
            for p in more {
                if !ports.contains(&p) {
                    ports.push(p);
                }
            }
            extra = sentence;
        }
        if !hit {
            continue;
        }
        let mut why = rule.why.to_owned();
        for part in [port_list(&ports), extra] {
            if !part.is_empty() {
                why.push(' ');
                why.push_str(&part);
            }
        }
        out.push(Finding {
            device: input.device.key.clone(),
            rule: rule.id.to_owned(),
            severity: rule.severity,
            title: rule.title.to_owned(),
            why,
            todo: rule.todo.to_owned(),
            ports,
            dismissed: false,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::banner::{HttpInfo, PortDetail};
    use crate::discovery::guard::igd::{PortMapping, UpnpState};
    use crate::discovery::store::OpenPort;

    fn device(ports: &[(u16, PortDetail)]) -> Device {
        let mut d = Device {
            key: "mac:00:11:22:33:44:55".into(),
            ip: Some("192.168.1.20".parse().expect("ip")),
            ..Default::default()
        };
        for (port, detail) in ports {
            d.ports.insert(
                *port,
                OpenPort {
                    port: *port,
                    detail: detail.clone(),
                    ..Default::default()
                },
            );
        }
        d
    }

    fn run(d: &Device, routers: &[RouterReport], router: Option<&RouterReport>) -> Vec<String> {
        let facts = facts(d);
        let input = Input {
            device: d,
            facts: &facts,
            router,
            routers,
        };
        evaluate(&input, |_| true)
            .into_iter()
            .map(|f| f.rule)
            .collect()
    }

    fn plain() -> PortDetail {
        PortDetail::default()
    }

    fn web() -> PortDetail {
        PortDetail {
            http: Some(HttpInfo {
                status: 200,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn tls() -> PortDetail {
        PortDetail {
            tls: true,
            ..Default::default()
        }
    }

    #[test]
    fn ids_are_unique_and_texts_filled() {
        let mut ids: Vec<&str> = RULES.iter().map(|r| r.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), RULES.len());
        for r in RULES {
            assert!(!r.title.is_empty() && !r.why.is_empty() && !r.todo.is_empty());
            assert!(rule(r.id).is_some());
        }
    }

    #[test]
    fn rules_fire_on_ports() {
        let d = device(&[
            (23, plain()),
            (3389, plain()),
            (6379, plain()),
            (1883, plain()),
        ]);
        let rules = run(&d, &[], None);
        for id in ["telnet", "remote_control", "database", "mqtt_plain"] {
            assert!(rules.contains(&id.to_owned()), "{id} in {rules:?}");
        }
        assert!(!rules.contains(&"smb".to_owned()));
        let cam = device(&[(554, plain()), (445, plain())]);
        assert_eq!(run(&cam, &[], None), vec!["camera_stream", "smb"]);
        assert!(run(&device(&[]), &[], None).is_empty());
        // Explanations name the ports.
        let facts = facts(&d);
        let found = evaluate(
            &Input {
                device: &d,
                facts: &facts,
                router: None,
                routers: &[],
            },
            |id| id == "remote_control",
        );
        assert_eq!(found.len(), 1);
        assert!(found[0].why.ends_with("Port 3389."), "{}", found[0].why);
        assert_eq!(found[0].key(), "mac:00:11:22:33:44:55|remote_control");
    }

    #[test]
    fn encryption_rules_look_at_tls() {
        assert_eq!(run(&device(&[(21, plain())]), &[], None), vec!["ftp_plain"]);
        assert!(run(&device(&[(21, tls())]), &[], None).is_empty());
        assert!(run(&device(&[(21, plain()), (990, tls())]), &[], None).is_empty());
        assert_eq!(run(&device(&[(80, web())]), &[], None), vec!["web_plain"]);
        assert!(run(&device(&[(80, web()), (443, tls())]), &[], None).is_empty());
        assert!(run(&device(&[(8080, web()), (8443, plain())]), &[], None).is_empty());
        // MQTT over TLS alone is fine.
        assert!(run(&device(&[(8883, tls())]), &[], None).is_empty());
    }

    #[test]
    fn facts_from_other_checks_fire_their_rules() {
        let d = device(&[]);
        let mut facts = BTreeSet::new();
        facts.insert("smb.v1".to_owned());
        facts.insert("snmp.open".to_owned());
        let input = Input {
            device: &d,
            facts: &facts,
            router: None,
            routers: &[],
        };
        let rules: Vec<String> = evaluate(&input, |_| true)
            .into_iter()
            .map(|f| f.rule)
            .collect();
        assert_eq!(rules, vec!["smb_v1", "snmp"]);
        // Switched off: nothing.
        assert!(evaluate(&input, |id| id != "smb_v1" && id != "snmp").is_empty());
    }

    #[test]
    fn router_rules() {
        let mapping = |ext: u16, int: u16, to: &str| PortMapping {
            external_port: ext,
            internal_port: int,
            protocol: "TCP".into(),
            internal_client: to.into(),
            internal_ip: to.parse().ok(),
            enabled: true,
            ..Default::default()
        };
        let report = RouterReport {
            gateway: Some("192.168.1.1".parse().expect("ip")),
            state: UpnpState::On,
            mappings: vec![
                mapping(3389, 3389, "192.168.1.20"),
                mapping(50000, 50000, "192.168.1.20"),
                mapping(445, 445, "nas.local"),
            ],
            ..Default::default()
        };
        let routers = [report.clone()];
        // The device the risky port forwards to.
        let pc = device(&[]);
        assert_eq!(run(&pc, &routers, None), vec!["risky_forward"]);
        // The router: UPnP on, and the forward to a name it could not place.
        let mut router = device(&[]);
        router.ip = Some("192.168.1.1".parse().expect("ip"));
        assert_eq!(
            run(&router, &routers, Some(&report)),
            vec!["risky_forward", "upnp_router"]
        );
        // UPnP off: nothing.
        let off = RouterReport {
            state: UpnpState::Off,
            mappings: Vec::new(),
            ..report
        };
        assert!(run(&router, std::slice::from_ref(&off), Some(&off)).is_empty());
    }

    #[test]
    fn facts_from_other_checks() {
        use crate::discovery::cert::CertInfo;
        use crate::discovery::protocols::smb::SmbInfo;
        let cert = CertInfo {
            not_after: 1,
            key_type: "RSA".into(),
            key_bits: 1024,
            signature: "SHA-1 with RSA".into(),
            ..Default::default()
        };
        let mut d = device(&[(
            443,
            PortDetail {
                tls: true,
                cert: Some(cert),
                ..Default::default()
            },
        )]);
        d.computer.smb = Some(SmbInfo {
            smb1: Some(true),
            ..Default::default()
        });
        let f = facts(&d);
        assert!(f.contains("tls.expired"), "{f:?}");
        assert!(f.contains("tls.weak"), "{f:?}");
        assert!(f.contains("smb.v1"), "{f:?}");
        assert!(!f.contains("snmp.open"));
    }
}
