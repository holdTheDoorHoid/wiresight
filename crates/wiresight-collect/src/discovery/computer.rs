//! Computer details: what PCs, file servers and other devices say about
//! themselves without anyone logging in (SMB, SSH, Remote Desktop and,
//! when the user turns it on, SNMP), and a guess at their operating
//! system.
//!
//! These run after a port scan, on the devices whose ports are open.
//! Every target is checked again against the networks this PC is on.

use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::net::{IpNet, check_target};
use super::osguess::OsGuess;
use super::pool::{JobProgress, for_each};
use super::portscan::HostScan;
use super::protocols::rdp::{self, RdpInfo};
use super::protocols::smb::{self, SmbInfo};
use super::protocols::ssh::{self, SshInfo};
use super::snmp::{self, SnmpInfo};
use super::store::Store;

/// Community strings kept at most.
pub const MAX_COMMUNITIES: usize = 8;
/// Longest community string.
pub const MAX_COMMUNITY: usize = 64;

/// Settings for computer details and the operating system guess.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ComputerConfig {
    /// Ask Windows file sharing (SMB) for the computer name, domain and
    /// version. Stops before logging in.
    pub smb: bool,
    /// Also check whether the old SMB version 1 is still switched on.
    pub smb1_check: bool,
    /// Read the version line of remote login (SSH) servers.
    pub ssh: bool,
    /// Ask Remote Desktop whether it requires Network Level
    /// Authentication.
    pub rdp: bool,
    /// Also read Remote Desktop's computer name and Windows version.
    pub rdp_details: bool,
    /// Guess each device's operating system.
    pub os_guess: bool,
    /// Ask devices over SNMP. Off by default: it sends a community string,
    /// which works like a password.
    pub snmp: bool,
    /// The community strings to send, in order. Only these are ever sent.
    pub snmp_communities: Vec<String>,
    pub snmp_timeout_ms: u32,
    pub snmp_retries: u32,
    /// Also ask for a printer's model and the main hardware description.
    pub snmp_extras: bool,
}

impl Default for ComputerConfig {
    fn default() -> Self {
        ComputerConfig {
            smb: true,
            smb1_check: true,
            ssh: true,
            rdp: true,
            rdp_details: true,
            os_guess: true,
            snmp: false,
            snmp_communities: vec!["public".into()],
            snmp_timeout_ms: 1000,
            snmp_retries: 1,
            snmp_extras: true,
        }
    }
}

impl ComputerConfig {
    /// The community strings to send: trimmed, without blanks or repeats,
    /// at most [`MAX_COMMUNITIES`] of at most [`MAX_COMMUNITY`] bytes.
    pub fn communities(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for c in &self.snmp_communities {
            let c = c.trim();
            if c.is_empty() || c.len() > MAX_COMMUNITY || out.iter().any(|o| o == c) {
                continue;
            }
            out.push(c.to_owned());
            if out.len() >= MAX_COMMUNITIES {
                break;
            }
        }
        out
    }

    fn snmp_ask(&self) -> Option<(Vec<String>, Duration, u32)> {
        let communities = self.communities();
        (self.snmp && !communities.is_empty()).then(|| {
            (
                communities,
                Duration::from_millis(u64::from(self.snmp_timeout_ms.clamp(100, 10_000))),
                self.snmp_retries.min(5),
            )
        })
    }
}

/// What a device said about itself, kept with the device.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ComputerDetails {
    pub smb: Option<SmbInfo>,
    pub ssh: Option<SshInfo>,
    pub rdp: Option<RdpInfo>,
    pub snmp: Option<SnmpInfo>,
    /// The operating system guess, worked out again whenever the view is
    /// published (when turned on); not saved.
    #[serde(skip)]
    pub os: Option<OsGuess>,
}

impl ComputerDetails {
    /// Nothing learned from the device itself.
    pub fn is_empty(&self) -> bool {
        self.smb.is_none() && self.ssh.is_none() && self.rdp.is_none() && self.snmp.is_none()
    }

    /// Keep what `other` knows that this does not.
    pub fn absorb(&mut self, other: ComputerDetails) {
        self.smb = self.smb.take().or(other.smb);
        self.ssh = self.ssh.take().or(other.ssh);
        self.rdp = self.rdp.take().or(other.rdp);
        self.snmp = self.snmp.take().or(other.snmp);
    }
}

/// What one device said during one port scan.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Findings {
    pub ip: Option<IpAddr>,
    pub open: Vec<u16>,
    pub smb: Option<SmbInfo>,
    pub ssh: Option<SshInfo>,
    pub rdp: Option<RdpInfo>,
    pub snmp: Option<SnmpInfo>,
}

/// Ask every scanned device what it is. `hosts` are the port scan's
/// results; each address is checked again against `attached`.
pub(crate) fn probe(
    hosts: &[HostScan],
    attached: &[IpNet],
    config: &ComputerConfig,
    at: u64,
    cancel: &AtomicBool,
    progress: &JobProgress,
) -> Vec<Findings> {
    let snmp = config.snmp_ask();
    let wanted = |h: &HostScan| {
        let open = |p: u16| h.open.iter().any(|(port, _)| *port == p);
        (config.smb && open(445))
            || (config.ssh && (open(22) || ssh_banner(h).is_some()))
            || (config.rdp && open(3389))
            || snmp.is_some()
    };
    let work: Vec<&HostScan> = hosts
        .iter()
        .filter(|h| h.complete && check_target(h.ip, attached).is_ok() && wanted(h))
        .collect();
    if work.is_empty() || cancel.load(Ordering::Relaxed) {
        return Vec::new();
    }
    progress.phase("Asking computers about themselves", work.len() as u64);
    let out: Mutex<Vec<Findings>> = Mutex::new(Vec::new());
    for_each(&work, 8, cancel, |host| {
        let findings = probe_host(host, config, snmp.as_ref(), at, cancel);
        out.lock().unwrap_or_else(|e| e.into_inner()).push(findings);
        progress.step();
    });
    out.into_inner().unwrap_or_else(|e| e.into_inner())
}

/// An SSH version line the port scan already read, on any port.
fn ssh_banner(host: &HostScan) -> Option<&str> {
    host.open
        .iter()
        .filter_map(|(_, d)| d.banner.as_deref())
        .find(|b| b.starts_with("SSH-"))
}

fn probe_host(
    host: &HostScan,
    config: &ComputerConfig,
    snmp_ask: Option<&(Vec<String>, Duration, u32)>,
    at: u64,
    cancel: &AtomicBool,
) -> Findings {
    let ip = host.ip;
    let open = |p: u16| host.open.iter().any(|(port, _)| *port == p);
    // Protocol exchanges take a few round trips more than a connect.
    let wait = (host.timeout * 2).clamp(Duration::from_millis(800), Duration::from_secs(4));
    let mut f = Findings {
        ip: Some(ip),
        open: host.open.iter().map(|(p, _)| *p).collect(),
        ..Default::default()
    };
    let stop = || cancel.load(Ordering::Relaxed);
    if config.ssh && !stop() {
        f.ssh = match ssh_banner(host) {
            Some(line) => ssh::parse_banner(line, at),
            None if open(22) => ssh::read_banner(SocketAddr::new(ip, 22), wait)
                .and_then(|line| ssh::parse_banner(&line, at)),
            None => None,
        };
    }
    if config.smb && open(445) && !stop() {
        f.smb = smb::probe(SocketAddr::new(ip, 445), wait, config.smb1_check, at);
    }
    if config.rdp && open(3389) && !stop() {
        f.rdp = rdp::probe(SocketAddr::new(ip, 3389), wait, config.rdp_details, at);
    }
    if let Some((communities, timeout, retries)) = snmp_ask
        && !stop()
    {
        f.snmp = snmp::query(
            ip,
            &snmp::Ask {
                communities,
                timeout: *timeout,
                retries: *retries,
                extras: config.snmp_extras,
            },
            at,
        );
    }
    f
}

/// Keep what was found with the devices. A service whose port was covered
/// by the scan and found closed is forgotten; one that just did not answer
/// this time keeps what it said before.
pub(crate) fn apply(store: &mut Store, covered: &[u16], findings: Vec<Findings>) {
    for f in findings {
        let Some(ip) = f.ip else {
            continue;
        };
        let Some(device) = store.devices.iter_mut().find(|d| d.has_ip(ip)) else {
            continue;
        };
        let c = &mut device.computer;
        let closed = |port: u16| covered.binary_search(&port).is_ok() && !f.open.contains(&port);
        if f.smb.is_some() || closed(445) {
            c.smb = f.smb;
        }
        if f.ssh.is_some() || closed(22) {
            c.ssh = f.ssh;
        }
        if f.rdp.is_some() || closed(3389) {
            c.rdp = f.rdp;
        }
        if f.snmp.is_some() {
            c.snmp = f.snmp;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::Config;
    use crate::discovery::banner::PortDetail;
    use crate::discovery::store::Device;

    #[test]
    fn defaults_and_old_settings() {
        let c = ComputerConfig::default();
        assert!(c.smb && c.smb1_check && c.ssh && c.rdp && c.rdp_details && c.os_guess);
        // SNMP sends a community string: off until the user turns it on.
        assert!(!c.snmp);
        assert_eq!(c.snmp_ask(), None);
        // A settings file from before these settings existed.
        let old: Config = serde_json::from_str("{\"auto\":\"Off\",\"ping\":false}").expect("json");
        assert_eq!(old.computer, ComputerConfig::default());
        // A partial section keeps the other defaults.
        let partial: Config = serde_json::from_str("{\"computer\":{\"snmp\":true}}").expect("json");
        assert!(partial.computer.snmp && partial.computer.smb);
        // Devices saved before keep loading.
        let device: Device = serde_json::from_str("{\"key\":\"ip:192.168.1.5\"}").expect("json");
        assert!(device.computer.is_empty());
    }

    #[test]
    fn only_the_users_communities() {
        let c = ComputerConfig {
            snmp: true,
            snmp_communities: vec![
                " public ".into(),
                String::new(),
                "public".into(),
                "x".repeat(100),
                "home".into(),
            ],
            ..Default::default()
        };
        assert_eq!(
            c.communities(),
            vec!["public".to_owned(), "home".to_owned()]
        );
        let ask = c.snmp_ask().expect("on");
        assert_eq!(ask.0.len(), 2);
        let none = ComputerConfig {
            snmp: true,
            snmp_communities: vec!["  ".into()],
            ..Default::default()
        };
        assert_eq!(none.snmp_ask(), None);
    }

    #[test]
    fn public_addresses_are_never_asked() {
        let host = HostScan {
            ip: "8.8.8.8".parse().expect("ip"),
            open: vec![(445, PortDetail::default())],
            timeout: Duration::from_millis(100),
            rtt: None,
            complete: true,
        };
        let progress = JobProgress::new("test");
        let found = probe(
            &[host],
            &[],
            &ComputerConfig::default(),
            0,
            &AtomicBool::new(false),
            &progress,
        );
        assert!(found.is_empty());
    }

    #[test]
    fn closed_ports_forget_old_details() {
        let ip: IpAddr = "192.168.1.5".parse().expect("ip");
        let mut store = Store::default();
        let mut device = Device {
            key: "ip:192.168.1.5".into(),
            ip: Some(ip),
            ..Default::default()
        };
        device.computer.smb = Some(SmbInfo::default());
        device.computer.ssh = ssh::parse_banner("SSH-2.0-dropbear", 0);
        store.devices.push(device);
        // 445 was scanned and is closed; 22 was not scanned.
        apply(
            &mut store,
            &[80, 445],
            vec![Findings {
                ip: Some(ip),
                ..Default::default()
            }],
        );
        let c = &store.devices[0].computer;
        assert!(c.smb.is_none());
        assert!(c.ssh.is_some());
    }

    #[test]
    fn ssh_banner_from_the_port_scan() {
        let host = HostScan {
            ip: "192.168.1.9".parse().expect("ip"),
            open: vec![(
                2222,
                PortDetail {
                    banner: Some("SSH-2.0-OpenSSH_9.2p1 Debian-2".into()),
                    ..Default::default()
                },
            )],
            timeout: Duration::from_millis(100),
            rtt: None,
            complete: true,
        };
        let f = probe_host(
            &host,
            &ComputerConfig::default(),
            None,
            5,
            &AtomicBool::new(false),
        );
        assert_eq!(f.ssh.and_then(|s| s.os).as_deref(), Some("Debian 12"));
    }

    #[test]
    #[ignore = "probes this PC (or WIRESIGHT_PROBE=<local ip>); run by hand"]
    fn probes_this_pc() {
        let ip: IpAddr = std::env::var("WIRESIGHT_PROBE")
            .unwrap_or_else(|_| "127.0.0.1".into())
            .parse()
            .expect("ip");
        assert!(crate::discovery::is_private_scope(ip));
        println!(
            "{:?}",
            ssh::read_banner(SocketAddr::new(ip, 22), Duration::from_secs(2))
                .and_then(|l| ssh::parse_banner(&l, 0))
        );
        println!(
            "{:?}",
            smb::probe(SocketAddr::new(ip, 445), Duration::from_secs(2), true, 0)
        );
        println!(
            "{:?}",
            rdp::probe(SocketAddr::new(ip, 3389), Duration::from_secs(2), true, 0)
        );
    }
}
