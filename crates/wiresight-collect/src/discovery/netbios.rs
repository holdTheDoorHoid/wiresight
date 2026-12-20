//! NetBIOS node status (RFC 1002): Windows PCs, Samba servers and many
//! NAS boxes answer with their computer name, workgroup and hardware
//! address.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::net::Mac;
use super::pool::Pacer;

pub const NETBIOS_PORT: u16 = 137;

const TYPE_NBSTAT: u16 = 0x21;

/// A node status request for the wildcard name `*`.
pub fn build_query(id: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(50);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    out.push(0x20);
    let mut name = [0u8; 16];
    name[0] = b'*';
    for byte in name {
        out.push(b'A' + (byte >> 4));
        out.push(b'A' + (byte & 0x0F));
    }
    out.push(0x00);
    out.extend_from_slice(&TYPE_NBSTAT.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

/// One name a node registered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NbName {
    pub name: String,
    pub suffix: u8,
    pub group: bool,
}

impl NbName {
    /// What the name says the node does, in plain words. Written from the
    /// public list of NetBIOS suffixes in Microsoft's documentation of
    /// NetBIOS names; only the common ones.
    pub fn role(&self) -> &'static str {
        match (self.suffix, self.group) {
            (0x00, false) => "Computer name",
            (0x00, true) => "Workgroup or domain",
            (0x03, _) => "Messenger service",
            (0x06, _) => "Remote access server",
            (0x1B, _) => "Domain master browser",
            (0x1C, true) => "Domain controller",
            (0x1D, _) => "Master browser",
            (0x1E, true) => "Takes part in browser elections",
            (0x1F, _) => "NetDDE service",
            (0x20, _) => "File and printer sharing",
            (0x21, _) => "Remote access client",
            // `__MSBROWSE__<01>`, registered by the master browser.
            (0x01, _) => "Master browser",
            (0x22, _) | (0x23, _) | (0x24, _) => "Microsoft Exchange",
            (0x30, _) | (0x31, _) => "Modem sharing",
            (0x43, _) | (0x44, _) | (0x45, _) => "Systems Management Server",
            (0x6A, _) | (0x87, _) => "Microsoft Exchange",
            (0xBE, _) | (0xBF, _) => "Network monitor",
            _ => "Other service",
        }
    }

    /// The suffix as the usual `<20>` notation.
    pub fn suffix_text(&self) -> String {
        format!("<{:02X}>", self.suffix)
    }
}

/// A node status answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeStatus {
    pub names: Vec<NbName>,
    pub mac: Option<Mac>,
}

impl NodeStatus {
    /// The computer name.
    pub fn computer_name(&self) -> Option<&str> {
        self.names
            .iter()
            .find(|n| !n.group && n.suffix == 0x00)
            .or_else(|| self.names.iter().find(|n| !n.group && n.suffix == 0x20))
            .map(|n| n.name.as_str())
    }

    /// The workgroup or domain.
    pub fn workgroup(&self) -> Option<&str> {
        self.names
            .iter()
            .find(|n| n.group && n.suffix == 0x00)
            .map(|n| n.name.as_str())
    }

    /// Offers Windows file sharing (the server service registers 0x20).
    pub fn file_server(&self) -> bool {
        self.names.iter().any(|n| !n.group && n.suffix == 0x20)
    }

    /// Is a domain controller (registers the domain's 0x1C group name).
    pub fn domain_controller(&self) -> bool {
        self.names.iter().any(|n| n.group && n.suffix == 0x1C)
    }
}

/// Skip a (possibly compressed) name, returning the position after it.
fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    for _ in 0..64 {
        let len = *buf.get(pos)? as usize;
        if len & 0xC0 == 0xC0 {
            return Some(pos + 2);
        }
        if len == 0 {
            return Some(pos + 1);
        }
        pos += 1 + len;
    }
    None
}

/// Parse a node status answer.
pub fn parse_response(buf: &[u8]) -> Option<NodeStatus> {
    if buf.len() < 12 || buf[2] & 0x80 == 0 {
        return None;
    }
    let answers = u16::from_be_bytes([buf[6], buf[7]]);
    if answers == 0 {
        return None;
    }
    let mut pos = 12;
    let questions = u16::from_be_bytes([buf[4], buf[5]]);
    for _ in 0..questions.min(4) {
        pos = skip_name(buf, pos)? + 4;
    }
    pos = skip_name(buf, pos)?;
    let rtype = u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]);
    if rtype != TYPE_NBSTAT {
        return None;
    }
    let length = u16::from_be_bytes([*buf.get(pos + 8)?, *buf.get(pos + 9)?]) as usize;
    let data = buf.get(pos + 10..(pos + 10 + length).min(buf.len()))?;
    let count = *data.first()? as usize;
    let mut status = NodeStatus::default();
    for i in 0..count.min(64) {
        let Some(entry) = data.get(1 + i * 18..1 + i * 18 + 18) else {
            break;
        };
        let name: String = String::from_utf8_lossy(&entry[..15])
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .to_owned();
        if name.is_empty() {
            continue;
        }
        status.names.push(NbName {
            name,
            suffix: entry[15],
            group: entry[16] & 0x80 != 0,
        });
    }
    let stats = 1 + count * 18;
    if let Some(bytes) = data.get(stats..stats + 6) {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(bytes);
        let mac = Mac(mac);
        if mac.is_unicast() {
            status.mac = Some(mac);
        }
    }
    (!status.names.is_empty()).then_some(status)
}

/// Ask each of `hosts` for its NetBIOS names, paced by `pacer`, then wait
/// up to `listen` for the last answers.
pub(crate) fn query(
    hosts: &[Ipv4Addr],
    pacer: &Pacer,
    listen: Duration,
    cancel: &AtomicBool,
) -> HashMap<Ipv4Addr, NodeStatus> {
    let mut out = HashMap::new();
    let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
        return out;
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(20)));
    let wanted: HashSet<Ipv4Addr> = hosts.iter().copied().collect();
    let mut buf = [0u8; 1500];
    let mut receive = |out: &mut HashMap<Ipv4Addr, NodeStatus>| {
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            if let IpAddr::V4(ip) = from.ip()
                && wanted.contains(&ip)
                && let Some(status) = parse_response(&buf[..n])
            {
                out.insert(ip, status);
            }
        }
    };
    for (i, &host) in hosts.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return out;
        }
        pacer.wait(cancel);
        let _ = socket.send_to(
            &build_query(0x4E00 | (i as u16 & 0xFF)),
            SocketAddr::from((host, NETBIOS_PORT)),
        );
        receive(&mut out);
    }
    // UDP may drop a question or its answer: ask the silent ones once more
    // after a short wait.
    let pause = Instant::now() + (listen / 3).min(Duration::from_millis(500));
    while Instant::now() < pause && !cancel.load(Ordering::Relaxed) && out.len() < hosts.len() {
        receive(&mut out);
    }
    for (i, &host) in hosts.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return out;
        }
        if out.contains_key(&host) {
            continue;
        }
        pacer.wait(cancel);
        let _ = socket.send_to(
            &build_query(0x4F00 | (i as u16 & 0xFF)),
            SocketAddr::from((host, NETBIOS_PORT)),
        );
        receive(&mut out);
    }
    let deadline = Instant::now() + listen;
    while Instant::now() < deadline && !cancel.load(Ordering::Relaxed) && out.len() < hosts.len() {
        receive(&mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer() -> Vec<u8> {
        let mut p = vec![0x4E, 0x01, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        p.push(0x20);
        p.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        p.push(0);
        p.extend_from_slice(&[0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0]);
        let mut data = vec![3u8];
        let mut name = |text: &str, suffix: u8, flags: u16| {
            let mut field = [b' '; 15];
            field[..text.len()].copy_from_slice(text.as_bytes());
            data.extend_from_slice(&field);
            data.push(suffix);
            data.extend_from_slice(&flags.to_be_bytes());
        };
        name("DESKTOP-42", 0x00, 0x0400);
        name("WORKGROUP", 0x00, 0x8400);
        name("DESKTOP-42", 0x20, 0x0400);
        data.extend_from_slice(&[0x00, 0x1B, 0x21, 0xAA, 0xBB, 0xCC]);
        data.extend_from_slice(&[0u8; 40]);
        p.extend_from_slice(&(data.len() as u16).to_be_bytes());
        p.extend_from_slice(&data);
        p
    }

    #[test]
    fn builds_query() {
        let q = build_query(0x1234);
        assert_eq!(q.len(), 50);
        assert_eq!(&q[..2], &[0x12, 0x34]);
        assert_eq!(&q[12..15], b"\x20CK");
        assert!(q[15..45].iter().all(|&b| b == b'A'));
        assert_eq!(&q[46..], &[0x00, 0x21, 0x00, 0x01]);
    }

    #[test]
    fn parses_answer() {
        let status = parse_response(&answer()).expect("status");
        assert_eq!(status.computer_name(), Some("DESKTOP-42"));
        assert_eq!(status.workgroup(), Some("WORKGROUP"));
        assert!(status.file_server());
        assert!(!status.domain_controller());
        let roles: Vec<(String, &str)> = status
            .names
            .iter()
            .map(|n| (format!("{} {}", n.name, n.suffix_text()), n.role()))
            .collect();
        assert_eq!(
            roles,
            [
                ("DESKTOP-42 <00>".to_owned(), "Computer name"),
                ("WORKGROUP <00>".to_owned(), "Workgroup or domain"),
                ("DESKTOP-42 <20>".to_owned(), "File and printer sharing"),
            ]
        );
        assert_eq!(
            NbName {
                name: "CORP".into(),
                suffix: 0x1C,
                group: true
            }
            .role(),
            "Domain controller"
        );
        assert_eq!(
            status.mac.map(|m| m.to_string()).as_deref(),
            Some("00:1b:21:aa:bb:cc")
        );
    }

    #[test]
    fn survives_hostile_answers() {
        let good = answer();
        for cut in 0..good.len() {
            let _ = parse_response(&good[..cut]);
        }
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] = bad[i].wrapping_add(0x55);
            let _ = parse_response(&bad);
        }
        // The query itself is not an answer.
        assert!(parse_response(&build_query(1)).is_none());
        // A count larger than the data: names that fit are kept.
        let mut big = good.clone();
        let count_at = 12 + 34 + 10;
        big[count_at] = 200;
        let status = parse_response(&big).expect("partial");
        assert!(status.names.len() >= 3);
    }
}
