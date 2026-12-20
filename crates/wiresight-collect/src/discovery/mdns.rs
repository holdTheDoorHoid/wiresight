//! Multicast DNS (Bonjour, RFC 6762) and DNS service discovery (RFC 6763):
//! asks devices on the local link which services they offer and what they
//! are called.
//!
//! Queries go from an ordinary port, so devices answer this PC directly
//! ("legacy unicast") instead of to the whole network. Every reply is
//! treated as hostile: lengths are checked, name compression is followed a
//! bounded number of times, and records are capped.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::net::{IpNet, check_target};

pub const MDNS_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;

pub const TYPE_A: u16 = 1;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_ANY: u16 = 255;

/// The name that lists every service type on the link.
pub const SERVICES_NAME: &str = "_services._dns-sd._udp.local";

const MAX_NAME: usize = 255;
const MAX_JUMPS: usize = 32;
const MAX_RECORDS: usize = 256;
const MAX_TXT_STRINGS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(std::net::Ipv6Addr),
    Ptr(String),
    Srv { port: u16, target: String },
    Txt(Vec<String>),
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub data: RData,
}

/// Build a query message asking each `(name, type)` question.
pub fn build_query(id: u16, questions: &[(&str, u16)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // standard query
    out.extend_from_slice(&(questions.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for (name, qtype) in questions {
        for label in name.trim_end_matches('.').split('.') {
            let bytes = label.as_bytes();
            let len = bytes.len().min(63);
            out.push(len as u8);
            out.extend_from_slice(&bytes[..len]);
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // class IN
    }
    out
}

/// The `in-addr.arpa` name for a reverse lookup of `ip`.
pub fn reverse_name(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Truncated,
    BadName,
    NotAResponse,
}

fn u16_at(buf: &[u8], pos: usize) -> Result<u16, ParseError> {
    buf.get(pos..pos + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .ok_or(ParseError::Truncated)
}

/// Read a possibly compressed name at `pos`. Returns the name and the
/// position just after it in the original stream.
fn read_name(buf: &[u8], mut pos: usize) -> Result<(String, usize), ParseError> {
    let mut name = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *buf.get(pos).ok_or(ParseError::Truncated)? as usize;
        match len & 0xC0 {
            0x00 => {
                if len == 0 {
                    pos += 1;
                    break;
                }
                let label = buf
                    .get(pos + 1..pos + 1 + len)
                    .ok_or(ParseError::Truncated)?;
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&String::from_utf8_lossy(label));
                if name.len() > MAX_NAME {
                    return Err(ParseError::BadName);
                }
                pos += 1 + len;
            }
            0xC0 => {
                let low = *buf.get(pos + 1).ok_or(ParseError::Truncated)? as usize;
                let target = ((len & 0x3F) << 8) | low;
                if end.is_none() {
                    end = Some(pos + 2);
                }
                jumps += 1;
                // A pointer must go backwards; with the jump limit this
                // rules out loops.
                if jumps > MAX_JUMPS || target >= pos {
                    return Err(ParseError::BadName);
                }
                pos = target;
            }
            _ => return Err(ParseError::BadName),
        }
    }
    Ok((name, end.unwrap_or(pos)))
}

fn text_of(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .filter(|c| !c.is_control())
        .take(255)
        .collect()
}

/// Parse a DNS response: every answer, authority and additional record.
pub fn parse_response(buf: &[u8]) -> Result<Vec<Record>, ParseError> {
    if buf.len() < 12 {
        return Err(ParseError::Truncated);
    }
    let flags = u16_at(buf, 2)?;
    if flags & 0x8000 == 0 {
        return Err(ParseError::NotAResponse);
    }
    let questions = u16_at(buf, 4)? as usize;
    let records = u16_at(buf, 6)? as usize + u16_at(buf, 8)? as usize + u16_at(buf, 10)? as usize;
    let mut pos = 12;
    for _ in 0..questions.min(MAX_RECORDS) {
        let (_, next) = read_name(buf, pos)?;
        pos = next + 4;
    }
    let mut out = Vec::new();
    for _ in 0..records.min(MAX_RECORDS) {
        let (name, next) = read_name(buf, pos)?;
        let rtype = u16_at(buf, next)?;
        let length = u16_at(buf, next + 8)? as usize;
        let start = next + 10;
        let rdata = buf
            .get(start..start + length)
            .ok_or(ParseError::Truncated)?;
        let data = match rtype {
            TYPE_A if length == 4 => {
                RData::A(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]))
            }
            TYPE_AAAA if length == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                RData::Aaaa(octets.into())
            }
            TYPE_PTR => RData::Ptr(read_name(buf, start)?.0),
            TYPE_SRV if length >= 7 => RData::Srv {
                port: u16_at(buf, start + 4)?,
                target: read_name(buf, start + 6)?.0,
            },
            TYPE_TXT => {
                let mut strings = Vec::new();
                let mut i = 0;
                while i < rdata.len() && strings.len() < MAX_TXT_STRINGS {
                    let n = rdata[i] as usize;
                    let Some(bytes) = rdata.get(i + 1..i + 1 + n) else {
                        break;
                    };
                    if n > 0 {
                        strings.push(text_of(bytes));
                    }
                    i += 1 + n;
                }
                RData::Txt(strings)
            }
            _ => RData::Other,
        };
        out.push(Record { name, rtype, data });
        pos = start + length;
    }
    Ok(out)
}

/// What one device said about itself over mDNS.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MdnsFacts {
    /// Its `.local` host name, without the `.local`.
    pub hostname: Option<String>,
    /// Service types such as `_airplay._tcp`.
    pub services: BTreeSet<String>,
    /// Instance names, which are often friendly names such as
    /// "Living Room".
    pub instances: BTreeSet<String>,
    /// Interesting TXT values: model, manufacturer and the like.
    pub txt: BTreeMap<String, String>,
    /// TXT values kept per service type (`_airplay._tcp` and so on), so
    /// that keys meaning different things to different services stay
    /// apart. The instance name the record belongs to is kept under
    /// [`INSTANCE_KEY`].
    pub service_txt: BTreeMap<String, BTreeMap<String, String>>,
}

/// Key under which [`MdnsFacts::service_txt`] keeps the instance name of
/// the TXT record. Never a key a device can send: those are filtered
/// through [`SERVICE_TXT_KEYS`].
pub const INSTANCE_KEY: &str = "@name";

/// TXT keys kept per service. Meanings, from the public service
/// descriptions (RFC 6763 and the services' own published notes):
/// `model`, `osxvers` (`_device-info`); `am`, `model`, `features`,
/// `srcvers`, `fv`, `osvers`, `deviceid`, `vs` (AirPlay and RAOP);
/// `md`, `fn` (Google Cast; `md` is also the HomeKit model); `ty`,
/// `product`, `note`, `usb_mfg`, `usb_mdl` (IPP printers); `ci`, `id`
/// (HomeKit category and accessory id); `cpath`, `version` (Spotify
/// Connect). The rest name makers, models and firmware.
pub const SERVICE_TXT_KEYS: &[&str] = &[
    "model",
    "osxvers",
    "am",
    "features",
    "ft",
    "srcvers",
    "fv",
    "osvers",
    "ov",
    "deviceid",
    "vs",
    "md",
    "fn",
    "ty",
    "product",
    "note",
    "usb_mfg",
    "usb_mdl",
    "mfg",
    "mdl",
    "ci",
    "id",
    "cpath",
    "version",
    "manufacturer",
    "vendor",
    "firmware",
    "fw",
    "fwversion",
    "sw",
    "serial",
    "sn",
];

/// Most service types, keys per service and characters per value kept.
const MAX_TXT_SERVICES: usize = 16;
const MAX_TXT_KEYS: usize = 24;
const MAX_TXT_VALUE: usize = 100;

/// The service type and instance of a name such as
/// `Living Room._airplay._tcp.local`: `("_airplay._tcp", "Living Room")`.
pub fn split_instance(name: &str) -> Option<(String, String)> {
    let rest = name.strip_suffix(".local")?;
    for proto in ["._tcp", "._udp"] {
        if let Some(before) = rest.strip_suffix(proto) {
            let (instance, service) = before.rsplit_once('.')?;
            if !service.starts_with('_') || instance.is_empty() {
                return None;
            }
            return Some((format!("{service}{proto}"), instance.to_owned()));
        }
    }
    None
}

/// TXT keys worth keeping: they name the model or maker.
const TXT_KEYS: &[&str] = &[
    "md",
    "model",
    "fn",
    "ty",
    "usb_mfg",
    "usb_mdl",
    "product",
    "manufacturer",
    "am",
    "mdl",
    "vendor",
    "osxvers",
    "integrator",
];

/// Turn the records of one reply from `from` into facts about it.
pub fn facts_from(records: &[Record], from: IpAddr, facts: &mut MdnsFacts) {
    for record in records {
        match &record.data {
            RData::A(ip) if IpAddr::V4(*ip) == from => {
                if let Some(host) = record.name.strip_suffix(".local") {
                    facts.hostname = Some(host.to_owned());
                }
            }
            RData::Aaaa(ip) if IpAddr::V6(*ip) == from => {
                if let Some(host) = record.name.strip_suffix(".local") {
                    facts.hostname = Some(host.to_owned());
                }
            }
            RData::Ptr(target) if record.name.ends_with(".in-addr.arpa") => {
                if let Some(host) = target.strip_suffix(".local") {
                    facts.hostname = Some(host.to_owned());
                }
            }
            RData::Ptr(target) if record.name == SERVICES_NAME => {
                if let Some(kind) = target.strip_suffix(".local")
                    && facts.services.len() < 64
                {
                    facts.services.insert(kind.to_owned());
                }
            }
            RData::Ptr(instance) => {
                // `<instance>.<_service>.<_proto>.local`
                if let Some(kind) = record.name.strip_suffix(".local")
                    && facts.services.len() < 64
                {
                    facts.services.insert(kind.to_owned());
                }
                if let Some(label) = instance.strip_suffix(&format!(".{}", record.name))
                    && facts.instances.len() < 32
                {
                    facts.instances.insert(label.to_owned());
                }
            }
            RData::Srv { target, .. } => {
                if let Some(host) = target.strip_suffix(".local")
                    && facts.hostname.is_none()
                {
                    facts.hostname = Some(host.to_owned());
                }
            }
            RData::Txt(strings) => {
                if let Some((service, instance)) = split_instance(&record.name)
                    && (facts.service_txt.contains_key(&service)
                        || facts.service_txt.len() < MAX_TXT_SERVICES)
                {
                    let kept = facts.service_txt.entry(service).or_default();
                    kept.insert(
                        INSTANCE_KEY.to_owned(),
                        instance.chars().take(MAX_TXT_VALUE).collect(),
                    );
                    for item in strings {
                        let Some((key, value)) = item.split_once('=') else {
                            continue;
                        };
                        let key = key.trim().to_ascii_lowercase();
                        let value = value.trim();
                        if SERVICE_TXT_KEYS.contains(&key.as_str())
                            && !value.is_empty()
                            && (kept.contains_key(&key) || kept.len() < MAX_TXT_KEYS)
                        {
                            kept.insert(key, value.chars().take(MAX_TXT_VALUE).collect());
                        }
                    }
                }
                for item in strings {
                    if let Some((key, value)) = item.split_once('=') {
                        let key = key.to_ascii_lowercase();
                        if TXT_KEYS.contains(&key.as_str())
                            && !value.is_empty()
                            && facts.txt.len() < 16
                        {
                            facts.txt.insert(key, value.chars().take(80).collect());
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// Ask every device on the links of `locals` what it offers, and ask the
/// devices at `hosts` their names. Listens for `listen` and returns what
/// each answering address said.
pub(crate) fn browse(
    locals: &[Ipv4Addr],
    attached: &[IpNet],
    hosts: &[Ipv4Addr],
    listen: Duration,
    cancel: &AtomicBool,
) -> HashMap<IpAddr, MdnsFacts> {
    let mut out: HashMap<IpAddr, MdnsFacts> = HashMap::new();
    let mut sockets = Vec::new();
    for &local in locals {
        let Ok(socket) = UdpSocket::bind((local, 0)) else {
            continue;
        };
        let _ = wiresight_win::set_multicast_interface_v4(&socket, local);
        let _ = socket.set_multicast_ttl_v4(255);
        let _ = socket.set_read_timeout(Some(Duration::from_millis(100)));
        sockets.push(socket);
    }
    if sockets.is_empty() {
        return out;
    }
    let target = SocketAddr::from((MDNS_V4, MDNS_PORT));
    let first = build_query(0x5753, &[(SERVICES_NAME, TYPE_PTR)]);
    for socket in &sockets {
        let _ = socket.send_to(&first, target);
    }
    // Reverse lookups, a few names per packet.
    let names: Vec<String> = hosts.iter().map(|ip| reverse_name(*ip)).collect();
    for chunk in names.chunks(16) {
        let questions: Vec<(&str, u16)> = chunk.iter().map(|n| (n.as_str(), TYPE_PTR)).collect();
        let packet = build_query(0x5754, &questions);
        for socket in &sockets {
            let _ = socket.send_to(&packet, target);
        }
    }

    let mut asked: BTreeSet<String> = BTreeSet::new();
    // Instances whose TXT records (and device-info) were asked for.
    let mut described: BTreeSet<String> = BTreeSet::new();
    let deadline = Instant::now() + listen;
    let mut buf = vec![0u8; 9000];
    let mut packets = 0;
    while Instant::now() < deadline && !cancel.load(Ordering::Relaxed) && packets < 2000 {
        let mut fresh: Vec<String> = Vec::new();
        let mut details: Vec<String> = Vec::new();
        for socket in &sockets {
            let Ok((n, from)) = socket.recv_from(&mut buf) else {
                continue;
            };
            packets += 1;
            if check_target(from.ip(), attached).is_err()
                || (out.len() >= 512 && !out.contains_key(&from.ip()))
            {
                continue;
            }
            let Ok(records) = parse_response(&buf[..n]) else {
                continue;
            };
            let facts = out.entry(from.ip()).or_default();
            facts_from(&records, from.ip(), facts);
            for record in &records {
                if record.name == SERVICES_NAME
                    && let RData::Ptr(kind) = &record.data
                    && asked.len() < 64
                    && asked.insert(kind.clone())
                {
                    fresh.push(kind.clone());
                }
                // Ask each instance for its TXT record and its device-info
                // record (model), which not every device sends unasked.
                if let RData::Ptr(instance) = &record.data
                    && let Some((_, label)) = split_instance(instance)
                    && described.len() < 128
                    && described.insert(instance.clone())
                {
                    details.push(instance.clone());
                    let info = format!("{label}._device-info._tcp.local");
                    if described.insert(info.clone()) {
                        details.push(info);
                    }
                }
            }
        }
        for chunk in details.chunks(8) {
            let questions: Vec<(&str, u16)> =
                chunk.iter().map(|n| (n.as_str(), TYPE_TXT)).collect();
            let packet = build_query(0x5756, &questions);
            for socket in &sockets {
                let _ = socket.send_to(&packet, target);
            }
        }
        // Ask for the instances of each newly seen service type.
        for chunk in fresh.chunks(8) {
            let questions: Vec<(&str, u16)> =
                chunk.iter().map(|n| (n.as_str(), TYPE_PTR)).collect();
            let packet = build_query(0x5755, &questions);
            for socket in &sockets {
                let _ = socket.send_to(&packet, target);
            }
        }
    }
    out.retain(|_, f| f.hostname.is_some() || !f.services.is_empty());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A response like a printer sends: a PTR for its service with SRV, TXT
    /// and A records in the additional section, using name compression.
    fn printer_response() -> Vec<u8> {
        let mut p = vec![
            0x00, 0x00, 0x84, 0x00, // id, flags: response, authoritative
            0x00, 0x00, 0x00, 0x01, // 0 questions, 1 answer
            0x00, 0x00, 0x00, 0x03, // 0 authority, 3 additional
        ];
        // Answer: _ipp._tcp.local PTR "Office Printer._ipp._tcp.local"
        let service_at = p.len();
        p.extend_from_slice(b"\x04_ipp\x04_tcp\x05local\x00");
        p.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01, 0, 0, 0x11, 0x94]);
        let rdata = {
            let mut r = b"\x0eOffice Printer".to_vec();
            r.extend_from_slice(&[0xC0, service_at as u8]);
            r
        };
        p.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        let instance_at = p.len();
        p.extend_from_slice(&rdata);
        // SRV: instance -> port 631, target printer.local
        p.extend_from_slice(&[0xC0, instance_at as u8]);
        p.extend_from_slice(&[0x00, 0x21, 0x80, 0x01, 0, 0, 0x00, 0x78]);
        let mut srv = vec![0, 0, 0, 0, 0x02, 0x77];
        srv.extend_from_slice(b"\x07printer");
        srv.extend_from_slice(&[0xC0, (service_at + 10) as u8]); // "local"
        p.extend_from_slice(&(srv.len() as u16).to_be_bytes());
        p.extend_from_slice(&srv);
        // TXT
        p.extend_from_slice(&[0xC0, instance_at as u8]);
        p.extend_from_slice(&[0x00, 0x10, 0x80, 0x01, 0, 0, 0x11, 0x94]);
        let txt = b"\x0ety=HP LaserJet\x06rp=ipp\x00";
        p.extend_from_slice(&(txt.len() as u16).to_be_bytes());
        p.extend_from_slice(txt);
        // A: printer.local -> 192.168.1.30
        p.extend_from_slice(b"\x07printer\x05local\x00");
        p.extend_from_slice(&[0x00, 0x01, 0x80, 0x01, 0, 0, 0x00, 0x78, 0x00, 0x04]);
        p.extend_from_slice(&[192, 168, 1, 30]);
        p
    }

    #[test]
    fn builds_queries() {
        let q = build_query(7, &[(SERVICES_NAME, TYPE_PTR)]);
        assert_eq!(&q[..6], &[0, 7, 0, 0, 0, 1]);
        assert_eq!(
            &q[12..],
            b"\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01"
        );
        assert_eq!(
            reverse_name(Ipv4Addr::new(192, 168, 1, 30)),
            "30.1.168.192.in-addr.arpa"
        );
    }

    #[test]
    fn parses_service_response() {
        let packet = printer_response();
        let records = parse_response(&packet).expect("parse");
        assert_eq!(records.len(), 4);
        assert_eq!(
            records[0].data,
            RData::Ptr("Office Printer._ipp._tcp.local".into())
        );
        assert_eq!(
            records[1].data,
            RData::Srv {
                port: 631,
                target: "printer.local".into()
            }
        );
        let from: IpAddr = "192.168.1.30".parse().expect("ip");
        let mut facts = MdnsFacts::default();
        facts_from(&records, from, &mut facts);
        assert_eq!(facts.hostname.as_deref(), Some("printer"));
        assert!(facts.services.contains("_ipp._tcp"));
        assert!(facts.instances.contains("Office Printer"));
        assert_eq!(facts.txt.get("ty").map(String::as_str), Some("HP LaserJet"));
        assert!(!facts.txt.contains_key("rp"));
    }

    #[test]
    fn rejects_hostile_packets() {
        // Too short, a query, a pointer loop, a forward pointer, and every
        // truncation of a valid packet: errors, never panics.
        assert_eq!(parse_response(&[0; 5]), Err(ParseError::Truncated));
        let query = build_query(1, &[("a.local", TYPE_A)]);
        assert_eq!(parse_response(&query), Err(ParseError::NotAResponse));
        let mut looped = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        looped.extend_from_slice(&[0xC0, 12]);
        assert_eq!(parse_response(&looped), Err(ParseError::BadName));
        let mut forward = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        forward.extend_from_slice(&[0xC0, 40]);
        assert!(parse_response(&forward).is_err());
        let packet = printer_response();
        for cut in 0..packet.len() {
            let _ = parse_response(&packet[..cut]);
        }
        // Flipping bytes must not panic either.
        for i in 0..packet.len() {
            let mut bad = packet.clone();
            bad[i] ^= 0xFF;
            let _ = parse_response(&bad);
        }
    }

    /// TXT records as a Mac sends them: device-info with its model, and
    /// AirPlay with features, version and device id.
    fn mac_txt_response() -> Vec<u8> {
        let mut p = vec![0, 0, 0x84, 0, 0, 0, 0, 2, 0, 0, 0, 0];
        p.extend_from_slice(b"\x0eJane's MacBook\x0c_device-info\x04_tcp\x05local\x00");
        p.extend_from_slice(&[0x00, 0x10, 0x80, 0x01, 0, 0, 0x11, 0x94]);
        let txt = b"\x14model=MacBookPro18,3\x0aosxvers=23\x07bogus=1";
        p.extend_from_slice(&(txt.len() as u16).to_be_bytes());
        p.extend_from_slice(txt);
        p.extend_from_slice(b"\x0eJane's MacBook\x08_airplay\x04_tcp\x05local\x00");
        p.extend_from_slice(&[0x00, 0x10, 0x80, 0x01, 0, 0, 0x11, 0x94]);
        let mut txt = Vec::new();
        for item in [
            &b"features=0x5A7FFFF7,0x1E"[..],
            b"srcvers=770.8.1",
            b"deviceid=AA:BB:CC:DD:EE:FF",
            b"model=MacBookPro18,3",
            b"pk=0123456789abcdef",
        ] {
            txt.push(item.len() as u8);
            txt.extend_from_slice(item);
        }
        p.extend_from_slice(&(txt.len() as u16).to_be_bytes());
        p.extend_from_slice(&txt);
        p
    }

    #[test]
    fn keeps_txt_per_service() {
        let records = parse_response(&mac_txt_response()).expect("parse");
        let mut facts = MdnsFacts::default();
        facts_from(&records, "192.168.1.30".parse().expect("ip"), &mut facts);
        let info = facts.service_txt.get("_device-info._tcp").expect("info");
        assert_eq!(
            info.get("model").map(String::as_str),
            Some("MacBookPro18,3")
        );
        assert_eq!(info.get("osxvers").map(String::as_str), Some("23"));
        assert_eq!(
            info.get(INSTANCE_KEY).map(String::as_str),
            Some("Jane's MacBook")
        );
        assert!(!info.contains_key("bogus"));
        let airplay = facts.service_txt.get("_airplay._tcp").expect("airplay");
        assert_eq!(
            airplay.get("features").map(String::as_str),
            Some("0x5A7FFFF7,0x1E")
        );
        assert_eq!(
            airplay.get("deviceid").map(String::as_str),
            Some("AA:BB:CC:DD:EE:FF")
        );
        assert!(!airplay.contains_key("pk"), "only known keys are kept");
        assert_eq!(
            split_instance("Living Room._airplay._tcp.local"),
            Some(("_airplay._tcp".into(), "Living Room".into()))
        );
        assert_eq!(split_instance("_airplay._tcp.local"), None);
        assert_eq!(split_instance("host.local"), None);

        // Hostile: many services and keys are capped.
        let mut facts = MdnsFacts::default();
        for i in 0..100 {
            let record = Record {
                name: format!("x._s{i}._tcp.local"),
                rtype: TYPE_TXT,
                data: RData::Txt(
                    (0..100)
                        .map(|k| format!("{}={k}", SERVICE_TXT_KEYS[k % SERVICE_TXT_KEYS.len()]))
                        .collect(),
                ),
            };
            facts_from(&[record], "192.168.1.30".parse().expect("ip"), &mut facts);
        }
        assert!(facts.service_txt.len() <= MAX_TXT_SERVICES);
        assert!(facts.service_txt.values().all(|v| v.len() <= MAX_TXT_KEYS));
    }

    #[test]
    fn reverse_answers_name_the_host() {
        let mut p = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        p.extend_from_slice(b"\x0230\x011\x03168\x03192\x07in-addr\x04arpa\x00");
        p.extend_from_slice(&[0x00, 0x0C, 0x80, 0x01, 0, 0, 0, 0x78]);
        let target = b"\x0dJanes-MacBook\x05local\x00";
        p.extend_from_slice(&(target.len() as u16).to_be_bytes());
        p.extend_from_slice(target);
        let records = parse_response(&p).expect("parse");
        let mut facts = MdnsFacts::default();
        facts_from(&records, "192.168.1.30".parse().expect("ip"), &mut facts);
        assert_eq!(facts.hostname.as_deref(), Some("Janes-MacBook"));
    }
}
