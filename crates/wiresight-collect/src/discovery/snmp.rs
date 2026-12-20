//! SNMP read (version 2c, UDP 161): a device's own description, name,
//! uptime, contact and location, and optionally a printer's model.
//!
//! SNMP v2c "logs in" with a community string, which works like a shared
//! password. So this is off unless the user turns it on, and then only the
//! community strings the user typed are sent; none are guessed. Only GET
//! requests are sent: nothing on the device is changed.
//!
//! The BER encoding is written by hand. Decoding treats every byte as
//! hostile: lengths are checked against what is left, long and indefinite
//! forms are refused, and counts, depths and string sizes are bounded.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::protocols::{clean_text, der};

/// Largest reply read.
const MAX_REPLY: usize = 4096;
/// Variable bindings read at most.
const MAX_BINDINGS: usize = 32;
/// Arcs read at most in one object identifier.
const MAX_ARCS: usize = 64;
/// Longest text kept.
const MAX_TEXT: usize = 255;

pub const SYS_DESCR: &str = "1.3.6.1.2.1.1.1.0";
pub const SYS_OBJECT_ID: &str = "1.3.6.1.2.1.1.2.0";
pub const SYS_UPTIME: &str = "1.3.6.1.2.1.1.3.0";
pub const SYS_CONTACT: &str = "1.3.6.1.2.1.1.4.0";
pub const SYS_NAME: &str = "1.3.6.1.2.1.1.5.0";
pub const SYS_LOCATION: &str = "1.3.6.1.2.1.1.6.0";
/// Printer MIB: prtGeneralPrinterName.1.
pub const PRINTER_NAME: &str = "1.3.6.1.2.1.43.5.1.1.16.1";
/// Host resources: hrDeviceDescr.1.
pub const HR_DEVICE: &str = "1.3.6.1.2.1.25.3.2.1.3.1";

/// What a device said over SNMP.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SnmpInfo {
    /// Unix seconds.
    pub at: u64,
    pub descr: Option<String>,
    /// Dotted, such as "1.3.6.1.4.1.6574.1".
    pub object_id: Option<String>,
    pub name: Option<String>,
    /// Hundredths of a second since its SNMP agent started.
    pub uptime: Option<u32>,
    pub contact: Option<String>,
    pub location: Option<String>,
    pub printer: Option<String>,
    pub hr_device: Option<String>,
}

impl SnmpInfo {
    /// The maker named by the object identifier's enterprise number.
    pub fn maker(&self) -> Option<&'static str> {
        let oid = self.object_id.as_deref()?;
        let number: u32 = oid
            .strip_prefix("1.3.6.1.4.1.")?
            .split('.')
            .next()?
            .parse()
            .ok()?;
        enterprise(number)
    }

    /// "12 days 3 h", from the uptime.
    pub fn uptime_text(&self) -> Option<String> {
        self.uptime.map(uptime_text)
    }
}

/// Hundredths of a second as "3 days 4 h" or "5 h 12 min".
pub fn uptime_text(ticks: u32) -> String {
    let secs = u64::from(ticks) / 100;
    let (days, hours, mins) = (secs / 86_400, secs % 86_400 / 3600, secs % 3600 / 60);
    match (days, hours) {
        (0, 0) => format!("{mins} min"),
        (0, h) => format!("{h} h {mins} min"),
        (1, h) => format!("1 day {h} h"),
        (d, h) => format!("{d} days {h} h"),
    }
}

/// Makers by their IANA enterprise number.
pub fn enterprise(number: u32) -> Option<&'static str> {
    Some(match number {
        9 => "Cisco",
        11 => "HP",
        43 => "3Com",
        171 => "D-Link",
        253 => "Xerox",
        311 => "Microsoft",
        367 => "Ricoh",
        641 => "Lexmark",
        674 => "Dell",
        890 => "Zyxel",
        1248 => "Epson",
        1347 => "Kyocera",
        1602 => "Canon",
        1916 => "Extreme Networks",
        1991 => "Brocade",
        2011 => "Huawei",
        2021 | 8072 => "Net-SNMP (Linux or BSD)",
        2435 => "Brother",
        2636 => "Juniper",
        3375 => "F5",
        3955 => "Linksys",
        4413 => "Broadcom",
        4526 => "Netgear",
        5951 => "Citrix",
        6527 => "Nokia",
        6574 => "Synology",
        6876 => "VMware",
        8691 => "Moxa",
        8741 => "SonicWall",
        10002 => "Ubiquiti",
        11863 => "TP-Link",
        12356 => "Fortinet",
        14823 => "Aruba",
        14988 => "MikroTik",
        24681 => "QNAP",
        25461 => "Palo Alto Networks",
        25506 => "H3C",
        30065 => "Arista",
        41112 => "Ubiquiti",
        _ => return None,
    })
}

/// A decoded value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Text(String),
    Int(i64),
    Unsigned(u32),
    Ticks(u32),
    Oid(Vec<u32>),
    Ip(Ipv4Addr),
    Null,
    /// noSuchObject, noSuchInstance, endOfMibView.
    Missing,
    Other(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnmpError {
    Malformed,
    /// A reply to another request.
    WrongRequest,
    /// The agent reported an error (its error-status).
    Agent(i64),
}

/// "1.3.6.1" as arcs. Refuses anything that is not a valid identifier.
pub fn parse_oid(text: &str) -> Option<Vec<u32>> {
    let arcs: Vec<u32> = text
        .split('.')
        .map(|p| p.parse().ok())
        .collect::<Option<_>>()?;
    (arcs.len() >= 2 && arcs.len() <= MAX_ARCS && arcs[0] <= 2 && (arcs[0] == 2 || arcs[1] < 40))
        .then_some(arcs)
}

pub fn oid_text(arcs: &[u32]) -> String {
    arcs.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

fn encode_oid(arcs: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    let first = arcs.first().copied().unwrap_or(0) * 40 + arcs.get(1).copied().unwrap_or(0);
    for arc in std::iter::once(first).chain(arcs.iter().skip(2).copied()) {
        let mut groups = vec![(arc & 0x7F) as u8];
        let mut v = arc >> 7;
        while v > 0 {
            groups.push(0x80 | (v & 0x7F) as u8);
            v >>= 7;
        }
        groups.reverse();
        out.extend_from_slice(&groups);
    }
    der(0x06, &out)
}

fn decode_oid(b: &[u8]) -> Option<Vec<u32>> {
    let mut arcs: Vec<u32> = Vec::new();
    let mut value: u64 = 0;
    let mut bytes = 0;
    for &byte in b {
        value = (value << 7) | u64::from(byte & 0x7F);
        bytes += 1;
        if bytes > 5 || value > u64::from(u32::MAX) {
            return None;
        }
        if byte & 0x80 == 0 {
            if arcs.is_empty() {
                let v = value as u32;
                let (a, b) = match v {
                    0..=39 => (0, v),
                    40..=79 => (1, v - 40),
                    _ => (2, v - 80),
                };
                arcs.extend([a, b]);
            } else {
                arcs.push(value as u32);
            }
            if arcs.len() > MAX_ARCS {
                return None;
            }
            value = 0;
            bytes = 0;
        }
    }
    (bytes == 0 && !arcs.is_empty()).then_some(arcs)
}

/// One element: tag, contents, and what follows it.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    if tag & 0x1F == 0x1F {
        return None; // multi-byte tags are not used by SNMP
    }
    let first = *b.get(1)?;
    let (len, header) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7F);
        if n == 0 || n > 3 {
            return None; // indefinite, or longer than any reply read
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | usize::from(*b.get(2 + i)?);
        }
        (len, 2 + n)
    };
    let end = header.checked_add(len)?;
    Some((tag, b.get(header..end)?, &b[end..]))
}

fn expect(b: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (t, value, rest) = tlv(b)?;
    (t == tag).then_some((value, rest))
}

fn integer(b: &[u8]) -> Option<i64> {
    if b.is_empty() || b.len() > 8 {
        return None;
    }
    let mut v: i64 = if b[0] & 0x80 != 0 { -1 } else { 0 };
    for &byte in b {
        v = (v << 8) | i64::from(byte);
    }
    Some(v)
}

fn unsigned(b: &[u8]) -> Option<u32> {
    let b = match b {
        [0, rest @ ..] if !rest.is_empty() => rest,
        other => other,
    };
    if b.is_empty() || b.len() > 4 {
        return None;
    }
    Some(b.iter().fold(0u32, |v, &byte| (v << 8) | u32::from(byte)))
}

fn value(tag: u8, b: &[u8]) -> Value {
    match tag {
        0x04 => Value::Text(clean_text(&String::from_utf8_lossy(b), MAX_TEXT)),
        0x02 => integer(b).map_or(Value::Other(tag), Value::Int),
        0x06 => decode_oid(b).map_or(Value::Other(tag), Value::Oid),
        0x40 if b.len() == 4 => Value::Ip(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
        0x41 | 0x42 | 0x47 => unsigned(b).map_or(Value::Other(tag), Value::Unsigned),
        0x43 => unsigned(b).map_or(Value::Other(tag), Value::Ticks),
        0x05 => Value::Null,
        0x80..=0x82 => Value::Missing,
        _ => Value::Other(tag),
    }
}

/// A GetRequest for `oids`.
pub fn get_request(community: &str, request_id: i32, oids: &[Vec<u32>]) -> Vec<u8> {
    let bindings: Vec<u8> = oids
        .iter()
        .flat_map(|oid| der(0x30, &[encode_oid(oid), vec![0x05, 0x00]].concat()))
        .collect();
    let pdu = [
        der(0x02, &request_id.to_be_bytes()),
        der(0x02, &[0]),
        der(0x02, &[0]),
        der(0x30, &bindings),
    ]
    .concat();
    let community: Vec<u8> = community.bytes().take(64).collect();
    der(
        0x30,
        &[
            der(0x02, &[1]), // version 2c
            der(0x04, &community),
            der(0xA0, &pdu),
        ]
        .concat(),
    )
}

/// Read a GetResponse to `request_id`.
pub fn parse_response(b: &[u8], request_id: i32) -> Result<Vec<(Vec<u32>, Value)>, SnmpError> {
    use SnmpError::{Agent, Malformed, WrongRequest};
    let (message, _) = expect(b, 0x30).ok_or(Malformed)?;
    let (version, rest) = expect(message, 0x02).ok_or(Malformed)?;
    if integer(version) != Some(1) {
        return Err(Malformed);
    }
    let (_community, rest) = expect(rest, 0x04).ok_or(Malformed)?;
    let (pdu, _) = expect(rest, 0xA2).ok_or(Malformed)?;
    let (id, rest) = expect(pdu, 0x02).ok_or(Malformed)?;
    if integer(id) != Some(i64::from(request_id)) {
        return Err(WrongRequest);
    }
    let (status, rest) = expect(rest, 0x02).ok_or(Malformed)?;
    let (_index, rest) = expect(rest, 0x02).ok_or(Malformed)?;
    match integer(status) {
        Some(0) => {}
        Some(code) => return Err(Agent(code)),
        None => return Err(Malformed),
    }
    let (mut list, _) = expect(rest, 0x30).ok_or(Malformed)?;
    let mut out = Vec::new();
    while !list.is_empty() {
        if out.len() >= MAX_BINDINGS {
            break;
        }
        let (binding, next) = expect(list, 0x30).ok_or(Malformed)?;
        let (oid, rest) = expect(binding, 0x06).ok_or(Malformed)?;
        let oid = decode_oid(oid).ok_or(Malformed)?;
        let (tag, v, _) = tlv(rest).ok_or(Malformed)?;
        out.push((oid, value(tag, v)));
        list = next;
    }
    Ok(out)
}

/// Fill `info` from the bindings of a reply.
pub fn apply(info: &mut SnmpInfo, bindings: &[(Vec<u32>, Value)]) {
    for (oid, value) in bindings {
        let text = match value {
            Value::Text(t) if !t.is_empty() => Some(t.clone()),
            _ => None,
        };
        match oid_text(oid).as_str() {
            SYS_DESCR => info.descr = text,
            SYS_OBJECT_ID => {
                if let Value::Oid(arcs) = value {
                    info.object_id = Some(oid_text(arcs));
                }
            }
            SYS_UPTIME => {
                if let Value::Ticks(t) | Value::Unsigned(t) = value {
                    info.uptime = Some(*t);
                }
            }
            SYS_CONTACT => info.contact = text,
            SYS_NAME => info.name = text,
            SYS_LOCATION => info.location = text,
            PRINTER_NAME => info.printer = text,
            HR_DEVICE => info.hr_device = text,
            _ => {}
        }
    }
}

/// How to ask.
#[derive(Debug, Clone)]
pub struct Ask<'a> {
    pub communities: &'a [String],
    pub timeout: Duration,
    pub retries: u32,
    /// Also ask for the printer model and the main hardware description.
    pub extras: bool,
}

fn next_id() -> i32 {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    ((seed ^ COUNTER.fetch_add(0x9E37, Ordering::Relaxed).rotate_left(11)) & 0x7FFF_FFFF) as i32
}

/// Send one GET and wait for its reply.
fn get(
    socket: &UdpSocket,
    community: &str,
    oids: &[Vec<u32>],
    ask: &Ask,
) -> Option<Vec<(Vec<u32>, Value)>> {
    let mut buf = [0u8; MAX_REPLY];
    for _ in 0..=ask.retries.min(5) {
        let id = next_id();
        socket.send(&get_request(community, id, oids)).ok()?;
        let deadline = Instant::now() + ask.timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let _ = socket.set_read_timeout(Some(deadline - now));
            // A connected socket only receives from the device asked.
            let Ok(n) = socket.recv(&mut buf) else {
                break;
            };
            match parse_response(&buf[..n], id) {
                Ok(bindings) => return Some(bindings),
                Err(SnmpError::Agent(_)) => return None,
                Err(_) => continue,
            }
        }
    }
    None
}

/// Ask the device at `ip` (already checked to be local) with each
/// community string in turn until one answers.
pub fn query(ip: IpAddr, ask: &Ask, at: u64) -> Option<SnmpInfo> {
    let local: SocketAddr = match ip {
        IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        IpAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(local).ok()?;
    socket.connect((ip, 161)).ok()?;
    let system: Vec<Vec<u32>> = [
        SYS_DESCR,
        SYS_OBJECT_ID,
        SYS_UPTIME,
        SYS_CONTACT,
        SYS_NAME,
        SYS_LOCATION,
    ]
    .iter()
    .filter_map(|o| parse_oid(o))
    .collect();
    for community in ask.communities.iter().filter(|c| !c.is_empty()).take(8) {
        let Some(bindings) = get(&socket, community, &system, ask) else {
            continue;
        };
        let mut info = SnmpInfo {
            at,
            ..Default::default()
        };
        apply(&mut info, &bindings);
        if ask.extras {
            let extras: Vec<Vec<u32>> = [PRINTER_NAME, HR_DEVICE]
                .iter()
                .filter_map(|o| parse_oid(o))
                .collect();
            if let Some(bindings) = get(&socket, community, &extras, ask) {
                apply(&mut info, &bindings);
            }
        }
        return Some(info);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// A Synology NAS answering the system group with request id 12345;
    /// sysContact is missing.
    fn nas_reply() -> Vec<u8> {
        hex(concat!(
            "3081a502010104067075626c6963a281970202303902010002010030818a302d",
            "06082b0601020101010004214c696e7578206e617320352e31302e3535202331",
            "20534d50207838365f36340d0a301406082b0601020101020006082b06010401",
            "b32e01301006082b060102010103004304009a7ec8300c06082b060102010104",
            "008000300f06082b0601020101050004036e6173301206082b06010201010600",
            "04064f6666696365",
        ))
    }

    #[test]
    fn builds_requests() {
        let oid = parse_oid(SYS_DESCR).expect("oid");
        let req = get_request("public", 0x1234, std::slice::from_ref(&oid));
        // Our own decoder reads it back as a request (tag A0).
        let (message, _) = expect(&req, 0x30).expect("message");
        let (_, rest) = expect(message, 0x02).expect("version");
        let (community, rest) = expect(rest, 0x04).expect("community");
        assert_eq!(community, b"public");
        assert!(expect(rest, 0xA0).is_some());
        assert!(req.windows(10).any(|w| w == encode_oid(&oid).as_slice()));
        assert_eq!(
            encode_oid(&parse_oid("1.3.6.1.4.1.6574.1").expect("oid")),
            hex("06082b06010401b32e01")
        );
        assert_eq!(parse_oid("1.3.x"), None);
        assert_eq!(parse_oid("3.1"), None);
        assert_eq!(parse_oid("1"), None);
    }

    #[test]
    fn reads_a_reply() {
        let bindings = parse_response(&nas_reply(), 12345).expect("reply");
        assert_eq!(bindings.len(), 6);
        let mut info = SnmpInfo::default();
        apply(&mut info, &bindings);
        assert_eq!(
            info.descr.as_deref(),
            Some("Linux nas 5.10.55 #1 SMP x86_64")
        );
        assert_eq!(info.object_id.as_deref(), Some("1.3.6.1.4.1.6574.1"));
        assert_eq!(info.maker(), Some("Synology"));
        assert_eq!(info.uptime, Some(10_125_000));
        assert_eq!(info.uptime_text().as_deref(), Some("1 day 4 h"));
        assert_eq!(info.contact, None);
        assert_eq!(info.name.as_deref(), Some("nas"));
        assert_eq!(info.location.as_deref(), Some("Office"));
        // Another request's reply is not taken.
        assert_eq!(
            parse_response(&nas_reply(), 999),
            Err(SnmpError::WrongRequest)
        );
    }

    #[test]
    fn malformed_and_truncated_replies() {
        let good = nas_reply();
        for n in 0..good.len() {
            assert!(parse_response(&good[..n], 12345).is_err(), "cut at {n}");
        }
        // Lengths claiming more than is there.
        let mut long = good.clone();
        long[2] = 0xFF;
        assert_eq!(parse_response(&long, 12345), Err(SnmpError::Malformed));
        // Indefinite and oversized length forms.
        assert_eq!(tlv(&[0x30, 0x80, 0, 0]), None);
        assert_eq!(tlv(&[0x04, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]), None);
        assert_eq!(tlv(&[0x1F, 0x01, 0x00]), None);
        // Version 1 (not 2c), and an agent error (noSuchName).
        let mut v1 = good.clone();
        v1[5] = 0x00;
        assert_eq!(parse_response(&v1, 12345), Err(SnmpError::Malformed));
        let mut error = good.clone();
        error[23] = 0x02;
        assert_eq!(parse_response(&error, 12345), Err(SnmpError::Agent(2)));
        // An identifier arc longer than 32 bits.
        assert_eq!(
            decode_oid(&[0x2B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01]),
            None
        );
        assert_eq!(decode_oid(&[0x2B, 0x86]), None);
        // Many tiny arcs are cut off.
        assert_eq!(decode_oid(&[1u8; 100]), None);
        // Odd values do not panic.
        assert_eq!(value(0x43, &[]), Value::Other(0x43));
        assert_eq!(value(0x43, &[1, 2, 3, 4, 5]), Value::Other(0x43));
        assert_eq!(
            value(0x43, &[0, 0xFF, 0xFF, 0xFF, 0xFF]),
            Value::Ticks(u32::MAX)
        );
        assert_eq!(value(0x02, &[0xFF]), Value::Int(-1));
        assert_eq!(value(0x40, &[1, 2]), Value::Other(0x40));
        assert_eq!(
            value(0x04, b"a\x00\x1b[2Jb\xff"),
            Value::Text("a [2Jb\u{FFFD}".into())
        );
    }

    #[test]
    fn uptime_words() {
        assert_eq!(uptime_text(0), "0 min");
        assert_eq!(uptime_text(6000 * 61), "1 h 1 min");
        assert_eq!(uptime_text(100 * 86_400 * 3 + 100 * 3600 * 2), "3 days 2 h");
    }

    #[test]
    #[ignore = "asks a device on the local network; run by hand with WIRESIGHT_SNMP=<ip>"]
    fn queries_a_device() {
        let Ok(ip) = std::env::var("WIRESIGHT_SNMP") else {
            return;
        };
        let ip: IpAddr = ip.parse().expect("ip");
        assert!(crate::discovery::is_private_scope(ip));
        let communities = vec!["public".to_owned()];
        let info = query(
            ip,
            &Ask {
                communities: &communities,
                timeout: Duration::from_secs(1),
                retries: 1,
                extras: true,
            },
            0,
        );
        println!("{info:?}");
    }
}
