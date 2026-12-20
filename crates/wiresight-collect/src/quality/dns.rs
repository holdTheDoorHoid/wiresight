//! DNS queries over UDP, with packets built and parsed here, and the
//! resolver benchmark (namebench / GRC DNS Benchmark style): how fast a
//! server answers from its cache, how fast it looks up names it has not
//! cached, how often it fails, and whether it invents answers for names
//! that do not exist.
//!
//! Every reply is treated as hostile: lengths are checked before every
//! read, compression pointers are followed a bounded number of times, and
//! a reply must match the question that was asked.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::history::ResolverResult;
use super::random_u64;
use super::stats::Latency;

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
const TYPE_OPT: u16 = 41;
const CLASS_IN: u16 = 1;
/// Longest TXT text kept from one record, in characters.
const MAX_TXT_LEN: usize = 512;
/// Most TXT records and names kept from one reply.
const MAX_TEXTS: usize = 16;
/// Largest reply read over TCP or TLS.
const MAX_STREAM_PACKET: usize = 16 * 1024;

/// How a query is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryOptions {
    /// Ask the server to look the name up for us (RD). Off for queries
    /// sent straight to a domain's own (authoritative) server.
    pub recursion: bool,
    /// Add an EDNS record offering this reply size.
    pub edns_udp: Option<u16>,
    /// Ask for DNSSEC records (the DO bit; needs `edns_udp`).
    pub dnssec_ok: bool,
}

impl Default for QueryOptions {
    fn default() -> Self {
        QueryOptions {
            recursion: true,
            edns_udp: None,
            dnssec_ok: false,
        }
    }
}

impl QueryOptions {
    /// A recursive query with EDNS and the DO bit, as a validating stub
    /// would send.
    pub fn dnssec() -> Self {
        QueryOptions {
            recursion: true,
            edns_udp: Some(1232),
            dnssec_ok: true,
        }
    }

    /// A recursive query with EDNS, so long TXT answers fit.
    pub fn edns() -> Self {
        QueryOptions {
            recursion: true,
            edns_udp: Some(1232),
            dnssec_ok: false,
        }
    }

    /// A query straight to an authoritative server.
    pub fn authoritative() -> Self {
        QueryOptions {
            recursion: false,
            edns_udp: Some(1232),
            dnssec_ok: false,
        }
    }
}

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_REFUSED: u8 = 5;

/// Largest reply read. Plain DNS over UDP is 512 bytes; servers that
/// ignore that are still read, up to this.
const MAX_PACKET: usize = 4096;
/// Most records read from one reply.
const MAX_RECORDS: usize = 64;
/// Most compression pointers followed in one name.
const MAX_JUMPS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketError {
    /// The name to ask for is not a valid host name.
    BadName,
    /// The reply ended early or a length points past its end.
    Truncated,
    /// The reply is for another query.
    WrongId,
    /// The packet is a query, not a reply, or uses an unknown opcode.
    NotAResponse,
    /// The reply answers a different question.
    WrongQuestion,
    /// A name in the reply is malformed or loops.
    MalformedName,
}

impl std::fmt::Display for PacketError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            PacketError::BadName => "not a valid host name",
            PacketError::Truncated => "reply cut short",
            PacketError::WrongId => "reply to another query",
            PacketError::NotAResponse => "not a DNS reply",
            PacketError::WrongQuestion => "reply to another question",
            PacketError::MalformedName => "malformed name in reply",
        })
    }
}

/// Encode a host name as DNS labels.
fn encode_name(name: &str, out: &mut Vec<u8>) -> Result<(), PacketError> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
        return Err(PacketError::BadName);
    }
    for label in name.split('.') {
        let valid = !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid {
            return Err(PacketError::BadName);
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

/// A standard query with recursion desired.
pub fn build_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, PacketError> {
    build_query_with(id, name, qtype, QueryOptions::default())
}

/// A standard query asked the way `options` says.
pub fn build_query_with(
    id: u16,
    name: &str,
    qtype: u16,
    options: QueryOptions,
) -> Result<Vec<u8>, PacketError> {
    let mut out = Vec::with_capacity(48 + name.len());
    out.extend_from_slice(&id.to_be_bytes());
    // Flags: standard query, recursion desired or not.
    out.push(if options.recursion { 0x01 } else { 0x00 });
    out.push(0x00);
    // One question, and the EDNS record if asked for.
    let additional: u8 = u8::from(options.edns_udp.is_some());
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, additional]);
    encode_name(name, &mut out)?;
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    if let Some(size) = options.edns_udp {
        // OPT record: root name, type, reply size as class, extended
        // RCODE and version 0, flags (DO), no options.
        out.push(0);
        out.extend_from_slice(&TYPE_OPT.to_be_bytes());
        out.extend_from_slice(&size.max(512).to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.push(if options.dnssec_ok { 0x80 } else { 0x00 });
        out.push(0);
        out.extend_from_slice(&[0, 0]);
    }
    Ok(out)
}

/// The text of a TXT record: its strings joined, anything outside
/// printable ASCII escaped, and cut at `MAX_TXT_LEN` characters.
fn txt_text(data: &[u8]) -> String {
    let mut text = String::new();
    let mut pos = 0;
    while let Some(&len) = data.get(pos) {
        let Some(chunk) = data.get(pos + 1..pos + 1 + usize::from(len)) else {
            break;
        };
        for &b in chunk {
            if text.len() >= MAX_TXT_LEN {
                return text;
            }
            if b == b' ' || (b.is_ascii_graphic() && b != b'\\') {
                text.push(char::from(b));
            } else {
                text.push_str(&format!("\\{b:03}"));
            }
        }
        pos += 1 + usize::from(len);
    }
    text
}

fn u16_at(packet: &[u8], pos: usize) -> Result<u16, PacketError> {
    let bytes = packet.get(pos..pos + 2).ok_or(PacketError::Truncated)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Read a possibly compressed name starting at `pos`. Returns the name in
/// lower case and the position just after it.
fn read_name(packet: &[u8], mut pos: usize) -> Result<(String, usize), PacketError> {
    let mut name = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *packet.get(pos).ok_or(PacketError::Truncated)?;
        match len {
            0 => {
                let after = end.unwrap_or(pos + 1);
                return Ok((name, after));
            }
            1..=63 => {
                let label = packet
                    .get(pos + 1..pos + 1 + len as usize)
                    .ok_or(PacketError::Truncated)?;
                if !name.is_empty() {
                    name.push('.');
                }
                for &b in label {
                    // Anything outside printable ASCII is escaped so a
                    // reply cannot smuggle control characters into the
                    // interface.
                    if b.is_ascii_graphic() && b != b'.' && b != b'\\' {
                        name.push(char::from(b.to_ascii_lowercase()));
                    } else {
                        name.push_str(&format!("\\{b:03}"));
                    }
                }
                if name.len() > 1024 {
                    return Err(PacketError::MalformedName);
                }
                pos += 1 + len as usize;
            }
            0xC0..=0xFF => {
                let low = *packet.get(pos + 1).ok_or(PacketError::Truncated)?;
                let target = (usize::from(len & 0x3F) << 8) | usize::from(low);
                if end.is_none() {
                    end = Some(pos + 2);
                }
                jumps += 1;
                // Pointers must point backwards, which also rules out loops
                // together with the jump limit.
                if jumps > MAX_JUMPS || target >= pos {
                    return Err(PacketError::MalformedName);
                }
                pos = target;
            }
            _ => return Err(PacketError::MalformedName),
        }
    }
}

/// A parsed reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub id: u16,
    pub rcode: u8,
    /// The answer did not fit and the server cut it short (TC flag).
    pub truncated: bool,
    /// Addresses from A and AAAA records in the answer section.
    pub addresses: Vec<IpAddr>,
    pub answer_count: u16,
    /// The server is authoritative for the name (AA flag).
    pub authoritative: bool,
    /// The resolver checked the answer's DNSSEC signatures (AD flag).
    pub authentic: bool,
    /// Text of TXT records in the answer section, escaped and cut short.
    pub texts: Vec<String>,
    /// Names from NS, CNAME and PTR records in the answer section.
    pub names: Vec<String>,
    /// The answer section holds a SOA record.
    pub has_soa: bool,
}

impl Reply {
    /// The server did its job: an answer, or a definite "no such name".
    pub fn is_good(&self) -> bool {
        matches!(self.rcode, RCODE_NOERROR | RCODE_NXDOMAIN)
    }
}

/// Parse a reply and check it answers query `id` for `name` and `qtype`.
pub fn parse_response(
    packet: &[u8],
    id: u16,
    name: &str,
    qtype: u16,
) -> Result<Reply, PacketError> {
    if packet.len() < 12 {
        return Err(PacketError::Truncated);
    }
    let got_id = u16_at(packet, 0)?;
    if got_id != id {
        return Err(PacketError::WrongId);
    }
    let flags = u16_at(packet, 2)?;
    let is_response = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0x0F;
    if !is_response || opcode != 0 {
        return Err(PacketError::NotAResponse);
    }
    let truncated = flags & 0x0200 != 0;
    let authoritative = flags & 0x0400 != 0;
    let authentic = flags & 0x0020 != 0;
    let rcode = (flags & 0x000F) as u8;
    let questions = u16_at(packet, 4)?;
    let answers = u16_at(packet, 6)?;

    let mut pos = 12;
    if questions != 1 {
        // Some servers leave the question out of error replies; accept that
        // only for errors.
        if questions == 0 && rcode != RCODE_NOERROR {
            return Ok(Reply {
                id,
                rcode,
                truncated,
                addresses: Vec::new(),
                answer_count: 0,
                authoritative,
                authentic: false,
                texts: Vec::new(),
                names: Vec::new(),
                has_soa: false,
            });
        }
        return Err(PacketError::WrongQuestion);
    }
    let (qname, after) = read_name(packet, pos)?;
    let wanted = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let qt = u16_at(packet, after)?;
    let qc = u16_at(packet, after + 2)?;
    if qname != wanted || qt != qtype || qc != CLASS_IN {
        return Err(PacketError::WrongQuestion);
    }
    pos = after + 4;

    let mut addresses = Vec::new();
    let mut texts = Vec::new();
    let mut names = Vec::new();
    let mut has_soa = false;
    for _ in 0..usize::from(answers).min(MAX_RECORDS) {
        let (_, after) = read_name(packet, pos)?;
        let rtype = u16_at(packet, after)?;
        let class = u16_at(packet, after + 2)?;
        let rdlen = usize::from(u16_at(packet, after + 8)?);
        let data_start = after + 10;
        let data = packet
            .get(data_start..data_start + rdlen)
            .ok_or(PacketError::Truncated)?;
        if class == CLASS_IN {
            match (rtype, data.len()) {
                (TYPE_A, 4) => {
                    let octets: [u8; 4] = [data[0], data[1], data[2], data[3]];
                    addresses.push(IpAddr::V4(Ipv4Addr::from(octets)));
                }
                (TYPE_AAAA, 16) => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(data);
                    addresses.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
                (TYPE_TXT, _) if texts.len() < MAX_TEXTS => texts.push(txt_text(data)),
                (TYPE_NS | TYPE_CNAME | TYPE_PTR, _) if names.len() < MAX_TEXTS => {
                    // The name may point back into the packet; a bad one is
                    // skipped rather than failing the whole reply.
                    if let Ok((target, end)) = read_name(packet, data_start)
                        && end <= data_start + rdlen
                    {
                        names.push(target);
                    }
                }
                (TYPE_SOA, _) => has_soa = true,
                _ => {}
            }
        }
        pos = data_start + rdlen;
    }
    Ok(Reply {
        id,
        rcode,
        truncated,
        addresses,
        answer_count: answers,
        authoritative,
        authentic,
        texts,
        names,
        has_soa,
    })
}

/// How one query went.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Answered {
        reply: Reply,
        ms: f64,
    },
    TimedOut,
    /// The query could not be sent or the server's port is closed, for
    /// example an IPv6 server on a PC without IPv6.
    Unreachable(String),
}

/// Send one query and wait for the matching reply. Replies from other
/// addresses, or for other queries, are ignored. Blocks for at most
/// `timeout`.
pub fn query(server: IpAddr, name: &str, qtype: u16, timeout: Duration) -> Outcome {
    query_with(
        SocketAddr::new(server, 53),
        name,
        qtype,
        QueryOptions::default(),
        timeout,
    )
}

/// Send one query over UDP to `server` asked the way `options` says, and
/// wait for the matching reply. Blocks for at most `timeout`.
pub fn query_with(
    server: SocketAddr,
    name: &str,
    qtype: u16,
    options: QueryOptions,
    timeout: Duration,
) -> Outcome {
    let id = random_u64() as u16;
    let packet = match build_query_with(id, name, qtype, options) {
        Ok(p) => p,
        Err(e) => return Outcome::Unreachable(e.to_string()),
    };
    let local: SocketAddr = match server {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = match UdpSocket::bind(local) {
        Ok(s) => s,
        Err(e) => return Outcome::Unreachable(e.to_string()),
    };
    // A connected socket only receives from the server.
    if let Err(e) = socket.connect(server) {
        return Outcome::Unreachable(e.to_string());
    }
    let started = Instant::now();
    if let Err(e) = socket.send(&packet) {
        return Outcome::Unreachable(e.to_string());
    }
    let mut buffer = [0u8; MAX_PACKET];
    loop {
        let left = timeout.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Outcome::TimedOut;
        }
        if socket.set_read_timeout(Some(left)).is_err() {
            return Outcome::TimedOut;
        }
        match socket.recv(&mut buffer) {
            Ok(n) => {
                let ms = started.elapsed().as_secs_f64() * 1000.0;
                match parse_response(&buffer[..n], id, name, qtype) {
                    Ok(reply) => return Outcome::Answered { reply, ms },
                    // Not ours (late or forged); keep waiting.
                    Err(_) => continue,
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Outcome::TimedOut;
            }
            // Windows reports an ICMP "port unreachable" as a reset.
            Err(e) => return Outcome::Unreachable(e.to_string()),
        }
    }
}

/// Send one length-prefixed DNS message over a stream (TCP or TLS) and
/// read the one reply, at most `MAX_STREAM_PACKET` bytes.
pub(crate) fn stream_exchange(
    stream: &mut (impl Read + Write),
    packet: &[u8],
) -> std::io::Result<Vec<u8>> {
    let len = u16::try_from(packet.len())
        .map_err(|_| std::io::Error::other("query too long"))?
        .to_be_bytes();
    let mut framed = Vec::with_capacity(packet.len() + 2);
    framed.extend_from_slice(&len);
    framed.extend_from_slice(packet);
    stream.write_all(&framed)?;
    stream.flush()?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len)?;
    let len = usize::from(u16::from_be_bytes(len));
    if len > MAX_STREAM_PACKET {
        return Err(std::io::Error::other("reply too long"));
    }
    let mut reply = vec![0u8; len];
    stream.read_exact(&mut reply)?;
    Ok(reply)
}

/// Whether an I/O error means "gave up waiting".
pub(crate) fn is_timeout(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

/// Send one query over TCP. Blocks for at most about `timeout`.
pub fn query_tcp(
    server: SocketAddr,
    name: &str,
    qtype: u16,
    options: QueryOptions,
    timeout: Duration,
) -> Outcome {
    let id = random_u64() as u16;
    let packet = match build_query_with(id, name, qtype, options) {
        Ok(p) => p,
        Err(e) => return Outcome::Unreachable(e.to_string()),
    };
    let started = Instant::now();
    let mut stream = match TcpStream::connect_timeout(&server, timeout) {
        Ok(s) => s,
        Err(e) if is_timeout(&e) => return Outcome::TimedOut,
        Err(e) => return Outcome::Unreachable(e.to_string()),
    };
    let left = timeout
        .saturating_sub(started.elapsed())
        .max(Duration::from_millis(50));
    let _ = stream.set_read_timeout(Some(left));
    let _ = stream.set_write_timeout(Some(left));
    match stream_exchange(&mut stream, &packet) {
        Ok(reply) => match parse_response(&reply, id, name, qtype) {
            Ok(reply) => Outcome::Answered {
                reply,
                ms: started.elapsed().as_secs_f64() * 1000.0,
            },
            Err(e) => Outcome::Unreachable(e.to_string()),
        },
        Err(e) if is_timeout(&e) => Outcome::TimedOut,
        Err(e) => Outcome::Unreachable(e.to_string()),
    }
}

impl Outcome {
    /// The reply, if one came.
    pub fn reply(&self) -> Option<&Reply> {
        match self {
            Outcome::Answered { reply, .. } => Some(reply),
            _ => None,
        }
    }

    /// Time to the reply, if one came.
    pub fn ms(&self) -> Option<f64> {
        match self {
            Outcome::Answered { ms, .. } => Some(*ms),
            _ => None,
        }
    }
}

/// A label nobody has asked for before: 12 random letters and digits.
pub fn random_label() -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut value = random_u64();
    let mut label = String::from("ws");
    for _ in 0..12 {
        label.push(char::from(CHARS[(value % CHARS.len() as u64) as usize]));
        value /= CHARS.len() as u64;
        if value == 0 {
            value = random_u64();
        }
    }
    label
}

/// What the benchmark asks.
#[derive(Debug, Clone)]
pub struct BenchParams {
    pub names: Vec<String>,
    pub uncached_domain: String,
    pub uncached_queries: u32,
    pub timeout: Duration,
}

/// Running tally of one server's answers.
#[derive(Debug, Default)]
struct Tally {
    sent: u16,
    answered: u16,
    errors: u16,
    timeouts: u16,
    unreachable: Option<String>,
}

impl Tally {
    /// Record an outcome. For a good reply, returns the time taken and
    /// whether it carried addresses.
    fn add(&mut self, outcome: &Outcome) -> Option<(f64, bool)> {
        self.sent = self.sent.saturating_add(1);
        match outcome {
            Outcome::Answered { reply, ms } if reply.is_good() => {
                self.answered = self.answered.saturating_add(1);
                Some((*ms, !reply.addresses.is_empty()))
            }
            Outcome::Answered { .. } => {
                self.errors = self.errors.saturating_add(1);
                None
            }
            Outcome::TimedOut => {
                self.timeouts = self.timeouts.saturating_add(1);
                None
            }
            Outcome::Unreachable(e) => {
                self.unreachable.get_or_insert_with(|| e.clone());
                None
            }
        }
    }
}

/// Benchmark one server. Queries go one at a time with a short pause, so
/// the test measures the server rather than this PC's connection.
pub fn benchmark(
    name: &str,
    server: IpAddr,
    system: bool,
    params: &BenchParams,
    cancel: &AtomicBool,
) -> ResolverResult {
    let pause = Duration::from_millis(25);
    let mut tally = Tally::default();
    let mut cached = Vec::new();
    let mut cached_sent = 0;
    let mut uncached = Vec::new();
    let mut uncached_sent = 0;
    let mut hijack = false;
    let wanted = |names: &[String]| -> Vec<String> {
        names
            .iter()
            .map(|n| n.trim().to_owned())
            .filter(|n| build_query(0, n, TYPE_A).is_ok())
            .collect()
    };
    let names = wanted(&params.names);
    let qtype = TYPE_A;

    'run: {
        // First pass fills the server's cache (and is not timed); the
        // second pass is answered from it.
        for pass in 0..2 {
            for n in &names {
                if cancel.load(Ordering::Relaxed) {
                    break 'run;
                }
                let outcome = query(server, n, qtype, params.timeout);
                let good = tally.add(&outcome);
                if tally.unreachable.is_some() && tally.answered == 0 {
                    break 'run;
                }
                if pass == 1 {
                    cached_sent += 1;
                    if let Some((ms, _)) = good {
                        cached.push(ms);
                    }
                }
                std::thread::sleep(pause);
            }
        }
        let domain = params.uncached_domain.trim().trim_matches('.');
        for _ in 0..params.uncached_queries {
            if cancel.load(Ordering::Relaxed) {
                break 'run;
            }
            let made_up = format!("{}.{domain}", random_label());
            let outcome = query(server, &made_up, qtype, params.timeout);
            uncached_sent += 1;
            if let Some((ms, has_addresses)) = tally.add(&outcome) {
                uncached.push(ms);
                hijack |= has_addresses;
            }
            std::thread::sleep(pause);
        }
        // A made-up name in a real top-level domain: an honest server
        // says "no such name"; one that returns an address is redirecting
        // mistyped names, usually to an advertising page.
        if !cancel.load(Ordering::Relaxed) {
            let made_up = format!("{}{}.com", random_label(), random_label());
            let outcome = query(server, &made_up, qtype, params.timeout);
            if let Some((_, true)) = tally.add(&outcome) {
                hijack = true;
            }
        }
    }

    ResolverResult {
        name: name.to_owned(),
        address: server.to_string(),
        system,
        cached: Latency::from_samples(cached_sent, &cached),
        uncached: Latency::from_samples(uncached_sent, &uncached),
        sent: tally.sent,
        answered: tally.answered,
        errors: tally.errors,
        timeouts: tally.timeouts,
        hijack,
        unreachable: tally.unreachable.is_some() && tally.answered == 0,
    }
}

/// Ask the first server that answers for `name`; returns the time taken.
/// Used by the ping test to tell a DNS failure from a connection failure.
pub fn quick_check(servers: &[IpAddr], name: &str, timeout: Duration) -> Option<f64> {
    servers
        .iter()
        .take(3)
        .find_map(|&server| match query(server, name, TYPE_A, timeout) {
            Outcome::Answered { reply, ms } if reply.rcode == RCODE_NOERROR => Some(ms),
            _ => None,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reply for example.com A from a real resolver, with a compressed
    /// answer name and two addresses.
    fn example_reply(id: u16) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&[0x81, 0x80]); // response, RD, RA, NOERROR
        p.extend_from_slice(&[0, 1, 0, 2, 0, 0, 0, 0]);
        p.extend_from_slice(b"\x07example\x03com\x00");
        p.extend_from_slice(&[0, 1, 0, 1]);
        for last in [34u8, 35] {
            p.extend_from_slice(&[0xC0, 12]); // pointer to the question name
            p.extend_from_slice(&[0, 1, 0, 1]); // A, IN
            p.extend_from_slice(&[0, 0, 0x0E, 0x10]); // TTL 3600
            p.extend_from_slice(&[0, 4, 93, 184, 216, last]);
        }
        p
    }

    #[test]
    fn builds_queries() {
        let q = build_query(0xBEEF, "Example.com.", TYPE_AAAA).expect("query");
        assert_eq!(
            q,
            b"\xBE\xEF\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07Example\x03com\x00\x00\x1C\x00\x01"
        );
        assert_eq!(build_query(1, "", TYPE_A), Err(PacketError::BadName));
        assert_eq!(build_query(1, "a..b", TYPE_A), Err(PacketError::BadName));
        assert_eq!(
            build_query(1, &format!("{}.com", "a".repeat(64)), TYPE_A),
            Err(PacketError::BadName)
        );
        assert_eq!(
            build_query(1, "bad name.com", TYPE_A),
            Err(PacketError::BadName)
        );
    }

    #[test]
    fn parses_answers_with_compression() {
        let reply = parse_response(&example_reply(7), 7, "EXAMPLE.com", TYPE_A).expect("reply");
        assert_eq!(reply.rcode, RCODE_NOERROR);
        assert_eq!(
            reply.addresses,
            vec![
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35))
            ]
        );
        assert!(reply.is_good());
    }

    #[test]
    fn rejects_mismatches_and_garbage() {
        let good = example_reply(7);
        assert_eq!(
            parse_response(&good, 8, "example.com", TYPE_A),
            Err(PacketError::WrongId)
        );
        assert_eq!(
            parse_response(&good, 7, "example.org", TYPE_A),
            Err(PacketError::WrongQuestion)
        );
        assert_eq!(
            parse_response(&good, 7, "example.com", TYPE_AAAA),
            Err(PacketError::WrongQuestion)
        );
        // Every truncation fails cleanly.
        for len in 0..good.len() {
            assert!(parse_response(&good[..len], 7, "example.com", TYPE_A).is_err());
        }
        // A query is not a reply.
        let query = build_query(7, "example.com", TYPE_A).expect("query");
        assert_eq!(
            parse_response(&query, 7, "example.com", TYPE_A),
            Err(PacketError::NotAResponse)
        );
        // A pointer loop.
        let mut looped = good.clone();
        looped[29] = 0xC0;
        looped[30] = 29;
        assert!(parse_response(&looped, 7, "example.com", TYPE_A).is_err());
        // Random bytes never panic.
        let mut seed = 12345u64;
        for _ in 0..2000 {
            let mut p = good.clone();
            for _ in 0..4 {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let i = (seed >> 33) as usize % p.len();
                p[i] = (seed >> 13) as u8;
            }
            let _ = parse_response(&p, 7, "example.com", TYPE_A);
        }
    }

    #[test]
    fn reads_nxdomain_and_escapes_names() {
        let mut p = Vec::new();
        p.extend_from_slice(&[0, 9, 0x81, 0x83, 0, 1, 0, 0, 0, 1, 0, 0]);
        p.extend_from_slice(b"\x04ws01\x07example\x03com\x00\x00\x01\x00\x01");
        let reply = parse_response(&p, 9, "ws01.example.com", TYPE_A).expect("reply");
        assert_eq!(reply.rcode, RCODE_NXDOMAIN);
        assert!(reply.addresses.is_empty());
        assert!(reply.is_good());

        let (name, end) = read_name(b"\x03a\x01b\x00", 0).expect("name");
        assert_eq!((name.as_str(), end), ("a\\001b", 5));
        // Errors without a question are accepted.
        let bare = [0, 9, 0x81, 0x82, 0, 0, 0, 0, 0, 0, 0, 0];
        let reply = parse_response(&bare, 9, "x.com", TYPE_A).expect("reply");
        assert_eq!(reply.rcode, RCODE_SERVFAIL);
        assert!(!reply.is_good());
    }

    #[test]
    fn builds_edns_and_non_recursive_queries() {
        let q = build_query_with(1, "a.b", TYPE_TXT, QueryOptions::dnssec()).expect("query");
        assert_eq!(q[2], 0x01);
        assert_eq!(&q[10..12], &[0, 1]);
        // OPT: root, type 41, size 1232, DO set.
        assert_eq!(
            &q[q.len() - 11..],
            &[0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0]
        );
        let q = build_query_with(1, "a.b", TYPE_SOA, QueryOptions::authoritative()).expect("q");
        assert_eq!(q[2], 0x00);
        assert_eq!(q[q.len() - 4], 0x00);
    }

    /// A TXT reply with two records, the AD flag, and an NS record whose
    /// target is compressed.
    fn txt_reply(id: u16) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&[0x81, 0xA0]); // response, RD, RA, AD
        p.extend_from_slice(&[0, 1, 0, 3, 0, 0, 0, 0]);
        p.extend_from_slice(b"\x01x\x04test\x00");
        p.extend_from_slice(&[0, 16, 0, 1]);
        let txt = |p: &mut Vec<u8>, strings: &[&[u8]]| {
            let data: Vec<u8> = strings
                .iter()
                .flat_map(|s| std::iter::once(s.len() as u8).chain(s.iter().copied()))
                .collect();
            p.extend_from_slice(&[0xC0, 12, 0, 16, 0, 1, 0, 0, 0, 60]);
            p.extend_from_slice(&(data.len() as u16).to_be_bytes());
            p.extend_from_slice(&data);
        };
        txt(&mut p, &[b"FROM: 1.2.3.4#53 (UDP)", b" - Org"]);
        txt(&mut p, &[b"ID: 7\x01"]);
        // NS record pointing at "test" inside the question name.
        p.extend_from_slice(&[0xC0, 12, 0, 2, 0, 1, 0, 0, 0, 60, 0, 5]);
        p.extend_from_slice(b"\x02ns\xC0\x0E");
        p
    }

    #[test]
    fn parses_txt_ns_and_flags() {
        let reply = parse_response(&txt_reply(3), 3, "x.test", TYPE_TXT).expect("reply");
        assert!(reply.authentic);
        assert!(!reply.authoritative);
        assert_eq!(
            reply.texts,
            vec![
                "FROM: 1.2.3.4#53 (UDP) - Org".to_owned(),
                "ID: 7\\001".into()
            ]
        );
        assert_eq!(reply.names, vec!["ns.test".to_owned()]);
        let good = txt_reply(3);
        for len in 0..good.len() {
            let _ = parse_response(&good[..len], 3, "x.test", TYPE_TXT);
        }
        let mut seed = 99u64;
        for _ in 0..2000 {
            let mut p = good.clone();
            for _ in 0..4 {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let i = (seed >> 33) as usize % p.len();
                p[i] = (seed >> 13) as u8;
            }
            if let Ok(r) = parse_response(&p, 3, "x.test", TYPE_TXT) {
                assert!(r.texts.iter().all(|t| t.len() <= MAX_TXT_LEN + 4));
            }
        }
        // Over-long text is cut.
        let long = [&[255u8][..], &[b'a'; 255]].concat().repeat(4);
        assert!(txt_text(&long).len() <= MAX_TXT_LEN);
        assert_eq!(txt_text(&[5, b'a']), "");
    }

    #[test]
    fn stream_framing_round_trips() {
        struct Pipe {
            input: std::io::Cursor<Vec<u8>>,
            output: Vec<u8>,
        }
        impl Read for Pipe {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.input.read(buf)
            }
        }
        impl Write for Pipe {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.output.write(buf)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let reply = example_reply(5);
        let mut framed = (reply.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&reply);
        let mut pipe = Pipe {
            input: std::io::Cursor::new(framed),
            output: Vec::new(),
        };
        let got = stream_exchange(&mut pipe, b"abc").expect("exchange");
        assert_eq!(got, reply);
        assert_eq!(pipe.output, b"\x00\x03abc");
        // A length past the limit is refused before reading it.
        let mut pipe = Pipe {
            input: std::io::Cursor::new(vec![0xFF, 0xFF]),
            output: Vec::new(),
        };
        assert!(stream_exchange(&mut pipe, b"abc").is_err());
    }

    #[test]
    fn random_labels_are_valid_and_differ() {
        let a = random_label();
        let b = random_label();
        assert_ne!(a, b);
        assert_eq!(a.len(), 14);
        assert!(build_query(1, &format!("{a}.example.com"), TYPE_A).is_ok());
    }

    #[test]
    fn closed_port_or_silence_is_not_an_answer() {
        // Nothing listens on port 53 on the loopback address here.
        let outcome = query(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "example.com",
            TYPE_A,
            Duration::from_millis(300),
        );
        assert!(
            matches!(outcome, Outcome::TimedOut | Outcome::Unreachable(_)),
            "{outcome:?}"
        );
    }

    /// Sends two real queries to Cloudflare. Run by hand:
    /// `cargo test -p wiresight-collect -- --ignored public_resolver`.
    #[test]
    #[ignore]
    fn public_resolver_answers() {
        let server = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let outcome = query(server, "example.com", TYPE_A, Duration::from_secs(2));
        assert!(
            matches!(&outcome, Outcome::Answered { reply, .. } if !reply.addresses.is_empty()),
            "{outcome:?}"
        );
        // A made-up name: "no such name", or (from zones that answer
        // that way, as example.com's provider does) an empty answer.
        let made_up = format!("{}.example.com", random_label());
        let outcome = query(server, &made_up, TYPE_A, Duration::from_secs(2));
        assert!(
            matches!(&outcome, Outcome::Answered { reply, .. }
                if reply.is_good() && reply.addresses.is_empty()),
            "{outcome:?}"
        );
    }
}
