//! DNS check: what your DNS servers really do, measured with the public
//! test server of dnscheck.tools (a free service by addr.tools; only the
//! service is used, none of its code) and with checks of our own.
//!
//! dnscheck.tools runs an authoritative server for names such as
//! `5d9d4f-badsig.test-alg13.dnscheck.tools`. The label left of the zone
//! holds a random cache-busting id and options (`badsig`, `truncate`…);
//! a TXT query is answered with what the server saw of the resolver that
//! asked it: its address and port, transport, EDNS, client subnet and
//! whether it came over TLS. The zone picks the signing algorithm, or
//! nameservers reachable only over IPv4 or IPv6.
//!
//! Everything in a reply is hostile: the packet parser bounds every
//! length, and the TXT text parsed here is already escaped and cut short.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::catalog;
use super::dns::{
    self, Outcome, QueryOptions, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_SERVFAIL, TYPE_A, TYPE_AAAA,
    TYPE_TXT,
};
use super::encrypted::{self, Encrypted};
use super::tools::{Progress, par_map};

pub const SERVICE: &str = "dnscheck.tools";
const FILE: &str = "dns-check.json";
const MAX_FILE: u64 = 2 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_millis(2500);
/// Random-name TXT lookups per server to find its egress addresses.
const DISCOVERY: usize = 12;
/// Most servers checked, and most egress addresses kept.
const MAX_SERVERS: usize = 8;
const MAX_EGRESS: usize = 48;

/// The signing algorithms dnscheck.tools offers, by DNSSEC number.
pub const ALGORITHMS: [(u8, &str); 4] = [
    (13, "ECDSA P-256"),
    (14, "ECDSA P-384"),
    (15, "Ed25519"),
    (18, "ML-DSA-44"),
];

/// A label nobody has asked for: 8 hex digits.
fn cache_id() -> String {
    format!("{:08x}", super::random_u64() as u32)
}

/// A dnscheck.tools test name with a fresh id and these options, under
/// `zone` (such as "test" or "test-alg13").
pub fn test_name(options: &[&str], zone: &str) -> String {
    let mut label = cache_id();
    for o in options {
        label.push('-');
        label.push_str(o);
    }
    format!("{label}.{zone}.{SERVICE}")
}

// ---------------------------------------------------------------------------
// What dnscheck.tools says

/// The resolver as the test server saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub ip: IpAddr,
    pub port: u16,
    /// "UDP", "TCP", …
    pub proto: String,
    pub org: String,
    pub geo: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edns {
    pub version: u8,
    pub dnssec_ok: bool,
    pub udp: u16,
}

/// A parsed TXT answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TxtReport {
    pub from: Option<Seen>,
    pub id: Option<u16>,
    pub edns: Option<Edns>,
    /// Client subnet the resolver passed on, as the server wrote it.
    pub ecs: Option<String>,
    /// "TLS: …" or "QUIC: …": the resolver reached the server encrypted.
    pub encrypted: Option<String>,
}

/// "104.22.156.39#46182 (UDP) - Cloudflare, Inc. - Philadelphia, US"
fn parse_from(text: &str) -> Option<Seen> {
    let mut parts = text.splitn(3, " - ");
    let head = parts.next()?.trim();
    let org = parts.next().unwrap_or("").trim().to_owned();
    let geo = parts.next().unwrap_or("").trim().to_owned();
    let (addr, rest) = head.split_once('#')?;
    let ip: IpAddr = addr.trim().trim_matches(['[', ']']).parse().ok()?;
    let (port, proto) = match rest.split_once(' ') {
        Some((port, proto)) => (port, proto),
        None => (rest, ""),
    };
    let port: u16 = port.trim().parse().ok()?;
    let proto = proto
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .to_ascii_uppercase();
    let proto: String = proto.chars().take(12).collect();
    Some(Seen {
        ip,
        port,
        proto,
        org: org.chars().take(120).collect(),
        geo: geo.chars().take(120).collect(),
    })
}

/// "version: 0; flags: do; udp: 1452"
fn parse_edns(text: &str) -> Option<Edns> {
    let mut edns = Edns {
        version: 0,
        dnssec_ok: false,
        udp: 0,
    };
    let mut any = false;
    for part in text.split(';') {
        let Some((key, value)) = part.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "version" => {
                edns.version = value.parse().ok()?;
                any = true;
            }
            "flags" => edns.dnssec_ok = value.split_whitespace().any(|f| f == "do"),
            "udp" => {
                edns.udp = value.parse().ok()?;
                any = true;
            }
            _ => {}
        }
    }
    any.then_some(edns)
}

/// Read the TXT strings of one answer; unknown lines are ignored.
pub fn parse_txt(texts: &[String]) -> TxtReport {
    let mut report = TxtReport::default();
    for text in texts {
        let Some((key, value)) = text.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "FROM" => report.from = parse_from(value),
            "ID" => report.id = value.parse().ok(),
            "EDNS" => report.edns = parse_edns(value),
            "ECS" => report.ecs = Some(value.chars().take(200).collect()),
            "TLS" | "QUIC" => report.encrypted = Some(text.chars().take(200).collect()),
            _ => {}
        }
    }
    report
}

// ---------------------------------------------------------------------------
// Results

/// What kind of DNS server an adapter is set to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerKind {
    /// A DNS service on this PC (loopback).
    ThisPc,
    /// The adapter's own gateway, usually the home router.
    Router,
    /// Another address on a private network.
    Local,
    /// Windows' IPv6 placeholder (fec0:0:0:ffff::1-3), used when IPv6 has
    /// no DNS server of its own.
    Placeholder,
    /// An internet address.
    Public,
}

impl ServerKind {
    pub fn label(self) -> &'static str {
        match self {
            ServerKind::ThisPc => "on this PC",
            ServerKind::Router => "your router",
            ServerKind::Local => "local network",
            ServerKind::Placeholder => "IPv6 placeholder",
            ServerKind::Public => "internet",
        }
    }
}

pub fn classify(ip: IpAddr, gateways: &[IpAddr]) -> ServerKind {
    if ip.is_loopback() {
        return ServerKind::ThisPc;
    }
    if gateways.contains(&ip) {
        return ServerKind::Router;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let shared = o[0] == 100 && (o[1] & 0xC0) == 64;
            if v4.is_private() || v4.is_link_local() || shared {
                ServerKind::Local
            } else {
                ServerKind::Public
            }
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if s[0] == 0xfec0 && s[1] == 0 && s[2] == 0 && s[3] == 0xffff {
                ServerKind::Placeholder
            } else if (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
            {
                ServerKind::Local
            } else {
                ServerKind::Public
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfiguredServer {
    pub address: String,
    pub kind: ServerKind,
    /// Public resolver service at that address, if a well-known one.
    #[serde(default)]
    pub provider: Option<String>,
}

/// The DNS servers one network adapter is set to use.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdapterDns {
    pub name: String,
    pub description: String,
    pub servers: Vec<ConfiguredServer>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SigCase {
    /// Correctly signed.
    Valid,
    /// Signature does not match (`badsig`).
    BadSig,
    /// Signature expired (`expiredsig`).
    Expired,
    /// Signature missing (`nosig`).
    NoSig,
}

impl SigCase {
    pub const ALL: [SigCase; 4] = [
        SigCase::Valid,
        SigCase::BadSig,
        SigCase::Expired,
        SigCase::NoSig,
    ];

    fn option(self) -> Option<&'static str> {
        match self {
            SigCase::Valid => None,
            SigCase::BadSig => Some("badsig"),
            SigCase::Expired => Some("expiredsig"),
            SigCase::NoSig => Some("nosig"),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SigCase::Valid => "Valid",
            SigCase::BadSig => "Invalid",
            SigCase::Expired => "Expired",
            SigCase::NoSig => "Missing",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
    Unknown,
}

/// One DNSSEC lookup.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnssecCase {
    pub alg: u8,
    pub case: SigCase,
    /// `None` when no answer came.
    pub rcode: Option<u8>,
    /// The resolver marked the answer as checked (AD).
    pub authentic: bool,
    pub has_answer: bool,
}

impl DnssecCase {
    /// Pass: a badly signed answer was refused (SERVFAIL), or a good one
    /// was marked as checked. Fail: a bad answer came back, or a good one
    /// unchecked or refused.
    pub fn verdict(&self) -> Verdict {
        match (self.case, self.rcode) {
            (_, None) => Verdict::Unknown,
            (SigCase::Valid, Some(RCODE_NOERROR)) if self.authentic => Verdict::Pass,
            (SigCase::Valid, Some(_)) => Verdict::Fail,
            (_, Some(RCODE_SERVFAIL)) => Verdict::Pass,
            (_, Some(RCODE_NOERROR)) => Verdict::Fail,
            (_, Some(_)) => Verdict::Unknown,
        }
    }
}

/// Overall DNSSEC result of one server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dnssec {
    /// Refuses every badly signed answer and marks good ones as checked.
    Validates,
    /// Refuses every badly signed answer but does not mark good ones as
    /// checked: something upstream validates and the AD flag is lost.
    Unmarked,
    /// Some cases pass and some fail.
    Partial,
    /// Returns badly signed answers: no validation.
    No,
    Unknown,
}

/// The egress addresses one dnscheck.tools sample came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sample {
    pub ip: String,
    pub port: u16,
    pub id: Option<u16>,
}

/// One configured (or chosen) server's results.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerCheck {
    pub address: String,
    /// One this PC is set to use (rather than one you picked to test).
    pub system: bool,
    #[serde(default)]
    pub provider: Option<String>,
    pub sent: u16,
    pub answered: u16,
    /// Average time for names nobody asked before (the resolver had to
    /// ask dnscheck.tools), ms.
    #[serde(default)]
    pub rtt_ms: Option<f32>,
    /// Egress addresses seen through this server.
    pub egress: Vec<String>,
    /// Reached nameservers that have only IPv6 / only IPv4 addresses.
    #[serde(default)]
    pub ipv6: Option<bool>,
    #[serde(default)]
    pub ipv4: Option<bool>,
    pub dnssec: Vec<DnssecCase>,
    /// Retried over TCP when a reply was cut short.
    #[serde(default)]
    pub tcp_fallback: Option<bool>,
    /// Answers queries sent to it over TCP.
    #[serde(default)]
    pub tcp: Option<bool>,
    /// Returned an address for a name that does not exist.
    #[serde(default)]
    pub hijack: Option<bool>,
    /// Refuses to return private addresses for public names.
    #[serde(default)]
    pub rebinding_protected: Option<bool>,
    #[serde(default)]
    pub rebinding_detail: String,
    /// Source ports and query IDs of its lookups look random.
    #[serde(default)]
    pub ports_random: Option<bool>,
    #[serde(default)]
    pub ids_random: Option<bool>,
    pub samples: Vec<Sample>,
    pub dot: Encrypted,
    pub doh: Encrypted,
    /// Resolver addresses reported by Akamai's and Google's "who am I"
    /// names.
    #[serde(default)]
    pub whoami: Vec<String>,
    /// Client subnet reported by Google's "who am I" name.
    #[serde(default)]
    pub whoami_ecs: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

impl ServerCheck {
    fn new(ip: IpAddr, system: bool) -> Self {
        ServerCheck {
            address: ip.to_string(),
            system,
            provider: catalog::public_resolver(ip).map(|r| r.provider.to_owned()),
            sent: 0,
            answered: 0,
            rtt_ms: None,
            egress: Vec::new(),
            ipv6: None,
            ipv4: None,
            dnssec: Vec::new(),
            tcp_fallback: None,
            tcp: None,
            hijack: None,
            rebinding_protected: None,
            rebinding_detail: String::new(),
            ports_random: None,
            ids_random: None,
            samples: Vec::new(),
            dot: Encrypted::NotChecked,
            doh: Encrypted::NotChecked,
            whoami: Vec::new(),
            whoami_ecs: None,
            error: None,
        }
    }

    pub fn case(&self, alg: u8, case: SigCase) -> Option<&DnssecCase> {
        self.dnssec.iter().find(|c| c.alg == alg && c.case == case)
    }

    /// Overall DNSSEC result over the widely supported algorithms
    /// (ML-DSA-44 is new and left out).
    pub fn dnssec_summary(&self) -> Dnssec {
        let verdicts: Vec<Verdict> = self
            .dnssec
            .iter()
            .filter(|c| c.alg != 18)
            .map(DnssecCase::verdict)
            .filter(|v| *v != Verdict::Unknown)
            .collect();
        // Forged answers refused, but good ones never marked: a forwarder
        // (often a home router) that relies on a validating server and
        // drops the AD flag on the way.
        let cases = |valid: bool| -> Vec<Verdict> {
            self.dnssec
                .iter()
                .filter(|c| c.alg != 18 && (c.case == SigCase::Valid) == valid)
                .map(DnssecCase::verdict)
                .filter(|v| *v != Verdict::Unknown)
                .collect()
        };
        let (good, bad) = (cases(true), cases(false));
        if verdicts.is_empty() {
            Dnssec::Unknown
        } else if verdicts.iter().all(|v| *v == Verdict::Pass) {
            Dnssec::Validates
        } else if verdicts.iter().all(|v| *v == Verdict::Fail) {
            Dnssec::No
        } else if !bad.is_empty()
            && bad.iter().all(|v| *v == Verdict::Pass)
            && good.iter().all(|v| *v == Verdict::Fail)
        {
            Dnssec::Unmarked
        } else {
            Dnssec::Partial
        }
    }
}

/// One address the resolvers' lookups came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Egress {
    pub ip: String,
    pub seen: u16,
    /// Transports seen ("UDP", "TCP").
    pub protos: Vec<String>,
    /// Owner and place, as dnscheck.tools reported them.
    pub org: String,
    pub geo: String,
    /// Configured servers whose lookups came from here.
    pub via: Vec<String>,
    /// Smallest EDNS reply size offered.
    #[serde(default)]
    pub edns_udp: Option<u16>,
    #[serde(default)]
    pub dnssec_ok: bool,
    /// Client subnet passed on.
    #[serde(default)]
    pub ecs: Option<String>,
    /// Reached the test server over TLS or QUIC.
    #[serde(default)]
    pub encrypted: Option<String>,
    /// Reverse name, and whether it points back at this address.
    #[serde(default)]
    pub ptr: Option<String>,
    #[serde(default)]
    pub ptr_confirmed: bool,
}

/// Result of one DNS check. Saved as `dns-check.json`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct CheckResult {
    /// Unix seconds when it started.
    pub at: u64,
    /// False if it was stopped part way.
    pub complete: bool,
    #[serde(default)]
    pub public_v4: Option<String>,
    #[serde(default)]
    pub public_v6: Option<String>,
    pub adapters: Vec<AdapterDns>,
    pub servers: Vec<ServerCheck>,
    pub egress: Vec<Egress>,
}

impl CheckResult {
    /// Average time for uncached lookups over every system server.
    pub fn rtt_ms(&self) -> Option<f32> {
        let values: Vec<f32> = self
            .servers
            .iter()
            .filter(|s| s.system)
            .filter_map(|s| s.rtt_ms)
            .collect();
        (!values.is_empty()).then(|| values.iter().sum::<f32>() / values.len() as f32)
    }

    pub fn load(dir: &Path) -> Option<CheckResult> {
        let file = dir.join(FILE);
        if std::fs::metadata(&file).ok()?.len() > MAX_FILE {
            return None;
        }
        serde_json::from_slice(&std::fs::read(file).ok()?).ok()
    }

    pub fn save(&self, dir: &Path) {
        if let Ok(json) = serde_json::to_vec(self) {
            let _ = std::fs::create_dir_all(dir);
            let _ = crate::config::write_atomic(&dir.join(FILE), &json);
        }
    }
}

// ---------------------------------------------------------------------------
// Running the check

/// What to check.
#[derive(Debug, Clone, Default)]
pub struct CheckParams {
    /// Also check this server, which the PC is not set to use.
    pub extra: Option<IpAddr>,
}

/// Counts finished steps for the progress bar.
struct Steps<'a> {
    done: AtomicUsize,
    total: usize,
    progress: Progress<'a>,
}

impl Steps<'_> {
    fn tick(&self, what: &str) {
        let done = self.done.fetch_add(1, Ordering::Relaxed) + 1;
        (self.progress)(what, done as f32 / self.total.max(1) as f32);
    }
}

/// Queries per server, for the progress bar.
const STEPS_PER_SERVER: usize = DISCOVERY + 2 + 3 + 16 + 1 + 1 + 2 + 2 + 2 + 2;

/// A TXT lookup of a dnscheck.tools name through `server`.
fn txt(server: IpAddr, name: &str) -> (Outcome, TxtReport) {
    let outcome = dns::query_with(
        SocketAddr::new(server, 53),
        name,
        TYPE_TXT,
        QueryOptions::edns(),
        TIMEOUT,
    );
    let report = outcome
        .reply()
        .filter(|r| r.rcode == RCODE_NOERROR)
        .map(|r| parse_txt(&r.texts))
        .unwrap_or_default();
    (outcome, report)
}

/// Whether most of `values` differ from each other (at least four
/// values needed to say).
fn mostly_distinct<T: Ord + Copy>(values: &[T]) -> Option<bool> {
    if values.len() < 4 {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    Some(sorted.len() * 4 >= values.len() * 3)
}

fn check_server(
    server: IpAddr,
    system: bool,
    cancel: &AtomicBool,
    steps: &Steps<'_>,
    reports: &std::sync::Mutex<Vec<(String, TxtReport)>>,
) -> ServerCheck {
    let mut check = ServerCheck::new(server, system);
    let address = check.address.clone();
    let stopped = || cancel.load(Ordering::Relaxed);
    let keep = |report: &TxtReport| {
        if report.from.is_some()
            && let Ok(mut all) = reports.lock()
        {
            all.push((address.clone(), report.clone()));
        }
    };

    // Random names: which addresses the server's lookups come from, how
    // long a lookup it has not cached takes, and how random its ports and
    // IDs are.
    let names: Vec<String> = (0..DISCOVERY).map(|_| test_name(&[], "test")).collect();
    let outcomes = par_map(&names, 4, |name| {
        if stopped() {
            return None;
        }
        let r = txt(server, name);
        steps.tick(&format!("Asking {server} for test names"));
        Some(r)
    });
    let mut times = Vec::new();
    for (outcome, report) in outcomes.into_iter().flatten().flatten() {
        check.sent += 1;
        if let Some(reply) = outcome.reply()
            && reply.is_good()
        {
            check.answered += 1;
        }
        if let Some(from) = &report.from {
            times.push(outcome.ms().unwrap_or(0.0) as f32);
            check.samples.push(Sample {
                ip: from.ip.to_string(),
                port: from.port,
                id: report.id,
            });
            keep(&report);
        } else if let Outcome::Unreachable(e) = &outcome {
            check.error.get_or_insert_with(|| e.clone());
        }
    }
    if !times.is_empty() {
        check.rtt_ms = Some(times.iter().sum::<f32>() / times.len() as f32);
    }
    let ports: Vec<u16> = check.samples.iter().map(|s| s.port).collect();
    let ids: Vec<u16> = check.samples.iter().filter_map(|s| s.id).collect();
    check.ports_random = mostly_distinct(&ports);
    check.ids_random = mostly_distinct(&ids);
    if check.answered == 0 {
        if check.error.is_none() {
            check.error = Some("No answers: the server did not respond.".into());
        }
        return check;
    }

    // IPv4-only and IPv6-only nameservers.
    for (zone, count, slot) in [("test-ipv4", 2, 0), ("test-ipv6", 3, 1)] {
        let mut reached = None;
        for _ in 0..count {
            if stopped() {
                break;
            }
            let (outcome, report) = txt(server, &test_name(&[], zone));
            steps.tick(&format!("Checking IPv4 and IPv6 through {server}"));
            if report.from.is_some() {
                reached = Some(true);
                keep(&report);
                break;
            }
            if outcome.reply().is_some() {
                reached = Some(false);
            }
        }
        if slot == 0 {
            check.ipv4 = reached;
        } else {
            check.ipv6 = reached;
        }
    }

    // DNSSEC: every algorithm, good and bad signatures.
    let cases: Vec<(u8, SigCase)> = ALGORITHMS
        .iter()
        .flat_map(|(alg, _)| SigCase::ALL.map(|c| (*alg, c)))
        .collect();
    let results = par_map(&cases, 4, |(alg, case)| {
        if stopped() {
            return None;
        }
        let options: Vec<&str> = case.option().into_iter().collect();
        let name = test_name(&options, &format!("test-alg{alg}"));
        let outcome = dns::query_with(
            SocketAddr::new(server, 53),
            &name,
            TYPE_A,
            QueryOptions::dnssec(),
            TIMEOUT,
        );
        steps.tick(&format!("Checking DNSSEC through {server}"));
        Some(DnssecCase {
            alg: *alg,
            case: *case,
            rcode: outcome.reply().map(|r| r.rcode),
            authentic: outcome.reply().is_some_and(|r| r.authentic),
            has_answer: outcome.reply().is_some_and(|r| !r.addresses.is_empty()),
        })
    });
    check.dnssec = results.into_iter().flatten().flatten().collect();
    if stopped() {
        return check;
    }

    // A reply cut short: a good resolver asks again over TCP.
    let (outcome, report) = txt(server, &test_name(&["truncate"], "test"));
    steps.tick(&format!("Checking TCP through {server}"));
    check.tcp_fallback = match (&report.from, outcome.reply()) {
        (Some(from), _) => {
            keep(&report);
            Some(from.proto == "TCP")
        }
        (None, Some(_)) => Some(false),
        (None, None) => None,
    };
    // The server itself over TCP.
    let outcome = dns::query_tcp(
        SocketAddr::new(server, 53),
        "example.com",
        TYPE_A,
        QueryOptions::default(),
        TIMEOUT,
    );
    steps.tick(&format!("Checking TCP through {server}"));
    check.tcp = Some(outcome.reply().is_some_and(|r| r.is_good()));

    // Names that do not exist.
    let mut hijack = None;
    for name in [
        test_name(&["nxdomain"], "test"),
        format!("{}{}.com", dns::random_label(), dns::random_label()),
    ] {
        if stopped() {
            return check;
        }
        let outcome = dns::query(server, &name, TYPE_A, TIMEOUT);
        steps.tick(&format!("Checking made-up names through {server}"));
        if let Some(reply) = outcome.reply() {
            let invented = !reply.addresses.is_empty();
            hijack = Some(hijack.unwrap_or(false) || invented);
        }
    }
    check.hijack = hijack;

    // DNS rebinding: public names that point at private addresses.
    let mut protected = None;
    let mut detail = String::new();
    for (name, expect) in [
        (
            "192.168.0.1.nip.io",
            IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
        ),
        ("127.0.0.1.sslip.io", IpAddr::V4(Ipv4Addr::LOCALHOST)),
    ] {
        if stopped() {
            return check;
        }
        let outcome = dns::query(server, name, TYPE_A, TIMEOUT);
        steps.tick(&format!("Checking rebinding protection of {server}"));
        match outcome.reply() {
            Some(r) if r.addresses.contains(&expect) => {
                protected = Some(false);
                detail = format!("{name} came back as {expect}");
            }
            Some(r)
                if protected.is_none()
                    && matches!(r.rcode, RCODE_NOERROR | RCODE_NXDOMAIN | dns::RCODE_REFUSED) =>
            {
                protected = Some(true);
                detail = format!("{name} was blocked");
            }
            _ => {}
        }
    }
    check.rebinding_protected = protected;
    check.rebinding_detail = detail;

    // Second opinions on who the resolver is.
    let outcome = dns::query(server, "whoami.akamai.net", TYPE_A, TIMEOUT);
    steps.tick(&format!("Asking who {server} is"));
    if let Some(reply) = outcome.reply() {
        for ip in reply.addresses.iter().take(4) {
            check.whoami.push(format!("Akamai: {ip}"));
        }
    }
    let outcome = dns::query_with(
        SocketAddr::new(server, 53),
        "o-o.myaddr.l.google.com",
        TYPE_TXT,
        QueryOptions::edns(),
        TIMEOUT,
    );
    steps.tick(&format!("Asking who {server} is"));
    if let Some(reply) = outcome.reply() {
        for text in reply.texts.iter().take(4) {
            if let Some(subnet) = text.strip_prefix("edns0-client-subnet ") {
                check.whoami_ecs = Some(subnet.chars().take(64).collect());
            } else if text.parse::<IpAddr>().is_ok() {
                check.whoami.push(format!("Google: {text}"));
            }
        }
    }

    // Encrypted DNS to this server.
    let known = catalog::public_resolver(server);
    check.dot = match known.and_then(|k| k.dot) {
        Some(name) => encrypted::dot_query(server, name, TIMEOUT),
        None if encrypted::port_open(server, 853, Duration::from_millis(1500)) => {
            Encrypted::PortOpen
        }
        None => Encrypted::PortClosed,
    };
    steps.tick(&format!("Checking encrypted DNS of {server}"));
    if let Some(url) = known.and_then(|k| k.doh) {
        check.doh = encrypted::doh_query(url, Duration::from_secs(6));
    }
    steps.tick(&format!("Checking encrypted DNS of {server}"));
    check
}

/// This PC's public addresses, as dnscheck.tools' own nameserver sees
/// them: the TXT query goes straight to it, so it reports this PC.
fn public_addresses(cancel: &AtomicBool) -> (Option<String>, Option<String>) {
    let Ok(addresses) = (SERVICE, 53).to_socket_addrs() else {
        return (None, None);
    };
    let addresses: Vec<SocketAddr> = addresses.collect();
    let ask = |want_v6: bool| -> Option<String> {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let server = addresses.iter().find(|a| a.is_ipv6() == want_v6)?;
        let outcome = dns::query_with(
            *server,
            &test_name(&[], "test"),
            TYPE_TXT,
            QueryOptions::authoritative(),
            TIMEOUT,
        );
        let from = parse_txt(&outcome.reply()?.texts).from?;
        (from.ip.is_ipv6() == want_v6).then(|| from.ip.to_string())
    };
    (ask(false), ask(true))
}

/// The DNS servers of every connected adapter.
fn adapters() -> Vec<AdapterDns> {
    let Ok(list) = wiresight_win::list_adapters() else {
        return Vec::new();
    };
    list.into_iter()
        .filter(|a| a.up && !a.dns_servers.is_empty())
        .take(32)
        .map(|a| AdapterDns {
            servers: a
                .dns_servers
                .iter()
                .take(16)
                .map(|ip| ConfiguredServer {
                    address: ip.to_string(),
                    kind: classify(*ip, &a.gateways),
                    provider: catalog::public_resolver(*ip).map(|r| r.provider.to_owned()),
                })
                .collect(),
            name: a.name.chars().take(80).collect(),
            description: a.description.chars().take(120).collect(),
        })
        .collect()
}

/// Merge every sample into one list of egress addresses.
fn merge_egress(reports: &[(String, TxtReport)]) -> Vec<Egress> {
    let mut by_ip: BTreeMap<IpAddr, Egress> = BTreeMap::new();
    for (via, report) in reports {
        let Some(from) = &report.from else { continue };
        if by_ip.len() >= MAX_EGRESS && !by_ip.contains_key(&from.ip) {
            continue;
        }
        let e = by_ip.entry(from.ip).or_insert_with(|| Egress {
            ip: from.ip.to_string(),
            seen: 0,
            protos: Vec::new(),
            org: from.org.clone(),
            geo: from.geo.clone(),
            via: Vec::new(),
            edns_udp: None,
            dnssec_ok: false,
            ecs: None,
            encrypted: None,
            ptr: None,
            ptr_confirmed: false,
        });
        e.seen = e.seen.saturating_add(1);
        if !from.proto.is_empty() && !e.protos.contains(&from.proto) {
            e.protos.push(from.proto.clone());
        }
        if !e.via.contains(via) {
            e.via.push(via.clone());
        }
        if let Some(edns) = report.edns {
            e.edns_udp = Some(e.edns_udp.map_or(edns.udp, |u| u.min(edns.udp)));
            e.dnssec_ok |= edns.dnssec_ok;
        }
        if report.ecs.is_some() {
            e.ecs = report.ecs.clone();
        }
        if report.encrypted.is_some() {
            e.encrypted = report.encrypted.clone();
        }
    }
    let mut list: Vec<Egress> = by_ip.into_values().collect();
    list.sort_by(|a, b| b.seen.cmp(&a.seen).then(a.ip.cmp(&b.ip)));
    list
}

/// Reverse names of the egress addresses, confirmed by looking the name
/// up again through `resolver`.
fn reverse_names(egress: &mut [Egress], resolver: Option<IpAddr>, cancel: &AtomicBool) {
    let ips: Vec<IpAddr> = egress.iter().filter_map(|e| e.ip.parse().ok()).collect();
    let names = par_map(&ips, 6, |ip| {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let name = wiresight_win::reverse_lookup(*ip)?;
        let name: String = name.chars().take(253).collect();
        let confirmed = resolver.is_some_and(|server| {
            let qtype = if ip.is_ipv6() { TYPE_AAAA } else { TYPE_A };
            dns::query(server, &name, qtype, TIMEOUT)
                .reply()
                .is_some_and(|r| r.addresses.contains(ip))
        });
        Some((name, confirmed))
    });
    for (e, found) in egress.iter_mut().zip(names) {
        if let Some(Some((name, confirmed))) = found {
            e.ptr = Some(name);
            e.ptr_confirmed = confirmed;
        }
    }
}

/// Run the whole check. Sends DNS queries for dnscheck.tools test names
/// through this PC's DNS servers (and `params.extra`), plus the extra
/// checks described on each result.
pub fn run(
    params: &CheckParams,
    at: u64,
    cancel: &AtomicBool,
    progress: Progress<'_>,
) -> CheckResult {
    progress("Reading this PC's DNS settings", 0.0);
    let adapters = adapters();
    let facts = wiresight_win::internet_facts().unwrap_or_default();
    let mut servers: Vec<(IpAddr, bool)> = facts
        .dns_servers
        .iter()
        // The IPv6 placeholders never answer.
        .filter(|ip| classify(**ip, &[]) != ServerKind::Placeholder)
        .map(|ip| (*ip, true))
        .collect();
    if let Some(extra) = params.extra
        && !servers.iter().any(|(ip, _)| *ip == extra)
    {
        servers.push((extra, false));
    }
    servers.truncate(MAX_SERVERS);

    let steps = Steps {
        done: AtomicUsize::new(0),
        total: servers.len() * STEPS_PER_SERVER + 4,
        progress,
    };
    let reports = std::sync::Mutex::new(Vec::new());
    let checks = par_map(&servers, 3, |(ip, system)| {
        check_server(*ip, *system, cancel, &steps, &reports)
    });
    let servers_checked: Vec<ServerCheck> = checks.into_iter().flatten().collect();

    progress("Finding your public addresses", 0.95);
    let (public_v4, public_v6) = public_addresses(cancel);
    let reports = reports.into_inner().unwrap_or_else(|e| e.into_inner());
    let mut egress = merge_egress(&reports);
    let mut servers_checked = servers_checked;
    for s in &mut servers_checked {
        let mut seen: Vec<String> = Vec::new();
        for e in &egress {
            if e.via.contains(&s.address) {
                seen.push(e.ip.clone());
            }
        }
        s.egress = seen;
    }
    progress("Looking up the resolvers' names", 0.97);
    let first = facts.dns_servers.first().copied().filter(|ip| {
        servers_checked
            .iter()
            .any(|s| s.address == ip.to_string() && s.answered > 0)
    });
    reverse_names(&mut egress, first, cancel);
    CheckResult {
        at,
        complete: !cancel.load(Ordering::Relaxed),
        public_v4,
        public_v6,
        adapters,
        servers: servers_checked,
        egress,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn texts(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn names_carry_an_id_and_options() {
        let name = test_name(&["badsig"], "test-alg13");
        let (label, rest) = name.split_once('.').expect("dot");
        assert_eq!(rest, "test-alg13.dnscheck.tools");
        assert_eq!(label.len(), 8 + 7);
        assert!(label.ends_with("-badsig"));
        assert!(dns::build_query(1, &name, TYPE_A).is_ok());
        assert_ne!(test_name(&[], "test"), test_name(&[], "test"));
    }

    #[test]
    fn parses_what_the_test_server_says() {
        let r = parse_txt(&texts(&[
            "ID: 21408",
            "EDNS: version: 0; flags: do; udp: 1452",
            "FROM: 104.22.156.39#46182 (UDP) - Cloudflare, Inc. - Philadelphia, Pennsylvania, US",
            "ECS: 203.0.113.0/24/0 - Example - Somewhere",
        ]));
        let from = r.from.expect("from");
        assert_eq!(from.ip, IpAddr::V4(Ipv4Addr::new(104, 22, 156, 39)));
        assert_eq!(from.port, 46182);
        assert_eq!(from.proto, "UDP");
        assert_eq!(from.org, "Cloudflare, Inc.");
        assert_eq!(from.geo, "Philadelphia, Pennsylvania, US");
        assert_eq!(r.id, Some(21408));
        assert_eq!(
            r.edns,
            Some(Edns {
                version: 0,
                dnssec_ok: true,
                udp: 1452
            })
        );
        assert!(r.ecs.expect("ecs").starts_with("203.0.113.0/24"));

        let v6 = parse_txt(&texts(&[
            "FROM: 2400:cb00:102:1024::6816:9c27#21196 (TCP) - Cloudflare, Inc.",
            "TLS: (TLS1.3)",
        ]));
        let from = v6.from.expect("from");
        assert!(from.ip.is_ipv6());
        assert_eq!(from.proto, "TCP");
        assert_eq!(from.geo, "");
        assert!(v6.encrypted.is_some());

        // Garbage is ignored, never a panic.
        for junk in [
            "FROM:",
            "FROM: nonsense",
            "FROM: 1.2.3.4#99999 (UDP)",
            "FROM: 1.2.3.4",
            "EDNS: udp: lots",
            "ID: -1",
            ":",
            "",
        ] {
            let r = parse_txt(&texts(&[junk]));
            assert!(
                r.from.is_none() && r.id.is_none() && r.edns.is_none(),
                "{junk}"
            );
        }
    }

    #[test]
    fn classifies_configured_servers() {
        let gw = [IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))];
        assert_eq!(classify(gw[0], &gw), ServerKind::Router);
        assert_eq!(
            classify("192.168.1.2".parse().expect("ip"), &gw),
            ServerKind::Local
        );
        assert_eq!(
            classify("100.100.100.100".parse().expect("ip"), &gw),
            ServerKind::Local
        );
        assert_eq!(
            classify("127.0.0.1".parse().expect("ip"), &gw),
            ServerKind::ThisPc
        );
        assert_eq!(
            classify("1.1.1.1".parse().expect("ip"), &gw),
            ServerKind::Public
        );
        assert_eq!(
            classify("fec0:0:0:ffff::1".parse().expect("ip"), &gw),
            ServerKind::Placeholder
        );
        assert_eq!(
            classify("fd00::1".parse().expect("ip"), &gw),
            ServerKind::Local
        );
        assert_eq!(
            classify("2606:4700:4700::1111".parse().expect("ip"), &gw),
            ServerKind::Public
        );
        assert_eq!(
            classify(IpAddr::V6(Ipv6Addr::LOCALHOST), &gw),
            ServerKind::ThisPc
        );
    }

    fn case(alg: u8, case: SigCase, rcode: Option<u8>, ad: bool) -> DnssecCase {
        DnssecCase {
            alg,
            case,
            rcode,
            authentic: ad,
            has_answer: rcode == Some(RCODE_NOERROR),
        }
    }

    #[test]
    fn judges_dnssec() {
        assert_eq!(
            case(13, SigCase::BadSig, Some(RCODE_SERVFAIL), false).verdict(),
            Verdict::Pass
        );
        assert_eq!(
            case(13, SigCase::BadSig, Some(RCODE_NOERROR), false).verdict(),
            Verdict::Fail
        );
        assert_eq!(
            case(13, SigCase::Valid, Some(RCODE_NOERROR), true).verdict(),
            Verdict::Pass
        );
        assert_eq!(
            case(13, SigCase::Valid, Some(RCODE_NOERROR), false).verdict(),
            Verdict::Fail
        );
        assert_eq!(
            case(13, SigCase::NoSig, None, false).verdict(),
            Verdict::Unknown
        );

        let mut s = ServerCheck::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), true);
        assert_eq!(s.provider.as_deref(), Some("Quad9"));
        assert_eq!(s.dnssec_summary(), Dnssec::Unknown);
        for (alg, _) in ALGORITHMS {
            s.dnssec
                .push(case(alg, SigCase::Valid, Some(RCODE_NOERROR), true));
            for c in [SigCase::BadSig, SigCase::Expired, SigCase::NoSig] {
                // ML-DSA-44 failing is only a note.
                let rcode = if alg == 18 {
                    RCODE_NOERROR
                } else {
                    RCODE_SERVFAIL
                };
                s.dnssec.push(case(alg, c, Some(rcode), false));
            }
        }
        assert_eq!(s.dnssec_summary(), Dnssec::Validates);
        // A router that forwards to a validating server and drops AD.
        let mut forwarder = s.clone();
        for c in &mut forwarder.dnssec {
            c.authentic = false;
        }
        assert_eq!(forwarder.dnssec_summary(), Dnssec::Unmarked);
        s.dnssec[1].rcode = Some(RCODE_NOERROR);
        assert_eq!(s.dnssec_summary(), Dnssec::Partial);
        for c in &mut s.dnssec {
            c.rcode = Some(RCODE_NOERROR);
            c.authentic = false;
        }
        assert_eq!(s.dnssec_summary(), Dnssec::No);
        assert!(s.case(13, SigCase::Expired).is_some());
    }

    #[test]
    fn merges_egress_and_spots_fixed_ports() {
        let report = |ip: &str, port: u16, proto: &str, udp: u16| TxtReport {
            from: Some(Seen {
                ip: ip.parse().expect("ip"),
                port,
                proto: proto.into(),
                org: "Org".into(),
                geo: "Place".into(),
            }),
            id: Some(port),
            edns: Some(Edns {
                version: 0,
                dnssec_ok: true,
                udp,
            }),
            ecs: None,
            encrypted: None,
        };
        let reports = vec![
            ("1.1.1.1".to_owned(), report("10.0.0.1", 1, "UDP", 1452)),
            ("1.1.1.1".to_owned(), report("10.0.0.1", 2, "TCP", 1232)),
            ("8.8.8.8".to_owned(), report("10.0.0.1", 3, "UDP", 4096)),
            ("8.8.8.8".to_owned(), report("10.0.0.2", 4, "UDP", 4096)),
        ];
        let e = merge_egress(&reports);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].ip, "10.0.0.1");
        assert_eq!(e[0].seen, 3);
        assert_eq!(e[0].protos, vec!["UDP".to_owned(), "TCP".into()]);
        assert_eq!(e[0].via.len(), 2);
        assert_eq!(e[0].edns_udp, Some(1232));
        assert_eq!(mostly_distinct(&[1, 2, 3, 4]), Some(true));
        assert_eq!(mostly_distinct(&[53, 53, 53, 53, 53]), Some(false));
        assert_eq!(mostly_distinct(&[1, 2]), None);
    }

    #[test]
    fn results_round_trip_on_disk() {
        let dir = std::env::temp_dir().join(format!(
            "wiresight-dnscheck-{}-{}",
            std::process::id(),
            super::super::random_u64()
        ));
        let mut result = CheckResult {
            at: 5,
            complete: true,
            ..Default::default()
        };
        result.servers.push(ServerCheck::new(
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            true,
        ));
        result.save(&dir);
        assert_eq!(CheckResult::load(&dir), Some(result));
        std::fs::write(dir.join(FILE), b"{broken").expect("write");
        assert_eq!(CheckResult::load(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The whole check against this PC's DNS servers and Cloudflare. Sends
    /// a few hundred DNS queries. Run by hand:
    /// `cargo test -p wiresight-collect -- --ignored --nocapture dns_check_live`.
    #[test]
    #[ignore]
    fn dns_check_live() {
        let params = CheckParams {
            extra: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        };
        let cancel = AtomicBool::new(false);
        let result = run(&params, 0, &cancel, &|_, _| {});
        println!("{result:#?}");
        // Keep the result for a look at the interface, if asked to.
        if let Some(dir) = std::env::var_os("WIRESIGHT_SAVE_DIR") {
            result.save(std::path::Path::new(&dir));
        }
        let cf = result
            .servers
            .iter()
            .find(|s| s.address == "1.1.1.1")
            .expect("cloudflare checked");
        assert!(cf.answered > 0);
        assert!(!cf.egress.is_empty());
        assert_eq!(cf.dnssec_summary(), Dnssec::Validates);
        assert_eq!(cf.tcp_fallback, Some(true));
        assert_eq!(cf.hijack, Some(false));
        assert!(cf.dot.works() && cf.doh.works());
        assert!(result.public_v4.is_some());
    }
}
