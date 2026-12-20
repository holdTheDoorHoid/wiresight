//! Passive listening: a background listener that sends nothing and hears
//! the devices that announce themselves on the local network.
//!
//! - mDNS (Bonjour) announcements, answers and goodbyes, on `224.0.0.251`
//!   and `ff02::fb` port 5353;
//! - SSDP (UPnP) `NOTIFY` alive and byebye messages and searches, on
//!   `239.255.255.250` and `ff02::c` port 1900;
//! - NetBIOS name service broadcasts (UDP 137), when Windows lets the port
//!   be shared;
//! - LLMNR queries on `224.0.0.252` and `ff02::1:3` port 5355, only to learn
//!   that the sender exists.
//!
//! The sockets share their ports with Windows' own services
//! (`SO_REUSEADDR`). Every packet is hostile until checked: it must come
//! from a private address on a network this PC is attached to, processing
//! is rate limited per sender and overall, and what is kept is bounded.
//!
//! [`Live`] also re-reads Windows' neighbour table every few seconds, and
//! restarts the listener when the networks change.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::engine::{LocalNetwork, read_networks};
use super::mdns::{self, MdnsFacts};
use super::net::{IpNet, Mac, check_target, is_private_scope};
use super::netbios::{NbName, NodeStatus};
use super::ssdp::{self, SsdpFacts};
use super::store::{NameFacts, Observation, Round, Source, Store};
use super::{AutoMode, Config, ipv6};

/// Settings for passive listening and IPv6 discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ListenConfig {
    /// Listen for devices announcing themselves. Sends nothing.
    pub enabled: bool,
    pub mdns: bool,
    pub ssdp: bool,
    pub netbios: bool,
    pub llmnr: bool,
    /// Re-read Windows' list of nearby devices every few seconds instead of
    /// only at each discovery round.
    pub watch_neighbours: bool,
    /// Devices first heard passively raise a new-device alert.
    pub alert_new: bool,
    /// After starting or a network change, wait this many seconds before
    /// raising new-device alerts for passive sightings, so devices already
    /// there are not all reported as new.
    pub alert_grace_secs: u32,
    /// Find and keep the devices' IPv6 addresses.
    pub ipv6: bool,
    /// During a network scan, ping every IPv6 device on the link at once
    /// (`ff02::1`) so they show up.
    pub all_nodes_ping: bool,
}

impl Default for ListenConfig {
    fn default() -> Self {
        ListenConfig {
            enabled: true,
            mdns: true,
            ssdp: true,
            netbios: true,
            llmnr: true,
            watch_neighbours: true,
            alert_new: true,
            alert_grace_secs: 60,
            ipv6: true,
            all_nodes_ping: true,
        }
    }
}

impl ListenConfig {
    fn grace(&self) -> Duration {
        Duration::from_secs(u64::from(self.alert_grace_secs.min(3600)))
    }
}

/// What can be heard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto {
    Mdns,
    Ssdp,
    NetBios,
    Llmnr,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Proto::Mdns => "Bonjour (mDNS)",
            Proto::Ssdp => "UPnP (SSDP)",
            Proto::NetBios => "NetBIOS",
            Proto::Llmnr => "LLMNR",
        }
    }
}

/// One packet worth keeping.
#[derive(Debug, Clone, Default)]
pub struct Heard {
    /// The device leaves (mDNS goodbye, SSDP byebye): not a sighting.
    pub goodbye: bool,
    pub names: NameFacts,
}

/// Bytes are hostile; this walks a DNS name without following pointers and
/// returns the position after it.
fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    for _ in 0..128 {
        let len = *buf.get(pos)? as usize;
        match len & 0xC0 {
            0xC0 => return Some(pos + 2),
            0x00 if len == 0 => return Some(pos + 1),
            0x00 => pos += 1 + len,
            _ => return None,
        }
    }
    None
}

fn be16(buf: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]))
}

/// An mDNS response whose answers all have a time to live of zero: the
/// device is withdrawing its records (a "goodbye").
pub fn mdns_goodbye(buf: &[u8]) -> bool {
    let (Some(questions), Some(answers)) = (be16(buf, 4), be16(buf, 6)) else {
        return false;
    };
    if answers == 0 {
        return false;
    }
    let mut pos = 12;
    for _ in 0..questions.min(64) {
        let Some(next) = skip_name(buf, pos) else {
            return false;
        };
        pos = next + 4;
    }
    for _ in 0..answers.min(256) {
        let Some(next) = skip_name(buf, pos) else {
            return false;
        };
        let Some(ttl) = buf.get(next + 4..next + 8) else {
            return false;
        };
        if ttl != [0, 0, 0, 0] {
            return false;
        }
        let Some(length) = be16(buf, next + 8) else {
            return false;
        };
        pos = next + 10 + length as usize;
    }
    pos <= buf.len()
}

/// The `NTS` header of an SSDP `NOTIFY`: `ssdp:alive` or `ssdp:byebye`.
fn ssdp_nts(text: &str) -> Option<String> {
    text.lines().take(40).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("nts")
            .then(|| value.trim().to_ascii_lowercase())
    })
}

/// The 16-byte NetBIOS name in a first-level encoded question at `pos`.
fn netbios_name(buf: &[u8], pos: usize) -> Option<(String, u8)> {
    if *buf.get(pos)? != 0x20 {
        return None;
    }
    let encoded = buf.get(pos + 1..pos + 33)?;
    let mut raw = [0u8; 16];
    for (i, pair) in encoded.as_chunks::<2>().0.iter().enumerate() {
        let (hi, lo) = (pair[0].wrapping_sub(b'A'), pair[1].wrapping_sub(b'A'));
        if hi > 15 || lo > 15 {
            return None;
        }
        raw[i] = (hi << 4) | lo;
    }
    let name: String = String::from_utf8_lossy(&raw[..15])
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_owned();
    (!name.is_empty() && name != "*").then_some((name, raw[15]))
}

/// What a NetBIOS name service packet says about its sender: a
/// registration or refresh names it; a query only shows it exists.
fn parse_netbios(buf: &[u8]) -> Option<Heard> {
    if buf.len() < 12 || buf.len() > 1500 {
        return None;
    }
    let response = buf[2] & 0x80 != 0;
    let opcode = (buf[2] >> 3) & 0x0F;
    let questions = be16(buf, 4)?;
    if response || questions != 1 {
        return None;
    }
    let mut heard = Heard::default();
    // 5 registration, 8 and 9 refresh: the question is the sender's name.
    if matches!(opcode, 5 | 8 | 9)
        && let Some((name, suffix)) = netbios_name(buf, 12)
    {
        // The additional record carries the flags: bit 15 marks a group.
        let group = be16(buf, 12 + 34 + 4 + 12).is_some_and(|flags| flags & 0x8000 != 0);
        heard.names.netbios = Some(NodeStatus {
            names: vec![NbName {
                name: name.chars().take(15).collect(),
                suffix,
                group,
            }],
            mac: None,
        });
    } else if opcode != 0 {
        return None;
    }
    Some(heard)
}

/// Make sense of one packet heard from `from`. `None` for anything that is
/// not a well-formed packet of the protocol.
pub fn classify_packet(proto: Proto, from: IpAddr, buf: &[u8]) -> Option<Heard> {
    match proto {
        Proto::Mdns => {
            if buf.len() < 12 {
                return None;
            }
            if buf[2] & 0x80 == 0 {
                // A query: the sender exists.
                return (be16(buf, 4)? > 0).then(Heard::default);
            }
            let records = mdns::parse_response(buf).ok()?;
            let mut heard = Heard {
                goodbye: mdns_goodbye(buf),
                ..Default::default()
            };
            let mut facts = MdnsFacts::default();
            mdns::facts_from(&records, from, &mut facts);
            if facts != MdnsFacts::default() {
                heard.names.mdns = Some(facts);
            }
            Some(heard)
        }
        Proto::Ssdp => {
            let text = String::from_utf8_lossy(buf.get(..buf.len().min(4096))?);
            let first = text.lines().next()?;
            if first.starts_with("M-SEARCH ") {
                return Some(Heard::default());
            }
            let reply = ssdp::parse_reply(buf)?;
            let mut heard = Heard {
                goodbye: ssdp_nts(&text).is_some_and(|n| n == "ssdp:byebye"),
                ..Default::default()
            };
            if !heard.goodbye {
                let mut facts = SsdpFacts {
                    server: reply.server,
                    ..Default::default()
                };
                if let Some(kind) = reply.search_type {
                    facts.types.insert(kind);
                }
                // The description is not fetched: listening sends nothing.
                heard.names.ssdp = Some(facts);
            }
            Some(heard)
        }
        Proto::NetBios => parse_netbios(buf),
        Proto::Llmnr => {
            // Only queries, and only to learn that the sender exists.
            (buf.len() >= 12 && buf[2] & 0x80 == 0 && be16(buf, 4)? > 0).then(Heard::default)
        }
    }
}

/// Packets processed per second at most, from everyone together.
const MAX_PER_SECOND: u32 = 200;
/// Packets processed per second at most from one sender.
const MAX_PER_SENDER: u32 = 20;
/// Senders tracked per second at most.
const MAX_SENDERS: usize = 1024;
/// Devices waiting to be added to the store at most.
const MAX_PENDING: usize = 512;

/// Decides which packets are processed at all, so a flood costs little.
#[derive(Debug)]
pub struct FloodGuard {
    window: Instant,
    total: u32,
    senders: HashMap<IpAddr, u32>,
}

impl FloodGuard {
    pub fn new(now: Instant) -> Self {
        FloodGuard {
            window: now,
            total: 0,
            senders: HashMap::new(),
        }
    }

    /// Whether a packet from `from` at `now` may be processed.
    pub fn allow(&mut self, from: IpAddr, now: Instant) -> bool {
        if now.saturating_duration_since(self.window) >= Duration::from_secs(1) {
            self.window = now;
            self.total = 0;
            self.senders.clear();
        }
        if self.total >= MAX_PER_SECOND
            || (self.senders.len() >= MAX_SENDERS && !self.senders.contains_key(&from))
        {
            return false;
        }
        let count = self.senders.entry(from).or_insert(0);
        if *count >= MAX_PER_SENDER {
            return false;
        }
        *count += 1;
        self.total += 1;
        true
    }
}

/// What one device was heard saying since the last look.
#[derive(Debug, Clone, Default)]
pub struct Pending {
    /// Heard something other than a goodbye.
    pub present: bool,
    pub protocols: BTreeSet<Proto>,
    pub names: NameFacts,
}

/// Sightings waiting for the discovery service, at most [`MAX_PENDING`]
/// devices.
#[derive(Debug, Default)]
pub struct Inbox {
    pub pending: HashMap<IpAddr, Pending>,
}

impl Inbox {
    pub fn add(&mut self, from: IpAddr, proto: Proto, heard: Heard) -> bool {
        if self.pending.len() >= MAX_PENDING && !self.pending.contains_key(&from) {
            return false;
        }
        let entry = self.pending.entry(from).or_default();
        entry.present |= !heard.goodbye;
        entry.protocols.insert(proto);
        if let Some(new) = heard.names.mdns {
            let facts = entry.names.mdns.get_or_insert_with(MdnsFacts::default);
            if new.hostname.is_some() {
                facts.hostname = new.hostname;
            }
            for s in new.services {
                if facts.services.len() < 64 {
                    facts.services.insert(s);
                }
            }
            for s in new.instances {
                if facts.instances.len() < 32 {
                    facts.instances.insert(s);
                }
            }
            for (k, v) in new.txt {
                if facts.txt.len() < 16 || facts.txt.contains_key(&k) {
                    facts.txt.insert(k, v);
                }
            }
        }
        if let Some(new) = heard.names.ssdp {
            let facts = entry.names.ssdp.get_or_insert_with(SsdpFacts::default);
            if facts.server.is_none() {
                facts.server = new.server;
            }
            for t in new.types {
                if facts.types.len() < 32 {
                    facts.types.insert(t);
                }
            }
        }
        if let Some(new) = heard.names.netbios {
            let status = entry.names.netbios.get_or_insert_with(NodeStatus::default);
            for name in new.names {
                if status.names.len() < 16 && !status.names.contains(&name) {
                    status.names.push(name);
                }
            }
        }
        true
    }
}

/// How the listener is doing, for Settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListenStatus {
    pub running: bool,
    /// Each protocol and address family tried, with the reason it could not
    /// listen.
    pub sockets: Vec<(String, Option<String>)>,
    /// Packets accepted and dropped (not local, or over the rate limit).
    pub accepted: u64,
    pub dropped: u64,
}

#[derive(Debug, Default)]
struct Counters {
    accepted: AtomicU64,
    dropped: AtomicU64,
}

/// The running listener thread. Stops when dropped.
#[derive(Debug)]
struct Listener {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    inbox: Arc<Mutex<Inbox>>,
    counters: Arc<Counters>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The group and port of each protocol.
fn groups(proto: Proto) -> (Ipv4Addr, Option<Ipv6Addr>, u16) {
    match proto {
        Proto::Mdns => (
            mdns::MDNS_V4,
            Some(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb)),
            mdns::MDNS_PORT,
        ),
        Proto::Ssdp => (
            ssdp::SSDP_V4,
            Some(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xc)),
            ssdp::SSDP_PORT,
        ),
        Proto::Llmnr => (
            Ipv4Addr::new(224, 0, 0, 252),
            Some(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 3)),
            5355,
        ),
        // Broadcasts only.
        Proto::NetBios => (Ipv4Addr::UNSPECIFIED, None, super::netbios::NETBIOS_PORT),
    }
}

fn reason(e: &wiresight_win::Error) -> String {
    match e {
        wiresight_win::Error::AccessDenied => "Windows keeps this port to itself".to_owned(),
        other => format!("could not listen: {other}"),
    }
}

/// Each socket tried, with the reason it could not listen.
type Report = Vec<(String, Option<String>)>;
/// The interfaces and addresses a listener was started on.
type Signature = Vec<(u32, Vec<(IpAddr, u8)>)>;

/// Open the sockets for `config` on the `included` networks.
fn open(config: &ListenConfig, included: &[LocalNetwork]) -> (Vec<(Proto, UdpSocket)>, Report) {
    let mut sockets = Vec::new();
    let mut report = Vec::new();
    let locals: Vec<Ipv4Addr> = included
        .iter()
        .flat_map(|n| n.addresses.iter())
        .filter_map(|(ip, _)| match ip {
            IpAddr::V4(v4) if is_private_scope(*ip) && !v4.is_loopback() => Some(*v4),
            _ => None,
        })
        .collect();
    let v6_interfaces: Vec<u32> = included
        .iter()
        .map(|n| n.ipv6_index)
        .filter(|&i| i != 0)
        .collect();
    let wanted = [
        (Proto::Mdns, config.mdns),
        (Proto::Ssdp, config.ssdp),
        (Proto::NetBios, config.netbios),
        (Proto::Llmnr, config.llmnr),
    ];
    for (proto, on) in wanted {
        if !on {
            continue;
        }
        let (group4, group6, port) = groups(proto);
        let label = format!("{} over IPv4", proto.label());
        match wiresight_win::bind_shared_udp(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))) {
            Ok(socket) => {
                let mut joined = group4.is_unspecified();
                for local in &locals {
                    joined |= socket.join_multicast_v4(&group4, local).is_ok();
                }
                if joined && socket.set_nonblocking(true).is_ok() {
                    sockets.push((proto, socket));
                    report.push((label, None));
                } else {
                    report.push((label, Some("could not join the group".to_owned())));
                }
            }
            Err(e) => report.push((label, Some(reason(&e)))),
        }
        let Some(group6) = group6.filter(|_| config.ipv6 && !v6_interfaces.is_empty()) else {
            continue;
        };
        let label = format!("{} over IPv6", proto.label());
        match wiresight_win::bind_shared_udp(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))) {
            Ok(socket) => {
                let mut joined = false;
                for &index in &v6_interfaces {
                    joined |= socket.join_multicast_v6(&group6, index).is_ok();
                }
                if joined && socket.set_nonblocking(true).is_ok() {
                    sockets.push((proto, socket));
                    report.push((label, None));
                } else {
                    report.push((label, Some("could not join the group".to_owned())));
                }
            }
            Err(e) => report.push((label, Some(reason(&e)))),
        }
    }
    (sockets, report)
}

/// The networks the listener accepts packets from, and this PC's own
/// addresses, which it ignores.
fn scope(included: &[LocalNetwork]) -> (Vec<IpNet>, BTreeSet<IpAddr>) {
    let attached = included
        .iter()
        .flat_map(|n| n.subnets.iter().copied())
        .collect();
    let own = included
        .iter()
        .flat_map(|n| n.addresses.iter().map(|a| a.0))
        .collect();
    (attached, own)
}

/// Accept a packet from `from` for processing: a private address on an
/// attached network, not this PC, within the rate limits.
fn accept(
    from: IpAddr,
    attached: &[IpNet],
    own: &BTreeSet<IpAddr>,
    guard: &mut FloodGuard,
    now: Instant,
) -> Option<IpAddr> {
    let from = match from {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(from, IpAddr::V4),
        v4 => v4,
    };
    if from.is_loopback()
        || own.contains(&from)
        || !is_private_scope(from)
        || check_target(from, attached).is_err()
    {
        return None;
    }
    guard.allow(from, now).then_some(from)
}

fn listen(
    sockets: Vec<(Proto, UdpSocket)>,
    included: Vec<LocalNetwork>,
    stop: Arc<AtomicBool>,
    inbox: Arc<Mutex<Inbox>>,
    counters: Arc<Counters>,
) {
    let (attached, own) = scope(&included);
    let mut guard = FloodGuard::new(Instant::now());
    let mut buf = vec![0u8; 9000];
    while !stop.load(Ordering::Relaxed) {
        let mut busy = false;
        for (proto, socket) in &sockets {
            // A bounded number per pass, so one busy socket cannot starve
            // the others or the stop flag.
            for _ in 0..64 {
                let Ok((n, from)) = socket.recv_from(&mut buf) else {
                    break;
                };
                busy = true;
                let Some(from) = accept(from.ip(), &attached, &own, &mut guard, Instant::now())
                else {
                    counters.dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                let kept = classify_packet(*proto, from, &buf[..n])
                    .is_some_and(|heard| lock(&inbox).add(from, *proto, heard));
                let counter = if kept {
                    &counters.accepted
                } else {
                    &counters.dropped
                };
                counter.fetch_add(1, Ordering::Relaxed);
            }
        }
        if !busy {
            std::thread::sleep(Duration::from_millis(30));
        }
    }
}

fn start(config: &ListenConfig, included: &[LocalNetwork]) -> (Option<Listener>, ListenStatus) {
    let (sockets, report) = open(config, included);
    let mut status = ListenStatus {
        sockets: report,
        ..Default::default()
    };
    if sockets.is_empty() {
        return (None, status);
    }
    let stop = Arc::new(AtomicBool::new(false));
    let inbox = Arc::new(Mutex::new(Inbox::default()));
    let counters = Arc::new(Counters::default());
    let (s, i, c, nets) = (
        stop.clone(),
        inbox.clone(),
        counters.clone(),
        included.to_vec(),
    );
    let thread = std::thread::Builder::new()
        .name("wiresight-listen".into())
        .spawn(move || listen(sockets, nets, s, i, c));
    match thread {
        Ok(thread) => {
            status.running = true;
            (
                Some(Listener {
                    stop,
                    thread: Some(thread),
                    inbox,
                    counters,
                }),
                status,
            )
        }
        Err(e) => {
            status
                .sockets
                .push(("Listener".into(), Some(e.to_string())));
            (None, status)
        }
    }
}

/// What changed in one [`Live::tick`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Tick {
    /// Something new to show.
    pub changed: bool,
    /// Worth saving the device history.
    pub save: bool,
}

/// How often the networks are checked for changes.
const NETWORK_CHECK: Duration = Duration::from_secs(5);
/// How often the neighbour table is re-read.
const NEIGHBOUR_CHECK: Duration = Duration::from_secs(10);
/// The device history is saved after passive changes at most this often.
const SAVE_EVERY: Duration = Duration::from_secs(600);
/// How often the discovery service should call [`Live::tick`].
pub(super) const TICK: Duration = Duration::from_secs(1);
/// Neighbour table rows remembered between looks at most.
const MAX_NEIGHBOURS: usize = 8192;

/// Passive listening and neighbour watching, driven by the discovery
/// service's thread.
#[derive(Debug)]
pub(super) struct Live {
    listener: Option<Listener>,
    /// The settings and networks the listener was started with.
    applied: Option<(ListenConfig, Signature)>,
    status: ListenStatus,
    networks_at: Option<Instant>,
    neighbours_at: Option<Instant>,
    /// Hardware address of each neighbour at the last look.
    known: HashMap<IpAddr, Mac>,
    grace_until: Instant,
    saved_at: Instant,
    dirty: bool,
}

impl Default for Live {
    fn default() -> Self {
        Live {
            listener: None,
            applied: None,
            status: ListenStatus::default(),
            networks_at: None,
            neighbours_at: None,
            known: HashMap::new(),
            grace_until: Instant::now(),
            saved_at: Instant::now(),
            dirty: false,
        }
    }
}

fn signature(networks: &[LocalNetwork]) -> Signature {
    let mut sig: Signature = networks
        .iter()
        .filter(|n| n.included)
        .map(|n| {
            let mut a = n.addresses.clone();
            a.sort();
            (n.if_index, a)
        })
        .collect();
    sig.sort();
    sig
}

impl Live {
    /// Whether anything runs that needs [`Live::tick`] called often.
    pub fn active(&self, config: &Config) -> bool {
        config.auto != AutoMode::Off && (config.listen.enabled || config.listen.watch_neighbours)
    }

    pub fn status(&self) -> ListenStatus {
        let mut status = self.status.clone();
        if let Some(listener) = &self.listener {
            status.accepted = listener.counters.accepted.load(Ordering::Relaxed);
            status.dropped = listener.counters.dropped.load(Ordering::Relaxed);
        }
        status
    }

    fn stop(&mut self) -> bool {
        let was = self.listener.is_some() || self.applied.is_some();
        self.listener = None;
        self.applied = None;
        self.status = ListenStatus::default();
        was
    }

    /// Check the networks, start or stop the listener, and put what was
    /// heard into `store`.
    pub fn tick(
        &mut self,
        config: &Config,
        networks: &mut Vec<LocalNetwork>,
        store: &mut Store,
        vendor: impl Fn(Mac) -> Option<String>,
    ) -> Tick {
        let mut tick = Tick::default();
        if !self.active(config) {
            tick.changed = self.stop();
            return tick;
        }
        let now = Instant::now();
        if self.networks_at.is_none_or(|t| now >= t + NETWORK_CHECK) {
            self.networks_at = Some(now);
            let fresh = read_networks(config);
            if signature(&fresh) != signature(networks) {
                *networks = fresh;
                tick.changed = true;
            }
        }
        let sig = signature(networks);
        let wanted = config.listen.enabled.then(|| (config.listen.clone(), sig));
        if wanted != self.applied {
            let restart_grace = wanted.is_some();
            self.listener = None;
            self.status = ListenStatus::default();
            let included: Vec<LocalNetwork> =
                networks.iter().filter(|n| n.included).cloned().collect();
            if let Some((listen, _)) = &wanted {
                let (listener, status) = start(listen, &included);
                self.listener = listener;
                self.status = status;
            }
            if restart_grace {
                self.grace_until = now + config.listen.grace();
            }
            self.applied = wanted;
            tick.changed = true;
        }

        let included: Vec<LocalNetwork> = networks.iter().filter(|n| n.included).cloned().collect();
        let (attached, own) = scope(&included);
        let mut round = Round {
            gateways: included
                .iter()
                .flat_map(|n| n.gateways.iter().copied())
                .collect(),
            own_macs: included.iter().filter_map(|n| n.mac).collect(),
            quiet: !config.listen.alert_new || now < self.grace_until,
            ..Default::default()
        };
        let heard = self
            .listener
            .as_ref()
            .map(|l| std::mem::take(&mut lock(&l.inbox).pending))
            .unwrap_or_default();
        let watch = config.listen.watch_neighbours
            && self
                .neighbours_at
                .is_none_or(|t| now >= t + NEIGHBOUR_CHECK);
        let rows = if watch || !heard.is_empty() {
            wiresight_win::neighbor_table().unwrap_or_default()
        } else {
            Vec::new()
        };
        let interfaces: BTreeSet<u32> = included
            .iter()
            .flat_map(|n| [n.if_index, n.ipv6_index])
            .filter(|&i| i != 0)
            .collect();
        let mut fresh_known: HashMap<IpAddr, Mac> = HashMap::new();
        for row in &rows {
            if !interfaces.contains(&row.if_index)
                || matches!(
                    row.state,
                    wiresight_win::NeighborState::Unreachable
                        | wiresight_win::NeighborState::Incomplete
                )
            {
                continue;
            }
            let Some(mac) = row.mac.map(Mac).filter(Mac::is_unicast) else {
                continue;
            };
            if check_target(row.ip, &attached).is_err() || row.ip.is_loopback() {
                continue;
            }
            if fresh_known.len() < MAX_NEIGHBOURS {
                fresh_known.insert(row.ip, mac);
            }
            // New in the table, or confirmed just now: a fresh sighting.
            let new = self.known.get(&row.ip) != Some(&mac);
            let reachable = row.state == wiresight_win::NeighborState::Reachable;
            if watch && (new || reachable) {
                round.observations.push(Observation {
                    ip: row.ip,
                    mac: Some(mac),
                    source: Source::Neighbors,
                    rtt_ms: None,
                    ttl: None,
                    if_index: row.if_index,
                });
            }
        }
        if watch {
            self.neighbours_at = Some(now);
            self.known = fresh_known.clone();
        }
        for (ip, pending) in heard {
            if !pending.present || own.contains(&ip) {
                continue;
            }
            let mac = fresh_known.get(&ip).or(self.known.get(&ip)).copied();
            // An IPv6 address joins a device only through its hardware
            // address or an address already known, so a privacy address is
            // never counted as a device of its own.
            if ip.is_ipv6() && mac.is_none() && store.device_by_ip(ip).is_none() {
                continue;
            }
            round.observations.push(Observation {
                ip,
                mac,
                source: Source::Passive,
                rtt_ms: None,
                ttl: None,
                if_index: 0,
            });
            let names = pending.names;
            if names.mdns.is_some() || names.ssdp.is_some() || names.netbios.is_some() {
                round.names.insert(ip, names);
            }
        }
        if !round.observations.is_empty() {
            ipv6::prepare(&mut round, &rows, &included, &config.listen);
        }
        if !round.observations.is_empty() {
            let at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            store.apply_round(at, &round, vendor);
            tick.changed = true;
            self.dirty = true;
        }
        if self.dirty && now >= self.saved_at + SAVE_EVERY {
            self.dirty = false;
            self.saved_at = now;
            tick.save = true;
        }
        tick
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    /// An unsolicited mDNS announcement, as a Chromecast sends on joining:
    /// a PTR for its service, then SRV, TXT and A records, with name
    /// compression.
    fn announcement(ttl: u32) -> Vec<u8> {
        let mut p = vec![
            0x00, 0x00, 0x84, 0x00, // id 0, response, authoritative
            0x00, 0x00, 0x00, 0x01, // no questions, 1 answer
            0x00, 0x00, 0x00, 0x03, // 3 additional
        ];
        let service_at = p.len();
        p.extend_from_slice(b"\x0b_googlecast\x04_tcp\x05local\x00");
        p.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01]);
        p.extend_from_slice(&ttl.to_be_bytes());
        let mut rdata = b"\x0bLiving Room".to_vec();
        rdata.extend_from_slice(&[0xC0, service_at as u8]);
        p.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        let instance_at = p.len();
        p.extend_from_slice(&rdata);
        // SRV -> chromecast.local:8009
        p.extend_from_slice(&[0xC0, instance_at as u8, 0x00, 0x21, 0x80, 0x01]);
        p.extend_from_slice(&ttl.to_be_bytes());
        let mut srv = vec![0, 0, 0, 0, 0x1F, 0x49];
        srv.extend_from_slice(b"\x0achromecast");
        srv.extend_from_slice(&[0xC0, (service_at + 17) as u8]); // "local"
        p.extend_from_slice(&(srv.len() as u16).to_be_bytes());
        p.extend_from_slice(&srv);
        // TXT md=Chromecast
        p.extend_from_slice(&[0xC0, instance_at as u8, 0x00, 0x10, 0x80, 0x01]);
        p.extend_from_slice(&ttl.to_be_bytes());
        let txt = b"\x0dmd=Chromecast";
        p.extend_from_slice(&(txt.len() as u16).to_be_bytes());
        p.extend_from_slice(txt);
        // A chromecast.local -> 192.168.1.44
        p.extend_from_slice(b"\x0achromecast\x05local\x00\x00\x01\x80\x01");
        p.extend_from_slice(&ttl.to_be_bytes());
        p.extend_from_slice(&[0x00, 0x04, 192, 168, 1, 44]);
        p
    }

    const NOTIFY_ALIVE: &[u8] = b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.168.1.40:8060/\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\nSERVER: Roku/12.5 UPnP/1.0 Roku/12.5\r\nUSN: uuid:roku:ecp:X0001::upnp:rootdevice\r\n\r\n";
    const NOTIFY_BYEBYE: &[u8] = b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nNTS: ssdp:byebye\r\nUSN: uuid:roku:ecp:X0001::upnp:rootdevice\r\n\r\n";

    #[test]
    fn hears_an_mdns_announcement() {
        let from = ip("192.168.1.44");
        let heard = classify_packet(Proto::Mdns, from, &announcement(120)).expect("heard");
        assert!(!heard.goodbye);
        let facts = heard.names.mdns.expect("facts");
        assert_eq!(facts.hostname.as_deref(), Some("chromecast"));
        assert!(facts.services.contains("_googlecast._tcp"));
        assert!(facts.instances.contains("Living Room"));
        assert_eq!(facts.txt.get("md").map(String::as_str), Some("Chromecast"));
        // The same records with a time to live of zero: a goodbye.
        let bye = classify_packet(Proto::Mdns, from, &announcement(0)).expect("heard");
        assert!(bye.goodbye);
        // A query shows the sender exists, without facts.
        let query = mdns::build_query(0, &[("_services._dns-sd._udp.local", 12)]);
        let asked = classify_packet(Proto::Mdns, from, &query).expect("query");
        assert!(asked.names.mdns.is_none() && !asked.goodbye);
        // Every truncation and corruption is handled without panicking.
        let packet = announcement(120);
        for cut in 0..packet.len() {
            let _ = classify_packet(Proto::Mdns, from, &packet[..cut]);
            let _ = mdns_goodbye(&packet[..cut]);
        }
        for i in 0..packet.len() {
            let mut bad = packet.clone();
            bad[i] ^= 0xFF;
            let _ = classify_packet(Proto::Mdns, from, &bad);
            let _ = mdns_goodbye(&bad);
        }
    }

    #[test]
    fn hears_ssdp_notify_alive_and_byebye() {
        let from = ip("192.168.1.40");
        let alive = classify_packet(Proto::Ssdp, from, NOTIFY_ALIVE).expect("alive");
        assert!(!alive.goodbye);
        let facts = alive.names.ssdp.expect("facts");
        assert_eq!(
            facts.server.as_deref(),
            Some("Roku/12.5 UPnP/1.0 Roku/12.5")
        );
        assert!(facts.types.contains("upnp:rootdevice"));
        // Nothing is fetched: no description.
        assert!(facts.upnp.is_none() && facts.locations.is_empty());
        let bye = classify_packet(Proto::Ssdp, from, NOTIFY_BYEBYE).expect("byebye");
        assert!(bye.goodbye && bye.names.ssdp.is_none());
        let search = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\n\r\n";
        assert!(classify_packet(Proto::Ssdp, from, search).is_some());
        assert!(classify_packet(Proto::Ssdp, from, b"GET / HTTP/1.1\r\n\r\n").is_none());
        assert!(classify_packet(Proto::Ssdp, from, &[0xFF; 9000]).is_none());
    }

    #[test]
    fn hears_netbios_registrations_and_llmnr_queries() {
        // A name registration for DESKTOP-42<00>, unique.
        let mut p = vec![0x12, 0x34, 0x29, 0x10, 0, 1, 0, 0, 0, 0, 0, 1];
        p.push(0x20);
        let mut raw = [b' '; 16];
        raw[..10].copy_from_slice(b"DESKTOP-42");
        raw[15] = 0x00;
        for b in raw {
            p.push(b'A' + (b >> 4));
            p.push(b'A' + (b & 0x0F));
        }
        p.push(0);
        p.extend_from_slice(&[0, 0x20, 0, 1]);
        p.extend_from_slice(&[0xC0, 0x0C, 0, 0x20, 0, 1, 0, 0, 0x0E, 0x10, 0, 6]);
        p.extend_from_slice(&[0x00, 0x00, 192, 168, 1, 50]);
        let heard = classify_packet(Proto::NetBios, ip("192.168.1.50"), &p).expect("heard");
        let status = heard.names.netbios.expect("names");
        assert_eq!(status.computer_name(), Some("DESKTOP-42"));
        // A group registration is the workgroup.
        let mut group = p.clone();
        let flags_at = 12 + 34 + 4 + 12;
        group[flags_at] = 0x80;
        let heard = classify_packet(Proto::NetBios, ip("192.168.1.50"), &group).expect("heard");
        assert_eq!(
            heard.names.netbios.expect("names").workgroup(),
            Some("DESKTOP-42")
        );
        for cut in 0..p.len() {
            let _ = classify_packet(Proto::NetBios, ip("192.168.1.50"), &p[..cut]);
        }
        // LLMNR: a query proves the sender exists; an answer is ignored.
        let query = mdns::build_query(7, &[("printer", 1)]);
        assert!(classify_packet(Proto::Llmnr, ip("192.168.1.9"), &query).is_some());
        let mut answer = query.clone();
        answer[2] |= 0x80;
        assert!(classify_packet(Proto::Llmnr, ip("192.168.1.9"), &answer).is_none());
        assert!(classify_packet(Proto::Llmnr, ip("192.168.1.9"), &[0; 5]).is_none());
    }

    #[test]
    fn flood_guard_bounds_work_and_memory() {
        let start = Instant::now();
        let mut guard = FloodGuard::new(start);
        let attacker = ip("192.168.1.66");
        // One sender sending ten thousand packets in a second.
        let allowed = (0..10_000).filter(|_| guard.allow(attacker, start)).count();
        assert_eq!(allowed, MAX_PER_SENDER as usize);
        // Many senders (spoofed addresses): bounded in total.
        let allowed = (0..60_000u32)
            .filter(|i| {
                let ip = IpAddr::V4(Ipv4Addr::new(10, (i >> 16) as u8, (i >> 8) as u8, *i as u8));
                guard.allow(ip, start)
            })
            .count();
        assert!(allowed <= MAX_PER_SECOND as usize);
        assert!(guard.senders.len() <= MAX_SENDERS);
        // A second later the budget is back.
        assert!(guard.allow(attacker, start + Duration::from_secs(1)));

        // The inbox holds a bounded number of devices, and bounded facts.
        let mut inbox = Inbox::default();
        for i in 0..5000u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0A00_0000 | i));
            inbox.add(ip, Proto::Llmnr, Heard::default());
        }
        assert_eq!(inbox.pending.len(), MAX_PENDING);
        let one = ip("10.0.0.1");
        for i in 0..1000 {
            let mut facts = MdnsFacts::default();
            facts.services.insert(format!("_s{i}._tcp"));
            facts.instances.insert(format!("i{i}"));
            facts.txt.insert(format!("k{i}"), "v".into());
            let heard = Heard {
                goodbye: false,
                names: NameFacts {
                    mdns: Some(facts),
                    ..Default::default()
                },
            };
            inbox.add(one, Proto::Mdns, heard);
        }
        let facts = inbox.pending[&one].names.mdns.as_ref().expect("facts");
        assert!(facts.services.len() <= 64 && facts.instances.len() <= 32);
        assert!(facts.txt.len() <= 16);
    }

    #[test]
    fn accepts_only_local_private_senders() {
        let attached: Vec<IpNet> = vec![
            "192.168.1.0/24".parse().expect("net"),
            "fe80::/64".parse().expect("net"),
            "2a01:db8:1:2::/64".parse().expect("net"),
        ];
        let own: BTreeSet<IpAddr> = [ip("192.168.1.10")].into();
        let mut guard = FloodGuard::new(Instant::now());
        let now = Instant::now();
        let mut ok = |s: &str| accept(ip(s), &attached, &own, &mut guard, now).is_some();
        assert!(ok("192.168.1.44"));
        assert!(ok("fe80::1"));
        assert!(ok("::ffff:192.168.1.45"));
        // Public (even on-link IPv6), other networks, this PC, broadcast.
        assert!(!ok("2a01:db8:1:2::5"));
        assert!(!ok("8.8.8.8"));
        assert!(!ok("10.0.0.5"));
        assert!(!ok("192.168.1.10"));
        assert!(!ok("192.168.1.255"));
        assert!(!ok("127.0.0.1"));
    }

    #[test]
    fn passive_sightings_reach_the_store_quietly_in_the_grace_period() {
        let mut store = Store::default();
        let seen = |ip: &str, source| Observation {
            ip: ip.parse().expect("ip"),
            mac: None,
            source,
            rtt_ms: None,
            ttl: None,
            if_index: 0,
        };
        store.apply_round(
            100,
            &Round {
                observations: vec![seen("192.168.1.1", Source::Neighbors)],
                ..Default::default()
            },
            |_| None,
        );
        let quiet = Round {
            observations: vec![seen("192.168.1.44", Source::Passive)],
            quiet: true,
            ..Default::default()
        };
        assert!(store.apply_round(200, &quiet, |_| None).is_empty());
        let device = store.device_by_ip(ip("192.168.1.44")).expect("device");
        assert!(device.sources.contains(&Source::Passive));
        assert_eq!(Source::Passive.label(), "heard passively");
        let loud = Round {
            observations: vec![seen("192.168.1.45", Source::Passive)],
            ..Default::default()
        };
        assert_eq!(store.apply_round(300, &loud, |_| None).len(), 1);
    }

    #[test]
    fn settings_load_from_older_files() {
        let config: Config = serde_json::from_str("{\"auto\":\"Passive\"}").expect("json");
        assert_eq!(config.listen, ListenConfig::default());
        let listen: ListenConfig = serde_json::from_str("{\"mdns\":false}").expect("json");
        assert!(!listen.mdns && listen.enabled && listen.alert_new);
        assert_eq!(listen.alert_grace_secs, 60);
    }

    #[test]
    #[ignore = "listens on the real local network for a few seconds; run by hand"]
    fn listens_on_the_lan() {
        let config = Config::default();
        let networks = read_networks(&config);
        let included: Vec<LocalNetwork> = networks.iter().filter(|n| n.included).cloned().collect();
        let (listener, status) = start(&config.listen, &included);
        for (what, problem) in &status.sockets {
            println!("{what}: {}", problem.as_deref().unwrap_or("listening"));
        }
        let listener = listener.expect("listening");
        std::thread::sleep(Duration::from_secs(20));
        let inbox = lock(&listener.inbox);
        for (ip, pending) in &inbox.pending {
            println!("{ip} {:?} {:?}", pending.protocols, pending.names.mdns);
        }
        println!(
            "accepted {} dropped {}",
            listener.counters.accepted.load(Ordering::Relaxed),
            listener.counters.dropped.load(Ordering::Relaxed)
        );
    }
}
