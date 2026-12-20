//! Devices seen on the local network, their history, and the changes worth
//! telling the user about: new devices, a router whose hardware address
//! changed, two devices claiming one address (a sign of ARP spoofing), and
//! newly opened ports.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use wiresight_core::Severity;

use super::banner::PortDetail;
use super::computer::ComputerDetails;
use super::device_api::DeviceFacts;
use super::identity::{self, Identity, NameSource, Strictness};
use super::mdns::MdnsFacts;
use super::net::Mac;
use super::netbios::NodeStatus;
use super::services::{in_ranges, to_ranges};
use super::ssdp::SsdpFacts;
use super::ssdp::UpnpInfo;

/// Devices kept at most; the longest unseen go first.
const MAX_DEVICES: usize = 4096;
/// Events kept at most.
pub const MAX_EVENTS: usize = 500;
/// Port scans remembered per device.
const MAX_SCANS: usize = 20;
/// Addresses remembered per device.
const MAX_ADDRESSES: usize = 16;
/// The same warning about the same address is not repeated within this
/// many seconds.
const REPEAT_AFTER: u64 = 3600;
/// Online sessions remembered per device; the oldest go first.
const MAX_SESSIONS: usize = 2000;
/// Stretches of time Wiresight was watching, remembered at most.
const MAX_WATCHED: usize = 5000;
/// Sightings this far apart (seconds) or closer belong to one session
/// unless the store is told otherwise ([`Store::set_gap`]).
pub const DEFAULT_GAP: u64 = 20 * 60;

/// How a device was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Source {
    /// Windows' neighbour (ARP) table: this PC exchanged packets with it.
    Neighbors,
    Ping,
    Arp,
    Tcp,
    Mdns,
    Ssdp,
    NetBios,
    PortScan,
    ThisPc,
    /// Heard announcing itself (mDNS, SSDP, NetBIOS, LLMNR) without being
    /// asked.
    Passive,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Source::Neighbors => "neighbour table",
            Source::Ping => "ping",
            Source::Arp => "ARP",
            Source::Tcp => "TCP probe",
            Source::Mdns => "Bonjour (mDNS)",
            Source::Ssdp => "UPnP",
            Source::NetBios => "NetBIOS",
            Source::PortScan => "port scan",
            Source::ThisPc => "this PC",
            Source::Passive => "heard passively",
        }
    }

    /// Sources that report the hardware address actually answering for an
    /// IP address on the link.
    fn link_layer(self) -> bool {
        matches!(self, Source::Neighbors | Source::Arp)
    }
}

/// One sighting of a device.
#[derive(Debug, Clone, PartialEq)]
pub struct Observation {
    pub ip: IpAddr,
    pub mac: Option<Mac>,
    pub source: Source,
    pub rtt_ms: Option<f32>,
    pub ttl: Option<u8>,
    /// Interface it was seen on; zero when unknown.
    pub if_index: u32,
}

/// Names and descriptions a device gave for itself during one round.
#[derive(Debug, Clone, Default)]
pub struct NameFacts {
    pub dns: Option<String>,
    pub mdns: Option<MdnsFacts>,
    pub netbios: Option<NodeStatus>,
    pub ssdp: Option<SsdpFacts>,
    /// The name it answered to over LLMNR.
    pub llmnr: Option<String>,
}

/// Everything one discovery round found.
#[derive(Debug, Clone, Default)]
pub struct Round {
    pub observations: Vec<Observation>,
    pub names: HashMap<IpAddr, NameFacts>,
    /// Default gateways of the networks looked at.
    pub gateways: Vec<IpAddr>,
    /// This PC's own hardware addresses.
    pub own_macs: Vec<Mac>,
    /// Raise no new-device events for this round (passive sightings while
    /// such alerts are off or in their grace period).
    pub quiet: bool,
    /// Fold new private-address devices into known ones under this rule.
    pub merge: Option<Strictness>,
}

/// An open port on a device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenPort {
    pub port: u16,
    pub first_seen: u64,
    pub last_seen: u64,
    pub detail: PortDetail,
}

/// One port scan of one device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanRecord {
    pub at: u64,
    /// Which list of ports: "Quick", "Standard", "Full" or "Custom".
    pub preset: String,
    /// Ports covered, as ranges.
    pub covered: Vec<(u16, u16)>,
    pub open: Vec<u16>,
    /// Open now, closed in the previous scan that covered them.
    pub opened: Vec<u16>,
    /// Closed now, open before.
    pub closed: Vec<u16>,
    /// False when the scan was cancelled part-way.
    pub complete: bool,
}

impl ScanRecord {
    pub fn covered_count(&self) -> u32 {
        self.covered
            .iter()
            .map(|&(a, b)| u32::from(b) - u32::from(a) + 1)
            .sum()
    }
}

/// An address a device used, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressSeen {
    pub ip: IpAddr,
    pub first: u64,
    pub last: u64,
}

/// A stretch of time: a device online without a break, or Wiresight
/// watching the network. `end` is the last moment it was seen, so a
/// session still open when Wiresight closed ends at the last sighting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    /// Unix seconds.
    pub start: u64,
    pub end: u64,
    /// The address the device used, when known.
    #[serde(default)]
    pub ip: Option<IpAddr>,
}

impl Session {
    pub fn seconds(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// The part of the session inside `from..=to`, if any.
    pub fn clip(&self, from: u64, to: u64) -> Option<(u64, u64)> {
        let (a, b) = (self.start.max(from), self.end.min(to));
        (a <= b).then_some((a, b))
    }
}

/// Extend the last session to `now`, or start a new one after a gap
/// longer than `gap` or when the address changed.
fn extend_sessions(list: &mut Vec<Session>, now: u64, ip: Option<IpAddr>, gap: u64, cap: usize) {
    if let Some(last) = list.last_mut() {
        if now <= last.end {
            // Already covered (or the clock went back): nothing new.
            if last.ip.is_none() {
                last.ip = ip;
            }
            return;
        }
        let moved = matches!((last.ip, ip), (Some(a), Some(b)) if a != b);
        if now - last.end <= gap && !moved {
            last.end = now;
            if last.ip.is_none() {
                last.ip = ip;
            }
            return;
        }
    }
    list.push(Session {
        start: now,
        end: now,
        ip,
    });
    if list.len() > cap {
        let extra = list.len() - cap;
        list.drain(..extra);
    }
}

/// Sort sessions and join the ones that overlap.
fn merge_sessions(list: &mut Vec<Session>) {
    list.sort_by_key(|s| (s.start, s.end));
    let mut out: Vec<Session> = Vec::with_capacity(list.len());
    for s in list.drain(..) {
        match out.last_mut() {
            Some(last) if s.start <= last.end => {
                last.end = last.end.max(s.end);
                if last.ip.is_none() {
                    last.ip = s.ip;
                }
            }
            _ => out.push(s),
        }
    }
    *list = out;
}

/// Seconds covered by `list` inside `from..to`.
pub fn seconds_within(list: &[Session], from: u64, to: u64) -> u64 {
    list.iter()
        .filter_map(|s| s.clip(from, to))
        .map(|(a, b)| b - a)
        .sum()
}

/// A device on the local network.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Device {
    /// Stable identity: `mac:<address>` when the hardware address is known,
    /// otherwise `ip:<address>`.
    pub key: String,
    pub mac: Option<Mac>,
    /// Current address (IPv4 when it has one).
    pub ip: Option<IpAddr>,
    /// Other current addresses, mostly IPv6.
    pub other_ips: Vec<IpAddr>,
    pub first_seen: u64,
    pub last_seen: u64,
    /// The user's own name for it.
    pub label: Option<String>,
    pub dns_name: Option<String>,
    pub mdns_name: Option<String>,
    pub netbios_name: Option<String>,
    pub workgroup: Option<String>,
    pub mdns_services: BTreeSet<String>,
    pub mdns_instances: BTreeSet<String>,
    pub mdns_txt: BTreeMap<String, String>,
    pub upnp: Option<UpnpInfo>,
    pub ssdp_types: BTreeSet<String>,
    pub ports: BTreeMap<u16, OpenPort>,
    pub scans: Vec<ScanRecord>,
    pub ip_history: Vec<AddressSeen>,
    pub sources: BTreeSet<Source>,
    pub rtt_ms: Option<f32>,
    pub ttl: Option<u8>,
    pub gateway: bool,
    pub this_pc: bool,
    pub if_index: u32,
    /// When it was online, oldest first: one entry per unbroken stretch of
    /// sightings. Kept as long as the device history.
    pub presence: Vec<Session>,
    /// More names, what it announces, and devices merged into it.
    pub ident: Identity,
    /// What it said when asked directly (smart-device information pages).
    pub asked: DeviceFacts,
    /// What it said about itself over SMB, SSH, Remote Desktop and SNMP.
    pub computer: ComputerDetails,
}

impl Device {
    fn new(key: String, now: u64) -> Self {
        Device {
            key,
            first_seen: now,
            last_seen: now,
            ..Default::default()
        }
    }

    /// The best name known: the user's own, then what the device calls
    /// itself.
    pub fn name(&self) -> Option<&str> {
        identity::best_name(self, &NameSource::DEFAULT_ORDER).map(|(_, name)| name)
    }

    /// Every address it has now.
    pub fn addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.ip.into_iter().chain(self.other_ips.iter().copied())
    }

    pub fn has_ip(&self, ip: IpAddr) -> bool {
        self.ip == Some(ip) || self.other_ips.contains(&ip)
    }

    /// Seen within `window` seconds of `now`.
    pub fn online(&self, now: u64, window: u64) -> bool {
        now.saturating_sub(self.last_seen) <= window
    }

    pub fn last_scan(&self) -> Option<&ScanRecord> {
        self.scans.last()
    }

    /// Note that it was seen at `now`.
    fn mark_present(&mut self, now: u64, gap: u64) {
        extend_sessions(&mut self.presence, now, self.ip, gap, MAX_SESSIONS);
    }

    /// The session going on at `now`: the latest one, if it was seen within
    /// `window` seconds.
    pub fn current_session(&self, now: u64, window: u64) -> Option<&Session> {
        self.presence
            .last()
            .filter(|s| now.saturating_sub(s.end) <= window)
    }

    /// Seconds online inside `from..to`.
    pub fn online_seconds(&self, from: u64, to: u64) -> u64 {
        seconds_within(&self.presence, from, to)
    }

    fn note_address(&mut self, ip: IpAddr, now: u64) {
        match self.ip_history.iter_mut().find(|a| a.ip == ip) {
            Some(seen) => seen.last = now,
            None => {
                self.ip_history.push(AddressSeen {
                    ip,
                    first: now,
                    last: now,
                });
                if self.ip_history.len() > MAX_ADDRESSES {
                    // Forget the address used longest ago.
                    if let Some(oldest) = self
                        .ip_history
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, a)| a.last)
                        .map(|(i, _)| i)
                    {
                        self.ip_history.remove(oldest);
                    }
                }
            }
        }
    }

    pub(crate) fn absorb(&mut self, other: Device) {
        self.first_seen = self.first_seen.min(other.first_seen);
        self.last_seen = self.last_seen.max(other.last_seen);
        self.label = self.label.take().or(other.label);
        self.dns_name = self.dns_name.take().or(other.dns_name);
        self.mdns_name = self.mdns_name.take().or(other.mdns_name);
        self.netbios_name = self.netbios_name.take().or(other.netbios_name);
        self.workgroup = self.workgroup.take().or(other.workgroup);
        self.upnp = self.upnp.take().or(other.upnp);
        self.mdns_services.extend(other.mdns_services);
        self.mdns_instances.extend(other.mdns_instances);
        for (k, v) in other.mdns_txt {
            self.mdns_txt.entry(k).or_insert(v);
        }
        self.ssdp_types.extend(other.ssdp_types);
        for (port, open) in other.ports {
            self.ports.entry(port).or_insert(open);
        }
        if self.scans.is_empty() {
            self.scans = other.scans;
        }
        for seen in other.ip_history {
            if !self.ip_history.iter().any(|a| a.ip == seen.ip)
                && self.ip_history.len() < MAX_ADDRESSES
            {
                self.ip_history.push(seen);
            }
        }
        self.sources.extend(other.sources);
        self.ident.absorb(other.ident);
        self.asked.absorb(other.asked);
        self.computer.absorb(other.computer);
        self.presence.extend(other.presence);
        merge_sessions(&mut self.presence);
        if self.presence.len() > MAX_SESSIONS {
            let extra = self.presence.len() - MAX_SESSIONS;
            self.presence.drain(..extra);
        }
    }

    fn apply_names(&mut self, facts: &NameFacts) {
        if let Some(dns) = &facts.dns {
            self.dns_name = Some(dns.clone());
        }
        if let Some(name) = &facts.llmnr {
            self.ident.llmnr_name = Some(name.clone());
        }
        if let Some(mdns) = &facts.mdns {
            if let Some(host) = &mdns.hostname {
                self.mdns_name = Some(host.clone());
            }
            self.mdns_services
                .extend(mdns.services.iter().take(64).cloned());
            self.mdns_instances
                .extend(mdns.instances.iter().take(32).cloned());
            for (k, v) in &mdns.txt {
                self.mdns_txt.insert(k.clone(), v.clone());
            }
            for (service, values) in &mdns.service_txt {
                if self.ident.txt.len() < 16 || self.ident.txt.contains_key(service) {
                    self.ident.txt.insert(service.clone(), values.clone());
                }
            }
            self.sources.insert(Source::Mdns);
        }
        if let Some(nb) = &facts.netbios {
            if let Some(name) = nb.computer_name() {
                self.netbios_name = Some(name.to_owned());
            }
            if let Some(group) = nb.workgroup() {
                self.workgroup = Some(group.to_owned());
            }
            self.ident.netbios_names = nb.names.iter().take(32).cloned().collect();
            self.sources.insert(Source::NetBios);
        }
        if let Some(ssdp) = &facts.ssdp {
            if let Some(info) = &ssdp.upnp {
                self.upnp = Some(info.clone());
            } else if self.upnp.is_none() && ssdp.server.is_some() {
                self.upnp = Some(UpnpInfo {
                    server: ssdp.server.clone(),
                    ..Default::default()
                });
            }
            self.ssdp_types.extend(ssdp.types.iter().take(32).cloned());
            self.sources.insert(Source::Ssdp);
        }
    }
}

/// Something that changed on the network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventKind {
    /// A device never seen before joined the network.
    NewDevice {
        ip: Option<IpAddr>,
        mac: Option<Mac>,
        vendor: Option<String>,
    },
    /// The router now answers from a different hardware address. Normal
    /// after replacing the router; otherwise a possible sign of someone
    /// intercepting traffic (ARP spoofing).
    GatewayMacChanged { gateway: IpAddr, old: Mac, new: Mac },
    /// Two or more hardware addresses answer for one IP address.
    ArpConflict { ip: IpAddr, macs: Vec<Mac> },
    /// Another address on the network uses the router's hardware address.
    GatewayMacShared {
        gateway: IpAddr,
        mac: Mac,
        other: IpAddr,
    },
    /// A port is open that was closed in the previous scan.
    PortOpened { ip: IpAddr, port: u16 },
    /// A port that was open is now closed.
    PortClosed { ip: IpAddr, port: u16 },
    /// A device moved to another IP address.
    AddressChanged { old: IpAddr, new: IpAddr },
    /// Router port forwards, watched devices' pings and risky services.
    Guard(super::guard::GuardEvent),
}

/// A change on the network, for the device history and for alerts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Increases by one per event; lets several readers each keep their
    /// place with [`super::Discovery::events_since`].
    pub id: u64,
    /// Unix seconds.
    pub at: u64,
    /// Key of the device it concerns.
    pub device: Option<String>,
    pub kind: EventKind,
}

impl Event {
    /// How much it matters. `None` is informational only.
    pub fn severity(&self) -> Option<Severity> {
        match &self.kind {
            EventKind::NewDevice { .. } => Some(Severity::Notice),
            EventKind::GatewayMacChanged { .. } | EventKind::ArpConflict { .. } => {
                Some(Severity::Alert)
            }
            EventKind::GatewayMacShared { .. } | EventKind::PortOpened { .. } => {
                Some(Severity::Warning)
            }
            EventKind::PortClosed { .. } | EventKind::AddressChanged { .. } => None,
            EventKind::Guard(e) => e.severity(),
        }
    }

    /// A sign that someone may be interfering with the network.
    pub fn is_anomaly(&self) -> bool {
        matches!(
            self.kind,
            EventKind::GatewayMacChanged { .. }
                | EventKind::ArpConflict { .. }
                | EventKind::GatewayMacShared { .. }
        )
    }

    pub fn title(&self) -> String {
        match &self.kind {
            EventKind::NewDevice { ip, vendor, .. } => {
                let what = vendor
                    .as_deref()
                    .map_or("New device".to_owned(), |v| format!("New {v} device"));
                match ip {
                    Some(ip) => format!("{what} on the network at {ip}"),
                    None => format!("{what} on the network"),
                }
            }
            EventKind::GatewayMacChanged { gateway, .. } => {
                format!("Router {gateway} changed its hardware address")
            }
            EventKind::ArpConflict { ip, macs } => {
                format!("{} devices answer for {ip}", macs.len())
            }
            EventKind::GatewayMacShared { other, .. } => {
                format!("{other} uses the router's hardware address")
            }
            EventKind::PortOpened { ip, port } => format!("Port {port} newly open on {ip}"),
            EventKind::PortClosed { ip, port } => format!("Port {port} closed on {ip}"),
            EventKind::AddressChanged { old, new } => format!("Device moved from {old} to {new}"),
            EventKind::Guard(e) => e.title(),
        }
    }

    pub fn detail(&self) -> String {
        match &self.kind {
            EventKind::NewDevice { mac, .. } => {
                let random = mac.is_some_and(|m| m.is_locally_administered());
                let mut text = "A device Wiresight has not seen before joined your network. \
                     If you do not recognise it, check your Wi-Fi password and the \
                     router's list of connected devices."
                    .to_owned();
                if random {
                    text.push_str(
                        " It uses a private (randomised) hardware address, as phones and \
                         laptops do, so a known device may show up as new after a reset.",
                    );
                }
                text
            }
            EventKind::GatewayMacChanged { old, new, .. } => format!(
                "The router used to answer from {old} and now answers from {new}. That is \
                 expected if the router was replaced or reset. Otherwise another device \
                 may be pretending to be the router to read your traffic (ARP spoofing)."
            ),
            EventKind::ArpConflict { macs, .. } => format!(
                "Hardware addresses {} all claim this IP address. Two devices set to the \
                 same address cause this, but so does a device impersonating another one \
                 (ARP spoofing).",
                macs.iter()
                    .map(Mac::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            EventKind::GatewayMacShared { mac, gateway, .. } => format!(
                "This address answers from {mac}, the same hardware address as the router \
                 {gateway}. Some routers have more than one address, which is harmless; \
                 it is also what an ARP spoofing attack looks like."
            ),
            EventKind::PortOpened { port, .. } => {
                let service = super::services::lookup(*port)
                    .map_or(String::new(), |s| format!(" ({})", s.description));
                format!(
                    "Port {port}{service} did not answer in the previous scan and answers now. \
                     A program or setting on the device started accepting connections."
                )
            }
            EventKind::PortClosed { port, .. } => {
                format!("Port {port} answered in the previous scan and no longer does.")
            }
            EventKind::AddressChanged { .. } => {
                "The network gave this device a different address, which is routine.".to_owned()
            }
            EventKind::Guard(e) => e.detail(),
        }
    }
}

/// All devices and events, saved between runs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Store {
    pub devices: Vec<Device>,
    /// Hardware address each router last answered from.
    pub gateway_macs: Vec<(IpAddr, Mac)>,
    pub events: VecDeque<Event>,
    pub next_event: u64,
    /// The first round has run: devices found from now on are new.
    pub baseline: bool,
    /// When each warning was last raised, so it is not repeated.
    pub raised: Vec<(String, u64)>,
    /// When Wiresight was looking at the network (discovery rounds), so a
    /// device's offline time can be told from time nobody was watching.
    pub watched: Vec<Session>,
    /// Sightings this far apart or closer count as one session. Not saved;
    /// set from the settings.
    #[serde(skip)]
    pub gap: u64,
}

impl Store {
    pub fn load(file: &Path) -> Self {
        std::fs::read(file)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Store>(&bytes).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, file: &Path) -> std::io::Result<()> {
        let bytes = serde_json::to_vec(self).map_err(std::io::Error::other)?;
        crate::config::write_atomic(file, &bytes)
    }

    /// Sightings `gap` seconds apart or closer count as one session.
    pub fn set_gap(&mut self, gap: u64) {
        self.gap = gap;
    }

    fn gap(&self) -> u64 {
        if self.gap == 0 { DEFAULT_GAP } else { self.gap }
    }

    pub fn device(&self, key: &str) -> Option<&Device> {
        self.devices.iter().find(|d| d.key == key)
    }

    pub fn device_by_ip(&self, ip: IpAddr) -> Option<&Device> {
        self.devices
            .iter()
            .filter(|d| d.has_ip(ip))
            .max_by_key(|d| d.last_seen)
    }

    fn index_by_ip(&self, ip: IpAddr) -> Option<usize> {
        self.devices
            .iter()
            .enumerate()
            .filter(|(_, d)| d.has_ip(ip))
            .max_by_key(|(_, d)| (d.mac.is_some(), d.last_seen))
            .map(|(i, _)| i)
    }

    fn push_event(
        &mut self,
        at: u64,
        device: Option<String>,
        kind: EventKind,
        out: &mut Vec<Event>,
    ) {
        self.next_event += 1;
        let event = Event {
            id: self.next_event,
            at,
            device,
            kind,
        };
        self.events.push_back(event.clone());
        while self.events.len() > MAX_EVENTS {
            self.events.pop_front();
        }
        out.push(event);
    }

    /// Keep events noticed elsewhere (the guard) in the history.
    pub fn record(&mut self, at: u64, events: Vec<(Option<String>, EventKind)>) -> Vec<Event> {
        let mut out = Vec::new();
        for (device, kind) in events.into_iter().take(MAX_EVENTS) {
            self.push_event(at, device, kind, &mut out);
        }
        out
    }

    /// True (and remembered) unless the same warning was raised recently.
    fn should_raise(&mut self, key: String, now: u64) -> bool {
        self.raised
            .retain(|(_, at)| now.saturating_sub(*at) < REPEAT_AFTER);
        if self.raised.iter().any(|(k, _)| *k == key) {
            return false;
        }
        self.raised.push((key, now));
        true
    }

    /// Merge one discovery round. Returns the events it raised.
    pub fn apply_round(
        &mut self,
        now: u64,
        round: &Round,
        vendor: impl Fn(Mac) -> Option<String>,
    ) -> Vec<Event> {
        let mut events = Vec::new();
        let gap = self.gap();
        extend_sessions(&mut self.watched, now, None, gap, MAX_WATCHED);

        // Two hardware addresses answering for one IPv4 address on one link.
        let mut answering: BTreeMap<(IpAddr, u32), BTreeSet<Mac>> = BTreeMap::new();
        for obs in &round.observations {
            if let (Some(mac), true, IpAddr::V4(_)) = (obs.mac, obs.source.link_layer(), obs.ip) {
                answering
                    .entry((obs.ip, obs.if_index))
                    .or_default()
                    .insert(mac);
            }
        }
        for ((ip, _), macs) in &answering {
            if macs.len() > 1 && self.should_raise(format!("conflict:{ip}"), now) {
                let device = self.device_by_ip(*ip).map(|d| d.key.clone());
                self.push_event(
                    now,
                    device,
                    EventKind::ArpConflict {
                        ip: *ip,
                        macs: macs.iter().copied().collect(),
                    },
                    &mut events,
                );
            }
        }

        // The router's hardware address.
        for &gateway in &round.gateways {
            let Some((&(_, link), macs)) = answering.iter().find(|((ip, _), _)| *ip == gateway)
            else {
                continue;
            };
            let Some(&mac) = macs.iter().next() else {
                continue;
            };
            if macs.len() == 1 {
                let known = self.gateway_macs.iter().position(|(ip, _)| *ip == gateway);
                match known {
                    Some(i) if self.gateway_macs[i].1 != mac => {
                        let old = self.gateway_macs[i].1;
                        self.gateway_macs[i].1 = mac;
                        self.push_event(
                            now,
                            Some(format!("mac:{mac}")),
                            EventKind::GatewayMacChanged {
                                gateway,
                                old,
                                new: mac,
                            },
                            &mut events,
                        );
                    }
                    Some(_) => {}
                    None => self.gateway_macs.push((gateway, mac)),
                }
            }
            for ((other, other_link), other_macs) in &answering {
                if *other != gateway
                    && *other_link == link
                    && other_macs.contains(&mac)
                    && self.should_raise(format!("shared:{other}:{mac}"), now)
                {
                    let device = self.device_by_ip(*other).map(|d| d.key.clone());
                    self.push_event(
                        now,
                        device,
                        EventKind::GatewayMacShared {
                            gateway,
                            mac,
                            other: *other,
                        },
                        &mut events,
                    );
                }
            }
        }

        // Fold sightings of one address together.
        let mut merged: BTreeMap<IpAddr, Observation> = BTreeMap::new();
        for obs in &round.observations {
            merged
                .entry(obs.ip)
                .and_modify(|m| {
                    // A link-layer answer is the authority on the address.
                    if obs.mac.is_some() && (m.mac.is_none() || obs.source.link_layer()) {
                        m.mac = obs.mac;
                    }
                    m.rtt_ms = match (m.rtt_ms, obs.rtt_ms) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                    m.ttl = m.ttl.or(obs.ttl);
                    if m.if_index == 0 {
                        m.if_index = obs.if_index;
                    }
                })
                .or_insert_with(|| obs.clone());
        }
        let mut sources: HashMap<IpAddr, BTreeSet<Source>> = HashMap::new();
        for obs in &round.observations {
            sources.entry(obs.ip).or_default().insert(obs.source);
        }

        let baseline = self.baseline;
        for (ip, obs) in &merged {
            let index = self.locate(*ip, obs.mac, now);
            let index = match index {
                Some(i) => i,
                None => {
                    let key = match obs.mac {
                        Some(mac) => format!("mac:{mac}"),
                        None => format!("ip:{ip}"),
                    };
                    self.devices.push(Device::new(key.clone(), now));
                    let this_pc = obs.mac.is_some_and(|m| round.own_macs.contains(&m));
                    if baseline && !this_pc && !round.quiet {
                        self.push_event(
                            now,
                            Some(key),
                            EventKind::NewDevice {
                                ip: Some(*ip),
                                mac: obs.mac,
                                vendor: obs.mac.and_then(&vendor),
                            },
                            &mut events,
                        );
                    }
                    self.devices.len() - 1
                }
            };
            // Whoever held this IPv4 address before has let it go.
            if ip.is_ipv4() {
                for (i, other) in self.devices.iter_mut().enumerate() {
                    if i != index && other.ip == Some(*ip) && other.last_seen < now {
                        other.ip = None;
                    }
                }
            }
            let device = &mut self.devices[index];
            if device.mac.is_none() {
                device.mac = obs.mac;
            }
            // A merged device answering from one of its other addresses.
            if let Some(mac) = obs.mac
                && device.ident.has_alias(mac)
            {
                device.mac = Some(mac);
            }
            let mut moved = None;
            match ip {
                IpAddr::V4(_) => {
                    if let Some(old @ IpAddr::V4(_)) = device.ip
                        && old != *ip
                        && device.mac.is_some()
                    {
                        moved = Some(old);
                    }
                    if let Some(old @ IpAddr::V6(_)) = device.ip {
                        device.other_ips.retain(|a| *a != old);
                        device.other_ips.insert(0, old);
                    }
                    device.ip = Some(*ip);
                }
                IpAddr::V6(_) => {
                    if device.ip.is_none() {
                        device.ip = Some(*ip);
                    } else if device.ip != Some(*ip) && !device.other_ips.contains(ip) {
                        device.other_ips.push(*ip);
                        if device.other_ips.len() > 8 {
                            device.other_ips.remove(0);
                        }
                    }
                }
            }
            device.note_address(*ip, now);
            device.last_seen = now;
            device.mark_present(now, gap);
            if let Some(found) = sources.get(ip) {
                device.sources.extend(found.iter().copied());
            }
            if obs.rtt_ms.is_some() {
                device.rtt_ms = obs.rtt_ms;
            }
            if obs.ttl.is_some() {
                device.ttl = obs.ttl;
            }
            if obs.if_index != 0 {
                device.if_index = obs.if_index;
            }
            device.gateway = round.gateways.contains(ip);
            if device.mac.is_some_and(|m| round.own_macs.contains(&m)) {
                device.this_pc = true;
            }
            if let Some(facts) = round.names.get(ip) {
                device.apply_names(facts);
            }
            if let Some(old) = moved {
                let key = device.key.clone();
                self.push_event(
                    now,
                    Some(key),
                    EventKind::AddressChanged { old, new: *ip },
                    &mut events,
                );
            }
        }
        if let Some(rule) = round.merge {
            self.merge_private(now, rule, &mut events);
        }
        if !self.devices.is_empty() {
            self.baseline = true;
        }
        self.trim();
        events
    }

    /// Find the device for a sighting, merging an address-only record into
    /// the hardware-address record once the hardware address is known.
    fn locate(&mut self, ip: IpAddr, mac: Option<Mac>, now: u64) -> Option<usize> {
        let Some(mac) = mac else {
            return self.index_by_ip(ip);
        };
        let key = format!("mac:{mac}");
        let by_mac = self
            .devices
            .iter()
            .position(|d| d.key == key)
            .or_else(|| self.devices.iter().position(|d| d.ident.has_alias(mac)));
        let by_ip = self
            .devices
            .iter()
            .position(|d| d.mac.is_none() && d.has_ip(ip) && d.key.starts_with("ip:"));
        match (by_mac, by_ip) {
            (Some(i), Some(j)) => {
                let other = self.devices.remove(j);
                let i = if j < i { i - 1 } else { i };
                self.devices[i].absorb(other);
                Some(i)
            }
            (Some(i), None) => Some(i),
            (None, Some(j)) => {
                let device = &mut self.devices[j];
                device.key = key;
                device.mac = Some(mac);
                device.last_seen = now;
                Some(j)
            }
            (None, None) => None,
        }
    }

    /// Merge the result of a port scan of `ip`. `covered` is the sorted list
    /// of ports tried; `open` what answered. Returns the events raised.
    pub fn apply_scan(
        &mut self,
        now: u64,
        ip: IpAddr,
        preset: &str,
        covered: &[u16],
        open: Vec<(u16, PortDetail)>,
        complete: bool,
    ) -> Vec<Event> {
        let mut events = Vec::new();
        let gap = self.gap();
        let index = match self.index_by_ip(ip) {
            Some(i) => i,
            None if open.is_empty() => return events,
            None => {
                let mut device = Device::new(format!("ip:{ip}"), now);
                device.ip = Some(ip);
                device.note_address(ip, now);
                self.devices.push(device);
                self.devices.len() - 1
            }
        };
        let device = &mut self.devices[index];
        let key = device.key.clone();
        let previous = device.scans.last().map(|s| s.covered.clone());
        let mut opened = Vec::new();
        let mut closed = Vec::new();
        let open_ports: BTreeSet<u16> = open.iter().map(|(p, _)| *p).collect();
        for (port, detail) in open {
            match device.ports.get_mut(&port) {
                Some(known) => {
                    known.last_seen = now;
                    if !detail.is_empty() {
                        known.detail = detail;
                    }
                }
                None => {
                    if previous.as_deref().is_some_and(|r| in_ranges(r, port)) {
                        opened.push(port);
                    }
                    device.ports.insert(
                        port,
                        OpenPort {
                            port,
                            first_seen: now,
                            last_seen: now,
                            detail,
                        },
                    );
                }
            }
        }
        if complete {
            let gone: Vec<u16> = device
                .ports
                .keys()
                .copied()
                .filter(|p| covered.binary_search(p).is_ok() && !open_ports.contains(p))
                .collect();
            for port in gone {
                device.ports.remove(&port);
                closed.push(port);
            }
        }
        if !open_ports.is_empty() {
            device.last_seen = now;
            device.sources.insert(Source::PortScan);
            device.mark_present(now, gap);
        }
        device.scans.push(ScanRecord {
            at: now,
            preset: preset.to_owned(),
            covered: to_ranges(covered),
            open: open_ports.iter().copied().collect(),
            opened: opened.clone(),
            closed: closed.clone(),
            complete,
        });
        if device.scans.len() > MAX_SCANS {
            device.scans.remove(0);
        }
        for port in opened {
            self.push_event(
                now,
                Some(key.clone()),
                EventKind::PortOpened { ip, port },
                &mut events,
            );
        }
        for port in closed {
            self.push_event(
                now,
                Some(key.clone()),
                EventKind::PortClosed { ip, port },
                &mut events,
            );
        }
        events
    }

    /// Give a device the user's own name, or remove it with `None`.
    pub fn rename(&mut self, key: &str, label: Option<String>) {
        if let Some(device) = self.devices.iter_mut().find(|d| d.key == key) {
            device.label = label
                .map(|l| {
                    l.trim()
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(60)
                        .collect::<String>()
                })
                .filter(|l| !l.is_empty());
        }
    }

    /// Forget a device; it counts as new if it shows up again.
    pub fn forget(&mut self, key: &str) {
        self.devices.retain(|d| d.key != key);
    }

    /// Drop devices and events older than `days` (zero keeps everything)
    /// and keep within the size limits.
    pub fn prune(&mut self, now: u64, days: u32) {
        if days > 0 {
            let cutoff = now.saturating_sub(u64::from(days) * 86_400);
            self.devices
                .retain(|d| d.last_seen >= cutoff || d.label.is_some());
            self.events.retain(|e| e.at >= cutoff);
            for device in &mut self.devices {
                device.presence.retain(|s| s.end >= cutoff);
            }
            self.watched.retain(|s| s.end >= cutoff);
        }
        self.trim();
    }

    fn trim(&mut self) {
        if self.devices.len() > MAX_DEVICES {
            self.devices.sort_by_key(|d| std::cmp::Reverse(d.last_seen));
            self.devices.truncate(MAX_DEVICES);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(s: &str) -> Mac {
        s.parse().expect("mac")
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }
    fn seen(address: &str, hw: Option<&str>, source: Source) -> Observation {
        Observation {
            ip: ip(address),
            mac: hw.map(mac),
            source,
            rtt_ms: None,
            ttl: None,
            if_index: 7,
        }
    }
    fn round(observations: Vec<Observation>) -> Round {
        Round {
            observations,
            gateways: vec![ip("192.168.1.1")],
            ..Default::default()
        }
    }
    fn no_vendor(_: Mac) -> Option<String> {
        None
    }

    #[test]
    fn first_round_is_the_baseline_then_new_devices_are_reported() {
        let mut store = Store::default();
        let events = store.apply_round(
            100,
            &round(vec![
                seen("192.168.1.1", Some("00:11:22:33:44:55"), Source::Neighbors),
                seen("192.168.1.20", Some("3c:07:54:00:00:01"), Source::Neighbors),
            ]),
            no_vendor,
        );
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(store.devices.len(), 2);
        assert!(
            store
                .device("mac:00:11:22:33:44:55")
                .expect("router")
                .gateway
        );

        let events = store.apply_round(
            200,
            &round(vec![
                seen("192.168.1.1", Some("00:11:22:33:44:55"), Source::Neighbors),
                seen("192.168.1.33", Some("b8:27:eb:00:00:02"), Source::Arp),
            ]),
            |_| Some("Raspberry Pi".into()),
        );
        assert_eq!(events.len(), 1);
        assert!(matches!(events[0].kind, EventKind::NewDevice { .. }));
        assert_eq!(
            events[0].title(),
            "New Raspberry Pi device on the network at 192.168.1.33"
        );
        assert_eq!(events[0].severity(), Some(Severity::Notice));
        // Unseen devices keep their history.
        let laptop = store.device("mac:3c:07:54:00:00:01").expect("laptop");
        assert_eq!(laptop.last_seen, 100);
        assert!(!laptop.online(200, 60));
    }

    #[test]
    fn gateway_mac_change_and_spoofing_signs() {
        let mut store = Store::default();
        store.apply_round(
            100,
            &round(vec![seen(
                "192.168.1.1",
                Some("00:11:22:33:44:55"),
                Source::Neighbors,
            )]),
            no_vendor,
        );
        // The router's address now answers from another MAC.
        let events = store.apply_round(
            200,
            &round(vec![seen(
                "192.168.1.1",
                Some("de:ad:be:ef:00:01"),
                Source::Neighbors,
            )]),
            no_vendor,
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e.kind, EventKind::GatewayMacChanged { .. })),
            "{events:?}"
        );
        assert!(events.iter().any(Event::is_anomaly));

        // Two MACs for one address in the same round.
        let events = store.apply_round(
            300,
            &round(vec![
                seen("192.168.1.50", Some("aa:00:00:00:00:01"), Source::Neighbors),
                seen("192.168.1.50", Some("aa:00:00:00:00:02"), Source::Arp),
            ]),
            no_vendor,
        );
        let conflict = events
            .iter()
            .find(|e| matches!(e.kind, EventKind::ArpConflict { .. }))
            .expect("conflict");
        assert_eq!(conflict.severity(), Some(Severity::Alert));
        // Not repeated within the hour.
        let again = store.apply_round(
            400,
            &round(vec![
                seen("192.168.1.50", Some("aa:00:00:00:00:01"), Source::Neighbors),
                seen("192.168.1.50", Some("aa:00:00:00:00:02"), Source::Arp),
            ]),
            no_vendor,
        );
        assert!(
            !again
                .iter()
                .any(|e| matches!(e.kind, EventKind::ArpConflict { .. }))
        );

        // Another address using the router's MAC.
        let events = store.apply_round(
            500,
            &round(vec![
                seen("192.168.1.1", Some("de:ad:be:ef:00:01"), Source::Neighbors),
                seen("192.168.1.66", Some("de:ad:be:ef:00:01"), Source::Neighbors),
            ]),
            no_vendor,
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e.kind, EventKind::GatewayMacShared { .. })),
            "{events:?}"
        );
        // A NetBIOS-reported MAC is not link-layer evidence.
        let events = store.apply_round(
            600,
            &round(vec![
                seen("192.168.1.70", Some("aa:00:00:00:00:07"), Source::Neighbors),
                seen("192.168.1.70", Some("aa:00:00:00:00:08"), Source::NetBios),
            ]),
            no_vendor,
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e.kind, EventKind::ArpConflict { .. }))
        );
    }

    #[test]
    fn address_only_records_merge_into_the_mac_record() {
        let mut store = Store::default();
        store.apply_round(
            100,
            &round(vec![seen("192.168.1.9", None, Source::Tcp)]),
            no_vendor,
        );
        assert_eq!(store.devices[0].key, "ip:192.168.1.9");
        store.apply_round(
            200,
            &round(vec![seen(
                "192.168.1.9",
                Some("00:aa:bb:cc:dd:ee"),
                Source::Arp,
            )]),
            no_vendor,
        );
        assert_eq!(store.devices.len(), 1);
        assert_eq!(store.devices[0].key, "mac:00:aa:bb:cc:dd:ee");
        assert_eq!(store.devices[0].first_seen, 100);

        // A device that moves raises an informational event.
        let events = store.apply_round(
            300,
            &round(vec![seen(
                "192.168.1.10",
                Some("00:aa:bb:cc:dd:ee"),
                Source::Arp,
            )]),
            no_vendor,
        );
        assert!(matches!(events[0].kind, EventKind::AddressChanged { .. }));
        assert_eq!(events[0].severity(), None);
        assert_eq!(store.devices[0].ip_history.len(), 2);
        assert_eq!(store.devices.len(), 1);
    }

    #[test]
    fn port_scan_diffs() {
        let mut store = Store::default();
        let target = ip("192.168.1.20");
        store.apply_round(
            100,
            &round(vec![seen(
                "192.168.1.20",
                Some("3c:07:54:00:00:01"),
                Source::Neighbors,
            )]),
            no_vendor,
        );
        let covered: Vec<u16> = (1..=1024).collect();
        let first = store.apply_scan(
            100,
            target,
            "Standard",
            &covered,
            vec![(80, PortDetail::default())],
            true,
        );
        assert!(first.is_empty(), "first scan sets the baseline: {first:?}");

        let second = store.apply_scan(
            200,
            target,
            "Standard",
            &covered,
            vec![(22, PortDetail::default())],
            true,
        );
        assert_eq!(second.len(), 2);
        assert_eq!(second[0].title(), "Port 22 newly open on 192.168.1.20");
        assert_eq!(second[0].severity(), Some(Severity::Warning));
        assert_eq!(second[1].title(), "Port 80 closed on 192.168.1.20");
        let device = store.device_by_ip(target).expect("device");
        assert_eq!(device.ports.keys().copied().collect::<Vec<_>>(), [22]);
        let last = device.last_scan().expect("scan");
        assert_eq!(last.opened, [22]);
        assert_eq!(last.closed, [80]);
        assert_eq!(last.covered_count(), 1024);

        // A port outside the previous scan's range is not "newly" open.
        let third = store.apply_scan(
            300,
            target,
            "Custom",
            &[22, 8080],
            vec![(22, PortDetail::default()), (8080, PortDetail::default())],
            true,
        );
        assert!(third.is_empty(), "{third:?}");
        // A cancelled scan closes nothing.
        let partial = store.apply_scan(400, target, "Quick", &[22, 8080], vec![], false);
        assert!(partial.is_empty());
        assert_eq!(store.device_by_ip(target).expect("device").ports.len(), 2);
        // An unknown host with nothing open is not added.
        store.apply_scan(400, ip("192.168.1.99"), "Quick", &[22], vec![], true);
        assert!(store.device_by_ip(ip("192.168.1.99")).is_none());
    }

    fn spans(device: &Device) -> Vec<(u64, u64)> {
        device.presence.iter().map(|s| (s.start, s.end)).collect()
    }

    #[test]
    fn presence_sessions_open_extend_and_close() {
        let mut store = Store::default();
        store.set_gap(1200);
        let phone = || seen("192.168.1.50", Some("aa:bb:cc:00:00:01"), Source::Neighbors);
        let router = || seen("192.168.1.1", Some("00:11:22:33:44:55"), Source::Neighbors);
        store.apply_round(1000, &round(vec![router(), phone()]), no_vendor);
        store.apply_round(1600, &round(vec![router(), phone()]), no_vendor);
        // The phone leaves; the router stays.
        store.apply_round(2200, &round(vec![router()]), no_vendor);
        store.apply_round(4000, &round(vec![router()]), no_vendor);
        // It comes back much later: a new session.
        store.apply_round(9000, &round(vec![router(), phone()]), no_vendor);
        let device = store.device("mac:aa:bb:cc:00:00:01").expect("phone");
        assert_eq!(spans(device), [(1000, 1600), (9000, 9000)]);
        assert_eq!(device.presence[0].ip, Some(ip("192.168.1.50")));
        assert_eq!(device.online_seconds(0, 10_000), 600);
        // Clipped to the period asked about.
        assert_eq!(device.online_seconds(1300, 10_000), 300);
        assert!(device.current_session(9100, 1200).is_some());
        assert!(device.current_session(20_000, 1200).is_none());
        // The router was seen every round, but 2200 → 4000 is longer than
        // the gap, so it is two sessions.
        let router = store.device("mac:00:11:22:33:44:55").expect("router");
        assert_eq!(spans(router), [(1000, 2200), (4000, 4000), (9000, 9000)]);
        // Wiresight watched at each round, with the same gaps.
        let watched: Vec<(u64, u64)> = store.watched.iter().map(|s| (s.start, s.end)).collect();
        assert_eq!(watched, [(1000, 2200), (4000, 4000), (9000, 9000)]);
        // A clock that went back adds nothing.
        store.apply_round(8000, &round(vec![phone()]), no_vendor);
        let device = store.device("mac:aa:bb:cc:00:00:01").expect("phone");
        assert_eq!(device.presence.len(), 2);
    }

    #[test]
    fn presence_survives_a_restart() {
        let mut store = Store::default();
        store.set_gap(1200);
        let laptop = || seen("192.168.1.60", Some("aa:bb:cc:00:00:02"), Source::Arp);
        let tv = || seen("192.168.1.61", Some("aa:bb:cc:00:00:03"), Source::Arp);
        store.apply_round(1000, &round(vec![laptop(), tv()]), no_vendor);
        store.apply_round(1500, &round(vec![laptop(), tv()]), no_vendor);
        store.apply_round(2000, &round(vec![laptop()]), no_vendor);

        // Wiresight closes at 2000 and its file is read back.
        let file =
            std::env::temp_dir().join(format!("wiresight-presence-{}.json", std::process::id()));
        store.save(&file).expect("save");
        let mut loaded = Store::load(&file);
        let _ = std::fs::remove_file(&file);
        assert_eq!(loaded.gap, 0, "the gap is a setting, not saved");
        loaded.set_gap(1200);
        // Sessions open at closing end at the last sighting.
        let tv_key = "mac:aa:bb:cc:00:00:03";
        assert_eq!(spans(loaded.device(tv_key).expect("tv")), [(1000, 1500)]);

        // A quick restart: the laptop's session carries on.
        loaded.apply_round(2600, &round(vec![laptop()]), no_vendor);
        let laptop_key = "mac:aa:bb:cc:00:00:02";
        assert_eq!(
            spans(loaded.device(laptop_key).expect("laptop")),
            [(1000, 2600)]
        );
        // After a long time closed, sightings start a new session and the
        // old one keeps its end.
        loaded.apply_round(50_000, &round(vec![laptop(), tv()]), no_vendor);
        assert_eq!(
            spans(loaded.device(laptop_key).expect("laptop")),
            [(1000, 2600), (50_000, 50_000)]
        );
        assert_eq!(
            spans(loaded.device(tv_key).expect("tv")),
            [(1000, 1500), (50_000, 50_000)]
        );
        // Without a gap set, the default applies.
        let mut fresh = Store::default();
        fresh.apply_round(100, &round(vec![tv()]), no_vendor);
        fresh.apply_round(100 + DEFAULT_GAP, &round(vec![tv()]), no_vendor);
        assert_eq!(fresh.devices[0].presence.len(), 1);
        // Older files without sessions still load.
        let old: Store =
            serde_json::from_str(r#"{"devices":[{"key":"ip:10.0.0.1","last_seen":5}]}"#)
                .expect("old file");
        assert!(old.devices[0].presence.is_empty());
        assert!(old.watched.is_empty());
    }

    #[test]
    fn presence_splits_on_a_new_address_and_merges_records() {
        let mut store = Store::default();
        store.set_gap(1200);
        let hw = Some("aa:bb:cc:00:00:04");
        store.apply_round(
            1000,
            &round(vec![seen("192.168.1.70", hw, Source::Arp)]),
            no_vendor,
        );
        store.apply_round(
            1300,
            &round(vec![seen("192.168.1.71", hw, Source::Arp)]),
            no_vendor,
        );
        let device = store.device("mac:aa:bb:cc:00:00:04").expect("device");
        assert_eq!(spans(device), [(1000, 1000), (1300, 1300)]);
        assert_eq!(device.presence[1].ip, Some(ip("192.168.1.71")));

        // An address-only record merges its sessions into the hardware one.
        let mut store = Store::default();
        store.set_gap(1200);
        store.apply_round(
            100,
            &round(vec![seen("192.168.1.9", None, Source::Tcp)]),
            no_vendor,
        );
        store.apply_round(
            5000,
            &round(vec![seen("192.168.1.9", hw, Source::Arp)]),
            no_vendor,
        );
        assert_eq!(store.devices.len(), 1);
        assert_eq!(spans(&store.devices[0]), [(100, 100), (5000, 5000)]);
        let mut list = vec![
            Session {
                start: 50,
                end: 80,
                ip: None,
            },
            Session {
                start: 10,
                end: 60,
                ip: None,
            },
            Session {
                start: 90,
                end: 95,
                ip: None,
            },
        ];
        merge_sessions(&mut list);
        let merged: Vec<(u64, u64)> = list.iter().map(|s| (s.start, s.end)).collect();
        assert_eq!(merged, [(10, 80), (90, 95)]);
    }

    #[test]
    fn presence_is_pruned_with_the_history_and_capped() {
        let day = 86_400;
        let mut store = Store::default();
        store.set_gap(1200);
        let pc = || seen("192.168.1.80", Some("aa:bb:cc:00:00:05"), Source::Arp);
        store.apply_round(day, &round(vec![pc()]), no_vendor);
        store.apply_round(20 * day, &round(vec![pc()]), no_vendor);
        store.apply_round(40 * day, &round(vec![pc()]), no_vendor);
        store.prune(40 * day, 30);
        let device = store.device("mac:aa:bb:cc:00:00:05").expect("device");
        assert_eq!(spans(device), [(20 * day, 20 * day), (40 * day, 40 * day)]);
        assert_eq!(store.watched.len(), 2);
        // Zero days keeps everything.
        store.prune(400 * day, 0);
        assert_eq!(store.watched.len(), 2);

        let mut list = Vec::new();
        for i in 0..50u64 {
            extend_sessions(&mut list, i * 1000, None, 10, 8);
        }
        assert_eq!(list.len(), 8);
        assert_eq!(list[0].start, 42_000);
    }

    #[test]
    fn names_history_retention_and_saving() {
        let mut store = Store::default();
        let mut r = round(vec![seen(
            "192.168.1.30",
            Some("00:00:48:00:00:01"),
            Source::Neighbors,
        )]);
        r.names.insert(
            ip("192.168.1.30"),
            NameFacts {
                dns: Some("printer.lan".into()),
                netbios: None,
                mdns: Some(MdnsFacts {
                    hostname: Some("EPSON1234".into()),
                    instances: ["Office Printer".to_owned()].into(),
                    services: ["_ipp._tcp".to_owned()].into(),
                    ..Default::default()
                }),
                ssdp: None,
                llmnr: None,
            },
        );
        store.apply_round(1_000_000, &r, no_vendor);
        let device = store.device_by_ip(ip("192.168.1.30")).expect("printer");
        assert_eq!(device.name(), Some("Office Printer"));
        assert!(device.mdns_services.contains("_ipp._tcp"));
        store.rename(&device.key.clone(), Some("  Upstairs printer\u{7} ".into()));
        assert_eq!(store.devices[0].name(), Some("Upstairs printer"));

        let file =
            std::env::temp_dir().join(format!("wiresight-devices-{}.json", std::process::id()));
        store.save(&file).expect("save");
        let loaded = Store::load(&file);
        let _ = std::fs::remove_file(&file);
        assert_eq!(loaded, store);
        assert_eq!(Store::load(Path::new("Z:/missing.json")), Store::default());

        // Retention drops unseen devices unless the user named them.
        store.apply_round(
            1_000_000,
            &round(vec![seen(
                "192.168.1.40",
                Some("00:00:48:00:00:02"),
                Source::Arp,
            )]),
            no_vendor,
        );
        store.rename("mac:00:00:48:00:00:01", None);
        store.prune(1_000_000 + 31 * 86_400, 30);
        assert!(store.devices.is_empty());
        store.forget("anything");
    }
}
