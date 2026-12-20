//! Who a device is: the names it goes by, which one to show, and telling
//! when a device with a new private (randomised) hardware address is one
//! already known.
//!
//! Phones, tablets and laptops make up a hardware address of their own
//! (bit 0x02 of the first byte set: "locally administered") and may change
//! it per network or over time. The address then no longer identifies the
//! device, but the names it announces usually do. A new private-address
//! device whose names match exactly one known device, with nothing that
//! disagrees, is folded into that device instead of being reported as new.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::mdns::INSTANCE_KEY;
use super::net::Mac;
use super::netbios::NbName;
use super::store::{Device, Event, EventKind, Store};

/// Merge records kept per device.
const MAX_MERGED: usize = 32;
/// Devices kept apart per device.
const MAX_APART: usize = 64;
/// Only devices first seen this recently are merged automatically.
const YOUNG: u64 = 24 * 3600;

/// Where a name came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum NameSource {
    /// Bonjour (mDNS): Apple devices, printers, Linux, Chromecast.
    Mdns,
    /// The network's DNS server, which usually knows the names devices
    /// gave when they asked for an address (DHCP).
    Dns,
    /// Windows' link-local name lookup (LLMNR).
    Llmnr,
    /// Windows and Samba names (NetBIOS).
    NetBios,
    /// The friendly name in a UPnP description.
    Upnp,
}

impl NameSource {
    /// The order used unless the user changes it.
    pub const DEFAULT_ORDER: [NameSource; 5] = [
        NameSource::Mdns,
        NameSource::Dns,
        NameSource::Llmnr,
        NameSource::NetBios,
        NameSource::Upnp,
    ];

    pub fn label(self) -> &'static str {
        match self {
            NameSource::Mdns => "Bonjour (mDNS)",
            NameSource::Dns => "DNS / DHCP",
            NameSource::Llmnr => "Windows link-local (LLMNR)",
            NameSource::NetBios => "Windows network name (NetBIOS)",
            NameSource::Upnp => "UPnP friendly name",
        }
    }

    pub fn explain(self) -> &'static str {
        match self {
            NameSource::Mdns => {
                "The name Apple devices, printers, speakers and many Linux devices give themselves"
            }
            NameSource::Dns => "The name your router gave out with the device's address",
            NameSource::Llmnr => "The name a Windows PC answers to on the local network",
            NameSource::NetBios => "The computer name of Windows PCs and file servers",
            NameSource::Upnp => "The name TVs, consoles and media players show for themselves",
        }
    }
}

/// How sure Wiresight must be before it treats a new private-address
/// device as one it already knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Strictness {
    /// Two distinctive names must match.
    Strictest,
    /// One distinctive name (Bonjour name, device model and name, Windows
    /// name, AirPlay or HomeKit id) must match.
    Strict,
    /// Router-given (DNS) and LLMNR names count too.
    Relaxed,
}

impl Strictness {
    pub const ALL: [Strictness; 3] = [
        Strictness::Strictest,
        Strictness::Strict,
        Strictness::Relaxed,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Strictness::Strictest => "Very strict: two names must match",
            Strictness::Strict => "Strict: one distinctive name must match",
            Strictness::Relaxed => "Relaxed: the name from the router is enough",
        }
    }
}

/// How serial numbers are shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SerialDisplay {
    Hidden,
    /// Hidden behind dots until clicked.
    Masked,
    Shown,
}

impl SerialDisplay {
    pub const ALL: [SerialDisplay; 3] = [
        SerialDisplay::Masked,
        SerialDisplay::Shown,
        SerialDisplay::Hidden,
    ];

    pub fn label(self) -> &'static str {
        match self {
            SerialDisplay::Hidden => "Never show them",
            SerialDisplay::Masked => "Hide them until I click",
            SerialDisplay::Shown => "Show them",
        }
    }
}

/// Settings for device names and identity, in Settings › Network scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IdentityConfig {
    /// Ask Windows devices their names over LLMNR.
    pub llmnr: bool,
    /// Ask devices their names over mDNS reverse lookups.
    pub mdns_reverse: bool,
    /// Which name to show first; the user's own name always wins.
    pub name_order: Vec<NameSource>,
    pub serials: SerialDisplay,
    /// Fold a new private-address device into a known one when their
    /// names match.
    pub auto_merge: bool,
    pub strictness: Strictness,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        IdentityConfig {
            llmnr: true,
            mdns_reverse: true,
            name_order: NameSource::DEFAULT_ORDER.to_vec(),
            serials: SerialDisplay::Masked,
            auto_merge: true,
            strictness: Strictness::Strict,
        }
    }
}

impl IdentityConfig {
    /// The name order with each source once: unknown or repeated entries
    /// dropped, missing ones added in the default order.
    pub fn order(&self) -> Vec<NameSource> {
        let mut out: Vec<NameSource> = Vec::with_capacity(5);
        for source in self
            .name_order
            .iter()
            .chain(NameSource::DEFAULT_ORDER.iter())
        {
            if !out.contains(source) {
                out.push(*source);
            }
        }
        out
    }

    /// The rule for automatic merging, if it is on.
    pub fn merge_rule(&self) -> Option<Strictness> {
        self.auto_merge.then_some(self.strictness)
    }
}

/// A device folded into another one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MergedRecord {
    /// The key it had.
    pub key: String,
    pub mac: Option<Mac>,
    pub first_seen: u64,
    pub last_seen: u64,
    /// When it was merged.
    pub at: u64,
    /// Merged by Wiresight rather than by the user.
    pub automatic: bool,
    /// Why, in plain words.
    pub reason: String,
}

/// What a device says about itself beyond its main names, and the devices
/// merged into it. Part of [`Device`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Identity {
    /// The name it answered to over LLMNR.
    pub llmnr_name: Option<String>,
    /// Every NetBIOS name it registered.
    pub netbios_names: Vec<NbName>,
    /// mDNS TXT values per service type.
    pub txt: BTreeMap<String, BTreeMap<String, String>>,
    /// Devices merged into this one.
    pub merged: Vec<MergedRecord>,
    /// Keys of devices the user split off or chose to keep apart: never
    /// merged with this one automatically.
    pub kept_apart: Vec<String>,
}

impl Identity {
    /// Hardware addresses of the devices merged in.
    pub fn has_alias(&self, mac: Mac) -> bool {
        self.merged.iter().any(|m| m.mac == Some(mac))
    }

    pub(crate) fn absorb(&mut self, other: Identity) {
        if self.llmnr_name.is_none() {
            self.llmnr_name = other.llmnr_name;
        }
        if self.netbios_names.is_empty() {
            self.netbios_names = other.netbios_names;
        }
        for (service, values) in other.txt {
            if self.txt.len() < 16 || self.txt.contains_key(&service) {
                let kept = self.txt.entry(service).or_default();
                for (k, v) in values {
                    kept.entry(k).or_insert(v);
                }
            }
        }
        for record in other.merged {
            if self.merged.len() < MAX_MERGED && !self.merged.iter().any(|m| m.key == record.key) {
                self.merged.push(record);
            }
        }
        for key in other.kept_apart {
            self.keep_apart(key);
        }
    }

    fn keep_apart(&mut self, key: String) {
        if !self.kept_apart.contains(&key) {
            self.kept_apart.push(key);
            if self.kept_apart.len() > MAX_APART {
                self.kept_apart.remove(0);
            }
        }
    }

    /// A TXT value of one service.
    pub fn txt_value(&self, service: &str, key: &str) -> Option<&str> {
        self.txt.get(service)?.get(key).map(String::as_str)
    }
}

/// Instance names that are made up by the device rather than chosen by a
/// person: long hex or UUID-like runs.
fn looks_generated(name: &str) -> bool {
    let hex = name.chars().filter(char::is_ascii_hexdigit).count();
    let alnum = name.chars().filter(char::is_ascii_alphanumeric).count();
    alnum >= 12 && hex * 10 >= alnum * 8
}

/// An mDNS instance name made readable: AirPlay audio (RAOP) names are
/// `<hardware address>@<name>`.
fn clean_instance(name: &str) -> &str {
    match name.split_once('@') {
        Some((id, rest)) if id.len() == 12 && id.chars().all(|c| c.is_ascii_hexdigit()) => rest,
        _ => name,
    }
}

/// The friendliest mDNS name: a Google Cast friendly name, the device-info
/// or AirPlay name, another instance name, and last its host name.
fn mdns_name(d: &Device) -> Option<&str> {
    let txt = &d.ident.txt;
    if let Some(name) = d.ident.txt_value("_googlecast._tcp", "fn") {
        return Some(name);
    }
    for service in [
        "_device-info._tcp",
        "_companion-link._tcp",
        "_airplay._tcp",
        "_raop._tcp",
        "_hap._tcp",
        "_ipp._tcp",
        "_ipps._tcp",
        "_printer._tcp",
        "_spotify-connect._tcp",
        "_smb._tcp",
    ] {
        if let Some(name) = txt.get(service).and_then(|t| t.get(INSTANCE_KEY)) {
            let name = clean_instance(name);
            if !name.is_empty() && !looks_generated(name) {
                return Some(name);
            }
        }
    }
    d.mdns_instances
        .iter()
        .map(|n| clean_instance(n))
        .find(|n| !n.is_empty() && !looks_generated(n))
        .or(d.mdns_name.as_deref())
}

/// The name a device has from one source.
pub fn name_from(d: &Device, source: NameSource) -> Option<&str> {
    let name = match source {
        NameSource::Mdns => mdns_name(d),
        NameSource::Dns => d.dns_name.as_deref(),
        NameSource::Llmnr => d.ident.llmnr_name.as_deref(),
        NameSource::NetBios => d.netbios_name.as_deref(),
        NameSource::Upnp => d.upnp.as_ref().and_then(|u| u.friendly_name.as_deref()),
    };
    name.filter(|n| !n.trim().is_empty())
}

/// The name to show: the user's own (source `None`), then the first
/// source in `order` that has one.
pub fn best_name<'a>(d: &'a Device, order: &[NameSource]) -> Option<(Option<NameSource>, &'a str)> {
    if let Some(label) = d.label.as_deref() {
        return Some((None, label));
    }
    order
        .iter()
        .chain(NameSource::DEFAULT_ORDER.iter())
        .find_map(|&s| name_from(d, s).map(|n| (Some(s), n)))
}

/// What kind of identifier a value is, for matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum IdKind {
    MdnsHost,
    MdnsName,
    ModelAndName,
    NetBios,
    AirPlayId,
    HomeKitId,
    // Weak: only with relaxed matching.
    Dns,
    Llmnr,
}

impl IdKind {
    fn strong(self) -> bool {
        !matches!(self, IdKind::Dns | IdKind::Llmnr)
    }

    fn describe(self) -> &'static str {
        match self {
            IdKind::MdnsHost => "the same Bonjour host name",
            IdKind::MdnsName => "the same Bonjour device name",
            IdKind::ModelAndName => "the same model and name",
            IdKind::NetBios => "the same Windows network name",
            IdKind::AirPlayId => "the same AirPlay device id",
            IdKind::HomeKitId => "the same HomeKit accessory id",
            IdKind::Dns => "the same name from the router",
            IdKind::Llmnr => "the same Windows link-local name",
        }
    }
}

/// Names devices ship with, which many devices share and so identify
/// nothing.
const GENERIC: &[&str] = &[
    "iphone",
    "ipad",
    "ipod",
    "android",
    "localhost",
    "unknown",
    "macbook",
    "macbookpro",
    "macbookair",
    "imac",
    "macmini",
    "galaxy",
    "pixel",
    "phone",
    "esp",
    "espressif",
    "raspberrypi",
    "homepod",
    "homepodmini",
    "appletv",
    "chromecast",
    "desktop",
    "laptop",
    "livingroom",
    "bedroom",
    "kitchen",
    "office",
    "tv",
    "printer",
    "speaker",
    "watch",
    "applewatch",
];

/// Lower case letters and digits only, without the `-2` or ` (2)` that
/// mDNS adds when a name is taken (as it is when a device comes back with a
/// new address while its old one is still remembered).
fn normalise(name: &str, mdns: bool) -> Option<String> {
    let mut text = name.trim().to_lowercase();
    if let Some(stripped) = text.strip_suffix(".local") {
        text = stripped.to_owned();
    }
    if mdns {
        if let Some(open) = text.rfind(" (")
            && text.ends_with(')')
            && text[open + 2..text.len() - 1]
                .chars()
                .all(|c| c.is_ascii_digit())
        {
            text.truncate(open);
        } else if let Some(dash) = text.rfind('-')
            && !text[dash + 1..].is_empty()
            && text[dash + 1..].len() <= 2
            && text[dash + 1..].chars().all(|c| c.is_ascii_digit())
        {
            text.truncate(dash);
        }
    }
    let out: String = text.chars().filter(|c| c.is_alphanumeric()).collect();
    (out.chars().count() >= 3 && !GENERIC.contains(&out.as_str())).then_some(out)
}

fn identifiers(d: &Device) -> Vec<(IdKind, String)> {
    let mut out = Vec::new();
    let mut push = |kind: IdKind, value: Option<String>| {
        if let Some(v) = value
            && !out.contains(&(kind, v.clone()))
        {
            out.push((kind, v));
        }
    };
    push(
        IdKind::MdnsHost,
        d.mdns_name.as_deref().and_then(|n| normalise(n, true)),
    );
    for service in ["_device-info._tcp", "_companion-link._tcp", "_airplay._tcp"] {
        let name = d
            .ident
            .txt
            .get(service)
            .and_then(|t| t.get(INSTANCE_KEY))
            .map(|n| clean_instance(n));
        push(IdKind::MdnsName, name.and_then(|n| normalise(n, true)));
    }
    if let Some(info) = d.ident.txt.get("_device-info._tcp")
        && let (Some(model), Some(name)) = (info.get("model"), info.get(INSTANCE_KEY))
        && let Some(name) = normalise(name, true)
    {
        push(
            IdKind::ModelAndName,
            Some(format!("{}|{name}", model.to_lowercase())),
        );
    }
    push(
        IdKind::NetBios,
        d.netbios_name.as_deref().and_then(|n| normalise(n, false)),
    );
    for service in ["_airplay._tcp", "_raop._tcp"] {
        push(
            IdKind::AirPlayId,
            d.ident
                .txt_value(service, "deviceid")
                .map(str::to_lowercase)
                .filter(|v| v.len() >= 12),
        );
    }
    push(
        IdKind::HomeKitId,
        d.ident
            .txt_value("_hap._tcp", "id")
            .map(str::to_lowercase)
            .filter(|v| v.len() >= 12),
    );
    push(
        IdKind::Dns,
        d.dns_name
            .as_deref()
            .and_then(|n| n.split('.').next())
            .and_then(|n| normalise(n, false)),
    );
    push(
        IdKind::Llmnr,
        d.ident
            .llmnr_name
            .as_deref()
            .and_then(|n| normalise(n, false)),
    );
    out
}

/// Whether `young` and `old` look like one device, and why. `None` when
/// they do not match under `rule`, or something about them disagrees.
fn compare(young: &Device, old: &Device, rule: Strictness) -> Option<Vec<IdKind>> {
    if young.ident.kept_apart.contains(&old.key) || old.ident.kept_apart.contains(&young.key) {
        return None;
    }
    let a = identifiers(young);
    let b = identifiers(old);
    let mut shared: Vec<IdKind> = Vec::new();
    for (kind, value) in &a {
        let theirs: Vec<&String> = b
            .iter()
            .filter(|(k, _)| k == kind)
            .map(|(_, v)| v)
            .collect();
        if theirs.is_empty() {
            continue;
        }
        if theirs.contains(&value) {
            if !shared.contains(kind) {
                shared.push(*kind);
            }
        } else if kind.strong() && *kind != IdKind::MdnsName {
            // Both have this kind of name and they differ: not the same
            // device. (Instance names vary per service, so they do not
            // count against.)
            return None;
        }
    }
    let strong = shared.iter().filter(|k| k.strong()).count();
    let enough = match rule {
        Strictness::Strictest => strong >= 2,
        Strictness::Strict => strong >= 1,
        Strictness::Relaxed => !shared.is_empty(),
    };
    enough.then_some(shared)
}

fn reason(kinds: &[IdKind]) -> String {
    let parts: Vec<&str> = kinds.iter().map(|k| k.describe()).collect();
    match parts.as_slice() {
        [] => "The user merged them".into(),
        [one] => format!("It has {one}"),
        [rest @ .., last] => format!("It has {} and {last}", rest.join(", ")),
    }
}

/// Known devices that may be the same as the device `key`, with why: what
/// the device detail offers to merge. Uses relaxed matching; nothing is
/// merged.
pub fn possible_matches<'a>(devices: &[&'a Device], key: &str) -> Vec<(&'a Device, String)> {
    let Some(me) = devices.iter().find(|d| d.key == key) else {
        return Vec::new();
    };
    devices
        .iter()
        .copied()
        .filter(|d| d.key != me.key && !d.this_pc && !d.gateway)
        .filter_map(|d| compare(me, d, Strictness::Relaxed).map(|why| (d, reason(&why))))
        .take(5)
        .collect()
}

impl Store {
    /// Fold device `other` into device `keep`: its history, names and
    /// addresses join `keep`, which keeps its key and user name. Returns
    /// false when either is missing or they are the same.
    pub fn merge(
        &mut self,
        keep: &str,
        other: &str,
        now: u64,
        automatic: bool,
        why: String,
    ) -> bool {
        if keep == other {
            return false;
        }
        let Some(j) = self.devices.iter().position(|d| d.key == other) else {
            return false;
        };
        if !self.devices.iter().any(|d| d.key == keep) {
            return false;
        }
        let gone = self.devices.remove(j);
        let Some(i) = self.devices.iter().position(|d| d.key == keep) else {
            return false;
        };
        let target = &mut self.devices[i];
        let newer = gone.last_seen >= target.last_seen;
        target.ident.merged.retain(|m| m.key != gone.key);
        if target.ident.merged.len() >= MAX_MERGED {
            target.ident.merged.remove(0);
        }
        target.ident.merged.push(MergedRecord {
            key: gone.key.clone(),
            mac: gone.mac,
            first_seen: gone.first_seen,
            last_seen: gone.last_seen,
            at: now,
            automatic,
            reason: why,
        });
        target.ident.kept_apart.retain(|k| *k != gone.key);
        if newer {
            // The address in use now is the merged device's.
            if gone.mac.is_some() {
                target.mac = gone.mac;
            }
            if gone.ip.is_some() {
                target.ip = gone.ip;
                target.other_ips = gone.other_ips.clone();
            }
            if gone.if_index != 0 {
                target.if_index = gone.if_index;
            }
            target.rtt_ms = gone.rtt_ms.or(target.rtt_ms);
            target.ttl = gone.ttl.or(target.ttl);
        }
        let label = target.label.clone();
        target.absorb(gone);
        if label.is_some() {
            target.label = label;
        }
        for event in &mut self.events {
            if event.device.as_deref() == Some(other) {
                event.device = Some(keep.to_owned());
            }
        }
        true
    }

    /// Split the device merged in from `merged_key` back out of `key`.
    /// Both are kept apart from then on. Returns the key of the device
    /// split off.
    pub fn unmerge(&mut self, key: &str, merged_key: &str) -> Option<String> {
        let i = self.devices.iter().position(|d| d.key == key)?;
        let device = &mut self.devices[i];
        let at = device
            .ident
            .merged
            .iter()
            .position(|m| m.key == merged_key)?;
        let record = device.ident.merged.remove(at);
        device.ident.keep_apart(record.key.clone());
        let mut split = Device {
            key: record.key.clone(),
            mac: record.mac,
            first_seen: record.first_seen,
            last_seen: record.last_seen,
            ..Default::default()
        };
        split.ident.keep_apart(key.to_owned());
        if record.mac.is_some() && device.mac == record.mac {
            // The address in use now goes with the device split off.
            split.ip = device.ip.take();
            split.other_ips = std::mem::take(&mut device.other_ips);
            split.if_index = device.if_index;
            split.last_seen = split.last_seen.max(device.last_seen);
            device.mac = key
                .strip_prefix("mac:")
                .and_then(|m| m.parse().ok())
                .or_else(|| device.ident.merged.iter().rev().find_map(|m| m.mac));
        }
        if self.devices.iter().any(|d| d.key == split.key) {
            return None;
        }
        let new_key = split.key.clone();
        self.devices.push(split);
        Some(new_key)
    }

    /// Keep two devices apart: never merged automatically.
    pub fn keep_apart(&mut self, a: &str, b: &str) {
        for (me, other) in [(a, b), (b, a)] {
            if let Some(d) = self.devices.iter_mut().find(|d| d.key == me) {
                d.ident.keep_apart(other.to_owned());
            }
        }
    }

    /// After a round: fold each device seen now with a private hardware
    /// address, first seen within a day, into the one known device it
    /// matches under `rule`. The "new device" event of a device merged in
    /// the round it appeared is withdrawn.
    pub(crate) fn merge_private(&mut self, now: u64, rule: Strictness, events: &mut Vec<Event>) {
        let young: Vec<String> = self
            .devices
            .iter()
            .filter(|d| {
                d.last_seen == now
                    && d.label.is_none()
                    && !d.this_pc
                    && !d.gateway
                    && d.mac.is_some_and(|m| m.is_locally_administered())
                    && now.saturating_sub(d.first_seen) <= YOUNG
            })
            .map(|d| d.key.clone())
            .collect();
        for key in young {
            let Some(me) = self.devices.iter().find(|d| d.key == key) else {
                continue;
            };
            let matches: Vec<(String, Vec<IdKind>)> = self
                .devices
                .iter()
                .filter(|d| {
                    d.key != key
                        && !d.this_pc
                        && !d.gateway
                        && d.last_seen < now
                        && d.first_seen < me.first_seen
                })
                .filter_map(|d| compare(me, d, rule).map(|why| (d.key.clone(), why)))
                .take(2)
                .collect();
            // Only one clear match: two would mean the names identify
            // nothing.
            let [(old, why)] = matches.as_slice() else {
                continue;
            };
            let (old, why) = (old.clone(), reason(why));
            let first_seen = me.first_seen;
            if self.merge(&old, &key, now, true, why) && first_seen == now {
                // `merge` moved the stored events to the old key; the
                // round's own list still has the new one.
                let withdrawn = |e: &Event| {
                    e.at == now
                        && (e.device.as_deref() == Some(old.as_str())
                            || e.device.as_deref() == Some(key.as_str()))
                        && matches!(e.kind, EventKind::NewDevice { .. })
                };
                self.events.retain(|e| !withdrawn(e));
                events.retain(|e| !withdrawn(e));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(key: &str, mac: &str) -> Device {
        Device {
            key: key.into(),
            mac: Some(mac.parse().expect("mac")),
            ..Default::default()
        }
    }

    fn with_info(mut d: Device, name: &str, model: &str) -> Device {
        let info = d.ident.txt.entry("_device-info._tcp".into()).or_default();
        info.insert(INSTANCE_KEY.into(), name.into());
        info.insert("model".into(), model.into());
        d
    }

    #[test]
    fn name_order_and_best_name() {
        let mut d = device("mac:00:11:22:33:44:55", "00:11:22:33:44:55");
        assert_eq!(best_name(&d, &NameSource::DEFAULT_ORDER), None);
        d.netbios_name = Some("DESKTOP-42".into());
        d.dns_name = Some("desktop-42.lan".into());
        d.ident.llmnr_name = Some("Desktop-42".into());
        assert_eq!(
            best_name(&d, &NameSource::DEFAULT_ORDER),
            Some((Some(NameSource::Dns), "desktop-42.lan"))
        );
        let netbios_first = [NameSource::NetBios, NameSource::Dns];
        assert_eq!(
            best_name(&d, &netbios_first),
            Some((Some(NameSource::NetBios), "DESKTOP-42"))
        );
        d.mdns_name = Some("Janes-MacBook".into());
        d.mdns_instances
            .insert("70A1B2C3D4E5@Jane's MacBook".into());
        assert_eq!(
            best_name(&d, &NameSource::DEFAULT_ORDER).map(|(_, n)| n),
            Some("Jane's MacBook")
        );
        // A generated instance name is skipped for the host name.
        d.mdns_instances.clear();
        d.mdns_instances
            .insert("Chromecast-3f2a9c8e1b7d4e6fa0c1d2e3f4a5b6c7".into());
        assert_eq!(
            name_from(&d, NameSource::Mdns),
            Some("Janes-MacBook"),
            "generated names are not friendly names"
        );
        d.ident
            .txt
            .entry("_googlecast._tcp".into())
            .or_default()
            .insert("fn".into(), "Living Room TV".into());
        assert_eq!(name_from(&d, NameSource::Mdns), Some("Living Room TV"));
        d.label = Some("Mine".into());
        assert_eq!(best_name(&d, &[]), Some((None, "Mine")));

        // Bad or partial orders are repaired.
        let config = IdentityConfig {
            name_order: vec![NameSource::Upnp, NameSource::Upnp],
            ..Default::default()
        };
        assert_eq!(config.order().len(), 5);
        assert_eq!(config.order()[0], NameSource::Upnp);
        let loaded: IdentityConfig = serde_json::from_str("{\"llmnr\":false}").expect("json");
        assert!(!loaded.llmnr && loaded.mdns_reverse && loaded.auto_merge);
        assert_eq!(loaded.strictness, Strictness::Strict);
        assert_eq!(loaded.serials, SerialDisplay::Masked);
    }

    #[test]
    fn normalises_names() {
        assert_eq!(
            normalise("Janes-iPhone-2", true).as_deref(),
            Some("janesiphone")
        );
        assert_eq!(
            normalise("Jane's iPhone (3)", true).as_deref(),
            Some("janesiphone")
        );
        assert_eq!(normalise("DESKTOP-42", false).as_deref(), Some("desktop42"));
        assert_eq!(normalise("iPhone", true), None);
        assert_eq!(normalise("iPhone-2", true), None);
        assert_eq!(normalise("ab", false), None);
        assert!(looks_generated("3f2a9c8e-1b7d-4e6f-a0c1-d2e3f4a5b6c7"));
        assert!(!looks_generated("Living Room"));
    }

    #[test]
    fn matching_rules() {
        let old = with_info(
            device("mac:da:00:00:00:00:01", "da:00:00:00:00:01"),
            "Jane's iPhone",
            "iPhone15,2",
        );
        let young = with_info(
            device("mac:da:00:00:00:00:02", "da:00:00:00:00:02"),
            "Jane's iPhone",
            "iPhone15,2",
        );
        // Name and model and name: two kinds.
        assert!(compare(&young, &old, Strictness::Strictest).is_some());
        assert!(compare(&young, &old, Strictness::Strict).is_some());
        // Another model with the same name disagrees.
        let other = with_info(
            device("mac:da:00:00:00:00:03", "da:00:00:00:00:03"),
            "Jane's iPhone",
            "iPhone12,1",
        );
        assert!(compare(&young, &other, Strictness::Relaxed).is_none());
        // Only the router's name: relaxed only.
        let mut a = device("mac:da:00:00:00:00:04", "da:00:00:00:00:04");
        let mut b = device("mac:da:00:00:00:00:05", "da:00:00:00:00:05");
        a.dns_name = Some("pixel-of-sam.lan".into());
        b.dns_name = Some("pixel-of-sam.home".into());
        assert!(compare(&a, &b, Strictness::Strict).is_none());
        assert!(compare(&a, &b, Strictness::Relaxed).is_some());
        // Different NetBIOS names: never the same.
        a.netbios_name = Some("SAM-LAPTOP".into());
        b.netbios_name = Some("BOB-LAPTOP".into());
        assert!(compare(&a, &b, Strictness::Relaxed).is_none());
        // Kept apart by the user.
        let mut kept = young.clone();
        kept.ident.kept_apart.push(old.key.clone());
        assert!(compare(&kept, &old, Strictness::Relaxed).is_none());
        // Default names identify nothing.
        let mut c = device("mac:da:00:00:00:00:06", "da:00:00:00:00:06");
        let mut e = device("mac:da:00:00:00:00:07", "da:00:00:00:00:07");
        c.mdns_name = Some("iPhone".into());
        e.mdns_name = Some("iPhone-2".into());
        assert!(compare(&c, &e, Strictness::Relaxed).is_none());
    }

    #[test]
    fn merges_and_unmerges() {
        let mut old = with_info(
            device("mac:da:00:00:00:00:01", "da:00:00:00:00:01"),
            "Jane's iPhone",
            "iPhone15,2",
        );
        old.first_seen = 100;
        old.last_seen = 500;
        old.ip = Some("192.168.1.20".parse().expect("ip"));
        let mut young = with_info(
            device("mac:da:00:00:00:00:02", "da:00:00:00:00:02"),
            "Jane's iPhone",
            "iPhone15,2",
        );
        young.first_seen = 1000;
        young.last_seen = 1000;
        young.ip = Some("192.168.1.21".parse().expect("ip"));
        let mut store = Store {
            devices: vec![old, young],
            ..Default::default()
        };
        store.events.push_back(Event {
            id: 1,
            at: 1000,
            device: Some("mac:da:00:00:00:00:02".into()),
            kind: EventKind::NewDevice {
                ip: None,
                mac: None,
                vendor: None,
            },
        });
        let mut events: Vec<Event> = store.events.iter().cloned().collect();
        store.merge_private(1000, Strictness::Strict, &mut events);
        assert_eq!(store.devices.len(), 1);
        let d = &store.devices[0];
        assert_eq!(d.key, "mac:da:00:00:00:00:01");
        assert_eq!(
            d.mac.map(|m| m.to_string()).as_deref(),
            Some("da:00:00:00:00:02")
        );
        assert_eq!(d.ip, Some("192.168.1.21".parse().expect("ip")));
        assert_eq!(d.first_seen, 100);
        assert!(d.ident.has_alias("da:00:00:00:00:02".parse().expect("mac")));
        assert!(d.ident.merged[0].automatic);
        assert!(d.ident.merged[0].reason.contains("model and name"));
        // The "new device" event was withdrawn.
        assert!(store.events.is_empty());
        assert!(events.is_empty());

        // The user splits it back out: two devices, kept apart.
        let split = store
            .unmerge("mac:da:00:00:00:00:01", "mac:da:00:00:00:00:02")
            .expect("split");
        assert_eq!(split, "mac:da:00:00:00:00:02");
        assert_eq!(store.devices.len(), 2);
        let back = store.device(&split).expect("split device");
        assert_eq!(back.ip, Some("192.168.1.21".parse().expect("ip")));
        let original = store.device("mac:da:00:00:00:00:01").expect("original");
        assert_eq!(
            original.mac.map(|m| m.to_string()).as_deref(),
            Some("da:00:00:00:00:01")
        );
        assert!(original.ident.kept_apart.contains(&split));
        let all: Vec<&Device> = store.devices.iter().collect();
        assert!(possible_matches(&all, &split).is_empty());

        // Manual merge works whatever the names.
        assert!(store.merge(
            "mac:da:00:00:00:00:01",
            &split,
            2000,
            false,
            "The user merged them".into()
        ));
        assert_eq!(store.devices.len(), 1);
        assert!(!store.merge(
            "mac:da:00:00:00:00:01",
            "missing",
            2000,
            false,
            String::new()
        ));
    }

    #[test]
    fn auto_merge_needs_one_clear_match() {
        let mk = |n: u8, first: u64, last: u64| {
            let mut d = device(
                &format!("mac:da:00:00:00:00:0{n}"),
                &format!("da:00:00:00:00:0{n}"),
            );
            d.mdns_name = Some("Sams-Pixel".into());
            d.first_seen = first;
            d.last_seen = last;
            d
        };
        let mut store = Store {
            devices: vec![mk(1, 10, 20), mk(2, 11, 21), mk(3, 1000, 1000)],
            ..Default::default()
        };
        store.merge_private(1000, Strictness::Strict, &mut Vec::new());
        assert_eq!(store.devices.len(), 3, "two candidates: nothing merged");
        // Both are offered for the user to decide.
        let all: Vec<&Device> = store.devices.iter().collect();
        let offered = possible_matches(&all, "mac:da:00:00:00:00:03");
        assert_eq!(offered.len(), 2);
        assert!(offered[0].1.contains("Bonjour host name"));

        // A device seen in this same round is a different device.
        let mut store = Store {
            devices: vec![mk(1, 10, 1000), mk(3, 1000, 1000)],
            ..Default::default()
        };
        store.merge_private(1000, Strictness::Strict, &mut Vec::new());
        assert_eq!(store.devices.len(), 2);

        // A global (factory) address on the new device: not merged.
        let mut store = Store::default();
        let mut global = mk(3, 1000, 1000);
        global.mac = Some("00:11:22:00:00:03".parse().expect("mac"));
        store.devices = vec![mk(1, 10, 20), global];
        store.merge_private(1000, Strictness::Strict, &mut Vec::new());
        assert_eq!(store.devices.len(), 2);

        // One clear match: merged.
        let mut store = Store {
            devices: vec![mk(1, 10, 20), mk(3, 1000, 1000)],
            ..Default::default()
        };
        store.merge_private(1000, Strictness::Strict, &mut Vec::new());
        assert_eq!(store.devices.len(), 1);
    }
}
