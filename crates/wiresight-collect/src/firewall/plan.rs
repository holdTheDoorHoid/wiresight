//! From rules and mode to the exact filters Windows should have. Pure: no
//! I/O, so the result can be tested and compared with what is installed.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wiresight_win::wfp::{AppId, Condition, FilterAction, FilterSpec, Layer, Persistence};

use super::places::Expansions;
use super::profiles::malware_port_rules;
use super::ranges::RangeSet;
use super::rule::{
    Action, Attempt, Direction, Lifetime, PortRange, Protocol, Remote, Rule, SYSTEM_PROGRAM,
    internet_ranges, local_networks, precedence,
};

/// Traffic that never leaves this PC is always let through by Wiresight.
const WEIGHT_LOOPBACK: u64 = 1_000_000;
/// Rules about this PC itself (loopback) sit above the loopback exception,
/// which they narrow for one program.
const WEIGHT_THIS_PC: u64 = 1_100_000;
/// "Block all" sits under the loopback exception and above every rule.
const WEIGHT_BLOCK_ALL: u64 = 900_000;
/// Addresses on threat lists set to block: above every rule, so no Allow
/// rule lets them through (the lists' exceptions do that instead).
const WEIGHT_THREATS: u64 = 800_000;
/// Address ranges per threat-list filter (conditions on the same field
/// match if any one does).
pub const THREAT_CHUNK: usize = 256;
/// Marker in the second-highest byte of the key of every threat-list
/// filter, so those filters can be recognised (and kept) while the lists
/// are still being read at start-up.
const THREAT_MARK: u8 = 0x7E;

/// Whether a filter key belongs to a threat-list filter.
pub fn is_threat_key(key: u128) -> bool {
    ((key >> 112) & 0xFF) as u8 == THREAT_MARK
}

fn set_second_byte(key: u128, value: u8) -> u128 {
    (key & !(0xFF << 112)) | (u128::from(value) << 112)
}
/// Rules (including the built-in lockdown exceptions) sit in this band.
const WEIGHT_RULES: u64 = 10_000;
/// Lockdown's catch-all block is the last thing looked at.
const WEIGHT_LOCKDOWN: u64 = 100;

/// How the firewall treats traffic no rule mentions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Mode {
    /// Everything is allowed except what rules block.
    #[default]
    Normal,
    /// Outgoing connections are blocked unless a rule (or a built-in
    /// exception) allows them.
    Lockdown,
    /// Like lockdown, and the user is asked right away about each program
    /// that is held back.
    Ask,
}

impl Mode {
    pub const ALL: [Mode; 3] = [Mode::Normal, Mode::Ask, Mode::Lockdown];

    pub fn label(self) -> &'static str {
        match self {
            Mode::Normal => "Normal",
            Mode::Lockdown => "Lockdown",
            Mode::Ask => "Ask to connect",
        }
    }

    /// Outgoing connections no rule allows are blocked.
    pub fn holds_unknown(self) -> bool {
        matches!(self, Mode::Lockdown | Mode::Ask)
    }

    /// Why a connection no rule allows is blocked in this mode.
    fn catch_all(self) -> Cause {
        if self == Mode::Ask {
            Cause::Ask
        } else {
            Cause::Lockdown
        }
    }
}

/// Exceptions that keep Windows working in lockdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Builtins {
    /// Name lookups through the DNS Client service.
    pub dns: bool,
    /// Getting an address from the router (DHCP and DHCPv6).
    pub dhcp: bool,
    /// Windows Time synchronisation.
    pub time: bool,
    /// The connectivity check behind the taskbar's network icon.
    pub network_check: bool,
    /// File and printer sharing (the kernel) on the local network.
    pub file_sharing: bool,
    /// Windows services over HTTPS, which includes Windows Update.
    pub windows_services: bool,
}

impl Default for Builtins {
    fn default() -> Self {
        Builtins {
            dns: true,
            dhcp: true,
            time: true,
            network_check: true,
            file_sharing: true,
            windows_services: false,
        }
    }
}

/// A built-in exception.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Builtin {
    Wiresight,
    Dns,
    Dhcp,
    Time,
    NetworkCheck,
    FileSharing,
    WindowsServices,
}

impl Builtin {
    pub const ALL: [Builtin; 7] = [
        Builtin::Wiresight,
        Builtin::Dns,
        Builtin::Dhcp,
        Builtin::Time,
        Builtin::NetworkCheck,
        Builtin::FileSharing,
        Builtin::WindowsServices,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Builtin::Wiresight => "Wiresight itself",
            Builtin::Dns => "Name lookups (DNS Client)",
            Builtin::Dhcp => "Getting a network address (DHCP)",
            Builtin::Time => "Clock sync (Windows Time)",
            Builtin::NetworkCheck => "Network status check",
            Builtin::FileSharing => "File and printer sharing on the local network",
            Builtin::WindowsServices => "Windows services over HTTPS, including Windows Update",
        }
    }

    pub fn explain(self) -> &'static str {
        match self {
            Builtin::Wiresight => {
                "So address lookups and VirusTotal checks keep working. Always on."
            }
            Builtin::Dns => {
                "svchost.exe to port 53. Without it no program can turn names into addresses."
            }
            Builtin::Dhcp => {
                "UDP ports 67/68 and 546/547. Without it the PC loses its address when the lease ends."
            }
            Builtin::Time => "svchost.exe to UDP port 123.",
            Builtin::NetworkCheck => {
                "svchost.exe to TCP port 80. Without it Windows shows \"No internet\" and some apps refuse to connect."
            }
            Builtin::FileSharing => {
                "The Windows kernel (System) to private network addresses: shared folders, NAS drives and printers."
            }
            Builtin::WindowsServices => {
                "svchost.exe to TCP port 443. Shared by many Windows services, so it is off by default."
            }
        }
    }

    fn enabled(self, builtins: &Builtins) -> bool {
        match self {
            Builtin::Wiresight => true,
            Builtin::Dns => builtins.dns,
            Builtin::Dhcp => builtins.dhcp,
            Builtin::Time => builtins.time,
            Builtin::NetworkCheck => builtins.network_check,
            Builtin::FileSharing => builtins.file_sharing,
            Builtin::WindowsServices => builtins.windows_services,
        }
    }
}

/// Why a filter exists; blocked connections are traced back to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Cause {
    Rule(u64),
    Builtin(Builtin),
    Lockdown,
    /// Held back in Ask mode until the user decides.
    Ask,
    BlockAll,
    Loopback,
    /// The address is on a threat list set to block.
    ThreatList,
    /// The port is on the malware port list.
    MalwarePorts,
}

/// A filter to install and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    pub spec: FilterSpec,
    pub cause: Cause,
}

/// Everything the plan depends on.
#[derive(Debug, Clone)]
pub struct Inputs<'a> {
    pub rules: &'a [Rule],
    pub mode: Mode,
    pub block_all: bool,
    pub builtins: &'a Builtins,
    /// Wiresight's own executable, allowed in lockdown.
    pub self_exe: Option<&'a Path>,
    /// The Windows folder, for svchost.exe.
    pub windows_dir: &'a Path,
    pub now: u64,
    pub boot: Option<u64>,
    /// Addresses to block from threat lists. `None` while the lists are
    /// still being read: threat filters already in Windows are then left
    /// as they are.
    pub threats: Option<&'a RangeSet>,
    /// Block the malware port list.
    pub malware_ports: bool,
    /// The firewall profile in force: rules that belong to other profiles
    /// only are left out. `None` considers every rule.
    pub profile: Option<u32>,
    /// Countries, host names and the like, turned into address ranges.
    /// Rules about a remote that is not here are not in force.
    pub expanded: Option<&'a Expansions>,
    /// Firewall control is paused: no filters at all.
    pub paused: bool,
}

impl<'a> Inputs<'a> {
    /// Whether `rule` takes part now: on, not run out, valid, in the
    /// profile in force and, for a country or host name, worked out.
    pub fn in_force(&self, rule: &Rule) -> bool {
        rule.enabled
            && !rule.expired(self.now, self.boot)
            && rule.in_profile(self.profile)
            && rule.validate().is_ok()
            && rule.remote.as_ref().is_none_or(|r| {
                !r.needs_expansion() || self.expanded.is_some_and(|e| e.ranges(r).is_some())
            })
    }

    /// Whether `rule` applies to `attempt`, with expanded remotes.
    pub fn matches(&self, rule: &Rule, attempt: &Attempt) -> bool {
        match &rule.remote {
            Some(r) if r.needs_expansion() => {
                rule.matches_except_remote(attempt)
                    && attempt
                        .remote
                        .is_some_and(|ip| self.expanded.is_some_and(|e| e.contains(r, ip)))
            }
            _ => rule.matches(attempt),
        }
    }

    /// Inputs with nothing on but `rules`: normal mode, no threat lists, no
    /// malware ports. For tests and for working out "what if".
    pub fn new(rules: &'a [Rule], builtins: &'a Builtins, windows_dir: &'a Path) -> Inputs<'a> {
        Inputs {
            rules,
            mode: Mode::Normal,
            block_all: false,
            builtins,
            self_exe: None,
            windows_dir,
            now: 0,
            boot: None,
            threats: None,
            malware_ports: false,
            profile: None,
            expanded: None,
            paused: false,
        }
    }
}

fn rule_weight(rule: &Rule) -> u64 {
    // Rules about this PC itself must outweigh the loopback exception.
    let base = if rule.remote == Some(Remote::ThisPc) {
        WEIGHT_THIS_PC
    } else {
        WEIGHT_RULES
    };
    base + u64::from(rule.specificity()) * 10 + if rule.action == Action::Block { 5 } else { 0 }
}

fn persistence(lifetime: Lifetime) -> Persistence {
    match lifetime {
        Lifetime::Always => Persistence::Persistent,
        Lifetime::Until(_) | Lifetime::UntilReboot { .. } => Persistence::UntilReboot,
        Lifetime::WhileOpen => Persistence::Session,
    }
}

/// Stable key for a filter: a hash of everything about it, so any change
/// gives a new key and the reconcile step only has to compare keys.
fn key_for(spec: &FilterSpec) -> u128 {
    let canonical = format!(
        "{:?}|{:?}|{:?}|{}|{:?}|{}|{}",
        spec.layer,
        spec.action,
        spec.persistence,
        spec.weight,
        spec.conditions,
        spec.name,
        spec.description
    );
    let digest = Sha256::digest(canonical.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    let mut key = u128::from_be_bytes(bytes);
    // Only threat-list filters carry the threat marker.
    if is_threat_key(key) {
        key = set_second_byte(key, THREAT_MARK ^ 1);
    }
    spec.persistence.stamp(key)
}

fn network_condition(addr: IpAddr, prefix: u8) -> Condition {
    match addr {
        IpAddr::V4(a) => Condition::RemoteV4 { addr: a, prefix },
        IpAddr::V6(a) => Condition::RemoteV6 { addr: a, prefix },
    }
}

/// Conditions for a remote end, for the IPv4 (`v6` false) or IPv6 layers.
/// Several conditions on the remote address match if any one does.
fn remote_conditions(remote: &Remote, v6: bool) -> Vec<Condition> {
    match *remote {
        Remote::Address(a) => {
            let prefix = if a.is_ipv4() { 32 } else { 128 };
            vec![network_condition(a, prefix)]
        }
        Remote::Network { addr, prefix } => vec![network_condition(addr, prefix)],
        Remote::Range {
            first: IpAddr::V4(a),
            last: IpAddr::V4(b),
        } => vec![Condition::RemoteV4Range(a, b)],
        Remote::Range { first, last } => {
            let six = |ip: IpAddr| match ip {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            vec![Condition::RemoteV6Range(six(first), six(last))]
        }
        Remote::LocalNetwork => local_networks()
            .into_iter()
            .filter(|(addr, _)| addr.is_ipv6() == v6)
            .map(|(addr, prefix)| network_condition(addr, prefix))
            .collect(),
        Remote::Internet => internet_ranges(v6)
            .into_iter()
            .map(|(first, last)| match (first, last) {
                (IpAddr::V4(a), IpAddr::V4(b)) => Condition::RemoteV4Range(a, b),
                (a, b) => {
                    let six = |ip: IpAddr| match ip {
                        IpAddr::V6(v6) => v6,
                        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                    };
                    Condition::RemoteV6Range(six(a), six(b))
                }
            })
            .collect(),
        Remote::ThisPc => vec![Condition::Loopback],
        Remote::Country(_) | Remote::Continent(_) | Remote::Asn(_) | Remote::Domain(_) => {
            Vec::new()
        }
    }
}

/// Conditions for an expanded remote (country, host name and so on), in
/// groups of at most [`THREAT_CHUNK`]: one filter each.
fn expanded_conditions(set: &RangeSet, v6: bool) -> Vec<Vec<Condition>> {
    let conditions: Vec<Condition> = if v6 {
        set.v6_ranges()
            .iter()
            .map(|&(a, b)| {
                if a == b {
                    Condition::RemoteV6 {
                        addr: a.into(),
                        prefix: 128,
                    }
                } else {
                    Condition::RemoteV6Range(a.into(), b.into())
                }
            })
            .collect()
    } else {
        set.v4_ranges()
            .iter()
            .map(|&(a, b)| {
                if a == b {
                    Condition::RemoteV4 {
                        addr: a.into(),
                        prefix: 32,
                    }
                } else {
                    Condition::RemoteV4Range(a.into(), b.into())
                }
            })
            .collect()
    };
    conditions
        .chunks(THREAT_CHUNK)
        .map(<[Condition]>::to_vec)
        .collect()
}

/// Filters for one rule: one per layer it touches (and, for an expanded
/// remote, one per group of address ranges). A rule whose remote needs
/// expanding and is not ready gives none.
fn rule_filters(
    rule: &Rule,
    weight: u64,
    persistence: Persistence,
    cause: Cause,
    label: &str,
    expanded: Option<&Expansions>,
) -> Vec<Planned> {
    let set = match &rule.remote {
        Some(r) if r.needs_expansion() => match expanded.and_then(|e| e.ranges(r)) {
            Some(set) => Some(set),
            None => return Vec::new(),
        },
        _ => None,
    };
    let mut layers = Vec::new();
    let both: &[bool] = &[false, true];
    let families: Vec<bool> = match (&rule.remote, set) {
        (_, Some(set)) => both
            .iter()
            .copied()
            .filter(|v6| {
                if *v6 {
                    !set.v6_ranges().is_empty()
                } else {
                    !set.v4_ranges().is_empty()
                }
            })
            .collect(),
        (Some(r), None) => r.families().to_vec(),
        (None, None) => both.to_vec(),
    };
    for &v6 in &families {
        if rule.direction.outbound() {
            layers.push(if v6 {
                Layer::ConnectV6
            } else {
                Layer::ConnectV4
            });
        }
        if rule.direction.inbound() {
            layers.push(if v6 { Layer::AcceptV6 } else { Layer::AcceptV4 });
        }
    }
    let mut conditions = Vec::new();
    if let Some(program) = &rule.program {
        conditions.push(Condition::App(if program.as_os_str() == SYSTEM_PROGRAM {
            AppId::System
        } else {
            AppId::Path(program.clone())
        }));
    }
    conditions.extend(
        rule.remote_ports
            .iter()
            .map(|p| Condition::RemotePort(p.first, p.last)),
    );
    conditions.extend(
        rule.local_ports
            .iter()
            .map(|p| Condition::LocalPort(p.first, p.last)),
    );
    if let Some(n) = rule.protocol.number() {
        conditions.push(Condition::Protocol(n));
    }
    let action = match rule.action {
        Action::Allow => FilterAction::Permit,
        Action::Block => FilterAction::Block,
    };
    let mut out = Vec::new();
    for layer in layers {
        let groups = match (&rule.remote, set) {
            (_, Some(set)) => expanded_conditions(set, layer.v6()),
            (Some(remote), None) => vec![remote_conditions(remote, layer.v6())],
            (None, None) => vec![Vec::new()],
        };
        let parts = groups.len();
        for (part, group) in groups.into_iter().enumerate() {
            let mut conditions = conditions.clone();
            // The address comes right after the program, as before.
            let at = usize::from(rule.program.is_some());
            for (i, c) in group.into_iter().enumerate() {
                conditions.insert(at + i, c);
            }
            let name = if parts > 1 {
                format!(
                    "Wiresight: {} (part {} of {parts})",
                    rule.summary(),
                    part + 1
                )
            } else {
                format!("Wiresight: {}", rule.summary())
            };
            let mut spec = FilterSpec {
                key: 0,
                name,
                description: label.to_owned(),
                layer,
                action,
                weight,
                persistence,
                conditions,
            };
            spec.key = key_for(&spec);
            out.push(Planned { spec, cause });
        }
    }
    out
}

/// Block filters for threat-list addresses: outgoing and incoming, in
/// chunks of [`THREAT_CHUNK`] ranges per filter.
fn threat_filters(set: &RangeSet) -> Vec<Planned> {
    let v4: Vec<Condition> = set
        .v4_ranges()
        .iter()
        .map(|&(a, b)| {
            if a == b {
                Condition::RemoteV4 {
                    addr: a.into(),
                    prefix: 32,
                }
            } else {
                Condition::RemoteV4Range(a.into(), b.into())
            }
        })
        .collect();
    let v6: Vec<Condition> = set
        .v6_ranges()
        .iter()
        .map(|&(a, b)| {
            if a == b {
                Condition::RemoteV6 {
                    addr: a.into(),
                    prefix: 128,
                }
            } else {
                Condition::RemoteV6Range(a.into(), b.into())
            }
        })
        .collect();
    let mut out = Vec::new();
    for (conditions, layers) in [
        (v4, [Layer::ConnectV4, Layer::AcceptV4]),
        (v6, [Layer::ConnectV6, Layer::AcceptV6]),
    ] {
        let parts = conditions.len().div_ceil(THREAT_CHUNK);
        for (i, chunk) in conditions.chunks(THREAT_CHUNK).enumerate() {
            for layer in layers {
                let name = format!("Threat lists, part {} of {parts}", i + 1);
                let mut spec = FilterSpec {
                    key: 0,
                    name: format!("Wiresight: {name}"),
                    description: name,
                    layer,
                    action: FilterAction::Block,
                    weight: WEIGHT_THREATS,
                    persistence: Persistence::Persistent,
                    conditions: chunk.to_vec(),
                };
                spec.key = set_second_byte(key_for(&spec), THREAT_MARK);
                out.push(Planned {
                    spec,
                    cause: Cause::ThreatList,
                });
            }
        }
    }
    out
}

/// The built-in lockdown exceptions as rules.
pub fn builtin_rules(
    builtins: &Builtins,
    self_exe: Option<&Path>,
    windows_dir: &Path,
) -> Vec<(Builtin, Rule)> {
    let svchost = windows_dir.join("System32").join("svchost.exe");
    let allow = |program: Option<PathBuf>, protocol, remote_ports: &[u16]| Rule {
        action: Action::Allow,
        program,
        protocol,
        remote_ports: remote_ports.iter().map(|&p| PortRange::one(p)).collect(),
        direction: Direction::Outbound,
        ..Rule::default()
    };
    let mut out = Vec::new();
    for builtin in Builtin::ALL {
        if !builtin.enabled(builtins) {
            continue;
        }
        match builtin {
            Builtin::Wiresight => {
                if let Some(exe) = self_exe {
                    out.push((builtin, allow(Some(exe.to_path_buf()), Protocol::Any, &[])));
                }
            }
            Builtin::Dns => out.push((builtin, allow(Some(svchost.clone()), Protocol::Any, &[53]))),
            Builtin::Dhcp => out.push((
                builtin,
                Rule {
                    local_ports: vec![PortRange::one(68), PortRange::one(546)],
                    ..allow(None, Protocol::Udp, &[67, 547])
                },
            )),
            Builtin::Time => {
                out.push((builtin, allow(Some(svchost.clone()), Protocol::Udp, &[123])))
            }
            Builtin::NetworkCheck => {
                out.push((builtin, allow(Some(svchost.clone()), Protocol::Tcp, &[80])))
            }
            Builtin::WindowsServices => {
                out.push((builtin, allow(Some(svchost.clone()), Protocol::Tcp, &[443])))
            }
            Builtin::FileSharing => {
                for network in [
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "169.254.0.0/16",
                    "fe80::/10",
                    "fc00::/7",
                ] {
                    out.push((
                        builtin,
                        Rule {
                            remote: Remote::parse(network).ok(),
                            ..allow(Some(PathBuf::from(SYSTEM_PROGRAM)), Protocol::Any, &[])
                        },
                    ));
                }
            }
        }
    }
    out
}

fn bare(
    name: &str,
    layer: Layer,
    action: FilterAction,
    weight: u64,
    persistence: Persistence,
    conditions: Vec<Condition>,
    cause: Cause,
) -> Planned {
    let mut spec = FilterSpec {
        key: 0,
        name: format!("Wiresight: {name}"),
        description: name.to_owned(),
        layer,
        action,
        weight,
        persistence,
        conditions,
    };
    spec.key = key_for(&spec);
    Planned { spec, cause }
}

/// Every filter Windows should have for these inputs. Empty when nothing
/// is blocked, so a Wiresight that blocks nothing leaves nothing behind.
pub fn plan(inputs: &Inputs) -> Vec<Planned> {
    if inputs.paused {
        // Paused: every Wiresight filter comes out of Windows; the rules stay.
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut rules: Vec<&Rule> = inputs.rules.iter().filter(|r| inputs.in_force(r)).collect();
    rules.sort_by(|a, b| precedence(a, b));
    for rule in rules {
        out.extend(rule_filters(
            rule,
            rule_weight(rule),
            persistence(rule.lifetime),
            Cause::Rule(rule.id),
            &format!("Rule {}", rule.id),
            inputs.expanded,
        ));
    }

    if inputs.malware_ports {
        for rule in malware_port_rules() {
            out.extend(rule_filters(
                &rule,
                rule_weight(&rule),
                Persistence::Persistent,
                Cause::MalwarePorts,
                "Malware ports",
                None,
            ));
        }
    }

    if let Some(threats) = inputs.threats {
        out.extend(threat_filters(threats));
    }

    if inputs.mode.holds_unknown() {
        for (builtin, rule) in builtin_rules(inputs.builtins, inputs.self_exe, inputs.windows_dir) {
            out.extend(rule_filters(
                &rule,
                rule_weight(&rule),
                Persistence::Persistent,
                Cause::Builtin(builtin),
                &format!("Lockdown exception: {}", builtin.label()),
                None,
            ));
        }
        let name = if inputs.mode == Mode::Ask {
            "Ask to connect: block outgoing connections no rule allows"
        } else {
            "Lockdown: block outgoing connections no rule allows"
        };
        for layer in [Layer::ConnectV4, Layer::ConnectV6] {
            out.push(bare(
                name,
                layer,
                FilterAction::Block,
                WEIGHT_LOCKDOWN,
                Persistence::Persistent,
                Vec::new(),
                inputs.mode.catch_all(),
            ));
        }
    }

    if inputs.block_all {
        for layer in Layer::ALL {
            out.push(bare(
                "Block all network traffic",
                layer,
                FilterAction::Block,
                WEIGHT_BLOCK_ALL,
                Persistence::UntilReboot,
                Vec::new(),
                Cause::BlockAll,
            ));
        }
    }

    // Nothing of ours to override, so no exception is needed either.
    let blocks = out.iter().any(|p| p.spec.action == FilterAction::Block);
    if !blocks {
        // Allow rules alone change nothing (everything is allowed), so
        // leave Windows untouched.
        return Vec::new();
    }
    for layer in Layer::ALL {
        out.push(bare(
            "Traffic that stays on this PC",
            layer,
            FilterAction::Permit,
            WEIGHT_LOOPBACK,
            Persistence::Persistent,
            vec![Condition::Loopback],
            Cause::Loopback,
        ));
    }
    out
}

/// What Wiresight would do with `attempt`, worked out the same way Windows
/// arbitrates the planned filters: the highest-weight match decides. For
/// the interface ("which rule decides?") and for tests.
pub fn decide(inputs: &Inputs, attempt: &Attempt, loopback: bool) -> (Action, Option<Cause>) {
    if inputs.paused {
        return (Action::Allow, None);
    }
    let this_pc = loopback || attempt.remote.is_some_and(|ip| Remote::ThisPc.contains(ip));
    if this_pc {
        // Only rules about this PC itself outweigh the loopback exception;
        // they match whatever loopback address was used.
        let here = Attempt {
            remote: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            ..*attempt
        };
        return inputs
            .rules
            .iter()
            .filter(|r| r.remote == Some(Remote::ThisPc) && inputs.in_force(r))
            .filter(|r| r.matches(&here))
            .map(|r| (rule_weight(r), r.action, Cause::Rule(r.id)))
            .max_by_key(|c| c.0)
            .map_or((Action::Allow, None), |(_, action, cause)| {
                (action, Some(cause))
            });
    }
    if inputs.block_all {
        return (Action::Block, Some(Cause::BlockAll));
    }
    let mut candidates: Vec<(u64, Action, Cause)> = inputs
        .rules
        .iter()
        .filter(|r| inputs.in_force(r))
        .filter(|r| inputs.matches(r, attempt))
        .map(|r| (rule_weight(r), r.action, Cause::Rule(r.id)))
        .collect();
    if inputs.malware_ports {
        candidates.extend(
            malware_port_rules()
                .iter()
                .filter(|r| r.matches(attempt))
                .map(|r| (rule_weight(r), Action::Block, Cause::MalwarePorts)),
        );
    }
    if let (Some(threats), Some(ip)) = (inputs.threats, attempt.remote)
        && threats.contains(ip)
    {
        candidates.push((WEIGHT_THREATS, Action::Block, Cause::ThreatList));
    }
    if inputs.mode.holds_unknown() {
        candidates.extend(
            builtin_rules(inputs.builtins, inputs.self_exe, inputs.windows_dir)
                .into_iter()
                .filter(|(_, r)| r.matches(attempt))
                .map(|(b, r)| (rule_weight(&r), r.action, Cause::Builtin(b))),
        );
        if attempt.outbound {
            candidates.push((WEIGHT_LOCKDOWN, Action::Block, inputs.mode.catch_all()));
        }
    }
    candidates
        .into_iter()
        .max_by(|a, b| {
            a.0.cmp(&b.0)
                // Equal weights only happen between rules of the same
                // action; prefer a rule over a built-in for the label.
                .then_with(|| matches!(a.2, Cause::Rule(_)).cmp(&matches!(b.2, Cause::Rule(_))))
        })
        .map_or((Action::Allow, None), |(_, action, cause)| {
            (action, Some(cause))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::rule::parse_ports;

    fn windows() -> PathBuf {
        PathBuf::from(r"C:\Windows")
    }

    fn chrome() -> PathBuf {
        PathBuf::from(r"C:\Program Files\Chrome\chrome.exe")
    }

    fn inputs<'a>(
        rules: &'a [Rule],
        mode: Mode,
        builtins: &'a Builtins,
        dir: &'a Path,
    ) -> Inputs<'a> {
        Inputs {
            rules,
            mode,
            block_all: false,
            builtins,
            self_exe: Some(Path::new(r"C:\Tools\wiresight.exe")),
            windows_dir: dir,
            now: 1000,
            boot: Some(10),
            threats: None,
            malware_ports: false,
            profile: None,
            expanded: None,
            paused: false,
        }
    }

    #[test]
    fn internet_is_everything_but_the_lan_and_this_pc() {
        let net = Remote::Internet;
        for ip in ["8.8.8.8", "93.184.215.14", "2606:4700::1111", "240.0.0.1"] {
            assert!(
                net.contains(ip.parse().unwrap_or(IpAddr::V4(0.into()))),
                "{ip}"
            );
        }
        for ip in [
            "10.1.2.3",
            "192.168.1.1",
            "127.0.0.1",
            "0.0.0.0",
            "224.0.0.251",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "fd00::5",
            "::ffff:192.168.1.1",
        ] {
            assert!(
                !net.contains(ip.parse().unwrap_or(IpAddr::V4(0.into()))),
                "{ip}"
            );
        }
        // The ranges cover exactly the same addresses.
        let v4 = internet_ranges(false);
        let inside = |ip: IpAddr| {
            v4.iter()
                .chain(internet_ranges(true).iter())
                .any(|&(a, b)| Remote::Range { first: a, last: b }.contains(ip))
        };
        for ip in ["8.8.8.8", "11.0.0.0", "9.255.255.255", "2606:4700::1111"] {
            let ip: IpAddr = ip.parse().unwrap_or(IpAddr::V4(0.into()));
            assert!(inside(ip), "{ip}");
        }
        for ip in ["10.0.0.0", "10.255.255.255", "127.0.0.1", "fe80::1", "::1"] {
            let ip: IpAddr = ip.parse().unwrap_or(IpAddr::V4(0.into()));
            assert!(!inside(ip), "{ip}");
        }
        assert_eq!(v4.first().map(|r| r.0.to_string()), Some("1.0.0.0".into()));
        assert_eq!(Remote::parse("Internet"), Ok(Remote::Internet));
        assert_eq!(Remote::parse("this PC"), Ok(Remote::ThisPc));
        assert_eq!(Remote::parse(&Remote::ThisPc.text()), Ok(Remote::ThisPc));
    }

    #[test]
    fn this_pc_rules_outweigh_the_loopback_exception() {
        let builtins = Builtins::default();
        let dir = windows();
        let chrome = chrome();
        let rules = [
            Rule {
                id: 1,
                program: Some(chrome.clone()),
                remote: Some(Remote::ThisPc),
                direction: Direction::Both,
                ..Rule::default()
            },
            Rule {
                id: 2,
                program: Some(chrome.clone()),
                remote: Some(Remote::Internet),
                ..Rule::default()
            },
        ];
        let normal = inputs(&rules, Mode::Normal, &builtins, &dir);
        assert_eq!(
            decide(&normal, &attempt(&chrome, "127.0.0.1", 9222, 6), true),
            (Action::Block, Some(Cause::Rule(1)))
        );
        // Another program on this PC is not affected.
        let other = PathBuf::from(r"C:\Apps\other.exe");
        assert_eq!(
            decide(&normal, &attempt(&other, "127.0.0.1", 9222, 6), true),
            (Action::Allow, None)
        );
        assert_eq!(
            decide(&normal, &attempt(&chrome, "8.8.8.8", 443, 6), false),
            (Action::Block, Some(Cause::Rule(2)))
        );
        assert_eq!(
            decide(&normal, &attempt(&chrome, "192.168.1.1", 443, 6), false),
            (Action::Allow, None)
        );
        let planned = plan(&normal);
        let loopback = planned
            .iter()
            .find(|p| p.cause == Cause::Loopback)
            .map_or(0, |p| p.spec.weight);
        let this_pc: Vec<_> = planned
            .iter()
            .filter(|p| p.cause == Cause::Rule(1))
            .collect();
        assert_eq!(this_pc.len(), 4);
        for p in this_pc {
            assert!(p.spec.weight > loopback);
            assert!(p.spec.conditions.contains(&Condition::Loopback));
        }
        let internet: Vec<_> = planned
            .iter()
            .filter(|p| p.cause == Cause::Rule(2))
            .collect();
        assert_eq!(internet.len(), 2);
        assert!(internet.iter().all(|p| p.spec.conditions.len() > 3));
    }

    #[test]
    fn pausing_removes_every_filter_and_keeps_the_rules() {
        let builtins = Builtins::default();
        let dir = windows();
        let chrome = chrome();
        let rules = [Rule {
            id: 1,
            program: Some(chrome.clone()),
            ..Rule::default()
        }];
        let threats = RangeSet::never_listed();
        let running = Inputs {
            block_all: true,
            threats: Some(&threats),
            malware_ports: true,
            ..inputs(&rules, Mode::Lockdown, &builtins, &dir)
        };
        assert!(!plan(&running).is_empty());
        let paused = Inputs {
            paused: true,
            ..running.clone()
        };
        assert!(plan(&paused).is_empty());
        assert_eq!(
            decide(&paused, &attempt(&chrome, "8.8.8.8", 443, 6), false),
            (Action::Allow, None)
        );
        assert!(!crate::firewall::ask::may_ask(&Inputs {
            mode: Mode::Ask,
            ..paused.clone()
        }));
        // Resuming brings the same filters back.
        assert_eq!(
            plan(&running),
            plan(&Inputs {
                paused: false,
                ..paused
            })
        );
    }

    #[test]
    fn expanded_rules_wait_for_their_ranges() {
        use crate::firewall::places::{Expansion, Expansions};
        use std::sync::Arc;
        let builtins = Builtins::default();
        let dir = windows();
        let chrome = chrome();
        let ru = Remote::Country("RU".into());
        let rules = [Rule {
            id: 7,
            remote: Some(ru.clone()),
            direction: Direction::Both,
            ..Rule::default()
        }];
        let to = attempt(&chrome, "5.8.1.1", 443, 6);
        // Not worked out yet: kept, but not in force.
        let waiting = inputs(&rules, Mode::Normal, &builtins, &dir);
        assert!(plan(&waiting).is_empty());
        assert_eq!(decide(&waiting, &to, false), (Action::Allow, None));
        let mut unavailable = Expansions::default();
        unavailable
            .sets
            .insert(ru.clone(), Expansion::Unavailable("no database".into()));
        let not_downloaded = Inputs {
            expanded: Some(&unavailable),
            ..inputs(&rules, Mode::Normal, &builtins, &dir)
        };
        assert!(plan(&not_downloaded).is_empty());

        // 600 separate ranges: three filters per layer.
        let mut set = RangeSet::new();
        for i in 0..600u32 {
            set.push_addr(IpAddr::V4((0x0508_0000 + i * 4).into()));
        }
        set.push_cidr("2a02:6b8::".parse().unwrap_or(IpAddr::V4(0.into())), 32);
        set.normalize();
        let mut ready = Expansions::default();
        ready
            .sets
            .insert(ru.clone(), Expansion::Ready(Arc::new(set)));
        let normal = Inputs {
            expanded: Some(&ready),
            ..inputs(&rules, Mode::Normal, &builtins, &dir)
        };
        assert_eq!(
            decide(&normal, &attempt(&chrome, "5.8.0.4", 443, 6), false),
            (Action::Block, Some(Cause::Rule(7)))
        );
        assert_eq!(
            decide(&normal, &attempt(&chrome, "5.8.0.5", 443, 6), false),
            (Action::Allow, None)
        );
        let planned = plan(&normal);
        let mine: Vec<_> = planned
            .iter()
            .filter(|p| p.cause == Cause::Rule(7))
            .collect();
        let v4 = mine.iter().filter(|p| !p.spec.layer.v6()).count();
        let v6 = mine.iter().filter(|p| p.spec.layer.v6()).count();
        assert_eq!((v4, v6), (6, 2));
        assert!(mine.iter().all(|p| p.spec.conditions.len() <= THREAT_CHUNK));
        let keys: std::collections::HashSet<_> = mine.iter().map(|p| p.spec.key).collect();
        assert_eq!(keys.len(), mine.len());
    }

    #[test]
    fn rules_of_other_profiles_are_left_out() {
        let builtins = Builtins::default();
        let dir = windows();
        let chrome = chrome();
        let rules = [
            Rule {
                id: 1,
                program: Some(chrome.clone()),
                profiles: [3].into_iter().collect(),
                ..Rule::default()
            },
            Rule {
                id: 2,
                action: Action::Allow,
                program: Some(chrome.clone()),
                remote_ports: parse_ports("443").unwrap_or_default(),
                ..Rule::default()
            },
        ];
        let at = |profile| Inputs {
            profile,
            ..inputs(&rules, Mode::Normal, &builtins, &dir)
        };
        let to = attempt(&chrome, "93.184.215.14", 80, 6);
        assert_eq!(
            decide(&at(Some(3)), &to, false),
            (Action::Block, Some(Cause::Rule(1)))
        );
        assert_eq!(decide(&at(Some(1)), &to, false), (Action::Allow, None));
        // Rules for every profile apply everywhere.
        let https = attempt(&chrome, "93.184.215.14", 443, 6);
        assert_eq!(
            decide(&at(Some(1)), &https, false),
            (Action::Allow, Some(Cause::Rule(2)))
        );
        assert!(plan(&at(Some(1))).iter().all(|p| p.cause != Cause::Rule(1)));
        assert!(plan(&at(Some(3))).iter().any(|p| p.cause == Cause::Rule(1)));
    }

    #[test]
    fn local_network_rules_cover_both_families() {
        let builtins = Builtins::default();
        let dir = windows();
        let rules = [Rule {
            id: 1,
            program: Some(chrome()),
            remote: Some(Remote::LocalNetwork),
            direction: Direction::Both,
            ..Rule::default()
        }];
        let planned = plan(&inputs(&rules, Mode::Normal, &builtins, &dir));
        let mine: Vec<_> = planned
            .iter()
            .filter(|p| p.cause == Cause::Rule(1))
            .collect();
        assert_eq!(mine.len(), 4);
        for p in &mine {
            assert!(matches!(p.spec.conditions[0], Condition::App(_)));
            let remotes = p
                .spec
                .conditions
                .iter()
                .filter(|c| matches!(c, Condition::RemoteV4 { .. } | Condition::RemoteV6 { .. }))
                .count();
            if p.spec.layer.v6() {
                assert_eq!(remotes, 4);
                assert!(
                    p.spec
                        .conditions
                        .iter()
                        .all(|c| !matches!(c, Condition::RemoteV4 { .. }))
                );
            } else {
                assert_eq!(remotes, 6);
            }
        }
        // "Allow LAN, block internet": the narrower allow wins on the LAN.
        let lan_only = [
            Rule {
                id: 1,
                action: Action::Allow,
                program: Some(chrome()),
                remote: Some(Remote::LocalNetwork),
                ..Rule::default()
            },
            Rule {
                id: 2,
                program: Some(chrome()),
                ..Rule::default()
            },
        ];
        let normal = inputs(&lan_only, Mode::Normal, &builtins, &dir);
        let chrome = chrome();
        assert_eq!(
            decide(&normal, &attempt(&chrome, "192.168.1.5", 443, 6), false),
            (Action::Allow, Some(Cause::Rule(1)))
        );
        assert_eq!(
            decide(&normal, &attempt(&chrome, "8.8.8.8", 443, 6), false),
            (Action::Block, Some(Cause::Rule(2)))
        );
    }

    #[test]
    fn threat_lists_block_above_rules() {
        let builtins = Builtins::default();
        let dir = windows();
        let mut set = RangeSet::new();
        for i in 0..300u32 {
            set.push_addr(IpAddr::V4((0x0606_0000 + i * 2).into()));
        }
        set.push_cidr("2a06:e480::".parse().unwrap_or(IpAddr::V4(0.into())), 29);
        set.normalize();
        let chrome = chrome();
        let rules = [Rule {
            id: 1,
            action: Action::Allow,
            program: Some(chrome.clone()),
            remote: Remote::parse("6.6.0.0/16").ok(),
            ..Rule::default()
        }];
        let mut with = inputs(&rules, Mode::Normal, &builtins, &dir);
        with.threats = Some(&set);
        let planned = plan(&with);
        let threat: Vec<_> = planned
            .iter()
            .filter(|p| p.cause == Cause::ThreatList)
            .collect();
        // 300 IPv4 ranges: two chunks, each on connect and accept; one IPv6.
        assert_eq!(threat.len(), 2 * 2 + 2);
        assert!(threat.iter().all(|p| is_threat_key(p.spec.key)));
        assert!(
            threat
                .iter()
                .all(|p| p.spec.conditions.len() <= THREAT_CHUNK)
        );
        assert!(
            planned
                .iter()
                .filter(|p| p.cause != Cause::ThreatList)
                .all(|p| !is_threat_key(p.spec.key))
        );
        assert!(
            threat
                .iter()
                .all(|p| Persistence::of_key(p.spec.key) == Some(Persistence::Persistent))
        );
        // A listed address is blocked even though a rule allows it.
        assert_eq!(
            decide(&with, &attempt(&chrome, "6.6.0.2", 443, 6), false),
            (Action::Block, Some(Cause::ThreatList))
        );
        assert_eq!(
            decide(&with, &attempt(&chrome, "6.6.0.3", 443, 6), false),
            (Action::Allow, Some(Cause::Rule(1)))
        );
        // Block all still comes first; an empty set adds nothing.
        with.block_all = true;
        assert_eq!(
            decide(&with, &attempt(&chrome, "6.6.0.2", 443, 6), false).1,
            Some(Cause::BlockAll)
        );
        let empty = RangeSet::new();
        let mut none = inputs(&[], Mode::Normal, &builtins, &dir);
        none.threats = Some(&empty);
        assert!(plan(&none).is_empty());
        assert!(!is_threat_key(Persistence::Persistent.stamp(0)));
    }

    #[test]
    fn malware_ports_are_blocked_unless_a_narrower_rule_allows() {
        let builtins = Builtins::default();
        let dir = windows();
        let app = PathBuf::from(r"C:\Apps\game.exe");
        let rules = [Rule {
            id: 1,
            action: Action::Allow,
            program: Some(app.clone()),
            remote_ports: vec![PortRange::one(27374)],
            ..Rule::default()
        }];
        let mut with = inputs(&rules, Mode::Normal, &builtins, &dir);
        with.malware_ports = true;
        let other = PathBuf::from(r"C:\Apps\other.exe");
        assert_eq!(
            decide(&with, &attempt(&other, "8.8.8.8", 31337, 6), false),
            (Action::Block, Some(Cause::MalwarePorts))
        );
        assert_eq!(
            decide(&with, &attempt(&other, "8.8.8.8", 443, 6), false),
            (Action::Allow, None)
        );
        assert_eq!(
            decide(&with, &attempt(&app, "8.8.8.8", 27374, 6), false),
            (Action::Allow, Some(Cause::Rule(1)))
        );
        let planned = plan(&with);
        assert!(planned.iter().any(|p| p.cause == Cause::MalwarePorts));
        assert!(
            planned
                .iter()
                .filter(|p| p.cause == Cause::MalwarePorts)
                .all(|p| p.spec.conditions.len() <= 32)
        );
    }

    fn attempt<'a>(program: &'a Path, remote: &str, port: u16, protocol: u8) -> Attempt<'a> {
        Attempt {
            program: Some(program),
            remote: remote.parse().ok(),
            remote_port: port,
            local_port: 50_000,
            protocol,
            outbound: true,
        }
    }

    #[test]
    fn nothing_blocked_means_no_filters() {
        let builtins = Builtins::default();
        let dir = windows();
        assert!(plan(&inputs(&[], Mode::Normal, &builtins, &dir)).is_empty());
        let allow_only = [Rule {
            id: 1,
            action: Action::Allow,
            program: Some(chrome()),
            ..Rule::default()
        }];
        assert!(plan(&inputs(&allow_only, Mode::Normal, &builtins, &dir)).is_empty());
    }

    #[test]
    fn rule_becomes_one_filter_per_layer() {
        let builtins = Builtins::default();
        let dir = windows();
        let rules = [Rule {
            id: 1,
            program: Some(chrome()),
            direction: Direction::Both,
            ..Rule::default()
        }];
        let planned = plan(&inputs(&rules, Mode::Normal, &builtins, &dir));
        let from_rule: Vec<_> = planned
            .iter()
            .filter(|p| p.cause == Cause::Rule(1))
            .collect();
        assert_eq!(from_rule.len(), 4);
        assert!(
            from_rule
                .iter()
                .all(|p| p.spec.persistence == Persistence::Persistent)
        );
        // Plus the loopback exception on every layer.
        assert_eq!(planned.len(), 8);

        let v4_only = [Rule {
            id: 2,
            remote: Remote::parse("1.2.3.4").ok(),
            remote_ports: parse_ports("443").unwrap_or_default(),
            protocol: Protocol::Tcp,
            lifetime: Lifetime::Until(5000),
            ..Rule::default()
        }];
        let planned = plan(&inputs(&v4_only, Mode::Normal, &builtins, &dir));
        let filter = planned
            .iter()
            .find(|p| p.cause == Cause::Rule(2))
            .map(|p| p.spec.clone());
        let Some(filter) = filter else {
            panic!("no filter for the rule");
        };
        assert_eq!(filter.layer, Layer::ConnectV4);
        assert_eq!(filter.persistence, Persistence::UntilReboot);
        assert_eq!(
            filter.conditions,
            vec![
                Condition::RemoteV4 {
                    addr: "1.2.3.4".parse().unwrap_or(std::net::Ipv4Addr::UNSPECIFIED),
                    prefix: 32
                },
                Condition::RemotePort(443, 443),
                Condition::Protocol(6),
            ]
        );
        assert_eq!(
            Persistence::of_key(filter.key),
            Some(Persistence::UntilReboot)
        );
    }

    #[test]
    fn keys_are_stable_and_change_with_content() {
        let builtins = Builtins::default();
        let dir = windows();
        let mut rules = vec![Rule {
            id: 1,
            program: Some(chrome()),
            ..Rule::default()
        }];
        let a = plan(&inputs(&rules, Mode::Normal, &builtins, &dir));
        let b = plan(&inputs(&rules, Mode::Normal, &builtins, &dir));
        assert_eq!(a, b);
        rules[0].remote_ports = vec![PortRange::one(80)];
        let c = plan(&inputs(&rules, Mode::Normal, &builtins, &dir));
        let key = |p: &[Planned]| {
            p.iter()
                .find(|x| x.cause == Cause::Rule(1))
                .map(|x| x.spec.key)
        };
        assert_ne!(key(&a), key(&c));
        // Unrelated filters keep their keys.
        let loop_key = |p: &[Planned]| {
            p.iter()
                .find(|x| x.cause == Cause::Loopback)
                .map(|x| x.spec.key)
        };
        assert_eq!(loop_key(&a), loop_key(&c));
    }

    #[test]
    fn disabled_and_expired_rules_are_left_out() {
        let builtins = Builtins::default();
        let dir = windows();
        let rules = [
            Rule {
                id: 1,
                program: Some(chrome()),
                enabled: false,
                ..Rule::default()
            },
            Rule {
                id: 2,
                program: Some(chrome()),
                lifetime: Lifetime::Until(999),
                ..Rule::default()
            },
        ];
        assert!(plan(&inputs(&rules, Mode::Normal, &builtins, &dir)).is_empty());
    }

    #[test]
    fn weights_follow_precedence() {
        let block_port = Rule {
            id: 1,
            remote_ports: vec![PortRange::one(443)],
            ..Rule::default()
        };
        let allow_chrome_port = Rule {
            id: 2,
            action: Action::Allow,
            program: Some(chrome()),
            remote_ports: vec![PortRange::one(443)],
            ..Rule::default()
        };
        let allow_chrome = Rule {
            id: 3,
            action: Action::Allow,
            program: Some(chrome()),
            ..Rule::default()
        };
        assert!(rule_weight(&allow_chrome_port) > rule_weight(&block_port));
        assert!(rule_weight(&block_port) > rule_weight(&allow_chrome));
        assert!(rule_weight(&allow_chrome) > WEIGHT_LOCKDOWN);
        assert!(WEIGHT_BLOCK_ALL > rule_weight(&allow_chrome_port));
        const { assert!(WEIGHT_LOOPBACK > WEIGHT_BLOCK_ALL) };
        // The most specific possible rule still stays under "Block all".
        let widest = Rule {
            program: Some(chrome()),
            remote: Remote::parse("1.2.3.4").ok(),
            remote_ports: vec![PortRange::one(1)],
            local_ports: vec![PortRange::one(1)],
            protocol: Protocol::Tcp,
            ..Rule::default()
        };
        assert!(rule_weight(&widest) < WEIGHT_BLOCK_ALL);
    }

    #[test]
    fn decide_matches_precedence() {
        let builtins = Builtins::default();
        let dir = windows();
        let chrome = chrome();
        let other = PathBuf::from(r"C:\Apps\other.exe");
        let rules = [
            Rule {
                id: 1,
                remote_ports: vec![PortRange::one(443)],
                ..Rule::default()
            },
            Rule {
                id: 2,
                action: Action::Allow,
                program: Some(chrome.clone()),
                remote_ports: vec![PortRange::one(443)],
                ..Rule::default()
            },
            Rule {
                id: 3,
                remote: Remote::parse("6.6.6.6").ok(),
                ..Rule::default()
            },
            Rule {
                id: 4,
                action: Action::Allow,
                program: Some(other.clone()),
                ..Rule::default()
            },
        ];
        let normal = inputs(&rules, Mode::Normal, &builtins, &dir);
        // The narrow allow beats the broad port block.
        assert_eq!(
            decide(&normal, &attempt(&chrome, "1.1.1.1", 443, 6), false),
            (Action::Allow, Some(Cause::Rule(2)))
        );
        assert_eq!(
            decide(&normal, &attempt(&other, "1.1.1.1", 443, 6), false),
            (Action::Block, Some(Cause::Rule(1)))
        );
        // Equal specificity: the address block beats the program allow.
        assert_eq!(
            decide(&normal, &attempt(&other, "6.6.6.6", 80, 6), false),
            (Action::Block, Some(Cause::Rule(3)))
        );
        // Nothing matches: allowed in normal mode, blocked in lockdown.
        let unknown = PathBuf::from(r"C:\Apps\new.exe");
        assert_eq!(
            decide(&normal, &attempt(&unknown, "1.1.1.1", 80, 6), false),
            (Action::Allow, None)
        );
        let lockdown = inputs(&rules, Mode::Lockdown, &builtins, &dir);
        assert_eq!(
            decide(&lockdown, &attempt(&unknown, "1.1.1.1", 80, 6), false),
            (Action::Block, Some(Cause::Lockdown))
        );
        // Loopback is never blocked, not even by "Block all".
        let mut all = lockdown.clone();
        all.block_all = true;
        assert_eq!(
            decide(&all, &attempt(&unknown, "127.0.0.1", 80, 6), true),
            (Action::Allow, None)
        );
        assert_eq!(
            decide(&all, &attempt(&chrome, "1.1.1.1", 443, 6), false),
            (Action::Block, Some(Cause::BlockAll))
        );
    }

    #[test]
    fn lockdown_keeps_windows_working() {
        let builtins = Builtins::default();
        let dir = windows();
        let lockdown = inputs(&[], Mode::Lockdown, &builtins, &dir);
        let svchost = dir.join(r"System32\svchost.exe");
        let dns = attempt(&svchost, "192.168.1.1", 53, 17);
        assert_eq!(
            decide(&lockdown, &dns, false),
            (Action::Allow, Some(Cause::Builtin(Builtin::Dns)))
        );
        let mut dhcp = attempt(&svchost, "255.255.255.255", 67, 17);
        dhcp.local_port = 68;
        assert_eq!(
            decide(&lockdown, &dhcp, false),
            (Action::Allow, Some(Cause::Builtin(Builtin::Dhcp)))
        );
        let system = PathBuf::from(SYSTEM_PROGRAM);
        assert_eq!(
            decide(&lockdown, &attempt(&system, "192.168.1.20", 445, 6), false),
            (Action::Allow, Some(Cause::Builtin(Builtin::FileSharing)))
        );
        assert_eq!(
            decide(&lockdown, &attempt(&system, "8.8.8.8", 445, 6), false),
            (Action::Block, Some(Cause::Lockdown))
        );
        let me = PathBuf::from(r"C:\Tools\wiresight.exe");
        assert_eq!(
            decide(&lockdown, &attempt(&me, "8.8.8.8", 443, 6), false),
            (Action::Allow, Some(Cause::Builtin(Builtin::Wiresight)))
        );
        // Windows services over HTTPS are off by default.
        assert_eq!(
            decide(&lockdown, &attempt(&svchost, "8.8.8.8", 443, 6), false),
            (Action::Block, Some(Cause::Lockdown))
        );
        // Incoming connections are not touched by lockdown.
        let mut inbound = attempt(&svchost, "8.8.8.8", 443, 6);
        inbound.outbound = false;
        assert_eq!(decide(&lockdown, &inbound, false), (Action::Allow, None));

        let planned = plan(&lockdown);
        let catch_all: Vec<_> = planned
            .iter()
            .filter(|p| p.cause == Cause::Lockdown)
            .collect();
        assert_eq!(catch_all.len(), 2);
        assert!(
            catch_all
                .iter()
                .all(|p| p.spec.layer.outbound() && p.spec.conditions.is_empty())
        );
        assert!(
            planned
                .iter()
                .all(|p| p.spec.persistence == Persistence::Persistent)
        );
    }

    #[test]
    fn block_all_is_temporary_and_spares_loopback() {
        let builtins = Builtins::default();
        let dir = windows();
        let mut all = inputs(&[], Mode::Normal, &builtins, &dir);
        all.block_all = true;
        let planned = plan(&all);
        let blocks: Vec<_> = planned
            .iter()
            .filter(|p| p.cause == Cause::BlockAll)
            .collect();
        assert_eq!(blocks.len(), 4);
        assert!(
            blocks
                .iter()
                .all(|p| p.spec.persistence == Persistence::UntilReboot)
        );
        let loopback: Vec<_> = planned
            .iter()
            .filter(|p| p.cause == Cause::Loopback)
            .collect();
        assert_eq!(loopback.len(), 4);
        assert!(
            loopback
                .iter()
                .all(|p| p.spec.weight > blocks[0].spec.weight)
        );
    }

    #[test]
    fn session_rules_use_the_dynamic_session() {
        let builtins = Builtins::default();
        let dir = windows();
        let rules = [Rule {
            id: 9,
            program: Some(chrome()),
            lifetime: Lifetime::WhileOpen,
            ..Rule::default()
        }];
        let planned = plan(&inputs(&rules, Mode::Normal, &builtins, &dir));
        assert!(
            planned
                .iter()
                .filter(|p| p.cause == Cause::Rule(9))
                .all(|p| p.spec.persistence == Persistence::Session)
        );
    }
}
