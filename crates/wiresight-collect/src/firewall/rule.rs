//! Firewall rules: what they match, how long they last, how they read in
//! plain words, and which one wins when several match.

use std::cmp::Ordering;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The program path that stands for the Windows kernel ("System", process
/// 4), which owns file and printer sharing traffic.
pub const SYSTEM_PROGRAM: &str = "System";

/// A rule's boot-time mark is considered the same boot within this many
/// seconds (the clock and the uptime counter drift slightly apart).
const BOOT_SLACK: u64 = 120;

/// Most port ranges one rule can list.
pub const MAX_PORT_RANGES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Action {
    Allow,
    Block,
}

impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Action::Allow => "Allow",
            Action::Block => "Block",
        }
    }
}

/// Which way the connection is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Direction {
    /// A program on this PC connects out.
    Outbound,
    /// Something on the network connects in to a program on this PC.
    Inbound,
    Both,
}

impl Direction {
    pub const ALL: [Direction; 3] = [Direction::Outbound, Direction::Inbound, Direction::Both];

    pub fn label(self) -> &'static str {
        match self {
            Direction::Outbound => "Outgoing",
            Direction::Inbound => "Incoming",
            Direction::Both => "Both ways",
        }
    }

    pub fn outbound(self) -> bool {
        matches!(self, Direction::Outbound | Direction::Both)
    }

    pub fn inbound(self) -> bool {
        matches!(self, Direction::Inbound | Direction::Both)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Protocol {
    Any,
    Tcp,
    Udp,
}

impl Protocol {
    pub const ALL: [Protocol; 3] = [Protocol::Any, Protocol::Tcp, Protocol::Udp];

    pub fn label(self) -> &'static str {
        match self {
            Protocol::Any => "Any",
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
        }
    }

    /// IP protocol number, or `None` for any.
    pub fn number(self) -> Option<u8> {
        match self {
            Protocol::Any => None,
            Protocol::Tcp => Some(6),
            Protocol::Udp => Some(17),
        }
    }

    pub fn matches(self, number: u8) -> bool {
        self.number().is_none_or(|n| n == number)
    }
}

/// The other end of a connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Remote {
    Address(IpAddr),
    /// A network in CIDR form, such as 10.0.0.0/8.
    Network {
        addr: IpAddr,
        prefix: u8,
    },
    /// Every address from `first` to `last`, inclusive.
    Range {
        first: IpAddr,
        last: IpAddr,
    },
    /// Anything on the local network: the private address ranges, link-local
    /// addresses and local multicast and broadcast ([`LOCAL_NETWORKS`]).
    LocalNetwork,
    /// Everything that is neither the local network nor this PC.
    Internet,
    /// This PC itself: connections that never leave it (loopback), such as
    /// to 127.0.0.1 or to a program listening on this PC.
    ThisPc,
    /// A country, by its two-letter code ("RU"), from the location
    /// database. Expanded to address ranges before use.
    Country(String),
    /// A continent, by its two-letter code ("EU"), from the location
    /// database.
    Continent(String),
    /// An autonomous system (a network owner), from the network owner
    /// database.
    Asn(u32),
    /// Host names: `example.com` exactly, `.example.com` for it and every
    /// subdomain, `*` for any run of characters. Matched through the
    /// names in Windows' DNS cache, so only addresses this PC has looked
    /// up are covered.
    Domain(String),
}

/// The continents and their codes, as the location database has them.
pub const CONTINENTS: [(&str, &str); 7] = [
    ("AF", "Africa"),
    ("AN", "Antarctica"),
    ("AS", "Asia"),
    ("EU", "Europe"),
    ("NA", "North America"),
    ("OC", "Oceania"),
    ("SA", "South America"),
];

/// Longest host-name pattern.
pub const MAX_DOMAIN: usize = 253;

/// Whether the host `name` matches the domain `pattern` (see
/// [`Remote::Domain`]). Case is ignored; a final dot is ignored.
pub fn domain_matches(pattern: &str, name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    if let Some(base) = pattern.strip_prefix('.') {
        return name == base || name.ends_with(&pattern);
    }
    if !pattern.contains('*') {
        return name == pattern;
    }
    // Glob with '*' only: match pieces in order.
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut rest = name.as_str();
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            let Some(r) = rest.strip_prefix(part) else {
                return false;
            };
            rest = r;
        } else if i == parts.len() - 1 {
            return rest.ends_with(part);
        } else if let Some(at) = rest.find(part) {
            rest = &rest[at + part.len()..];
        } else {
            return false;
        }
    }
    rest.is_empty()
}

fn clean_domain_pattern(text: &str) -> Result<String, String> {
    let pattern = text.trim().trim_end_matches('.').to_ascii_lowercase();
    if pattern.is_empty() || pattern == "." || pattern.chars().all(|c| c == '*' || c == '.') {
        return Err("Give a host name, such as example.com or .example.com".into());
    }
    if pattern.len() > MAX_DOMAIN {
        return Err("The host name is too long".into());
    }
    if !pattern
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '*' | '_'))
    {
        return Err(format!(
            "\"{}\" is not a host name (letters, digits, -, . and * only)",
            text.trim()
        ));
    }
    Ok(pattern)
}

/// What "the local network" covers, IPv4 and IPv6. Private ranges are the
/// usual home and office networks; link-local and multicast carry device
/// discovery (printers, casting, network shares).
pub const LOCAL_NETWORKS: [(&str, u8); 10] = [
    ("10.0.0.0", 8),
    ("172.16.0.0", 12),
    ("192.168.0.0", 16),
    ("169.254.0.0", 16),
    ("224.0.0.0", 4),
    ("255.255.255.255", 32),
    ("fe80::", 10),
    ("fc00::", 7),
    ("ff00::", 8),
    // Site-local, deprecated but still seen on some routers.
    ("fec0::", 10),
];

/// [`LOCAL_NETWORKS`] as parsed networks.
pub fn local_networks() -> Vec<(IpAddr, u8)> {
    LOCAL_NETWORKS
        .iter()
        .filter_map(|(addr, prefix)| addr.parse::<IpAddr>().ok().map(|a| (a, *prefix)))
        .collect()
}

/// Words accepted for [`Remote::LocalNetwork`] when typing an address.
const LOCAL_WORDS: [&str; 4] = ["local network", "lan", "local", "localnetwork"];
/// Words accepted for [`Remote::Internet`].
const INTERNET_WORDS: [&str; 3] = ["internet", "the internet", "wan"];
/// Words accepted for [`Remote::ThisPc`].
const THIS_PC_WORDS: [&str; 4] = ["this pc", "this computer", "loopback", "localhost"];

/// Addresses that stay on this PC, besides [`LOCAL_NETWORKS`]: loopback
/// and "this network" (0.0.0.0/8, ::/128).
const THIS_PC_NETWORKS: [(&str, u8); 4] =
    [("127.0.0.0", 8), ("0.0.0.0", 8), ("::1", 128), ("::", 128)];

/// The internet as inclusive address ranges: everything but
/// [`LOCAL_NETWORKS`] and [`THIS_PC_NETWORKS`], for IPv4 (`v6` false) or
/// IPv6. IPv4-mapped IPv6 addresses are left to the IPv4 ranges.
pub fn internet_ranges(v6: bool) -> Vec<(IpAddr, IpAddr)> {
    let max: u128 = if v6 { u128::MAX } else { u128::from(u32::MAX) };
    let bits = if v6 { 128 } else { 32 };
    let mut taken: Vec<(u128, u128)> = LOCAL_NETWORKS
        .iter()
        .chain(THIS_PC_NETWORKS.iter())
        .filter_map(|(addr, prefix)| addr.parse::<IpAddr>().ok().map(|a| (a, *prefix)))
        .filter(|(a, _)| a.is_ipv6() == v6)
        .map(|(a, prefix)| {
            let start = as_number(a);
            let size = if prefix == 0 {
                max
            } else {
                (1u128 << (bits - u32::from(prefix))) - 1
            };
            (start, start.saturating_add(size).min(max))
        })
        .collect();
    if v6 {
        // ::ffff:0:0/96 is IPv4 written as IPv6.
        taken.push((0xffff_0000_0000, 0xffff_ffff_ffff));
    }
    taken.sort_unstable();
    let mut out = Vec::new();
    let mut next = 0u128;
    let mut done = false;
    for (start, end) in taken {
        if start > next {
            out.push((next, start - 1));
        }
        if end == max {
            done = true;
            break;
        }
        next = next.max(end + 1);
    }
    if !done {
        out.push((next, max));
    }
    let ip = |n: u128| -> IpAddr {
        if v6 {
            IpAddr::V6(n.into())
        } else {
            IpAddr::V4(u32::try_from(n).unwrap_or(u32::MAX).into())
        }
    };
    out.into_iter().map(|(a, b)| (ip(a), ip(b))).collect()
}

fn mask_v4(addr: u32, prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        addr & (u32::MAX << (32 - u32::from(prefix.min(32))))
    }
}

fn mask_v6(addr: u128, prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        addr & (u128::MAX << (128 - u32::from(prefix.min(128))))
    }
}

fn as_number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

impl Remote {
    /// Read an address (`1.2.3.4`), a network (`10.0.0.0/8`) or a range
    /// (`1.2.3.4-1.2.3.40`), IPv4 or IPv6.
    pub fn parse(text: &str) -> Result<Remote, String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("Enter an address".into());
        }
        if LOCAL_WORDS.iter().any(|w| text.eq_ignore_ascii_case(w)) {
            return Ok(Remote::LocalNetwork);
        }
        if INTERNET_WORDS.iter().any(|w| text.eq_ignore_ascii_case(w)) {
            return Ok(Remote::Internet);
        }
        if THIS_PC_WORDS.iter().any(|w| text.eq_ignore_ascii_case(w)) {
            return Ok(Remote::ThisPc);
        }
        let lower = text.to_ascii_lowercase();
        if let Some(code) = lower.strip_prefix("country ") {
            let code = code.trim().to_ascii_uppercase();
            if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
                return Err("Give a two-letter country code, such as \"country RU\"".into());
            }
            return Ok(Remote::Country(code));
        }
        if let Some(code) = lower.strip_prefix("continent ") {
            let code = code.trim();
            return CONTINENTS
                .iter()
                .find(|(c, name)| c.eq_ignore_ascii_case(code) || name.eq_ignore_ascii_case(code))
                .map(|(c, _)| Remote::Continent((*c).to_owned()))
                .ok_or_else(|| {
                    "Give a continent code: AF, AN, AS, EU, NA, OC or SA, such as \
                     \"continent EU\""
                        .into()
                });
        }
        if let Some(number) = lower.strip_prefix("as") {
            let number = number.trim();
            if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) {
                return number
                    .parse::<u32>()
                    .ok()
                    .filter(|n| *n > 0)
                    .map(Remote::Asn)
                    .ok_or_else(|| "That AS number is out of range".into());
            }
        }
        if let Some(name) = lower.strip_prefix("domain ") {
            return clean_domain_pattern(name).map(Remote::Domain);
        }
        let looks_like_host = text.parse::<IpAddr>().is_err()
            && !text.contains('/')
            && !text.contains(':')
            && (text.contains('*')
                || text.starts_with('.')
                || text.bytes().any(|b| b.is_ascii_alphabetic()) && text.contains('.'));
        if looks_like_host {
            return clean_domain_pattern(text).map(Remote::Domain);
        }
        let ip = |s: &str| -> Result<IpAddr, String> {
            s.trim()
                .parse::<IpAddr>()
                .map_err(|_| format!("\"{}\" is not an IP address", s.trim()))
        };
        if let Some((addr, prefix)) = text.split_once('/') {
            let addr = ip(addr)?;
            let max = if addr.is_ipv4() { 32 } else { 128 };
            let prefix: u8 = prefix
                .trim()
                .parse()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(|| format!("The network size after / must be 0 to {max}"))?;
            if prefix == max {
                return Ok(Remote::Address(addr));
            }
            let addr = match addr {
                IpAddr::V4(v4) => IpAddr::V4(mask_v4(u32::from(v4), prefix).into()),
                IpAddr::V6(v6) => IpAddr::V6(mask_v6(u128::from(v6), prefix).into()),
            };
            return Ok(Remote::Network { addr, prefix });
        }
        if let Some((first, last)) = text.split_once('-') {
            let (first, last) = (ip(first)?, ip(last)?);
            if first.is_ipv4() != last.is_ipv4() {
                return Err("Both ends of a range must be IPv4, or both IPv6".into());
            }
            let (first, last) = if as_number(first) <= as_number(last) {
                (first, last)
            } else {
                (last, first)
            };
            if first == last {
                return Ok(Remote::Address(first));
            }
            return Ok(Remote::Range { first, last });
        }
        Ok(Remote::Address(ip(text)?))
    }

    /// The address families the remote covers: `[false]` for IPv4 only,
    /// `[true]` for IPv6 only, both for the local network.
    pub fn families(&self) -> &'static [bool] {
        match self {
            Remote::Address(a)
            | Remote::Network { addr: a, .. }
            | Remote::Range { first: a, .. } => {
                if a.is_ipv6() {
                    &[true]
                } else {
                    &[false]
                }
            }
            Remote::LocalNetwork
            | Remote::Internet
            | Remote::ThisPc
            | Remote::Country(_)
            | Remote::Continent(_)
            | Remote::Asn(_)
            | Remote::Domain(_) => &[false, true],
        }
    }

    /// Whether the remote must be turned into address ranges (from the
    /// location databases or the DNS cache) before it can be used.
    pub fn needs_expansion(&self) -> bool {
        matches!(
            self,
            Remote::Country(_) | Remote::Continent(_) | Remote::Asn(_) | Remote::Domain(_)
        )
    }

    /// True if the remote is IPv6 only.
    pub fn is_v6(&self) -> bool {
        self.families() == [true]
    }

    /// Whether `ip` is in the remote. Remotes that need expansion contain
    /// nothing here; see `plan::Expansions`.
    pub fn contains(&self, ip: IpAddr) -> bool {
        // Compare IPv4-mapped IPv6 addresses as IPv4.
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        match *self {
            Remote::Country(_) | Remote::Continent(_) | Remote::Asn(_) | Remote::Domain(_) => false,
            Remote::LocalNetwork => local_networks()
                .into_iter()
                .any(|(addr, prefix)| Remote::Network { addr, prefix }.contains(ip)),
            Remote::ThisPc => ip.is_loopback() || ip.is_unspecified(),
            Remote::Internet => {
                !Remote::LocalNetwork.contains(ip)
                    && !THIS_PC_NETWORKS
                        .iter()
                        .filter_map(|(a, p)| a.parse::<IpAddr>().ok().map(|a| (a, *p)))
                        .any(|(addr, prefix)| Remote::Network { addr, prefix }.contains(ip))
            }
            Remote::Address(a) => a == ip,
            Remote::Network { addr, prefix } => match (addr, ip) {
                (IpAddr::V4(n), IpAddr::V4(x)) => mask_v4(u32::from(x), prefix) == u32::from(n),
                (IpAddr::V6(n), IpAddr::V6(x)) => mask_v6(u128::from(x), prefix) == u128::from(n),
                _ => false,
            },
            Remote::Range { first, last } => {
                first.is_ipv4() == ip.is_ipv4()
                    && (as_number(first)..=as_number(last)).contains(&as_number(ip))
            }
        }
    }

    /// The form [`Remote::parse`] reads.
    pub fn text(&self) -> String {
        match self {
            Remote::Address(a) => a.to_string(),
            Remote::Network { addr, prefix } => format!("{addr}/{prefix}"),
            Remote::Range { first, last } => format!("{first}-{last}"),
            Remote::LocalNetwork => "local network".to_owned(),
            Remote::Internet => "internet".to_owned(),
            Remote::ThisPc => "this PC".to_owned(),
            Remote::Country(c) => format!("country {c}"),
            Remote::Continent(c) => format!("continent {c}"),
            Remote::Asn(n) => format!("AS{n}"),
            Remote::Domain(d) => {
                if d.starts_with('.') || d.contains('*') || d.contains('-') {
                    d.clone()
                } else {
                    format!("domain {d}")
                }
            }
        }
    }

    /// For sentences: "1.2.3.4", "the network 10.0.0.0/8", "addresses 1.2.3.4
    /// to 1.2.3.9", "the local network".
    pub fn phrase(&self) -> String {
        match self {
            Remote::Address(a) => a.to_string(),
            Remote::Network { addr, prefix } => format!("the network {addr}/{prefix}"),
            Remote::Range { first, last } => format!("addresses {first} to {last}"),
            Remote::LocalNetwork => "the local network".to_owned(),
            Remote::Internet => "the internet".to_owned(),
            Remote::ThisPc => "this PC itself".to_owned(),
            Remote::Country(c) => format!("country {c}"),
            Remote::Continent(c) => CONTINENTS
                .iter()
                .find(|(code, _)| code == c)
                .map_or_else(|| format!("continent {c}"), |(_, name)| (*name).to_owned()),
            Remote::Asn(n) => format!("network AS{n}"),
            Remote::Domain(d) => match d.strip_prefix('.') {
                Some(base) => format!("{base} and its subdomains"),
                None => d.clone(),
            },
        }
    }
}

/// A port or an inclusive range of ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

impl PortRange {
    pub fn one(port: u16) -> PortRange {
        PortRange {
            first: port,
            last: port,
        }
    }

    pub fn contains(&self, port: u16) -> bool {
        (self.first..=self.last).contains(&port)
    }
}

/// Read a list such as `80, 443, 8000-8100`. Empty text means any port.
pub fn parse_ports(text: &str) -> Result<Vec<PortRange>, String> {
    let mut out = Vec::new();
    for part in text.split([',', ';', ' ']).filter(|p| !p.trim().is_empty()) {
        let port = |s: &str| -> Result<u16, String> {
            s.trim()
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(|| format!("\"{}\" is not a port (1 to 65535)", s.trim()))
        };
        let range = match part.split_once('-') {
            Some((a, b)) => {
                let (a, b) = (port(a)?, port(b)?);
                PortRange {
                    first: a.min(b),
                    last: a.max(b),
                }
            }
            None => PortRange::one(port(part)?),
        };
        if !out.contains(&range) {
            out.push(range);
        }
    }
    if out.len() > MAX_PORT_RANGES {
        return Err(format!(
            "At most {MAX_PORT_RANGES} ports or ranges per rule"
        ));
    }
    Ok(out)
}

/// The form [`parse_ports`] reads.
pub fn ports_text(ports: &[PortRange]) -> String {
    ports
        .iter()
        .map(|p| {
            if p.first == p.last {
                p.first.to_string()
            } else {
                format!("{}-{}", p.first, p.last)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn ports_phrase(ports: &[PortRange]) -> String {
    let list = ports
        .iter()
        .map(|p| {
            if p.first == p.last {
                p.first.to_string()
            } else {
                format!("{}–{}", p.first, p.last)
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let plural = ports.len() > 1 || ports.iter().any(|p| p.first != p.last);
    format!("{} {list}", if plural { "ports" } else { "port" })
}

/// How long a rule lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Lifetime {
    /// Until removed. Kept by Windows across restarts, whether Wiresight
    /// runs or not.
    Always,
    /// Until this Unix time.
    Until(u64),
    /// Until Windows restarts. `boot` is when Windows had started when the
    /// rule was made.
    UntilReboot { boot: u64 },
    /// Until Wiresight closes.
    WhileOpen,
}

impl Lifetime {
    pub fn temporary(self) -> bool {
        self != Lifetime::Always
    }
}

/// What kind of thing a rule is about, for grouping and for the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    Program,
    ProgramAndRemote,
    Remote,
    Port,
    /// Any other mix.
    Custom,
}

impl Scope {
    pub fn label(self) -> &'static str {
        match self {
            Scope::Program => "Program",
            Scope::ProgramAndRemote => "Program + address",
            Scope::Remote => "Address",
            Scope::Port => "Port",
            Scope::Custom => "Custom",
        }
    }
}

/// Where a rule came from, so learned and preset rules can be reviewed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Origin {
    /// Made by the user (form, menus, alerts).
    #[default]
    User,
    /// Added by learning mode.
    Learned,
    /// Added from an application profile; holds the profile's ID.
    Profile(String),
    /// Made from a program's settings panel; changing the settings
    /// replaces these rules.
    ProgramSetting(ProgramSetting),
}

impl Origin {
    pub fn label(&self) -> &'static str {
        match self {
            Origin::User => "Made by you",
            Origin::Learned => "Learned",
            Origin::Profile(_) => "From a profile",
            Origin::ProgramSetting(_) => "Program setting",
        }
    }
}

/// One switch of a program's settings panel, which a rule stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProgramSetting {
    /// Default action: allow going out.
    DefaultAllow,
    /// Default action: block, both ways.
    DefaultBlock,
    /// Default action: block going out and ask.
    DefaultAsk,
    BlockInternet,
    BlockLocal,
    BlockThisPc,
    BlockIncoming,
}

impl ProgramSetting {
    pub fn label(self) -> &'static str {
        match self {
            ProgramSetting::DefaultAllow => "Default: allow",
            ProgramSetting::DefaultBlock => "Default: block",
            ProgramSetting::DefaultAsk => "Default: ask",
            ProgramSetting::BlockInternet => "Block internet",
            ProgramSetting::BlockLocal => "Block local network",
            ProgramSetting::BlockThisPc => "Block this PC",
            ProgramSetting::BlockIncoming => "Block incoming",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rule {
    /// Unique within the rules file; 0 until the rule is added.
    pub id: u64,
    pub action: Action,
    /// Full path of the program, or [`SYSTEM_PROGRAM`]. `None` means every
    /// program.
    pub program: Option<PathBuf>,
    pub remote: Option<Remote>,
    pub remote_ports: Vec<PortRange>,
    pub local_ports: Vec<PortRange>,
    pub protocol: Protocol,
    pub direction: Direction,
    pub enabled: bool,
    pub lifetime: Lifetime,
    pub note: String,
    /// Unix time the rule was made.
    pub created: u64,
    pub origin: Origin,
    /// Firewall profiles the rule belongs to; empty means every profile.
    pub profiles: super::netprofile::ProfileSet,
}

impl Default for Rule {
    fn default() -> Self {
        Rule {
            id: 0,
            action: Action::Block,
            program: None,
            remote: None,
            remote_ports: Vec::new(),
            local_ports: Vec::new(),
            protocol: Protocol::Any,
            direction: Direction::Outbound,
            enabled: true,
            lifetime: Lifetime::Always,
            note: String::new(),
            created: 0,
            origin: Origin::User,
            profiles: Default::default(),
        }
    }
}

/// True for programs that ship with Windows (inside the Windows folder) and
/// for the kernel. Blocking them can break networking.
pub fn is_system_program(path: &Path) -> bool {
    if path.as_os_str() == SYSTEM_PROGRAM {
        return true;
    }
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let root = Path::new(&root).to_string_lossy().to_lowercase();
    let path = path.to_string_lossy().to_lowercase();
    path.strip_prefix(root.trim_end_matches('\\'))
        .is_some_and(|rest| rest.starts_with('\\'))
}

/// File name of a program path, for display.
pub fn program_name(path: &Path) -> String {
    if path.as_os_str() == SYSTEM_PROGRAM {
        return "Windows (System)".to_owned();
    }
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

/// Program paths compare without regard to letter case, as Windows does.
pub fn same_program(a: &Path, b: &Path) -> bool {
    a.as_os_str().eq_ignore_ascii_case(b.as_os_str())
        || a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
}

/// One connection attempt, as far as rules are concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt<'a> {
    pub program: Option<&'a Path>,
    pub remote: Option<IpAddr>,
    pub remote_port: u16,
    pub local_port: u16,
    /// IP protocol number.
    pub protocol: u8,
    pub outbound: bool,
}

impl Rule {
    pub fn program_name(&self) -> Option<String> {
        self.program.as_deref().map(program_name)
    }

    /// Whether the rule belongs to profile `profile` (`None`: profiles are
    /// not considered).
    pub fn in_profile(&self, profile: Option<u32>) -> bool {
        self.profiles.is_empty() || profile.is_none_or(|p| self.profiles.contains(p))
    }

    pub fn scope(&self) -> Scope {
        let ports = !self.remote_ports.is_empty() || !self.local_ports.is_empty();
        match (self.program.is_some(), self.remote.is_some(), ports) {
            (true, false, false) => Scope::Program,
            (true, true, false) => Scope::ProgramAndRemote,
            (false, true, false) => Scope::Remote,
            (false, false, true) => Scope::Port,
            _ => Scope::Custom,
        }
    }

    /// How many things the rule names: the program, the remote address,
    /// remote ports, local ports and the protocol count one each. More
    /// specific rules win.
    pub fn specificity(&self) -> u32 {
        u32::from(self.program.is_some())
            + u32::from(self.remote.is_some())
            + u32::from(!self.remote_ports.is_empty())
            + u32::from(!self.local_ports.is_empty())
            + u32::from(self.protocol != Protocol::Any)
    }

    /// Check a rule before it is saved.
    pub fn validate(&self) -> Result<(), String> {
        if self.program.is_none()
            && self.remote.is_none()
            && self.remote_ports.is_empty()
            && self.local_ports.is_empty()
        {
            return Err(
                "Choose a program, an address or a port. To block everything, use \"Block all\"."
                    .into(),
            );
        }
        if let Some(program) = &self.program
            && program.as_os_str() != SYSTEM_PROGRAM
            && !program.is_absolute()
        {
            return Err(
                "Give the program's full path, such as C:\\Program Files\\App\\app.exe".into(),
            );
        }
        if self.remote_ports.len() > MAX_PORT_RANGES || self.local_ports.len() > MAX_PORT_RANGES {
            return Err(format!(
                "At most {MAX_PORT_RANGES} ports or ranges per rule"
            ));
        }
        if let Some(Remote::Range { first, last }) = self.remote
            && first.is_ipv4() != last.is_ipv4()
        {
            return Err("Both ends of a range must be IPv4, or both IPv6".into());
        }
        if self.note.len() > 1000 {
            return Err("The note is too long".into());
        }
        Ok(())
    }

    /// The rule has run its course and should be removed.
    pub fn expired(&self, now: u64, boot: Option<u64>) -> bool {
        match self.lifetime {
            Lifetime::Always | Lifetime::WhileOpen => false,
            Lifetime::Until(end) => now >= end,
            Lifetime::UntilReboot { boot: made } => {
                boot.is_some_and(|current| current.abs_diff(made) > BOOT_SLACK)
            }
        }
    }

    /// Seconds left for a rule that ends at a set time.
    pub fn remaining(&self, now: u64) -> Option<u64> {
        match self.lifetime {
            Lifetime::Until(end) => Some(end.saturating_sub(now)),
            _ => None,
        }
    }

    /// Whether the rule applies to `attempt`.
    pub fn matches(&self, attempt: &Attempt) -> bool {
        self.matches_except_remote(attempt)
            && self
                .remote
                .as_ref()
                .is_none_or(|r| attempt.remote.is_some_and(|ip| r.contains(ip)))
    }

    /// Whether the rule applies to `attempt`, leaving the remote address
    /// aside.
    pub fn matches_except_remote(&self, attempt: &Attempt) -> bool {
        let direction = if attempt.outbound {
            self.direction.outbound()
        } else {
            self.direction.inbound()
        };
        direction
            && self
                .program
                .as_deref()
                .is_none_or(|p| attempt.program.is_some_and(|a| same_program(p, a)))
            && (self.remote_ports.is_empty()
                || self
                    .remote_ports
                    .iter()
                    .any(|p| p.contains(attempt.remote_port)))
            && (self.local_ports.is_empty()
                || self
                    .local_ports
                    .iter()
                    .any(|p| p.contains(attempt.local_port)))
            && self.protocol.matches(attempt.protocol)
    }

    /// The rule in one sentence, such as "Block chrome.exe from reaching
    /// 1.2.3.4 on port 443".
    pub fn summary(&self) -> String {
        let block = self.action == Action::Block;
        let verb = self.action.label();
        let mut out = String::new();
        let proto = match self.protocol {
            Protocol::Any => "",
            Protocol::Tcp => " (TCP)",
            Protocol::Udp => " (UDP)",
        };
        let local = (!self.local_ports.is_empty())
            .then(|| format!(" on local {}", ports_phrase(&self.local_ports)));

        // A rule about ports alone reads best without a program or address.
        if self.program.is_none() && self.remote.is_none() {
            let (remote_ports, local_ports) = (&self.remote_ports, &self.local_ports);
            let ports = match (remote_ports.is_empty(), local_ports.is_empty()) {
                (false, true) => ports_phrase(remote_ports),
                (true, false) => ports_phrase(local_ports),
                _ => format!(
                    "{} from local {}",
                    ports_phrase(remote_ports),
                    ports_phrase(local_ports)
                ),
            };
            let what = match self.direction {
                Direction::Outbound => format!("outgoing connections to {ports}"),
                Direction::Inbound => format!("incoming connections on {ports}"),
                Direction::Both => format!("connections on {ports} in both directions"),
            };
            let _ = write!(out, "{verb} {what}{proto}");
            return out;
        }

        let who = self
            .program_name()
            .unwrap_or_else(|| "every program".to_owned());
        let remote_ports = (!self.remote_ports.is_empty())
            .then(|| ports_phrase(&self.remote_ports))
            .map(|p| format!(" on {p}"))
            .unwrap_or_default();
        let tail = format!("{remote_ports}{}{proto}", local.unwrap_or_default());
        let sentence = match (self.remote.as_ref().map(Remote::phrase), self.direction) {
            (Some(target), Direction::Outbound) if block => {
                format!("Block {who} from reaching {target}{tail}")
            }
            (Some(target), Direction::Outbound) => format!("Allow {who} to reach {target}{tail}"),
            (Some(target), Direction::Inbound) => {
                format!("{verb} incoming connections to {who} from {target}{tail}")
            }
            (Some(target), Direction::Both) if block => {
                format!("Block {who} from connecting to or from {target}{tail}")
            }
            (Some(target), Direction::Both) => {
                format!("Allow {who} to connect to and from {target}{tail}")
            }
            (None, Direction::Outbound) if block => {
                format!("Block {who} from reaching the network{tail}")
            }
            (None, Direction::Outbound) => format!("Allow {who} to reach the network{tail}"),
            (None, Direction::Inbound) => {
                format!("{verb} incoming connections to {who} from anywhere{tail}")
            }
            (None, Direction::Both) if block => format!("Block {who} from the network{tail}"),
            (None, Direction::Both) => format!("Allow {who} on the network{tail}"),
        };
        out.push_str(&sentence);
        out
    }
}

/// Order in which rules are considered: the first matching rule decides.
///
/// 1. Rules that name more things (program, address, remote ports, local
///    ports, protocol: one each) come first, so a narrow exception beats a
///    broad rule.
/// 2. When two rules name as many things, Block comes before Allow.
/// 3. Then the older rule first, so the order is stable.
pub fn precedence(a: &Rule, b: &Rule) -> Ordering {
    b.specificity()
        .cmp(&a.specificity())
        .then_with(|| match (a.action, b.action) {
            (Action::Block, Action::Allow) => Ordering::Less,
            (Action::Allow, Action::Block) => Ordering::Greater,
            _ => Ordering::Equal,
        })
        .then(a.created.cmp(&b.created))
        .then(a.id.cmp(&b.id))
}

/// Plain-language statement of [`precedence`], for the interface.
pub const PRECEDENCE_TEXT: [&str; 6] = [
    "\"Block all\" overrides everything except traffic that stays on this PC, \
     which Wiresight never blocks.",
    "Addresses on a threat list you set to block come next: no rule can allow \
     them. To let one through, add it to the threat lists' exceptions.",
    "Otherwise the rule that names the most things wins. A program, an address, \
     remote ports, local ports and a protocol count one each, so \"Allow chrome.exe \
     on port 443\" beats \"Block port 443\".",
    "When two matching rules name as many things, Block wins over Allow.",
    "In lockdown, anything no rule allows is blocked when it tries to go out. \
     Incoming connections are left to Windows Defender Firewall.",
    "Wiresight cannot let through what Windows Defender Firewall blocks: \
     a block in either one wins.",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    }

    fn chrome() -> PathBuf {
        PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe")
    }

    #[test]
    fn parses_remote_addresses() {
        assert_eq!(
            Remote::parse(" 1.2.3.4 "),
            Ok(Remote::Address(ip("1.2.3.4")))
        );
        assert_eq!(
            Remote::parse("10.1.2.3/8"),
            Ok(Remote::Network {
                addr: ip("10.0.0.0"),
                prefix: 8
            })
        );
        assert_eq!(
            Remote::parse("1.2.3.4/32"),
            Ok(Remote::Address(ip("1.2.3.4")))
        );
        assert_eq!(
            Remote::parse("1.2.3.9 - 1.2.3.4"),
            Ok(Remote::Range {
                first: ip("1.2.3.4"),
                last: ip("1.2.3.9")
            })
        );
        assert_eq!(
            Remote::parse("fe80::1/10"),
            Ok(Remote::Network {
                addr: ip("fe80::"),
                prefix: 10
            })
        );
        assert!(Remote::parse("1.2.3.4/33").is_err());
        assert!(Remote::parse("1.2.3.4-::1").is_err());
        assert_eq!(
            Remote::parse("example.com"),
            Ok(Remote::Domain("example.com".into()))
        );
        assert!(Remote::parse("").is_err());
    }

    #[test]
    fn remote_matching() {
        let net = Remote::parse("192.168.0.0/16").unwrap_or(Remote::Address(ip("0.0.0.0")));
        assert!(net.contains(ip("192.168.4.5")));
        assert!(net.contains(ip("::ffff:192.168.4.5")));
        assert!(!net.contains(ip("192.169.0.1")));
        assert!(!net.contains(ip("fe80::1")));
        let range = Remote::Range {
            first: ip("1.2.3.4"),
            last: ip("1.2.3.9"),
        };
        assert!(range.contains(ip("1.2.3.9")));
        assert!(!range.contains(ip("1.2.3.10")));
        assert_eq!(range.text(), "1.2.3.4-1.2.3.9");
    }

    #[test]
    fn local_network_scope() {
        assert_eq!(Remote::parse(" LAN "), Ok(Remote::LocalNetwork));
        assert_eq!(Remote::parse("Local network"), Ok(Remote::LocalNetwork));
        let lan = Remote::LocalNetwork;
        for inside in [
            "10.1.2.3",
            "172.20.0.1",
            "192.168.1.10",
            "169.254.3.4",
            "224.0.0.251",
            "239.255.255.250",
            "255.255.255.255",
            "fe80::1",
            "fd12::1",
            "ff02::fb",
            "::ffff:192.168.1.1",
        ] {
            assert!(lan.contains(ip(inside)), "{inside}");
        }
        for outside in [
            "8.8.8.8",
            "172.32.0.1",
            "100.64.0.1",
            "2606:4700::1111",
            "127.0.0.1",
        ] {
            assert!(!lan.contains(ip(outside)), "{outside}");
        }
        assert_eq!(lan.families(), &[false, true]);
        assert!(!lan.is_v6());
        assert_eq!(Remote::parse(&lan.text()), Ok(lan.clone()));
        let rule = Rule {
            action: Action::Allow,
            program: Some(chrome()),
            remote: Some(lan),
            ..Rule::default()
        };
        assert_eq!(
            rule.summary(),
            "Allow chrome.exe to reach the local network"
        );
        assert_eq!(rule.scope(), Scope::ProgramAndRemote);
        let json = serde_json::to_string(&rule).unwrap_or_default();
        let back: Rule = serde_json::from_str(&json).unwrap_or_default();
        assert_eq!(back, rule);
    }

    #[test]
    fn parses_ports() {
        assert_eq!(
            parse_ports("443, 80 8000-8100;8100-8000"),
            Ok(vec![
                PortRange::one(443),
                PortRange::one(80),
                PortRange {
                    first: 8000,
                    last: 8100
                }
            ])
        );
        assert_eq!(parse_ports(""), Ok(vec![]));
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("70000").is_err());
        assert!(parse_ports("http").is_err());
        assert_eq!(
            ports_text(&parse_ports("80,1000-2000").unwrap_or_default()),
            "80, 1000-2000"
        );
    }

    #[test]
    fn summaries_read_naturally() {
        let mut rule = Rule {
            program: Some(chrome()),
            remote: Some(Remote::Address(ip("1.2.3.4"))),
            remote_ports: vec![PortRange::one(443)],
            ..Rule::default()
        };
        assert_eq!(
            rule.summary(),
            "Block chrome.exe from reaching 1.2.3.4 on port 443"
        );
        rule.action = Action::Allow;
        rule.protocol = Protocol::Tcp;
        assert_eq!(
            rule.summary(),
            "Allow chrome.exe to reach 1.2.3.4 on port 443 (TCP)"
        );

        let program = Rule {
            program: Some(chrome()),
            direction: Direction::Both,
            ..Rule::default()
        };
        assert_eq!(program.summary(), "Block chrome.exe from the network");

        let address = Rule {
            remote: Remote::parse("10.0.0.0/8").ok(),
            ..Rule::default()
        };
        assert_eq!(
            address.summary(),
            "Block every program from reaching the network 10.0.0.0/8"
        );

        let port = Rule {
            local_ports: vec![PortRange::one(445)],
            direction: Direction::Inbound,
            protocol: Protocol::Tcp,
            ..Rule::default()
        };
        assert_eq!(
            port.summary(),
            "Block incoming connections on port 445 (TCP)"
        );

        let ports = Rule {
            remote_ports: parse_ports("80, 8000-8080").unwrap_or_default(),
            ..Rule::default()
        };
        assert_eq!(
            ports.summary(),
            "Block outgoing connections to ports 80, 8000–8080"
        );

        let inbound = Rule {
            action: Action::Allow,
            program: Some(PathBuf::from(r"C:\Games\server.exe")),
            direction: Direction::Inbound,
            local_ports: vec![PortRange::one(27015)],
            ..Rule::default()
        };
        assert_eq!(
            inbound.summary(),
            "Allow incoming connections to server.exe from anywhere on local port 27015"
        );

        let system = Rule {
            action: Action::Allow,
            program: Some(PathBuf::from(SYSTEM_PROGRAM)),
            ..Rule::default()
        };
        assert_eq!(
            system.summary(),
            "Allow Windows (System) to reach the network"
        );
    }

    #[test]
    fn scope_and_specificity() {
        let program = Rule {
            program: Some(chrome()),
            ..Rule::default()
        };
        assert_eq!(program.scope(), Scope::Program);
        assert_eq!(program.specificity(), 1);
        let pair = Rule {
            remote: Some(Remote::Address(ip("1.2.3.4"))),
            ..program.clone()
        };
        assert_eq!(pair.scope(), Scope::ProgramAndRemote);
        assert_eq!(pair.specificity(), 2);
        let port = Rule {
            remote_ports: vec![PortRange::one(53)],
            protocol: Protocol::Udp,
            ..Rule::default()
        };
        assert_eq!(port.scope(), Scope::Port);
        assert_eq!(port.specificity(), 2);
    }

    #[test]
    fn precedence_prefers_specific_then_block() {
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
        let block_address = Rule {
            id: 4,
            remote: Some(Remote::Address(ip("1.2.3.4"))),
            ..Rule::default()
        };
        let mut rules = [
            allow_chrome.clone(),
            block_address.clone(),
            block_port.clone(),
            allow_chrome_port.clone(),
        ];
        rules.sort_by(precedence);
        let order: Vec<u64> = rules.iter().map(|r| r.id).collect();
        // The two-thing allow first; then the one-thing blocks (oldest
        // first) before the one-thing allow.
        assert_eq!(order, vec![2, 1, 4, 3]);
    }

    #[test]
    fn matching() {
        let rule = Rule {
            program: Some(chrome()),
            remote: Remote::parse("1.2.3.0/24").ok(),
            remote_ports: vec![PortRange::one(443)],
            protocol: Protocol::Tcp,
            ..Rule::default()
        };
        let upper = PathBuf::from(r"c:\program files\google\chrome\application\CHROME.EXE");
        let mut attempt = Attempt {
            program: Some(&upper),
            remote: Some(ip("1.2.3.99")),
            remote_port: 443,
            local_port: 50000,
            protocol: 6,
            outbound: true,
        };
        assert!(rule.matches(&attempt));
        attempt.outbound = false;
        assert!(!rule.matches(&attempt));
        attempt.outbound = true;
        attempt.protocol = 17;
        assert!(!rule.matches(&attempt));
        attempt.protocol = 6;
        attempt.program = None;
        assert!(!rule.matches(&attempt));
    }

    #[test]
    fn validation_and_expiry() {
        assert!(Rule::default().validate().is_err());
        let relative = Rule {
            program: Some(PathBuf::from("chrome.exe")),
            ..Rule::default()
        };
        assert!(relative.validate().is_err());
        let system = Rule {
            program: Some(PathBuf::from(SYSTEM_PROGRAM)),
            ..Rule::default()
        };
        assert!(system.validate().is_ok());

        let timed = Rule {
            lifetime: Lifetime::Until(1000),
            ..system.clone()
        };
        assert!(!timed.expired(999, None));
        assert!(timed.expired(1000, None));
        assert_eq!(timed.remaining(400), Some(600));
        let reboot = Rule {
            lifetime: Lifetime::UntilReboot { boot: 5000 },
            ..system.clone()
        };
        assert!(!reboot.expired(9999, Some(5030)));
        assert!(reboot.expired(9999, Some(9000)));
        assert!(!reboot.expired(9999, None));
        assert!(!system.expired(u64::MAX, Some(1)));
    }

    #[test]
    fn spots_system_programs() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        assert!(is_system_program(
            &Path::new(&root).join(r"System32\svchost.exe")
        ));
        assert!(is_system_program(Path::new(SYSTEM_PROGRAM)));
        assert!(!is_system_program(&chrome()));
        assert!(!is_system_program(Path::new(&format!("{root}Old\\x.exe"))));
    }

    #[test]
    fn serializes_and_reads_back() {
        let rule = Rule {
            id: 7,
            program: Some(chrome()),
            remote: Remote::parse("2001:db8::/32").ok(),
            remote_ports: parse_ports("443,8000-8080").unwrap_or_default(),
            lifetime: Lifetime::Until(123),
            note: "test".into(),
            ..Rule::default()
        };
        let json = serde_json::to_string(&rule).unwrap_or_default();
        let back: Rule = serde_json::from_str(&json).unwrap_or_default();
        assert_eq!(back, rule);
        // Missing fields take defaults, so older files still load.
        let old: Rule = serde_json::from_str(r#"{"id":3,"action":"Allow"}"#).unwrap_or_default();
        assert_eq!(old.id, 3);
        assert!(old.enabled);
        assert_eq!(old.direction, Direction::Outbound);
    }
}
