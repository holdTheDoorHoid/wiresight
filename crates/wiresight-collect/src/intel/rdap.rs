//! Registration details from RDAP, the JSON successor of WHOIS
//! (RFC 9082 queries, RFC 9083 responses, RFC 9224 bootstrap).
//!
//! The IANA bootstrap files say which regional registry (ARIN, RIPE NCC,
//! APNIC, LACNIC, AFRINIC) holds a block of addresses or AS numbers. Only
//! those five registries are ever contacted, over HTTPS, and redirects are
//! followed only between them. Replies are size-limited, parsed leniently
//! and cleaned of control characters before display.

use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

/// RDAP servers that may be contacted, with the registry's name.
pub const REGISTRIES: &[(&str, &str)] = &[
    ("rdap.arin.net", "ARIN (North America)"),
    (
        "rdap.db.ripe.net",
        "RIPE NCC (Europe, Middle East, Central Asia)",
    ),
    ("rdap.apnic.net", "APNIC (Asia-Pacific)"),
    ("rdap.lacnic.net", "LACNIC (Latin America, Caribbean)"),
    ("rdap.afrinic.net", "AFRINIC (Africa)"),
];

/// Where the bootstrap files come from.
pub const BOOTSTRAP_HOST: &str = "data.iana.org";
pub const BOOTSTRAP_FILES: [(&str, &str); 3] = [
    ("ipv4", "https://data.iana.org/rdap/ipv4.json"),
    ("ipv6", "https://data.iana.org/rdap/ipv6.json"),
    ("asn", "https://data.iana.org/rdap/asn.json"),
];

/// Used when the bootstrap files cannot be had: ARIN redirects queries for
/// other registries' addresses to the right one.
pub const FALLBACK_BASE: &str = "https://rdap.arin.net/registry/";

const MAX_REPLY: u64 = 512 * 1024;
const MAX_BOOTSTRAP: u64 = 256 * 1024;
const MAX_REDIRECTS: usize = 3;
/// Longest text kept from a reply field.
const MAX_TEXT: usize = 300;
const MAX_REMARK_LINES: usize = 12;
/// Limits on walking nested contact entities.
const MAX_ENTITY_DEPTH: usize = 4;
const MAX_ENTITIES: usize = 100;

/// Registration record of an address block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Registration {
    /// Registry that answered, in plain words.
    pub registry: String,
    /// The URL that gave the answer.
    pub source: String,
    pub handle: String,
    /// Network name, such as "GOGL".
    pub name: String,
    /// Allocation type, such as "DIRECT ALLOCATION" or "ASSIGNED PA".
    pub kind: String,
    pub country: String,
    pub start: Option<IpAddr>,
    pub end: Option<IpAddr>,
    /// The block as CIDR prefixes (cidr0 extension), such as "8.8.8.0/24".
    pub cidrs: Vec<String>,
    pub parent_handle: String,
    pub status: Vec<String>,
    /// Who the block is registered to.
    pub organisation: String,
    pub organisation_handle: String,
    pub organisation_address: String,
    pub abuse_email: String,
    pub abuse_phone: String,
    /// Dates as given (RFC 3339).
    pub registered: String,
    pub last_changed: String,
    pub remarks: Vec<String>,
    /// Seconds since the Unix epoch when this was fetched.
    pub fetched_at: u64,
}

impl Registration {
    /// True if `ip` is inside this block.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.start, self.end) {
            (Some(start), Some(end)) => {
                let ((a, s), (b, e), (c, x)) = (key(start), key(end), key(ip));
                a == b && b == c && s <= x && x <= e
            }
            _ => false,
        }
    }

    /// Number of addresses in the block, for picking the most specific.
    pub fn span(&self) -> u128 {
        match (self.start, self.end) {
            (Some(s), Some(e)) => key(e).1.saturating_sub(key(s).1),
            _ => u128::MAX,
        }
    }
}

/// Registration record of an AS number.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AsRegistration {
    pub number: u32,
    pub registry: String,
    pub source: String,
    pub handle: String,
    pub name: String,
    pub country: String,
    pub organisation: String,
    pub abuse_email: String,
    pub abuse_phone: String,
    pub registered: String,
    pub last_changed: String,
    pub fetched_at: u64,
}

/// Address family and value, for ordering.
fn key(ip: IpAddr) -> (u8, u128) {
    match ip {
        IpAddr::V4(v4) => (4, u128::from(u32::from(v4))),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => (4, u128::from(u32::from(v4))),
            None => (6, u128::from(v6)),
        },
    }
}

/// Plain text for display: no control characters, bounded length.
pub(crate) fn clean(text: &str) -> String {
    let mut out: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .filter(|c| !matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
        .take(MAX_TEXT)
        .collect();
    let trimmed = out.trim().len();
    if trimmed != out.len() {
        out = out.trim().to_owned();
    }
    out
}

fn text_of(value: Option<&Value>) -> String {
    value.and_then(Value::as_str).map(clean).unwrap_or_default()
}

fn host_of(url: &str) -> Option<String> {
    let uri: ureq::http::Uri = url.parse().ok()?;
    if uri.scheme_str() != Some("https") {
        return None;
    }
    let authority = uri.authority()?;
    if authority.as_str().contains('@') {
        return None;
    }
    if authority.port_u16().is_some_and(|p| p != 443) {
        return None;
    }
    Some(authority.host().to_ascii_lowercase())
}

/// The registry's name if `url` is an allowed RDAP server.
pub fn registry_of(url: &str) -> Option<&'static str> {
    let host = host_of(url)?;
    REGISTRIES
        .iter()
        .find(|(h, _)| *h == host)
        .map(|(_, name)| *name)
}

// ---------------------------------------------------------------------------
// Bootstrap

/// The IANA bootstrap: which server serves which addresses and AS numbers.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Bootstrap {
    v4: Vec<(u32, u8, String)>,
    v6: Vec<(u128, u8, String)>,
    asn: Vec<(u32, u32, String)>,
}

/// Each service entry: `[[keys...], [urls...]]`. Returns (key, url) pairs,
/// taking the first HTTPS URL on an allowed host.
fn services(json: &str) -> Vec<(String, String)> {
    let Ok(root) = serde_json::from_str::<Value>(json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for service in root
        .get("services")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(pair) = service.as_array() else {
            continue;
        };
        let (Some(keys), Some(urls)) = (
            pair.first().and_then(Value::as_array),
            pair.get(1).and_then(Value::as_array),
        ) else {
            continue;
        };
        let Some(url) = urls
            .iter()
            .filter_map(Value::as_str)
            .find(|u| registry_of(u).is_some())
        else {
            continue;
        };
        let mut url = url.to_owned();
        if !url.ends_with('/') {
            url.push('/');
        }
        for k in keys.iter().filter_map(Value::as_str) {
            out.push((k.to_owned(), url.clone()));
        }
    }
    out
}

fn parse_cidr(text: &str) -> Option<(IpAddr, u8)> {
    let (addr, len) = text.split_once('/')?;
    let addr: IpAddr = addr.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    (len <= max).then_some((addr, len))
}

impl Bootstrap {
    /// Add entries from a bootstrap file (`ipv4.json`, `ipv6.json` or
    /// `asn.json`). Unknown or malformed entries are skipped.
    pub fn add_file(&mut self, json: &str) {
        for (k, url) in services(json) {
            if let Some((lo, hi)) = k.split_once('-') {
                if let (Ok(lo), Ok(hi)) = (lo.parse::<u32>(), hi.parse::<u32>())
                    && lo <= hi
                {
                    self.asn.push((lo, hi, url));
                }
            } else if let Ok(n) = k.parse::<u32>() {
                self.asn.push((n, n, url));
            } else if let Some((addr, len)) = parse_cidr(&k) {
                match addr {
                    IpAddr::V4(v4) => self.v4.push((u32::from(v4), len, url)),
                    IpAddr::V6(v6) => self.v6.push((u128::from(v6), len, url)),
                }
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty() && self.asn.is_empty()
    }

    /// Base URL of the server for `ip`: the longest matching prefix.
    pub fn server_for_ip(&self, ip: IpAddr) -> Option<&str> {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        match ip {
            IpAddr::V4(v4) => {
                let x = u32::from(v4);
                self.v4
                    .iter()
                    .filter(|(net, len, _)| {
                        let mask = if *len == 0 { 0 } else { u32::MAX << (32 - len) };
                        x & mask == net & mask
                    })
                    .max_by_key(|(_, len, _)| *len)
                    .map(|(_, _, url)| url.as_str())
            }
            IpAddr::V6(v6) => {
                let x = u128::from(v6);
                self.v6
                    .iter()
                    .filter(|(net, len, _)| {
                        let mask = if *len == 0 {
                            0
                        } else {
                            u128::MAX << (128 - u32::from(*len))
                        };
                        x & mask == net & mask
                    })
                    .max_by_key(|(_, len, _)| *len)
                    .map(|(_, _, url)| url.as_str())
            }
        }
    }

    pub fn server_for_asn(&self, asn: u32) -> Option<&str> {
        self.asn
            .iter()
            .filter(|(lo, hi, _)| (*lo..=*hi).contains(&asn))
            .min_by_key(|(lo, hi, _)| hi - lo)
            .map(|(_, _, url)| url.as_str())
    }
}

// ---------------------------------------------------------------------------
// Parsing

/// Contact details from one entity's jCard (RFC 7095).
#[derive(Debug, Default)]
struct Contact {
    handle: String,
    roles: Vec<String>,
    name: String,
    org: String,
    address: String,
    email: String,
    phone: String,
}

fn vcard(entity: &Value) -> Contact {
    let mut c = Contact {
        handle: text_of(entity.get("handle")),
        roles: entity
            .get("roles")
            .and_then(Value::as_array)
            .map(|r| {
                r.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_ascii_lowercase)
                    .collect()
            })
            .unwrap_or_default(),
        ..Contact::default()
    };
    let props = entity
        .get("vcardArray")
        .and_then(|v| v.get(1))
        .and_then(Value::as_array);
    for prop in props.into_iter().flatten() {
        let Some(p) = prop.as_array() else { continue };
        let name = p.first().and_then(Value::as_str).unwrap_or_default();
        let params = p.get(1);
        let value = p.get(3);
        let first_text = || match value {
            Some(Value::String(s)) => clean(s),
            Some(Value::Array(parts)) => clean(
                &parts
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            _ => String::new(),
        };
        match name.to_ascii_lowercase().as_str() {
            "fn" if c.name.is_empty() => c.name = first_text(),
            "org" if c.org.is_empty() => c.org = first_text(),
            "email" if c.email.is_empty() => c.email = first_text(),
            "tel" if c.phone.is_empty() => {
                let t = first_text();
                c.phone = t.strip_prefix("tel:").unwrap_or(&t).to_owned();
            }
            "adr" if c.address.is_empty() => {
                let label = params
                    .and_then(|p| p.get("label"))
                    .and_then(Value::as_str)
                    .map(|l| clean(&l.replace('\n', ", ")))
                    .unwrap_or_default();
                c.address = if label.is_empty() {
                    first_text()
                } else {
                    label
                };
            }
            _ => {}
        }
    }
    c
}

/// Every entity, depth first, with limits.
fn contacts(root: &Value) -> Vec<Contact> {
    fn walk(v: &Value, depth: usize, out: &mut Vec<Contact>) {
        if depth > MAX_ENTITY_DEPTH {
            return;
        }
        for e in v
            .get("entities")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if out.len() >= MAX_ENTITIES {
                return;
            }
            out.push(vcard(e));
            walk(e, depth + 1, out);
        }
    }
    let mut out = Vec::new();
    walk(root, 0, &mut out);
    out
}

fn events(root: &Value) -> (String, String) {
    let mut registered = String::new();
    let mut changed = String::new();
    for e in root
        .get("events")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let action = e
            .get("eventAction")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let date = text_of(e.get("eventDate"));
        match action {
            "registration" if registered.is_empty() => registered = date,
            "last changed" if changed.is_empty() => changed = date,
            _ => {}
        }
    }
    (registered, changed)
}

/// Who it is registered to, and the abuse contact.
fn owner_and_abuse(root: &Value) -> (Contact, Contact) {
    let all = contacts(root);
    let has = |c: &Contact, role: &str| c.roles.iter().any(|r| r == role);
    let mut owner = Contact::default();
    let mut abuse = Contact::default();
    for c in all {
        if owner.name.is_empty() && has(&c, "registrant") {
            owner = c;
        } else if abuse.email.is_empty() && abuse.phone.is_empty() && has(&c, "abuse") {
            abuse = c;
        }
    }
    (owner, abuse)
}

fn check_class(root: &Value, expected: &str) -> Result<(), String> {
    if !root.is_object() {
        return Err("The registry's reply was not an RDAP record.".into());
    }
    match root.get("objectClassName").and_then(Value::as_str) {
        Some(class) if !class.eq_ignore_ascii_case(expected) => Err(format!(
            "The registry answered with a {} record instead of {expected}.",
            clean(class)
        )),
        _ => Ok(()),
    }
}

/// Parse an IP network reply (RFC 9083 section 5.4).
pub fn parse_network(json: &str, source: &str, now: u64) -> Result<Registration, String> {
    let root: Value = serde_json::from_str(json)
        .map_err(|_| "The registry's reply could not be read.".to_owned())?;
    check_class(&root, "ip network")?;
    let addr = |k: &str| {
        root.get(k)
            .and_then(Value::as_str)
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
    };
    let mut cidrs = Vec::new();
    for c in root
        .get("cidr0_cidrs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(32)
    {
        let prefix = c
            .get("v4prefix")
            .or_else(|| c.get("v6prefix"))
            .and_then(Value::as_str)
            .and_then(|p| p.parse::<IpAddr>().ok());
        let len = c.get("length").and_then(Value::as_u64);
        if let (Some(p), Some(l)) = (prefix, len)
            && l <= if p.is_ipv4() { 32 } else { 128 }
        {
            cidrs.push(format!("{p}/{l}"));
        }
    }
    let (mut start, mut end) = (addr("startAddress"), addr("endAddress"));
    if (start.is_none() || end.is_none())
        && let Some((s, e)) = cidrs.first().and_then(|c| cidr_bounds(c))
    {
        start = Some(s);
        end = Some(e);
    }
    if let (Some(s), Some(e)) = (start, end)
        && (key(s).0 != key(e).0 || key(s).1 > key(e).1)
    {
        return Err("The registry's reply had an impossible address range.".into());
    }
    let (registered, last_changed) = events(&root);
    let (owner, abuse) = owner_and_abuse(&root);
    let mut remarks = Vec::new();
    for r in root
        .get("remarks")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for line in r
            .get("description")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let line = clean(line);
            if !line.is_empty() && remarks.len() < MAX_REMARK_LINES {
                remarks.push(line);
            }
        }
    }
    let host_registry = registry_of(source).unwrap_or_default().to_owned();
    Ok(Registration {
        registry: host_registry,
        source: clean(source),
        handle: text_of(root.get("handle")),
        name: text_of(root.get("name")),
        kind: text_of(root.get("type")),
        country: text_of(root.get("country")),
        start,
        end,
        cidrs,
        parent_handle: text_of(root.get("parentHandle")),
        status: root
            .get("status")
            .and_then(Value::as_array)
            .map(|s| {
                s.iter()
                    .filter_map(Value::as_str)
                    .take(8)
                    .map(clean)
                    .collect()
            })
            .unwrap_or_default(),
        organisation: if owner.org.is_empty() || owner.org == owner.name {
            owner.name
        } else if owner.name.is_empty() {
            owner.org
        } else {
            // ARIN puts the company in both; RIPE sometimes a person in fn.
            owner.org
        },
        organisation_handle: owner.handle,
        organisation_address: owner.address,
        abuse_email: abuse.email,
        abuse_phone: abuse.phone,
        registered,
        last_changed,
        remarks,
        fetched_at: now,
    })
}

/// Parse an autonomous system reply (RFC 9083 section 5.5).
pub fn parse_autnum(json: &str, source: &str, now: u64) -> Result<AsRegistration, String> {
    let root: Value = serde_json::from_str(json)
        .map_err(|_| "The registry's reply could not be read.".to_owned())?;
    check_class(&root, "autnum")?;
    let number = root
        .get("startAutnum")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("The registry's reply had no AS number.")?;
    let (registered, last_changed) = events(&root);
    let (owner, abuse) = owner_and_abuse(&root);
    Ok(AsRegistration {
        number,
        registry: registry_of(source).unwrap_or_default().to_owned(),
        source: clean(source),
        handle: text_of(root.get("handle")),
        name: text_of(root.get("name")),
        country: text_of(root.get("country")),
        organisation: if owner.name.is_empty() {
            owner.org
        } else {
            owner.name
        },
        abuse_email: abuse.email,
        abuse_phone: abuse.phone,
        registered,
        last_changed,
        fetched_at: now,
    })
}

/// First and last address of a CIDR block.
pub fn cidr_bounds(text: &str) -> Option<(IpAddr, IpAddr)> {
    let (addr, len) = parse_cidr(text)?;
    Some(match addr {
        IpAddr::V4(v4) => {
            let host = match len {
                0 => u32::MAX,
                32 => 0,
                n => u32::MAX >> n,
            };
            let net = u32::from(v4) & !host;
            (IpAddr::V4(net.into()), IpAddr::V4((net | host).into()))
        }
        IpAddr::V6(v6) => {
            let host = if len == 0 {
                u128::MAX
            } else if len == 128 {
                0
            } else {
                u128::MAX >> len
            };
            let net = u128::from(v6) & !host;
            (IpAddr::V6(net.into()), IpAddr::V6((net | host).into()))
        }
    })
}

// ---------------------------------------------------------------------------
// Network

/// Why a lookup did not produce an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    NotFound,
    /// Too many requests; wait this many seconds.
    RateLimited(u64),
    Other(String),
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchError::NotFound => f.write_str("The registry has no record for this."),
            FetchError::RateLimited(_) => {
                f.write_str("The registry asked to slow down; trying again later.")
            }
            FetchError::Other(text) => f.write_str(text),
        }
    }
}

/// HTTPS client for the registries and IANA.
#[derive(Debug)]
pub(crate) struct Client {
    agent: Agent,
}

impl Client {
    pub(crate) fn new() -> Self {
        let config = Agent::config_builder()
            .https_only(true)
            // Redirects are followed by hand, only to allowed hosts.
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(15)))
            .user_agent("Wiresight")
            .tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::NativeTls)
                    .root_certs(RootCerts::PlatformVerifier)
                    .build(),
            )
            .build();
        Client {
            agent: config.into(),
        }
    }

    /// GET an RDAP URL, following redirects between registries. Returns
    /// the body and the URL that gave it.
    pub(crate) fn rdap(&self, url: &str) -> Result<(String, String), FetchError> {
        let mut url = url.to_owned();
        for _ in 0..=MAX_REDIRECTS {
            if registry_of(&url).is_none() {
                return Err(FetchError::Other(
                    "Refused to contact a server that is not a regional registry.".into(),
                ));
            }
            let mut response = self
                .agent
                .get(&url)
                .header("accept", "application/rdap+json, application/json")
                .call()
                .map_err(|e| FetchError::Other(format!("Could not reach the registry: {e}")))?;
            match response.status().as_u16() {
                200 => {
                    let body = response
                        .body_mut()
                        .with_config()
                        .limit(MAX_REPLY)
                        .read_to_string()
                        .map_err(|e| {
                            FetchError::Other(format!("Could not read the registry's reply: {e}"))
                        })?;
                    return Ok((body, url));
                }
                301 | 302 | 303 | 307 | 308 => {
                    let location = response
                        .headers()
                        .get("location")
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| FetchError::Other("Redirect without a target.".into()))?;
                    url = location.trim().to_owned();
                }
                404 => return Err(FetchError::NotFound),
                429 => {
                    let wait = response
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.trim().parse::<u64>().ok())
                        .unwrap_or(60)
                        .clamp(10, 3600);
                    return Err(FetchError::RateLimited(wait));
                }
                code => {
                    return Err(FetchError::Other(format!(
                        "The registry answered with HTTP {code}."
                    )));
                }
            }
        }
        Err(FetchError::Other("Too many redirects.".into()))
    }

    /// GET one of the IANA bootstrap files.
    pub(crate) fn bootstrap(&self, url: &str) -> Result<String, FetchError> {
        if host_of(url).as_deref() != Some(BOOTSTRAP_HOST) {
            return Err(FetchError::Other("Not an IANA address.".into()));
        }
        let mut response = self
            .agent
            .get(url)
            .call()
            .map_err(|e| FetchError::Other(format!("Could not reach IANA: {e}")))?;
        match response.status().as_u16() {
            200 => response
                .body_mut()
                .with_config()
                .limit(MAX_BOOTSTRAP)
                .read_to_string()
                .map_err(|e| FetchError::Other(format!("Could not read IANA's reply: {e}"))),
            code => Err(FetchError::Other(format!(
                "IANA answered with HTTP {code}."
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IPV4_BOOTSTRAP: &str = r#"{
      "description": "RDAP bootstrap file for IPv4 address allocations",
      "publication": "2024-01-01T00:00:00Z",
      "version": "1.0",
      "services": [
        [["41.0.0.0/8", "102.0.0.0/8"], ["https://rdap.afrinic.net/rdap/", "http://rdap.afrinic.net/rdap/"]],
        [["1.0.0.0/8"], ["https://rdap.apnic.net/"]],
        [["8.0.0.0/8", "8.8.0.0/16"], ["https://rdap.arin.net/registry/"]],
        [["8.8.8.0/24"], ["https://rdap.db.ripe.net/"]],
        [["9.0.0.0/8"], ["https://evil.example.com/rdap/"]],
        [["bogus"], ["https://rdap.lacnic.net/rdap"]],
        "garbage"
      ]
    }"#;

    const IPV6_BOOTSTRAP: &str = r#"{"services": [
        [["2001:4200::/23"], ["https://rdap.afrinic.net/rdap/"]],
        [["2a00::/12"], ["https://rdap.db.ripe.net/"]]
    ]}"#;

    const ASN_BOOTSTRAP: &str = r#"{"services": [
        [["1-1876", "15169"], ["https://rdap.arin.net/registry/"]],
        [["24940", "3154-3353"], ["https://rdap.db.ripe.net/"]],
        [["5-2"], ["https://rdap.apnic.net/"]]
    ]}"#;

    #[test]
    fn bootstrap_picks_longest_prefix_on_allowed_hosts() {
        let mut b = Bootstrap::default();
        b.add_file(IPV4_BOOTSTRAP);
        b.add_file(IPV6_BOOTSTRAP);
        b.add_file(ASN_BOOTSTRAP);
        let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
        assert_eq!(
            b.server_for_ip(ip("8.8.8.8")),
            Some("https://rdap.db.ripe.net/")
        );
        assert_eq!(
            b.server_for_ip(ip("8.8.4.4")),
            Some("https://rdap.arin.net/registry/")
        );
        assert_eq!(
            b.server_for_ip(ip("8.1.1.1")),
            Some("https://rdap.arin.net/registry/")
        );
        assert_eq!(
            b.server_for_ip(ip("41.1.1.1")),
            Some("https://rdap.afrinic.net/rdap/")
        );
        assert_eq!(
            b.server_for_ip(ip("::ffff:1.2.3.4")),
            Some("https://rdap.apnic.net/")
        );
        // Not on the allow-list, so not usable.
        assert_eq!(b.server_for_ip(ip("9.9.9.9")), None);
        assert_eq!(b.server_for_ip(ip("200.1.1.1")), None);
        assert_eq!(
            b.server_for_ip(ip("2a01:4f8::1")),
            Some("https://rdap.db.ripe.net/")
        );
        assert_eq!(
            b.server_for_ip(ip("2001:4200::1")),
            Some("https://rdap.afrinic.net/rdap/")
        );
        assert_eq!(
            b.server_for_asn(15169),
            Some("https://rdap.arin.net/registry/")
        );
        assert_eq!(
            b.server_for_asn(1000),
            Some("https://rdap.arin.net/registry/")
        );
        assert_eq!(b.server_for_asn(24940), Some("https://rdap.db.ripe.net/"));
        assert_eq!(b.server_for_asn(3200), Some("https://rdap.db.ripe.net/"));
        assert_eq!(b.server_for_asn(99_999), None);
        assert!(!b.is_empty());
        let mut empty = Bootstrap::default();
        empty.add_file("not json");
        empty.add_file(r#"{"services": 5}"#);
        assert!(empty.is_empty());
    }

    #[test]
    fn only_registry_hosts_are_allowed() {
        assert!(registry_of("https://rdap.arin.net/registry/ip/1.2.3.4").is_some());
        assert!(registry_of("https://RDAP.DB.RIPE.NET/ip/1.2.3.4").is_some());
        assert!(registry_of("http://rdap.arin.net/registry/ip/1.2.3.4").is_none());
        assert!(registry_of("https://rdap.arin.net:8443/registry/").is_none());
        assert!(registry_of("https://user@rdap.arin.net/registry/").is_none());
        assert!(registry_of("https://rdap.arin.net.evil.com/").is_none());
        assert!(registry_of("/relative/path").is_none());
    }

    /// Shaped like ARIN's answer for 8.8.8.8: the abuse contact is nested
    /// inside the registrant.
    const ARIN_NETWORK: &str = r#"{
      "rdapConformance": ["nro_rdap_profile_0", "rdap_level_0", "cidr0"],
      "objectClassName": "ip network",
      "handle": "NET-8-8-8-0-2",
      "startAddress": "8.8.8.0",
      "endAddress": "8.8.8.255",
      "ipVersion": "v4",
      "name": "GOGL",
      "type": "DIRECT ALLOCATION",
      "parentHandle": "NET-8-0-0-0-0",
      "status": ["active"],
      "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
      "events": [
        {"eventAction": "last changed", "eventDate": "2023-12-28T17:24:56-05:00"},
        {"eventAction": "registration", "eventDate": "2023-12-28T17:24:33-05:00"}
      ],
      "entities": [{
        "objectClassName": "entity",
        "handle": "GOGL",
        "roles": ["registrant"],
        "vcardArray": ["vcard", [
          ["version", {}, "text", "4.0"],
          ["fn", {}, "text", "Google LLC"],
          ["adr", {"label": "1600 Amphitheatre Parkway\nMountain View\nCA\n94043\nUnited States"}, "text", ["", "", "", "", "", "", ""]],
          ["kind", {}, "text", "org"]
        ]],
        "entities": [{
          "objectClassName": "entity",
          "handle": "ABUSE5250-ARIN",
          "roles": ["abuse"],
          "vcardArray": ["vcard", [
            ["version", {}, "text", "4.0"],
            ["fn", {}, "text", "Abuse"],
            ["org", {}, "text", "Google Inc."],
            ["kind", {}, "text", "group"],
            ["email", {}, "text", "network-abuse@google.com"],
            ["tel", {"type": ["work", "voice"]}, "text", "+1-650-253-0000"]
          ]]
        }]
      }],
      "remarks": [{"title": "Note", "description": ["Line one", "", "Line\u0007 two"]}],
      "port43": "whois.arin.net"
    }"#;

    /// Shaped like RIPE's answer: no cidr in start/end form missing,
    /// abuse contact at the top level, a tel: URI.
    const RIPE_NETWORK: &str = r#"{
      "objectClassName": "ip network",
      "handle": "88.198.0.0 - 88.198.15.255",
      "name": "HETZNER-RZ-NBG-NET",
      "type": "ASSIGNED PA",
      "country": "DE",
      "parentHandle": "88.198.0.0 - 88.198.255.255",
      "cidr0_cidrs": [{"v4prefix": "88.198.0.0", "length": 20}],
      "events": [{"eventAction": "registration", "eventDate": "2006-01-12T10:26:20Z"}],
      "entities": [
        {"handle": "HOAC1-RIPE", "roles": ["administrative", "technical"],
         "vcardArray": ["vcard", [["fn", {}, "text", "Hetzner Online GmbH - Contact Role"]]]},
        {"handle": "HOS-GUN", "roles": ["registrant"],
         "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Hetzner Online GmbH"], ["kind", {}, "text", "org"]]]},
        {"handle": "HOAC1-RIPE", "roles": ["abuse"],
         "vcardArray": ["vcard", [["email", {"type": "abuse"}, "text", "abuse@hetzner.com"], ["tel", {}, "uri", "tel:+49-9831-505-0"]]]}
      ]
    }"#;

    #[test]
    fn parses_arin_network() {
        let r = parse_network(
            ARIN_NETWORK,
            "https://rdap.arin.net/registry/ip/8.8.8.8",
            100,
        )
        .expect("parse");
        assert_eq!(r.registry, "ARIN (North America)");
        assert_eq!(r.handle, "NET-8-8-8-0-2");
        assert_eq!(r.name, "GOGL");
        assert_eq!(r.kind, "DIRECT ALLOCATION");
        assert_eq!(r.cidrs, vec!["8.8.8.0/24".to_owned()]);
        assert_eq!(r.organisation, "Google LLC");
        assert_eq!(r.organisation_handle, "GOGL");
        assert!(
            r.organisation_address
                .starts_with("1600 Amphitheatre Parkway, Mountain View")
        );
        assert_eq!(r.abuse_email, "network-abuse@google.com");
        assert_eq!(r.abuse_phone, "+1-650-253-0000");
        assert_eq!(r.registered, "2023-12-28T17:24:33-05:00");
        assert_eq!(r.last_changed, "2023-12-28T17:24:56-05:00");
        assert_eq!(r.status, vec!["active".to_owned()]);
        assert_eq!(
            r.remarks,
            vec!["Line one".to_owned(), "Line  two".to_owned()]
        );
        assert_eq!(r.fetched_at, 100);
        assert!(r.contains("8.8.8.8".parse().expect("ip")));
        assert!(r.contains("::ffff:8.8.8.8".parse().expect("ip")));
        assert!(!r.contains("8.8.9.1".parse().expect("ip")));
        assert_eq!(r.span(), 255);
    }

    #[test]
    fn parses_ripe_network_from_cidr_only() {
        let r = parse_network(RIPE_NETWORK, "https://rdap.db.ripe.net/ip/88.198.1.1", 5)
            .expect("parse");
        assert_eq!(r.registry, "RIPE NCC (Europe, Middle East, Central Asia)");
        assert_eq!(r.country, "DE");
        assert_eq!(r.start, Some("88.198.0.0".parse().expect("ip")));
        assert_eq!(r.end, Some("88.198.15.255".parse().expect("ip")));
        assert_eq!(r.organisation, "Hetzner Online GmbH");
        assert_eq!(r.abuse_email, "abuse@hetzner.com");
        assert_eq!(r.abuse_phone, "+49-9831-505-0");
        assert_eq!(r.registered, "2006-01-12T10:26:20Z");
        assert!(r.last_changed.is_empty());
    }

    #[test]
    fn parses_autnum() {
        let json = r#"{
          "objectClassName": "autnum", "handle": "AS15169", "startAutnum": 15169,
          "endAutnum": 15169, "name": "GOOGLE",
          "events": [{"eventAction": "registration", "eventDate": "2000-03-30T00:00:00-05:00"}],
          "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Google LLC"]]]}]
        }"#;
        let a =
            parse_autnum(json, "https://rdap.arin.net/registry/autnum/15169", 1).expect("parse");
        assert_eq!(a.number, 15169);
        assert_eq!(a.name, "GOOGLE");
        assert_eq!(a.organisation, "Google LLC");
        assert_eq!(a.registered, "2000-03-30T00:00:00-05:00");
    }

    #[test]
    fn rejects_wrong_or_broken_replies() {
        assert!(parse_network("", "x", 0).is_err());
        assert!(parse_network("[1,2]", "x", 0).is_err());
        assert!(parse_network(r#"{"objectClassName": "domain"}"#, "x", 0).is_err());
        assert!(
            parse_network(
                r#"{"objectClassName": "ip network", "startAddress": "9.0.0.0", "endAddress": "8.0.0.0"}"#,
                "x",
                0
            )
            .is_err()
        );
        assert!(parse_autnum(r#"{"objectClassName": "autnum"}"#, "x", 0).is_err());
        // Deeply nested entities are cut off, not followed forever.
        let mut deep = String::from(r#"{"objectClassName": "ip network", "entities": ["#);
        for _ in 0..50 {
            deep.push_str(r#"{"roles": ["abuse"], "entities": ["#);
        }
        deep.push_str(&"]}".repeat(50));
        deep.push_str("]}");
        assert!(parse_network(&deep, "x", 0).is_ok());
    }

    #[test]
    fn cleans_text_for_display() {
        assert_eq!(clean("a\nb\u{202E}c"), "a bc");
        assert_eq!(clean(&"x".repeat(1000)).len(), MAX_TEXT);
    }

    #[test]
    fn computes_cidr_bounds() {
        let b = |s: &str| cidr_bounds(s).map(|(a, z)| (a.to_string(), z.to_string()));
        assert_eq!(
            b("88.198.0.0/20"),
            Some(("88.198.0.0".into(), "88.198.15.255".into()))
        );
        assert_eq!(b("1.2.3.4/32"), Some(("1.2.3.4".into(), "1.2.3.4".into())));
        assert_eq!(
            b("0.0.0.0/0"),
            Some(("0.0.0.0".into(), "255.255.255.255".into()))
        );
        assert_eq!(
            b("2a01:4f8::/32"),
            Some((
                "2a01:4f8::".into(),
                "2a01:4f8:ffff:ffff:ffff:ffff:ffff:ffff".into()
            ))
        );
        assert_eq!(b("1.2.3.4/33"), None);
    }

    /// Talks to the real registries. Run by hand with
    /// `cargo test -p wiresight-collect -- --ignored live_rdap`.
    #[test]
    #[ignore = "contacts IANA and ARIN over the internet"]
    fn live_rdap() {
        let client = Client::new();
        let mut b = Bootstrap::default();
        b.add_file(&client.bootstrap(BOOTSTRAP_FILES[0].1).expect("bootstrap"));
        let base = b
            .server_for_ip("8.8.8.8".parse().expect("ip"))
            .expect("server");
        let (body, url) = client.rdap(&format!("{base}ip/8.8.8.8")).expect("fetch");
        let r = parse_network(&body, &url, 0).expect("parse");
        assert!(r.organisation.contains("Google"), "{r:?}");
        // ARIN redirects to RIPE for a RIPE address.
        let (body, url) = client
            .rdap("https://rdap.arin.net/registry/ip/88.198.1.1")
            .expect("redirect");
        assert!(url.contains("ripe"), "{url}");
        assert!(parse_network(&body, &url, 0).is_ok());
    }
}
