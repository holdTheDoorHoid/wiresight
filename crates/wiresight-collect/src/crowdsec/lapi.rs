//! The local engine link: Wiresight as a CrowdSec "bouncer".
//!
//! With the CrowdSec Security Engine installed on this PC, the user makes a
//! key with `cscli bouncers add wiresight` and gives it to Wiresight. Every
//! few seconds Wiresight asks the engine's local API (LAPI) what changed:
//!
//! ```text
//! GET /v1/decisions/stream?startup=true     (first call: everything)
//! GET /v1/decisions/stream?startup=false    (then: changes only)
//! X-Api-Key: <key>
//! → {"new": [decision, …] | null, "deleted": [decision, …] | null}
//! ```
//!
//! Ban decisions for addresses and ranges become blocks, through the same
//! path threat lists use, and end when the engine deletes them or their
//! duration runs out. Only the key goes to the engine, and by default only
//! to an address on this PC.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use ureq::Agent;

use super::{check_key, clip, unix_now};
use crate::firewall::feeds::{FeedStatus, ListData};
use crate::firewall::ranges::RangeSet;
use crate::firewall::rule::Remote;

/// Default address of the engine's local API.
pub const DEFAULT_URL: &str = "http://127.0.0.1:8080";
/// Largest reply read from the engine. A first sync with the community
/// blocklist runs to a few megabytes.
pub const MAX_BODY_BYTES: u64 = 32 * 1024 * 1024;
/// Most decisions remembered (all kinds, before filtering).
pub const MAX_DECISIONS: usize = 200_000;
/// Most address ranges handed on for blocking.
pub const MAX_APPLIED: usize = 20_000;
/// Poll interval limits, in seconds.
pub const MIN_POLL: u32 = 2;
pub const MAX_POLL: u32 = 300;

const KEY_TARGET: &str = "Wiresight/crowdsec-lapi-key";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Which decisions to apply, by where they came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Origins {
    /// The engine's own scenarios.
    pub crowdsec: bool,
    /// Added by hand with `cscli decisions add` (or imported).
    pub cscli: bool,
    /// Blocklists the engine subscribes to.
    pub lists: bool,
    /// The community blocklist from the CrowdSec central API.
    pub capi: bool,
    /// Anything else (console, AppSec, plugins).
    pub other: bool,
}

impl Default for Origins {
    fn default() -> Self {
        Origins {
            crowdsec: true,
            cscli: true,
            lists: true,
            capi: true,
            other: true,
        }
    }
}

impl Origins {
    fn allows(&self, origin: &str) -> bool {
        match origin.to_ascii_lowercase().as_str() {
            "crowdsec" => self.crowdsec,
            "cscli" | "cscli-import" => self.cscli,
            "lists" => self.lists,
            "capi" => self.capi,
            _ => self.other,
        }
    }
}

/// Local engine link settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub on: bool,
    /// The local API's address, such as `http://127.0.0.1:8080`.
    pub url: String,
    /// The user confirmed an address that is not on this PC.
    pub allow_other_host: bool,
    pub poll_secs: u32,
    pub origins: Origins,
    pub scope_ip: bool,
    pub scope_range: bool,
    /// Treat "captcha" decisions as bans (a firewall cannot show a
    /// captcha).
    pub captcha_as_ban: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            on: false,
            url: DEFAULT_URL.to_owned(),
            allow_other_host: false,
            poll_secs: 10,
            origins: Origins::default(),
            scope_ip: true,
            scope_range: true,
            captcha_as_ban: false,
        }
    }
}

impl Settings {
    pub fn poll(&self) -> Duration {
        Duration::from_secs(u64::from(self.poll_secs.clamp(MIN_POLL, MAX_POLL)))
    }

    /// Whether a decision is to be applied (its expiry aside).
    fn applies(&self, d: &Decision) -> bool {
        let kind_ok = d.kind.eq_ignore_ascii_case("ban")
            || (self.captcha_as_ban && d.kind.eq_ignore_ascii_case("captcha"));
        let scope_ok = if d.scope.eq_ignore_ascii_case("ip") {
            self.scope_ip
        } else if d.scope.eq_ignore_ascii_case("range") {
            self.scope_range
        } else {
            false
        };
        kind_ok && scope_ok && self.origins.allows(&d.origin)
    }
}

/// The local API's address, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// `http://host:port` without a trailing slash.
    pub base: String,
    pub host: String,
    pub https: bool,
    /// The host is this PC.
    pub local: bool,
}

/// Check an address typed by the user. Hosts other than this PC are only
/// accepted when `allow_other` is set.
pub fn endpoint(url: &str, allow_other: bool) -> Result<Endpoint, String> {
    let url = url.trim().trim_end_matches('/');
    let (https, rest) = if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else {
        return Err(
            "Start the address with http:// or https://, such as http://127.0.0.1:8080.".into(),
        );
    };
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) || rest.len() > 255 {
        return Err("Give only the host and port, such as http://127.0.0.1:8080.".into());
    }
    if rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("The address contains spaces.".into());
    }
    // [::1]:8080, 127.0.0.1:8080, localhost:8080, host (default port).
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (h, after) = v6.split_once(']').ok_or("Close the IPv6 address with ].")?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p),
            None if after.is_empty() => None,
            None => return Err("Unexpected text after the IPv6 address.".into()),
        };
        (h.to_owned(), port)
    } else {
        match rest.rsplit_once(':') {
            Some((h, p)) => (h.to_owned(), Some(p)),
            None => (rest.to_owned(), None),
        }
    };
    if let Some(p) = port
        && p.parse::<u16>().ok().filter(|p| *p > 0).is_none()
    {
        return Err("The port must be a number from 1 to 65535.".into());
    }
    let host = host.to_ascii_lowercase();
    if host.is_empty() {
        return Err("The address has no host.".into());
    }
    let local = host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if !local && !allow_other {
        return Err(format!(
            "{host} is not this PC. Wiresight only talks to an engine on this PC unless you \
             confirm another host below."
        ));
    }
    Ok(Endpoint {
        base: url.to_owned(),
        host,
        https,
        local,
    })
}

/// Store the bouncer key from `cscli bouncers add`.
pub fn set_api_key(key: &str) -> Result<(), String> {
    let key = key.trim();
    check_key(key, "bouncer key")?;
    wiresight_win::write_secret(KEY_TARGET, key).map_err(|e| e.to_string())
}

pub fn clear_api_key() -> Result<(), String> {
    wiresight_win::delete_secret(KEY_TARGET).map_err(|e| e.to_string())
}

pub fn has_api_key() -> bool {
    matches!(wiresight_win::read_secret(KEY_TARGET), Ok(Some(_)))
}

fn api_key() -> Result<String, String> {
    match wiresight_win::read_secret(KEY_TARGET) {
        Ok(Some(k)) => Ok(k),
        Ok(None) => Err("Save the bouncer key first.".into()),
        Err(e) => Err(format!("Could not read the stored key: {e}")),
    }
}

/// Seconds in a Go duration such as `3h59m50.5s`, `-1.5s` or `500ms`.
/// Negative durations (already expired) come back negative.
pub fn go_duration(text: &str) -> Option<f64> {
    let text = text.trim();
    if text.is_empty() || text.len() > 64 {
        return None;
    }
    let (negative, mut rest) = match text.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if rest == "0" {
        return Some(0.0);
    }
    let mut total = 0.0f64;
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        if digits == 0 {
            return None;
        }
        let number: f64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let unit_len = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let scale = match &rest[..unit_len] {
            "h" => 3600.0,
            "m" => 60.0,
            "s" => 1.0,
            "ms" => 1e-3,
            "us" | "\u{b5}s" | "\u{3bc}s" => 1e-6,
            "ns" => 1e-9,
            _ => return None,
        };
        rest = &rest[unit_len..];
        total += number * scale;
    }
    total
        .is_finite()
        .then_some(if negative { -total } else { total })
}

/// Unix time of an RFC 3339 time such as `2024-05-01T10:00:00Z` or
/// `2024-05-01T10:00:00.123+02:00`.
pub fn rfc3339(text: &str) -> Option<u64> {
    let t = text.trim();
    let b = t.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    let num = |s: &str| s.parse::<i64>().ok();
    let year = num(t.get(0..4)?)?;
    let month = num(t.get(5..7)?)?;
    let day = num(t.get(8..10)?)?;
    let hour = num(t.get(11..13)?)?;
    let minute = num(t.get(14..16)?)?;
    let second = num(t.get(17..19)?)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    let mut rest = t.get(19..)?;
    if let Some(frac) = rest.strip_prefix('.') {
        let end = frac
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(frac.len());
        rest = &frac[end..];
    }
    let offset = match rest {
        "Z" | "z" => 0,
        _ if rest.len() == 6 => {
            let sign = match rest.as_bytes()[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            sign * (num(rest.get(1..3)?)? * 3600 + num(rest.get(4..6)?)? * 60)
        }
        _ => return None,
    };
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = month;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second - offset;
    u64::try_from(secs).ok()
}

/// A decision as the engine sends it. Every field is optional: anything
/// missing or of the wrong type makes the decision unusable, not the reply.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawDecision {
    id: Option<serde_json::Value>,
    origin: Option<serde_json::Value>,
    #[serde(rename = "type")]
    kind: Option<serde_json::Value>,
    scope: Option<serde_json::Value>,
    value: Option<serde_json::Value>,
    duration: Option<serde_json::Value>,
    scenario: Option<serde_json::Value>,
    until: Option<serde_json::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawStream {
    new: Option<Vec<RawDecision>>,
    deleted: Option<Vec<RawDecision>>,
}

fn text_of(v: Option<&serde_json::Value>, max: usize) -> String {
    match v {
        Some(serde_json::Value::String(s)) => clip(s, max),
        _ => String::new(),
    }
}

/// A decision Wiresight keeps.
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub id: i64,
    pub origin: String,
    pub kind: String,
    pub scope: String,
    /// The address or network as sent.
    pub value: String,
    pub remote: Option<Remote>,
    pub scenario: String,
    /// Unix time it ends; `u64::MAX` when the engine gave no end.
    pub until: u64,
}

impl Decision {
    fn from_raw(raw: &RawDecision, now: u64) -> Option<Decision> {
        let id = match raw.id.as_ref()? {
            serde_json::Value::Number(n) => n.as_i64()?,
            _ => return None,
        };
        let value = text_of(raw.value.as_ref(), 64);
        let remote = match Remote::parse(&value) {
            Ok(r @ (Remote::Address(_) | Remote::Network { .. } | Remote::Range { .. })) => Some(r),
            _ => None,
        };
        let duration = match raw.duration.as_ref() {
            Some(serde_json::Value::String(s)) => go_duration(s),
            _ => None,
        };
        let until = match (duration, raw.until.as_ref()) {
            (Some(secs), _) if secs <= 0.0 => now,
            (Some(secs), _) => now.saturating_add(secs.ceil().min(1e12) as u64),
            (None, Some(serde_json::Value::String(s))) => rfc3339(s).unwrap_or(u64::MAX),
            _ => u64::MAX,
        };
        Some(Decision {
            id,
            origin: text_of(raw.origin.as_ref(), 32),
            kind: text_of(raw.kind.as_ref(), 32),
            scope: text_of(raw.scope.as_ref(), 32),
            value,
            remote,
            scenario: text_of(raw.scenario.as_ref(), 200),
            until,
        })
    }
}

/// What one reply changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Applied {
    pub added: usize,
    pub removed: usize,
    /// Entries that could not be read.
    pub skipped: usize,
    /// Left out because [`MAX_DECISIONS`] was reached.
    pub over_limit: usize,
}

/// The decisions known, by ID.
#[derive(Debug, Clone, Default)]
pub struct Decisions {
    map: HashMap<i64, Decision>,
}

impl Decisions {
    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn clear(&mut self) {
        self.map.clear();
    }

    /// Apply one stream reply. With `startup`, the reply is the whole state
    /// and replaces what was known.
    pub fn apply(&mut self, body: &[u8], startup: bool, now: u64) -> Result<Applied, String> {
        if body.len() as u64 > MAX_BODY_BYTES {
            return Err("The engine's reply is larger than expected.".into());
        }
        let text = String::from_utf8_lossy(body);
        let trimmed = text.trim();
        let stream: RawStream = if trimmed.is_empty() || trimmed == "null" {
            RawStream::default()
        } else {
            serde_json::from_str(trimmed)
                .map_err(|e| format!("The engine's reply could not be read: {e}"))?
        };
        if startup {
            self.map.clear();
        }
        let mut out = Applied::default();
        for raw in stream.deleted.iter().flatten() {
            match raw.id.as_ref().and_then(serde_json::Value::as_i64) {
                Some(id) => {
                    if self.map.remove(&id).is_some() {
                        out.removed += 1;
                    }
                }
                None => out.skipped += 1,
            }
        }
        for raw in stream.new.iter().flatten() {
            let Some(d) = Decision::from_raw(raw, now) else {
                out.skipped += 1;
                continue;
            };
            if d.until <= now {
                // Already over; drop any older copy.
                self.map.remove(&d.id);
                continue;
            }
            if !self.map.contains_key(&d.id) && self.map.len() >= MAX_DECISIONS {
                out.over_limit += 1;
                continue;
            }
            self.map.insert(d.id, d);
            out.added += 1;
        }
        Ok(out)
    }

    /// Forget decisions whose time ran out. Returns how many.
    pub fn prune(&mut self, now: u64) -> usize {
        let before = self.map.len();
        self.map.retain(|_, d| d.until > now);
        before - self.map.len()
    }

    /// The ranges to block under `settings`, capped at [`MAX_APPLIED`],
    /// with the number applied and the number left out by the cap.
    pub fn ranges(&self, settings: &Settings) -> (RangeSet, usize, usize) {
        let mut set = RangeSet::new();
        let mut applied = 0;
        // Lowest IDs first, so the cap keeps the same entries each time.
        let mut ids: Vec<&i64> = self.map.keys().collect();
        ids.sort_unstable();
        for id in ids {
            let Some(d) = self.map.get(id) else { continue };
            if !settings.applies(d) {
                continue;
            }
            match &d.remote {
                Some(Remote::Address(a)) => set.push_addr(*a),
                Some(Remote::Network { addr, prefix }) => set.push_cidr(*addr, *prefix),
                Some(Remote::Range { first, last }) => set.push_range(*first, *last),
                _ => continue,
            }
            applied += 1;
        }
        set.normalize();
        let dropped = set.truncate(MAX_APPLIED);
        (set, applied, dropped)
    }

    /// Up to `max` decisions that apply, soonest to end first, for display.
    pub fn sample(&self, settings: &Settings, max: usize) -> Vec<Decision> {
        let mut list: Vec<Decision> = self
            .map
            .values()
            .filter(|d| settings.applies(d))
            .cloned()
            .collect();
        list.sort_by_key(|d| (d.until, d.id));
        list.truncate(max);
        list
    }
}

/// How the link is doing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    pub connected: bool,
    pub last_sync: Option<u64>,
    /// Decisions known (all kinds).
    pub known: usize,
    /// Decisions applied as blocks.
    pub applied: usize,
    /// Ranges left out by the cap.
    pub dropped: usize,
    pub error: Option<String>,
    /// Result of the last connection test: worked, and what was found.
    pub test: Option<(bool, String)>,
    pub testing: bool,
}

enum Msg {
    Settings(Settings),
    Test,
    Wake,
}

struct Shared {
    settings: Mutex<Settings>,
    status: Mutex<Status>,
    /// `None` while the link is off.
    list: Mutex<Option<Arc<ListData>>>,
    sample: Mutex<Vec<Decision>>,
    revision: AtomicU64,
    stop: AtomicBool,
    on_change: Box<dyn Fn() + Send + Sync>,
}

impl Shared {
    fn changed(&self) {
        self.revision.fetch_add(1, Ordering::Relaxed);
        (self.on_change)();
    }
}

/// The interface's handle to the polling thread. Dropping it stops the
/// thread.
pub struct Service {
    shared: Arc<Shared>,
    tx: SyncSender<Msg>,
}

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("lapi::Service").finish_non_exhaustive()
    }
}

impl Service {
    pub fn start(
        settings: Settings,
        on_change: impl Fn() + Send + Sync + 'static,
    ) -> Result<Service, crate::Error> {
        let shared = Arc::new(Shared {
            settings: Mutex::new(settings),
            status: Mutex::new(Status::default()),
            list: Mutex::new(None),
            sample: Mutex::new(Vec::new()),
            revision: AtomicU64::new(1),
            stop: AtomicBool::new(false),
            on_change: Box::new(on_change),
        });
        let (tx, rx) = sync_channel(16);
        let thread_shared = shared.clone();
        thread::Builder::new()
            .name("wiresight-crowdsec-lapi".into())
            .spawn(move || run(&thread_shared, &rx))?;
        Ok(Service { shared, tx })
    }

    fn send(&self, msg: Msg) {
        match self.tx.try_send(msg) {
            Ok(()) | Err(TrySendError::Disconnected(_) | TrySendError::Full(_)) => {}
        }
    }

    pub fn revision(&self) -> u64 {
        self.shared.revision.load(Ordering::Relaxed)
    }

    pub fn set_settings(&self, settings: Settings) {
        self.send(Msg::Settings(settings));
    }

    /// Check the address and key now; the answer appears in
    /// [`Status::test`].
    pub fn test(&self) {
        lock(&self.shared.status).testing = true;
        self.send(Msg::Test);
    }

    /// Poll again now (after the key changed).
    pub fn wake(&self) {
        self.send(Msg::Wake);
    }

    pub fn status(&self) -> Status {
        lock(&self.shared.status).clone()
    }

    /// The addresses to block, `None` while the link is off.
    pub fn list(&self) -> Option<Arc<ListData>> {
        lock(&self.shared.list).clone()
    }

    /// The status as a threat list's, for the threat-list page.
    pub fn feed_status(&self) -> FeedStatus {
        let s = self.status();
        let list = self.list();
        FeedStatus {
            last_try: s.last_sync,
            last_ok: s.last_sync,
            entries: s.applied,
            addresses: list.as_ref().map_or(0, |l| l.ranges.v4_addresses()),
            error: s.error.clone(),
            loaded: list.is_some(),
            ..FeedStatus::default()
        }
    }

    /// Some of the decisions applied, soonest to end first.
    pub fn sample(&self) -> Vec<Decision> {
        lock(&self.shared.sample).clone()
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        self.send(Msg::Wake);
    }
}

fn agent(endpoint: &Endpoint) -> Agent {
    let mut config = Agent::config_builder()
        .https_only(false)
        // The key must not follow a redirect to another host.
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(5)))
        .timeout_global(Some(Duration::from_secs(60)))
        .user_agent("Wiresight-bouncer");
    if endpoint.local {
        // Never send a request for this PC through a proxy.
        config = config.proxy(None);
    }
    config.build().into()
}

/// Read a reply body within the size limit.
fn read_body(response: &mut ureq::http::Response<ureq::Body>) -> Result<Vec<u8>, String> {
    response
        .body_mut()
        .with_config()
        .limit(MAX_BODY_BYTES)
        .read_to_vec()
        .map_err(|e| format!("The reply broke off or was too large: {e}"))
}

fn status_error(code: u16) -> String {
    match code {
        401 | 403 => "The engine refused the key (HTTP 403). Make a new one with \
                      \"cscli bouncers add wiresight\" and save it."
            .into(),
        404 => "No CrowdSec local API at that address (HTTP 404).".into(),
        code => format!("The engine answered with HTTP {code}."),
    }
}

/// One stream request.
fn poll_once(endpoint: &Endpoint, key: &str, startup: bool) -> Result<Vec<u8>, String> {
    let url = format!(
        "{}/v1/decisions/stream?startup={}",
        endpoint.base,
        if startup { "true" } else { "false" }
    );
    let mut response = agent(endpoint)
        .get(&url)
        .header("X-Api-Key", key)
        .header("accept", "application/json")
        .call()
        .map_err(|e| format!("Could not reach the engine at {}: {e}", endpoint.base))?;
    match response.status().as_u16() {
        200 => read_body(&mut response),
        code => Err(status_error(code)),
    }
}

/// Check the address and key without disturbing the stream: ask about a
/// documentation address, which is never banned.
fn test_once(settings: &Settings) -> Result<String, String> {
    let endpoint = endpoint(&settings.url, settings.allow_other_host)?;
    let key = api_key()?;
    let url = format!("{}/v1/decisions?ip=192.0.2.1", endpoint.base);
    let mut response = agent(&endpoint)
        .get(&url)
        .header("X-Api-Key", &key)
        .header("accept", "application/json")
        .call()
        .map_err(|e| format!("Could not reach the engine at {}: {e}", endpoint.base))?;
    match response.status().as_u16() {
        200 => {
            let body = read_body(&mut response)?;
            let text = String::from_utf8_lossy(&body);
            let t = text.trim();
            if t == "null" || t.starts_with('[') {
                Ok(format!(
                    "Connected to the CrowdSec local API at {} and the key was accepted.",
                    endpoint.base
                ))
            } else {
                Err("Something answered, but not like a CrowdSec local API.".into())
            }
        }
        code => Err(status_error(code)),
    }
}

/// Build the list and status from the decisions known.
fn publish(shared: &Shared, decisions: &Decisions, settings: &Settings) {
    let (ranges, applied, dropped) = decisions.ranges(settings);
    *lock(&shared.list) = Some(Arc::new(ListData {
        ranges,
        ..ListData::default()
    }));
    *lock(&shared.sample) = decisions.sample(settings, 200);
    let mut status = lock(&shared.status);
    status.known = decisions.len();
    status.applied = applied;
    status.dropped = dropped;
    drop(status);
    shared.changed();
}

fn run(shared: &Shared, rx: &Receiver<Msg>) {
    let mut decisions = Decisions::default();
    let mut synced = false;
    let mut published = false;
    let mut wait = Duration::ZERO;
    loop {
        if shared.stop.load(Ordering::Relaxed) {
            break;
        }
        let mut test = false;
        let mut settings_changed = false;
        match rx.recv_timeout(wait) {
            Ok(msg) => {
                let mut msgs = vec![msg];
                while let Ok(more) = rx.try_recv() {
                    msgs.push(more);
                }
                for msg in msgs {
                    match msg {
                        Msg::Settings(s) => {
                            let mut current = lock(&shared.settings);
                            if *current != s {
                                // A new address means a new engine: start over.
                                if current.url != s.url
                                    || current.allow_other_host != s.allow_other_host
                                {
                                    synced = false;
                                }
                                *current = s;
                                settings_changed = true;
                            }
                        }
                        Msg::Test => test = true,
                        // A new key may belong to another engine.
                        Msg::Wake => synced = false,
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if shared.stop.load(Ordering::Relaxed) {
            break;
        }
        let settings = lock(&shared.settings).clone();
        wait = settings.poll();
        if test {
            let result = test_once(&settings);
            let mut status = lock(&shared.status);
            status.testing = false;
            status.test = Some(match result {
                Ok(text) => (true, text),
                Err(text) => (false, text),
            });
            drop(status);
            shared.changed();
        }
        if !settings.on {
            if published || !decisions.is_empty() {
                decisions.clear();
                synced = false;
                published = false;
                *lock(&shared.list) = None;
                lock(&shared.sample).clear();
                let mut status = lock(&shared.status);
                let test = status.test.take();
                *status = Status {
                    test,
                    ..Status::default()
                };
                drop(status);
                shared.changed();
            }
            continue;
        }
        let now = unix_now();
        let result = endpoint(&settings.url, settings.allow_other_host).and_then(|ep| {
            let key = api_key()?;
            let startup = !synced;
            let body = poll_once(&ep, &key, startup)?;
            decisions.apply(&body, startup, now)
        });
        match result {
            Ok(applied) => {
                synced = true;
                let pruned = decisions.prune(now);
                {
                    let mut status = lock(&shared.status);
                    status.connected = true;
                    status.last_sync = Some(now);
                    status.error = (applied.over_limit > 0).then(|| {
                        format!(
                            "{} decisions were over Wiresight's limit of {MAX_DECISIONS} and \
                             are not used.",
                            applied.over_limit
                        )
                    });
                }
                let changed = applied.added + applied.removed + pruned > 0;
                if changed || settings_changed || !published {
                    publish(shared, &decisions, &settings);
                    published = true;
                } else {
                    // The sync time moved on; show it.
                    shared.changed();
                }
            }
            Err(error) => {
                // Start from a full sync next time; the engine may have
                // restarted. Keep blocking what was known meanwhile, minus
                // what has run out.
                synced = false;
                let pruned = decisions.prune(now);
                {
                    let mut status = lock(&shared.status);
                    status.connected = false;
                    status.error = Some(error);
                }
                if pruned > 0 || settings_changed || !published {
                    publish(shared, &decisions, &settings);
                    published = true;
                } else {
                    shared.changed();
                }
                // Do not hammer an engine that is down.
                wait = wait.max(Duration::from_secs(30));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    }

    #[test]
    fn go_durations() {
        assert_eq!(
            go_duration("3h59m50.5s"),
            Some(3.0 * 3600.0 + 59.0 * 60.0 + 50.5)
        );
        assert_eq!(go_duration("168h"), Some(168.0 * 3600.0));
        assert_eq!(go_duration("1m"), Some(60.0));
        assert_eq!(go_duration("500ms"), Some(0.5));
        assert_eq!(go_duration("-1.5s"), Some(-1.5));
        assert_eq!(go_duration("0"), Some(0.0));
        assert_eq!(go_duration(""), None);
        assert_eq!(go_duration("h"), None);
        assert_eq!(go_duration("5x"), None);
        assert_eq!(go_duration("1.2.3s"), None);
    }

    #[test]
    fn rfc3339_times() {
        assert_eq!(rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(rfc3339("2024-05-01T10:00:00Z"), Some(1_714_557_600));
        assert_eq!(
            rfc3339("2024-05-01T12:00:00.123+02:00"),
            Some(1_714_557_600)
        );
        assert_eq!(rfc3339("2024-05-01"), None);
        assert_eq!(rfc3339("2024-13-01T00:00:00Z"), None);
    }

    #[test]
    fn endpoints_are_local_unless_confirmed() {
        let e = endpoint("http://127.0.0.1:8080/", false);
        assert!(matches!(&e, Ok(e) if e.local && e.base == "http://127.0.0.1:8080"));
        assert!(endpoint("http://localhost:8080", false).is_ok());
        assert!(endpoint("http://[::1]:8080", false).is_ok());
        assert!(endpoint("https://127.0.0.2", false).is_ok());
        assert!(endpoint("http://192.168.1.10:8080", false).is_err());
        assert!(endpoint("http://crowdsec.lan:8080", false).is_err());
        let other = endpoint("http://192.168.1.10:8080", true);
        assert!(matches!(&other, Ok(e) if !e.local));
        assert!(endpoint("127.0.0.1:8080", false).is_err());
        assert!(endpoint("http://127.0.0.1:99999", false).is_err());
        assert!(endpoint("http://127.0.0.1:8080/v1", false).is_err());
        assert!(endpoint("http://user@127.0.0.1:8080", false).is_err());
    }

    const STARTUP: &str = r#"{
        "new": [
            {"id": 1, "origin": "crowdsec", "type": "ban", "scope": "Ip",
             "value": "203.0.113.7", "duration": "3h59m50.5s",
             "scenario": "crowdsecurity/ssh-bf"},
            {"id": 2, "origin": "CAPI", "type": "ban", "scope": "Range",
             "value": "198.51.100.0/24", "duration": "167h59m", "scenario": "http:scan"},
            {"id": 3, "origin": "cscli", "type": "captcha", "scope": "Ip",
             "value": "192.0.2.50", "duration": "4h", "scenario": "manual"},
            {"id": 4, "origin": "lists", "type": "ban", "scope": "Country",
             "value": "RU", "duration": "4h", "scenario": "geo"},
            {"id": 5, "origin": "crowdsec", "type": "ban", "scope": "Ip",
             "value": "203.0.113.9", "duration": "-2s", "scenario": "old"},
            {"id": "x", "value": "203.0.113.10"},
            {"id": 6, "origin": "crowdsec", "type": "ban", "scope": "Ip",
             "value": "not an ip", "duration": "1h"},
            {"id": 7, "origin": "crowdsec", "type": "ban", "scope": "Ip",
             "value": "2001:db8::5", "until": "2100-01-01T00:00:00Z"}
        ],
        "deleted": null
    }"#;

    #[test]
    fn applies_a_stream_and_filters() {
        let mut d = Decisions::default();
        let now = 1_000_000;
        let applied = d.apply(STARTUP.as_bytes(), true, now);
        assert!(matches!(applied, Ok(a) if a.skipped == 1 && a.added == 6));
        // The expired one is not kept.
        assert_eq!(d.len(), 6);
        let settings = Settings::default();
        let (ranges, n, dropped) = d.ranges(&settings);
        // 203.0.113.7, 198.51.100.0/24 and 2001:db8::5: captcha, a country
        // and an unreadable value are not applied.
        assert_eq!((n, dropped), (3, 0));
        assert!(ranges.contains(ip("203.0.113.7")));
        assert!(ranges.contains(ip("198.51.100.77")));
        assert!(ranges.contains(ip("2001:db8::5")));
        assert!(!ranges.contains(ip("192.0.2.50")));
        // Captcha as ban.
        let captcha = Settings {
            captcha_as_ban: true,
            ..Settings::default()
        };
        assert!(d.ranges(&captcha).0.contains(ip("192.0.2.50")));
        // Origins and scopes.
        let no_capi = Settings {
            origins: Origins {
                capi: false,
                ..Origins::default()
            },
            ..Settings::default()
        };
        assert!(!d.ranges(&no_capi).0.contains(ip("198.51.100.77")));
        let no_range = Settings {
            scope_range: false,
            ..Settings::default()
        };
        assert!(!d.ranges(&no_range).0.contains(ip("198.51.100.77")));

        // Changes: one deleted, one new; nulls mean nothing changed.
        let delta = r#"{"new":[{"id":9,"origin":"crowdsec","type":"ban","scope":"ip",
            "value":"203.0.113.99","duration":"10m"}],"deleted":[{"id":1}]}"#;
        assert!(
            matches!(d.apply(delta.as_bytes(), false, now), Ok(a) if a.added == 1 && a.removed == 1)
        );
        let (ranges, _, _) = d.ranges(&settings);
        assert!(!ranges.contains(ip("203.0.113.7")));
        assert!(ranges.contains(ip("203.0.113.99")));
        assert!(matches!(
            d.apply(br#"{"new":null,"deleted":null}"#, false, now),
            Ok(a) if a == Applied::default()
        ));
        assert!(d.apply(b"null", false, now).is_ok());
        assert!(d.apply(b"{not json", false, now).is_err());
        // Expiry: the 10-minute ban ends.
        assert!(d.prune(now + 601) >= 1);
        assert!(!d.ranges(&settings).0.contains(ip("203.0.113.99")));
        // The decision with an RFC 3339 end stays.
        assert!(d.ranges(&settings).0.contains(ip("2001:db8::5")));
        // A new startup replaces everything.
        assert!(d.apply(br#"{"new":[],"deleted":[]}"#, true, now).is_ok());
        assert!(d.is_empty());
    }

    #[test]
    fn caps_what_is_applied() {
        let mut body = String::from(r#"{"new":["#);
        for i in 0..(MAX_APPLIED + 50) {
            if i > 0 {
                body.push(',');
            }
            // Every other address so nothing merges.
            let n = 0x0B00_0000u32 + (i as u32) * 2;
            let a = std::net::Ipv4Addr::from(n);
            body.push_str(&format!(
                r#"{{"id":{i},"origin":"crowdsec","type":"ban","scope":"Ip","value":"{a}","duration":"1h"}}"#
            ));
        }
        body.push_str("]}");
        let mut d = Decisions::default();
        assert!(d.apply(body.as_bytes(), true, 10).is_ok());
        let (ranges, applied, dropped) = d.ranges(&Settings::default());
        assert_eq!(ranges.len(), MAX_APPLIED);
        assert_eq!(applied, MAX_APPLIED + 50);
        assert_eq!(dropped, 50);
        assert_eq!(d.sample(&Settings::default(), 5).len(), 5);
    }
}
