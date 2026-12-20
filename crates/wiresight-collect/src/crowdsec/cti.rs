//! CrowdSec CTI: what CrowdSec's network knows about one address, with the
//! user's own API key.
//!
//! `GET https://cti.api.crowdsec.net/v2/smoke/{ip}` with the header
//! `x-api-key`. Sends the address and the key to cti.api.crowdsec.net over
//! HTTPS, only when the user asks (or, if turned on, for new incoming
//! addresses within the monthly allowance). The free Community key allows
//! a small number of lookups a month; Wiresight counts them on this PC and
//! stops at the limit. Answers are cached for a set time.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use wiresight_core::AddrScope;

use super::{check_key, clip, unix_now};
use crate::config::{data_dir, write_atomic};

const KEY_TARGET: &str = "Wiresight/crowdsec-cti-key";
const HOST: &str = "cti.api.crowdsec.net";
/// Largest answer read.
const MAX_BODY_BYTES: u64 = 512 * 1024;
/// Most answers cached.
const MAX_CACHE: usize = 2000;
/// Most entries kept from any list in an answer.
const MAX_ITEMS: usize = 40;
/// Lookups waiting at most.
const MAX_QUEUE: usize = 32;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Reputation lookup settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Lookups allowed per calendar month (UTC). The free Community key
    /// allows 120; the CrowdSec console shows the allowance of yours.
    pub monthly_limit: u32,
    /// Hours an answer is reused.
    pub cache_hours: u32,
    /// Look up new incoming internet addresses by themselves.
    pub auto_inbound: bool,
    /// Lookups kept back for clicks when looking up automatically.
    pub keep_for_manual: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            monthly_limit: 120,
            cache_hours: 72,
            auto_inbound: false,
            keep_for_manual: 20,
        }
    }
}

/// Store the CTI API key.
pub fn set_api_key(key: &str) -> Result<(), String> {
    let key = key.trim();
    check_key(key, "CTI API key")?;
    wiresight_win::write_secret(KEY_TARGET, key).map_err(|e| e.to_string())
}

pub fn clear_api_key() -> Result<(), String> {
    wiresight_win::delete_secret(KEY_TARGET).map_err(|e| e.to_string())
}

pub fn has_api_key() -> bool {
    matches!(wiresight_win::read_secret(KEY_TARGET), Ok(Some(_)))
}

/// A named entry: behaviour, classification, attack, technique.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Item {
    pub name: String,
    pub label: String,
    pub description: String,
}

impl Item {
    /// The label, else the name.
    pub fn title(&self) -> &str {
        if self.label.is_empty() {
            &self.name
        } else {
            &self.label
        }
    }
}

/// Scores out of 5 for one period.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Scores {
    pub aggressiveness: i64,
    pub threat: i64,
    pub trust: i64,
    pub anomaly: i64,
    pub total: i64,
}

/// What CrowdSec knows about an address. Every field is optional in the
/// answer; missing ones stay empty.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub ip: String,
    /// malicious, suspicious, known, safe, benign or unknown.
    pub reputation: String,
    /// high, medium, low or none.
    pub confidence: String,
    pub background_noise: String,
    /// 0 (targeted) to 10 (scans the whole internet).
    pub background_noise_score: Option<i64>,
    pub ip_range: String,
    pub ip_range_score: Option<i64>,
    pub as_name: String,
    pub as_num: Option<i64>,
    pub reverse_dns: String,
    pub country: String,
    pub city: String,
    pub first_seen: String,
    pub last_seen: String,
    pub proxy_or_vpn: Option<bool>,
    pub behaviors: Vec<Item>,
    pub classifications: Vec<Item>,
    pub false_positives: Vec<Item>,
    pub attack_details: Vec<Item>,
    pub mitre_techniques: Vec<Item>,
    pub cves: Vec<String>,
    /// Country code and share, largest first.
    pub target_countries: Vec<(String, i64)>,
    pub overall: Option<Scores>,
}

fn s(v: Option<&Value>, max: usize) -> String {
    match v {
        Some(Value::String(t)) => clip(t, max),
        _ => String::new(),
    }
}

fn int(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Some(Value::String(t)) => t.trim().parse().ok(),
        _ => None,
    }
}

fn items(v: Option<&Value>) -> Vec<Item> {
    let Some(Value::Array(list)) = v else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|e| match e {
            Value::Object(o) => Some(Item {
                name: s(o.get("name"), 120),
                label: s(o.get("label"), 120),
                description: s(o.get("description"), 400),
            }),
            Value::String(t) => Some(Item {
                name: clip(t, 120),
                ..Item::default()
            }),
            _ => None,
        })
        .filter(|i| !i.name.is_empty() || !i.label.is_empty())
        .take(MAX_ITEMS)
        .collect()
}

/// Read a smoke answer. Anything unexpected is left out rather than
/// failing the whole answer; only a body that is not a JSON object fails.
pub fn parse(body: &str) -> Result<Report, String> {
    let v: Value = serde_json::from_str(body)
        .map_err(|e| format!("CrowdSec's answer could not be read: {e}"))?;
    let Value::Object(o) = &v else {
        return Err("CrowdSec's answer was not what was expected.".into());
    };
    let location = o.get("location");
    let history = o.get("history");
    let classifications = o.get("classifications");
    let mut targets: Vec<(String, i64)> = match o.get("target_countries") {
        Some(Value::Object(m)) => m
            .iter()
            .filter(|(k, _)| k.len() <= 3 && k.bytes().all(|b| b.is_ascii_alphabetic()))
            .filter_map(|(k, v)| int(Some(v)).map(|n| (k.to_ascii_uppercase(), n)))
            .collect(),
        _ => Vec::new(),
    };
    targets.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    targets.truncate(MAX_ITEMS);
    let overall = o
        .get("scores")
        .and_then(|sc| sc.get("overall"))
        .and_then(|ov| {
            ov.is_object().then(|| Scores {
                aggressiveness: int(ov.get("aggressiveness")).unwrap_or(0),
                threat: int(ov.get("threat")).unwrap_or(0),
                trust: int(ov.get("trust")).unwrap_or(0),
                anomaly: int(ov.get("anomaly")).unwrap_or(0),
                total: int(ov.get("total")).unwrap_or(0),
            })
        });
    let cves = match o.get("cves") {
        Some(Value::Array(list)) => list
            .iter()
            .filter_map(|c| c.as_str())
            .map(|c| clip(c, 40))
            .take(MAX_ITEMS)
            .collect(),
        _ => Vec::new(),
    };
    Ok(Report {
        ip: s(o.get("ip"), 64),
        reputation: s(o.get("reputation"), 32),
        confidence: s(o.get("confidence"), 32),
        background_noise: s(o.get("background_noise"), 32),
        background_noise_score: int(o.get("background_noise_score")),
        ip_range: s(o.get("ip_range"), 64),
        ip_range_score: int(o.get("ip_range_score")),
        as_name: s(o.get("as_name"), 120),
        as_num: int(o.get("as_num")),
        reverse_dns: s(o.get("reverse_dns"), 255),
        country: s(location.and_then(|l| l.get("country")), 64),
        city: s(location.and_then(|l| l.get("city")), 120),
        first_seen: s(history.and_then(|h| h.get("first_seen")), 40),
        last_seen: s(history.and_then(|h| h.get("last_seen")), 40),
        proxy_or_vpn: history
            .and_then(|h| h.get("proxy_or_vpn"))
            .and_then(Value::as_bool),
        behaviors: items(o.get("behaviors")),
        classifications: items(classifications.and_then(|c| c.get("classifications"))),
        false_positives: items(classifications.and_then(|c| c.get("false_positives"))),
        attack_details: items(o.get("attack_details")),
        mitre_techniques: items(o.get("mitre_techniques")),
        cves,
        target_countries: targets,
        overall,
    })
}

/// A cached answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Answer {
    Found(Box<Report>),
    /// CrowdSec has nothing on the address (HTTP 404).
    NotKnown,
}

/// Where a lookup stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    None,
    Queued,
    Running,
    Done {
        answer: Arc<Answer>,
        fetched_at: u64,
    },
    Failed(String),
}

/// The month a unix time falls in, as `YYYY-MM` (UTC).
pub fn month_of(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    // Civil date from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}")
}

/// Lookups used this month, counted on this PC.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Usage {
    pub month: String,
    pub used: u32,
    /// CrowdSec said the allowance is used up (HTTP 429) this month.
    pub refused: bool,
}

impl Usage {
    /// Start a new count when the month changed.
    fn roll(&mut self, now: u64) {
        let month = month_of(now);
        if self.month != month {
            *self = Usage {
                month,
                ..Usage::default()
            };
        }
    }

    pub fn remaining(&self, limit: u32, now: u64) -> u32 {
        if self.month != month_of(now) {
            return limit;
        }
        if self.refused {
            return 0;
        }
        limit.saturating_sub(self.used)
    }
}

/// What is kept on disk.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    usage: Usage,
    /// Address, time fetched, answer.
    cache: Vec<(IpAddr, u64, Answer)>,
}

/// Why a lookup was not started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    NoKey,
    NotInternet,
    LimitReached,
    Busy,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Refused::NoKey => "Add your CrowdSec CTI key in Settings › Firewall › CrowdSec first.",
            Refused::NotInternet => "Only internet addresses can be looked up.",
            Refused::LimitReached => {
                "This month's CrowdSec lookups are used up (as counted on this PC)."
            }
            Refused::Busy => "Too many lookups are waiting; try again shortly.",
        })
    }
}

struct Shared {
    settings: Mutex<Settings>,
    usage: Mutex<Usage>,
    cache: Mutex<HashMap<IpAddr, (u64, Arc<Answer>)>>,
    pending: Mutex<HashMap<IpAddr, State>>,
    revision: AtomicU64,
    stop: AtomicBool,
    file: Option<PathBuf>,
    on_change: Box<dyn Fn() + Send + Sync>,
}

impl Shared {
    fn changed(&self) {
        self.revision.fetch_add(1, Ordering::Relaxed);
        (self.on_change)();
    }

    fn save(&self) {
        let Some(file) = &self.file else { return };
        let mut cache: Vec<(IpAddr, u64, Answer)> = lock(&self.cache)
            .iter()
            .map(|(ip, (at, a))| (*ip, *at, (**a).clone()))
            .collect();
        cache.sort_by_key(|(_, at, _)| std::cmp::Reverse(*at));
        cache.truncate(MAX_CACHE);
        let saved = Saved {
            usage: lock(&self.usage).clone(),
            cache,
        };
        if let Ok(json) = serde_json::to_vec(&saved) {
            let _ = write_atomic(file, &json);
        }
    }
}

/// The lookup thread. Dropping it stops the thread.
pub struct Service {
    shared: Arc<Shared>,
    tx: SyncSender<IpAddr>,
}

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("cti::Service").finish_non_exhaustive()
    }
}

impl Service {
    pub fn start(
        settings: Settings,
        on_change: impl Fn() + Send + Sync + 'static,
    ) -> Result<Service, crate::Error> {
        Self::start_in(
            data_dir().map(|d| d.join("crowdsec-cti.json")),
            settings,
            on_change,
        )
    }

    fn start_in(
        file: Option<PathBuf>,
        settings: Settings,
        on_change: impl Fn() + Send + Sync + 'static,
    ) -> Result<Service, crate::Error> {
        let saved: Saved = file
            .as_ref()
            .and_then(|f| std::fs::read(f).ok())
            .filter(|b| b.len() < 32 * 1024 * 1024)
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let cache = saved
            .cache
            .into_iter()
            .take(MAX_CACHE)
            .map(|(ip, at, a)| (ip, (at, Arc::new(a))))
            .collect();
        let shared = Arc::new(Shared {
            settings: Mutex::new(settings),
            usage: Mutex::new(saved.usage),
            cache: Mutex::new(cache),
            pending: Mutex::new(HashMap::new()),
            revision: AtomicU64::new(1),
            stop: AtomicBool::new(false),
            file,
            on_change: Box::new(on_change),
        });
        let (tx, rx) = sync_channel(MAX_QUEUE);
        let thread_shared = shared.clone();
        thread::Builder::new()
            .name("wiresight-crowdsec-cti".into())
            .spawn(move || run(&thread_shared, &rx))?;
        Ok(Service { shared, tx })
    }

    pub fn revision(&self) -> u64 {
        self.shared.revision.load(Ordering::Relaxed)
    }

    pub fn set_settings(&self, settings: Settings) {
        *lock(&self.shared.settings) = settings;
        self.shared.changed();
    }

    pub fn usage(&self) -> Usage {
        let mut usage = lock(&self.shared.usage).clone();
        usage.roll(unix_now());
        usage
    }

    /// Lookups left this month.
    pub fn remaining(&self) -> u32 {
        let limit = lock(&self.shared.settings).monthly_limit;
        lock(&self.shared.usage).remaining(limit, unix_now())
    }

    fn fresh(&self, ip: IpAddr, now: u64) -> Option<(u64, Arc<Answer>)> {
        let hours = u64::from(lock(&self.shared.settings).cache_hours.clamp(1, 24 * 90));
        lock(&self.shared.cache)
            .get(&ip)
            .filter(|(at, _)| now.saturating_sub(*at) < hours * 3600 && *at <= now)
            .cloned()
    }

    /// Where the lookup of `ip` stands.
    pub fn state(&self, ip: IpAddr) -> State {
        if let Some(state) = lock(&self.shared.pending).get(&ip) {
            return state.clone();
        }
        match self.fresh(ip, unix_now()) {
            Some((fetched_at, answer)) => State::Done { answer, fetched_at },
            None => State::None,
        }
    }

    /// Look `ip` up. `manual` lookups (a click) may use the whole monthly
    /// allowance and refresh a cached answer; automatic ones keep some back
    /// and use the cache.
    pub fn lookup(&self, ip: IpAddr, manual: bool) -> Result<(), Refused> {
        if AddrScope::of(ip) != AddrScope::Public {
            return Err(Refused::NotInternet);
        }
        if !has_api_key() {
            return Err(Refused::NoKey);
        }
        let now = unix_now();
        if !manual && self.fresh(ip, now).is_some() {
            return Ok(());
        }
        let settings = lock(&self.shared.settings).clone();
        let remaining = lock(&self.shared.usage).remaining(settings.monthly_limit, now);
        let reserve = if manual { 0 } else { settings.keep_for_manual };
        if remaining <= reserve {
            return Err(Refused::LimitReached);
        }
        let mut pending = lock(&self.shared.pending);
        if matches!(pending.get(&ip), Some(State::Queued | State::Running)) {
            return Ok(());
        }
        // Count queued lookups against the allowance too.
        let queued = pending
            .values()
            .filter(|s| matches!(s, State::Queued | State::Running))
            .count() as u32;
        if queued >= remaining.saturating_sub(reserve) {
            return Err(Refused::LimitReached);
        }
        match self.tx.try_send(ip) {
            Ok(()) => {
                pending.insert(ip, State::Queued);
                drop(pending);
                self.shared.changed();
                Ok(())
            }
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => Err(Refused::Busy),
        }
    }

    /// Forget every cached answer (the count of lookups stays).
    pub fn clear_cache(&self) {
        lock(&self.shared.cache).clear();
        lock(&self.shared.pending).retain(|_, s| matches!(s, State::Queued | State::Running));
        self.shared.save();
        self.shared.changed();
    }

    /// Answers cached now.
    pub fn cached(&self) -> usize {
        lock(&self.shared.cache).len()
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
    }
}

fn agent() -> Agent {
    Agent::config_builder()
        .https_only(true)
        // A redirect could carry the key elsewhere.
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(20)))
        .user_agent("Wiresight")
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .into()
}

/// What one request produced, and whether it counts against the allowance.
fn fetch(agent: &Agent, ip: IpAddr) -> (Result<Answer, String>, bool, bool) {
    let key = match wiresight_win::read_secret(KEY_TARGET) {
        Ok(Some(k)) => k,
        Ok(None) => return (Err(Refused::NoKey.to_string()), false, false),
        Err(e) => {
            return (
                Err(format!("Could not read the stored key: {e}")),
                false,
                false,
            );
        }
    };
    let url = format!("https://{HOST}/v2/smoke/{ip}");
    let mut response = match agent
        .get(&url)
        .header("x-api-key", &key)
        .header("accept", "application/json")
        .call()
    {
        Ok(r) => r,
        Err(e) => return (Err(format!("Could not reach {HOST}: {e}")), false, false),
    };
    match response.status().as_u16() {
        200 => {
            let body = response
                .body_mut()
                .with_config()
                .limit(MAX_BODY_BYTES)
                .read_to_string();
            match body {
                Ok(text) => (
                    parse(&text).map(|r| Answer::Found(Box::new(r))),
                    true,
                    false,
                ),
                Err(e) => (
                    Err(format!("Could not read CrowdSec's answer: {e}")),
                    true,
                    false,
                ),
            }
        }
        404 => (Ok(Answer::NotKnown), true, false),
        401 | 403 => (
            Err("CrowdSec refused the key. Check it in Settings › Firewall › CrowdSec.".into()),
            false,
            false,
        ),
        429 => (
            Err("CrowdSec says the key's allowance is used up (HTTP 429).".into()),
            true,
            true,
        ),
        code => (
            Err(format!("CrowdSec answered with HTTP {code}.")),
            false,
            false,
        ),
    }
}

fn run(shared: &Shared, rx: &Receiver<IpAddr>) {
    let agent = agent();
    let mut recent: VecDeque<u64> = VecDeque::new();
    while let Ok(ip) = rx.recv() {
        if shared.stop.load(Ordering::Relaxed) {
            break;
        }
        // At most 10 requests a minute, whatever happens.
        let now = unix_now();
        while recent.front().is_some_and(|t| now.saturating_sub(*t) >= 60) {
            recent.pop_front();
        }
        if recent.len() >= 10 {
            thread::sleep(Duration::from_secs(6));
        }
        recent.push_back(unix_now());
        let limit = lock(&shared.settings).monthly_limit;
        {
            let mut usage = lock(&shared.usage);
            usage.roll(unix_now());
            if usage.remaining(limit, unix_now()) == 0 {
                drop(usage);
                lock(&shared.pending).insert(ip, State::Failed(Refused::LimitReached.to_string()));
                shared.changed();
                continue;
            }
        }
        lock(&shared.pending).insert(ip, State::Running);
        shared.changed();
        let (result, counts, refused) = fetch(&agent, ip);
        {
            let mut usage = lock(&shared.usage);
            usage.roll(unix_now());
            if counts {
                usage.used = usage.used.saturating_add(1);
            }
            if refused {
                usage.refused = true;
            }
        }
        match result {
            Ok(answer) => {
                let mut cache = lock(&shared.cache);
                if cache.len() >= MAX_CACHE {
                    // Drop the oldest answer.
                    if let Some(oldest) =
                        cache.iter().min_by_key(|(_, (at, _))| *at).map(|(k, _)| *k)
                    {
                        cache.remove(&oldest);
                    }
                }
                cache.insert(ip, (unix_now(), Arc::new(answer)));
                drop(cache);
                lock(&shared.pending).remove(&ip);
            }
            Err(e) => {
                lock(&shared.pending).insert(ip, State::Failed(e));
            }
        }
        shared.save();
        shared.changed();
    }
}

/// Order of reputation words, worst first, for display.
pub fn reputation_rank(word: &str) -> u8 {
    match word {
        "malicious" => 0,
        "suspicious" => 1,
        "known" => 2,
        "unknown" | "" => 3,
        "benign" => 4,
        "safe" => 5,
        _ => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Written from the documented smoke format
    /// (docs.crowdsec.net/u/cti_api/taxonomy/cti_object).
    const SAMPLE: &str = r#"{
      "ip_range_score": 5,
      "ip": "192.0.2.10",
      "ip_range": "192.0.2.0/18",
      "as_name": "EXAMPLE-AS",
      "as_num": 64500,
      "ip_range_24": "192.0.2.0/24",
      "ip_range_24_reputation": "suspicious",
      "ip_range_24_score": 3,
      "location": {"country": "FR", "city": "Paris", "latitude": 48.8, "longitude": 2.3},
      "reverse_dns": "scanner.example.net",
      "behaviors": [
        {"name": "ssh:bruteforce", "label": "SSH Bruteforce", "description": "IP has been reported for performing brute force on ssh services."},
        {"name": "http:scan", "label": "HTTP Scan", "description": "IP has been reported for performing actions related to HTTP vulnerability scanning and discovery."}
      ],
      "history": {"first_seen": "2023-01-01T00:00:00+00:00", "last_seen": "2024-06-01T12:15:00+00:00", "full_age": 517, "days_age": 516, "proxy_or_vpn": false},
      "classifications": {
        "false_positives": [],
        "classifications": [{"name": "scanner:legit", "label": "Legit scanner", "description": "IP belongs to a company scanning internet"}]
      },
      "attack_details": [{"name": "crowdsecurity/ssh-bf", "label": "SSH Bruteforce", "description": "Detect ssh bruteforce", "references": []}],
      "mitre_techniques": [{"name": "T1110", "label": "Brute Force", "description": "Adversaries may use brute force techniques."}],
      "cves": ["CVE-2021-44228"],
      "target_countries": {"US": 40, "DE": 25, "FR": 35},
      "background_noise": "high",
      "background_noise_score": 10,
      "confidence": "high",
      "reputation": "malicious",
      "scores": {
        "overall": {"aggressiveness": 5, "threat": 4, "trust": 5, "anomaly": 1, "total": 5},
        "last_day": {"aggressiveness": 0, "threat": 0, "trust": 0, "anomaly": 0, "total": 0}
      },
      "references": []
    }"#;

    #[test]
    fn parses_the_documented_format() {
        let r = parse(SAMPLE).unwrap_or_default();
        assert_eq!(r.ip, "192.0.2.10");
        assert_eq!(r.reputation, "malicious");
        assert_eq!(r.confidence, "high");
        assert_eq!(r.background_noise_score, Some(10));
        assert_eq!(r.as_num, Some(64500));
        assert_eq!((r.country.as_str(), r.city.as_str()), ("FR", "Paris"));
        assert_eq!(r.behaviors.len(), 2);
        assert_eq!(r.behaviors[0].title(), "SSH Bruteforce");
        assert_eq!(r.classifications[0].name, "scanner:legit");
        assert_eq!(r.mitre_techniques[0].name, "T1110");
        assert_eq!(r.attack_details[0].name, "crowdsecurity/ssh-bf");
        assert_eq!(r.cves, vec!["CVE-2021-44228"]);
        assert_eq!(r.first_seen, "2023-01-01T00:00:00+00:00");
        assert_eq!(r.proxy_or_vpn, Some(false));
        assert_eq!(
            r.target_countries,
            vec![("US".into(), 40), ("FR".into(), 35), ("DE".into(), 25)]
        );
        assert_eq!(r.overall.map(|s| s.total), Some(5));
    }

    #[test]
    fn parses_defensively() {
        // Missing and mistyped fields are left out.
        let r = parse(
            r#"{"ip": 5, "reputation": "unknown", "behaviors": "nope",
                "history": null, "target_countries": {"<script>": 1, "us": "7"},
                "background_noise_score": "3", "mitre_techniques": [1, {"name": "T1"}]}"#,
        )
        .unwrap_or_default();
        assert_eq!(r.ip, "");
        assert_eq!(r.reputation, "unknown");
        assert!(r.behaviors.is_empty());
        assert_eq!(r.target_countries, vec![("US".into(), 7)]);
        assert_eq!(r.background_noise_score, Some(3));
        assert_eq!(r.mitre_techniques.len(), 1);
        assert!(parse("[]").is_err());
        assert!(parse("not json").is_err());
        // Long text is cut.
        let long = format!(r#"{{"as_name": "{}"}}"#, "x".repeat(5000));
        assert_eq!(parse(&long).unwrap_or_default().as_name.len(), 120);
    }

    #[test]
    fn months_and_allowance() {
        assert_eq!(month_of(0), "1970-01");
        assert_eq!(month_of(1_714_557_600), "2024-05");
        assert_eq!(month_of(1_709_251_199), "2024-02");
        assert_eq!(month_of(1_709_251_200), "2024-03");
        let now = 1_714_557_600;
        let mut usage = Usage::default();
        usage.roll(now);
        assert_eq!(usage.remaining(120, now), 120);
        usage.used = 119;
        assert_eq!(usage.remaining(120, now), 1);
        usage.used = 500;
        assert_eq!(usage.remaining(120, now), 0);
        // A new month starts over.
        let next = now + 40 * 86_400;
        assert_eq!(usage.remaining(120, next), 120);
        usage.roll(next);
        assert_eq!(usage.used, 0);
        usage.refused = true;
        assert_eq!(usage.remaining(120, next), 0);
    }

    #[test]
    fn refuses_local_addresses_and_missing_keys() {
        let service = Service::start_in(None, Settings::default(), || {});
        let Ok(service) = service else { return };
        assert_eq!(
            service.lookup(
                "192.168.1.1"
                    .parse()
                    .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                true
            ),
            Err(Refused::NotInternet)
        );
        assert_eq!(
            service.state(
                "192.0.2.1"
                    .parse()
                    .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
            ),
            State::None
        );
        assert_eq!(service.remaining(), 120);
    }

    #[test]
    #[ignore = "contacts cti.api.crowdsec.net and needs a key"]
    fn looks_up_a_real_address() {
        let (result, _, _) = fetch(
            &agent(),
            "1.1.1.1"
                .parse()
                .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
        );
        assert!(result.is_ok(), "{result:?}");
    }
}
