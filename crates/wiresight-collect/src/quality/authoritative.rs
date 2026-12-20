//! Authoritative DNS provider speed test, in the spirit of DNSPerf's
//! provider ranking but measured from this PC: how fast each provider's
//! own nameservers answer, and how often they fail to.
//!
//! For each provider two of its nameservers are looked up through this
//! PC's DNS, then asked directly (no recursion) for the SOA record of a
//! zone they host, a few times each.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::catalog::{AUTH_PROVIDERS, AuthProvider};
use super::dns::{self, QueryOptions, RCODE_NOERROR, RCODE_SERVFAIL, TYPE_SOA};
use super::tools::{Progress, par_map};

const FILE: &str = "dns-providers.json";
const MAX_FILE: u64 = 1024 * 1024;
/// Timed queries per nameserver.
pub const QUERIES: usize = 5;
/// A query with no answer in this time counts as failed.
pub const TIMEOUT: Duration = Duration::from_millis(1500);
const SPACING: Duration = Duration::from_millis(80);

/// One provider's measurements.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ProviderResult {
    pub name: String,
    pub zone: String,
    /// Nameservers asked, as "host (address)".
    pub servers: Vec<String>,
    pub sent: u16,
    /// Proper answers (not SERVFAIL, not silence).
    pub answered: u16,
    /// Answers that were authoritative with the zone's SOA.
    pub authoritative: u16,
    #[serde(default)]
    pub median_ms: Option<f32>,
    #[serde(default)]
    pub mean_ms: Option<f32>,
    #[serde(default)]
    pub min_ms: Option<f32>,
    #[serde(default)]
    pub max_ms: Option<f32>,
    /// Why nothing could be measured.
    #[serde(default)]
    pub error: Option<String>,
}

impl ProviderResult {
    /// Share of queries properly answered, 0 to 1.
    pub fn reliability(&self) -> f32 {
        if self.sent == 0 {
            0.0
        } else {
            f32::from(self.answered) / f32::from(self.sent)
        }
    }

    /// Expected time per query with failures counted as a full timeout:
    /// DNSPerf's idea of weighing speed against reliability, as one
    /// number in ms.
    pub fn weighted_ms(&self) -> Option<f32> {
        let median = self.median_ms?;
        let r = self.reliability();
        Some(median * r + TIMEOUT.as_millis() as f32 * (1.0 - r))
    }
}

/// How to rank providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Ranking {
    /// Median query time.
    Speed,
    /// Share of queries answered, then speed.
    Reliability,
    /// Speed with failures counted as timeouts.
    #[default]
    Balanced,
}

impl Ranking {
    pub const ALL: [Ranking; 3] = [Ranking::Balanced, Ranking::Speed, Ranking::Reliability];

    pub fn label(self) -> &'static str {
        match self {
            Ranking::Speed => "Fastest",
            Ranking::Reliability => "Most reliable",
            Ranking::Balanced => "Balanced",
        }
    }

    pub fn explain(self) -> &'static str {
        match self {
            Ranking::Speed => "By median answer time; failures are ignored.",
            Ranking::Reliability => "By the share of queries answered, then by speed.",
            Ranking::Balanced => {
                "By the average time a lookup would take if every failure cost a full 1.5 \
                 second timeout, so speed and reliability both count."
            }
        }
    }
}

/// A full run. Saved as `dns-providers.json`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ProviderRun {
    pub at: u64,
    pub complete: bool,
    pub results: Vec<ProviderResult>,
}

impl ProviderRun {
    /// Results in the order `ranking` asks for; providers with nothing
    /// measured last.
    pub fn ranked(&self, ranking: Ranking) -> Vec<&ProviderResult> {
        let mut list: Vec<&ProviderResult> = self.results.iter().collect();
        let key = |r: &ProviderResult| -> (bool, f32, f32) {
            let speed = r.median_ms.unwrap_or(f32::MAX);
            match ranking {
                Ranking::Speed => (r.median_ms.is_none(), speed, 0.0),
                Ranking::Reliability => (r.median_ms.is_none(), -r.reliability(), speed),
                Ranking::Balanced => (
                    r.median_ms.is_none(),
                    r.weighted_ms().unwrap_or(f32::MAX),
                    0.0,
                ),
            }
        };
        list.sort_by(|a, b| {
            let (ka, kb) = (key(a), key(b));
            ka.0.cmp(&kb.0)
                .then(ka.1.total_cmp(&kb.1))
                .then(ka.2.total_cmp(&kb.2))
                .then(a.name.cmp(&b.name))
        });
        list
    }

    pub fn load(dir: &Path) -> Option<ProviderRun> {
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

fn median(sorted: &[f32]) -> Option<f32> {
    let n = sorted.len();
    match n {
        0 => None,
        _ if n % 2 == 1 => Some(sorted[n / 2]),
        _ => Some((sorted[n / 2 - 1] + sorted[n / 2]) / 2.0),
    }
}

/// The first IPv4 address of a host name (through this PC's DNS), or the
/// first address of any kind.
fn address_of(host: &str) -> Option<IpAddr> {
    let addresses: Vec<SocketAddr> = (host, 53).to_socket_addrs().ok()?.take(8).collect();
    addresses
        .iter()
        .find(|a| a.is_ipv4())
        .or(addresses.first())
        .map(|a| a.ip())
}

/// Measure one provider.
pub fn measure(provider: &AuthProvider, cancel: &AtomicBool) -> ProviderResult {
    let mut result = ProviderResult {
        name: provider.name.to_owned(),
        zone: provider.zone.to_owned(),
        ..Default::default()
    };
    let mut times = Vec::new();
    for host in provider.nameservers {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let Some(ip) = address_of(host) else {
            result.servers.push(format!("{host} (not found)"));
            continue;
        };
        result.servers.push(format!("{host} ({ip})"));
        let server = SocketAddr::new(ip, 53);
        let ask = || {
            dns::query_with(
                server,
                provider.zone,
                TYPE_SOA,
                QueryOptions::authoritative(),
                TIMEOUT,
            )
        };
        // One untimed query first, so the path is warm (ARP, routes).
        let _ = ask();
        for _ in 0..QUERIES {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(SPACING);
            let outcome = ask();
            result.sent = result.sent.saturating_add(1);
            if let Some(reply) = outcome.reply()
                && reply.rcode != RCODE_SERVFAIL
            {
                result.answered += 1;
                if reply.authoritative && reply.rcode == RCODE_NOERROR && reply.has_soa {
                    result.authoritative += 1;
                }
                times.push(outcome.ms().unwrap_or(0.0) as f32);
            }
        }
    }
    if result.servers.iter().all(|s| s.ends_with("(not found)")) {
        result.error = Some("Could not find its nameservers' addresses.".into());
    } else if result.answered == 0 && result.sent > 0 {
        result.error = Some("No answers.".into());
    }
    times.sort_by(f32::total_cmp);
    result.median_ms = median(&times);
    result.mean_ms = (!times.is_empty()).then(|| times.iter().sum::<f32>() / times.len() as f32);
    result.min_ms = times.first().copied();
    result.max_ms = times.last().copied();
    result
}

/// Measure every provider, six at a time.
pub fn run(at: u64, cancel: &AtomicBool, progress: Progress<'_>) -> ProviderRun {
    let done = AtomicUsize::new(0);
    let total = AUTH_PROVIDERS.len();
    progress("Looking up the providers' nameservers", 0.0);
    let results = par_map(AUTH_PROVIDERS, 6, |p| {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let r = measure(p, cancel);
        let n = done.fetch_add(1, Ordering::Relaxed) + 1;
        progress(&format!("Measured {}", p.name), n as f32 / total as f32);
        Some(r)
    });
    ProviderRun {
        at,
        complete: !cancel.load(Ordering::Relaxed),
        results: results.into_iter().flatten().flatten().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(name: &str, median: Option<f32>, sent: u16, answered: u16) -> ProviderResult {
        ProviderResult {
            name: name.into(),
            median_ms: median,
            sent,
            answered,
            ..Default::default()
        }
    }

    #[test]
    fn ranks_by_speed_reliability_and_both() {
        let run = ProviderRun {
            at: 0,
            complete: true,
            results: vec![
                result("Flaky but fast", Some(5.0), 10, 7),
                result("Steady", Some(30.0), 10, 10),
                result("Dead", None, 10, 0),
                result("Slow", Some(200.0), 10, 10),
            ],
        };
        let names =
            |r: Ranking| -> Vec<&str> { run.ranked(r).iter().map(|p| p.name.as_str()).collect() };
        assert_eq!(
            names(Ranking::Speed),
            ["Flaky but fast", "Steady", "Slow", "Dead"]
        );
        assert_eq!(
            names(Ranking::Reliability),
            ["Steady", "Slow", "Flaky but fast", "Dead"]
        );
        // 5 ms * 0.7 + 1500 ms * 0.3 = 453.5 ms: worse than "Slow".
        assert_eq!(
            names(Ranking::Balanced),
            ["Steady", "Slow", "Flaky but fast", "Dead"]
        );
        assert_eq!(median(&[1.0, 2.0, 10.0]), Some(2.0));
        assert_eq!(median(&[1.0, 3.0]), Some(2.0));
        assert_eq!(median(&[]), None);
    }

    /// Looks up names that cannot exist through this PC's DNS.
    #[test]
    #[ignore]
    fn unreachable_nameservers_are_reported() {
        let provider = AuthProvider {
            name: "Nowhere",
            nameservers: ["ns1.invalid", "ns2.invalid"],
            zone: "example.invalid",
            note: "",
        };
        let r = measure(&provider, &AtomicBool::new(false));
        assert_eq!(r.sent, 0);
        assert!(r.error.is_some());
        assert_eq!(r.median_ms, None);
    }

    /// Measures every provider from this PC. Run by hand:
    /// `cargo test -p wiresight-collect -- --ignored --nocapture providers_live`.
    #[test]
    #[ignore]
    fn providers_live() {
        let run = run(0, &AtomicBool::new(false), &|_, _| {});
        for r in run.ranked(Ranking::Balanced) {
            println!(
                "{:24} {:>8} {:>3}/{:<3} aa {:>3} {}",
                r.name,
                r.median_ms.map_or("-".into(), |m| format!("{m:.1} ms")),
                r.answered,
                r.sent,
                r.authoritative,
                r.error.as_deref().unwrap_or("")
            );
        }
        if let Some(dir) = std::env::var_os("WIRESIGHT_SAVE_DIR") {
            run.save(std::path::Path::new(&dir));
        }
        let measured = run.results.iter().filter(|r| r.median_ms.is_some()).count();
        assert!(measured >= AUTH_PROVIDERS.len() * 3 / 4, "{measured}");
    }
}
