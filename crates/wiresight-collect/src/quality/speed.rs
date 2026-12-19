//! Download and upload speed over HTTPS, with delay under load.
//!
//! The method follows Cloudflare's and LibreSpeed's tests: several
//! connections at once, transfers that grow while they finish quickly, a
//! warm-up period left out of the result (connections start slowly), and
//! a stop at a time or data limit, whichever comes first. Pings run before
//! and during the transfers: how much the delay grows under load is
//! "bufferbloat", what makes calls and games stutter while something
//! downloads.

use std::io::Read;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::{Agent, SendBody};
use wiresight_win::{PingOptions, PingOutcome, ping};

use super::history::SpeedRecord;
use super::probe::{nap, ping_series};
use super::stats::Latency;

/// First transfer size; each transfer that finishes quickly is followed
/// by a larger one.
const FIRST_BYTES: u64 = 256 * 1024;
const MAX_DOWN_REQUEST: u64 = 50 * 1024 * 1024;
const MAX_UP_REQUEST: u64 = 25 * 1024 * 1024;
/// Left out of the result while connections ramp up.
const WARM_UP: Duration = Duration::from_millis(1500);
const CHUNK: usize = 64 * 1024;

/// How much delay grows under load, graded as bufferbloat tests do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Grade {
    APlus,
    A,
    B,
    C,
    D,
    F,
}

impl Grade {
    /// Grade for this many extra milliseconds under load.
    pub fn from_bloat(ms: f32) -> Grade {
        match ms {
            m if m < 5.0 => Grade::APlus,
            m if m < 30.0 => Grade::A,
            m if m < 60.0 => Grade::B,
            m if m < 200.0 => Grade::C,
            m if m < 400.0 => Grade::D,
            _ => Grade::F,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Grade::APlus => "A+",
            Grade::A => "A",
            Grade::B => "B",
            Grade::C => "C",
            Grade::D => "D",
            Grade::F => "F",
        }
    }

    pub fn explain(self) -> &'static str {
        match self {
            Grade::APlus | Grade::A => {
                "Delay barely changes under load: calls and games stay smooth while something downloads."
            }
            Grade::B => "Delay grows a little under load; most people will not notice.",
            Grade::C => {
                "Delay grows noticeably under load: video calls may stutter during big downloads or uploads."
            }
            Grade::D | Grade::F => {
                "Delay grows a lot under load: calls, games and even web pages lag while anything big transfers. A router with smart queue management (SQM, fq_codel or CAKE) usually fixes this."
            }
        }
    }
}

/// What to test against and how hard.
#[derive(Debug, Clone)]
pub struct SpeedParams {
    /// Download URL; `{bytes}` is replaced with the size wanted.
    pub down_url: String,
    /// Upload URL, sent with POST.
    pub up_url: String,
    pub streams: u32,
    /// Most time per direction.
    pub seconds: u32,
    /// Most bytes per direction.
    pub max_bytes: u64,
    pub upload: bool,
    /// Pinged before and during the test.
    pub latency_target: Option<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Download,
    Upload,
}

/// Live state of a running test, for the interface.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpeedProgress {
    pub phase: Phase,
    /// 0 to 1 through the whole test.
    pub fraction: f32,
    /// Speed over the last second.
    pub mbps: Option<f32>,
    pub latency_ms: Option<f32>,
}

/// Host part of an HTTPS URL, or `None` if it is not one.
pub fn https_host(url: &str) -> Option<String> {
    let rest = url.trim().strip_prefix("https://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit('@').next()?;
    (!host.is_empty() && host.len() <= 255 && !host.contains(char::is_whitespace))
        .then(|| host.to_ascii_lowercase())
}

fn agent(seconds: u32) -> Agent {
    Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(u64::from(seconds) + 10)))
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

/// Megabits per second from `(seconds since start, bytes so far)` samples,
/// leaving out the warm-up. Falls back to the whole run when it was too
/// short to have a warm-up.
pub fn throughput(samples: &[(f64, u64)]) -> Option<f32> {
    let &(end_t, end_bytes) = samples.last()?;
    let warm = WARM_UP.as_secs_f64();
    let start = samples
        .iter()
        .find(|(t, _)| *t >= warm)
        .filter(|(t, _)| end_t - t >= 1.0)
        .copied()
        .unwrap_or((0.0, 0));
    let seconds = end_t - start.0;
    let bytes = end_bytes.saturating_sub(start.1);
    (seconds > 0.0 && end_bytes > 0).then(|| (bytes as f64 * 8.0 / seconds / 1e6) as f32)
}

/// Zeros for an upload, counted as they are handed over. Fails once the
/// test is stopped, which ends the request.
struct Zeros<'a> {
    left: u64,
    counter: &'a AtomicU64,
    stop: &'a AtomicBool,
}

impl Read for Zeros<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.stop.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("test stopped"));
        }
        let n = (buf.len().min(CHUNK) as u64).min(self.left) as usize;
        buf[..n].fill(0);
        self.left -= n as u64;
        self.counter.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

/// One connection's loop: transfer, grow, repeat until stopped.
fn worker(
    agent: &Agent,
    params: &SpeedParams,
    upload: bool,
    counter: &AtomicU64,
    stop: &AtomicBool,
    failed: &AtomicU32,
    error: &Mutex<Option<String>>,
) {
    let mut size = FIRST_BYTES;
    let cap = if upload {
        MAX_UP_REQUEST
    } else {
        MAX_DOWN_REQUEST
    };
    while !stop.load(Ordering::Relaxed) {
        let left = params
            .max_bytes
            .saturating_sub(counter.load(Ordering::Relaxed));
        if left == 0 {
            break;
        }
        let want = size.min(left).max(CHUNK as u64);
        let started = Instant::now();
        let result = if upload {
            transfer_up(agent, &params.up_url, want, counter, stop)
        } else {
            transfer_down(agent, &params.down_url, want, counter, stop)
        };
        if let Err(e) = result {
            if !stop.load(Ordering::Relaxed) {
                failed.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut slot) = error.lock() {
                    slot.get_or_insert(e);
                }
            }
            return;
        }
        if started.elapsed() < Duration::from_secs(2) {
            size = (size * 4).min(cap);
        }
    }
}

fn transfer_down(
    agent: &Agent,
    template: &str,
    bytes: u64,
    counter: &AtomicU64,
    stop: &AtomicBool,
) -> Result<(), String> {
    let url = template.replace("{bytes}", &bytes.to_string());
    let mut response = agent
        .get(&url)
        .header("cache-control", "no-store")
        .call()
        .map_err(|e| format!("Could not reach the test server: {e}"))?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(format!("The test server answered with HTTP {status}."));
    }
    let mut reader = response
        .body_mut()
        .with_config()
        .limit(bytes + 64 * 1024)
        .reader();
    let mut buffer = vec![0u8; CHUNK];
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                counter.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(e) => return Err(format!("Download broke off: {e}")),
        }
    }
}

fn transfer_up(
    agent: &Agent,
    url: &str,
    bytes: u64,
    counter: &AtomicU64,
    stop: &AtomicBool,
) -> Result<(), String> {
    let mut body = Zeros {
        left: bytes,
        counter,
        stop,
    };
    let result = agent
        .post(url)
        .header("content-type", "application/octet-stream")
        .header("content-length", bytes.to_string())
        .send(SendBody::from_reader(&mut body));
    match result {
        Ok(mut response) => {
            let status = response.status().as_u16();
            // Read (and discard) a short reply so the connection can be
            // reused.
            let _ = response
                .body_mut()
                .with_config()
                .limit(64 * 1024)
                .read_to_vec();
            if (200..300).contains(&status) {
                Ok(())
            } else {
                Err(format!("The test server answered with HTTP {status}."))
            }
        }
        Err(_) if stop.load(Ordering::Relaxed) => Ok(()),
        Err(e) => Err(format!("Upload broke off: {e}")),
    }
}

/// Result of one direction.
struct Direction {
    mbps: Option<f32>,
    bytes: u64,
    loaded: Option<Latency>,
    error: Option<String>,
}

fn measure(
    agent: &Agent,
    params: &SpeedParams,
    upload: bool,
    cancel: &AtomicBool,
    report: &(dyn Fn(f32, Option<f32>, Option<f32>) + Sync),
) -> Direction {
    let counter = AtomicU64::new(0);
    let stop = AtomicBool::new(false);
    let failed = AtomicU32::new(0);
    let error = Mutex::new(None);
    let rtts = Mutex::new(Vec::new());
    let limit = Duration::from_secs(u64::from(params.seconds));
    let streams = params.streams.clamp(1, 8);
    let mut samples: Vec<(f64, u64)> = Vec::new();
    std::thread::scope(|scope| {
        for _ in 0..streams {
            scope.spawn(|| worker(agent, params, upload, &counter, &stop, &failed, &error));
        }
        if let Some(target) = params.latency_target {
            let (stop, rtts) = (&stop, &rtts);
            scope.spawn(move || {
                let options = PingOptions {
                    timeout: Duration::from_millis(1500),
                    ..Default::default()
                };
                // Let the transfers get going first.
                nap(Duration::from_millis(1000), stop);
                while !stop.load(Ordering::Relaxed) {
                    let started = Instant::now();
                    let rtt = match ping(target, &options) {
                        PingOutcome::Reply { rtt, .. } => Some(rtt.as_secs_f64() * 1000.0),
                        _ => None,
                    };
                    if let Ok(mut list) = rtts.lock() {
                        list.push(rtt);
                    }
                    nap(
                        Duration::from_millis(300).saturating_sub(started.elapsed()),
                        stop,
                    );
                }
            });
        }
        let started = Instant::now();
        loop {
            std::thread::sleep(Duration::from_millis(100));
            let t = started.elapsed();
            let bytes = counter.load(Ordering::Relaxed);
            samples.push((t.as_secs_f64(), bytes));
            // Speed over the last second, for the live display.
            let recent = samples
                .iter()
                .rev()
                .find(|(at, _)| t.as_secs_f64() - at >= 1.0)
                .map(|&(at, b)| ((bytes - b) as f64 * 8.0 / (t.as_secs_f64() - at) / 1e6) as f32);
            let latest_rtt = rtts
                .lock()
                .ok()
                .and_then(|l| l.iter().rev().find_map(|r| *r))
                .map(|r| r as f32);
            report(
                (t.as_secs_f32() / limit.as_secs_f32()).min(1.0),
                recent,
                latest_rtt,
            );
            if cancel.load(Ordering::Relaxed)
                || t >= limit
                || bytes >= params.max_bytes
                || failed.load(Ordering::Relaxed) >= streams
            {
                break;
            }
        }
        stop.store(true, Ordering::Relaxed);
    });
    let rtts = rtts.into_inner().unwrap_or_default();
    let answered: Vec<f64> = rtts.iter().flatten().copied().collect();
    let bytes = counter.load(Ordering::Relaxed);
    let error = error.into_inner().ok().flatten();
    Direction {
        mbps: if failed.load(Ordering::Relaxed) >= streams && bytes == 0 {
            None
        } else {
            throughput(&samples)
        },
        bytes,
        loaded: (!rtts.is_empty()).then(|| Latency::from_samples(rtts.len(), &answered)),
        error,
    }
}

/// Run a whole test: idle delay, download, then upload.
pub fn run(
    params: &SpeedParams,
    cancel: &AtomicBool,
    progress: &(dyn Fn(SpeedProgress) + Sync),
) -> SpeedRecord {
    let server = https_host(&params.down_url).unwrap_or_default();
    let mut record = SpeedRecord {
        server: server.clone(),
        streams: params.streams.clamp(1, 8) as u8,
        ..Default::default()
    };
    if server.is_empty() || (params.upload && https_host(&params.up_url).is_none()) {
        record.error = Some("The speed test server address must start with https://.".into());
        return record;
    }
    let directions = if params.upload { 2.0 } else { 1.0 };
    let share = 0.9 / directions;
    progress(SpeedProgress {
        phase: Phase::Idle,
        fraction: 0.0,
        mbps: None,
        latency_ms: None,
    });
    if let Some(target) = params.latency_target {
        record.idle = Some(ping_series(
            target,
            10,
            Duration::from_millis(200),
            Duration::from_secs(1),
            cancel,
        ));
    }
    let agent = agent(params.seconds);
    let down = measure(&agent, params, false, cancel, &|f, mbps, latency_ms| {
        progress(SpeedProgress {
            phase: Phase::Download,
            fraction: 0.1 + f * share,
            mbps,
            latency_ms,
        })
    });
    record.down_mbps = down.mbps;
    record.loaded_down = down.loaded;
    record.bytes = down.bytes;
    record.error = down.error;
    if params.upload && !cancel.load(Ordering::Relaxed) && record.down_mbps.is_some() {
        let up = measure(&agent, params, true, cancel, &|f, mbps, latency_ms| {
            progress(SpeedProgress {
                phase: Phase::Upload,
                fraction: 0.1 + share + f * share,
                mbps,
                latency_ms,
            })
        });
        record.up_mbps = up.mbps;
        record.loaded_up = up.loaded;
        record.bytes += up.bytes;
        if record.error.is_none() {
            record.error = up.error;
        }
    }
    if cancel.load(Ordering::Relaxed) && record.error.is_none() {
        record.error = Some("Stopped before the end.".into());
    }
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grades_bufferbloat() {
        assert_eq!(Grade::from_bloat(2.0), Grade::APlus);
        assert_eq!(Grade::from_bloat(29.9), Grade::A);
        assert_eq!(Grade::from_bloat(45.0), Grade::B);
        assert_eq!(Grade::from_bloat(150.0), Grade::C);
        assert_eq!(Grade::from_bloat(300.0), Grade::D);
        assert_eq!(Grade::from_bloat(900.0), Grade::F);
        assert!(Grade::A < Grade::F);
    }

    #[test]
    fn throughput_skips_warm_up() {
        // Slow first 1.5 s, then 12.5 MB/s = 100 Mbit/s.
        let mut samples = Vec::new();
        let mut bytes = 0u64;
        for i in 1..=60 {
            let t = f64::from(i) * 0.1;
            bytes += if t <= 1.5 { 100_000 } else { 1_250_000 };
            samples.push((t, bytes));
        }
        let mbps = throughput(&samples).expect("speed");
        assert!((mbps - 100.0).abs() < 1.0, "{mbps}");
        // Too short for a warm-up: whole run.
        let short = [(0.5, 625_000u64), (1.0, 1_250_000)];
        assert!((throughput(&short).expect("speed") - 10.0).abs() < 0.01);
        assert_eq!(throughput(&[]), None);
        assert_eq!(throughput(&[(1.0, 0)]), None);
    }

    #[test]
    fn checks_urls() {
        assert_eq!(
            https_host("https://speed.cloudflare.com/__down?bytes={bytes}").as_deref(),
            Some("speed.cloudflare.com")
        );
        assert_eq!(https_host("http://example.com/x"), None);
        assert_eq!(https_host("https://"), None);
        assert_eq!(
            https_host("https://user@Host.example:8443/up").as_deref(),
            Some("host.example:8443")
        );
    }

    #[test]
    fn refuses_plain_http_without_sending() {
        let params = SpeedParams {
            down_url: "http://example.com/{bytes}".into(),
            up_url: String::new(),
            streams: 1,
            seconds: 3,
            max_bytes: 1,
            upload: false,
            latency_target: None,
        };
        let record = run(&params, &AtomicBool::new(false), &|_| {});
        assert!(record.error.is_some());
        assert_eq!(record.bytes, 0);
    }

    #[test]
    fn counts_upload_bytes_and_stops() {
        let counter = AtomicU64::new(0);
        let stop = AtomicBool::new(false);
        let mut zeros = Zeros {
            left: 100_000,
            counter: &counter,
            stop: &stop,
        };
        let mut sink = Vec::new();
        std::io::copy(&mut zeros, &mut sink).expect("copy");
        assert_eq!(sink.len(), 100_000);
        assert_eq!(counter.load(Ordering::Relaxed), 100_000);
        stop.store(true, Ordering::Relaxed);
        let mut more = Zeros {
            left: 10,
            counter: &counter,
            stop: &stop,
        };
        assert!(more.read(&mut [0u8; 4]).is_err());
    }
}
