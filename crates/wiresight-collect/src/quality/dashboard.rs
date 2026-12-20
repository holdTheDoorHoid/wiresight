//! Numbers for the dashboard: per-target delay, spread (jitter as the
//! standard deviation) and loss in time windows, the 95th percentile of
//! loss per window, web response steps, speed tests, and min / average /
//! max / 95th percentile summaries, for a chosen period.
//!
//! Modelled on what ISP-Checker (Telegraf, InfluxDB and Grafana) shows:
//! one delay line per target, loss as the 95th percentile per five-minute
//! window, standard deviation as jitter, DNS and web response times and
//! speed tests. Pure functions of the stored results.

use super::analysis::{SpeedPoint, speed_history};
use super::history::{LatencyRecord, Record, Role, WebResult};
use super::stats::percentile;

/// The period the dashboard covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Range {
    Hours6,
    #[default]
    Day,
    Week,
    Month,
}

impl Range {
    pub const ALL: [Range; 4] = [Range::Hours6, Range::Day, Range::Week, Range::Month];

    pub fn index(self) -> usize {
        match self {
            Range::Hours6 => 0,
            Range::Day => 1,
            Range::Week => 2,
            Range::Month => 3,
        }
    }

    pub fn seconds(self) -> u64 {
        match self {
            Range::Hours6 => 6 * 3600,
            Range::Day => 86_400,
            Range::Week => 7 * 86_400,
            Range::Month => 30 * 86_400,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Range::Hours6 => "6 hours",
            Range::Day => "24 hours",
            Range::Week => "7 days",
            Range::Month => "30 days",
        }
    }

    /// Width of one window: five minutes for short periods, as
    /// ISP-Checker uses, wider for long ones so charts stay readable.
    pub fn width(self) -> u64 {
        match self {
            Range::Hours6 => 300,
            Range::Day => 900,
            Range::Week => 3600,
            Range::Month => 4 * 3600,
        }
    }
}

/// Lowest, average, highest and 95th percentile of a set of values, and
/// the newest.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Spread {
    pub count: usize,
    pub min: f32,
    pub avg: f32,
    pub max: f32,
    pub p95: f32,
    /// The newest value.
    pub last: f32,
}

impl Spread {
    /// Of values in time order; `None` when there are none.
    pub fn of(values: &[f32]) -> Option<Spread> {
        let clean: Vec<f64> = values
            .iter()
            .filter(|v| v.is_finite())
            .map(|&v| f64::from(v))
            .collect();
        let last = *clean.last()?;
        let mut sorted = clean.clone();
        sorted.sort_by(f64::total_cmp);
        Some(Spread {
            count: clean.len(),
            min: sorted[0] as f32,
            avg: (clean.iter().sum::<f64>() / clean.len() as f64) as f32,
            max: sorted[sorted.len() - 1] as f32,
            p95: percentile(&sorted, 95.0).unwrap_or(0.0) as f32,
            last: last as f32,
        })
    }
}

/// One ping target over the period.
#[derive(Debug, Clone, PartialEq)]
pub struct TargetSeries {
    pub name: String,
    pub role: Role,
    /// Average response time per window, milliseconds; `(window middle,
    /// value)`.
    pub avg: Vec<(u64, f32)>,
    /// Standard deviation per window, milliseconds.
    pub jitter: Vec<(u64, f32)>,
    /// Loss per window, percent: the 95th percentile of the runs in it.
    pub loss: Vec<(u64, f32)>,
    /// Over all runs in the period.
    pub latency_spread: Option<Spread>,
    pub jitter_spread: Option<Spread>,
    pub loss_spread: Option<Spread>,
}

/// Average web response steps in one window, milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct WebPoint {
    pub at: u64,
    pub dns: f32,
    pub connect: f32,
    pub tls: f32,
    pub wait: f32,
    pub transfer: f32,
    pub total: f32,
}

/// One web address over the period.
#[derive(Debug, Clone, PartialEq)]
pub struct WebSeries {
    pub name: String,
    pub url: String,
    pub points: Vec<WebPoint>,
    /// Whole-check time of successful checks.
    pub total: Option<Spread>,
    /// Average of each step over successful checks: name lookup,
    /// connect, TLS, wait for first byte, transfer.
    pub steps: [f32; 5],
    pub checks: usize,
    pub failures: usize,
    /// The newest check and when it ran.
    pub last: Option<(u64, WebResult)>,
}

/// Everything the dashboard shows for one period.
#[derive(Debug, Clone, PartialEq)]
pub struct Dashboard {
    pub range: Range,
    pub start: u64,
    pub end: u64,
    /// Window width in seconds.
    pub width: u64,
    /// Ping runs in the period.
    pub runs: usize,
    pub targets: Vec<TargetSeries>,
    /// Loss to internet targets per window, percent, 95th percentile of
    /// the runs in each window.
    pub loss_p95: Vec<(u64, f32)>,
    /// Per run: average response of the internet targets.
    pub latency: Option<Spread>,
    /// Per run: average standard deviation of the internet targets.
    pub jitter: Option<Spread>,
    /// Per run: loss to internet targets, percent.
    pub loss: Option<Spread>,
    /// Per run: this PC's DNS server's answer time.
    pub dns: Option<Spread>,
    pub web: Vec<WebSeries>,
    pub speeds: Vec<SpeedPoint>,
    pub down: Option<Spread>,
    pub up: Option<Spread>,
    /// Delay with the line idle at the start of each speed test.
    pub ping: Option<Spread>,
}

/// Most targets and web addresses followed.
const MAX_SERIES: usize = 16;

fn mean(values: &[f32]) -> Option<f32> {
    (!values.is_empty()).then(|| values.iter().sum::<f32>() / values.len() as f32)
}

fn p95(values: &[f32]) -> Option<f32> {
    let mut sorted: Vec<f64> = values.iter().map(|&v| f64::from(v)).collect();
    sorted.sort_by(f64::total_cmp);
    percentile(&sorted, 95.0).map(|v| v as f32)
}

/// Average response of the internet targets in one run.
pub fn run_latency(r: &LatencyRecord) -> Option<f32> {
    let v: Vec<f32> = r
        .targets
        .iter()
        .filter(|t| t.role == Role::Internet && t.latency.ok())
        .map(|t| t.latency.avg)
        .collect();
    mean(&v)
}

/// Average spread (standard deviation) of the internet targets in one run.
pub fn run_jitter(r: &LatencyRecord) -> Option<f32> {
    let v: Vec<f32> = r
        .targets
        .iter()
        .filter(|t| t.role == Role::Internet)
        .filter_map(|t| t.latency.spread())
        .collect();
    mean(&v)
}

/// Loss to the internet targets in one run, percent.
pub fn run_loss(r: &LatencyRecord) -> Option<f32> {
    super::analysis::internet_loss(r).map(|l| l * 100.0)
}

/// Values gathered per window.
struct Windows<T> {
    start: u64,
    width: u64,
    slots: Vec<Vec<T>>,
}

impl<T> Windows<T> {
    fn new(start: u64, end: u64, width: u64) -> Self {
        let n = (end.saturating_sub(start) / width + 1).min(5000) as usize;
        Windows {
            start,
            width,
            slots: (0..n).map(|_| Vec::new()).collect(),
        }
    }

    fn push(&mut self, at: u64, value: T) {
        let i = (at.saturating_sub(self.start) / self.width) as usize;
        if let Some(slot) = self.slots.get_mut(i) {
            slot.push(value);
        }
    }

    /// `(window middle, f(values))` for windows with values.
    fn reduce<U>(&self, f: impl Fn(&[T]) -> Option<U>) -> Vec<(u64, U)> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.is_empty())
            .filter_map(|(i, s)| Some((self.start + i as u64 * self.width + self.width / 2, f(s)?)))
            .collect()
    }
}

struct TargetAcc {
    name: String,
    role: Role,
    avg: Windows<f32>,
    jitter: Windows<f32>,
    loss: Windows<f32>,
    all_avg: Vec<f32>,
    all_jitter: Vec<f32>,
    all_loss: Vec<f32>,
}

struct WebAcc {
    name: String,
    url: String,
    /// `[dns, connect, tls, wait, transfer, total]` of good checks.
    windows: Windows<[f32; 6]>,
    totals: Vec<f32>,
    steps: Vec<[f32; 5]>,
    checks: usize,
    failures: usize,
    last: Option<(u64, WebResult)>,
}

/// The dashboard for `range`, ending at `now`. `records` are in time
/// order.
pub fn build(records: &[Record], now: u64, range: Range) -> Dashboard {
    let width = range.width();
    let start = now.saturating_sub(range.seconds()) / width * width;
    let first = records.partition_point(|r| r.at < start);
    let records = &records[first..];

    let mut targets: Vec<TargetAcc> = Vec::new();
    let mut webs: Vec<WebAcc> = Vec::new();
    let mut loss_windows: Windows<f32> = Windows::new(start, now, width);
    let (mut latency, mut jitter, mut loss, mut dns) = (vec![], vec![], vec![], vec![]);
    let mut runs = 0;
    for r in records.iter().filter(|r| r.at <= now) {
        let Some(l) = r.latency() else { continue };
        runs += 1;
        if let Some(v) = run_latency(l) {
            latency.push(v);
        }
        if let Some(v) = run_jitter(l) {
            jitter.push(v);
        }
        if let Some(v) = run_loss(l) {
            loss.push(v);
            loss_windows.push(r.at, v);
        }
        if let Some(v) = l.dns_ms {
            dns.push(v);
        }
        for t in &l.targets {
            let acc = match targets
                .iter_mut()
                .position(|a| a.name == t.name && a.role == t.role)
            {
                Some(i) => &mut targets[i],
                None if targets.len() < MAX_SERIES => {
                    targets.push(TargetAcc {
                        name: t.name.clone(),
                        role: t.role,
                        avg: Windows::new(start, now, width),
                        jitter: Windows::new(start, now, width),
                        loss: Windows::new(start, now, width),
                        all_avg: vec![],
                        all_jitter: vec![],
                        all_loss: vec![],
                    });
                    let last = targets.len() - 1;
                    &mut targets[last]
                }
                None => continue,
            };
            if t.latency.sent == 0 {
                continue;
            }
            let lost = t.latency.loss() * 100.0;
            acc.loss.push(r.at, lost);
            acc.all_loss.push(lost);
            if t.latency.ok() {
                acc.avg.push(r.at, t.latency.avg);
                acc.all_avg.push(t.latency.avg);
            }
            if let Some(sd) = t.latency.spread() {
                acc.jitter.push(r.at, sd);
                acc.all_jitter.push(sd);
            }
        }
        for w in &l.web {
            let acc = match webs.iter_mut().position(|a| a.url == w.url) {
                Some(i) => &mut webs[i],
                None if webs.len() < MAX_SERIES => {
                    webs.push(WebAcc {
                        name: w.name.clone(),
                        url: w.url.clone(),
                        windows: Windows::new(start, now, width),
                        totals: vec![],
                        steps: vec![],
                        checks: 0,
                        failures: 0,
                        last: None,
                    });
                    let last = webs.len() - 1;
                    &mut webs[last]
                }
                None => continue,
            };
            acc.checks += 1;
            acc.name = w.name.clone();
            acc.last = Some((r.at, w.clone()));
            if !w.ok() {
                acc.failures += 1;
                continue;
            }
            let Some(total) = w.total_ms else { continue };
            let steps = [
                w.dns_ms.unwrap_or(0.0),
                w.connect_ms.unwrap_or(0.0),
                w.tls_ms.unwrap_or(0.0),
                w.wait_ms.unwrap_or(0.0),
                w.transfer_ms().unwrap_or(0.0),
            ];
            acc.windows.push(
                r.at,
                [steps[0], steps[1], steps[2], steps[3], steps[4], total],
            );
            acc.totals.push(total);
            acc.steps.push(steps);
        }
    }

    let targets = targets
        .into_iter()
        .map(|a| TargetSeries {
            avg: a.avg.reduce(mean),
            jitter: a.jitter.reduce(mean),
            loss: a.loss.reduce(p95),
            latency_spread: Spread::of(&a.all_avg),
            jitter_spread: Spread::of(&a.all_jitter),
            loss_spread: Spread::of(&a.all_loss),
            name: a.name,
            role: a.role,
        })
        .collect();
    let web = webs
        .into_iter()
        .map(|a| {
            let points = a
                .windows
                .reduce(|v: &[[f32; 6]]| {
                    let n = v.len() as f32;
                    let avg = |i: usize| v.iter().map(|x| x[i]).sum::<f32>() / n;
                    Some([avg(0), avg(1), avg(2), avg(3), avg(4), avg(5)])
                })
                .into_iter()
                .map(|(at, s)| WebPoint {
                    at,
                    dns: s[0],
                    connect: s[1],
                    tls: s[2],
                    wait: s[3],
                    transfer: s[4],
                    total: s[5],
                })
                .collect();
            let mut steps = [0.0f32; 5];
            if !a.steps.is_empty() {
                for (i, step) in steps.iter_mut().enumerate() {
                    *step = a.steps.iter().map(|s| s[i]).sum::<f32>() / a.steps.len() as f32;
                }
            }
            WebSeries {
                name: a.name,
                url: a.url,
                points,
                total: Spread::of(&a.totals),
                steps,
                checks: a.checks,
                failures: a.failures,
                last: a.last,
            }
        })
        .collect();

    let speeds: Vec<SpeedPoint> = speed_history(records, start)
        .into_iter()
        .filter(|p| p.at <= now)
        .collect();
    let downs: Vec<f32> = speeds.iter().filter_map(|p| p.down).collect();
    let ups: Vec<f32> = speeds.iter().filter_map(|p| p.up).collect();
    let pings: Vec<f32> = records
        .iter()
        .filter(|r| r.at <= now)
        .filter_map(|r| r.speed()?.idle?.typical())
        .collect();

    Dashboard {
        range,
        start,
        end: now,
        width,
        runs,
        targets,
        loss_p95: loss_windows.reduce(p95),
        latency: Spread::of(&latency),
        jitter: Spread::of(&jitter),
        loss: Spread::of(&loss),
        dns: Spread::of(&dns),
        web,
        speeds,
        down: Spread::of(&downs),
        up: Spread::of(&ups),
        ping: Spread::of(&pings),
    }
}

/// Dashboards for every period, indexed by [`Range::index`].
pub fn build_all(records: &[Record], now: u64) -> Vec<Dashboard> {
    Range::ALL.iter().map(|r| build(records, now, *r)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quality::history::{SpeedRecord, TargetResult, Test};
    use crate::quality::stats::Latency;

    const NOW: u64 = 1_797_206_400;

    fn run(at: u64, a_ms: f64, b_received: usize, web: Vec<WebResult>) -> Record {
        let b: Vec<f64> = vec![30.0; b_received];
        Record {
            at,
            tz: 0,
            manual: false,
            test: Test::Latency(LatencyRecord {
                targets: vec![
                    TargetResult {
                        name: "a".into(),
                        role: Role::Internet,
                        address: None,
                        latency: Latency::from_samples(4, &[a_ms, a_ms + 2.0, a_ms, a_ms + 2.0]),
                    },
                    TargetResult {
                        name: "b".into(),
                        role: Role::Internet,
                        address: None,
                        latency: Latency::from_samples(4, &b),
                    },
                    TargetResult {
                        name: "router".into(),
                        role: Role::Gateway,
                        address: None,
                        latency: Latency::from_samples(4, &[1.0; 4]),
                    },
                ],
                dns_ok: Some(true),
                dns_ms: Some(5.0),
                web,
            }),
        }
    }

    fn page(total: f32, ok: bool) -> WebResult {
        WebResult {
            name: "Example".into(),
            url: "https://example.com/".into(),
            status: Some(if ok { 200 } else { 503 }),
            dns_ms: Some(1.0),
            connect_ms: Some(10.0),
            tls_ms: Some(20.0),
            wait_ms: Some(30.0),
            total_ms: Some(total),
            bytes: 1000,
            error: None,
        }
    }

    #[test]
    fn spreads_summarise() {
        let s = Spread::of(&[3.0, 1.0, 2.0, f32::NAN]).expect("spread");
        assert_eq!((s.count, s.min, s.max, s.last), (3, 1.0, 3.0, 2.0));
        assert!((s.avg - 2.0).abs() < 1e-6);
        assert!(s.p95 > 2.8 && s.p95 <= 3.0);
        assert_eq!(Spread::of(&[]), None);
    }

    #[test]
    fn builds_series_per_target_and_window() {
        let base = NOW - 3 * 3600;
        let mut records = vec![
            // Too old for 6 hours.
            run(NOW - 7 * 3600, 99.0, 4, vec![]),
            run(base, 10.0, 4, vec![page(100.0, true)]),
            // Same five-minute window: b loses half.
            run(base + 60, 12.0, 2, vec![page(80.0, true)]),
            run(base + 600, 20.0, 4, vec![page(0.0, false)]),
        ];
        records.push(Record {
            at: base + 700,
            tz: 0,
            manual: true,
            test: Test::Speed(SpeedRecord {
                down_mbps: Some(100.0),
                up_mbps: Some(10.0),
                idle: Some(Latency::from_samples(3, &[15.0; 3])),
                ..Default::default()
            }),
        });
        let d = build(&records, NOW, Range::Hours6);
        assert_eq!(d.runs, 3);
        assert_eq!(d.width, 300);
        let names: Vec<&str> = d.targets.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["a", "b", "router"]);
        let a = &d.targets[0];
        // Two windows; the first averages 11 and 13.
        assert_eq!(a.avg.len(), 2);
        assert!((a.avg[0].1 - 12.0).abs() < 1e-4, "{:?}", a.avg);
        assert_eq!(a.avg[0].0 % 300, 150);
        // Std dev of [x, x+2, x, x+2] is 1.
        assert!((a.jitter[0].1 - 1.0).abs() < 1e-4);
        let b = &d.targets[1];
        // 95th percentile of 0% and 50% loss in the first window.
        assert!(b.loss[0].1 > 45.0 && b.loss[0].1 <= 50.0, "{:?}", b.loss);
        assert_eq!(b.loss_spread.map(|s| s.max), Some(50.0));
        // Internet loss per run averages a and b: 0, 25, 0.
        assert_eq!(d.loss.map(|s| s.max), Some(25.0));
        assert_eq!(d.loss_p95.len(), 2);
        assert_eq!(d.dns.map(|s| s.count), Some(3));
        // Web: two good checks, one failure.
        let w = &d.web[0];
        assert_eq!((w.checks, w.failures), (3, 1));
        assert_eq!(w.total.map(|s| s.max), Some(100.0));
        assert!((w.steps[4] - 29.0).abs() < 1e-4, "{:?}", w.steps);
        assert_eq!(w.points.len(), 1);
        assert_eq!(w.last.as_ref().map(|l| l.0), Some(base + 600));
        // Speed.
        assert_eq!(d.speeds.len(), 1);
        assert_eq!(d.down.map(|s| s.avg), Some(100.0));
        assert_eq!(d.ping.map(|s| s.avg), Some(15.0));
        // Longer ranges include the old run.
        let all = build_all(&records, NOW);
        assert_eq!(all.len(), 4);
        assert_eq!(all[Range::Day.index()].runs, 4);
        assert_eq!(build(&[], NOW, Range::Month).latency, None);
    }
}
