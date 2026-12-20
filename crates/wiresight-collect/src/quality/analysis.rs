//! What the results say: averages, how often the plan's speed is met,
//! when in the week the connection slows (congestion), outages and whose
//! side they were on, loss, jitter and bufferbloat trends, the DNS server
//! ranking, and a plain-language summary.
//!
//! Everything is a pure function of the stored results, so it is tested
//! with made-up histories.

use std::collections::{HashMap, HashSet};

use super::config::{Config, Plan};
use super::history::{LatencyRecord, Record, Role, SpeedRecord};
use super::speed::Grade;
use super::stats::{mean_f32, median_f32};
use super::time::{self, hours_label};

const DAY: u64 = 86_400;

/// One measurement at a moment, with the local time zone then.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Point {
    pub at: u64,
    pub tz: i32,
    pub value: f32,
}

fn values(points: &[Point]) -> Vec<f32> {
    points.iter().map(|p| p.value).collect()
}

/// Median round trip to internet targets in one ping run.
pub fn internet_latency(r: &LatencyRecord) -> Option<f32> {
    let medians: Vec<f32> = r
        .targets
        .iter()
        .filter(|t| t.role == Role::Internet)
        .filter_map(|t| t.latency.typical())
        .collect();
    median_f32(&medians)
}

/// Average loss to internet targets in one ping run, 0 to 1.
pub fn internet_loss(r: &LatencyRecord) -> Option<f32> {
    let losses: Vec<f32> = r
        .targets
        .iter()
        .filter(|t| t.role == Role::Internet && t.latency.sent > 0)
        .map(|t| t.latency.loss())
        .collect();
    mean_f32(&losses)
}

pub fn internet_jitter(r: &LatencyRecord) -> Option<f32> {
    let jitters: Vec<f32> = r
        .targets
        .iter()
        .filter(|t| t.role == Role::Internet && t.latency.received >= 2)
        .map(|t| t.latency.jitter)
        .collect();
    mean_f32(&jitters)
}

fn role_latency(r: &LatencyRecord, role: Role) -> Option<f32> {
    r.targets
        .iter()
        .find(|t| t.role == role && t.latency.ok())
        .map(|t| t.latency.median)
}

fn role_loss(r: &LatencyRecord, role: Role) -> Option<f32> {
    r.targets
        .iter()
        .find(|t| t.role == role && t.latency.sent > 0)
        .map(|t| t.latency.loss())
}

pub fn gateway_latency(r: &LatencyRecord) -> Option<f32> {
    role_latency(r, Role::Gateway)
}

/// Points from ping runs since `since`.
pub fn latency_points(
    records: &[Record],
    since: u64,
    pick: impl Fn(&LatencyRecord) -> Option<f32>,
) -> Vec<Point> {
    records
        .iter()
        .filter(|r| r.at >= since)
        .filter_map(|r| {
            let value = pick(r.latency()?)?;
            Some(Point {
                at: r.at,
                tz: r.tz,
                value,
            })
        })
        .collect()
}

/// Points from speed tests since `since`.
pub fn speed_points(
    records: &[Record],
    since: u64,
    pick: impl Fn(&SpeedRecord) -> Option<f32>,
) -> Vec<Point> {
    records
        .iter()
        .filter(|r| r.at >= since)
        .filter_map(|r| {
            let value = pick(r.speed()?)?;
            Some(Point {
                at: r.at,
                tz: r.tz,
                value,
            })
        })
        .collect()
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SpeedSummary {
    pub tests: usize,
    pub down_avg: Option<f32>,
    pub down_median: Option<f32>,
    pub up_avg: Option<f32>,
    pub up_median: Option<f32>,
    /// Share of tests, 0 to 1, that reached the plan (at its "meets at"
    /// level) in every direction the plan sets.
    pub plan_share: Option<f32>,
    /// Average download as a share of the plan's.
    pub plan_ratio: Option<f32>,
}

pub fn speed_summary(records: &[Record], since: u64, plan: &Plan) -> SpeedSummary {
    let tests: Vec<&SpeedRecord> = records
        .iter()
        .filter(|r| r.at >= since)
        .filter_map(Record::speed)
        .filter(|s| s.down_mbps.is_some())
        .collect();
    let downs: Vec<f32> = tests.iter().filter_map(|s| s.down_mbps).collect();
    let ups: Vec<f32> = tests.iter().filter_map(|s| s.up_mbps).collect();
    let level = plan.meets_at_pct.clamp(1.0, 100.0) / 100.0;
    let plan_share = (plan.down_mbps > 0.0 && !tests.is_empty()).then(|| {
        let met = tests
            .iter()
            .filter(|s| {
                let down_ok = s.down_mbps.unwrap_or(0.0) >= plan.down_mbps * level;
                let up_ok =
                    plan.up_mbps <= 0.0 || s.up_mbps.is_none_or(|u| u >= plan.up_mbps * level);
                down_ok && up_ok
            })
            .count();
        met as f32 / tests.len() as f32
    });
    let down_avg = mean_f32(&downs);
    SpeedSummary {
        tests: tests.len(),
        down_avg,
        down_median: median_f32(&downs),
        up_avg: mean_f32(&ups),
        up_median: median_f32(&ups),
        plan_share,
        plan_ratio: down_avg
            .filter(|_| plan.down_mbps > 0.0)
            .map(|d| d / plan.down_mbps),
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct LatencySummary {
    pub runs: usize,
    pub internet_ms: Option<f32>,
    pub internet_p95_ms: Option<f32>,
    pub jitter_ms: Option<f32>,
    /// Average loss to internet targets, 0 to 1.
    pub loss: Option<f32>,
    pub gateway_ms: Option<f32>,
    pub gateway_loss: Option<f32>,
    pub provider_ms: Option<f32>,
    /// Runs where this PC's DNS server did not answer.
    pub dns_failures: usize,
}

pub fn latency_summary(records: &[Record], since: u64) -> LatencySummary {
    let runs: Vec<&LatencyRecord> = records
        .iter()
        .filter(|r| r.at >= since)
        .filter_map(Record::latency)
        .collect();
    let collect = |f: &dyn Fn(&LatencyRecord) -> Option<f32>| -> Vec<f32> {
        runs.iter().filter_map(|r| f(r)).collect()
    };
    let internet = collect(&internet_latency);
    let p95 = {
        let mut sorted: Vec<f64> = internet.iter().map(|&v| f64::from(v)).collect();
        sorted.sort_by(f64::total_cmp);
        super::stats::percentile(&sorted, 95.0).map(|v| v as f32)
    };
    LatencySummary {
        runs: runs.len(),
        internet_ms: median_f32(&internet),
        internet_p95_ms: p95,
        jitter_ms: median_f32(&collect(&internet_jitter)),
        loss: mean_f32(&collect(&internet_loss)),
        gateway_ms: median_f32(&collect(&gateway_latency)),
        gateway_loss: mean_f32(&collect(&|r| role_loss(r, Role::Gateway))),
        provider_ms: median_f32(&collect(&|r| role_latency(r, Role::Provider))),
        dns_failures: runs.iter().filter(|r| r.dns_ok == Some(false)).count(),
    }
}

/// One weekday-and-hour cell of a heatmap.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Cell {
    pub samples: u32,
    /// Distinct days the samples came from.
    pub days: u32,
    /// Average, when there are enough samples to show.
    pub value: Option<f32>,
}

/// A value by weekday (Monday first) and local hour.
#[derive(Debug, Clone, PartialEq)]
pub struct Heatmap {
    pub cells: Vec<Cell>,
    pub min_samples: u32,
}

impl Heatmap {
    pub fn cell(&self, weekday: usize, hour: usize) -> Cell {
        self.cells
            .get(weekday * 24 + hour)
            .copied()
            .unwrap_or_default()
    }

    /// Lowest and highest shown value.
    pub fn range(&self) -> Option<(f32, f32)> {
        let shown = self.cells.iter().filter_map(|c| c.value);
        let (lo, hi) = shown.fold((f32::MAX, f32::MIN), |(lo, hi), v| (lo.min(v), hi.max(v)));
        (lo <= hi).then_some((lo, hi))
    }

    pub fn filled(&self) -> usize {
        self.cells.iter().filter(|c| c.value.is_some()).count()
    }
}

/// Average `points` into weekday-by-hour cells; cells with fewer than
/// `min_samples` stay empty.
pub fn heatmap(points: &[Point], min_samples: u32) -> Heatmap {
    let mut sums = vec![(0.0f64, 0u32, HashSet::new()); 7 * 24];
    for p in points {
        let local = time::local(p.at, p.tz);
        let i = usize::from(local.weekday) * 24 + usize::from(local.hour);
        let slot = &mut sums[i];
        slot.0 += f64::from(p.value);
        slot.1 += 1;
        slot.2.insert(local.day_number);
    }
    let cells = sums
        .into_iter()
        .map(|(sum, n, days)| Cell {
            samples: n,
            days: days.len() as u32,
            value: (n >= min_samples.max(1)).then(|| (sum / f64::from(n)) as f32),
        })
        .collect();
    Heatmap {
        cells,
        min_samples: min_samples.max(1),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DayGroup {
    Weekdays,
    Weekends,
    EveryDay,
}

/// A stretch of hours when the connection is regularly worse.
#[derive(Debug, Clone, PartialEq)]
pub struct Dip {
    pub group: DayGroup,
    pub from_hour: u8,
    /// Hour the stretch ends (exclusive), 1 to 24.
    pub to_hour: u8,
    /// How much worse than usual, as a share: 0.4 is 40% slower (or 40%
    /// more delay).
    pub change: f32,
    pub baseline: f32,
    pub level: f32,
    pub samples: u32,
}

impl Dip {
    /// "weekday evenings 8–11 pm".
    pub fn when(&self) -> String {
        let part = match self.from_hour {
            5..=11 => "mornings",
            12..=16 => "afternoons",
            17..=21 => "evenings",
            _ => "nights",
        };
        let days = match self.group {
            DayGroup::Weekdays => format!("weekday {part}"),
            DayGroup::Weekends => format!("weekend {part}"),
            DayGroup::EveryDay => part.to_owned(),
        };
        format!("{days} {}", hours_label(self.from_hour, self.to_hour))
    }
}

/// Find hours of the week when values are regularly worse than usual.
///
/// The usual level is the median of all points. For weekdays and
/// weekends separately, an hour counts as a dip when it has at least
/// `min_samples` points from at least `min_days` different days and its
/// median is worse than usual by `threshold` or more. Neighbouring dip
/// hours join into one stretch (across midnight too). Stretches found on
/// both weekdays and weekends at the same hours are reported once, as
/// every day.
pub fn find_dips(
    points: &[Point],
    higher_is_better: bool,
    threshold: f32,
    min_samples: u32,
    min_days: u32,
) -> Vec<Dip> {
    let Some(baseline) = median_f32(&values(points)) else {
        return Vec::new();
    };
    if baseline <= 0.0 {
        return Vec::new();
    }
    let worse_by = |v: f32| {
        if higher_is_better {
            (baseline - v) / baseline
        } else {
            (v - baseline) / baseline
        }
    };
    let mut found = Vec::new();
    for group in [DayGroup::Weekdays, DayGroup::Weekends] {
        let mut by_hour: Vec<(Vec<f32>, HashSet<i64>)> = vec![(Vec::new(), HashSet::new()); 24];
        for p in points {
            let local = time::local(p.at, p.tz);
            if local.is_weekend() != (group == DayGroup::Weekends) {
                continue;
            }
            let slot = &mut by_hour[usize::from(local.hour)];
            slot.0.push(p.value);
            slot.1.insert(local.day_number);
        }
        let bad: Vec<bool> = by_hour
            .iter()
            .map(|(vals, days)| {
                vals.len() as u32 >= min_samples
                    && days.len() as u32 >= min_days
                    && median_f32(vals).is_some_and(|m| worse_by(m) >= threshold)
            })
            .collect();
        if bad.iter().all(|&b| b) {
            // Worse all day is not a dip; it is the usual level for this
            // group, which the summary reports elsewhere.
            continue;
        }
        // Start scanning just after a good hour so stretches across
        // midnight stay whole.
        let Some(start) = bad.iter().position(|&b| !b) else {
            continue;
        };
        let mut h = 0;
        while h < 24 {
            let hour = (start + h) % 24;
            if !bad[hour] {
                h += 1;
                continue;
            }
            let mut len = 0;
            let mut vals = Vec::new();
            while len < 24 && bad[(hour + len) % 24] {
                vals.extend_from_slice(&by_hour[(hour + len) % 24].0);
                len += 1;
            }
            let level = median_f32(&vals).unwrap_or(baseline);
            found.push(Dip {
                group,
                from_hour: hour as u8,
                to_hour: ((hour + len - 1) % 24 + 1) as u8,
                change: worse_by(level),
                baseline,
                level,
                samples: vals.len() as u32,
            });
            h += len;
        }
    }
    // Merge identical stretches on weekdays and weekends.
    let mut merged: Vec<Dip> = Vec::new();
    for dip in found {
        if let Some(same) = merged.iter_mut().find(|d| {
            d.group != dip.group && d.from_hour == dip.from_hour && d.to_hour == dip.to_hour
        }) {
            same.group = DayGroup::EveryDay;
            same.change = (same.change + dip.change) / 2.0;
            same.samples += dip.samples;
        } else {
            merged.push(dip);
        }
    }
    merged.sort_by(|a, b| b.change.total_cmp(&a.change));
    merged
}

/// How one ping run went, for outage detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Ok,
    /// No internet target answered and neither did the router (or there
    /// is no router): the problem is in this PC or the home network.
    LocalDown,
    /// The router answered but no internet target did: the problem is on
    /// the provider's side (or the modem).
    InternetDown,
    /// Internet targets answered but the DNS server did not.
    DnsDown,
    /// Not enough targets to tell.
    Unknown,
}

pub fn health(r: &LatencyRecord) -> Health {
    let internet: Vec<_> = r
        .targets
        .iter()
        .filter(|t| t.role == Role::Internet && t.latency.sent > 0)
        .collect();
    if internet.is_empty() {
        return Health::Unknown;
    }
    let internet_ok = internet.iter().any(|t| t.latency.ok());
    if internet_ok {
        return if r.dns_ok == Some(false) {
            Health::DnsDown
        } else {
            Health::Ok
        };
    }
    let gateways: Vec<_> = r
        .targets
        .iter()
        .filter(|t| t.role == Role::Gateway)
        .collect();
    // With the gateway not watched we cannot tell whose side it is on, so
    // it counts as an internet outage. A gateway that is watched but did
    // not answer, or could not be found at all (no network), is local.
    if gateways.is_empty() || gateways.iter().any(|t| t.latency.ok()) {
        Health::InternetDown
    } else {
        Health::LocalDown
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutageKind {
    /// This PC or the home network (router, Wi-Fi) was down.
    Local,
    /// The connection beyond the router was down: the provider's side.
    Provider,
    /// Only name lookups failed.
    Dns,
}

impl OutageKind {
    pub fn label(self) -> &'static str {
        match self {
            OutageKind::Local => "Home network",
            OutageKind::Provider => "Provider",
            OutageKind::Dns => "DNS only",
        }
    }

    pub fn explain(self) -> &'static str {
        match self {
            OutageKind::Local => {
                "Your router did not answer either (or this PC had no network): the problem was \
                 in this PC, the cable or Wi-Fi, or the router."
            }
            OutageKind::Provider => {
                "Your router answered but nothing past it did: the problem was on the internet \
                 provider's side, or the modem."
            }
            OutageKind::Dns => {
                "The connection worked but this PC's DNS server did not answer, so names could \
                 not be looked up and most things looked offline."
            }
        }
    }
}

/// A stretch of failed ping runs.
#[derive(Debug, Clone, PartialEq)]
pub struct Outage {
    /// First failed run.
    pub start: u64,
    /// First good run after it; `None` while it lasts.
    pub end: Option<u64>,
    pub last_failed: u64,
    pub kind: OutageKind,
    pub runs: u32,
    pub tz: i32,
}

impl Outage {
    /// Seconds it lasted, or has lasted so far.
    pub fn duration(&self, now: u64) -> u64 {
        self.end.unwrap_or(now).saturating_sub(self.start)
    }
}

/// Outages from ping runs in time order: `min_failures` or more failed
/// runs in a row. A gap longer than `max_gap` seconds between runs (the
/// app was closed) ends a stretch at its last failed run.
pub fn outages(records: &[Record], min_failures: u32, max_gap: u64) -> Vec<Outage> {
    struct Open {
        start: u64,
        last: u64,
        tz: i32,
        kinds: Vec<OutageKind>,
    }
    let mut out = Vec::new();
    let mut open: Option<Open> = None;
    let mut previous_at: Option<u64> = None;
    let close = |o: Open, end: Option<u64>, out: &mut Vec<Outage>| {
        if o.kinds.len() as u32 >= min_failures.max(1) {
            // The most common kind; a local failure wins ties since it
            // explains the others.
            let mut counts: HashMap<OutageKind, usize> = HashMap::new();
            for k in &o.kinds {
                *counts.entry(*k).or_default() += 1;
            }
            let kind = [OutageKind::Local, OutageKind::Provider, OutageKind::Dns]
                .into_iter()
                .max_by_key(|k| (counts.get(k).copied().unwrap_or(0), *k == OutageKind::Local))
                .unwrap_or(OutageKind::Provider);
            out.push(Outage {
                start: o.start,
                end,
                last_failed: o.last,
                kind,
                runs: o.kinds.len() as u32,
                tz: o.tz,
            });
        }
    };
    for r in records {
        let Some(latency) = r.latency() else { continue };
        let kind = match health(latency) {
            Health::Ok => None,
            Health::LocalDown => Some(OutageKind::Local),
            Health::InternetDown => Some(OutageKind::Provider),
            Health::DnsDown => Some(OutageKind::Dns),
            Health::Unknown => continue,
        };
        let gap = previous_at.is_some_and(|p| r.at.saturating_sub(p) > max_gap);
        previous_at = Some(r.at);
        if gap && let Some(o) = open.take() {
            let last = o.last;
            close(o, Some(last), &mut out);
        }
        match (kind, open.as_mut()) {
            (Some(kind), Some(o)) => {
                o.kinds.push(kind);
                o.last = r.at;
            }
            (Some(kind), None) => {
                open = Some(Open {
                    start: r.at,
                    last: r.at,
                    tz: r.tz,
                    kinds: vec![kind],
                });
            }
            (None, Some(_)) => {
                if let Some(o) = open.take() {
                    close(o, Some(r.at), &mut out);
                }
            }
            (None, None) => {}
        }
    }
    if let Some(o) = open {
        close(o, None, &mut out);
    }
    out
}

/// A DNS server's results over a period.
#[derive(Debug, Clone, PartialEq)]
pub struct RankedResolver {
    pub name: String,
    pub address: String,
    pub system: bool,
    pub cached_ms: Option<f32>,
    pub uncached_ms: Option<f32>,
    /// Share of queries answered, 0 to 1.
    pub reliability: f32,
    pub hijack: bool,
    /// Never reachable in the period.
    pub unreachable: bool,
    pub runs: u32,
    /// Lower is better; combines speed and reliability.
    pub score: f32,
}

/// Lower is better: mostly the uncached time (what you wait for on a
/// site you have not visited lately), partly the cached time, with
/// failures weighing heavily.
pub fn resolver_score(cached: Option<f32>, uncached: Option<f32>, reliability: f32) -> f32 {
    let base = match (cached, uncached) {
        (Some(c), Some(u)) => 0.3 * c + 0.7 * u,
        (Some(c), None) => c * 2.0,
        (None, Some(u)) => u,
        (None, None) => return f32::INFINITY,
    };
    base * (1.0 + 4.0 * (1.0 - reliability.clamp(0.0, 1.0)))
}

/// Rank every DNS server tested since `since`, best first. Servers seen
/// in several runs are judged on the median of their runs.
pub fn rank_resolvers(records: &[Record], since: u64) -> Vec<RankedResolver> {
    #[derive(Default)]
    struct Acc {
        name: String,
        system: bool,
        cached: Vec<f32>,
        uncached: Vec<f32>,
        sent: u32,
        answered: u32,
        hijack: bool,
        reachable: bool,
        runs: u32,
    }
    let mut by_address: Vec<(String, Acc)> = Vec::new();
    for r in records.iter().filter(|r| r.at >= since) {
        let Some(dns) = r.dns() else { continue };
        for res in &dns.resolvers {
            let index = match by_address.iter().position(|(a, _)| *a == res.address) {
                Some(i) => i,
                None => {
                    by_address.push((res.address.clone(), Acc::default()));
                    by_address.len() - 1
                }
            };
            let acc = &mut by_address[index].1;
            acc.name = res.name.clone();
            acc.system |= res.system;
            acc.runs += 1;
            if res.unreachable {
                continue;
            }
            acc.reachable = true;
            acc.hijack |= res.hijack;
            acc.sent += u32::from(res.sent);
            acc.answered += u32::from(res.answered);
            if let Some(c) = res.cached.typical() {
                acc.cached.push(c);
            }
            if let Some(u) = res.uncached.typical() {
                acc.uncached.push(u);
            }
        }
    }
    let mut ranked: Vec<RankedResolver> = by_address
        .into_iter()
        .map(|(address, acc)| {
            let cached_ms = median_f32(&acc.cached);
            let uncached_ms = median_f32(&acc.uncached);
            let reliability = if acc.sent == 0 {
                0.0
            } else {
                acc.answered as f32 / acc.sent as f32
            };
            RankedResolver {
                name: acc.name,
                address,
                system: acc.system,
                cached_ms,
                uncached_ms,
                reliability,
                hijack: acc.hijack,
                unreachable: !acc.reachable,
                runs: acc.runs,
                score: if acc.reachable {
                    resolver_score(cached_ms, uncached_ms, reliability)
                } else {
                    f32::INFINITY
                },
            }
        })
        .collect();
    ranked.sort_by(|a, b| {
        a.hijack
            .cmp(&b.hijack)
            .then(a.score.total_cmp(&b.score))
            .then(a.name.cmp(&b.name))
    });
    ranked
}

/// The recommendation drawn from a ranking.
#[derive(Debug, Clone, PartialEq)]
pub struct DnsAdvice {
    pub best: RankedResolver,
    /// The best of the servers this PC uses now, if they were tested.
    pub current: Option<RankedResolver>,
    pub worth_switching: bool,
    pub text: String,
}

pub fn dns_advice(ranking: &[RankedResolver]) -> Option<DnsAdvice> {
    let usable = |r: &&RankedResolver| !r.hijack && !r.unreachable && r.score.is_finite();
    let best = ranking.iter().find(usable)?.clone();
    let current = ranking
        .iter()
        .filter(|r| r.system && !r.unreachable)
        .min_by(|a, b| a.score.total_cmp(&b.score))
        .cloned();
    let ms = |r: &RankedResolver| r.uncached_ms.or(r.cached_ms).unwrap_or(0.0);
    let (worth_switching, text) = match &current {
        None => (
            false,
            format!(
                "{} ({}) answered fastest: {:.0} ms for names it had to look up, {:.0} ms from \
                 its cache, {:.0}% answered. This PC's own DNS server was not part of the test.",
                best.name,
                best.address,
                best.uncached_ms.unwrap_or(0.0),
                best.cached_ms.unwrap_or(0.0),
                best.reliability * 100.0
            ),
        ),
        Some(cur) if cur.address == best.address => (
            false,
            format!(
                "Your current DNS server ({}) is the fastest tested. Nothing to change.",
                cur.address
            ),
        ),
        Some(cur) => {
            let gain = ms(cur) - ms(&best);
            let worth = cur.hijack
                || cur.reliability < 0.95 && best.reliability >= 0.99
                || (gain >= 10.0 && cur.score > best.score * 1.25);
            let mut text = format!(
                "{} ({}) looks up new names in {:.0} ms; your current server ({}) takes {:.0} ms",
                best.name,
                best.address,
                ms(&best),
                cur.address,
                ms(cur)
            );
            if cur.reliability < 0.99 {
                text.push_str(&format!(
                    " and answered only {:.0}% of queries",
                    cur.reliability * 100.0
                ));
            }
            text.push('.');
            if cur.hijack {
                text.push_str(
                    " Your current server also answers names that do not exist, usually to show \
                     advertising instead of an error. That is a good reason to switch.",
                );
            } else if worth {
                text.push_str(" Switching would make new sites start loading a little sooner.");
            } else {
                text.push_str(" The difference is too small to notice; no need to change.");
            }
            (worth, text)
        }
    };
    Some(DnsAdvice {
        best,
        current,
        worth_switching,
        text,
    })
}

/// Averages for one hour.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Bucket {
    pub start: u64,
    pub internet_ms: Option<f32>,
    pub gateway_ms: Option<f32>,
    /// 0 to 1.
    pub loss: Option<f32>,
    pub jitter_ms: Option<f32>,
}

/// Ping results averaged per `width` seconds, from `start` to `end`.
pub fn buckets(records: &[Record], start: u64, end: u64, width: u64) -> Vec<Bucket> {
    let width = width.max(60);
    let n = (end.saturating_sub(start) / width + 1).min(5000) as usize;
    let mut acc: Vec<[Vec<f32>; 4]> = vec![Default::default(); n];
    for r in records.iter().filter(|r| r.at >= start && r.at <= end) {
        let Some(l) = r.latency() else { continue };
        let i = ((r.at - start) / width) as usize;
        let Some(slot) = acc.get_mut(i) else { continue };
        if let Some(v) = internet_latency(l) {
            slot[0].push(v);
        }
        if let Some(v) = gateway_latency(l) {
            slot[1].push(v);
        }
        if let Some(v) = internet_loss(l) {
            slot[2].push(v);
        }
        if let Some(v) = internet_jitter(l) {
            slot[3].push(v);
        }
    }
    acc.into_iter()
        .enumerate()
        .map(|(i, [inet, gw, loss, jit])| Bucket {
            start: start + i as u64 * width,
            internet_ms: median_f32(&inet),
            gateway_ms: median_f32(&gw),
            loss: mean_f32(&loss),
            jitter_ms: median_f32(&jit),
        })
        .collect()
}

/// One speed test, for charts.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpeedPoint {
    pub at: u64,
    pub tz: i32,
    pub down: Option<f32>,
    pub up: Option<f32>,
    pub bloat_ms: Option<f32>,
    pub grade: Option<Grade>,
}

pub fn speed_history(records: &[Record], since: u64) -> Vec<SpeedPoint> {
    records
        .iter()
        .filter(|r| r.at >= since)
        .filter_map(|r| {
            let s = r.speed()?;
            let bloat = s.bloat_ms();
            Some(SpeedPoint {
                at: r.at,
                tz: r.tz,
                down: s.down_mbps,
                up: s.up_mbps,
                bloat_ms: bloat,
                grade: bloat.map(Grade::from_bloat),
            })
        })
        .collect()
}

/// A DNS server's score in each benchmark, for a chart.
#[derive(Debug, Clone, PartialEq)]
pub struct DnsSeries {
    pub name: String,
    pub address: String,
    pub system: bool,
    /// `(time, milliseconds for uncached names)`.
    pub points: Vec<(u64, f32)>,
}

/// Uncached lookup time over time for the `top` best servers and this
/// PC's own.
pub fn dns_history(
    records: &[Record],
    since: u64,
    ranking: &[RankedResolver],
    top: usize,
) -> Vec<DnsSeries> {
    let chosen: Vec<&RankedResolver> = ranking
        .iter()
        .filter(|r| !r.unreachable)
        .take(top)
        .chain(ranking.iter().filter(|r| r.system && !r.unreachable))
        .collect();
    let mut out: Vec<DnsSeries> = Vec::new();
    for r in chosen {
        if out.iter().any(|s| s.address == r.address) {
            continue;
        }
        let points = records
            .iter()
            .filter(|rec| rec.at >= since)
            .filter_map(|rec| {
                let res = rec
                    .dns()?
                    .resolvers
                    .iter()
                    .find(|x| x.address == r.address)?;
                Some((rec.at, res.uncached.typical()?))
            })
            .collect();
        out.push(DnsSeries {
            name: r.name.clone(),
            address: r.address.clone(),
            system: r.system,
            points,
        });
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Good,
    Neutral,
    Warning,
    Bad,
}

/// One sentence of the summary.
#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    pub tone: Tone,
    pub text: String,
}

fn line(tone: Tone, text: impl Into<String>) -> Line {
    Line {
        tone,
        text: text.into(),
    }
}

/// Everything the Internet page shows, worked out in the background.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub generated_at: u64,
    pub summary: Vec<Line>,
    pub speed_7d: SpeedSummary,
    pub speed_30d: SpeedSummary,
    pub latency_24h: LatencySummary,
    pub latency_7d: LatencySummary,
    pub latency_prior: LatencySummary,
    pub speed_heatmap: Heatmap,
    pub latency_heatmap: Heatmap,
    pub speed_dips: Vec<Dip>,
    pub latency_dips: Vec<Dip>,
    /// Newest first, last 30 days.
    pub outages: Vec<Outage>,
    pub dns_ranking: Vec<RankedResolver>,
    pub dns_advice: Option<DnsAdvice>,
    pub dns_history: Vec<DnsSeries>,
    /// Hourly, last 7 days.
    pub hourly: Vec<Bucket>,
    pub speeds: Vec<SpeedPoint>,
    /// Latest result of each kind: ping, route, DNS, speed.
    pub latest: [Option<Record>; 4],
    /// Newest first, at most a few hundred.
    pub recent: Vec<Record>,
    pub total_records: usize,
    /// Dashboard numbers per period, indexed by
    /// [`super::dashboard::Range::index`].
    pub dashboards: Vec<super::dashboard::Dashboard>,
}

impl Default for Report {
    fn default() -> Self {
        build_report(&[], 0, &Config::default())
    }
}

/// Work out the whole report from the stored results.
pub fn build_report(records: &[Record], now: u64, config: &Config) -> Report {
    let week = now.saturating_sub(7 * DAY);
    let month = now.saturating_sub(30 * DAY);
    let speed_7d = speed_summary(records, week, &config.plan);
    let speed_30d = speed_summary(records, month, &config.plan);
    let latency_24h = latency_summary(records, now.saturating_sub(DAY));
    let latency_7d = latency_summary(records, week);
    let prior: Vec<Record> = records
        .iter()
        .filter(|r| r.at >= now.saturating_sub(28 * DAY) && r.at < week)
        .cloned()
        .collect();
    let latency_prior = latency_summary(&prior, 0);

    // Heatmaps and dips over 8 weeks: enough to repeat each weekday.
    let span = now.saturating_sub(56 * DAY);
    let downs = speed_points(records, span, |s| s.down_mbps);
    let pings = latency_points(records, span, internet_latency);
    let speed_heatmap = heatmap(&downs, 1);
    let latency_heatmap = heatmap(&pings, 3);
    let speed_dips = find_dips(&downs, true, 0.2, 3, 2);
    let latency_dips = find_dips(&pings, false, 0.3, 6, 2);

    let max_gap = (u64::from(config.latency.interval_minutes.clamp(1, 60)) * 60 * 3).max(1800);
    let mut outage_list: Vec<Outage> = outages(records, config.outage_after, max_gap)
        .into_iter()
        .filter(|o| o.end.is_none_or(|e| e >= month))
        .collect();
    outage_list.reverse();

    let dns_ranking = rank_resolvers(records, month);
    let advice = dns_advice(&dns_ranking);
    let dns_series = dns_history(records, month, &dns_ranking, 4);

    let hour_start = now.saturating_sub(7 * DAY) / 3600 * 3600;
    let hourly = buckets(records, hour_start, now, 3600);
    let speeds = speed_history(records, now.saturating_sub(90 * DAY));

    let mut latest: [Option<Record>; 4] = Default::default();
    for r in records.iter().rev() {
        let slot = match r.test {
            super::history::Test::Latency(_) => 0,
            super::history::Test::Path(_) => 1,
            super::history::Test::Dns(_) => 2,
            super::history::Test::Speed(_) => 3,
        };
        if latest[slot].is_none() {
            latest[slot] = Some(r.clone());
        }
        if latest.iter().all(Option::is_some) {
            break;
        }
    }
    let recent = records.iter().rev().take(400).cloned().collect();

    let mut report = Report {
        generated_at: now,
        summary: Vec::new(),
        speed_7d,
        speed_30d,
        latency_24h,
        latency_7d,
        latency_prior,
        speed_heatmap,
        latency_heatmap,
        speed_dips,
        latency_dips,
        outages: outage_list,
        dns_ranking,
        dns_advice: advice,
        dns_history: dns_series,
        hourly,
        speeds,
        latest,
        recent,
        total_records: records.len(),
        dashboards: super::dashboard::build_all(records, now),
    };
    report.summary = summarize(&report, now, config);
    report
}

/// The plain-language summary.
pub fn summarize(report: &Report, now: u64, config: &Config) -> Vec<Line> {
    let mut lines = Vec::new();
    let week = now.saturating_sub(7 * DAY);

    if let Some(o) = report.outages.first().filter(|o| o.end.is_none()) {
        lines.push(line(
            Tone::Bad,
            format!(
                "The connection has been down for {} ({}). {}",
                duration_text(o.duration(now)),
                o.kind.label().to_lowercase(),
                o.kind.explain()
            ),
        ));
    }

    // Speed.
    let s = if report.speed_30d.tests > 0 {
        &report.speed_30d
    } else {
        &report.speed_7d
    };
    if let Some(down) = s.down_avg {
        let mut text = match s.up_avg {
            Some(up) => format!("Averages {down:.0} / {up:.0} Mbps"),
            None => format!("Averages {down:.0} Mbps download"),
        };
        text.push_str(&format!(
            " over {} speed test{}",
            s.tests,
            if s.tests == 1 { "" } else { "s" }
        ));
        let mut tone = Tone::Neutral;
        if let Some(ratio) = s.plan_ratio {
            text.push_str(&format!(", {:.0}% of your plan", ratio * 100.0));
            tone = if ratio >= 0.8 {
                Tone::Good
            } else if ratio >= 0.5 {
                Tone::Warning
            } else {
                Tone::Bad
            };
            if let Some(share) = s.plan_share {
                text.push_str(&format!(
                    "; {:.0}% of tests reached {:.0}% of it",
                    share * 100.0,
                    config.plan.meets_at_pct
                ));
            }
        }
        text.push('.');
        lines.push(line(tone, text));
    }
    if let Some(dip) = report.speed_dips.first() {
        lines.push(line(
            Tone::Warning,
            format!(
                "Slows about {:.0}% on {}: likely congestion at your provider at busy times.",
                dip.change * 100.0,
                dip.when()
            ),
        ));
    }
    if let Some(dip) = report.latency_dips.first() {
        lines.push(line(
            Tone::Warning,
            format!(
                "Delay rises about {:.0}% on {} ({:.0} ms instead of {:.0} ms).",
                dip.change * 100.0,
                dip.when(),
                dip.level,
                dip.baseline
            ),
        ));
    }

    // Outages this week.
    let this_week: Vec<&Outage> = report
        .outages
        .iter()
        .filter(|o| o.start >= week && o.end.is_some())
        .collect();
    if !this_week.is_empty() {
        let n = this_week.len();
        let short = this_week.iter().all(|o| o.duration(now) < 30 * 60);
        let provider = this_week
            .iter()
            .filter(|o| o.kind == OutageKind::Provider)
            .count();
        let local = this_week
            .iter()
            .filter(|o| o.kind == OutageKind::Local)
            .count();
        let side = if provider == n {
            ", on the provider's side".to_owned()
        } else if local == n {
            ", in your home network".to_owned()
        } else if this_week.iter().all(|o| o.kind == OutageKind::Dns) {
            ", DNS only".to_owned()
        } else {
            let dns = n - provider - local;
            let parts: Vec<String> = [
                (provider, "on the provider's side"),
                (local, "in your home network"),
                (dns, "DNS only"),
            ]
            .iter()
            .filter(|(count, _)| *count > 0)
            .map(|(count, place)| format!("{count} {place}"))
            .collect();
            format!(" ({})", parts.join(", "))
        };
        let size = if short { "short " } else { "" };
        lines.push(line(
            if n >= 3 { Tone::Bad } else { Tone::Warning },
            format!(
                "{} {size}outage{} this week{side}.",
                count_word(n),
                if n == 1 { "" } else { "s" }
            ),
        ));
    } else if report.latency_7d.runs >= 12 && report.outages.first().is_none_or(|o| o.end.is_some())
    {
        lines.push(line(Tone::Good, "No outages this week."));
    }

    // Latency and loss.
    let l = &report.latency_7d;
    if let Some(ms) = l.internet_ms {
        let loss = l.loss.unwrap_or(0.0) * 100.0;
        let mut text = format!(
            "Pings to the internet take {ms:.0} ms with {}% loss",
            trim_pct(loss)
        );
        if let Some(gw) = l.gateway_ms {
            text.push_str(&format!("; your router answers in {gw:.0} ms"));
        }
        text.push('.');
        let tone = if loss >= config.loss_warn_pct || ms >= 100.0 {
            Tone::Warning
        } else {
            Tone::Good
        };
        lines.push(line(tone, text));
        let gw_loss = l.gateway_loss.unwrap_or(0.0) * 100.0;
        if l.gateway_ms.is_some_and(|g| g >= 20.0) || gw_loss >= 2.0 {
            lines.push(line(
                Tone::Warning,
                "Your own router is slow to answer or drops pings: Wi-Fi interference, a weak \
                 signal or an overloaded router is likely. A cable, or moving closer, will tell.",
            ));
        }
    }
    // Trends against the three weeks before.
    let p = &report.latency_prior;
    if let (Some(now_loss), Some(before)) = (l.loss, p.loss)
        && p.runs >= 50
        && l.runs >= 50
        && now_loss * 100.0 >= 1.0
        && now_loss >= before * 2.0
    {
        lines.push(line(
            Tone::Warning,
            format!(
                "Packet loss is up this week: {}% against {}% the three weeks before.",
                trim_pct(now_loss * 100.0),
                trim_pct(before * 100.0)
            ),
        ));
    }
    if let (Some(now_ms), Some(before)) = (l.internet_ms, p.internet_ms)
        && p.runs >= 50
        && l.runs >= 50
        && now_ms - before >= 10.0
        && now_ms >= before * 1.3
    {
        lines.push(line(
            Tone::Warning,
            format!("Delay is up this week: {now_ms:.0} ms against {before:.0} ms before."),
        ));
    }

    // Bufferbloat from the latest test with pings.
    if let Some(p) = report.speeds.iter().rev().find(|p| p.grade.is_some())
        && let (Some(grade), Some(bloat)) = (p.grade, p.bloat_ms)
    {
        let tone = match grade {
            Grade::APlus | Grade::A => Tone::Good,
            Grade::B => Tone::Neutral,
            Grade::C => Tone::Warning,
            Grade::D | Grade::F => Tone::Bad,
        };
        lines.push(line(
            tone,
            format!(
                "Under load, delay grows by {bloat:.0} ms (bufferbloat grade {}). {}",
                grade.label(),
                grade.explain()
            ),
        ));
    }

    // DNS.
    if let Some(advice) = &report.dns_advice {
        let best = &advice.best;
        let best_ms = best.uncached_ms.or(best.cached_ms).unwrap_or(0.0);
        match &advice.current {
            Some(cur) if cur.address != best.address => {
                let cur_ms = cur.uncached_ms.or(cur.cached_ms).unwrap_or(0.0);
                lines.push(line(
                    if advice.worth_switching {
                        Tone::Warning
                    } else {
                        Tone::Neutral
                    },
                    format!(
                        "Fastest DNS: {} ({best_ms:.0} ms vs your current {cur_ms:.0} ms).{}",
                        best.name,
                        if advice.worth_switching {
                            " Worth switching; see DNS."
                        } else {
                            ""
                        }
                    ),
                ));
                if cur.hijack {
                    lines.push(line(
                        Tone::Warning,
                        "Your DNS server answers made-up names with an address instead of an \
                         error (NXDOMAIN hijacking).",
                    ));
                }
            }
            Some(_) => lines.push(line(Tone::Good, "Your DNS server is the fastest tested.")),
            None => lines.push(line(
                Tone::Neutral,
                format!("Fastest DNS: {} ({best_ms:.0} ms).", best.name),
            )),
        }
    }
    if l.dns_failures > 0 && l.runs > 0 {
        lines.push(line(
            Tone::Warning,
            format!(
                "Your DNS server failed to answer in {} of {} checks this week.",
                l.dns_failures, l.runs
            ),
        ));
    }
    if lines.is_empty() {
        lines.push(line(
            Tone::Neutral,
            "No results yet. Run a test, or turn on scheduled tests in Settings, and the \
             findings appear here.",
        ));
    }
    lines
}

fn count_word(n: usize) -> String {
    match n {
        1 => "One".into(),
        2 => "Two".into(),
        3 => "Three".into(),
        n => n.to_string(),
    }
}

/// A percentage with one decimal below 10, none above.
fn trim_pct(pct: f32) -> String {
    if pct < 10.0 {
        let s = format!("{pct:.1}");
        s.strip_suffix(".0").map(str::to_owned).unwrap_or(s)
    } else {
        format!("{pct:.0}")
    }
}

/// "3 min", "2 h 5 min", "1 d 4 h".
pub fn duration_text(seconds: u64) -> String {
    match seconds {
        0..=59 => format!("{seconds} s"),
        60..=3599 => format!("{} min", seconds / 60),
        3600..=86_399 => format!("{} h {} min", seconds / 3600, (seconds % 3600) / 60),
        _ => format!("{} d {} h", seconds / 86_400, (seconds % 86_400) / 3600),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quality::history::{DnsRecord, LatencyRecord, ResolverResult, TargetResult, Test};
    use crate::quality::stats::Latency;

    /// Monday 2026-12-14 00:00 UTC.
    const MONDAY: u64 = 1_797_206_400;
    const HOUR: u64 = 3600;

    fn lat(ok: bool, ms: f64) -> Latency {
        if ok {
            Latency::from_samples(4, &[ms; 4])
        } else {
            Latency::from_samples(4, &[])
        }
    }

    fn ping_run(at: u64, gateway: Option<bool>, internet: bool, dns_ok: Option<bool>) -> Record {
        let mut targets = vec![];
        if let Some(g) = gateway {
            targets.push(TargetResult {
                name: "router".into(),
                role: Role::Gateway,
                address: Some("192.168.1.1".into()),
                latency: lat(g, 2.0),
            });
        }
        for (name, ms) in [("a", 15.0), ("b", 20.0)] {
            targets.push(TargetResult {
                name: name.into(),
                role: Role::Internet,
                address: Some("1.1.1.1".into()),
                latency: lat(internet, ms),
            });
        }
        Record {
            at,
            tz: 0,
            manual: false,
            test: Test::Latency(LatencyRecord {
                targets,
                dns_ok,
                dns_ms: None,
                web: Vec::new(),
            }),
        }
    }

    fn speed_run(at: u64, down: f32, up: f32) -> Record {
        Record {
            at,
            tz: 0,
            manual: false,
            test: Test::Speed(SpeedRecord {
                server: "speed.example".into(),
                down_mbps: Some(down),
                up_mbps: Some(up),
                idle: Some(Latency::from_samples(3, &[20.0; 3])),
                loaded_down: Some(Latency::from_samples(3, &[140.0; 3])),
                loaded_up: None,
                bytes: 1,
                streams: 4,
                error: None,
            }),
        }
    }

    #[test]
    fn classifies_run_health() {
        let rec = |r: Record| r.latency().cloned().expect("latency");
        assert_eq!(
            health(&rec(ping_run(0, Some(true), true, None))),
            Health::Ok
        );
        assert_eq!(
            health(&rec(ping_run(0, Some(false), false, None))),
            Health::LocalDown
        );
        assert_eq!(
            health(&rec(ping_run(0, Some(true), false, None))),
            Health::InternetDown
        );
        assert_eq!(
            health(&rec(ping_run(0, Some(true), true, Some(false)))),
            Health::DnsDown
        );
        assert_eq!(
            health(&rec(ping_run(0, None, false, None))),
            Health::InternetDown
        );
        // Gateway not found at all: this PC has no network.
        let mut no_route = rec(ping_run(0, Some(false), false, None));
        no_route.targets[0].address = None;
        no_route.targets[0].latency = Latency::default();
        assert_eq!(health(&no_route), Health::LocalDown);
        assert_eq!(health(&LatencyRecord::default()), Health::Unknown);
    }

    #[test]
    fn finds_and_classifies_outages() {
        let step = 300;
        let mut records = Vec::new();
        let mut t = MONDAY;
        let push = |gateway: bool, internet: bool, records: &mut Vec<Record>, t: &mut u64| {
            records.push(ping_run(*t, Some(gateway), internet, None));
            *t += step;
        };
        for _ in 0..5 {
            push(true, true, &mut records, &mut t);
        }
        // Provider outage: three runs, router fine.
        for _ in 0..3 {
            push(true, false, &mut records, &mut t);
        }
        let provider_end = t;
        push(true, true, &mut records, &mut t);
        // A single blip is not an outage.
        push(true, false, &mut records, &mut t);
        push(true, true, &mut records, &mut t);
        // Local outage, still going.
        let local_start = t;
        for _ in 0..2 {
            push(false, false, &mut records, &mut t);
        }
        let found = outages(&records, 2, 1800);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].kind, OutageKind::Provider);
        assert_eq!(found[0].start, MONDAY + 5 * step);
        assert_eq!(found[0].end, Some(provider_end));
        assert_eq!(found[0].runs, 3);
        assert_eq!(found[1].kind, OutageKind::Local);
        assert_eq!(found[1].start, local_start);
        assert_eq!(found[1].end, None);
        // With a threshold of one, the blip counts too.
        assert_eq!(outages(&records, 1, 1800).len(), 3);
    }

    #[test]
    fn a_gap_closes_an_outage() {
        let records = vec![
            ping_run(MONDAY, Some(true), false, None),
            ping_run(MONDAY + 300, Some(true), false, None),
            // The app was closed for a day.
            ping_run(MONDAY + 86_400, Some(true), true, None),
        ];
        let found = outages(&records, 2, 1800);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].end, Some(MONDAY + 300));
        let dns = vec![
            ping_run(MONDAY, Some(true), true, Some(false)),
            ping_run(MONDAY + 300, Some(true), true, Some(false)),
        ];
        assert_eq!(outages(&dns, 2, 1800)[0].kind, OutageKind::Dns);
    }

    #[test]
    fn heatmap_needs_enough_samples() {
        let points: Vec<Point> = (0..3)
            .map(|i| Point {
                // Mondays at 20:xx UTC, three weeks running.
                at: MONDAY + 20 * HOUR + i * 7 * DAY + 60,
                tz: 0,
                value: 100.0 + i as f32 * 10.0,
            })
            .chain(std::iter::once(Point {
                at: MONDAY + DAY + 9 * HOUR,
                tz: 0,
                value: 50.0,
            }))
            .collect();
        let map = heatmap(&points, 2);
        let monday_8pm = map.cell(0, 20);
        assert_eq!(monday_8pm.samples, 3);
        assert_eq!(monday_8pm.days, 3);
        assert_eq!(monday_8pm.value, Some(110.0));
        // One sample on Tuesday 9 am: counted, not shown.
        assert_eq!(map.cell(1, 9).samples, 1);
        assert_eq!(map.cell(1, 9).value, None);
        assert_eq!(map.filled(), 1);
        assert_eq!(map.range(), Some((110.0, 110.0)));
        // Local time decides the cell: UTC+2 moves it to 22:00.
        let shifted: Vec<Point> = points.iter().map(|p| Point { tz: 120, ..*p }).collect();
        assert_eq!(heatmap(&shifted, 2).cell(0, 22).samples, 3);
    }

    /// Two weeks of hourly speed tests at 200 Mbps, with weekday evenings
    /// 20:00 to 23:00 at 120 Mbps.
    fn congested_week() -> Vec<Point> {
        let mut points = Vec::new();
        for day in 0..14u64 {
            for hour in 0..24u64 {
                let at = MONDAY + day * DAY + hour * HOUR + 600;
                let weekday = day % 7 < 5;
                let slow = weekday && (20..23).contains(&hour);
                points.push(Point {
                    at,
                    tz: 0,
                    value: if slow { 120.0 } else { 200.0 },
                });
            }
        }
        points
    }

    #[test]
    fn finds_evening_dips() {
        let dips = find_dips(&congested_week(), true, 0.2, 3, 2);
        assert_eq!(dips.len(), 1, "{dips:?}");
        let dip = &dips[0];
        assert_eq!(dip.group, DayGroup::Weekdays);
        assert_eq!((dip.from_hour, dip.to_hour), (20, 23));
        assert!((dip.change - 0.4).abs() < 1e-4);
        assert_eq!(dip.when(), "weekday evenings 8–11 pm");
        // Too few days per hour: nothing.
        assert!(find_dips(&congested_week(), true, 0.2, 3, 20).is_empty());
        // Latency the other way round: higher is worse.
        let delays: Vec<Point> = congested_week()
            .into_iter()
            .map(|p| Point {
                value: if p.value < 150.0 { 60.0 } else { 20.0 },
                ..p
            })
            .collect();
        let dips = find_dips(&delays, false, 0.3, 3, 2);
        assert_eq!(dips.len(), 1);
        assert!((dips[0].change - 2.0).abs() < 1e-4);
    }

    #[test]
    fn dips_across_midnight_and_every_day() {
        let mut points = Vec::new();
        for day in 0..14u64 {
            for hour in 0..24u64 {
                let slow = !(2..23).contains(&hour);
                points.push(Point {
                    at: MONDAY + day * DAY + hour * HOUR,
                    tz: 0,
                    value: if slow { 50.0 } else { 100.0 },
                });
            }
        }
        let dips = find_dips(&points, true, 0.2, 3, 2);
        assert_eq!(dips.len(), 1, "{dips:?}");
        assert_eq!(dips[0].group, DayGroup::EveryDay);
        assert_eq!((dips[0].from_hour, dips[0].to_hour), (23, 2));
        assert_eq!(dips[0].when(), "nights 11 pm–2 am");
        // Flat data has no dips.
        let flat: Vec<Point> = points.iter().map(|p| Point { value: 80.0, ..*p }).collect();
        assert!(find_dips(&flat, true, 0.2, 3, 2).is_empty());
        assert!(find_dips(&[], true, 0.2, 3, 2).is_empty());
    }

    #[test]
    fn summarises_speed_against_the_plan() {
        let records = vec![
            speed_run(MONDAY, 200.0, 20.0),
            speed_run(MONDAY + HOUR, 100.0, 20.0),
            speed_run(MONDAY + 2 * HOUR, 240.0, 8.0),
        ];
        let plan = Plan {
            down_mbps: 250.0,
            up_mbps: 20.0,
            meets_at_pct: 80.0,
        };
        let s = speed_summary(&records, 0, &plan);
        assert_eq!(s.tests, 3);
        assert_eq!(s.down_avg, Some(180.0));
        assert_eq!(s.down_median, Some(200.0));
        // Only the first test reaches 200 down and 16 up.
        assert!((s.plan_share.expect("share") - 1.0 / 3.0).abs() < 1e-6);
        assert!((s.plan_ratio.expect("ratio") - 0.72).abs() < 1e-6);
        assert_eq!(
            speed_summary(&records, 0, &Plan::default()).plan_share,
            None
        );
    }

    fn resolver(
        name: &str,
        address: &str,
        system: bool,
        cached: f64,
        uncached: f64,
    ) -> ResolverResult {
        ResolverResult {
            name: name.into(),
            address: address.into(),
            system,
            cached: Latency::from_samples(6, &[cached; 6]),
            uncached: Latency::from_samples(5, &[uncached; 5]),
            sent: 18,
            answered: 18,
            ..Default::default()
        }
    }

    #[test]
    fn ranks_dns_and_recommends() {
        let mut hijacker = resolver("ISP", "10.0.0.53", false, 1.0, 1.0);
        hijacker.hijack = true;
        let mut flaky = resolver("Flaky", "9.9.9.9", false, 5.0, 10.0);
        flaky.answered = 6;
        let unreachable = ResolverResult {
            unreachable: true,
            ..resolver("Six", "2606:4700:4700::1111", false, 0.0, 0.0)
        };
        let records = vec![Record {
            at: MONDAY,
            tz: 0,
            manual: false,
            test: Test::Dns(DnsRecord {
                resolvers: vec![
                    resolver("Router", "192.168.1.1", true, 1.0, 40.0),
                    resolver("Cloudflare", "1.1.1.1", false, 8.0, 12.0),
                    hijacker,
                    flaky,
                    unreachable,
                ],
            }),
        }];
        let ranking = rank_resolvers(&records, 0);
        let order: Vec<&str> = ranking.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(order, ["Cloudflare", "Router", "Flaky", "Six", "ISP"]);
        let advice = dns_advice(&ranking).expect("advice");
        assert_eq!(advice.best.name, "Cloudflare");
        assert_eq!(
            advice.current.as_ref().map(|c| c.name.as_str()),
            Some("Router")
        );
        assert!(advice.worth_switching, "{}", advice.text);
        assert!(advice.text.contains("12 ms"), "{}", advice.text);
        // When the current server is best, nothing to change.
        let only_current = vec![ranking[1].clone()];
        let advice = dns_advice(&only_current).expect("advice");
        assert!(!advice.worth_switching);
        assert!(resolver_score(None, None, 1.0).is_infinite());
    }

    #[test]
    fn writes_a_plain_summary() {
        let mut records = Vec::new();
        // A week of pings every 5 minutes, with one provider outage.
        let start = MONDAY;
        for i in 0..(7 * 288u64) {
            let at = start + i * 300;
            let down = (100..103).contains(&i);
            records.push(ping_run(at, Some(true), !down, Some(true)));
        }
        records.push(speed_run(start + 3600, 212.0, 18.0));
        records.push(speed_run(start + 7200, 212.0, 18.0));
        records.sort_by_key(|r| r.at);
        let mut config = Config::default();
        config.plan.down_mbps = 250.0;
        let now = start + 7 * DAY - 60;
        let report = build_report(&records, now, &config);
        let text: Vec<&str> = report.summary.iter().map(|l| l.text.as_str()).collect();
        let all = text.join("\n");
        assert!(
            all.contains("Averages 212 / 18 Mbps over 2 speed tests, 85% of your plan"),
            "{all}"
        );
        assert!(
            all.contains("One short outage this week, on the provider's side."),
            "{all}"
        );
        assert!(
            all.contains("Pings to the internet take 18 ms with 0.1% loss"),
            "{all}"
        );
        assert!(all.contains("bufferbloat grade C"), "{all}");
        assert_eq!(report.outages.len(), 1);
        assert_eq!(
            report.latest[0].as_ref().map(|r| r.at),
            records
                .iter()
                .rev()
                .find(|r| r.latency().is_some())
                .map(|r| r.at)
        );
        assert!(report.latest[1].is_none());
        assert_eq!(report.hourly.len(), 169);
        // Empty history still says something.
        let empty = build_report(&[], now, &config);
        assert_eq!(empty.summary.len(), 1);
        assert!(empty.summary[0].text.starts_with("No results yet"));
    }

    #[test]
    fn buckets_and_text_helpers() {
        let records = vec![
            ping_run(MONDAY + 10, Some(true), true, None),
            ping_run(MONDAY + 20, Some(true), true, None),
            ping_run(MONDAY + HOUR + 5, Some(true), false, None),
        ];
        let b = buckets(&records, MONDAY, MONDAY + 2 * HOUR, HOUR);
        assert_eq!(b.len(), 3);
        assert_eq!(b[0].internet_ms, Some(17.5));
        assert_eq!(b[0].gateway_ms, Some(2.0));
        assert_eq!(b[1].loss, Some(1.0));
        assert_eq!(b[2].internet_ms, None);
        assert_eq!(trim_pct(0.14), "0.1");
        assert_eq!(trim_pct(2.0), "2");
        assert_eq!(trim_pct(12.4), "12");
        assert_eq!(duration_text(125), "2 min");
    }
}
