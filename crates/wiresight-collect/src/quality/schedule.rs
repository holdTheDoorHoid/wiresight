//! When scheduled tests run. Everything here is a pure function of the
//! time, the settings and what has run before, so it can be tested
//! without waiting.

use serde::{Deserialize, Serialize};

use super::config::{ActiveHours, Config};
use super::time::{self, Local};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TestKind {
    Latency,
    Path,
    Dns,
    Speed,
}

impl TestKind {
    pub const ALL: [TestKind; 4] = [
        TestKind::Latency,
        TestKind::Path,
        TestKind::Dns,
        TestKind::Speed,
    ];

    pub fn label(self) -> &'static str {
        match self {
            TestKind::Latency => "Ping",
            TestKind::Path => "Route",
            TestKind::Dns => "DNS",
            TestKind::Speed => "Speed",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            TestKind::Latency => "Latency, loss and jitter to your router and the internet",
            TestKind::Path => "Every router between you and the internet",
            TestKind::Dns => "How fast and reliable DNS servers are",
            TestKind::Speed => "Download and upload speed, and delay under load",
        }
    }

    pub fn index(self) -> usize {
        self as usize
    }
}

/// Why a due test is being held back.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum SkipReason {
    /// Outside the hours or days tests may run.
    OutsideHours,
    /// This PC is using the network; rates in megabits per second.
    Busy { down_mbps: f32, up_mbps: f32 },
    /// This month's speed-test data allowance would be exceeded.
    Budget { used_mb: u64, budget_mb: u64 },
}

impl SkipReason {
    pub fn describe(&self) -> String {
        match self {
            SkipReason::OutsideHours => "outside the hours set for tests".into(),
            SkipReason::Busy { down_mbps, up_mbps } => format!(
                "this PC is busy on the network ({down_mbps:.1} Mbps down, {up_mbps:.1} Mbps up)"
            ),
            SkipReason::Budget { used_mb, budget_mb } => {
                format!("this month's speed test allowance is used ({used_mb} of {budget_mb} MB)")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Decision {
    /// Scheduled tests of this kind are off.
    Off,
    /// Not due until then.
    NotYet {
        due: u64,
    },
    Run,
    /// Due, but held back; look again at `retry_at`.
    Hold {
        reason: SkipReason,
        retry_at: u64,
    },
}

/// Seconds between scheduled runs of `kind`.
pub fn interval_secs(kind: TestKind, config: &Config) -> u64 {
    match kind {
        TestKind::Latency => u64::from(config.latency.interval_minutes.clamp(1, 60)) * 60,
        TestKind::Path => u64::from(config.path.interval_hours.clamp(1, 168)) * 3600,
        TestKind::Dns => u64::from(config.dns.interval_hours.clamp(1, 168)) * 3600,
        TestKind::Speed => u64::from(config.speed.interval_hours.clamp(1, 168)) * 3600,
    }
}

/// Scheduled tests of `kind` are switched on.
pub fn enabled(kind: TestKind, config: &Config) -> bool {
    config.enabled
        && match kind {
            TestKind::Latency => config.latency.enabled,
            TestKind::Path => config.path.enabled,
            TestKind::Dns => config.dns.enabled,
            TestKind::Speed => config.speed.enabled,
        }
}

/// Random delay for one run, from a random `seed`: up to the configured
/// minutes, and never more than a fifth of the interval.
pub fn jitter_secs(kind: TestKind, config: &Config, seed: u64) -> u64 {
    let max = (u64::from(config.jitter_minutes.min(30)) * 60).min(interval_secs(kind, config) / 5);
    if max == 0 { 0 } else { seed % (max + 1) }
}

/// When `kind` is next due. With no earlier run, a minute from `now`.
pub fn next_due(
    kind: TestKind,
    config: &Config,
    last_run: Option<u64>,
    now: u64,
    seed: u64,
) -> u64 {
    let jitter = jitter_secs(kind, config, seed);
    match last_run {
        Some(last) => {
            let due = last + interval_secs(kind, config) + jitter;
            // A clock set back far would otherwise stall the schedule.
            if last > now + 3600 {
                now + 60 + jitter
            } else {
                due
            }
        }
        None => now + 60 + jitter,
    }
}

/// Inside the hours and days tests may run.
pub fn in_active_hours(active: &ActiveHours, local: &Local) -> bool {
    if !active
        .days
        .get(usize::from(local.weekday))
        .copied()
        .unwrap_or(true)
    {
        return false;
    }
    let from = active.from_hour.min(23);
    let to = active.to_hour.clamp(1, 24);
    let hour = local.hour;
    if from < to {
        hour >= from && hour < to
    } else {
        // Crosses midnight, e.g. 22 to 6.
        hour >= from || hour < to
    }
}

/// When the next active hour starts, at most a day ahead; used to wait
/// out inactive hours without checking constantly.
pub fn next_active(active: &ActiveHours, now: u64, tz_minutes: i32) -> u64 {
    let start_of_hour = now - now % 3600;
    (1..=24 * 7)
        .map(|h| start_of_hour + h * 3600)
        .find(|&t| in_active_hours(active, &time::local(t, tz_minutes)))
        .unwrap_or(now + 3600)
}

/// What this PC's own traffic looks like right now, in bytes per second.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Activity {
    pub down: f64,
    pub up: f64,
}

/// Decide whether `kind` should run now.
#[allow(clippy::too_many_arguments)]
pub fn decide(
    kind: TestKind,
    now: u64,
    tz_minutes: i32,
    config: &Config,
    due: u64,
    activity: Option<Activity>,
    month_bytes: u64,
) -> Decision {
    if !enabled(kind, config) {
        return Decision::Off;
    }
    if now < due {
        return Decision::NotYet { due };
    }
    let local = time::local(now, tz_minutes);
    if !in_active_hours(&config.active, &local) {
        return Decision::Hold {
            reason: SkipReason::OutsideHours,
            retry_at: next_active(&config.active, now, tz_minutes),
        };
    }
    if kind == TestKind::Speed && config.speed.monthly_budget_mb > 0 {
        let budget = u64::from(config.speed.monthly_budget_mb) * 1024 * 1024;
        if month_bytes + config.speed.worst_case_bytes() > budget {
            return Decision::Hold {
                reason: SkipReason::Budget {
                    used_mb: month_bytes / (1024 * 1024),
                    budget_mb: u64::from(config.speed.monthly_budget_mb),
                },
                // Look again in a few hours: the month may have turned or
                // the allowance changed.
                retry_at: now + 6 * 3600,
            };
        }
    }
    if config.skip_when_busy
        && let Some(a) = activity
    {
        let down_mbps = (a.down * 8.0 / 1e6) as f32;
        let up_mbps = (a.up * 8.0 / 1e6) as f32;
        if down_mbps >= config.busy_down_mbps || up_mbps >= config.busy_up_mbps {
            let retry = (interval_secs(kind, config) / 2).clamp(60, 600);
            return Decision::Hold {
                reason: SkipReason::Busy { down_mbps, up_mbps },
                retry_at: now + retry,
            };
        }
    }
    Decision::Run
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-12-14 was a Monday; this is 10:00 UTC that day.
    const MONDAY_10: u64 = 1_797_242_400;

    fn on() -> Config {
        let mut c = Config {
            enabled: true,
            ..Default::default()
        };
        c.speed.enabled = true;
        c
    }

    #[test]
    fn monday_constant_is_right() {
        let l = time::local(MONDAY_10, 0);
        assert_eq!((l.weekday, l.hour), (0, 10));
    }

    #[test]
    fn nothing_runs_while_off() {
        let off = Config::default();
        for kind in TestKind::ALL {
            assert_eq!(decide(kind, MONDAY_10, 0, &off, 0, None, 0), Decision::Off);
        }
        let mut c = on();
        c.dns.enabled = false;
        assert_eq!(
            decide(TestKind::Dns, MONDAY_10, 0, &c, 0, None, 0),
            Decision::Off
        );
        assert_eq!(
            decide(TestKind::Latency, MONDAY_10, 0, &c, 0, None, 0),
            Decision::Run
        );
    }

    #[test]
    fn waits_for_the_interval_plus_jitter() {
        let mut c = on();
        c.latency.interval_minutes = 5;
        c.jitter_minutes = 2;
        // Jitter is capped at a fifth of a 5-minute interval: 60 s.
        assert_eq!(
            jitter_secs(TestKind::Latency, &c, 1_000_000),
            1_000_000 % 61
        );
        assert_eq!(jitter_secs(TestKind::Speed, &c, 1_000_000), 1_000_000 % 121);
        let due = next_due(TestKind::Latency, &c, Some(MONDAY_10), MONDAY_10, 0);
        assert_eq!(due, MONDAY_10 + 300);
        assert_eq!(
            decide(TestKind::Latency, MONDAY_10 + 299, 0, &c, due, None, 0),
            Decision::NotYet { due }
        );
        assert_eq!(
            decide(TestKind::Latency, MONDAY_10 + 300, 0, &c, due, None, 0),
            Decision::Run
        );
        // First run soon after start; a clock set back does not stall.
        assert_eq!(
            next_due(TestKind::Dns, &c, None, MONDAY_10, 0),
            MONDAY_10 + 60
        );
        assert_eq!(
            next_due(TestKind::Dns, &c, Some(MONDAY_10 + 86_400), MONDAY_10, 0),
            MONDAY_10 + 60
        );
    }

    #[test]
    fn respects_active_hours_and_days() {
        let mut c = on();
        c.active.from_hour = 22;
        c.active.to_hour = 6;
        // 10:00 Monday is outside 22:00 to 06:00; next chance is 22:00.
        match decide(TestKind::Latency, MONDAY_10, 0, &c, 0, None, 0) {
            Decision::Hold {
                reason: SkipReason::OutsideHours,
                retry_at,
            } => assert_eq!(retry_at, MONDAY_10 + 12 * 3600),
            other => panic!("{other:?}"),
        }
        // 23:00 and 05:00 are inside.
        assert_eq!(
            decide(TestKind::Latency, MONDAY_10 + 13 * 3600, 0, &c, 0, None, 0),
            Decision::Run
        );
        assert_eq!(
            decide(TestKind::Latency, MONDAY_10 + 19 * 3600, 0, &c, 0, None, 0),
            Decision::Run
        );
        // Local time matters: 10:00 UTC is 23:00 at UTC+13.
        assert_eq!(
            decide(TestKind::Latency, MONDAY_10, 13 * 60, &c, 0, None, 0),
            Decision::Run
        );
        // Weekends only.
        let mut c = on();
        c.active.days = [false, false, false, false, false, true, true];
        let held = decide(TestKind::Latency, MONDAY_10, 0, &c, 0, None, 0);
        assert!(
            matches!(held, Decision::Hold { reason: SkipReason::OutsideHours, retry_at } if time::local(retry_at, 0).weekday == 5)
        );
    }

    #[test]
    fn holds_while_busy() {
        let c = on();
        let busy = Activity {
            down: 2_000_000.0, // 16 Mbps
            up: 0.0,
        };
        let quiet = Activity {
            down: 50_000.0,
            up: 10_000.0,
        };
        assert!(matches!(
            decide(TestKind::Speed, MONDAY_10, 0, &c, 0, Some(busy), 0),
            Decision::Hold { reason: SkipReason::Busy { .. }, retry_at } if retry_at == MONDAY_10 + 600
        ));
        assert_eq!(
            decide(TestKind::Speed, MONDAY_10, 0, &c, 0, Some(quiet), 0),
            Decision::Run
        );
        let mut relaxed = on();
        relaxed.skip_when_busy = false;
        assert_eq!(
            decide(TestKind::Speed, MONDAY_10, 0, &relaxed, 0, Some(busy), 0),
            Decision::Run
        );
    }

    #[test]
    fn keeps_to_the_data_budget() {
        let mut c = on();
        c.speed.monthly_budget_mb = 1000;
        c.speed.max_mb = 250;
        c.speed.upload = true;
        let mb = 1024 * 1024;
        // 500 MB used + 500 MB worst case fits exactly.
        assert_eq!(
            decide(TestKind::Speed, MONDAY_10, 0, &c, 0, None, 500 * mb),
            Decision::Run
        );
        assert!(matches!(
            decide(TestKind::Speed, MONDAY_10, 0, &c, 0, None, 501 * mb),
            Decision::Hold {
                reason: SkipReason::Budget {
                    used_mb: 501,
                    budget_mb: 1000
                },
                ..
            }
        ));
        // The budget does not limit other tests, and 0 means no limit.
        assert_eq!(
            decide(TestKind::Latency, MONDAY_10, 0, &c, 0, None, 5000 * mb),
            Decision::Run
        );
        c.speed.monthly_budget_mb = 0;
        assert_eq!(
            decide(TestKind::Speed, MONDAY_10, 0, &c, 0, None, 5000 * mb),
            Decision::Run
        );
    }
}
