//! "While you were away": notice when the user comes back after a while
//! without keyboard or mouse input (or with the session locked), and sum up
//! what happened meanwhile.

use std::collections::{BTreeMap, VecDeque};

use crate::alerting::{AlertEvent, Config, ExternalKind, Trigger};

/// Input this recent means the user is back.
const BACK_WITHIN_SECS: u64 = 15;
/// Samples of the data counter kept (one a minute: a day and a bit).
const METER_SAMPLES: usize = 1_500;

/// Follows idle time and says when an absence ended.
#[derive(Debug, Default)]
pub struct AwayTracker {
    away_since: Option<u64>,
}

impl AwayTracker {
    /// Feed the time now, seconds since the last input and whether the
    /// session is locked. Returns `(from, to)` when the user has just come
    /// back from an absence of at least `threshold` seconds.
    pub fn update(
        &mut self,
        now: u64,
        idle: Option<u64>,
        locked: bool,
        threshold: u64,
    ) -> Option<(u64, u64)> {
        let idle = idle?;
        let threshold = threshold.max(60);
        match self.away_since {
            None if idle >= threshold => {
                self.away_since = Some(now.saturating_sub(idle));
                None
            }
            Some(from) if idle < BACK_WITHIN_SECS && !locked => {
                self.away_since = None;
                Some((from, now.saturating_sub(idle)))
            }
            _ => None,
        }
    }

    pub fn away(&self) -> bool {
        self.away_since.is_some()
    }
}

/// Bytes moved by the whole PC over time, from the snapshots' rates.
#[derive(Debug, Default)]
pub struct DataMeter {
    total: f64,
    last: Option<u64>,
    /// (time, running total) about once a minute.
    samples: VecDeque<(u64, f64)>,
}

impl DataMeter {
    /// Add a snapshot's rate (bytes per second, both directions).
    pub fn add(&mut self, now: u64, bytes_per_sec: f64) {
        if let Some(last) = self.last {
            let dt = now.saturating_sub(last).min(60) as f64;
            self.total += bytes_per_sec.max(0.0) * dt;
        }
        self.last = Some(now);
        if self
            .samples
            .back()
            .is_none_or(|(t, _)| now.saturating_sub(*t) >= 60)
        {
            self.samples.push_back((now, self.total));
            while self.samples.len() > METER_SAMPLES {
                self.samples.pop_front();
            }
        }
    }

    fn at(&self, time: u64) -> Option<f64> {
        if self.samples.front().is_none_or(|(t, _)| *t > time) {
            return None;
        }
        self.samples
            .iter()
            .rev()
            .find(|(t, _)| *t <= time)
            .map(|(_, v)| *v)
    }

    /// Bytes moved between two times, when the meter covers them.
    pub fn between(&self, from: u64, to: u64) -> Option<u64> {
        let start = self.at(from)?;
        let end = if self.last.is_some_and(|l| l <= to) {
            self.total
        } else {
            self.at(to)?
        };
        Some((end - start).max(0.0) as u64)
    }
}

/// What happened during an absence.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AwaySummary {
    pub from: u64,
    pub to: u64,
    /// Rule name → alerts, most first.
    pub alerts: Vec<(String, usize)>,
    pub new_programs: usize,
    pub bytes: Option<u64>,
    pub blocked: Option<u64>,
}

fn duration_words(secs: u64) -> String {
    let minutes = (secs + 30) / 60;
    let (h, m) = (minutes / 60, minutes % 60);
    let unit = |n: u64, word: &str| format!("{n} {word}{}", if n == 1 { "" } else { "s" });
    match (h, m) {
        (0, m) => unit(m, "minute"),
        (h, 0) => unit(h, "hour"),
        (h, m) => format!("{} {}", unit(h, "hour"), unit(m, "minute")),
    }
}

/// Bytes in words, such as `240 MB`.
pub fn bytes_words(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} bytes")
    } else if value < 10.0 {
        format!("{value:.1} {}", UNITS[unit])
    } else {
        format!("{value:.0} {}", UNITS[unit])
    }
}

impl AwaySummary {
    /// Count what the alert history holds for `from..=to`.
    pub fn from_history<'a>(
        from: u64,
        to: u64,
        history: impl IntoIterator<Item = &'a AlertEvent>,
        config: &Config,
    ) -> Self {
        let trigger_of = |rule_id: u64| {
            config
                .rules
                .iter()
                .find(|r| r.id == rule_id)
                .map(|r| r.trigger.clone())
        };
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut new_programs = 0;
        for event in history {
            if event.at < from || event.at > to {
                continue;
            }
            match trigger_of(event.rule_id) {
                Some(Trigger::NewProgramOnNetwork) => new_programs += 1,
                Some(Trigger::External {
                    kind: ExternalKind::WhileAway,
                }) => {}
                _ => *counts.entry(event.rule_name.clone()).or_default() += 1,
            }
        }
        let mut alerts: Vec<(String, usize)> = counts.into_iter().collect();
        alerts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        AwaySummary {
            from,
            to,
            alerts,
            new_programs,
            bytes: None,
            blocked: None,
        }
    }

    /// Nothing worth a pop-up happened.
    pub fn is_quiet(&self) -> bool {
        self.alerts.is_empty() && self.new_programs == 0 && self.blocked.unwrap_or(0) == 0
    }

    pub fn message(&self) -> String {
        let mut parts = vec![format!(
            "You were away for {}.",
            duration_words(self.to.saturating_sub(self.from))
        )];
        let total: usize = self.alerts.iter().map(|(_, n)| n).sum();
        if total == 0 {
            parts.push("No alerts.".to_owned());
        } else {
            let list: Vec<String> = self
                .alerts
                .iter()
                .take(4)
                .map(|(name, n)| format!("{n} \u{00d7} {name}"))
                .collect();
            let more = self.alerts.len().saturating_sub(4);
            parts.push(format!(
                "{total} alert{}: {}{}.",
                if total == 1 { "" } else { "s" },
                list.join(", "),
                if more > 0 {
                    format!(" and {more} more kinds")
                } else {
                    String::new()
                }
            ));
        }
        match self.new_programs {
            0 => {}
            1 => parts.push("1 program went online for the first time.".to_owned()),
            n => parts.push(format!("{n} programs went online for the first time.")),
        }
        if let Some(bytes) = self.bytes {
            parts.push(format!("{} of data used.", bytes_words(bytes)));
        }
        match self.blocked {
            Some(0) | None => {}
            Some(1) => parts.push("1 connection attempt blocked.".to_owned()),
            Some(n) => parts.push(format!("{n} connection attempts blocked.")),
        }
        parts.join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerting::Responses;
    use wiresight_core::Severity;

    #[test]
    fn away_then_back() {
        let mut t = AwayTracker::default();
        assert_eq!(t.update(1000, Some(30), false, 600), None);
        assert_eq!(t.update(1600, Some(630), false, 600), None);
        assert!(t.away());
        // Still idle.
        assert_eq!(t.update(2000, Some(1030), false, 600), None);
        // Locked: a key press on the lock screen is not a return.
        assert_eq!(t.update(2100, Some(2), true, 600), None);
        assert_eq!(t.update(2200, Some(3), false, 600), Some((970, 2197)));
        assert!(!t.away());
        // No idle information: nothing.
        assert_eq!(t.update(3000, None, false, 600), None);
    }

    #[test]
    fn meter_counts_between_times() {
        let mut m = DataMeter::default();
        for t in 0..=600 {
            m.add(t, 1000.0);
        }
        let used = m.between(60, 600).expect("covered");
        assert!((530_000..=545_000).contains(&used), "{used}");
        assert_eq!(m.between(0, 10).map(|b| b < 20_000), Some(true));
        assert_eq!(DataMeter::default().between(0, 10), None);
    }

    fn event(at: u64, rule_id: u64, name: &str) -> AlertEvent {
        AlertEvent {
            seq: at,
            at,
            rule_id,
            rule_name: name.into(),
            severity: Severity::Notice,
            subject: String::new(),
            message: String::new(),
            pid: None,
            exe: None,
            responses: Responses::default(),
            acknowledged: false,
        }
    }

    #[test]
    fn summary_counts_and_words() {
        let config = Config::default();
        let history = [
            event(50, 5, "New device on the network"),
            event(150, 5, "New device on the network"),
            event(160, 5, "New device on the network"),
            event(170, 3, "New open port"),
            event(180, 2, "New program online"),
            event(190, 29, "While you were away"),
            event(900, 3, "New open port"),
        ];
        let mut s = AwaySummary::from_history(100, 4000, &history, &config);
        assert_eq!(
            s.alerts,
            vec![
                ("New device on the network".to_owned(), 2),
                ("New open port".to_owned(), 2)
            ]
        );
        assert_eq!(s.new_programs, 1);
        s.bytes = Some(240 * 1024 * 1024);
        s.blocked = Some(12);
        let text = s.message();
        assert!(
            text.starts_with("You were away for 1 hour 5 minutes."),
            "{text}"
        );
        assert!(text.contains("4 alerts: 2 \u{00d7} New device"), "{text}");
        assert!(text.contains("1 program went online"), "{text}");
        assert!(text.contains("240 MB of data used"), "{text}");
        assert!(text.contains("12 connection attempts blocked"), "{text}");
        assert!(!s.is_quiet());
        let quiet = AwaySummary::from_history(5000, 6000, &history, &config);
        assert!(quiet.is_quiet());
        assert!(quiet.message().contains("No alerts."));
    }
}
