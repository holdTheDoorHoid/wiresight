//! Summary statistics of a set of round-trip times.

use serde::{Deserialize, Serialize};

/// How a series of probes went: counts, and times in milliseconds. The
/// times mean nothing when nothing came back. Field names are short to
/// keep the results file small.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Latency {
    #[serde(rename = "s")]
    pub sent: u16,
    #[serde(rename = "r")]
    pub received: u16,
    #[serde(rename = "mn")]
    pub min: f32,
    #[serde(rename = "av")]
    pub avg: f32,
    #[serde(rename = "md")]
    pub median: f32,
    #[serde(rename = "p95")]
    pub p95: f32,
    /// Average change between consecutive answers (packet delay
    /// variation), as VoIP tools and speed tests report it.
    #[serde(rename = "j")]
    pub jitter: f32,
    /// Standard deviation of the answers, the other common jitter measure
    /// (Telegraf's ping plugin and Grafana dashboards show this one).
    /// `None` in results saved before it was measured, or with fewer than
    /// two answers.
    #[serde(rename = "sd", default, skip_serializing_if = "Option::is_none")]
    pub std_dev: Option<f32>,
}

impl Latency {
    /// Statistics for `sent` probes whose answers took `samples`
    /// milliseconds, in the order they were sent.
    pub fn from_samples(sent: usize, samples: &[f64]) -> Self {
        let clean: Vec<f64> = samples
            .iter()
            .copied()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .collect();
        let sent = sent.max(clean.len()).min(u16::MAX as usize) as u16;
        let received = clean.len().min(u16::MAX as usize) as u16;
        if clean.is_empty() {
            return Latency {
                sent,
                ..Default::default()
            };
        }
        let mut sorted = clean.clone();
        sorted.sort_by(f64::total_cmp);
        Latency {
            sent,
            received,
            min: hundredths(sorted[0]),
            avg: hundredths(mean(&clean).unwrap_or(0.0)),
            median: hundredths(percentile(&sorted, 50.0).unwrap_or(0.0)),
            p95: hundredths(percentile(&sorted, 95.0).unwrap_or(0.0)),
            jitter: hundredths(jitter(&clean).unwrap_or(0.0)),
            std_dev: (clean.len() >= 2)
                .then(|| std_dev(&clean))
                .flatten()
                .map(hundredths),
        }
    }

    /// Spread of the answers: the standard deviation when it was measured,
    /// else the average change between answers (older results).
    pub fn spread(&self) -> Option<f32> {
        (self.received >= 2).then(|| self.std_dev.unwrap_or(self.jitter))
    }

    /// Something came back.
    pub fn ok(&self) -> bool {
        self.received > 0
    }

    /// Share of probes lost, 0 to 1. Zero when nothing was sent.
    pub fn loss(&self) -> f32 {
        if self.sent == 0 {
            0.0
        } else {
            1.0 - f32::from(self.received.min(self.sent)) / f32::from(self.sent)
        }
    }

    /// The median, when anything came back.
    pub fn typical(&self) -> Option<f32> {
        self.ok().then_some(self.median)
    }
}

/// Rounded to 0.01 ms: finer than any measurement here, and it keeps the
/// results file short.
fn hundredths(v: f64) -> f32 {
    ((v * 100.0).round() / 100.0) as f32
}

pub fn mean(values: &[f64]) -> Option<f64> {
    (!values.is_empty()).then(|| values.iter().sum::<f64>() / values.len() as f64)
}

/// The `p`th percentile (0 to 100) of sorted values, interpolating
/// between neighbours.
pub fn percentile(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = (p.clamp(0.0, 100.0) / 100.0) * (sorted.len() - 1) as f64;
    let low = rank.floor() as usize;
    let high = rank.ceil() as usize;
    let fraction = rank - low as f64;
    Some(sorted[low] + (sorted[high] - sorted[low]) * fraction)
}

/// Median of values in any order.
pub fn median(values: &[f64]) -> Option<f64> {
    let mut sorted: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
    sorted.sort_by(f64::total_cmp);
    percentile(&sorted, 50.0)
}

pub fn median_f32(values: &[f32]) -> Option<f32> {
    let wide: Vec<f64> = values.iter().map(|&v| f64::from(v)).collect();
    median(&wide).map(|v| v as f32)
}

pub fn mean_f32(values: &[f32]) -> Option<f32> {
    let wide: Vec<f64> = values.iter().map(|&v| f64::from(v)).collect();
    mean(&wide).map(|v| v as f32)
}

/// Mean absolute difference between consecutive values.
pub fn jitter(in_order: &[f64]) -> Option<f64> {
    if in_order.len() < 2 {
        return None;
    }
    let total: f64 = in_order.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
    Some(total / (in_order.len() - 1) as f64)
}

pub fn std_dev(values: &[f64]) -> Option<f64> {
    let m = mean(values)?;
    let var = values.iter().map(|v| (v - m).powi(2)).sum::<f64>() / values.len() as f64;
    Some(var.sqrt())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarises_samples() {
        let l = Latency::from_samples(10, &[10.0, 12.0, 11.0, 30.0, 10.0, 11.0, 12.0, 10.0]);
        assert_eq!((l.sent, l.received), (10, 8));
        assert!((l.loss() - 0.2).abs() < 1e-6);
        assert_eq!(l.min, 10.0);
        assert_eq!(l.median, 11.0);
        assert!((l.avg - 13.25).abs() < 1e-4);
        // |2|+|1|+|19|+|20|+|1|+|1|+|2| = 46 over 7 steps.
        assert!((l.jitter - 46.0 / 7.0).abs() < 0.01);
        assert!(l.p95 > 20.0 && l.p95 <= 30.0);
        // Mean 13.25; squared deviations sum to 325.5 over 8 answers.
        let sd = l.std_dev.expect("std dev");
        assert!((sd - (325.5f32 / 8.0).sqrt()).abs() < 0.01, "{sd}");
        assert_eq!(l.spread(), Some(sd));
        // Saved before the standard deviation was kept: falls back.
        let old: Latency =
            serde_json::from_str(r#"{"s":3,"r":3,"mn":1,"av":2,"md":2,"p95":3,"j":1.5}"#)
                .expect("old result loads");
        assert_eq!(old.std_dev, None);
        assert_eq!(old.spread(), Some(1.5));
    }

    #[test]
    fn handles_empty_and_odd_input() {
        let none = Latency::from_samples(5, &[]);
        assert!(!none.ok());
        assert_eq!(none.loss(), 1.0);
        assert_eq!(Latency::default().loss(), 0.0);
        let odd = Latency::from_samples(1, &[f64::NAN, 5.0, -1.0]);
        assert_eq!((odd.sent, odd.received), (1, 1));
        assert_eq!(odd.median, 5.0);
        assert_eq!(odd.jitter, 0.0);
    }

    #[test]
    fn percentiles_interpolate() {
        let v = [1.0, 2.0, 3.0, 4.0];
        assert_eq!(percentile(&v, 50.0), Some(2.5));
        assert_eq!(percentile(&v, 0.0), Some(1.0));
        assert_eq!(percentile(&v, 100.0), Some(4.0));
        assert_eq!(median(&[3.0, 1.0, 2.0]), Some(2.0));
        assert_eq!(percentile(&[], 50.0), None);
        assert!(
            (std_dev(&[2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0]).unwrap_or(0.0) - 2.0).abs() < 1e-9
        );
    }
}
