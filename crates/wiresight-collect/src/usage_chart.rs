//! Usage history shaped for charts: totals per time bucket, rate
//! statistics within each bucket (for candlesticks), the busiest programs
//! per bucket, a smooth rate line, and an hour-by-day grid.
//!
//! Buckets line up with the local clock (whole minutes, hours, days), so
//! the first and last bucket of a window are usually partial.

use std::collections::{BTreeMap, HashMap};

/// Points in the rate line, at most.
const LINE_POINTS: u64 = 240;

/// Bucket length for a window, in seconds: about 12 to 32 buckets. Every
/// size divides a day, so buckets line up with local midnight.
pub fn bucket_secs(window_secs: u64) -> u64 {
    match window_secs {
        0..=300 => 15,
        301..=900 => 30,
        901..=3600 => 300,
        3601..=21_600 => 900,
        21_601..=86_400 => 3600,
        86_401..=691_200 => 6 * 3600,
        _ => 86_400,
    }
}

/// Spread of a set of rates: the extremes and the quartiles.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Candle {
    pub min: f64,
    /// 25th percentile.
    pub q1: f64,
    pub median: f64,
    /// 75th percentile.
    pub q3: f64,
    pub max: f64,
}

/// Linear-interpolation quantile of sorted values, `q` from 0 to 1.
fn quantile(sorted: &[f64], q: f64) -> f64 {
    match sorted.len() {
        0 => 0.0,
        1 => sorted[0],
        n => {
            let pos = q.clamp(0.0, 1.0) * (n - 1) as f64;
            let lo = pos.floor() as usize;
            let hi = pos.ceil() as usize;
            sorted[lo] + (sorted[hi] - sorted[lo]) * (pos - lo as f64)
        }
    }
}

impl Candle {
    /// Statistics of `values`, in any order. All zero when empty.
    pub fn of(values: &[f64]) -> Candle {
        let mut sorted = values.to_vec();
        sorted.sort_by(f64::total_cmp);
        Candle {
            min: sorted.first().copied().unwrap_or(0.0),
            q1: quantile(&sorted, 0.25),
            median: quantile(&sorted, 0.5),
            q3: quantile(&sorted, 0.75),
            max: sorted.last().copied().unwrap_or(0.0),
        }
    }
}

/// A program that appears in the chart.
#[derive(Debug, Clone, PartialEq)]
pub struct ChartProgram {
    pub key: String,
    pub name: String,
    pub down: u64,
    pub up: u64,
}

impl ChartProgram {
    pub fn total(&self) -> u64 {
        self.down + self.up
    }
}

/// One stretch of time in the chart.
#[derive(Debug, Clone, PartialEq)]
pub struct ChartBucket {
    /// Unix seconds, clipped to the window.
    pub start: u64,
    pub end: u64,
    pub down: u64,
    pub up: u64,
    /// Download and upload rates of the samples within the bucket, in
    /// bytes per second.
    pub down_rate: Candle,
    pub up_rate: Candle,
    /// Highest combined rate of any sample in the bucket.
    pub peak: f64,
    /// Samples the statistics are taken over.
    pub samples: usize,
    /// `(index into UsageChart::programs, down, up)`, busiest first.
    pub programs: Vec<(usize, u64, u64)>,
}

impl ChartBucket {
    pub fn total(&self) -> u64 {
        self.down + self.up
    }

    pub fn secs(&self) -> u64 {
        self.end.saturating_sub(self.start).max(1)
    }
}

/// A point on the rate line: the average rate over a short stretch.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinePoint {
    /// Middle of the stretch, unix seconds.
    pub at: u64,
    pub down: f64,
    pub up: f64,
}

/// One local calendar day of the hour grid.
#[derive(Debug, Clone, PartialEq)]
pub struct HeatRow {
    /// Unix seconds of local midnight.
    pub start: u64,
    /// `(down, up)` bytes per local hour.
    pub hours: [(u64, u64); 24],
}

/// Traffic per hour of day, one row per local calendar day, oldest first.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Heatmap {
    pub rows: Vec<HeatRow>,
}

impl Heatmap {
    /// The largest combined hour.
    pub fn peak(&self) -> u64 {
        self.rows
            .iter()
            .flat_map(|r| r.hours.iter().map(|(d, u)| d + u))
            .max()
            .unwrap_or(0)
    }
}

/// Usage over a window, ready to draw.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UsageChart {
    pub start: u64,
    pub end: u64,
    pub bucket_secs: u64,
    /// Seconds each sample within a bucket covers.
    pub sample_secs: u64,
    /// UTC offset the buckets are aligned to, in minutes.
    pub tz_minutes: i32,
    pub buckets: Vec<ChartBucket>,
    /// Every program in the window, busiest first.
    pub programs: Vec<ChartProgram>,
    pub line: Vec<LinePoint>,
    /// Only for windows longer than a day.
    pub heatmap: Option<Heatmap>,
}

impl UsageChart {
    pub fn down(&self) -> u64 {
        self.buckets.iter().map(|b| b.down).sum()
    }

    pub fn up(&self) -> u64 {
        self.buckets.iter().map(|b| b.up).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.iter().all(|b| b.total() == 0)
    }
}

/// Local day number and hour of `at`.
pub fn local_day_hour(at: u64, tz_minutes: i32) -> (i64, usize) {
    let local = at as i64 + i64::from(tz_minutes) * 60;
    (
        local.div_euclid(86_400),
        (local.rem_euclid(86_400) / 3600) as usize,
    )
}

/// Collects records into a [`UsageChart`].
#[derive(Debug)]
pub struct ChartBuilder {
    start: u64,
    end: u64,
    bucket_secs: u64,
    sample_secs: u64,
    tz: i64,
    /// Local bucket number of the first bucket.
    first: i64,
    buckets: Vec<ChartBucket>,
    per_program: Vec<HashMap<usize, (u64, u64)>>,
    programs: Vec<ChartProgram>,
    index: HashMap<String, usize>,
    /// Sample slot -> (bucket, down, up).
    slots: BTreeMap<u64, (usize, u64, u64)>,
    line_secs: u64,
    line: Vec<(u64, u64)>,
    heat_first_day: i64,
    heat: Option<Vec<[(u64, u64); 24]>>,
}

impl ChartBuilder {
    /// A chart of `start..end` (unix seconds) whose samples are
    /// `sample_secs` apart, aligned to a clock `tz_minutes` from UTC.
    pub fn new(start: u64, end: u64, sample_secs: u64, tz_minutes: i32) -> Self {
        let end = end.max(start + 1);
        let window = end - start;
        let bucket = bucket_secs(window);
        let tz = i64::from(tz_minutes) * 60;
        let number = |at: u64| (at as i64 + tz).div_euclid(bucket as i64);
        let first = number(start);
        let last = number(end - 1);
        let buckets = (first..=last)
            .map(|n| {
                let s = (n * bucket as i64 - tz).max(0) as u64;
                ChartBucket {
                    start: s.max(start),
                    end: (s + bucket).min(end),
                    down: 0,
                    up: 0,
                    down_rate: Candle::default(),
                    up_rate: Candle::default(),
                    peak: 0.0,
                    samples: 0,
                    programs: Vec::new(),
                }
            })
            .collect::<Vec<_>>();
        let sample_secs = sample_secs.clamp(1, bucket);
        let line_secs = window.div_ceil(LINE_POINTS).max(sample_secs);
        let line_secs = line_secs.div_ceil(sample_secs) * sample_secs;
        let (heat_first_day, heat) = if window > 86_400 {
            let (first_day, _) = local_day_hour(start, tz_minutes);
            let (last_day, _) = local_day_hour(end - 1, tz_minutes);
            (
                first_day,
                Some(vec![[(0, 0); 24]; (last_day - first_day + 1) as usize]),
            )
        } else {
            (0, None)
        };
        ChartBuilder {
            start,
            end,
            bucket_secs: bucket,
            sample_secs,
            tz,
            first,
            per_program: vec![HashMap::new(); buckets.len()],
            buckets,
            programs: Vec::new(),
            index: HashMap::new(),
            slots: BTreeMap::new(),
            line_secs,
            line: vec![(0, 0); window.div_ceil(line_secs) as usize],
            heat_first_day,
            heat,
        }
    }

    /// Index of the bucket holding `at`.
    fn bucket_of(&self, at: u64) -> usize {
        let n = (at as i64 + self.tz).div_euclid(self.bucket_secs as i64) - self.first;
        n.clamp(0, self.buckets.len() as i64 - 1) as usize
    }

    /// Add bytes a program moved at `at`. Times outside the window are
    /// ignored.
    pub fn add(&mut self, key: &str, name: &str, at: u64, down: u64, up: u64) {
        if at < self.start || at > self.end || down + up == 0 {
            return;
        }
        let program = match self.index.get(key) {
            Some(&i) => i,
            None => {
                self.programs.push(ChartProgram {
                    key: key.to_owned(),
                    name: name.to_owned(),
                    down: 0,
                    up: 0,
                });
                self.index.insert(key.to_owned(), self.programs.len() - 1);
                self.programs.len() - 1
            }
        };
        self.programs[program].down += down;
        self.programs[program].up += up;
        let b = self.bucket_of(at);
        self.buckets[b].down += down;
        self.buckets[b].up += up;
        let entry = self.per_program[b].entry(program).or_default();
        entry.0 += down;
        entry.1 += up;
        let slot = self.slots.entry(at / self.sample_secs).or_insert((b, 0, 0));
        slot.1 += down;
        slot.2 += up;
        let li = (((at - self.start) / self.line_secs) as usize).min(self.line.len() - 1);
        self.line[li].0 += down;
        self.line[li].1 += up;
        if let Some(heat) = &mut self.heat {
            let (day, hour) = local_day_hour(at, (self.tz / 60) as i32);
            if let Some(row) = heat.get_mut((day - self.heat_first_day) as usize) {
                row[hour].0 += down;
                row[hour].1 += up;
            }
        }
    }

    pub fn finish(mut self) -> UsageChart {
        // Rates of the recorded samples per bucket; samples without a
        // record moved nothing and count as zero.
        let step = self.sample_secs as f64;
        let mut rates: Vec<Vec<(f64, f64)>> = vec![Vec::new(); self.buckets.len()];
        for &(b, d, u) in self.slots.values() {
            rates[b].push((d as f64 / step, u as f64 / step));
        }
        for (bucket, mut samples) in self.buckets.iter_mut().zip(rates) {
            let expected = (bucket.end - bucket.start).div_ceil(self.sample_secs) as usize;
            if samples.len() < expected {
                samples.resize(expected, (0.0, 0.0));
            }
            let down: Vec<f64> = samples.iter().map(|s| s.0).collect();
            let up: Vec<f64> = samples.iter().map(|s| s.1).collect();
            bucket.down_rate = Candle::of(&down);
            bucket.up_rate = Candle::of(&up);
            bucket.peak = samples.iter().map(|s| s.0 + s.1).fold(0.0, f64::max);
            bucket.samples = samples.len();
        }

        // Busiest programs first, and per-bucket lists in that order.
        let mut order: Vec<usize> = (0..self.programs.len()).collect();
        order.sort_by(|&a, &b| {
            self.programs[b]
                .total()
                .cmp(&self.programs[a].total())
                .then_with(|| self.programs[a].name.cmp(&self.programs[b].name))
        });
        let mut rank = vec![0; order.len()];
        for (new, &old) in order.iter().enumerate() {
            rank[old] = new;
        }
        let programs: Vec<ChartProgram> = order.iter().map(|&i| self.programs[i].clone()).collect();
        for (bucket, map) in self.buckets.iter_mut().zip(self.per_program) {
            let mut list: Vec<(usize, u64, u64)> =
                map.into_iter().map(|(p, (d, u))| (rank[p], d, u)).collect();
            list.sort_by(|a, b| (b.1 + b.2).cmp(&(a.1 + a.2)).then(a.0.cmp(&b.0)));
            bucket.programs = list;
        }

        let line = self
            .line
            .iter()
            .enumerate()
            .map(|(i, &(d, u))| {
                let from = self.start + i as u64 * self.line_secs;
                let to = (from + self.line_secs).min(self.end);
                let secs = to.saturating_sub(from).max(1) as f64;
                LinePoint {
                    at: from + (to - from) / 2,
                    down: d as f64 / secs,
                    up: u as f64 / secs,
                }
            })
            .collect();

        let heatmap = self.heat.map(|rows| Heatmap {
            rows: rows
                .into_iter()
                .enumerate()
                .map(|(i, hours)| HeatRow {
                    start: ((self.heat_first_day + i as i64) * 86_400 - self.tz).max(0) as u64,
                    hours,
                })
                .collect(),
        });

        UsageChart {
            start: self.start,
            end: self.end,
            bucket_secs: self.bucket_secs,
            sample_secs: self.sample_secs,
            tz_minutes: (self.tz / 60) as i32,
            buckets: self.buckets,
            programs,
            line,
            heatmap,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2023-11-14 22:00:00 UTC, on a whole hour.
    const HOUR: u64 = 1_700_000_000 - 1_700_000_000 % 3600;

    #[test]
    fn candle_statistics() {
        let c = Candle::of(&[4.0, 1.0, 3.0, 2.0, 5.0]);
        assert_eq!(
            c,
            Candle {
                min: 1.0,
                q1: 2.0,
                median: 3.0,
                q3: 4.0,
                max: 5.0
            }
        );
        let c = Candle::of(&[1.0, 2.0, 3.0, 4.0]);
        assert!((c.q1 - 1.75).abs() < 1e-9);
        assert!((c.median - 2.5).abs() < 1e-9);
        assert!((c.q3 - 3.25).abs() < 1e-9);
        assert_eq!(Candle::of(&[]), Candle::default());
        let one = Candle::of(&[7.0]);
        assert_eq!((one.min, one.median, one.max), (7.0, 7.0, 7.0));
    }

    #[test]
    fn bucket_sizes() {
        assert_eq!(bucket_secs(300), 15);
        assert_eq!(bucket_secs(900), 30);
        assert_eq!(bucket_secs(3600), 300);
        assert_eq!(bucket_secs(6 * 3600), 900);
        assert_eq!(bucket_secs(86_400), 3600);
        assert_eq!(bucket_secs(7 * 86_400), 6 * 3600);
        assert_eq!(bucket_secs(31 * 86_400), 86_400);
        for w in [300, 900, 3600, 21_600, 86_400, 604_800, 2_678_400] {
            assert_eq!(86_400 % bucket_secs(w), 0);
        }
    }

    #[test]
    fn buckets_line_up_with_the_clock() {
        // An aligned hour: twelve whole five-minute buckets.
        let chart = ChartBuilder::new(HOUR, HOUR + 3600, 60, 0).finish();
        assert_eq!(chart.buckets.len(), 12);
        assert_eq!(chart.buckets[0].start, HOUR);
        assert_eq!(chart.buckets[11].end, HOUR + 3600);
        // Off the clock: partial buckets at both ends.
        let chart = ChartBuilder::new(HOUR + 100, HOUR + 3700, 60, 0).finish();
        assert_eq!(chart.buckets.len(), 13);
        assert_eq!(chart.buckets[0].start, HOUR + 100);
        assert_eq!(chart.buckets[0].end, HOUR + 300);
        assert_eq!(chart.buckets[12].start, HOUR + 3600);
        assert_eq!(chart.buckets[12].end, HOUR + 3700);
        // Six-hour buckets start at local midnight, here UTC+1.
        let day = HOUR - HOUR % 86_400;
        let chart = ChartBuilder::new(day, day + 7 * 86_400, 60, 60).finish();
        let local_start = chart.buckets[1].start + 3600;
        assert_eq!(local_start % (6 * 3600), 0);
    }

    #[test]
    fn totals_programs_and_candles() {
        let mut b = ChartBuilder::new(HOUR, HOUR + 3600, 60, 0);
        // First bucket: one busy minute of five.
        b.add("a", "Alpha", HOUR + 30, 60_000, 6_000);
        // Second bucket: two programs, every minute.
        for m in 5..10 {
            b.add("a", "Alpha", HOUR + m * 60 + 30, 6_000, 0);
            b.add("b", "Beta", HOUR + m * 60 + 30, 60_000, 0);
        }
        b.add("x", "Outside", HOUR + 4000, 1, 1);
        let chart = b.finish();
        let first = &chart.buckets[0];
        assert_eq!((first.down, first.up), (60_000, 6_000));
        assert_eq!(first.samples, 5);
        assert_eq!(first.down_rate.max, 1000.0);
        assert_eq!(first.down_rate.median, 0.0);
        assert_eq!(first.down_rate.min, 0.0);
        assert_eq!(first.peak, 1100.0);
        let second = &chart.buckets[1];
        assert_eq!(second.down, 5 * 66_000);
        assert_eq!(second.down_rate.min, 1100.0);
        assert_eq!(second.down_rate.max, 1100.0);
        // Beta moved the most overall, so it comes first.
        assert_eq!(chart.programs[0].name, "Beta");
        assert_eq!(chart.programs.len(), 2);
        assert_eq!(second.programs[0], (0, 300_000, 0));
        assert_eq!(first.programs, vec![(1, 60_000, 6_000)]);
        assert_eq!(chart.down(), 60_000 + 5 * 66_000);
        assert!(chart.heatmap.is_none());
        // The line carries the same bytes.
        let span = chart.line.len() as f64;
        let line_bytes: f64 = chart.line.iter().map(|p| p.down).sum::<f64>() * 3600.0 / span;
        assert!((line_bytes - chart.down() as f64).abs() < 1.0);
    }

    #[test]
    fn heatmap_bins_by_local_day_and_hour() {
        // 2023-11-13 00:00 UTC was a Monday.
        let monday = 1_699_833_600;
        let start = monday;
        let end = monday + 7 * 86_400;
        // Two hours ahead of UTC.
        let mut b = ChartBuilder::new(start, end, 60, 120);
        // 11:30 UTC Monday is 13:30 local.
        b.add("a", "A", monday + 11 * 3600 + 1800, 500, 50);
        // 23:30 UTC Tuesday is 01:30 local Wednesday.
        b.add("a", "A", monday + 86_400 + 23 * 3600 + 1800, 7, 0);
        let map = b.finish().heatmap.expect("week has a grid");
        // The window starts at 02:00 local Monday and ends at 02:00 the
        // Monday after: eight local days.
        assert_eq!(map.rows.len(), 8);
        assert_eq!(map.rows[0].start, monday - 7200);
        assert_eq!(map.rows[0].hours[13], (500, 50));
        assert_eq!(map.rows[2].hours[1], (7, 0));
        assert_eq!(map.peak(), 550);
        assert_eq!(local_day_hour(monday, 120), (monday as i64 / 86_400, 2));
    }
}
