//! Data plan: count what this PC moves in a billing period and warn before
//! a limit is reached.
//!
//! Counts come from the network adapters' own byte counters, so they work
//! without administrator rights, but only while Wiresight runs. The user can
//! correct the count with what the provider reports.

use serde::{Deserialize, Serialize};

use eframe::egui::{self, Layout, Ui};
use wiresight_core::Snapshot;

use crate::app::App;
use crate::theme;
use crate::views::settings::field;
use crate::widgets;

/// How long a billing period lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Period {
    Day,
    Week,
    #[default]
    Month,
}

impl Period {
    const ALL: [Period; 3] = [Period::Day, Period::Week, Period::Month];

    fn label(self) -> &'static str {
        match self {
            Period::Day => "Every day",
            Period::Week => "Every week",
            Period::Month => "Every month",
        }
    }

    fn this(self) -> &'static str {
        match self {
            Period::Day => "today",
            Period::Week => "this week",
            Period::Month => "this month",
        }
    }
}

/// What counts towards the limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Counts {
    #[default]
    Both,
    DownloadOnly,
}

/// The user's plan, saved with the settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DataPlan {
    pub enabled: bool,
    /// The limit in gigabytes (1 GB = 1,000,000,000 bytes, as providers count).
    pub limit_gb: f64,
    pub period: Period,
    /// The day the period starts: 1–28 for months, 0 (Sunday) – 6 for weeks.
    pub start_day: u8,
    pub counts: Counts,
    /// Warn when use passes these percentages of the limit.
    pub warn_at: Vec<u8>,
}

impl Default for DataPlan {
    fn default() -> Self {
        DataPlan {
            enabled: false,
            limit_gb: 100.0,
            period: Period::Month,
            start_day: 1,
            counts: Counts::Both,
            warn_at: vec![80, 100],
        }
    }
}

impl DataPlan {
    pub(crate) fn repair(&mut self) {
        self.limit_gb = self.limit_gb.clamp(0.01, 1_000_000.0);
        self.start_day = match self.period {
            Period::Month => self.start_day.clamp(1, 28),
            Period::Week => self.start_day.min(6),
            Period::Day => self.start_day,
        };
        self.warn_at.retain(|p| (1..=200).contains(p));
        self.warn_at.sort_unstable();
        self.warn_at.dedup();
    }

    fn limit_bytes(&self) -> f64 {
        self.limit_gb * 1e9
    }
}

/// Days since 1970-01-01 for a civil date (proleptic Gregorian).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let month = i64::from(month);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of a day number from [`days_from_civil`].
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// First and one-past-last local day numbers of the period containing
/// `today`.
fn period_bounds(plan: &DataPlan, today: i64) -> (i64, i64) {
    match plan.period {
        Period::Day => (today, today + 1),
        Period::Week => {
            // 1970-01-01 was a Thursday (4, counting Sunday as 0).
            let weekday = (today + 4).rem_euclid(7);
            let back = (weekday - i64::from(plan.start_day.min(6))).rem_euclid(7);
            (today - back, today - back + 7)
        }
        Period::Month => {
            let start_day = u32::from(plan.start_day.clamp(1, 28));
            let (year, month, day) = civil_from_days(today);
            let (sy, sm) = if day >= start_day {
                (year, month)
            } else if month == 1 {
                (year - 1, 12)
            } else {
                (year, month - 1)
            };
            let (ey, em) = if sm == 12 { (sy + 1, 1) } else { (sy, sm + 1) };
            (
                days_from_civil(sy, sm, start_day),
                days_from_civil(ey, em, start_day),
            )
        }
    }
}

/// Today's local day number.
fn local_today() -> i64 {
    let offset = local_offset();
    (App::wall_clock() as i64 + offset).div_euclid(86_400)
}

/// What has been counted, saved between runs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Counted {
    /// Local day number the counted period started on.
    period_start: i64,
    down: u64,
    up: u64,
    /// Percentages already warned about in this period.
    warned: Vec<u8>,
}

/// Running state: counts, and the adapters' counters last seen.
#[derive(Debug, Default)]
pub(crate) struct PlanState {
    counted: Counted,
    loaded: bool,
    last_totals: std::collections::HashMap<String, (u64, u64)>,
    dirty_since: Option<std::time::Instant>,
    /// Text box for correcting the count.
    correction: String,
}

fn file() -> Option<std::path::PathBuf> {
    wiresight_collect::data_dir().map(|d| d.join("data-plan.json"))
}

impl PlanState {
    fn load(&mut self) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        if let Some(counted) = file()
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|b| serde_json::from_slice::<Counted>(&b).ok())
        {
            self.counted = counted;
        }
    }

    fn save(&mut self) {
        self.dirty_since = None;
        if let (Some(file), Ok(bytes)) = (file(), serde_json::to_vec_pretty(&self.counted)) {
            if let Some(parent) = file.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let temp = file.with_extension("tmp");
            if std::fs::write(&temp, bytes).is_ok() {
                let _ = std::fs::rename(&temp, &file);
            }
        }
    }

    /// Add what the adapters moved since the last snapshot.
    fn add(&mut self, snapshot: &Snapshot) {
        for adapter in snapshot.adapters.iter().filter(|a| a.counted) {
            let key = if adapter.mac.is_empty() {
                adapter.name.clone()
            } else {
                adapter.mac.clone()
            };
            let now = (adapter.total_down, adapter.total_up);
            if let Some((down, up)) = self.last_totals.insert(key, now) {
                // A counter that went backwards was reset (adapter restarted):
                // what it shows now is new.
                let d = if now.0 >= down { now.0 - down } else { now.0 };
                let u = if now.1 >= up { now.1 - up } else { now.1 };
                if d + u > 0 {
                    self.counted.down = self.counted.down.saturating_add(d);
                    self.counted.up = self.counted.up.saturating_add(u);
                    self.dirty_since.get_or_insert_with(std::time::Instant::now);
                }
            }
        }
    }

    fn used(&self, plan: &DataPlan) -> u64 {
        match plan.counts {
            Counts::Both => self.counted.down.saturating_add(self.counted.up),
            Counts::DownloadOnly => self.counted.down,
        }
    }
}

/// GB with providers' decimal units.
fn gb(bytes: f64) -> String {
    let gb = bytes / 1e9;
    if gb >= 100.0 {
        format!("{gb:.0} GB")
    } else if gb >= 1.0 {
        format!("{gb:.1} GB")
    } else {
        format!("{:.0} MB", bytes / 1e6)
    }
}

/// Where the plan stands, for display.
struct Status {
    used: f64,
    limit: f64,
    fraction: f64,
    days_left: i64,
    /// Use at the end of the period if it goes on at the same pace.
    projected: f64,
}

/// Seconds to add to UTC for local time, right now.
fn local_offset() -> i64 {
    let now = App::wall_clock() as i64;
    i64::from(wiresight_collect::utc_offset_minutes(now).unwrap_or(0)) * 60
}

impl App {
    fn plan_status(&self) -> Status {
        let plan = &self.prefs.data_plan;
        let today = local_today();
        let (start, end) = period_bounds(plan, today);
        let used = self.shell.data_plan.used(plan) as f64;
        let limit = plan.limit_bytes();
        let offset = local_offset();
        let now = App::wall_clock() as i64 + offset;
        let elapsed = (now - start * 86_400).max(60) as f64;
        let total = ((end - start) * 86_400) as f64;
        Status {
            used,
            limit,
            fraction: used / limit,
            days_left: end - today,
            projected: used / elapsed * total,
        }
    }

    /// Count the latest snapshot and warn when a threshold is passed. Call
    /// once per new snapshot.
    pub(crate) fn data_plan_tick(&mut self, new_snapshot: bool) {
        let plan = self.prefs.data_plan.clone();
        let touring = self.touring();
        let state = &mut self.shell.data_plan;
        state.load();
        if !plan.enabled || touring {
            return;
        }
        let (start, _) = period_bounds(&plan, local_today());
        if state.counted.period_start != start {
            state.counted = Counted {
                period_start: start,
                ..Counted::default()
            };
            state.save();
        }
        if new_snapshot {
            let snapshot = self.snapshot.clone();
            self.shell.data_plan.add(&snapshot);
        }
        let state = &mut self.shell.data_plan;
        if state
            .dirty_since
            .is_some_and(|t| t.elapsed() > std::time::Duration::from_secs(60))
        {
            state.save();
        }
        let percent = (state.used(&plan) as f64 / plan.limit_bytes() * 100.0) as u32;
        let passed: Vec<u8> = plan
            .warn_at
            .iter()
            .copied()
            .filter(|&p| percent >= u32::from(p) && !state.counted.warned.contains(&p))
            .collect();
        let Some(&highest) = passed.last() else {
            return;
        };
        state.counted.warned.extend(&passed);
        state.save();
        let status = self.plan_status();
        let text = if highest >= 100 {
            format!(
                "{} used {}: over your {} limit.",
                gb(status.used),
                plan.period.this(),
                gb(status.limit)
            )
        } else {
            format!(
                "{} of {} used {} ({highest}%), {} day{} left.",
                gb(status.used),
                gb(status.limit),
                plan.period.this(),
                status.days_left,
                if status.days_left == 1 { "" } else { "s" }
            )
        };
        self.data_plan_warning(highest >= 100, text);
    }

    /// A strip on the overview: use so far against the limit.
    pub(crate) fn data_plan_card(&mut self, ui: &mut Ui) {
        if !self.prefs.data_plan.enabled {
            return;
        }
        let status = self.plan_status();
        let plan = self.prefs.data_plan.clone();
        let color = if status.fraction >= 1.0 {
            theme::alert()
        } else if status.fraction >= 0.8 {
            theme::warning()
        } else {
            theme::ok()
        };
        widgets::card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(widgets::strong("Data plan").size(16.0));
                ui.label(widgets::small(format!(
                    "{} of {} {}",
                    gb(status.used),
                    gb(status.limit),
                    plan.period.this()
                )));
                ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.link("Change").clicked() {
                        self.settings_section = crate::views::settings::Section::DataPlan;
                        self.view = crate::app::View::Settings;
                    }
                    ui.label(widgets::small(format!(
                        "{} day{} left · at this pace about {} by the end",
                        status.days_left,
                        if status.days_left == 1 { "" } else { "s" },
                        gb(status.projected)
                    )));
                });
            });
            ui.add_space(4.0);
            widgets::bar(ui, status.fraction.min(1.0) as f32, color);
        });
        ui.add_space(8.0);
    }

    pub(crate) fn data_plan_settings(&mut self, ui: &mut Ui) {
        crate::views::settings::section(
            ui,
            "Data plan",
            "Warns you before you use up a data allowance, such as a mobile hotspot or a \
             capped home connection. Wiresight counts what this PC's network adapters move \
             while it runs; use from other devices, or from before Wiresight started, is \
             not included, so correct the count if your provider shows more.",
        );
        let plan = &mut self.prefs.data_plan;
        ui.checkbox(&mut plan.enabled, "Track a data plan");
        if !plan.enabled {
            return;
        }
        field(ui, "Allowance", |ui| {
            ui.add(
                egui::DragValue::new(&mut plan.limit_gb)
                    .range(0.01..=1_000_000.0)
                    .speed(1.0)
                    .suffix(" GB"),
            );
        });
        field(ui, "Resets", |ui| {
            egui::ComboBox::from_id_salt("plan-period")
                .selected_text(plan.period.label())
                .show_ui(ui, |ui| {
                    for p in Period::ALL {
                        ui.selectable_value(&mut plan.period, p, p.label());
                    }
                });
        });
        match plan.period {
            Period::Month => field(ui, "on day", |ui| {
                ui.add(egui::DragValue::new(&mut plan.start_day).range(1..=28));
                ui.label(widgets::small("of the month"));
            }),
            Period::Week => field(ui, "on", |ui| {
                const DAYS: [&str; 7] = [
                    "Sunday",
                    "Monday",
                    "Tuesday",
                    "Wednesday",
                    "Thursday",
                    "Friday",
                    "Saturday",
                ];
                plan.start_day = plan.start_day.min(6);
                egui::ComboBox::from_id_salt("plan-weekday")
                    .selected_text(DAYS[usize::from(plan.start_day)])
                    .show_ui(ui, |ui| {
                        for (i, day) in DAYS.iter().enumerate() {
                            ui.selectable_value(&mut plan.start_day, i as u8, *day);
                        }
                    });
            }),
            Period::Day => {}
        }
        field(ui, "Counts", |ui| {
            ui.radio_value(&mut plan.counts, Counts::Both, "Download and upload");
            ui.radio_value(&mut plan.counts, Counts::DownloadOnly, "Download only");
        });
        field(ui, "Warn at", |ui| {
            for percent in [50u8, 75, 80, 90, 100] {
                let mut on = plan.warn_at.contains(&percent);
                if ui.checkbox(&mut on, format!("{percent}%")).changed() {
                    if on {
                        plan.warn_at.push(percent);
                    } else {
                        plan.warn_at.retain(|p| *p != percent);
                    }
                    plan.repair();
                }
            }
        });
        let status = self.plan_status();
        let period = self.prefs.data_plan.period.this();
        ui.add_space(6.0);
        ui.label(widgets::muted(format!(
            "Counted {period}: {} of {} ({:.0}%).",
            gb(status.used),
            gb(status.limit),
            status.fraction * 100.0
        )));
        let state = &mut self.shell.data_plan;
        field(ui, "Your provider shows", |ui| {
            ui.add(
                egui::TextEdit::singleline(&mut state.correction)
                    .hint_text("e.g. 12.5")
                    .desired_width(80.0),
            );
            ui.label("GB");
            let value = state.correction.trim().replace(',', ".").parse::<f64>();
            if ui
                .add_enabled(
                    value.as_ref().is_ok_and(|v| *v >= 0.0),
                    egui::Button::new("Use this"),
                )
                .on_hover_text("Replace the count with your provider's figure.")
                .clicked()
                && let Ok(value) = value
            {
                let bytes = (value * 1e9) as u64;
                state.counted.down = bytes;
                state.counted.up = 0;
                state.counted.warned.retain(|p| {
                    (bytes as f64) >= f64::from(*p) / 100.0 * self.prefs.data_plan.limit_bytes()
                });
                state.correction.clear();
                state.save();
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates_round_trip() {
        for days in [-1000, 0, 59, 60, 365, 11_016, 20_000, 20_806] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
    }

    #[test]
    fn months_start_on_the_chosen_day() {
        let plan = DataPlan {
            start_day: 15,
            ..DataPlan::default()
        };
        // 10 January 2026: the period began on 15 December 2025.
        let today = days_from_civil(2026, 1, 10);
        assert_eq!(
            period_bounds(&plan, today),
            (days_from_civil(2025, 12, 15), days_from_civil(2026, 1, 15))
        );
        // On the 15th itself a new period starts.
        let today = days_from_civil(2026, 1, 15);
        assert_eq!(period_bounds(&plan, today).0, today);
    }

    #[test]
    fn weeks_start_on_the_chosen_weekday() {
        let plan = DataPlan {
            period: Period::Week,
            start_day: 1, // Monday
            ..DataPlan::default()
        };
        // Saturday 19 December 2026; the week began Monday 14 December.
        let today = days_from_civil(2026, 12, 19);
        let (start, end) = period_bounds(&plan, today);
        assert_eq!(start, days_from_civil(2026, 12, 14));
        assert_eq!(end - start, 7);
    }

    #[test]
    fn adapter_resets_are_not_negative() {
        let mut state = PlanState::default();
        let mut snapshot = Snapshot::default();
        snapshot.adapters.push(wiresight_core::model::Adapter {
            name: "Wi-Fi".into(),
            total_down: 1000,
            total_up: 100,
            counted: true,
            ..Default::default()
        });
        state.add(&snapshot);
        snapshot.adapters[0].total_down = 1500;
        snapshot.adapters[0].total_up = 150;
        state.add(&snapshot);
        assert_eq!((state.counted.down, state.counted.up), (500, 50));
        // The adapter restarted: its counter starts again from zero.
        snapshot.adapters[0].total_down = 200;
        snapshot.adapters[0].total_up = 20;
        state.add(&snapshot);
        assert_eq!((state.counted.down, state.counted.up), (700, 70));
    }
}
