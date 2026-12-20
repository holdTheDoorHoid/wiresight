//! Reports: a week or a month at a glance, from the histories kept on this
//! PC, and saved as a self-contained HTML page.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, CornerRadius, FontId, Layout, Pos2, Rect, RichText, Sense, Stroke, Ui,
    Vec2,
};
use wiresight_collect::BreakdownRow;
use wiresight_collect::reports::{self, Extras, Period, PeriodKind, Report};

use crate::app::App;
use crate::format;
use crate::theme::{self, BORDER, FAINT, MUTED};
use crate::views::remote;
use crate::widgets::{self, card};

/// A report for a period that is still going is rebuilt this often.
const REBUILD_EVERY: Duration = Duration::from_secs(60);
/// Rows in each list on the page.
const LIST_ROWS: usize = 10;

/// State of the Reports page.
#[derive(Debug)]
pub(crate) struct Page {
    kind: PeriodKind,
    /// `None` means the current week or month.
    period: Option<Period>,
    report: Option<Arc<Report>>,
    pending: Option<(Period, Receiver<Report>)>,
    built: Option<(Period, Instant)>,
    /// Where the last report was saved, or why it could not be.
    saved: Option<Result<PathBuf, String>>,
}

impl Default for Page {
    fn default() -> Self {
        Page {
            kind: PeriodKind::Week,
            period: None,
            report: None,
            pending: None,
            built: None,
            saved: None,
        }
    }
}

impl App {
    /// What the interface knows that the collector does not: alerts,
    /// outage settings and country names.
    fn report_extras(&self) -> Extras {
        let events: Vec<_> = self.alert_state.engine.history().iter().cloned().collect();
        let quality = &self.prefs.quality;
        let intel = self.remote_page.intel.clone();
        Extras {
            alerts: reports::alert_kinds(&events, &self.prefs.alerts),
            outage_after: quality.outage_after,
            outage_gap: (u64::from(quality.latency.interval_minutes.clamp(1, 60)) * 60 * 3)
                .max(1800),
            country: Some(Arc::new(move |ip| {
                let brief = remote::brief(&intel, ip);
                (!brief.country.is_empty()).then_some(brief.country)
            })),
        }
    }

    /// Collect a finished report, and start building one when needed.
    fn reports_tick(&mut self, ctx: &egui::Context, period: Period, force: bool) {
        if let Some((for_period, rx)) = &self.reports_page.pending {
            match rx.try_recv() {
                Ok(report) => {
                    let for_period = *for_period;
                    self.reports_page.report = Some(Arc::new(report));
                    self.reports_page.built = Some((for_period, Instant::now()));
                    self.reports_page.pending = None;
                }
                Err(mpsc::TryRecvError::Empty) => return,
                Err(mpsc::TryRecvError::Disconnected) => self.reports_page.pending = None,
            }
        }
        let stale = match self.reports_page.built {
            None => true,
            Some((p, at)) => {
                p != period || (p.contains(App::wall_clock()) && at.elapsed() >= REBUILD_EVERY)
            }
        };
        if !(stale || force) {
            return;
        }
        let history = self.collector.history();
        let extras = self.report_extras();
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        let started = std::thread::Builder::new()
            .name("wiresight-report".into())
            .spawn(move || {
                let _ = tx.send(history.report(period, &extras));
                ctx.request_repaint();
            });
        if started.is_ok() {
            self.reports_page.pending = Some((period, rx));
        } else {
            self.reports_page.built = Some((period, Instant::now()));
        }
    }

    pub(crate) fn reports(&mut self, ui: &mut Ui) {
        self.hook_history();
        let now = App::wall_clock();
        let kind = self.reports_page.kind;
        let period = self
            .reports_page
            .period
            .unwrap_or_else(|| Period::containing(kind, now));
        self.reports_tick(&ui.ctx().clone(), period, false);
        self.header(
            ui,
            "Reports",
            "A week or a month at a glance, from what is kept on this PC",
            false,
        );

        let has_icons = self.has_icons;
        let mut refresh = false;
        let mut save = false;
        let page = &mut self.reports_page;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            for k in [PeriodKind::Week, PeriodKind::Month] {
                if ui.selectable_label(page.kind == k, k.label()).clicked() && page.kind != k {
                    page.kind = k;
                    page.period = None;
                }
            }
            ui.add_space(10.0);
            if ui
                .button(arrow(has_icons, true))
                .on_hover_text(format!("Previous {}", kind.label().to_lowercase()))
                .clicked()
            {
                page.period = Some(period.previous());
            }
            ui.label(widgets::strong(period.label()).size(15.0));
            if ui
                .add_enabled(
                    period.end <= now,
                    egui::Button::new(arrow(has_icons, false)),
                )
                .on_hover_text(format!("Next {}", kind.label().to_lowercase()))
                .clicked()
            {
                let next = period.next();
                page.period = (!next.contains(now)).then_some(next);
            }
            if page.period.is_some() && ui.button("Now").clicked() {
                page.period = None;
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add_enabled(page.report.is_some(), egui::Button::new("Save as HTML"))
                    .on_hover_text(
                        "Save this report as a web page in your Documents folder. The page \
                         is self-contained: no scripts, nothing loaded from the internet.",
                    )
                    .clicked()
                {
                    save = true;
                }
                if ui.button("Refresh").clicked() {
                    refresh = true;
                }
            });
        });
        if let Some(saved) = &page.saved {
            let mut open = None;
            ui.horizontal(|ui| match saved {
                Ok(path) => {
                    widgets::dot(ui, theme::OK);
                    ui.label(widgets::small(format!("Saved to {}", path.display())));
                    if ui.small_button("Open folder").clicked() {
                        open = Some(path.clone());
                    }
                }
                Err(e) => {
                    ui.label(
                        RichText::new(format!("Could not save the report: {e}"))
                            .color(theme::WARNING)
                            .size(12.0),
                    );
                }
            });
            if let Some(path) = open {
                crate::views::processes::open_folder(&path);
            }
        }
        ui.add_space(8.0);

        let report = page.report.clone().filter(|r| r.period == period);
        if save && let Some(report) = &report {
            page.saved = Some(match reports::documents_folder() {
                Some(folder) => reports::save_html(report, &folder).map_err(|e| e.to_string()),
                None => Err("the Documents folder is not known".into()),
            });
        }
        if refresh {
            self.reports_tick(&ui.ctx().clone(), period, true);
        }
        let Some(report) = report else {
            ui.label(widgets::muted("Building the report…"));
            return;
        };
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width(ui.available_width() - 12.0);
                report_body(ui, &report, now);
            });
    }
}

fn report_body(ui: &mut Ui, report: &Report, now: u64) {
    let phrase = report.period.phrase(now);
    ui.columns(4, |columns| {
        widgets::stat(
            &mut columns[0],
            "Downloaded",
            &format::bytes(report.total_down),
            &phrase,
            theme::DOWN,
        );
        widgets::stat(
            &mut columns[1],
            "Uploaded",
            &format::bytes(report.total_up),
            &phrase,
            theme::UP,
        );
        widgets::stat(
            &mut columns[2],
            "Alerts",
            &report.alert_total.to_string(),
            &match report.alerts.first() {
                Some((kind, _)) => format!("most often: {}", kind.to_lowercase()),
                None => "none".to_owned(),
            },
            if report.alert_total > 0 {
                theme::WARNING
            } else {
                theme::TEXT
            },
        );
        widgets::stat(
            &mut columns[3],
            "Firewall blocks",
            &report.blocked_attempts.to_string(),
            &format!(
                "{} program{}",
                report.blocked_programs.len(),
                if report.blocked_programs.len() == 1 {
                    ""
                } else {
                    "s"
                }
            ),
            theme::TEXT,
        );
    });
    ui.add_space(8.0);

    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(widgets::strong("Data per day").size(16.0));
        ui.label(widgets::small(
            "Downloaded (blue) and uploaded (pink), per calendar day.",
        ));
        ui.add_space(4.0);
        day_chart(ui, report);
    });
    ui.add_space(8.0);

    ui.columns(2, |columns| {
        card(&mut columns[0], |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(widgets::strong("Programs that used the most data").size(16.0));
            ui.add_space(4.0);
            if report.programs.is_empty() {
                ui.label(widgets::muted(
                    "No program use was recorded. Usage is measured while Wiresight runs \
                     as administrator.",
                ));
            }
            let most = report.programs.first().map_or(1, |p| p.down + p.up).max(1);
            for p in report.programs.iter().take(LIST_ROWS) {
                ui.horizontal(|ui| {
                    widgets::program_icon(ui, widgets::Program::new(p.exe.as_deref(), &p.name));
                    let label = ui.add(egui::Label::new(p.name.as_str()).truncate());
                    if let Some(exe) = &p.exe {
                        label.on_hover_text(exe.display().to_string());
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format::bytes(p.down + p.up))
                                .color(MUTED)
                                .size(12.5),
                        );
                    });
                });
                widgets::split_bar(
                    ui,
                    (p.down + p.up) as f32 / most as f32,
                    p.down as f64,
                    p.up as f64,
                );
                ui.add_space(2.0);
            }
        });
        card(&mut columns[1], |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(widgets::strong("Top hosts").size(16.0));
            ui.add_space(2.0);
            totals_list(ui, &report.hosts, "No hosts recorded.");
            ui.add_space(8.0);
            ui.label(widgets::strong("Top countries").size(16.0));
            ui.add_space(2.0);
            totals_list(
                ui,
                &report.countries,
                "No internet traffic recorded, or the address databases are not \
                 downloaded (Settings › Address information).",
            );
        });
    });
    ui.add_space(8.0);

    ui.columns(2, |columns| {
        card(&mut columns[0], |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(widgets::strong("Online for the first time").size(16.0));
            ui.add_space(2.0);
            if report.new_programs.is_empty() {
                ui.label(widgets::muted("No new programs."));
            }
            for p in report.new_programs.iter().take(LIST_ROWS) {
                ui.horizontal(|ui| {
                    widgets::program_icon(ui, widgets::Program::new(p.exe.as_deref(), &p.name));
                    line(ui, &p.name, &reports::date_time(p.first));
                });
            }
            more(ui, report.new_programs.len());
            ui.add_space(8.0);
            ui.label(widgets::strong("Alerts by kind").size(16.0));
            ui.add_space(2.0);
            if report.alerts.is_empty() {
                ui.label(widgets::muted("No alerts."));
            }
            for (kind, n) in report.alerts.iter().take(LIST_ROWS) {
                line(ui, kind, &n.to_string());
            }
        });
        card(&mut columns[1], |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(widgets::strong("Internet outages").size(16.0));
            ui.add_space(2.0);
            if report.outages.is_empty() {
                ui.label(widgets::muted(
                    "No outages were detected. Outages are found by the internet tests \
                     (Internet page), when they are on.",
                ));
            }
            for o in report.outages.iter().take(LIST_ROWS) {
                let lasted = if o.end.is_some() {
                    format!(
                        "{}, {}",
                        reports::duration(o.seconds),
                        o.cause.to_lowercase()
                    )
                } else {
                    format!("still going, {}", o.cause.to_lowercase())
                };
                ui.horizontal(|ui| {
                    ui.label(reports::date_time(o.start));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(lasted).color(theme::WARNING).size(12.5));
                    });
                });
            }
            more(ui, report.outages.len());
            ui.add_space(8.0);
            ui.label(widgets::strong("New devices on the network").size(16.0));
            ui.add_space(2.0);
            if report.new_devices.is_empty() {
                ui.label(widgets::muted("No new devices."));
            }
            for d in report.new_devices.iter().take(LIST_ROWS) {
                let name = if d.address.is_empty() {
                    d.name.clone()
                } else {
                    format!("{} ({})", d.name, d.address)
                };
                line(ui, &name, &reports::date_time(d.first));
            }
            more(ui, report.new_devices.len());
        });
    });
    ui.add_space(8.0);

    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(widgets::strong("Connections").size(16.0));
        ui.label(format!(
            "{} connections from {} programs to {} addresses were recorded. The firewall \
             blocked {} attempts{}.",
            report.connections,
            report.connection_programs,
            report.connection_addresses,
            report.blocked_attempts,
            if report.blocked_programs.is_empty() {
                String::new()
            } else {
                format!(" from {}", report.blocked_programs.join(", "))
            }
        ));
        for note in &report.notes {
            ui.label(widgets::small(note.as_str()));
        }
        ui.label(widgets::small(format!(
            "Made {}.",
            reports::date_time(report.made_at)
        )));
    });
}

/// A left or right arrow for stepping through periods.
pub(crate) fn arrow(has_icons: bool, back: bool) -> RichText {
    match (has_icons, back) {
        (true, true) => RichText::new("\u{E76B}").family(theme::icons()).size(12.0),
        (true, false) => RichText::new("\u{E76C}").family(theme::icons()).size(12.0),
        (false, true) => RichText::new("<"),
        (false, false) => RichText::new(">"),
    }
}

/// A name on the left and a value on the right.
fn line(ui: &mut Ui, name: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.add(egui::Label::new(name).truncate());
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new(value).color(MUTED).size(12.5));
        });
    });
}

fn more(ui: &mut Ui, count: usize) {
    if count > LIST_ROWS {
        ui.label(widgets::small(format!("and {} more", count - LIST_ROWS)));
    }
}

fn totals_list(ui: &mut Ui, rows: &[BreakdownRow], empty: &str) {
    if rows.is_empty() {
        ui.add(egui::Label::new(widgets::muted(empty)).wrap());
        return;
    }
    let most = rows.first().map_or(1, BreakdownRow::total).max(1);
    for r in rows.iter().take(LIST_ROWS) {
        ui.horizontal(|ui| {
            let label = ui.add(egui::Label::new(r.label.as_str()).truncate());
            if !r.detail.is_empty() {
                label.on_hover_text(r.detail.as_str());
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new(format::bytes(r.total()))
                        .color(MUTED)
                        .size(12.5),
                );
            });
        });
        widgets::split_bar(
            ui,
            r.total() as f32 / most as f32,
            r.total_down as f64,
            r.total_up as f64,
        );
        ui.add_space(2.0);
    }
}

/// Stacked bars of each day's download and upload.
fn day_chart(ui: &mut Ui, report: &Report) {
    let height = 170.0;
    let (response, painter) =
        ui.allocate_painter(Vec2::new(ui.available_width(), height), Sense::hover());
    let full = response.rect;
    let plot = Rect::from_min_max(
        Pos2::new(full.left() + 62.0, full.top() + 6.0),
        Pos2::new(full.right(), full.bottom() - 20.0),
    );
    let most = report.days.iter().map(|d| d.down + d.up).max().unwrap_or(0);
    if most == 0 {
        painter.text(
            plot.center(),
            Align2::CENTER_CENTER,
            "No data recorded in this period",
            FontId::proportional(13.0),
            FAINT,
        );
        return;
    }
    let top = tidy_max(most);
    for step in 0..=4 {
        let value = top as f64 * f64::from(step) / 4.0;
        let y = plot.bottom() - (value / top as f64) as f32 * plot.height();
        painter.hline(
            plot.x_range(),
            y,
            Stroke::new(1.0, BORDER.gamma_multiply(0.7)),
        );
        painter.text(
            Pos2::new(plot.left() - 10.0, y),
            Align2::RIGHT_CENTER,
            format::bytes(value as u64),
            FontId::proportional(11.0),
            FAINT,
        );
    }
    let n = report.days.len().max(1);
    let slot = plot.width() / n as f32;
    let label_every = if n > 14 { 3 } else { 1 };
    let mut hovered = None;
    for (i, d) in report.days.iter().enumerate() {
        let x = plot.left() + slot * i as f32;
        let bar = Rect::from_min_max(
            Pos2::new(x + slot * 0.15, plot.top()),
            Pos2::new(x + slot * 0.85, plot.bottom()),
        );
        let scale = |b: u64| b as f32 / top as f32 * plot.height();
        let down_h = scale(d.down);
        let up_h = scale(d.up);
        let down = Rect::from_min_max(
            Pos2::new(bar.left(), plot.bottom() - down_h),
            Pos2::new(bar.right(), plot.bottom()),
        );
        let up = Rect::from_min_max(
            Pos2::new(bar.left(), plot.bottom() - down_h - up_h),
            Pos2::new(bar.right(), plot.bottom() - down_h),
        );
        painter.rect_filled(down, CornerRadius::same(2), theme::DOWN);
        painter.rect_filled(up, CornerRadius::same(2), theme::UP);
        if i % label_every == 0 {
            painter.text(
                Pos2::new(bar.center().x, plot.bottom() + 10.0),
                Align2::CENTER_CENTER,
                &d.label,
                FontId::proportional(11.0),
                FAINT,
            );
        }
        if response
            .hover_pos()
            .is_some_and(|p| p.x >= x && p.x < x + slot && plot.y_range().contains(p.y))
        {
            hovered = Some(d);
        }
    }
    if let Some(d) = hovered {
        response.on_hover_text(format!(
            "{}\n↓ {}\n↑ {}",
            reports::date_time(d.start + 1)
                .split(',')
                .next()
                .unwrap_or_default(),
            format::bytes(d.down),
            format::bytes(d.up)
        ));
    }
}

/// Round up to 1, 2 or 5 times a power of 1024 times a power of ten.
fn tidy_max(peak: u64) -> u64 {
    let mut unit: u64 = 1024;
    loop {
        for step in [1, 2, 5, 10, 20, 50, 100, 200, 500] {
            if peak <= unit.saturating_mul(step) {
                return unit.saturating_mul(step);
            }
        }
        if unit > u64::MAX / 1024 {
            return peak;
        }
        unit *= 1024;
    }
}

#[cfg(test)]
mod tests {
    use super::tidy_max;

    #[test]
    fn chart_axis_is_tidy() {
        assert_eq!(tidy_max(1), 1024);
        assert_eq!(tidy_max(3000), 5 * 1024);
        assert_eq!(tidy_max(600 * 1024), 1024 * 1024);
    }
}
