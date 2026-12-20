//! Internet: connection quality over time — speed, latency, loss, DNS — and
//! what it says about the connection and the provider.

use std::sync::Arc;
use std::time::Duration;

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontId, Layout, Pos2, Rect, RichText, Sense,
    Stroke, StrokeKind, Ui, Vec2,
};
use wiresight_collect::quality::analysis::{
    Bucket, Dip, Heatmap, Line, OutageKind, Report, Tone, duration_text,
};
use wiresight_collect::quality::probe::{path_findings, role_phrase};
use wiresight_collect::quality::speed::Grade;
use wiresight_collect::quality::time::{self as qtime, WEEKDAYS};
use wiresight_collect::quality::{
    self, HopRole, QualityEvent, Record, Resolver, Role, Service, SpeedServer, Status, Target,
    TargetKind, Test, TestKind, TestPlan,
};

use crate::app::{App, View};
use crate::format;
use crate::theme;
use crate::widgets::{self, card};
use wiresight_collect::alerting::{External, ExternalKind};

/// Rows shown in the history list.
const HISTORY_ROWS: usize = 200;

/// A part of the Internet page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Tab {
    /// Key facts, the charts and every result.
    #[default]
    Dashboard,
    /// Speed, delay and loss.
    Speed,
    /// This PC's DNS, the DNS check and the provider comparison.
    Dns,
    Route,
    Outages,
}

impl Tab {
    const ALL: [Tab; 5] = [
        Tab::Dashboard,
        Tab::Speed,
        Tab::Dns,
        Tab::Route,
        Tab::Outages,
    ];

    fn label(self) -> &'static str {
        match self {
            Tab::Dashboard => "Dashboard",
            Tab::Speed => "Speed & delay",
            Tab::Dns => "DNS",
            Tab::Route => "Route",
            Tab::Outages => "Outages",
        }
    }
}

/// A part of the DNS tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum DnsPart {
    /// The scheduled DNS test: which server to use.
    #[default]
    Mine,
    /// What your DNS servers really do.
    Check,
    /// Public DNS providers compared.
    Providers,
}

impl DnsPart {
    const ALL: [DnsPart; 3] = [DnsPart::Mine, DnsPart::Check, DnsPart::Providers];

    fn label(self) -> &'static str {
        match self {
            DnsPart::Mine => "My DNS",
            DnsPart::Check => "DNS check",
            DnsPart::Providers => "Compare providers",
        }
    }
}

/// State of this feature kept by the app: background services, results
/// and anything the page needs between frames.
#[derive(Debug, Default)]
pub(crate) struct Page {
    service: Option<Service>,
    error: Option<String>,
    generation: u64,
    status: Status,
    report: Arc<Report>,
    /// Settings last handed to the service.
    applied: Option<quality::Config>,
    event_seq: u64,
    tab: Tab,
    dns_part: DnsPart,
    plan: TestPlan,
    new_target: (String, String),
    new_resolver: (String, String),
    names_text: Option<String>,
    confirm_clear: bool,
    /// On-demand DNS tools.
    pub(crate) tools: crate::views::dns_tools::Tools,
    /// Period shown on the dashboard.
    pub(super) range: quality::dashboard::Range,
    new_web: (String, String),
}

/// For the screenshot tour: show the tab a step is named after.
pub(crate) fn tour_tab(page: &mut Page, step: &str) {
    (page.tab, page.dns_part) = match step {
        "internet-dnscheck" => (Tab::Dns, DnsPart::Check),
        "internet-providers" => (Tab::Dns, DnsPart::Providers),
        _ => (Tab::Dashboard, DnsPart::Mine),
    };
}

impl Page {
    pub(crate) fn new(ctx: &egui::Context, prefs: &crate::prefs::Prefs) -> Self {
        let ctx = ctx.clone();
        let (service, error) = match Service::spawn(
            prefs.quality.clone(),
            wiresight_collect::data_dir(),
            move || ctx.request_repaint(),
        ) {
            Ok(s) => (Some(s), None),
            Err(e) => (None, Some(e.to_string())),
        };
        Page {
            tools: crate::views::dns_tools::Tools::load(),
            applied: Some(prefs.quality.clone()),
            service,
            error,
            plan: TestPlan {
                latency: true,
                path: true,
                dns: true,
                speed: false,
            },
            ..Default::default()
        }
    }
}

fn tone_color(tone: Tone) -> Color32 {
    match tone {
        Tone::Good => theme::ok(),
        Tone::Neutral => theme::notice(),
        Tone::Warning => theme::warning(),
        Tone::Bad => theme::alert(),
    }
}

/// "Mon 14 Dec, 20:05" in the time zone of the result.
pub(super) fn when(at: u64, tz: i32) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let l = qtime::local(at, tz);
    format!(
        "{} {} {}, {:02}:{:02}",
        WEEKDAYS[usize::from(l.weekday) % 7],
        l.day,
        MONTHS[(l.month as usize + 11) % 12],
        l.hour,
        l.minute
    )
}

pub(super) fn mbps(v: f32) -> String {
    if v >= 10.0 {
        format!("{v:.0}")
    } else {
        format!("{v:.1}")
    }
}

pub(super) fn ms(v: f32) -> String {
    if v >= 10.0 {
        format!("{v:.0} ms")
    } else {
        format!("{v:.1} ms")
    }
}

pub(super) fn pct(fraction: f32) -> String {
    let p = fraction * 100.0;
    if p > 0.0 && p < 10.0 {
        format!("{p:.1}%")
    } else {
        format!("{p:.0}%")
    }
}

pub(super) fn dash() -> RichText {
    RichText::new("–").color(theme::faint())
}

fn opt_ms(v: Option<f32>) -> RichText {
    v.map_or_else(dash, |v| RichText::new(ms(v)))
}

pub(super) fn heading(text: &str) -> RichText {
    RichText::new(text)
        .size(12.0)
        .family(theme::semibold())
        .color(theme::muted())
}

pub(super) fn card_title(ui: &mut Ui, title: &str, note: &str) {
    ui.horizontal(|ui| {
        ui.label(widgets::strong(title).size(16.0));
        if !note.is_empty() {
            ui.label(widgets::small(note));
        }
    });
    ui.add_space(4.0);
}

/// Heading of one part of a tab that stacks several.
fn part_heading(ui: &mut Ui, title: &str, note: &str) {
    ui.add_space(18.0);
    ui.horizontal(|ui| {
        ui.label(widgets::strong(title).size(19.0));
        ui.label(widgets::muted(note));
    });
    ui.add_space(6.0);
}

/// A tidy axis maximum: 1, 2, 2.5 or 5 times a power of ten.
fn nice_max(peak: f64) -> f64 {
    if peak <= 0.0 || !peak.is_finite() {
        return 1.0;
    }
    let power = 10f64.powf(peak.log10().floor());
    for step in [1.0, 2.0, 2.5, 5.0, 10.0] {
        if peak <= power * step {
            return power * step;
        }
    }
    power * 10.0
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Color32::from_rgb(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()))
}

/// Good-to-bad colour for a position 0 (bad) to 1 (good).
pub(super) fn quality_color(t: f32) -> Color32 {
    if t < 0.5 {
        lerp_color(theme::alert(), theme::warning(), t * 2.0)
    } else {
        lerp_color(theme::warning(), theme::ok(), (t - 0.5) * 2.0)
    }
}

fn grade_color(grade: Grade) -> Color32 {
    match grade {
        Grade::APlus | Grade::A => theme::ok(),
        Grade::B => theme::incoming(),
        Grade::C => theme::warning(),
        Grade::D | Grade::F => theme::alert(),
    }
}

/// A line on a time chart.
struct Series {
    label: String,
    color: Color32,
    /// `(unix seconds, value)`, in time order.
    points: Vec<(u64, f32)>,
    /// One dot per point (separate tests) instead of a line.
    dots: bool,
}

/// Lines over time with a value axis from zero, hover read-out, an
/// optional reference line (such as the plan's speed), and breaks where
/// points are further apart than `gap` seconds.
#[allow(clippy::too_many_arguments)]
fn time_chart(
    ui: &mut Ui,
    series: &[Series],
    start: u64,
    end: u64,
    unit: &str,
    height: f32,
    reference: Option<(f32, String)>,
    gap: u64,
) {
    let (response, painter) =
        ui.allocate_painter(Vec2::new(ui.available_width(), height), Sense::hover());
    let full = response.rect;
    let plot = Rect::from_min_max(
        Pos2::new(full.left() + 56.0, full.top() + 8.0),
        Pos2::new(full.right() - 8.0, full.bottom() - 22.0),
    );
    let span = end.saturating_sub(start).max(1) as f64;
    let peak = series
        .iter()
        .flat_map(|s| s.points.iter().map(|p| f64::from(p.1)))
        .chain(reference.iter().map(|r| f64::from(r.0)))
        .fold(0.0, f64::max);
    let max = nice_max(peak * 1.05);
    let x_of =
        |t: u64| plot.left() + ((t.saturating_sub(start)) as f64 / span) as f32 * plot.width();
    let y_of = |v: f32| plot.bottom() - (f64::from(v) / max) as f32 * plot.height();

    // Gridlines on round numbers: 2 splits in four, 1, 2.5 and 5 in five.
    let lead = max / 10f64.powf(max.log10().floor());
    let steps = if (lead - 2.0).abs() < 1e-6 { 4 } else { 5 };
    for step in 0..=steps {
        let value = max * f64::from(step) / f64::from(steps);
        let y = y_of(value as f32);
        painter.hline(
            plot.x_range(),
            y,
            Stroke::new(1.0, theme::border().gamma_multiply(0.7)),
        );
        let text = if max < 10.0 {
            format!("{value:.1} {unit}")
        } else {
            format!("{value:.0} {unit}")
        };
        painter.text(
            Pos2::new(plot.left() - 8.0, y),
            Align2::RIGHT_CENTER,
            text,
            FontId::proportional(11.0),
            theme::faint(),
        );
    }
    // Day ticks at local midnight, thinned to fit.
    let tz = qtime::offset_at(end);
    let days = span / 86_400.0;
    let every = if days <= 8.0 {
        1
    } else if days <= 31.0 {
        7
    } else {
        14
    };
    let first_midnight = {
        let local = start as i64 + i64::from(tz) * 60;
        let next = (local.div_euclid(86_400) + 1) * 86_400;
        (next - i64::from(tz) * 60).max(0) as u64
    };
    let mut t = first_midnight;
    let mut n = 0;
    while t < end {
        let x = x_of(t);
        painter.vline(
            x,
            plot.y_range(),
            Stroke::new(1.0, theme::border().gamma_multiply(0.4)),
        );
        if n % every == 0 {
            let l = qtime::local(t, tz);
            let label = if days <= 8.0 {
                WEEKDAYS[usize::from(l.weekday) % 7].to_owned()
            } else {
                format!("{}/{}", l.day, l.month)
            };
            painter.text(
                Pos2::new(x + 3.0, plot.bottom() + 4.0),
                Align2::LEFT_TOP,
                label,
                FontId::proportional(11.0),
                theme::faint(),
            );
        }
        t += 86_400;
        n += 1;
    }

    if series.iter().all(|s| s.points.is_empty()) {
        painter.text(
            plot.center(),
            Align2::CENTER_CENTER,
            "No results in this period yet",
            FontId::proportional(13.0),
            theme::faint(),
        );
        return;
    }
    let clip = painter.with_clip_rect(plot.expand(4.0));
    if let Some((value, label)) = &reference {
        let y = y_of(*value);
        clip.hline(
            plot.x_range(),
            y,
            Stroke::new(1.0, theme::muted().gamma_multiply(0.7)),
        );
        clip.text(
            Pos2::new(plot.right() - 4.0, y - 2.0),
            Align2::RIGHT_BOTTOM,
            label,
            FontId::proportional(11.0),
            theme::muted(),
        );
    }
    for s in series {
        let mut run: Vec<Pos2> = Vec::new();
        let mut last: Option<u64> = None;
        for &(t, v) in &s.points {
            if last.is_some_and(|l| t.saturating_sub(l) > gap) && !run.is_empty() {
                clip.line(std::mem::take(&mut run), Stroke::new(1.8, s.color));
            }
            last = Some(t);
            if s.dots {
                clip.circle_filled(Pos2::new(x_of(t), y_of(v)), 2.6, s.color);
            } else {
                run.push(Pos2::new(x_of(t), y_of(v)));
            }
        }
        if run.len() > 1 {
            clip.line(run, Stroke::new(1.8, s.color));
        }
    }

    if let Some(pointer) = response.hover_pos().filter(|p| plot.contains(*p)) {
        let nearest = series
            .iter()
            .flat_map(|s| s.points.iter().map(|p| p.0))
            .min_by(|a, b| {
                (x_of(*a) - pointer.x)
                    .abs()
                    .total_cmp(&(x_of(*b) - pointer.x).abs())
            });
        if let Some(t) = nearest.filter(|t| (x_of(*t) - pointer.x).abs() < 24.0) {
            let x = x_of(t);
            painter.vline(
                x,
                plot.y_range(),
                Stroke::new(1.0, theme::muted().gamma_multiply(0.6)),
            );
            let mut text = when(t, qtime::offset_at(t));
            for s in series {
                if let Some(&(pt, v)) = s.points.iter().min_by_key(|p| p.0.abs_diff(t))
                    && pt.abs_diff(t) <= gap / 2
                {
                    painter.circle_filled(Pos2::new(x_of(pt), y_of(v)), 3.5, s.color);
                    let value = if v < 10.0 {
                        format!("{v:.1}")
                    } else {
                        format!("{v:.0}")
                    };
                    text.push_str(&format!("\n{}: {value} {unit}", s.label));
                }
            }
            let galley = painter.layout_no_wrap(text, FontId::proportional(12.0), theme::text());
            let size = galley.size() + Vec2::new(20.0, 14.0);
            let left = if x + 12.0 + size.x > plot.right() {
                x - 12.0 - size.x
            } else {
                x + 12.0
            };
            let tip = Rect::from_min_size(Pos2::new(left, plot.top() + 4.0), size);
            painter.rect_filled(tip, CornerRadius::same(8), theme::surface());
            painter.rect_stroke(
                tip,
                CornerRadius::same(8),
                Stroke::new(1.0, theme::border()),
                StrokeKind::Inside,
            );
            painter.galley(tip.min + Vec2::new(10.0, 7.0), galley, theme::text());
        }
    }
    // Legend.
    ui.horizontal(|ui| {
        ui.add_space(56.0);
        for s in series {
            widgets::dot(ui, s.color);
            ui.label(widgets::small(s.label.as_str()));
            ui.add_space(8.0);
        }
    });
}

/// Loss per hour as red bars under the delay chart.
fn loss_strip(ui: &mut Ui, buckets: &[Bucket], start: u64, end: u64) {
    let (response, painter) =
        ui.allocate_painter(Vec2::new(ui.available_width(), 42.0), Sense::hover());
    let full = response.rect;
    let plot = Rect::from_min_max(
        Pos2::new(full.left() + 56.0, full.top() + 2.0),
        Pos2::new(full.right() - 8.0, full.bottom() - 2.0),
    );
    painter.rect_filled(
        plot,
        CornerRadius::same(3),
        theme::border().gamma_multiply(0.25),
    );
    painter.text(
        Pos2::new(plot.left() - 8.0, plot.center().y),
        Align2::RIGHT_CENTER,
        "loss",
        FontId::proportional(11.0),
        theme::faint(),
    );
    let span = end.saturating_sub(start).max(1) as f32;
    let width = (plot.width() / buckets.len().max(1) as f32).max(1.0);
    // Full height at 10% loss or more.
    for b in buckets {
        let Some(loss) = b.loss.filter(|l| *l > 0.0) else {
            continue;
        };
        let x = plot.left() + (b.start.saturating_sub(start)) as f32 / span * plot.width();
        let h = (loss / 0.1).clamp(0.08, 1.0) * plot.height();
        let color = if loss >= 0.99 {
            theme::alert()
        } else {
            theme::warning()
        };
        painter.rect_filled(
            Rect::from_min_max(
                Pos2::new(x, plot.bottom() - h),
                Pos2::new(x + width, plot.bottom()),
            ),
            0,
            color,
        );
    }
    if let Some(pointer) = response.hover_pos().filter(|p| plot.contains(*p)) {
        let t = start + ((pointer.x - plot.left()) / plot.width() * span) as u64;
        if let Some(b) = buckets.iter().find(|b| t >= b.start && t < b.start + 3600) {
            let text = match b.loss {
                Some(l) => format!(
                    "{}: {} loss",
                    when(b.start, qtime::offset_at(b.start)),
                    pct(l)
                ),
                None => "No pings this hour".into(),
            };
            response.on_hover_text_at_pointer(text);
        }
    }
}

/// Weekday-by-hour grid. Colours run from bad to good within the values
/// shown; empty cells do not have enough results yet.
fn heatmap_view(ui: &mut Ui, map: &Heatmap, higher_is_better: bool, unit: &str, what: &str) {
    let label_w = 40.0;
    let cell_h = 22.0;
    let width = ui.available_width();
    let cell_w = ((width - label_w) / 24.0).max(8.0);
    let (response, painter) =
        ui.allocate_painter(Vec2::new(width, cell_h * 7.0 + 20.0), Sense::hover());
    let origin = response.rect.min;
    let range = map.range();
    for (day, name) in WEEKDAYS.iter().enumerate() {
        let y = origin.y + day as f32 * cell_h;
        painter.text(
            Pos2::new(origin.x, y + cell_h / 2.0),
            Align2::LEFT_CENTER,
            *name,
            FontId::proportional(11.5),
            theme::muted(),
        );
        for hour in 0..24 {
            let rect = Rect::from_min_size(
                Pos2::new(origin.x + label_w + hour as f32 * cell_w, y),
                Vec2::new(cell_w - 2.0, cell_h - 2.0),
            );
            let cell = map.cell(day, hour);
            let color = match (cell.value, range) {
                (Some(v), Some((lo, hi))) => {
                    let t = if hi > lo { (v - lo) / (hi - lo) } else { 1.0 };
                    quality_color(if higher_is_better { t } else { 1.0 - t })
                }
                _ if cell.samples > 0 => theme::border().gamma_multiply(0.9),
                _ => theme::border().gamma_multiply(0.4),
            };
            painter.rect_filled(rect, CornerRadius::same(3), color);
        }
    }
    for hour in (0..24).step_by(3) {
        painter.text(
            Pos2::new(
                origin.x + label_w + hour as f32 * cell_w,
                origin.y + cell_h * 7.0 + 3.0,
            ),
            Align2::LEFT_TOP,
            if hour == 0 {
                "0h".to_owned()
            } else {
                format!("{hour}h")
            },
            FontId::proportional(11.0),
            theme::faint(),
        );
    }
    if let Some(pointer) = response.hover_pos() {
        let col = ((pointer.x - origin.x - label_w) / cell_w).floor();
        let row = ((pointer.y - origin.y) / cell_h).floor();
        if (0.0..24.0).contains(&col) && (0.0..7.0).contains(&row) {
            let (day, hour) = (row as usize, col as usize);
            let cell = map.cell(day, hour);
            let slot = format!(
                "{} {}",
                WEEKDAYS[day],
                qtime::hours_label(hour as u8, hour as u8 + 1)
            );
            let text = match cell.value {
                Some(v) => format!(
                    "{slot}\n{} {unit} on average\n{} {what} on {} day{}",
                    if v < 10.0 {
                        format!("{v:.1}")
                    } else {
                        format!("{v:.0}")
                    },
                    cell.samples,
                    cell.days,
                    if cell.days == 1 { "" } else { "s" }
                ),
                None => format!(
                    "{slot}\nNot enough results yet ({} of {} needed)",
                    cell.samples, map.min_samples
                ),
            };
            response.on_hover_text_at_pointer(text);
        }
    }
    ui.horizontal(|ui| {
        ui.add_space(label_w);
        let (bad, good) = if higher_is_better {
            ("slower", "faster")
        } else {
            ("more delay", "less delay")
        };
        ui.label(widgets::small(bad));
        let (rect, _) = ui.allocate_exact_size(Vec2::new(120.0, 8.0), Sense::hover());
        let steps = 24;
        for i in 0..steps {
            let t = i as f32 / (steps - 1) as f32;
            let w = rect.width() / steps as f32;
            ui.painter().rect_filled(
                Rect::from_min_size(
                    Pos2::new(rect.left() + i as f32 * w, rect.top()),
                    Vec2::new(w + 0.5, 8.0),
                ),
                0,
                quality_color(t),
            );
        }
        ui.label(widgets::small(good));
        if let Some((lo, hi)) = range {
            ui.add_space(10.0);
            ui.label(widgets::small(format!(
                "{} to {} {unit}",
                if lo < 10.0 {
                    format!("{lo:.1}")
                } else {
                    format!("{lo:.0}")
                },
                if hi < 10.0 {
                    format!("{hi:.1}")
                } else {
                    format!("{hi:.0}")
                },
            )));
        }
    });
}

fn summary_lines(ui: &mut Ui, lines: &[Line]) {
    for line in lines {
        ui.horizontal_top(|ui| {
            ui.add_space(2.0);
            ui.vertical(|ui| {
                ui.add_space(4.0);
                widgets::dot(ui, tone_color(line.tone));
            });
            ui.add(egui::Label::new(line.text.as_str()).wrap());
        });
    }
}

fn dip_list(ui: &mut Ui, dips: &[Dip], what: &str, higher_is_better: bool) {
    if dips.is_empty() {
        ui.label(widgets::small(format!(
            "No regular {what} dips found. Dips are reported once an hour has results from at \
             least two different days."
        )));
        return;
    }
    for dip in dips.iter().take(4) {
        let text = if higher_is_better {
            format!(
                "About {:.0}% slower on {} ({:.0} instead of {:.0} Mbps).",
                dip.change * 100.0,
                dip.when(),
                dip.level,
                dip.baseline
            )
        } else {
            format!(
                "About {:.0}% more delay on {} ({:.0} instead of {:.0} ms).",
                dip.change * 100.0,
                dip.when(),
                dip.level,
                dip.baseline
            )
        };
        ui.horizontal(|ui| {
            widgets::dot(ui, theme::warning());
            ui.label(text);
        });
    }
}

/// One line describing a result, for the history list.
fn describe(record: &Record) -> (String, String) {
    match &record.test {
        Test::Latency(l) => {
            let internet = quality::analysis::internet_latency(l);
            let loss = quality::analysis::internet_loss(l);
            let gateway = quality::analysis::gateway_latency(l);
            let mut text = match (internet, loss) {
                (Some(m), Some(loss)) => format!("internet {} · {} loss", ms(m), pct(loss)),
                (None, Some(_)) => "no answer from the internet".into(),
                _ => "no internet targets".into(),
            };
            if let Some(g) = gateway {
                text.push_str(&format!(" · router {}", ms(g)));
            }
            if l.dns_ok == Some(false) {
                text.push_str(" · DNS failed");
            }
            if !l.web.is_empty() {
                let times: Vec<f32> = l
                    .web
                    .iter()
                    .filter(|w| w.ok())
                    .filter_map(|w| w.total_ms)
                    .collect();
                let failed = l.web.len() - times.len();
                if let Some(avg) = quality::stats::mean_f32(&times) {
                    text.push_str(&format!(" · web {}", ms(avg)));
                }
                if failed > 0 {
                    text.push_str(&format!(" · {failed} web check(s) failed"));
                }
            }
            ("Ping".into(), text)
        }
        Test::Path(p) => (
            "Route".into(),
            format!(
                "{} hops to {}{}",
                p.hops.len(),
                p.target,
                if p.reached { "" } else { " (not reached)" }
            ),
        ),
        Test::Dns(d) => {
            let best = d
                .resolvers
                .iter()
                .filter(|r| r.uncached.ok())
                .min_by(|a, b| a.uncached.median.total_cmp(&b.uncached.median));
            (
                "DNS".into(),
                match best {
                    Some(b) => format!(
                        "{} servers · fastest {} ({})",
                        d.resolvers.len(),
                        b.name,
                        ms(b.uncached.median)
                    ),
                    None => format!("{} servers · none answered", d.resolvers.len()),
                },
            )
        }
        Test::Speed(s) => {
            let mut text = match (s.down_mbps, s.up_mbps) {
                (Some(d), Some(u)) => format!("{} / {} Mbps", mbps(d), mbps(u)),
                (Some(d), None) => format!("{} Mbps down", mbps(d)),
                _ => "no result".into(),
            };
            if let Some(b) = s.bloat_ms() {
                text.push_str(&format!(" · grade {}", Grade::from_bloat(b).label()));
            }
            text.push_str(&format!(" · {}", format::bytes(s.bytes)));
            if let Some(e) = &s.error {
                text.push_str(&format!(" · {e}"));
            }
            ("Speed".into(), text)
        }
    }
}

impl App {
    pub(crate) fn internet(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.heading("Internet");
                ui.label(widgets::muted(
                    "How good your connection is, and when it is not",
                ));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                self.run_menu(ui);
            });
        });
        ui.add_space(10.0);
        if let Some(e) = &self.internet_page.error {
            ui.label(
                RichText::new(format!("Internet tests could not start: {e}")).color(theme::alert()),
            );
            return;
        }
        self.schedule_strip(ui);
        self.progress_card(ui);
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            for tab in Tab::ALL {
                ui.selectable_value(&mut self.internet_page.tab, tab, tab.label());
            }
        });
        ui.add_space(8.0);
        let report = self.internet_page.report.clone();
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width(ui.available_width() - 12.0);
                match self.internet_page.tab {
                    Tab::Dashboard => self.internet_overview(ui, &report),
                    Tab::Speed => {
                        self.internet_speed(ui, &report);
                        part_heading(ui, "Delay & loss", "how quickly and reliably it answers");
                        internet_latency(ui, &report);
                    }
                    Tab::Dns => self.internet_dns_tab(ui, &report),
                    Tab::Route => internet_route(ui, &report),
                    Tab::Outages => internet_outages(ui, &report),
                }
            });
    }

    /// The Dashboard tab: key facts, the charts, then every result.
    fn internet_overview(&mut self, ui: &mut Ui, report: &Report) {
        self.internet_summary(ui, report);
        part_heading(ui, "Charts", "pick a period; hover for exact values");
        self.internet_dashboard(ui, report);
        ui.add_space(14.0);
        egui::CollapsingHeader::new(widgets::strong("All test results"))
            .id_salt("internet-history")
            .show(ui, |ui| self.internet_history(ui, report));
    }

    /// The DNS tab, with a small switch between its parts.
    fn internet_dns_tab(&mut self, ui: &mut Ui, report: &Report) {
        ui.horizontal(|ui| {
            for part in DnsPart::ALL {
                ui.selectable_value(&mut self.internet_page.dns_part, part, part.label());
            }
        });
        ui.add_space(6.0);
        match self.internet_page.dns_part {
            DnsPart::Mine => internet_dns(ui, report),
            DnsPart::Check => self.internet_dns_check(ui),
            DnsPart::Providers => self.internet_providers(ui),
        }
    }

    fn run_menu(&mut self, ui: &mut Ui) {
        let running = self.internet_page.status.running.is_some();
        if running
            && ui
                .button("Stop")
                .on_hover_text("Stop the test that is running and any waiting")
                .clicked()
            && let Some(s) = &self.internet_page.service
        {
            s.cancel();
        }
        ui.menu_button(RichText::new("Run test now").strong(), |ui| {
            ui.set_min_width(330.0);
            let plan = &mut self.internet_page.plan;
            for (kind, on) in [
                (TestKind::Latency, &mut plan.latency),
                (TestKind::Path, &mut plan.path),
                (TestKind::Dns, &mut plan.dns),
                (TestKind::Speed, &mut plan.speed),
            ] {
                ui.checkbox(on, kind.label());
                ui.label(widgets::small(kind.describe()));
            }
            let c = &self.prefs.quality.speed;
            if plan.speed {
                ui.label(
                    widgets::small(format!(
                        "The speed test moves up to {} MB each way{}.",
                        c.max_mb,
                        if c.upload { "" } else { " (download only)" }
                    ))
                    .color(theme::warning()),
                );
            }
            ui.separator();
            let plan = *plan;
            if ui
                .add_enabled(!plan.is_empty(), egui::Button::new("Run"))
                .clicked()
            {
                if let Some(s) = &self.internet_page.service {
                    s.run_now(plan);
                }
                ui.close();
            }
        });
    }

    fn schedule_strip(&mut self, ui: &mut Ui) {
        let status = &self.internet_page.status;
        if !self.prefs.quality.enabled {
            let mut open = false;
            ui.horizontal_wrapped(|ui| {
                widgets::dot(ui, theme::faint());
                ui.label(widgets::muted(
                    "Scheduled tests are off: nothing is sent unless you press Run test now.",
                ));
                open = ui.link("Set up scheduled tests").clicked();
            });
            if open {
                self.view = View::Settings;
                self.settings_section = crate::views::settings::Section::Internet;
            }
            return;
        }
        let now = App::wall_clock();
        let parts: Vec<String> = TestKind::ALL
            .iter()
            .filter_map(|k| {
                let next = status.next[k.index()]?;
                let mut text = if next.due <= now {
                    format!("{} due", k.label().to_lowercase())
                } else {
                    format!(
                        "{} in {}",
                        k.label().to_lowercase(),
                        format::age(next.due - now)
                    )
                };
                if let Some(reason) = next.held {
                    text.push_str(&format!(" (waiting: {})", reason.describe()));
                }
                Some(text)
            })
            .collect();
        ui.horizontal_wrapped(|ui| {
            widgets::dot(ui, theme::ok());
            ui.label(widgets::muted(if parts.is_empty() {
                "Scheduled tests are on, but every test type is off.".to_owned()
            } else {
                format!("Scheduled: {}.", parts.join(" · "))
            }));
        });
    }

    fn progress_card(&mut self, ui: &mut Ui) {
        let status = &self.internet_page.status;
        let Some(running) = &status.running else {
            if !status.queued.is_empty() {
                ui.label(widgets::small(format!(
                    "Waiting to run: {}",
                    status
                        .queued
                        .iter()
                        .map(|k| k.label())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
            return;
        };
        ui.add_space(6.0);
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(widgets::strong(format!("{} test", running.kind.label())).size(15.0));
                ui.label(widgets::muted(running.step.as_str()));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(widgets::small(format!(
                        "{} · {}",
                        if running.manual {
                            "started by you"
                        } else {
                            "scheduled"
                        },
                        format::age(App::wall_clock().saturating_sub(running.started))
                    )));
                });
            });
            widgets::bar(ui, running.fraction, theme::accent());
            if let Some(live) = running.live {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let big = |ui: &mut Ui, label: &str, value: String, color: Color32| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            widgets::caption(ui, label);
                            ui.label(
                                RichText::new(value)
                                    .size(26.0)
                                    .family(theme::semibold())
                                    .color(color),
                            );
                        });
                        ui.add_space(24.0);
                    };
                    big(
                        ui,
                        "Download",
                        live.down_mbps
                            .map_or("–".into(), |v| format!("{} Mbps", mbps(v))),
                        theme::incoming(),
                    );
                    big(
                        ui,
                        "Upload",
                        live.up_mbps
                            .map_or("–".into(), |v| format!("{} Mbps", mbps(v))),
                        theme::outgoing(),
                    );
                    big(
                        ui,
                        "Delay now",
                        live.latency_ms.map_or("–".into(), ms),
                        theme::text(),
                    );
                });
            }
        });
    }

    fn internet_summary(&mut self, ui: &mut Ui, report: &Report) {
        let now = App::wall_clock();
        let s = if report.speed_30d.tests > 0 {
            &report.speed_30d
        } else {
            &report.speed_7d
        };
        let l = &report.latency_7d;
        // Delay, loss and the charts are in the dashboard below, so not here.
        ui.columns(3, |columns| {
            let (value, detail) = match (s.down_avg, s.up_avg) {
                (Some(d), up) => (
                    format!("{} / {}", mbps(d), up.map_or("–".into(), mbps)),
                    match s.plan_ratio {
                        Some(r) => format!("Mbps, {} of your plan", pct(r)),
                        None => format!("Mbps down / up, {} tests", s.tests),
                    },
                ),
                _ => ("–".into(), "no speed tests yet".into()),
            };
            let color = match s.plan_ratio {
                Some(r) if r < 0.5 => theme::alert(),
                Some(r) if r < 0.8 => theme::warning(),
                _ => theme::text(),
            };
            widgets::stat(&mut columns[0], "Average speed", &value, &detail, color);

            let week: Vec<_> = report
                .outages
                .iter()
                .filter(|o| o.start >= now.saturating_sub(7 * 86_400))
                .collect();
            let ongoing = report.outages.first().is_some_and(|o| o.end.is_none());
            let (value, detail, color) = if ongoing {
                (
                    "Down".to_owned(),
                    "the connection is down now".to_owned(),
                    theme::alert(),
                )
            } else if week.is_empty() {
                (
                    "0".into(),
                    if l.runs > 0 {
                        "none in the last 7 days".into()
                    } else {
                        "needs ping tests".into()
                    },
                    if l.runs > 0 {
                        theme::ok()
                    } else {
                        theme::text()
                    },
                )
            } else {
                let longest = week.iter().map(|o| o.duration(now)).max().unwrap_or(0);
                (
                    week.len().to_string(),
                    format!("longest {}", duration_text(longest)),
                    theme::warning(),
                )
            };
            widgets::stat(&mut columns[1], "Outages this week", &value, &detail, color);

            let (value, detail) = match &report.dns_advice {
                Some(a) => (
                    a.best.name.clone(),
                    match &a.current {
                        Some(c) if c.address != a.best.address => format!(
                            "{} vs your current {}",
                            opt_text_ms(a.best.uncached_ms.or(a.best.cached_ms)),
                            opt_text_ms(c.uncached_ms.or(c.cached_ms))
                        ),
                        Some(_) => "your current server".into(),
                        None => opt_text_ms(a.best.uncached_ms),
                    },
                ),
                None => ("–".into(), "no DNS test yet".into()),
            };
            widgets::stat(
                &mut columns[2],
                "Fastest DNS",
                &value,
                &detail,
                theme::text(),
            );
        });
        ui.add_space(8.0);
        // The Speed tab has the longer delay and speed charts.
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_title(ui, "What the results say", "");
            summary_lines(ui, &report.summary);
        });
    }

    fn speed_chart(&self, ui: &mut Ui, report: &Report, now: u64, days: u64) {
        let start = now.saturating_sub(days * 86_400);
        let points: Vec<_> = report.speeds.iter().filter(|p| p.at >= start).collect();
        let series = [
            Series {
                label: "Download".into(),
                color: theme::incoming(),
                points: points
                    .iter()
                    .filter_map(|p| Some((p.at, p.down?)))
                    .collect(),
                dots: true,
            },
            Series {
                label: "Upload".into(),
                color: theme::outgoing(),
                points: points.iter().filter_map(|p| Some((p.at, p.up?))).collect(),
                dots: true,
            },
        ];
        let plan = self.prefs.quality.plan.down_mbps;
        time_chart(
            ui,
            &series,
            start,
            now,
            "Mbps",
            200.0,
            (plan > 0.0).then(|| (plan, format!("plan {} Mbps", mbps(plan)))),
            2 * 86_400,
        );
    }

    fn internet_speed(&mut self, ui: &mut Ui, report: &Report) {
        let now = App::wall_clock();
        let plan = &self.prefs.quality.plan;
        ui.columns(4, |columns| {
            for (column, label, s) in [
                (0, "Last 7 days", &report.speed_7d),
                (1, "Last 30 days", &report.speed_30d),
            ] {
                let value = match (s.down_avg, s.up_avg) {
                    (Some(d), Some(u)) => format!("{} / {}", mbps(d), mbps(u)),
                    (Some(d), None) => mbps(d),
                    _ => "–".into(),
                };
                let detail = match s.down_median {
                    Some(m) => format!("Mbps average, median {} down, {} tests", mbps(m), s.tests),
                    None => "no tests in this period".into(),
                };
                widgets::stat(&mut columns[column], label, &value, &detail, theme::text());
            }
            let (value, detail) = match report.speed_30d.plan_share {
                Some(share) => (
                    pct(share),
                    format!(
                        "of tests reached {:.0}% of {} Mbps",
                        plan.meets_at_pct,
                        mbps(plan.down_mbps)
                    ),
                ),
                None => ("–".into(), "set your plan's speed in Settings".into()),
            };
            widgets::stat(
                &mut columns[2],
                "Meeting your plan",
                &value,
                &detail,
                theme::text(),
            );
            let latest = report.speeds.iter().rev().find(|p| p.grade.is_some());
            let (value, detail, color) = match latest.and_then(|p| Some((p.grade?, p.bloat_ms?))) {
                Some((g, b)) => (
                    g.label().to_owned(),
                    format!("+{} under load, latest test", ms(b)),
                    grade_color(g),
                ),
                None => ("–".into(), "needs a speed test".into(), theme::text()),
            };
            widgets::stat(&mut columns[3], "Bufferbloat", &value, &detail, color);
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_title(ui, "Speed, last 90 days", "each dot is one test");
            self.speed_chart(ui, report, now, 90);
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_title(
                ui,
                "When it is slow",
                "average download by weekday and hour, last 8 weeks",
            );
            heatmap_view(ui, &report.speed_heatmap, true, "Mbps", "tests");
            ui.add_space(6.0);
            dip_list(ui, &report.speed_dips, "speed", true);
            ui.label(widgets::small(
                "A connection that slows at the same hours every week is usually congested at \
                 the provider: too many customers online at once. Tests spread over the day and \
                 week fill this in.",
            ));
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_title(ui, "Speed tests", "newest first");
            let tests: Vec<&Record> = report
                .recent
                .iter()
                .filter(|r| r.speed().is_some())
                .take(50)
                .collect();
            if tests.is_empty() {
                ui.label(widgets::muted(
                    "No speed tests yet. Speed tests are off by default because they use data; \
                     run one with Run test now, or schedule them in Settings.",
                ));
                return;
            }
            egui::Grid::new("speed-tests")
                .num_columns(8)
                .spacing([18.0, 6.0])
                .show(ui, |ui| {
                    for h in [
                        "When",
                        "Download",
                        "Upload",
                        "Idle delay",
                        "Loaded delay",
                        "Grade",
                        "Data",
                        "Server",
                    ] {
                        ui.label(heading(h));
                    }
                    ui.end_row();
                    for r in tests {
                        let Some(s) = r.speed() else { continue };
                        ui.label(when(r.at, r.tz));
                        ui.label(s.down_mbps.map_or_else(dash, |v| {
                            RichText::new(format!("{} Mbps", mbps(v))).color(theme::incoming())
                        }));
                        ui.label(s.up_mbps.map_or_else(dash, |v| {
                            RichText::new(format!("{} Mbps", mbps(v))).color(theme::outgoing())
                        }));
                        ui.label(opt_ms(s.idle.and_then(|l| l.typical())));
                        let loaded = [s.loaded_down, s.loaded_up]
                            .into_iter()
                            .flatten()
                            .filter_map(|l| l.typical())
                            .reduce(f32::max);
                        ui.label(opt_ms(loaded));
                        match s.bloat_ms().map(Grade::from_bloat) {
                            Some(g) => {
                                ui.label(RichText::new(g.label()).color(grade_color(g)).strong())
                            }
                            None => ui.label(dash()),
                        }
                        .on_hover_text(
                            s.bloat_ms()
                                .map(|b| Grade::from_bloat(b).explain())
                                .unwrap_or(""),
                        );
                        ui.label(format::bytes(s.bytes));
                        let server = ui.label(widgets::small(s.server.as_str()));
                        if let Some(e) = &s.error {
                            server.on_hover_text(e.as_str());
                        }
                        ui.end_row();
                    }
                });
        });
    }

    fn internet_history(&mut self, ui: &mut Ui, report: &Report) {
        let status = &self.internet_page.status;
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_title(
                ui,
                "All results",
                &format!(
                    "{} kept, {} on disk",
                    report.total_records,
                    format::bytes(status.file_bytes)
                ),
            );
            if report.recent.is_empty() {
                ui.label(widgets::muted("No results yet."));
            } else {
                egui::Grid::new("internet-history")
                    .num_columns(4)
                    .spacing([18.0, 5.0])
                    .show(ui, |ui| {
                        for h in ["When", "Test", "Result", ""] {
                            ui.label(heading(h));
                        }
                        ui.end_row();
                        for r in report.recent.iter().take(HISTORY_ROWS) {
                            let (kind, text) = describe(r);
                            ui.label(when(r.at, r.tz));
                            ui.label(widgets::strong(kind));
                            ui.label(text);
                            ui.label(widgets::small(if r.manual {
                                "by you"
                            } else {
                                "scheduled"
                            }));
                            ui.end_row();
                        }
                    });
                if report.recent.len() > HISTORY_ROWS {
                    ui.label(widgets::small(format!(
                        "Showing the latest {HISTORY_ROWS}."
                    )));
                }
            }
        });
    }

    /// This feature's section of Settings.
    pub(crate) fn internet_settings(&mut self, ui: &mut Ui) {
        let month_bytes = self.internet_page.status.month_bytes;
        let file_bytes = self.internet_page.status.file_bytes;
        let system_dns = self.internet_page.status.dns_servers.clone();
        let page = &mut self.internet_page;
        let q = &mut self.prefs.quality;
        section(
            ui,
            "Internet tests",
            "Regular tests of your connection and DNS servers, so you can see your average \
             speed, when it slows down, which DNS server is best, and how often the \
             connection drops. Nothing is sent until you switch tests on here or press Run \
             test now on the Internet page. Each test below says what it sends and to whom.",
        );
        ui.checkbox(
            &mut q.enabled,
            RichText::new("Run tests on a schedule").strong(),
        );
        ui.label(widgets::small(
            "Turns every test type ticked below on or off at once.",
        ));

        sub(ui, "Ping test: delay, loss and jitter");
        ui.checkbox(&mut q.latency.enabled, "Scheduled");
        field(ui, "Every", |ui| {
            ui.add(egui::Slider::new(&mut q.latency.interval_minutes, 1..=60).suffix(" min"));
        });
        field(ui, "Pings per target", |ui| {
            ui.add(egui::DragValue::new(&mut q.latency.count).range(1..=100));
            ui.label(widgets::small("spaced"));
            ui.add(
                egui::DragValue::new(&mut q.latency.spacing_ms)
                    .range(50..=5000)
                    .suffix(" ms"),
            );
        });
        field(ui, "Give up on a ping after", |ui| {
            ui.add(
                egui::DragValue::new(&mut q.latency.timeout_ms)
                    .range(200..=5000)
                    .suffix(" ms"),
            );
        });
        ui.checkbox(
            &mut q.latency.check_dns,
            "Also check that this PC's DNS server answers",
        )
        .on_hover_text("Tells a DNS failure apart from a connection failure.");
        let targets = q.latency.targets.iter().filter(|t| t.enabled).count();
        let per_hour = 60 / q.latency.interval_minutes.max(1);
        sends(
            ui,
            &format!(
                "Sends {} small ICMP echo packets (60 bytes each) to each of the {targets} \
                 targets below per run, about {} KB an hour, plus one DNS query to this PC's \
                 DNS server{}. Your router answers the first target; the others are answered \
                 by the companies that run those addresses.",
                q.latency.count,
                (u64::from(q.latency.count) * targets as u64 * 120 * u64::from(per_hour))
                    .div_ceil(1024),
                if q.latency.check_dns { "" } else { " (off)" }
            ),
        );
        ui.add_space(4.0);
        target_editor(ui, &mut q.latency.targets, &mut page.new_target);

        super::internet_charts::web_settings(ui, q, &mut page.new_web);

        sub(ui, "Route test");
        ui.checkbox(&mut q.path.enabled, "Scheduled");
        field(ui, "Every", |ui| {
            ui.add(egui::Slider::new(&mut q.path.interval_hours, 1..=48).suffix(" h"));
        });
        field(ui, "Trace the route to", |ui| {
            ui.add(egui::TextEdit::singleline(&mut q.path.target).desired_width(200.0));
        });
        field(ui, "Hops, probes per hop", |ui| {
            ui.add(egui::DragValue::new(&mut q.path.max_hops).range(2..=30));
            ui.add(egui::DragValue::new(&mut q.path.probes).range(1..=20));
        });
        sends(
            ui,
            &format!(
                "Sends ICMP echo packets with a growing hop limit towards {}: up to {} per \
                 router on the way. Each router sees its own probes; the destination sees the \
                 last ones. The ping test also runs a short trace now and then to find your \
                 provider's first router.",
                q.path.target, q.path.probes
            ),
        );

        sub(ui, "DNS test");
        ui.checkbox(&mut q.dns.enabled, "Scheduled");
        field(ui, "Every", |ui| {
            ui.add(egui::Slider::new(&mut q.dns.interval_hours, 1..=72).suffix(" h"));
        });
        ui.checkbox(
            &mut q.dns.include_system,
            "Include the DNS servers this PC uses now",
        );
        if !system_dns.is_empty() {
            ui.label(widgets::small(format!(
                "This PC uses: {}",
                system_dns
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        ui.checkbox(&mut q.dns.ipv6, "Test IPv6 server addresses too");
        field(ui, "Popular names (asked twice)", |ui| {
            let text = page
                .names_text
                .get_or_insert_with(|| q.dns.names.join(", "));
            if ui
                .add(egui::TextEdit::singleline(text).desired_width(360.0))
                .changed()
            {
                q.dns.names = text
                    .split([',', ' ', '\n'])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
            }
        });
        field(ui, "Made-up names under", |ui| {
            ui.add(egui::TextEdit::singleline(&mut q.dns.uncached_domain).desired_width(160.0));
            ui.add(egui::DragValue::new(&mut q.dns.uncached_queries).range(1..=20));
            ui.label(widgets::small("per server"));
        });
        field(ui, "Give up on a query after", |ui| {
            ui.add(
                egui::DragValue::new(&mut q.dns.timeout_ms)
                    .range(200..=5000)
                    .suffix(" ms"),
            );
        });
        let servers = q.dns.resolvers.iter().filter(|r| r.enabled).count()
            + if q.dns.include_system {
                system_dns.len()
            } else {
                0
            };
        let per_server = q.dns.names.len() * 2 + q.dns.uncached_queries as usize + 1;
        sends(
            ui,
            &format!(
                "Sends about {per_server} DNS queries (under 100 bytes each) to each of {servers} \
                 servers per run: the popular names above, made-up names under {}, and one \
                 made-up .com name to check the server does not invent answers. Each server's \
                 operator sees the queries and your IP address. Wiresight never changes your \
                 DNS settings.",
                q.dns.uncached_domain
            ),
        );
        ui.add_space(4.0);
        resolver_editor(ui, &mut q.dns.resolvers, &mut page.new_resolver);

        sub(ui, "Speed test");
        ui.checkbox(&mut q.speed.enabled, "Scheduled");
        field(ui, "Every", |ui| {
            ui.add(egui::Slider::new(&mut q.speed.interval_hours, 1..=72).suffix(" h"));
        });
        field(ui, "Server", |ui| {
            ui.radio_value(&mut q.speed.server, SpeedServer::Cloudflare, "Cloudflare");
            ui.radio_value(&mut q.speed.server, SpeedServer::Custom, "My own");
        });
        if q.speed.server == SpeedServer::Custom {
            field(ui, "Download URL ({bytes} = size)", |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut q.speed.custom_down_url)
                        .hint_text("https://example.net/down?bytes={bytes}")
                        .desired_width(360.0),
                );
            });
            field(ui, "Upload URL (POST)", |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut q.speed.custom_up_url)
                        .hint_text("https://example.net/up")
                        .desired_width(360.0),
                );
            });
            let (down, up) = q.speed.urls();
            if quality::speed::https_host(&down).is_none()
                || (q.speed.upload && quality::speed::https_host(&up).is_none())
            {
                ui.label(
                    widgets::small("Both addresses must start with https://.")
                        .color(theme::warning()),
                );
            }
        }
        field(ui, "Parallel connections", |ui| {
            ui.add(egui::Slider::new(&mut q.speed.streams, 1..=8));
        });
        field(ui, "Longest time each way", |ui| {
            ui.add(egui::Slider::new(&mut q.speed.seconds, 3..=30).suffix(" s"));
        });
        field(ui, "Most data each way", |ui| {
            ui.add(
                egui::DragValue::new(&mut q.speed.max_mb)
                    .range(10..=2000)
                    .suffix(" MB")
                    .speed(5),
            );
        });
        ui.checkbox(&mut q.speed.upload, "Test upload too");
        field(ui, "Monthly allowance", |ui| {
            ui.add(
                egui::DragValue::new(&mut q.speed.monthly_budget_mb)
                    .range(0..=1_000_000)
                    .suffix(" MB")
                    .speed(50),
            );
            ui.label(widgets::small(format!(
                "{} used this month{}",
                format::bytes(month_bytes),
                if q.speed.monthly_budget_mb == 0 {
                    ", no limit"
                } else {
                    ""
                }
            )));
        });
        field(ui, "Measure delay under load to", |ui| {
            ui.add(egui::TextEdit::singleline(&mut q.speed.latency_target).desired_width(160.0));
        });
        let host = quality::speed::https_host(&q.speed.urls().0)
            .unwrap_or_else(|| "the server above".into());
        let per_test = q.speed.worst_case_bytes();
        let per_month = if q.speed.enabled && q.enabled {
            per_test * 30 * 24 / u64::from(q.speed.interval_hours.max(1))
        } else {
            0
        };
        sends(
            ui,
            &format!(
                "Downloads from and uploads to {host} over HTTPS: up to {} per test. {host} \
                 sees your IP address, as any website does. Pings to {} measure delay during \
                 the test. On this schedule that could be up to {} a month; the allowance \
                 stops scheduled tests before it is used up (tests you start yourself still \
                 count towards it).",
                format::bytes(per_test),
                q.speed.latency_target,
                format::bytes(per_month)
            ),
        );

        sub(ui, "When tests may run");
        field(ui, "Random delay up to", |ui| {
            ui.add(egui::Slider::new(&mut q.jitter_minutes, 0..=30).suffix(" min"));
        });
        field(ui, "Between", |ui| {
            ui.add(
                egui::DragValue::new(&mut q.active.from_hour)
                    .range(0..=23)
                    .suffix(":00"),
            );
            ui.label("and");
            ui.add(
                egui::DragValue::new(&mut q.active.to_hour)
                    .range(1..=24)
                    .suffix(":00"),
            );
            if q.active.from_hour == 0 && q.active.to_hour == 24 {
                ui.label(widgets::small("all day"));
            }
        });
        field(ui, "On", |ui| {
            for (i, day) in WEEKDAYS.iter().enumerate() {
                ui.checkbox(&mut q.active.days[i], *day);
            }
        });
        ui.checkbox(
            &mut q.skip_when_busy,
            "Wait while this PC is using the network",
        )
        .on_hover_text(
            "Tests during a big download would measure the download, not the connection, and \
             slow it down.",
        );
        ui.add_enabled_ui(q.skip_when_busy, |ui| {
            field(ui, "Busy means more than", |ui| {
                ui.add(
                    egui::DragValue::new(&mut q.busy_down_mbps)
                        .range(0.1..=10_000.0)
                        .suffix(" Mbps down")
                        .speed(0.5),
                );
                ui.add(
                    egui::DragValue::new(&mut q.busy_up_mbps)
                        .range(0.1..=10_000.0)
                        .suffix(" Mbps up")
                        .speed(0.5),
                );
            });
        });

        sub(ui, "Your plan");
        field(ui, "Promised speed", |ui| {
            ui.add(
                egui::DragValue::new(&mut q.plan.down_mbps)
                    .range(0.0..=100_000.0)
                    .suffix(" Mbps down")
                    .speed(5),
            );
            ui.add(
                egui::DragValue::new(&mut q.plan.up_mbps)
                    .range(0.0..=100_000.0)
                    .suffix(" Mbps up")
                    .speed(1),
            );
        });
        field(ui, "A test meets the plan at", |ui| {
            ui.add(
                egui::Slider::new(&mut q.plan.meets_at_pct, 10.0..=100.0)
                    .suffix("%")
                    .integer(),
            );
        });

        sub(ui, "Results and warnings");
        field(ui, "Keep results for", |ui| {
            ui.add(
                egui::DragValue::new(&mut q.keep_days)
                    .range(1..=3650)
                    .suffix(" days"),
            );
            ui.label(widgets::small("at most"));
            ui.add(
                egui::DragValue::new(&mut q.max_history_mb)
                    .range(1..=500)
                    .suffix(" MB"),
            );
            ui.label(widgets::small(format!("{} now", format::bytes(file_bytes))));
        });
        field(ui, "Outage after failed ping runs", |ui| {
            ui.add(egui::DragValue::new(&mut q.outage_after).range(1..=10));
            ui.label(widgets::small("in a row"));
        });
        super::internet_charts::threshold_settings(ui, q);
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if !page.confirm_clear {
                if ui.button("Delete all results").clicked() {
                    page.confirm_clear = true;
                }
            } else {
                ui.label(
                    RichText::new("Delete every saved internet test result?")
                        .color(theme::warning()),
                );
                if ui.button("Delete").clicked() {
                    if let Some(s) = &page.service {
                        s.clear_history();
                    }
                    page.confirm_clear = false;
                }
                if ui.button("Cancel").clicked() {
                    page.confirm_clear = false;
                }
            }
        });
        if ui.button("Restore default test settings").clicked() {
            let enabled = q.enabled;
            let plan = q.plan.clone();
            *q = quality::Config::default();
            q.enabled = enabled;
            q.plan = plan;
            page.names_text = None;
        }
    }

    /// Runs every frame, whichever page is shown: collect background
    /// results, apply changed preferences, raise alerts.
    pub(crate) fn internet_tick(&mut self, ctx: &egui::Context) {
        let page = &mut self.internet_page;
        let Some(service) = &page.service else { return };
        if page.applied.as_ref() != Some(&self.prefs.quality) {
            service.set_config(self.prefs.quality.clone());
            page.applied = Some(self.prefs.quality.clone());
        }
        service.set_activity(
            self.snapshot.net.received_per_sec,
            self.snapshot.net.sent_per_sec,
        );
        let generation = service.generation();
        if generation != page.generation {
            page.generation = generation;
            page.status = service.status();
            page.report = service.report();
            ctx.request_repaint();
        }
        if page.status.running.is_some() {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
        let mut toasts = Vec::new();
        let mut alerts = Vec::new();
        for e in service.events_since(page.event_seq) {
            page.event_seq = page.event_seq.max(e.seq);
            // Problems go to the alert rules, which decide how to say so.
            let alert = |kind, subject: &str, message: String| External {
                kind,
                subject: subject.to_owned(),
                message,
                pid: None,
                exe: None,
            };
            match e.event {
                QualityEvent::TestFinished { kind, manual: true } => {
                    toasts.push(format!("{} test finished", kind.label()));
                }
                QualityEvent::OutageStarted { kind, .. } => alerts.push(alert(
                    ExternalKind::Outage,
                    "Internet down",
                    match kind {
                        OutageKind::Local => {
                            "Your home network (the router) is not answering.".into()
                        }
                        OutageKind::Provider => {
                            "The router answers but the internet does not: the problem is on \
                             the provider's side."
                                .into()
                        }
                        OutageKind::Dns => {
                            "The internet answers but name lookups (DNS) are failing.".into()
                        }
                    },
                )),
                QualityEvent::OutageEnded { start, end, .. } => alerts.push(alert(
                    ExternalKind::Outage,
                    "Internet back",
                    format!(
                        "The connection is back after {}.",
                        duration_text(end.saturating_sub(start))
                    ),
                )),
                QualityEvent::SpeedBelowPlan {
                    down_mbps,
                    plan_down_mbps,
                    ..
                } => alerts.push(alert(
                    ExternalKind::SlowConnection,
                    "Slow connection",
                    format!(
                        "A speed test measured {down_mbps:.0} Mbps down, well below your \
                         plan's {plan_down_mbps:.0} Mbps."
                    ),
                )),
                QualityEvent::HighLoss { loss_pct } => alerts.push(alert(
                    ExternalKind::PoorQuality,
                    "Packet loss",
                    if loss_pct >= self.prefs.quality.loss_levels().1 {
                        format!(
                            "{loss_pct:.0}% of test packets were lost: above your critical \
                             level. Calls and games will break up."
                        )
                    } else {
                        format!("{loss_pct:.0}% of test packets were lost.")
                    },
                )),
                QualityEvent::HighLatency {
                    ms: delay,
                    jitter_ms,
                    critical,
                } => alerts.push(alert(
                    ExternalKind::PoorQuality,
                    "High delay",
                    format!(
                        "Delay to the internet has been {} over the last hour{}{}.",
                        ms(delay),
                        jitter_ms.map_or(String::new(), |j| format!(" (jitter {})", ms(j))),
                        if critical {
                            ", above your critical level"
                        } else {
                            ", above your warning level"
                        }
                    ),
                )),
                QualityEvent::DnsFailing { servers } => alerts.push(alert(
                    ExternalKind::PoorQuality,
                    "DNS failing",
                    format!(
                        "This PC's DNS servers ({}) failed most lookups in the test.",
                        servers.join(", ")
                    ),
                )),
                _ => {}
            }
        }
        for event in alerts {
            self.raise_alert(event);
        }
        if let Some(text) = toasts.pop() {
            self.notify(text);
        }
    }
}

fn opt_text_ms(v: Option<f32>) -> String {
    v.map_or("–".into(), ms)
}

fn latency_chart(ui: &mut Ui, report: &Report, now: u64) {
    let start = now.saturating_sub(7 * 86_400);
    let pick = |f: fn(&Bucket) -> Option<f32>| -> Vec<(u64, f32)> {
        report
            .hourly
            .iter()
            .filter_map(|b| Some((b.start + 1800, f(b)?)))
            .collect()
    };
    let series = [
        Series {
            label: "Internet".into(),
            color: theme::accent(),
            points: pick(|b| b.internet_ms),
            dots: false,
        },
        Series {
            label: "Your router".into(),
            color: theme::incoming(),
            points: pick(|b| b.gateway_ms),
            dots: false,
        },
        Series {
            label: "Jitter".into(),
            color: theme::outgoing(),
            points: pick(|b| b.jitter_ms),
            dots: false,
        },
    ];
    time_chart(ui, &series, start, now, "ms", 190.0, None, 3 * 3600);
    loss_strip(ui, &report.hourly, start, now);
}

fn internet_latency(ui: &mut Ui, report: &Report) {
    let now = App::wall_clock();
    let l = &report.latency_7d;
    let d = &report.latency_24h;
    ui.columns(4, |columns| {
        widgets::stat(
            &mut columns[0],
            "Internet",
            &opt_text_ms(l.internet_ms),
            &format!(
                "median; 95% of runs under {}",
                opt_text_ms(l.internet_p95_ms)
            ),
            theme::text(),
        );
        widgets::stat(
            &mut columns[1],
            "Your router",
            &opt_text_ms(l.gateway_ms),
            &format!("loss {}", l.gateway_loss.map_or("–".into(), pct)),
            theme::text(),
        );
        widgets::stat(
            &mut columns[2],
            "Provider's first router",
            &opt_text_ms(l.provider_ms),
            "median, 7 days",
            theme::text(),
        );
        widgets::stat(
            &mut columns[3],
            "Loss and jitter",
            &l.loss.map_or("–".into(), pct),
            &format!(
                "jitter {}; last 24 h: {} loss",
                opt_text_ms(l.jitter_ms),
                d.loss.map_or("–".into(), pct)
            ),
            theme::text(),
        );
    });
    ui.add_space(8.0);
    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        card_title(ui, "Delay, last 7 days", "median per hour; loss below");
        latency_chart(ui, report, now);
        ui.label(widgets::small(
            "If the router line rises with the internet line, the trouble is at home (often \
             Wi-Fi). If only the internet line rises, it is further out.",
        ));
    });
    ui.add_space(8.0);
    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        card_title(ui, "Latest ping run", "");
        let Some(record) = &report.latest[0] else {
            ui.label(widgets::muted("No ping test yet."));
            return;
        };
        let Some(run) = record.latency() else { return };
        ui.label(widgets::small(when(record.at, record.tz)));
        egui::Grid::new("ping-targets")
            .num_columns(9)
            .spacing([18.0, 6.0])
            .show(ui, |ui| {
                for h in [
                    "Target", "Address", "Part", "Median", "Best", "95%", "Jitter", "Loss", "",
                ] {
                    ui.label(heading(h));
                }
                ui.end_row();
                for t in &run.targets {
                    ui.label(widgets::strong(t.name.as_str()));
                    ui.label(match &t.address {
                        Some(a) => RichText::new(a.as_str()).monospace(),
                        None => RichText::new("not found").color(theme::faint()),
                    });
                    ui.label(widgets::small(match t.role {
                        Role::Gateway => "home",
                        Role::Provider => "provider",
                        Role::Internet => "internet",
                    }));
                    let l = t.latency;
                    if l.ok() {
                        ui.label(ms(l.median));
                        ui.label(ms(l.min));
                        ui.label(ms(l.p95));
                        ui.label(ms(l.jitter));
                    } else {
                        for _ in 0..4 {
                            ui.label(dash());
                        }
                    }
                    let loss = l.loss();
                    ui.label(if l.sent == 0 {
                        dash()
                    } else {
                        RichText::new(pct(loss)).color(if loss > 0.0 {
                            theme::warning()
                        } else {
                            theme::text()
                        })
                    });
                    ui.label(widgets::small(format!("{} of {}", l.received, l.sent)));
                    ui.end_row();
                }
            });
        match run.dns_ok {
            Some(true) => ui.label(widgets::small(format!(
                "This PC's DNS server answered in {}.",
                opt_text_ms(run.dns_ms)
            ))),
            Some(false) => ui.label(
                widgets::small("This PC's DNS server did not answer.").color(theme::warning()),
            ),
            None => ui.label(widgets::small("DNS was not checked.")),
        };
    });
    ui.add_space(8.0);
    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        card_title(
            ui,
            "When delay rises",
            "median delay to the internet by weekday and hour, last 8 weeks",
        );
        heatmap_view(ui, &report.latency_heatmap, false, "ms", "ping runs");
        ui.add_space(6.0);
        dip_list(ui, &report.latency_dips, "delay", false);
    });
}

fn internet_dns(ui: &mut Ui, report: &Report) {
    let now = App::wall_clock();
    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        card_title(ui, "Which DNS server to use", "");
        match &report.dns_advice {
            Some(a) => {
                ui.add(egui::Label::new(a.text.as_str()).wrap());
                if a.worth_switching {
                    ui.add_space(4.0);
                    egui::CollapsingHeader::new("How to change your DNS server")
                        .id_salt("dns-howto")
                        .show(ui, |ui| {
                            for step in [
                                format!(
                                    "For this PC only: Settings > Network & internet > your \
                                     connection (Wi-Fi or Ethernet) > Hardware properties > DNS \
                                     server assignment > Edit > Manual. Turn on IPv4 and enter \
                                     {} as the preferred server.",
                                    a.best.address
                                ),
                                "For every device at home: set it in your router's settings \
                                 (often under Internet, WAN or DHCP), so phones and TVs use it \
                                 too."
                                    .to_owned(),
                                "To undo it, set the assignment back to Automatic (DHCP)."
                                    .to_owned(),
                            ] {
                                ui.horizontal_top(|ui| {
                                    ui.label(widgets::muted("•"));
                                    ui.add(egui::Label::new(widgets::muted(step)).wrap());
                                });
                            }
                            ui.label(widgets::small(
                                "Wiresight never changes these settings itself.",
                            ));
                        });
                }
            }
            None => {
                ui.label(widgets::muted(
                    "No DNS test yet. Run one with Run test now; it takes about half a minute.",
                ));
            }
        }
    });
    ui.add_space(8.0);
    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        card_title(ui, "DNS servers ranked", "last 30 days; lower is better");
        if report.dns_ranking.is_empty() {
            ui.label(widgets::muted("Nothing tested yet."));
            return;
        }
        egui::Grid::new("dns-ranking")
            .num_columns(8)
            .spacing([18.0, 6.0])
            .show(ui, |ui| {
                for (h, tip) in [
                    ("#", ""),
                    ("Server", ""),
                    ("Address", ""),
                    (
                        "New names",
                        "Median time for names the server had to look up",
                    ),
                    (
                        "Cached",
                        "Median time for popular names, answered from its cache",
                    ),
                    ("Answered", "Share of queries properly answered"),
                    ("Tests", "Benchmarks in the period"),
                    ("", ""),
                ] {
                    let r = ui.label(heading(h));
                    if !tip.is_empty() {
                        r.on_hover_text(tip);
                    }
                }
                ui.end_row();
                for (i, r) in report.dns_ranking.iter().enumerate() {
                    ui.label(widgets::small((i + 1).to_string()));
                    ui.label(widgets::strong(r.name.as_str()));
                    ui.label(RichText::new(r.address.as_str()).monospace());
                    if r.unreachable {
                        ui.label(RichText::new("unreachable").color(theme::faint()))
                            .on_hover_text(
                                "No answer at all. For IPv6 addresses this usually means this \
                                 network has no IPv6.",
                            );
                        ui.label(dash());
                        ui.label(dash());
                    } else {
                        ui.label(opt_ms(r.uncached_ms));
                        ui.label(opt_ms(r.cached_ms));
                        ui.label(RichText::new(pct(r.reliability)).color(
                            if r.reliability < 0.98 {
                                theme::warning()
                            } else {
                                theme::text()
                            },
                        ));
                    }
                    ui.label(widgets::small(r.runs.to_string()));
                    ui.horizontal(|ui| {
                        if r.system {
                            widgets::badge(ui, "Yours now", theme::accent());
                        }
                        if r.hijack {
                            widgets::badge(ui, "Invents answers", theme::alert());
                        }
                        if i == 0 && !r.hijack && !r.unreachable {
                            widgets::badge(ui, "Fastest", theme::ok());
                        }
                    });
                    ui.end_row();
                }
            });
        ui.add_space(4.0);
        ui.label(widgets::small(
            "A router answers popular names from its own cache very fast, so the time for new \
             names counts most. \"Invents answers\" means the server returned an address for a \
             name that does not exist, usually to show advertising.",
        ));
    });
    ui.add_space(8.0);
    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        card_title(ui, "Lookup time over 30 days", "new names, per test");
        let palette = [
            theme::ok(),
            theme::accent(),
            theme::outgoing(),
            theme::incoming(),
            theme::warning(),
            theme::notice(),
        ];
        let series: Vec<Series> = report
            .dns_history
            .iter()
            .enumerate()
            .map(|(i, s)| Series {
                label: if s.system {
                    format!("{} (yours)", s.address)
                } else {
                    format!("{} {}", s.name, s.address)
                },
                color: palette[i % palette.len()],
                points: s.points.clone(),
                dots: true,
            })
            .collect();
        time_chart(
            ui,
            &series,
            now.saturating_sub(30 * 86_400),
            now,
            "ms",
            180.0,
            None,
            3 * 86_400,
        );
    });
}

fn internet_route(ui: &mut Ui, report: &Report) {
    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        let Some(record) = &report.latest[1] else {
            card_title(ui, "Route", "");
            ui.label(widgets::muted(
                "No route traced yet. A trace lists every router between this PC and the \
                 internet, and shows where delay and loss begin.",
            ));
            return;
        };
        let Some(path) = record.path() else { return };
        card_title(
            ui,
            &format!("Route to {}", path.target),
            &when(record.at, record.tz),
        );
        for finding in path_findings(path) {
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.add_space(4.0);
                    widgets::dot(ui, theme::notice());
                });
                ui.add(egui::Label::new(finding).wrap());
            });
        }
        ui.add_space(6.0);
        egui::Grid::new("route-hops")
            .num_columns(8)
            .spacing([18.0, 6.0])
            .show(ui, |ui| {
                for h in [
                    "Hop", "Address", "Part", "Loss", "Best", "Median", "Worst 5%", "Jitter",
                ] {
                    ui.label(heading(h));
                }
                ui.end_row();
                for hop in &path.hops {
                    ui.label(hop.ttl.to_string());
                    ui.label(match &hop.address {
                        Some(a) => RichText::new(a.as_str()).monospace(),
                        None => RichText::new("no reply").color(theme::faint()),
                    });
                    let color = match hop.role {
                        HopRole::Local => theme::incoming(),
                        HopRole::Provider => theme::warning(),
                        HopRole::Internet => theme::accent(),
                        HopRole::Unknown => theme::faint(),
                    };
                    ui.label(RichText::new(role_phrase(hop.role)).color(color).size(12.5));
                    let l = hop.latency;
                    ui.label(if l.sent == 0 {
                        dash()
                    } else {
                        RichText::new(pct(l.loss()))
                    });
                    if l.ok() {
                        ui.label(ms(l.min));
                        ui.label(ms(l.median));
                        ui.label(ms(l.p95));
                        ui.label(ms(l.jitter));
                    } else {
                        for _ in 0..4 {
                            ui.label(dash());
                        }
                    }
                    ui.end_row();
                }
            });
        ui.add_space(4.0);
        ui.label(widgets::small(
            "Routers often answer traces slowly or not at all because they give these probes \
             low priority. Only delay and loss that carry on to the last hop matter.",
        ));
    });
}

fn internet_outages(ui: &mut Ui, report: &Report) {
    let now = App::wall_clock();
    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        card_title(ui, "Outages", "last 30 days, newest first");
        if report.outages.is_empty() {
            ui.label(widgets::muted(if report.latency_7d.runs == 0 {
                "Outages are found from the ping test, which has no results yet."
            } else {
                "No outages found."
            }));
        } else {
            egui::Grid::new("outages")
                .num_columns(4)
                .spacing([18.0, 6.0])
                .show(ui, |ui| {
                    for h in ["Started", "Lasted", "Where", "Failed runs"] {
                        ui.label(heading(h));
                    }
                    ui.end_row();
                    for o in &report.outages {
                        ui.label(when(o.start, o.tz));
                        match o.end {
                            Some(_) => ui.label(duration_text(o.duration(now))),
                            None => ui.label(
                                RichText::new(format!(
                                    "ongoing, {}",
                                    duration_text(o.duration(now))
                                ))
                                .color(theme::alert()),
                            ),
                        };
                        let color = match o.kind {
                            OutageKind::Local => theme::incoming(),
                            OutageKind::Provider => theme::warning(),
                            OutageKind::Dns => theme::notice(),
                        };
                        ui.label(RichText::new(o.kind.label()).color(color))
                            .on_hover_text(o.kind.explain());
                        ui.label(o.runs.to_string());
                        ui.end_row();
                    }
                });
        }
        ui.add_space(6.0);
        for kind in [OutageKind::Local, OutageKind::Provider, OutageKind::Dns] {
            ui.horizontal_top(|ui| {
                ui.label(widgets::strong(kind.label()).size(12.5));
                ui.add(egui::Label::new(widgets::small(kind.explain())).wrap());
            });
        }
        ui.label(widgets::small(
            "Outages are counted from consecutive failed ping runs (set in Settings), so their \
             start and end are accurate to the ping interval.",
        ));
    });
}

fn section(ui: &mut Ui, title: &str, explain: &str) {
    ui.label(widgets::strong(title).size(16.0));
    if !explain.is_empty() {
        ui.add(egui::Label::new(widgets::muted(explain)).wrap());
    }
    ui.add_space(4.0);
}

fn sub(ui: &mut Ui, title: &str) {
    ui.add_space(12.0);
    ui.separator();
    ui.add_space(4.0);
    ui.label(widgets::strong(title));
}

fn field(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(230.0, 22.0),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.set_min_width(230.0);
                ui.label(widgets::muted(label));
            },
        );
        add(ui);
    });
}

/// "What this sends" note under a test's settings.
pub(super) fn sends(ui: &mut Ui, text: &str) {
    egui::Frame::new()
        .fill(theme::notice().gamma_multiply(0.07))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.add(
                egui::Label::new(
                    widgets::small(format!("What it sends: {text}")).color(theme::muted()),
                )
                .wrap(),
            );
        });
}

fn target_editor(ui: &mut Ui, targets: &mut Vec<Target>, new: &mut (String, String)) {
    let mut remove = None;
    egui::Grid::new("ping-target-editor")
        .num_columns(4)
        .spacing([10.0, 4.0])
        .show(ui, |ui| {
            for (i, t) in targets.iter_mut().enumerate() {
                ui.checkbox(&mut t.enabled, "");
                ui.add_sized([180.0, 24.0], egui::TextEdit::singleline(&mut t.name));
                match &mut t.kind {
                    TargetKind::Gateway => {
                        ui.label(widgets::small("your router (found automatically)"));
                    }
                    TargetKind::ProviderHop => {
                        ui.label(widgets::small("provider's first router (found by tracing)"));
                    }
                    TargetKind::Host(host) => {
                        ui.add_sized([200.0, 24.0], egui::TextEdit::singleline(host));
                    }
                }
                if ui.small_button("Remove").clicked() {
                    remove = Some(i);
                }
                ui.end_row();
            }
            ui.label("");
            ui.add_sized(
                [180.0, 24.0],
                egui::TextEdit::singleline(&mut new.0).hint_text("Name"),
            );
            ui.add_sized(
                [200.0, 24.0],
                egui::TextEdit::singleline(&mut new.1).hint_text("Address or host name"),
            );
            let ready = !new.1.trim().is_empty() && targets.len() < 16;
            if ui
                .add_enabled(ready, egui::Button::new("Add").small())
                .clicked()
            {
                let address = new.1.trim().to_owned();
                targets.push(Target {
                    name: if new.0.trim().is_empty() {
                        address.clone()
                    } else {
                        new.0.trim().to_owned()
                    },
                    kind: TargetKind::Host(address),
                    enabled: true,
                });
                *new = Default::default();
            }
            ui.end_row();
        });
    if let Some(i) = remove {
        targets.remove(i);
    }
    let has_gateway = targets.iter().any(|t| t.kind == TargetKind::Gateway);
    let has_provider = targets.iter().any(|t| t.kind == TargetKind::ProviderHop);
    ui.horizontal(|ui| {
        if !has_gateway && ui.small_button("Add your router back").clicked() {
            targets.insert(
                0,
                Target {
                    name: "Your router".into(),
                    kind: TargetKind::Gateway,
                    enabled: true,
                },
            );
        }
        if !has_provider
            && ui
                .small_button("Add provider's first router back")
                .clicked()
        {
            targets.push(Target {
                name: "Provider's first router".into(),
                kind: TargetKind::ProviderHop,
                enabled: true,
            });
        }
    });
    ui.label(widgets::small(
        "Keep your router and at least two internet targets: comparing them is what tells \
         trouble at home from trouble at the provider.",
    ));
}

fn resolver_editor(ui: &mut Ui, resolvers: &mut Vec<Resolver>, new: &mut (String, String)) {
    let mut remove = None;
    egui::CollapsingHeader::new(format!(
        "DNS servers to compare ({} on)",
        resolvers.iter().filter(|r| r.enabled).count()
    ))
    .id_salt("resolver-editor")
    .show(ui, |ui| {
        egui::Grid::new("resolver-editor-grid")
            .num_columns(4)
            .spacing([10.0, 4.0])
            .show(ui, |ui| {
                for (i, r) in resolvers.iter_mut().enumerate() {
                    ui.checkbox(&mut r.enabled, "");
                    ui.add_sized([140.0, 24.0], egui::TextEdit::singleline(&mut r.name));
                    let ip = r.address.trim().parse::<std::net::IpAddr>().ok();
                    let response = ui.add(
                        egui::TextEdit::singleline(&mut r.address)
                            .desired_width(220.0)
                            .text_color_opt(ip.is_none().then_some(theme::warning())),
                    );
                    if let Some(known) = ip.and_then(quality::catalog::public_resolver) {
                        let mut tip = known.note.to_owned();
                        if let Some(doh) = known.doh {
                            tip.push_str(&format!("\nDNS over HTTPS: {doh}"));
                        }
                        if let Some(dot) = known.dot {
                            tip.push_str(&format!("\nDNS over TLS: {dot}"));
                        }
                        response.on_hover_text(tip.trim());
                    }
                    if ui.small_button("Remove").clicked() {
                        remove = Some(i);
                    }
                    ui.end_row();
                }
                ui.label("");
                ui.add_sized(
                    [140.0, 24.0],
                    egui::TextEdit::singleline(&mut new.0).hint_text("Name"),
                );
                ui.add_sized(
                    [220.0, 24.0],
                    egui::TextEdit::singleline(&mut new.1).hint_text("IP address"),
                );
                let ready = new.1.trim().parse::<std::net::IpAddr>().is_ok()
                    && resolvers.len() < quality::MAX_RESOLVERS;
                if ui
                    .add_enabled(ready, egui::Button::new("Add").small())
                    .clicked()
                {
                    resolvers.push(Resolver {
                        name: if new.0.trim().is_empty() {
                            "Custom".into()
                        } else {
                            new.0.trim().to_owned()
                        },
                        address: new.1.trim().to_owned(),
                        enabled: true,
                    });
                    *new = Default::default();
                }
                ui.end_row();
            });
        if ui.small_button("Restore the default list").clicked() {
            *resolvers = quality::DnsConfig::default().resolvers;
        }
    });
    if let Some(i) = remove {
        resolvers.remove(i);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn axis_maxima_are_tidy() {
        assert_eq!(nice_max(0.0), 1.0);
        assert_eq!(nice_max(7.0), 10.0);
        assert_eq!(nice_max(212.0), 250.0);
        assert_eq!(nice_max(18.0), 20.0);
        assert_eq!(nice_max(950.0), 1000.0);
    }

    #[test]
    fn formats_times_and_numbers() {
        // Monday 2026-12-14 10:00 UTC, shown at UTC+1.
        assert_eq!(when(1_797_242_400, 60), "Mon 14 Dec, 11:00");
        assert_eq!(mbps(212.4), "212");
        assert_eq!(mbps(8.25), "8.2");
        assert_eq!(pct(0.0012), "0.1%");
        assert_eq!(pct(0.85), "85%");
        assert_eq!(quality_color(1.0), theme::ok());
        assert_eq!(quality_color(0.0), theme::alert());
    }
}
