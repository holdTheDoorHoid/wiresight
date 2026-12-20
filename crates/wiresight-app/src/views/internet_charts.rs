//! The Internet page's dashboard: gauges, threshold-coloured tiles and
//! charts in the style of ISP-Checker's Grafana board (delay per target,
//! packet loss with threshold bands, jitter, stacked speed-test bars and
//! web response steps), plus the settings for web checks and warning
//! levels.

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Mesh, Pos2, Rect, RichText, Sense, Shape, Stroke,
    StrokeKind, Ui, Vec2, text::LayoutJob,
};
use wiresight_collect::quality::analysis::SpeedPoint;
use wiresight_collect::quality::dashboard::{Dashboard, Range, Spread, WebSeries};
use wiresight_collect::quality::time::{self as qtime, WEEKDAYS};
use wiresight_collect::quality::{self, Level, Role, WebTarget, web};

use super::internet::{card_title, mbps, ms, sends, when};
use crate::app::App;
use crate::theme;
use crate::views::settings::{field, sub};
use crate::widgets::{self, card};

/// Tidy axis tops (times a power of ten) and how many gridline steps
/// divide each evenly.
const TIDY: [(f64, u32); 9] = [
    (1.0, 5),
    (1.5, 3),
    (2.0, 4),
    (2.5, 5),
    (3.0, 3),
    (4.0, 4),
    (5.0, 5),
    (6.0, 3),
    (8.0, 4),
];

/// The smallest tidy axis top at or above `peak`.
fn tidy_max(peak: f64) -> f64 {
    if peak <= 0.0 || !peak.is_finite() {
        return 1.0;
    }
    let power = 10f64.powf(peak.log10().floor());
    TIDY.iter()
        .map(|(m, _)| m * power)
        .find(|v| peak <= *v * (1.0 + 1e-9))
        .unwrap_or(power * 10.0)
}

/// Gridline steps for an axis top made by [`tidy_max`].
fn tidy_steps(max: f64) -> u32 {
    let lead = max / 10f64.powf(max.log10().floor());
    TIDY.iter()
        .find(|(m, _)| (m - lead).abs() < 1e-6)
        .map_or(5, |(_, n)| *n)
}

/// Space for value labels left of a chart.
const AXIS_W: f32 = 56.0;

/// Colours for one line per target; amber and red are left for
/// thresholds.
fn palette() -> [Color32; 8] {
    [
        theme::adapt(Color32::from_rgb(110, 195, 255)),
        theme::outgoing(),
        theme::adapt(Color32::from_rgb(185, 160, 255)),
        theme::adapt(Color32::from_rgb(80, 220, 210)),
        theme::adapt(Color32::from_rgb(190, 225, 100)),
        theme::adapt(Color32::from_rgb(225, 225, 240)),
        theme::accent(),
        theme::adapt(Color32::from_rgb(255, 165, 210)),
    ]
}

/// Web response steps, in order, with their colours.
fn steps() -> [(&'static str, Color32); 5] {
    [
        (
            "Name lookup",
            theme::adapt(Color32::from_rgb(110, 195, 255)),
        ),
        ("Connect", theme::adapt(Color32::from_rgb(80, 220, 210))),
        (
            "Encryption (TLS)",
            theme::adapt(Color32::from_rgb(185, 160, 255)),
        ),
        ("Waiting for the server", theme::accent()),
        ("Download", theme::outgoing()),
    ]
}

fn level_color(level: Level) -> Color32 {
    match level {
        Level::Ok => theme::ok(),
        Level::Warning => theme::warning(),
        Level::Critical => theme::alert(),
    }
}

fn level_word(level: Level) -> &'static str {
    match level {
        Level::Ok => "good",
        Level::Warning => "warning",
        Level::Critical => "critical",
    }
}

/// A number with one decimal below 10.
fn num(v: f32) -> String {
    if v.abs() < 10.0 {
        format!("{v:.1}")
    } else {
        format!("{v:.0}")
    }
}

/// Loss percent: two decimals when small.
fn loss_text(v: f32) -> String {
    if v > 0.0 && v < 1.0 {
        format!("{v:.2}%")
    } else {
        format!("{}%", num(v))
    }
}

fn spread_text(s: &Spread, fmt: impl Fn(f32) -> String) -> String {
    format!(
        "Lowest {}\nAverage {}\nHighest {}\n95% under {}\nLatest {}\n{} values",
        fmt(s.min),
        fmt(s.avg),
        fmt(s.max),
        fmt(s.p95),
        fmt(s.last),
        s.count
    )
}

/// Where thresholds sit on a chart where more is worse.
#[derive(Debug, Clone, Copy)]
struct Bands {
    warn: f32,
    critical: f32,
}

/// One line on a chart.
struct Series {
    label: String,
    color: Color32,
    /// `(unix seconds, value)`, in time order.
    points: Vec<(u64, f32)>,
}

/// Points along a circle, `a0` to `a1` radians (0 is right, π is left;
/// angles grow anticlockwise on screen).
fn arc(center: Pos2, radius: f32, a0: f32, a1: f32) -> impl Iterator<Item = Pos2> {
    let n = (((a1 - a0).abs() * radius / 3.0).ceil() as usize).clamp(2, 200);
    (0..=n).map(move |i| {
        let a = a0 + (a1 - a0) * i as f32 / n as f32;
        Pos2::new(center.x + radius * a.cos(), center.y - radius * a.sin())
    })
}

/// A ring segment between two radii.
fn ring(
    painter: &egui::Painter,
    center: Pos2,
    inner: f32,
    outer: f32,
    a0: f32,
    a1: f32,
    c: Color32,
) {
    if (a1 - a0).abs() < 1e-4 {
        return;
    }
    let mut mesh = Mesh::default();
    for (i, (p, q)) in arc(center, inner, a0, a1)
        .zip(arc(center, outer, a0, a1))
        .enumerate()
    {
        mesh.colored_vertex(p, c);
        mesh.colored_vertex(q, c);
        if i > 0 {
            let n = (i * 2) as u32;
            mesh.add_triangle(n - 2, n - 1, n);
            mesh.add_triangle(n - 1, n, n + 1);
        }
    }
    painter.add(Shape::mesh(mesh));
}

/// Draw a floating tip with coloured rows near `x` inside `plot`.
fn tip(painter: &egui::Painter, plot: Rect, x: f32, title: &str, rows: &[(Color32, String)]) {
    let mut job = LayoutJob::default();
    let format = |color| egui::TextFormat {
        font_id: FontId::proportional(12.0),
        color,
        ..Default::default()
    };
    job.append(title, 0.0, format(theme::muted()));
    for (color, text) in rows {
        job.append("\n● ", 0.0, format(*color));
        job.append(text, 0.0, format(theme::text()));
    }
    let galley = painter.layout_job(job);
    let size = galley.size() + Vec2::new(20.0, 14.0);
    let left = if x + 12.0 + size.x > plot.right() {
        (x - 12.0 - size.x).max(plot.left() - AXIS_W)
    } else {
        x + 12.0
    };
    let rect = Rect::from_min_size(Pos2::new(left, plot.top() + 4.0), size);
    painter.rect_filled(rect, CornerRadius::same(8), theme::surface());
    painter.rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0, theme::border()),
        StrokeKind::Inside,
    );
    painter.galley(rect.min + Vec2::new(10.0, 7.0), galley, theme::text());
}

/// Time-axis ticks for the period: hours for short periods, days for long
/// ones. `(time, label)`; empty labels are gridlines only.
fn time_ticks(start: u64, end: u64) -> Vec<(u64, String)> {
    let span = end.saturating_sub(start);
    let tz = qtime::offset_at(end);
    let (step, every) = if span <= 8 * 3600 {
        (3600, 1)
    } else if span <= 36 * 3600 {
        (3600, 3)
    } else if span <= 8 * 86_400 {
        (86_400, 1)
    } else {
        (86_400, 5)
    };
    let offset = i64::from(tz) * 60;
    let local_start = start as i64 + offset;
    let mut t = (local_start.div_euclid(step) + 1) * step - offset;
    let mut out = Vec::new();
    while t < end as i64 {
        let local = (t + offset).div_euclid(step);
        let l = qtime::local(t.max(0) as u64, tz);
        let label = if local % every != 0 {
            String::new()
        } else if step < 86_400 {
            format!("{:02}:00", l.hour)
        } else if every == 1 {
            WEEKDAYS[usize::from(l.weekday) % 7].to_owned()
        } else {
            format!("{}/{}", l.day, l.month)
        };
        out.push((t.max(0) as u64, label));
        t += step;
    }
    out
}

/// Axis, gridlines and time labels for a chart; returns the value range
/// top.
fn axes(
    painter: &egui::Painter,
    plot: Rect,
    max: f64,
    unit: &str,
    start: u64,
    end: u64,
    x_of: &impl Fn(u64) -> f32,
) {
    let steps = tidy_steps(max);
    for step in 0..=steps {
        let value = max * f64::from(step) / f64::from(steps);
        let y = plot.bottom() - (value / max) as f32 * plot.height();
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
    for (t, label) in time_ticks(start, end) {
        let x = x_of(t);
        painter.vline(
            x,
            plot.y_range(),
            Stroke::new(
                1.0,
                theme::border().gamma_multiply(if label.is_empty() { 0.2 } else { 0.4 }),
            ),
        );
        if !label.is_empty() {
            painter.text(
                Pos2::new(x + 3.0, plot.bottom() + 4.0),
                Align2::LEFT_TOP,
                label,
                FontId::proportional(11.0),
                theme::faint(),
            );
        }
    }
}

/// Lines over time with optional green / amber / red threshold bands and
/// a hover read-out of every line at the nearest window.
#[allow(clippy::too_many_arguments)]
fn line_chart(
    ui: &mut Ui,
    series: &[Series],
    start: u64,
    end: u64,
    width: u64,
    unit: &str,
    height: f32,
    bands: Option<Bands>,
    floor_max: f32,
    fmt: &dyn Fn(f32) -> String,
) {
    let (response, painter) =
        ui.allocate_painter(Vec2::new(ui.available_width(), height), Sense::hover());
    let full = response.rect;
    let plot = Rect::from_min_max(
        Pos2::new(full.left() + AXIS_W, full.top() + 8.0),
        Pos2::new(full.right() - 8.0, full.bottom() - 22.0),
    );
    let span = end.saturating_sub(start).max(1) as f64;
    let peak = series
        .iter()
        .flat_map(|s| s.points.iter().map(|p| f64::from(p.1)))
        .fold(f64::from(floor_max), f64::max);
    let max = tidy_max(peak * 1.08);
    let x_of = |t: u64| plot.left() + (t.saturating_sub(start) as f64 / span) as f32 * plot.width();
    let y_of = |v: f32| plot.bottom() - (f64::from(v) / max).min(1.0) as f32 * plot.height();
    if let Some(b) = bands {
        let band = |from: f32, to: f32, color: Color32| {
            let (a, z) = (y_of(from), y_of(to));
            if a > z {
                painter.rect_filled(Rect::from_x_y_ranges(plot.x_range(), z..=a), 0, color);
            }
        };
        band(0.0, b.warn, theme::ok().gamma_multiply(0.10));
        band(b.warn, b.critical, theme::warning().gamma_multiply(0.20));
        band(b.critical, max as f32, theme::alert().gamma_multiply(0.15));
        for (v, c) in [(b.warn, theme::warning()), (b.critical, theme::alert())] {
            if f64::from(v) < max {
                painter.hline(
                    plot.x_range(),
                    y_of(v),
                    Stroke::new(1.0, c.gamma_multiply(0.55)),
                );
            }
        }
    }
    axes(&painter, plot, max, unit, start, end, &x_of);
    if series.iter().all(|s| s.points.is_empty()) {
        painter.text(
            plot.center(),
            Align2::CENTER_CENTER,
            "No results in this period",
            FontId::proportional(13.0),
            theme::faint(),
        );
        return;
    }
    let clip = painter.with_clip_rect(plot.expand(3.0));
    let gap = width * 5 / 2;
    for s in series {
        let mut run: Vec<Pos2> = Vec::new();
        let mut last: Option<u64> = None;
        for &(t, v) in &s.points {
            if last.is_some_and(|l| t.saturating_sub(l) > gap) {
                if run.len() == 1 {
                    clip.circle_filled(run[0], 2.0, s.color);
                }
                if run.len() > 1 {
                    clip.line(std::mem::take(&mut run), Stroke::new(1.8, s.color));
                }
                run.clear();
            }
            last = Some(t);
            run.push(Pos2::new(x_of(t), y_of(v)));
        }
        match run.len() {
            0 => {}
            1 => {
                clip.circle_filled(run[0], 2.0, s.color);
            }
            _ => {
                clip.line(run, Stroke::new(1.8, s.color));
            }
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
        if let Some(t) = nearest.filter(|t| (x_of(*t) - pointer.x).abs() < 30.0) {
            let x = x_of(t);
            painter.vline(
                x,
                plot.y_range(),
                Stroke::new(1.0, theme::muted().gamma_multiply(0.6)),
            );
            let mut rows: Vec<(Color32, String, f32)> = Vec::new();
            for s in series {
                if let Some(&(pt, v)) = s.points.iter().min_by_key(|p| p.0.abs_diff(t))
                    && pt.abs_diff(t) <= width / 2
                {
                    painter.circle_filled(Pos2::new(x, y_of(v)), 3.5, s.color);
                    rows.push((s.color, format!("{}: {}", s.label, fmt(v)), v));
                }
            }
            rows.sort_by(|a, b| b.2.total_cmp(&a.2));
            let rows: Vec<(Color32, String)> = rows.into_iter().map(|r| (r.0, r.1)).collect();
            let from = t.saturating_sub(width / 2);
            let title = format!(
                "{} ({} min window)",
                when(from, qtime::offset_at(from)),
                width / 60
            );
            tip(&painter, plot, x, &title, &rows);
        }
    }
}

/// Legend with each line's period average.
fn legend(ui: &mut Ui, items: &[(Color32, String)]) {
    ui.horizontal_wrapped(|ui| {
        ui.add_space(AXIS_W);
        for (color, text) in items {
            widgets::dot(ui, *color);
            ui.label(widgets::small(text.as_str()));
            ui.add_space(8.0);
        }
    });
}

/// Semicircle gauge with green, amber and red bands, a value arc and a
/// needle, as Grafana's gauge panels draw it.
#[allow(clippy::too_many_arguments)]
fn gauge(
    ui: &mut Ui,
    title: &str,
    spread: Option<&Spread>,
    scale_max: f32,
    bands: Bands,
    fmt: &dyn Fn(f32) -> String,
    caption: &str,
) {
    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        widgets::caption(ui, title);
        let w = ui.available_width();
        let (response, painter) = ui.allocate_painter(Vec2::new(w, 118.0), Sense::hover());
        let rect = response.rect;
        let radius = (rect.height() - 22.0).min(w / 2.0 - 8.0).max(20.0);
        let center = Pos2::new(rect.center().x, rect.top() + radius + 8.0);
        let pi = std::f32::consts::PI;
        let angle = |v: f32| pi * (1.0 - (v / scale_max).clamp(0.0, 1.0));
        // Threshold bands on the outside.
        let outer = radius;
        let band_in = radius - 5.0;
        ring(
            &painter,
            center,
            band_in,
            outer,
            angle(bands.warn),
            pi,
            theme::ok(),
        );
        ring(
            &painter,
            center,
            band_in,
            outer,
            angle(bands.critical),
            angle(bands.warn),
            theme::warning(),
        );
        ring(
            &painter,
            center,
            band_in,
            outer,
            0.0,
            angle(bands.critical),
            theme::alert(),
        );
        // Track and value arc.
        let (arc_in, arc_out) = (radius - 22.0, radius - 8.0);
        ring(
            &painter,
            center,
            arc_in,
            arc_out,
            0.0,
            pi,
            theme::border().gamma_multiply(0.8),
        );
        match spread {
            Some(s) => {
                let level = Level::of_high(s.avg, bands.warn, bands.critical);
                let color = level_color(level);
                ring(&painter, center, arc_in, arc_out, angle(s.avg), pi, color);
                // Needle.
                let a = angle(s.avg);
                let tipp = Pos2::new(
                    center.x + (radius - 4.0) * a.cos(),
                    center.y - (radius - 4.0) * a.sin(),
                );
                painter.line_segment([center, tipp], Stroke::new(2.0, theme::text()));
                painter.circle_filled(center, 4.0, theme::text());
                painter.text(
                    Pos2::new(center.x, center.y - radius * 0.38),
                    Align2::CENTER_CENTER,
                    fmt(s.avg),
                    FontId::new(22.0, theme::semibold()),
                    color,
                );
                if response.hovered() {
                    response.on_hover_text(format!(
                        "{title} over the period ({}):\n{}",
                        level_word(level),
                        spread_text(s, fmt)
                    ));
                }
            }
            None => {
                painter.text(
                    Pos2::new(center.x, center.y - radius * 0.38),
                    Align2::CENTER_CENTER,
                    "–",
                    FontId::new(22.0, theme::semibold()),
                    theme::faint(),
                );
            }
        }
        painter.text(
            Pos2::new(center.x - radius, center.y + 4.0),
            Align2::CENTER_TOP,
            "0",
            FontId::proportional(10.5),
            theme::faint(),
        );
        painter.text(
            Pos2::new(center.x + radius, center.y + 4.0),
            Align2::CENTER_TOP,
            fmt(scale_max),
            FontId::proportional(10.5),
            theme::faint(),
        );
        ui.vertical_centered(|ui| {
            ui.label(widgets::small(match spread {
                Some(s) => format!("average · now {} · max {}", fmt(s.last), fmt(s.max)),
                None => caption.to_owned(),
            }));
        });
    });
}

/// A headline number on a background coloured by its threshold level.
fn tile(ui: &mut Ui, title: &str, value: &str, detail: &str, level: Option<Level>, hover: &str) {
    let color = level.map_or(theme::text(), level_color);
    let fill = level.map_or(theme::card(), |l| lerp(theme::card(), level_color(l), 0.22));
    let response = egui::Frame::new()
        .fill(fill)
        .stroke(Stroke::new(
            1.0,
            level.map_or(theme::border(), |l| level_color(l).gamma_multiply(0.6)),
        ))
        .corner_radius(CornerRadius::same(theme::RADIUS))
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            widgets::caption(ui, title);
            ui.add_space(2.0);
            ui.label(
                RichText::new(value)
                    .size(30.0)
                    .family(theme::semibold())
                    .color(if level.is_some() {
                        theme::text()
                    } else {
                        color
                    }),
            );
            ui.label(RichText::new(detail).size(12.0).color(if level.is_some() {
                lerp(theme::text(), color, 0.35)
            } else {
                theme::muted()
            }));
        })
        .response;
    if !hover.is_empty() {
        response.on_hover_text(hover);
    }
}

fn lerp(a: Color32, b: Color32, t: f32) -> Color32 {
    let mix = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Color32::from_rgb(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()))
}

/// Download and upload of each speed test as stacked bars over time.
fn speed_bars(ui: &mut Ui, speeds: &[SpeedPoint], start: u64, end: u64, plan: Option<f32>) {
    let (response, painter) =
        ui.allocate_painter(Vec2::new(ui.available_width(), 200.0), Sense::hover());
    let full = response.rect;
    let plot = Rect::from_min_max(
        Pos2::new(full.left() + AXIS_W, full.top() + 8.0),
        Pos2::new(full.right() - 8.0, full.bottom() - 22.0),
    );
    let span = end.saturating_sub(start).max(1) as f64;
    let peak = speeds
        .iter()
        .map(|p| f64::from(p.down.unwrap_or(0.0) + p.up.unwrap_or(0.0)))
        .chain(plan.map(f64::from))
        .fold(0.0, f64::max);
    let max = tidy_max(peak * 1.05);
    let x_of = |t: u64| plot.left() + (t.saturating_sub(start) as f64 / span) as f32 * plot.width();
    let y_of = |v: f32| plot.bottom() - (f64::from(v) / max) as f32 * plot.height();
    axes(&painter, plot, max, "Mbps", start, end, &x_of);
    if speeds.is_empty() {
        painter.text(
            plot.center(),
            Align2::CENTER_CENTER,
            "No speed tests in this period",
            FontId::proportional(13.0),
            theme::faint(),
        );
        return;
    }
    let bar_w = (plot.width() / speeds.len().max(10) as f32 * 0.6).clamp(2.0, 18.0);
    let hovered = response
        .hover_pos()
        .filter(|p| plot.expand(4.0).contains(*p))
        .and_then(|p| {
            speeds
                .iter()
                .min_by(|a, b| {
                    (x_of(a.at) - p.x)
                        .abs()
                        .total_cmp(&(x_of(b.at) - p.x).abs())
                })
                .filter(|s| (x_of(s.at) - p.x).abs() <= bar_w / 2.0 + 6.0)
        });
    for s in speeds {
        let x = x_of(s.at);
        let down = s.down.unwrap_or(0.0);
        let up = s.up.unwrap_or(0.0);
        let highlight = hovered.is_some_and(|h| h.at == s.at);
        let alpha = if hovered.is_none() || highlight {
            1.0
        } else {
            0.55
        };
        let r = |from: f32, to: f32| {
            Rect::from_min_max(
                Pos2::new(x - bar_w / 2.0, y_of(to)),
                Pos2::new(x + bar_w / 2.0, y_of(from)),
            )
        };
        painter.rect_filled(r(0.0, down), 1, theme::incoming().gamma_multiply(alpha));
        painter.rect_filled(
            r(down, down + up),
            1,
            theme::outgoing().gamma_multiply(alpha),
        );
    }
    if let Some(p) = plan {
        painter.hline(
            plot.x_range(),
            y_of(p),
            Stroke::new(1.0, theme::muted().gamma_multiply(0.7)),
        );
        painter.text(
            Pos2::new(plot.right() - 4.0, y_of(p) - 2.0),
            Align2::RIGHT_BOTTOM,
            format!("plan {} Mbps", mbps(p)),
            FontId::proportional(11.0),
            theme::muted(),
        );
    }
    if let Some(s) = hovered {
        let x = x_of(s.at);
        let mut rows = vec![
            (
                theme::incoming(),
                format!(
                    "Download: {}",
                    s.down.map_or("–".into(), |v| format!("{} Mbps", mbps(v)))
                ),
            ),
            (
                theme::outgoing(),
                format!(
                    "Upload: {}",
                    s.up.map_or("–".into(), |v| format!("{} Mbps", mbps(v)))
                ),
            ),
        ];
        if let Some(b) = s.bloat_ms {
            rows.push((
                theme::muted(),
                format!(
                    "Extra delay under load: {} (grade {})",
                    ms(b),
                    s.grade.map_or("–", |g| g.label())
                ),
            ));
        }
        tip(&painter, plot, x, &when(s.at, s.tz), &rows);
    }
}

/// Average web response steps per address as stacked horizontal bars.
fn web_breakdown(ui: &mut Ui, web: &[WebSeries], bands: Bands) {
    let label_w = 170.0;
    let row_h = 26.0;
    let total_w = ui.available_width();
    let (response, painter) = ui.allocate_painter(
        Vec2::new(total_w, row_h * web.len() as f32 + 4.0),
        Sense::hover(),
    );
    let origin = response.rect.min;
    let bar_left = origin.x + label_w;
    let bar_w = (total_w - label_w - 90.0).max(60.0);
    let longest = web
        .iter()
        .map(|w| w.steps.iter().sum::<f32>())
        .fold(1.0f32, f32::max);
    let scale = tidy_max(f64::from(longest)) as f32;
    let pointer = response.hover_pos();
    let mut hovered: Option<&WebSeries> = None;
    for (i, w) in web.iter().enumerate() {
        let y = origin.y + i as f32 * row_h;
        let row = Rect::from_min_size(Pos2::new(origin.x, y), Vec2::new(total_w, row_h));
        if pointer.is_some_and(|p| row.contains(p)) {
            hovered = Some(w);
            painter.rect_filled(
                row,
                CornerRadius::same(4),
                theme::card_hover().gamma_multiply(0.6),
            );
        }
        painter.text(
            Pos2::new(origin.x + 4.0, y + row_h / 2.0),
            Align2::LEFT_CENTER,
            &w.name,
            FontId::proportional(13.0),
            theme::text(),
        );
        let total: f32 = w.steps.iter().sum();
        if w.total.is_none() {
            painter.text(
                Pos2::new(bar_left, y + row_h / 2.0),
                Align2::LEFT_CENTER,
                format!("no successful checks ({} failed)", w.failures),
                FontId::proportional(12.0),
                theme::alert(),
            );
            continue;
        }
        let mut x = bar_left;
        for (j, (_, color)) in steps().iter().enumerate() {
            let seg = w.steps[j] / scale * bar_w;
            if seg > 0.0 {
                painter.rect_filled(
                    Rect::from_min_size(Pos2::new(x, y + 5.0), Vec2::new(seg, row_h - 10.0)),
                    0,
                    *color,
                );
            }
            x += seg;
        }
        let level = Level::of_high(total, bands.warn, bands.critical);
        let mut text = ms(total);
        if w.failures > 0 {
            text.push_str(&format!(" · {} failed", w.failures));
        }
        painter.text(
            Pos2::new(x + 8.0, y + row_h / 2.0),
            Align2::LEFT_CENTER,
            text,
            FontId::proportional(12.0),
            if level == Level::Ok {
                theme::muted()
            } else {
                level_color(level)
            },
        );
    }
    if let Some(w) = hovered {
        let mut text = format!("{}\n{}\n", w.name, w.url);
        for (j, (name, _)) in steps().iter().enumerate() {
            text.push_str(&format!("\n{name}: {}", ms(w.steps[j])));
        }
        if let Some(t) = &w.total {
            text.push_str(&format!(
                "\n\nWhole check: average {}, 95% under {}, highest {}",
                ms(t.avg),
                ms(t.p95),
                ms(t.max)
            ));
        }
        text.push_str(&format!("\n{} checks, {} failed", w.checks, w.failures));
        if let Some((at, last)) = &w.last {
            text.push_str(&format!(
                "\nLatest {}: {}",
                when(*at, qtime::offset_at(*at)),
                match (&last.error, last.status) {
                    (Some(e), _) => e.clone(),
                    (None, Some(s)) => format!("status {s}"),
                    _ => "no answer".into(),
                }
            ));
        }
        response.on_hover_text_at_pointer(text);
    }
    ui.horizontal_wrapped(|ui| {
        ui.add_space(label_w);
        for (name, color) in steps() {
            widgets::dot(ui, color);
            ui.label(widgets::small(name));
            ui.add_space(6.0);
        }
    });
}

fn row_label(t: &quality::dashboard::TargetSeries) -> String {
    match t.role {
        Role::Gateway => format!("{} (home)", t.name),
        Role::Provider => format!("{} (provider)", t.name),
        Role::Internet => t.name.clone(),
    }
}

impl App {
    /// The charts of the Internet page's Dashboard tab.
    pub(super) fn internet_dashboard(&mut self, ui: &mut Ui, report: &quality::analysis::Report) {
        let q = &self.prefs.quality;
        let th = &q.thresholds;
        ui.horizontal(|ui| {
            ui.label(widgets::muted("Period"));
            for r in Range::ALL {
                ui.selectable_value(&mut self.internet_page.range, r, r.label());
            }
        });
        let range = self.internet_page.range;
        let Some(d) = report.dashboards.get(range.index()) else {
            return;
        };
        ui.label(widgets::small(format!(
            "{} ping runs; charts show {}-minute windows. Hover over anything for exact values.",
            d.runs,
            d.width / 60
        )));
        ui.add_space(6.0);
        let latency_bands = Bands {
            warn: th.latency_warn_ms,
            critical: th.latency_critical_ms,
        };
        let jitter_bands = Bands {
            warn: th.jitter_warn_ms,
            critical: th.jitter_critical_ms,
        };
        let (loss_warn, loss_crit) = q.loss_levels();
        let loss_bands = Bands {
            warn: loss_warn,
            critical: loss_crit,
        };
        let web_bands = Bands {
            warn: th.web_warn_ms,
            critical: th.web_critical_ms,
        };
        let ms_fmt = |v: f32| ms(v);
        let loss_fmt = |v: f32| loss_text(v);

        // Gauges.
        ui.columns(4, |c| {
            gauge(
                &mut c[0],
                "Delay to the internet",
                d.latency.as_ref(),
                (th.latency_critical_ms * 1.2).max(50.0),
                latency_bands,
                &ms_fmt,
                "no ping results",
            );
            gauge(
                &mut c[1],
                "Jitter (std. deviation)",
                d.jitter.as_ref(),
                (th.jitter_critical_ms * 1.2).max(10.0),
                jitter_bands,
                &ms_fmt,
                "no ping results",
            );
            gauge(
                &mut c[2],
                "Packet loss",
                d.loss.as_ref(),
                (loss_crit * 1.2).max(5.0),
                loss_bands,
                &loss_fmt,
                "no ping results",
            );
            gauge(
                &mut c[3],
                "Speed test ping",
                d.ping.as_ref(),
                (th.latency_critical_ms * 1.2).max(50.0),
                latency_bands,
                &ms_fmt,
                "no speed tests",
            );
        });
        ui.add_space(8.0);

        // Threshold-coloured tiles.
        let (down_warn, down_crit) = q.down_levels();
        let (up_warn, up_crit) = q.up_levels();
        let speed_basis = |plan: f32| {
            if plan > 0.0 {
                format!("plan {} Mbps", mbps(plan))
            } else {
                "no plan set".to_owned()
            }
        };
        ui.columns(4, |c| {
            let mbps_fmt = |v: f32| format!("{} Mbps", mbps(v));
            match &d.down {
                Some(s) => tile(
                    &mut c[0],
                    "Download",
                    &format!("{} Mbps", mbps(s.avg)),
                    &format!("average of {} · {}", s.count, speed_basis(q.plan.down_mbps)),
                    Some(Level::of_low(s.avg, down_warn, down_crit)),
                    &format!(
                        "Amber below {}, red below {}.\n{}",
                        mbps_fmt(down_warn),
                        mbps_fmt(down_crit),
                        spread_text(s, mbps_fmt)
                    ),
                ),
                None => tile(&mut c[0], "Download", "–", "no speed tests", None, ""),
            }
            match &d.up {
                Some(s) => tile(
                    &mut c[1],
                    "Upload",
                    &format!("{} Mbps", mbps(s.avg)),
                    &format!("average of {} · {}", s.count, speed_basis(q.plan.up_mbps)),
                    Some(Level::of_low(s.avg, up_warn, up_crit)),
                    &format!(
                        "Amber below {}, red below {}.\n{}",
                        mbps_fmt(up_warn),
                        mbps_fmt(up_crit),
                        spread_text(s, mbps_fmt)
                    ),
                ),
                None => tile(&mut c[1], "Upload", "–", "no speed tests", None, ""),
            }
            match &d.dns {
                Some(s) => tile(
                    &mut c[2],
                    "DNS lookup",
                    &ms(s.avg),
                    &format!("this PC's DNS server · 95% under {}", ms(s.p95)),
                    Some(Level::of_high(
                        s.avg,
                        th.web_warn_ms / 5.0,
                        th.web_critical_ms / 5.0,
                    )),
                    &spread_text(s, ms),
                ),
                None => tile(&mut c[2], "DNS lookup", "–", "not checked", None, ""),
            }
            let totals: Vec<f32> = d
                .web
                .iter()
                .filter_map(|w| w.total.map(|t| t.avg))
                .collect();
            let failures: usize = d.web.iter().map(|w| w.failures).sum();
            let checks: usize = d.web.iter().map(|w| w.checks).sum();
            if totals.is_empty() {
                tile(
                    &mut c[3],
                    "Web response",
                    "–",
                    if q.web.enabled {
                        "no checks in this period"
                    } else {
                        "web checks are off"
                    },
                    None,
                    "",
                );
            } else {
                let avg = totals.iter().sum::<f32>() / totals.len() as f32;
                let mut level = Level::of_high(avg, web_bands.warn, web_bands.critical);
                if failures * 10 > checks {
                    level = level.max(Level::Warning);
                }
                tile(
                    &mut c[3],
                    "Web response",
                    &ms(avg),
                    &format!(
                        "average of {} pages · {failures} of {checks} failed",
                        totals.len()
                    ),
                    Some(level),
                    "Average whole-page time across the web addresses checked.",
                );
            }
        });
        ui.add_space(8.0);

        // Delay per target.
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_title(ui, "Delay per target", "average response per window");
            let series: Vec<Series> = d
                .targets
                .iter()
                .enumerate()
                .map(|(i, t)| Series {
                    label: row_label(t),
                    color: palette()[i % 8],
                    points: t.avg.clone(),
                })
                .collect();
            line_chart(
                ui,
                &series,
                d.start,
                d.end,
                d.width,
                "ms",
                220.0,
                Some(latency_bands),
                0.0,
                &ms_fmt,
            );
            let items: Vec<(Color32, String)> = d
                .targets
                .iter()
                .zip(&series)
                .map(|(t, s)| {
                    (
                        s.color,
                        format!(
                            "{} {}",
                            s.label,
                            t.latency_spread.map_or("–".into(), |x| ms(x.avg))
                        ),
                    )
                })
                .collect();
            legend(ui, &items);
        });
        ui.add_space(8.0);

        // Loss and jitter side by side.
        ui.columns(2, |c| {
            card(&mut c[0], |ui| {
                ui.set_min_width(ui.available_width());
                card_title(ui, "Packet loss", "95th percentile per window");
                let series = [Series {
                    label: "Internet targets".into(),
                    color: theme::accent(),
                    points: d.loss_p95.clone(),
                }];
                line_chart(
                    ui,
                    &series,
                    d.start,
                    d.end,
                    d.width,
                    "%",
                    190.0,
                    Some(loss_bands),
                    (loss_warn * 1.5).max(1.0),
                    &loss_fmt,
                );
                ui.label(widgets::small(format!(
                    "Green under {}, amber from {}, red from {}.",
                    loss_text(loss_warn),
                    loss_text(loss_warn),
                    loss_text(loss_crit)
                )));
            });
            card(&mut c[1], |ui| {
                ui.set_min_width(ui.available_width());
                card_title(ui, "Jitter per target", "standard deviation per window");
                let series: Vec<Series> = d
                    .targets
                    .iter()
                    .enumerate()
                    .map(|(i, t)| Series {
                        label: row_label(t),
                        color: palette()[i % 8],
                        points: t.jitter.clone(),
                    })
                    .collect();
                line_chart(
                    ui,
                    &series,
                    d.start,
                    d.end,
                    d.width,
                    "ms",
                    190.0,
                    Some(jitter_bands),
                    0.0,
                    &ms_fmt,
                );
                ui.label(widgets::small(
                    "How much the delay varies within a run. High jitter makes calls and games \
                     choppy.",
                ));
            });
        });
        ui.add_space(8.0);

        // Speed tests.
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_title(
                ui,
                "Speed tests",
                "download and upload of each test, stacked",
            );
            let plan = (q.plan.down_mbps > 0.0).then_some(q.plan.down_mbps);
            speed_bars(ui, &d.speeds, d.start, d.end, plan);
            legend(
                ui,
                &[
                    (
                        theme::incoming(),
                        format!(
                            "Download {}",
                            d.down
                                .map_or("–".into(), |s| format!("{} Mbps avg", mbps(s.avg)))
                        ),
                    ),
                    (
                        theme::outgoing(),
                        format!(
                            "Upload {}",
                            d.up.map_or("–".into(), |s| format!("{} Mbps avg", mbps(s.avg)))
                        ),
                    ),
                ],
            );
        });
        ui.add_space(8.0);

        // Web response times.
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_title(
                ui,
                "Web response times",
                "average of each step, then over time",
            );
            if d.web.is_empty() {
                ui.label(widgets::muted(if q.web.enabled {
                    "No web checks in this period yet. They run with the ping test."
                } else {
                    "Web response checks are off. Turn them on in Settings > Internet tests."
                }));
                return;
            }
            web_breakdown(ui, &d.web, web_bands);
            ui.add_space(6.0);
            let series: Vec<Series> = d
                .web
                .iter()
                .enumerate()
                .map(|(i, w)| Series {
                    label: w.name.clone(),
                    color: palette()[i % 8],
                    points: w.points.iter().map(|p| (p.at, p.total)).collect(),
                })
                .collect();
            line_chart(
                ui,
                &series,
                d.start,
                d.end,
                d.width,
                "ms",
                180.0,
                Some(web_bands),
                0.0,
                &ms_fmt,
            );
            let items: Vec<(Color32, String)> =
                series.iter().map(|s| (s.color, s.label.clone())).collect();
            legend(ui, &items);
        });
        ui.add_space(8.0);

        // Summary table.
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_title(
                ui,
                "Summary for the period",
                "lowest, average, highest and 95th percentile",
            );
            summary_grid(ui, d, q);
        });
    }
}

/// Lowest, average, highest, 95th percentile and latest of everything
/// measured in the period.
fn summary_grid(ui: &mut Ui, d: &Dashboard, q: &quality::Config) {
    let th = &q.thresholds;
    let (loss_warn, loss_crit) = q.loss_levels();
    let (down_warn, down_crit) = q.down_levels();
    let (up_warn, up_crit) = q.up_levels();
    type Fmt = fn(f32) -> String;
    /// Label, values, how to show one, and the level of one.
    type Row<'a> = (String, Option<Spread>, Fmt, Box<dyn Fn(f32) -> Level + 'a>);
    let ms_f: Fmt = ms;
    let loss_f: Fmt = loss_text;
    let mbps_f: Fmt = |v| format!("{} Mbps", mbps(v));
    let mut rows: Vec<Row> = vec![
        (
            "Delay to the internet".into(),
            d.latency,
            ms_f,
            Box::new(|v| Level::of_high(v, th.latency_warn_ms, th.latency_critical_ms)),
        ),
        (
            "Jitter (std. deviation)".into(),
            d.jitter,
            ms_f,
            Box::new(|v| Level::of_high(v, th.jitter_warn_ms, th.jitter_critical_ms)),
        ),
        (
            "Packet loss".into(),
            d.loss,
            loss_f,
            Box::new(move |v| Level::of_high(v, loss_warn, loss_crit)),
        ),
        ("DNS lookup".into(), d.dns, ms_f, Box::new(|_| Level::Ok)),
    ];
    for t in &d.targets {
        rows.push((
            format!("  {}", row_label(t)),
            t.latency_spread,
            ms_f,
            Box::new(|v| Level::of_high(v, th.latency_warn_ms, th.latency_critical_ms)),
        ));
    }
    for w in &d.web {
        rows.push((
            format!("  Web: {}", w.name),
            w.total,
            ms_f,
            Box::new(|v| Level::of_high(v, th.web_warn_ms, th.web_critical_ms)),
        ));
    }
    rows.push((
        "Download".into(),
        d.down,
        mbps_f,
        Box::new(move |v| Level::of_low(v, down_warn, down_crit)),
    ));
    rows.push((
        "Upload".into(),
        d.up,
        mbps_f,
        Box::new(move |v| Level::of_low(v, up_warn, up_crit)),
    ));
    rows.push((
        "Speed test ping".into(),
        d.ping,
        ms_f,
        Box::new(|v| Level::of_high(v, th.latency_warn_ms, th.latency_critical_ms)),
    ));
    egui::Grid::new("dashboard-summary")
        .num_columns(7)
        .spacing([22.0, 5.0])
        .striped(false)
        .show(ui, |ui| {
            for h in [
                "", "Lowest", "Average", "Highest", "95%", "Latest", "Values",
            ] {
                ui.label(
                    RichText::new(h)
                        .size(12.0)
                        .family(theme::semibold())
                        .color(theme::muted()),
                );
            }
            ui.end_row();
            for (label, spread, fmt, level) in &rows {
                ui.label(label.as_str());
                match spread {
                    Some(s) => {
                        let colored = |v: f32| {
                            let l = level(v);
                            RichText::new(fmt(v)).color(if l == Level::Ok {
                                theme::text()
                            } else {
                                level_color(l)
                            })
                        };
                        ui.label(colored(s.min));
                        ui.label(colored(s.avg).family(theme::semibold()));
                        ui.label(colored(s.max));
                        ui.label(colored(s.p95));
                        ui.label(colored(s.last));
                        ui.label(widgets::small(s.count.to_string()));
                    }
                    None => {
                        for _ in 0..6 {
                            ui.label(RichText::new("–").color(theme::faint()));
                        }
                    }
                }
                ui.end_row();
            }
        });
}

/// Settings for web response checks.
pub(super) fn web_settings(ui: &mut Ui, q: &mut quality::Config, new: &mut (String, String)) {
    sub(ui, "Web response test");
    ui.checkbox(
        &mut q.web.enabled,
        "Time these web pages along with the ping test",
    );
    ui.label(widgets::small(
        "Shows how long pages take: name lookup, connecting, encryption, waiting for the \
         server and downloading, like a browser's developer tools.",
    ));
    field(ui, "At most every", |ui| {
        ui.add(egui::Slider::new(&mut q.web.interval_minutes, 1..=240).suffix(" min"));
    });
    field(ui, "Give up on a page after", |ui| {
        ui.add(
            egui::DragValue::new(&mut q.web.timeout_ms)
                .range(500..=30_000)
                .suffix(" ms")
                .speed(50),
        );
        ui.label(widgets::small("read at most"));
        ui.add(
            egui::DragValue::new(&mut q.web.max_kb)
                .range(1..=10_240)
                .suffix(" KB"),
        );
    });
    let mut remove = None;
    egui::Grid::new("web-target-editor")
        .num_columns(4)
        .spacing([10.0, 4.0])
        .show(ui, |ui| {
            for (i, t) in q.web.targets.iter_mut().enumerate() {
                ui.checkbox(&mut t.enabled, "");
                ui.add_sized([140.0, 24.0], egui::TextEdit::singleline(&mut t.name));
                let valid = web::parse_url(&t.url).is_some();
                ui.add_sized(
                    [340.0, 24.0],
                    egui::TextEdit::singleline(&mut t.url)
                        .text_color_opt((!valid).then_some(theme::warning())),
                );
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
                [340.0, 24.0],
                egui::TextEdit::singleline(&mut new.1).hint_text("https://example.com/"),
            );
            let valid = web::parse_url(&new.1).is_some();
            if ui
                .add_enabled(valid && q.web.targets.len() < 16, egui::Button::new("Add"))
                .clicked()
            {
                let name = if new.0.trim().is_empty() {
                    web::parse_url(&new.1).map_or_else(String::new, |u| u.host)
                } else {
                    new.0.trim().to_owned()
                };
                q.web.targets.push(WebTarget {
                    name,
                    url: new.1.trim().to_owned(),
                    enabled: true,
                });
                *new = Default::default();
            }
            ui.end_row();
        });
    if let Some(i) = remove {
        q.web.targets.remove(i);
    }
    let pages = q.web.targets.iter().filter(|t| t.enabled).count();
    let hosts: Vec<String> = q
        .web
        .targets
        .iter()
        .filter(|t| t.enabled)
        .filter_map(|t| web::parse_url(&t.url).map(|u| u.host))
        .collect();
    sends(
        ui,
        &format!(
            "One ordinary web request (GET) to each of the {pages} addresses above, at most \
             every {} minutes while ping tests run, reading up to {} KB of each answer. {} \
             see{} your IP address, as with any visit. Redirects are not followed.",
            q.web.interval_minutes,
            q.web.max_kb,
            if hosts.is_empty() {
                "The sites".to_owned()
            } else {
                hosts.join(", ")
            },
            if hosts.len() == 1 { "s" } else { "" }
        ),
    );
}

/// A pair of sliders for an amber and a red level, kept in order.
fn level_pair(
    ui: &mut Ui,
    label: &str,
    warn: &mut f32,
    critical: &mut f32,
    range: (f32, f32),
    unit: &str,
) {
    field(ui, label, |ui| {
        ui.label(RichText::new("amber").color(theme::warning()).size(12.0));
        ui.add(
            egui::Slider::new(warn, range.0..=range.1)
                .logarithmic(true)
                .suffix(unit),
        );
        ui.label(RichText::new("red").color(theme::alert()).size(12.0));
        ui.add(
            egui::Slider::new(critical, range.0..=range.1)
                .logarithmic(true)
                .suffix(unit),
        );
    });
    if *critical < *warn {
        *critical = *warn;
    }
}

/// Where charts, gauges and warnings turn amber and red.
pub(super) fn threshold_settings(ui: &mut Ui, q: &mut quality::Config) {
    sub(ui, "Warning levels");
    ui.label(widgets::small(
        "Where the dashboard's gauges, tiles and charts turn amber and red. Delay and loss \
         warnings in Alerts use the amber levels.",
    ));
    let t = &mut q.thresholds;
    level_pair(
        ui,
        "Delay to the internet",
        &mut t.latency_warn_ms,
        &mut t.latency_critical_ms,
        (5.0, 2000.0),
        " ms",
    );
    level_pair(
        ui,
        "Jitter",
        &mut t.jitter_warn_ms,
        &mut t.jitter_critical_ms,
        (1.0, 500.0),
        " ms",
    );
    level_pair(
        ui,
        "Packet loss",
        &mut q.loss_warn_pct,
        &mut t.loss_critical_pct,
        (0.1, 100.0),
        "%",
    );
    level_pair(
        ui,
        "Web response",
        &mut t.web_warn_ms,
        &mut t.web_critical_ms,
        (50.0, 30_000.0),
        " ms",
    );
    if q.plan.down_mbps > 0.0 {
        ui.label(widgets::small(format!(
            "Download and upload tiles use your plan: amber below {:.0}% of it, red below half \
             of that.",
            q.plan.meets_at_pct
        )));
    } else {
        ui.label(widgets::small(
            "No plan speed is set, so these speeds are used (higher is better):",
        ));
        let speeds = |ui: &mut Ui, label: &str, warn: &mut f32, critical: &mut f32| {
            field(ui, label, |ui| {
                ui.label(
                    RichText::new("amber below")
                        .color(theme::warning())
                        .size(12.0),
                );
                ui.add(
                    egui::Slider::new(warn, 1.0..=2000.0)
                        .logarithmic(true)
                        .suffix(" Mbps"),
                );
                ui.label(RichText::new("red below").color(theme::alert()).size(12.0));
                ui.add(
                    egui::Slider::new(critical, 0.5..=2000.0)
                        .logarithmic(true)
                        .suffix(" Mbps"),
                );
            });
            if *critical > *warn {
                *critical = *warn;
            }
        };
        speeds(
            ui,
            "Download",
            &mut t.down_warn_mbps,
            &mut t.down_critical_mbps,
        );
        speeds(ui, "Upload", &mut t.up_warn_mbps, &mut t.up_critical_mbps);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticks_follow_the_period() {
        let end = 1_797_206_400;
        let six = time_ticks(end - 6 * 3600, end);
        assert!((5..=7).contains(&six.len()), "{six:?}");
        assert!(six.iter().all(|(_, l)| l.ends_with(":00")));
        let day = time_ticks(end - 86_400, end);
        let labelled = day.iter().filter(|(_, l)| !l.is_empty()).count();
        assert!((7..=8).contains(&labelled), "{day:?}");
        let month = time_ticks(end - 30 * 86_400, end);
        assert!(month.iter().filter(|(_, l)| !l.is_empty()).count() >= 5);
    }

    #[test]
    fn axis_tops_are_tidy() {
        assert_eq!(tidy_max(283.0), 300.0);
        assert_eq!(tidy_max(17.0), 20.0);
        assert_eq!(tidy_max(0.21), 0.25);
        assert_eq!(tidy_max(9.0), 10.0);
        assert_eq!(tidy_max(0.0), 1.0);
        assert_eq!(tidy_steps(300.0), 3);
        assert_eq!(tidy_steps(40.0), 4);
        assert_eq!(tidy_steps(10.0), 5);
    }

    #[test]
    fn formats_values() {
        assert_eq!(loss_text(0.25), "0.25%");
        assert_eq!(loss_text(2.0), "2.0%");
        assert_eq!(loss_text(30.0), "30%");
        assert_eq!(num(123.4), "123");
    }
}
