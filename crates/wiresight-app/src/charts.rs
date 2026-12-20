//! The usage chart on the Traffic page, in several styles, drawn with the
//! painter: rate lines, candlesticks, columns, the busiest programs as
//! stacked areas, an hour-by-day grid, and a mirrored area.

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Mesh, Painter, Pos2, Rect, RichText, Sense, Shape,
    Stroke, StrokeKind, Ui, Vec2,
};
use wiresight_collect::UsageChart;
use wiresight_collect::quality::time::{self as qtime, WEEKDAYS};
use wiresight_collect::usage_chart::{Candle, ChartBucket, ChartBuilder, Heatmap};

use crate::format;
use crate::prefs::ChartStyle;
use crate::theme;
use crate::widgets::{self, area, axis_max, hover_tip};

/// Programs shown by name in the programs style; the rest are "Other".
const TOP_PROGRAMS: usize = 5;

/// Colours of the busiest programs, then "Other".
fn program_colors() -> [Color32; TOP_PROGRAMS + 1] {
    [
        theme::accent(),
        theme::warning(),
        theme::ok(),
        Color32::from_rgb(196, 132, 236),
        theme::alert(),
        theme::faint(),
    ]
}

/// Small segmented buttons to switch the chart style, for a row laid out
/// right to left.
pub(crate) fn style_picker(ui: &mut Ui, style: &mut ChartStyle) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        ui.spacing_mut().button_padding = Vec2::new(8.0, 3.0);
        for s in ChartStyle::ALL.into_iter().rev() {
            ui.selectable_value(style, s, RichText::new(s.short()).size(12.0))
                .on_hover_text(format!("{}\n{}", s.label(), s.explain()));
        }
    });
}

/// "14:05", or with seconds.
fn clock(at: u64, tz: i32, seconds: bool) -> String {
    let l = qtime::local(at, tz);
    if seconds {
        let s = (at as i64 + i64::from(tz) * 60).rem_euclid(60);
        format!("{:02}:{:02}:{s:02}", l.hour, l.minute)
    } else {
        format!("{:02}:{:02}", l.hour, l.minute)
    }
}

/// "Mon 14"
fn day(at: u64, tz: i32) -> String {
    let l = qtime::local(at, tz);
    format!("{} {}", WEEKDAYS[usize::from(l.weekday) % 7], l.day)
}

/// A time range as people read it: "14:00–14:05", "Mon 14 18:00–24:00".
pub(crate) fn range_text(start: u64, end: u64, tz: i32) -> String {
    let seconds = end - start < 60 || !start.is_multiple_of(60) || !end.is_multiple_of(60);
    let mut to = clock(end, tz, seconds);
    let (from_day, _) = wiresight_collect::usage_chart::local_day_hour(start, tz);
    let (to_day, _) = wiresight_collect::usage_chart::local_day_hour(end, tz);
    if to_day == from_day + 1 && to.starts_with("00:00") {
        to = to.replacen("00:00", "24:00", 1);
    } else if to_day != from_day {
        to = format!("{} {to}", day(end, tz));
    }
    format!("{} {}–{to}", day(start, tz), clock(start, tz, seconds))
}

/// A bucket length in words: "15 seconds", "hour", "6 hours", "day".
fn period_name(secs: u64) -> String {
    match secs {
        86_400 => "day".to_owned(),
        3600 => "hour".to_owned(),
        60 => "minute".to_owned(),
        s if s.is_multiple_of(3600) => format!("{} hours", s / 3600),
        s if s.is_multiple_of(60) => format!("{} minutes", s / 60),
        s => format!("{s} seconds"),
    }
}

/// Text for the read-out of one bucket.
fn bucket_text(chart: &UsageChart, b: &ChartBucket, style: ChartStyle) -> String {
    let mut text = format!(
        "{}\n↓ {} received   ↑ {} sent",
        range_text(b.start, b.end, chart.tz_minutes),
        format::bytes(b.down),
        format::bytes(b.up)
    );
    if b.total() == 0 {
        text.push_str("\nNo traffic");
        return text;
    }
    text.push_str(&format!(
        "\nAverage ↓ {}  ↑ {}\nPeak {}",
        format::rate(b.down as f64 / b.secs() as f64),
        format::rate(b.up as f64 / b.secs() as f64),
        format::rate(b.peak)
    ));
    if style == ChartStyle::Candles {
        let line = |name: &str, c: &Candle| {
            format!(
                "\n{name}: {} to {}, middle half {} to {}, median {}",
                format::rate(c.min),
                format::rate(c.max),
                format::rate(c.q1),
                format::rate(c.q3),
                format::rate(c.median)
            )
        };
        text.push_str(&line("↓", &b.down_rate));
        text.push_str(&line("↑", &b.up_rate));
        text.push_str(&format!(
            "\nOver {} moments, one per {}",
            b.samples,
            period_name(chart.sample_secs)
        ));
    }
    let shown = if style == ChartStyle::Programs {
        TOP_PROGRAMS
    } else {
        1
    };
    for (i, &(p, d, u)) in b.programs.iter().take(shown).enumerate() {
        let name = chart.programs.get(p).map_or("?", |p| p.name.as_str());
        let lead = if i == 0 { "Busiest: " } else { "             " };
        text.push_str(&format!("\n{lead}{name} ({})", format::bytes(d + u)));
    }
    text
}

/// Value axis: how values map to heights.
struct Axis {
    max: f64,
    /// Values are byte counts rather than rates.
    bytes: bool,
}

impl Axis {
    fn label(&self, value: f64) -> String {
        if self.bytes {
            format::bytes(value as u64)
        } else {
            format::rate(value)
        }
    }
}

/// Tick spacing for the time axis: at most about eight labels.
fn tick_secs(span: u64, bucket: u64) -> u64 {
    const STEPS: [u64; 12] = [
        60, 120, 300, 600, 900, 1800, 3600, 7200, 10_800, 21_600, 43_200, 86_400,
    ];
    STEPS
        .iter()
        .copied()
        .find(|&s| s >= bucket.min(60) && span / s <= 8)
        .unwrap_or(86_400 * span.div_ceil(86_400 * 8))
}

/// Draw the chart. Returns a time range the user clicked.
pub(crate) fn usage_chart(
    ui: &mut Ui,
    chart: &UsageChart,
    style: ChartStyle,
    selected: Option<(u64, u64)>,
    height: f32,
) -> Option<(u64, u64)> {
    if style == ChartStyle::Heatmap {
        if let Some(map) = &chart.heatmap {
            return heatmap(ui, chart, map, selected);
        }
        ui.label(widgets::small(
            "The hour grid needs the 7-day window; showing columns for this one.",
        ));
        return usage_chart(ui, chart, ChartStyle::Columns, selected, height);
    }
    let (response, painter) =
        ui.allocate_painter(Vec2::new(ui.available_width(), height), Sense::click());
    let full = response.rect;
    let plot = Rect::from_min_max(
        Pos2::new(full.left() + 62.0, full.top() + 8.0),
        Pos2::new(full.right() - 4.0, full.bottom() - 22.0),
    );
    let span = chart.end.saturating_sub(chart.start).max(1);
    let x_of = |t: u64| {
        plot.left() + (t.saturating_sub(chart.start) as f64 / span as f64) as f32 * plot.width()
    };
    let mirrored = style == ChartStyle::Mirrored;
    let rate = |bytes: u64, b: &ChartBucket| bytes as f64 / b.secs() as f64;

    let peak = match style {
        ChartStyle::Line | ChartStyle::Mirrored => chart
            .line
            .iter()
            .map(|p| p.down.max(p.up))
            .fold(0.0, f64::max),
        ChartStyle::Candles => chart
            .buckets
            .iter()
            .map(|b| b.down_rate.max.max(b.up_rate.max))
            .fold(0.0, f64::max),
        ChartStyle::Columns => chart
            .buckets
            .iter()
            .map(|b| b.down.max(b.up) as f64)
            .fold(0.0, f64::max),
        ChartStyle::StackedColumns => chart
            .buckets
            .iter()
            .map(|b| b.total() as f64)
            .fold(0.0, f64::max),
        ChartStyle::Programs | ChartStyle::Heatmap => chart
            .buckets
            .iter()
            .map(|b| rate(b.total(), b))
            .fold(0.0, f64::max),
    };
    let axis = Axis {
        max: axis_max(peak.max(1024.0)),
        bytes: matches!(style, ChartStyle::Columns | ChartStyle::StackedColumns),
    };
    let middle = plot.center().y;
    // Height above the baseline for a value; in the mirrored style
    // download rises from the middle and upload hangs below it.
    let y_of = |value: f64, upload: bool| {
        let share = (value / axis.max).clamp(0.0, 1.0) as f32;
        if mirrored {
            if upload {
                middle + share * plot.height() / 2.0
            } else {
                middle - share * plot.height() / 2.0
            }
        } else {
            plot.bottom() - share * plot.height()
        }
    };

    // Value gridlines.
    let grid: Vec<(f32, f64, bool)> = if mirrored {
        (-2..=2i32)
            .map(|s| {
                (
                    middle - s as f32 * plot.height() / 4.0,
                    axis.max * f64::from(s.unsigned_abs()) / 2.0,
                    s == 0,
                )
            })
            .collect()
    } else {
        (0..=4)
            .map(|s| {
                let v = axis.max * f64::from(s) / 4.0;
                (y_of(v, false), v, s == 0)
            })
            .collect()
    };
    for (y, value, base) in grid {
        painter.hline(
            plot.x_range(),
            y,
            Stroke::new(
                1.0,
                theme::border().gamma_multiply(if base { 1.3 } else { 0.7 }),
            ),
        );
        painter.text(
            Pos2::new(plot.left() - 10.0, y),
            Align2::RIGHT_CENTER,
            axis.label(value),
            FontId::proportional(11.0),
            theme::faint(),
        );
    }

    // Time ticks on round local times.
    let tz = i64::from(chart.tz_minutes) * 60;
    let tick = tick_secs(span, chart.bucket_secs);
    let mut t = ((chart.start as i64 + tz).div_euclid(tick as i64) + 1) * tick as i64 - tz;
    while t < chart.end as i64 {
        let at = t.max(0) as u64;
        let x = x_of(at);
        painter.vline(
            x,
            plot.y_range(),
            Stroke::new(1.0, theme::border().gamma_multiply(0.35)),
        );
        let label = if tick >= 86_400 {
            day(at, chart.tz_minutes)
        } else {
            clock(at, chart.tz_minutes, false)
        };
        painter.text(
            Pos2::new(x, plot.bottom() + 4.0),
            Align2::CENTER_TOP,
            label,
            FontId::proportional(11.0),
            theme::faint(),
        );
        t += tick as i64;
    }

    let hovered = response
        .hover_pos()
        .filter(|p| plot.contains(*p))
        .and_then(|p| {
            chart
                .buckets
                .iter()
                .position(|b| p.x >= x_of(b.start) && p.x < x_of(b.end))
        });
    let column = |b: &ChartBucket| {
        Rect::from_min_max(
            Pos2::new(x_of(b.start), plot.top()),
            Pos2::new(x_of(b.end), plot.bottom()),
        )
    };
    if let Some(b) = chart
        .buckets
        .iter()
        .find(|b| selected.is_some_and(|(s, e)| b.start == s && b.end == e))
    {
        painter.rect_filled(column(b), 0, theme::accent().gamma_multiply(0.14));
    }
    if let Some(i) = hovered {
        painter.rect_filled(
            column(&chart.buckets[i]),
            0,
            theme::accent().gamma_multiply(0.07),
        );
    }

    if chart.is_empty() {
        painter.text(
            plot.center(),
            Align2::CENTER_CENTER,
            "No traffic recorded in this window yet",
            FontId::proportional(13.0),
            theme::faint(),
        );
    } else {
        let clip = painter.with_clip_rect(plot.expand(1.0));
        match style {
            ChartStyle::Line | ChartStyle::Mirrored => {
                let baseline = if mirrored { middle } else { plot.bottom() };
                for (color, upload) in [(theme::down(), false), (theme::up(), true)] {
                    let points: Vec<Pos2> = chart
                        .line
                        .iter()
                        .map(|p| {
                            let v = if upload { p.up } else { p.down };
                            Pos2::new(x_of(p.at), y_of(v, upload))
                        })
                        .collect();
                    // Smoothed like the live graph, kept on its side of
                    // the axis.
                    let points: Vec<Pos2> = if upload && mirrored {
                        widgets::smooth(&points, plot.bottom())
                            .into_iter()
                            .map(|p| Pos2::new(p.x, p.y.max(middle)))
                            .collect()
                    } else {
                        widgets::smooth(&points, baseline)
                    };
                    clip.add(area(&points, baseline, color));
                    clip.line(points, Stroke::new(1.5, color));
                }
            }
            ChartStyle::Candles => {
                for b in &chart.buckets {
                    let left = x_of(b.start);
                    let w = x_of(b.end) - left;
                    let body = (w * 0.3).clamp(2.0, 14.0);
                    for (c, color, at) in [
                        (&b.down_rate, theme::down(), 0.3),
                        (&b.up_rate, theme::up(), 0.7),
                    ] {
                        candle(&clip, left + w * at, body, c, color, |v| y_of(v, false));
                    }
                }
            }
            ChartStyle::Columns | ChartStyle::StackedColumns => {
                for b in &chart.buckets {
                    let left = x_of(b.start);
                    let w = x_of(b.end) - left;
                    let bar = |from: f64, to: f64, l: f32, width: f32, color: Color32| {
                        let (top, bottom) = (y_of(to, false), y_of(from, false));
                        if bottom - top >= 0.5 {
                            clip.rect_filled(
                                Rect::from_min_max(
                                    Pos2::new(l, top),
                                    Pos2::new(l + width.max(1.0), bottom),
                                ),
                                CornerRadius::same(2),
                                color,
                            );
                        }
                    };
                    let (d, u) = (b.down as f64, b.up as f64);
                    if style == ChartStyle::Columns {
                        bar(0.0, d, left + w * 0.12, w * 0.36, theme::down());
                        bar(0.0, u, left + w * 0.52, w * 0.36, theme::up());
                    } else {
                        bar(0.0, d, left + w * 0.15, w * 0.7, theme::down());
                        bar(d, d + u, left + w * 0.15, w * 0.7, theme::up());
                    }
                }
            }
            ChartStyle::Programs | ChartStyle::Heatmap => {
                program_areas(&clip, chart, &x_of, &|v| y_of(v, false));
            }
        }
    }

    if let Some(i) = hovered {
        let b = &chart.buckets[i];
        let x = x_of(b.end).min(plot.right() - 2.0);
        let mut text = bucket_text(chart, b, style);
        if b.total() > 0 {
            text.push_str("\nClick to list the programs in this period");
        }
        hover_tip(&painter, plot, x, text);
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let clicked = hovered
        .filter(|_| response.clicked())
        .map(|i| (chart.buckets[i].start, chart.buckets[i].end));

    legend(ui, chart, style);
    clicked
}

/// One candle: a wick from min to max, a body over the middle half, and
/// a tick at the median.
fn candle(
    painter: &Painter,
    x: f32,
    width: f32,
    c: &Candle,
    color: Color32,
    y_of: impl Fn(f64) -> f32,
) {
    if c.max <= 0.0 {
        return;
    }
    painter.vline(
        x,
        egui::Rangef::new(y_of(c.max), y_of(c.min)),
        Stroke::new(1.2, color),
    );
    let (top, bottom) = (y_of(c.q3), y_of(c.q1));
    let body = Rect::from_min_max(
        Pos2::new(x - width / 2.0, top.min(bottom - 2.0)),
        Pos2::new(x + width / 2.0, bottom),
    );
    painter.rect_filled(body, CornerRadius::same(2), color.gamma_multiply(0.55));
    painter.rect_stroke(
        body,
        CornerRadius::same(2),
        Stroke::new(1.0, color),
        StrokeKind::Inside,
    );
    painter.hline(
        egui::Rangef::new(x - width / 2.0, x + width / 2.0),
        y_of(c.median),
        Stroke::new(1.5, theme::text()),
    );
}

/// Stacked areas: the busiest programs from the bottom up, then "Other".
fn program_areas(
    painter: &Painter,
    chart: &UsageChart,
    x_of: &dyn Fn(u64) -> f32,
    y_of: &dyn Fn(f64) -> f32,
) {
    let layers = TOP_PROGRAMS.min(chart.programs.len());
    // Rates per layer per bucket.
    let mut rates: Vec<Vec<f64>> = vec![Vec::with_capacity(chart.buckets.len()); layers + 1];
    for b in &chart.buckets {
        let secs = b.secs() as f64;
        let mut named = 0;
        for (layer, rates) in rates.iter_mut().enumerate().take(layers) {
            let bytes = b
                .programs
                .iter()
                .find(|p| p.0 == layer)
                .map_or(0, |p| p.1 + p.2);
            named += bytes;
            rates.push(bytes as f64 / secs);
        }
        rates[layers].push(b.total().saturating_sub(named) as f64 / secs);
    }
    // Points at each bucket's middle, stretched to the window's edges.
    let mut xs: Vec<f32> = chart
        .buckets
        .iter()
        .map(|b| x_of(b.start + (b.end - b.start) / 2))
        .collect();
    let index: Vec<usize> = std::iter::once(0)
        .chain(0..chart.buckets.len())
        .chain(std::iter::once(chart.buckets.len().saturating_sub(1)))
        .collect();
    xs.insert(0, x_of(chart.start));
    xs.push(x_of(chart.end));
    let mut lower = vec![0.0f64; xs.len()];
    for (layer, values) in rates.iter().enumerate() {
        let upper: Vec<f64> = lower
            .iter()
            .zip(&index)
            .map(|(low, &i)| low + values.get(i).copied().unwrap_or(0.0))
            .collect();
        let color = program_colors()[if layer == layers { TOP_PROGRAMS } else { layer }];
        let mut mesh = Mesh::default();
        let fill = color.gamma_multiply(0.45);
        for (i, x) in xs.iter().enumerate() {
            mesh.colored_vertex(Pos2::new(*x, y_of(upper[i])), fill);
            mesh.colored_vertex(Pos2::new(*x, y_of(lower[i])), fill);
            if i > 0 {
                let n = (i * 2) as u32;
                mesh.add_triangle(n - 2, n - 1, n);
                mesh.add_triangle(n - 1, n, n + 1);
            }
        }
        painter.add(Shape::mesh(mesh));
        let line: Vec<Pos2> = xs
            .iter()
            .zip(&upper)
            .map(|(x, v)| Pos2::new(*x, y_of(*v)))
            .collect();
        painter.line(line, Stroke::new(1.3, color));
        lower = upper;
    }
}

/// Legend and a line on how to read the style.
fn legend(ui: &mut Ui, chart: &UsageChart, style: ChartStyle) {
    ui.horizontal_wrapped(|ui| {
        ui.add_space(62.0);
        if style == ChartStyle::Programs {
            for (i, p) in chart.programs.iter().take(TOP_PROGRAMS).enumerate() {
                widgets::dot(ui, program_colors()[i]);
                ui.label(widgets::small(p.name.as_str()));
                ui.add_space(6.0);
            }
            if chart.programs.len() > TOP_PROGRAMS || chart.programs.is_empty() {
                widgets::dot(ui, program_colors()[TOP_PROGRAMS]);
                ui.label(widgets::small("Other"));
            }
        } else {
            widgets::dot(ui, theme::down());
            ui.label(widgets::small("Incoming"));
            ui.add_space(6.0);
            widgets::dot(ui, theme::up());
            ui.label(widgets::small("Outgoing"));
            ui.add_space(12.0);
            let note = match style {
                ChartStyle::Candles => format!(
                    "Per {}: line from slowest to fastest moment, body over the middle half, \
                     tick at the median",
                    period_name(chart.bucket_secs)
                ),
                ChartStyle::Columns | ChartStyle::StackedColumns => {
                    format!("Data moved per {}", period_name(chart.bucket_secs))
                }
                ChartStyle::Mirrored => "Download above the line, upload below".to_owned(),
                _ => String::new(),
            };
            if !note.is_empty() {
                ui.label(RichText::new(note).size(11.5).color(theme::faint()))
                    .on_hover_text(style.explain());
            }
        }
    });
}

/// Hour-by-day grid. Returns the hour the user clicked.
fn heatmap(
    ui: &mut Ui,
    chart: &UsageChart,
    map: &Heatmap,
    selected: Option<(u64, u64)>,
) -> Option<(u64, u64)> {
    let label_w = 62.0;
    let cell_h = 22.0;
    let rows = map.rows.len().max(1);
    let width = ui.available_width();
    let cell_w = ((width - label_w) / 24.0).max(8.0);
    let (response, painter) = ui.allocate_painter(
        Vec2::new(width, cell_h * rows as f32 + 20.0),
        Sense::click(),
    );
    let origin = response.rect.min;
    let peak = map.peak().max(1) as f64;
    let tz = chart.tz_minutes;
    // The hour a cell covers, clipped to the window; None if outside it.
    let hour_range = |row: usize, hour: usize| {
        let start = map.rows[row].start + hour as u64 * 3600;
        let end = start + 3600;
        (end > chart.start && start < chart.end)
            .then(|| (start.max(chart.start), end.min(chart.end)))
    };
    for (r, row) in map.rows.iter().enumerate() {
        let y = origin.y + r as f32 * cell_h;
        painter.text(
            Pos2::new(origin.x, y + cell_h / 2.0),
            Align2::LEFT_CENTER,
            day(row.start + 3600, tz),
            FontId::proportional(11.5),
            theme::muted(),
        );
        for (hour, &(d, u)) in row.hours.iter().enumerate() {
            let rect = Rect::from_min_size(
                Pos2::new(origin.x + label_w + hour as f32 * cell_w, y),
                Vec2::new(cell_w - 2.0, cell_h - 2.0),
            );
            let color = match hour_range(r, hour) {
                None => theme::border().gamma_multiply(0.15),
                Some(_) if d + u == 0 => theme::border().gamma_multiply(0.45),
                Some(_) => {
                    let t = ((d + u) as f64 / peak).sqrt() as f32;
                    lerp(theme::border(), theme::accent(), 0.15 + 0.85 * t)
                }
            };
            painter.rect_filled(rect, CornerRadius::same(3), color);
            if selected.is_some_and(|s| Some(s) == hour_range(r, hour)) {
                painter.rect_stroke(
                    rect,
                    CornerRadius::same(3),
                    Stroke::new(1.5, theme::text()),
                    StrokeKind::Inside,
                );
            }
        }
    }
    for hour in (0..24).step_by(3) {
        painter.text(
            Pos2::new(
                origin.x + label_w + hour as f32 * cell_w,
                origin.y + cell_h * rows as f32 + 3.0,
            ),
            Align2::LEFT_TOP,
            format!("{hour:02}:00"),
            FontId::proportional(11.0),
            theme::faint(),
        );
    }
    let mut clicked = None;
    if let Some(pointer) = response.hover_pos() {
        let col = ((pointer.x - origin.x - label_w) / cell_w).floor();
        let row = ((pointer.y - origin.y) / cell_h).floor();
        if (0.0..24.0).contains(&col) && row >= 0.0 && (row as usize) < map.rows.len() {
            let (r, hour) = (row as usize, col as usize);
            if let Some(range) = hour_range(r, hour) {
                let (d, u) = map.rows[r].hours[hour];
                let text = format!(
                    "{}\n↓ {} received   ↑ {} sent\nClick to list the programs",
                    range_text(range.0, range.1, tz),
                    format::bytes(d),
                    format::bytes(u)
                );
                response.clone().on_hover_text_at_pointer(text);
                if response.clicked() {
                    clicked = Some(range);
                }
            }
        }
    }
    ui.horizontal(|ui| {
        ui.add_space(label_w);
        ui.label(widgets::small("Less"));
        for t in [0.0, 0.25, 0.5, 0.75, 1.0] {
            let (rect, _) = ui.allocate_exact_size(Vec2::new(14.0, 12.0), Sense::hover());
            ui.painter().rect_filled(
                rect,
                CornerRadius::same(2),
                lerp(theme::border(), theme::accent(), 0.15 + 0.85 * t),
            );
        }
        ui.label(widgets::small("More"));
        ui.add_space(12.0);
        ui.label(
            RichText::new("Each square is one hour, in local time")
                .size(11.5)
                .color(theme::faint()),
        );
    });
    clicked
}

fn lerp(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Color32::from_rgb(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()))
}

/// Made-up but plausible usage, for the screenshot tour when nothing was
/// recorded: a few programs, busier in the day, with bursts.
pub(crate) fn sample_chart(start: u64, end: u64, tz: i32) -> UsageChart {
    const PROGRAMS: [(&str, f64, f64); 7] = [
        ("chrome.exe", 160_000.0, 0.08),
        ("steam.exe", 90_000.0, 0.02),
        ("OneDrive.exe", 40_000.0, 1.2),
        ("ms-teams.exe", 30_000.0, 0.6),
        ("svchost.exe", 12_000.0, 0.3),
        ("Spotify.exe", 9_000.0, 0.05),
        ("Code.exe", 3_000.0, 0.4),
    ];
    let step = if end - start <= 900 { 2 } else { 60 };
    let now = end;
    let mut builder = ChartBuilder::new(start, end, step, tz);
    let mut seed: u64 = 0x2545_F491_4F6C_DD1D;
    let mut random = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % 10_000) as f64 / 10_000.0
    };
    let mut t = start - start % step + step;
    while t <= now {
        let (_, hour) = wiresight_collect::usage_chart::local_day_hour(t, tz);
        let daytime = if (8..23).contains(&hour) { 1.0 } else { 0.12 };
        for (name, rate, up_share) in PROGRAMS {
            let r = random();
            let burst = if r > 0.93 { 6.0 } else { 1.0 };
            if r < 0.35 {
                continue;
            }
            let down = rate * daytime * burst * (0.3 + random()) * step as f64;
            builder.add(
                name,
                name,
                t,
                down as u64,
                (down * up_share * (0.5 + random())) as u64,
            );
        }
        t += step;
    }
    builder.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticks_stay_few_and_round() {
        assert_eq!(tick_secs(300, 15), 60);
        assert_eq!(tick_secs(3600, 300), 600);
        assert_eq!(tick_secs(86_400, 3600), 10_800);
        assert_eq!(tick_secs(7 * 86_400, 21_600), 86_400);
    }

    #[test]
    fn names_periods() {
        assert_eq!(period_name(15), "15 seconds");
        assert_eq!(period_name(300), "5 minutes");
        assert_eq!(period_name(3600), "hour");
        assert_eq!(period_name(21_600), "6 hours");
        assert_eq!(period_name(86_400), "day");
    }

    #[test]
    fn reads_ranges() {
        // 2023-11-14 22:00:00 UTC.
        let t = 1_699_999_200;
        assert_eq!(range_text(t, t + 3600, 0), "Tue 14 22:00–23:00");
        assert_eq!(
            range_text(t + 7200, t + 7200 + 21_600, 0),
            "Wed 15 00:00–06:00"
        );
        assert_eq!(range_text(t, t + 7200, 0), "Tue 14 22:00–24:00");
        assert_eq!(range_text(t, t + 15, 0), "Tue 14 22:00:00–22:00:15");
    }

    #[test]
    fn sample_has_traffic() {
        let now = 1_700_000_000;
        for window in [300, 3600, 7 * 86_400] {
            let chart = sample_chart(now - window, now, 60);
            assert!(!chart.is_empty());
            assert!(chart.programs.len() >= TOP_PROGRAMS);
        }
    }
}
