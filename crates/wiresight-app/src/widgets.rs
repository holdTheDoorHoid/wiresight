//! Small reusable pieces of interface.

use std::collections::VecDeque;

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Frame, Margin, Mesh, Pos2, Rect, RichText, Sense,
    Shape, Stroke, StrokeKind, Ui, Vec2,
};

use crate::columns::TableColumn;
use crate::format;
pub use crate::icons::Program;
use crate::prefs::LiveStyle;
use crate::theme::{self, RADIUS, icon};
use wiresight_collect::Pattern;

/// One measurement of machine-wide network throughput.
#[derive(Debug, Clone)]
pub struct Sample {
    /// Seconds since the app started.
    pub at: f64,
    pub down: f64,
    pub up: f64,
    /// Nobody was using the computer.
    pub idle: bool,
    /// Who was busy at that moment, when per-program traffic is measured.
    pub moment: Option<std::sync::Arc<Moment>>,
}

/// The busiest programs and hosts at one point of the graph.
#[derive(Debug, Clone, Default)]
pub struct Moment {
    /// Name, download rate, upload rate; busiest first.
    pub programs: Vec<(String, f64, f64)>,
    pub hosts: Vec<(String, f64, f64)>,
}

/// Something to mark on the graph's time line, such as an alert.
#[derive(Debug, Clone)]
pub struct Marker {
    /// Seconds since the app started, like [`Sample::at`].
    pub at: f64,
    pub color: Color32,
    pub text: String,
}

/// Extra layers for [`traffic_graph`].
#[derive(Debug, Default)]
pub struct GraphExtras<'a> {
    pub markers: &'a [Marker],
    /// A moment the user clicked, drawn as a line.
    pub pinned: Option<f64>,
    /// How the rates are drawn.
    pub style: LiveStyle,
}

pub fn card_frame() -> Frame {
    Frame::new()
        .fill(theme::card())
        .stroke(Stroke::new(1.0, theme::border()))
        .corner_radius(CornerRadius::same(RADIUS))
        .inner_margin(Margin::same(16))
}

pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    card_frame().show(ui, add).inner
}

pub fn muted(text: impl Into<String>) -> RichText {
    RichText::new(text).color(theme::muted())
}

pub fn small(text: impl Into<String>) -> RichText {
    RichText::new(text).color(theme::muted()).size(12.0)
}

pub fn strong(text: impl Into<String>) -> RichText {
    RichText::new(text).family(theme::semibold())
}

/// Upper-case caption above a group of content.
pub fn caption(ui: &mut Ui, text: &str) {
    ui.label(
        RichText::new(text.to_uppercase())
            .color(theme::faint())
            .size(11.0)
            .family(theme::semibold()),
    );
}

/// Filled circle, used as a status light.
pub fn dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
}

/// Rounded label on a tinted background.
pub fn badge(ui: &mut Ui, text: &str, color: Color32) {
    let font = FontId::new(11.5, theme::semibold());
    let galley = ui.painter().layout_no_wrap(text.to_owned(), font, color);
    let (rect, _) = ui.allocate_exact_size(galley.size() + Vec2::new(16.0, 7.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(99), color.gamma_multiply(0.16));
    ui.painter().galley(
        Pos2::new(rect.left() + 8.0, rect.center().y - galley.size().y / 2.0),
        galley,
        color,
    );
}

/// A headline number with a label, for the overview.
pub fn stat(ui: &mut Ui, label: &str, value: &str, detail: &str, color: Color32) {
    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        caption(ui, label);
        ui.add_space(2.0);
        ui.label(
            RichText::new(value)
                .size(30.0)
                .family(theme::semibold())
                .color(color),
        );
        ui.label(small(detail));
    });
}

/// Round a rate up to a tidy axis maximum: 1, 2 or 5 times a power of 1024.
pub(crate) fn axis_max(peak: f64) -> f64 {
    let mut unit = 1024.0;
    loop {
        for step in [1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0, 500.0] {
            if peak <= unit * step {
                return unit * step;
            }
        }
        unit *= 1024.0;
    }
}

/// Points of a smooth curve through `points` (Catmull-Rom, a few steps
/// between each pair), kept within `floor` so it never dips below zero.
pub fn smooth(points: &[Pos2], floor: f32) -> Vec<Pos2> {
    if points.len() < 3 {
        return points.to_vec();
    }
    const STEPS: usize = 6;
    let mut out = Vec::with_capacity(points.len() * STEPS);
    for i in 0..points.len() - 1 {
        let p0 = points[i.saturating_sub(1)];
        let p1 = points[i];
        let p2 = points[i + 1];
        let p3 = points[(i + 2).min(points.len() - 1)];
        for step in 0..STEPS {
            let t = step as f32 / STEPS as f32;
            let (t2, t3) = (t * t, t * t * t);
            let blend = |a: f32, b: f32, c: f32, d: f32| {
                0.5 * (2.0 * b
                    + (c - a) * t
                    + (2.0 * a - 5.0 * b + 4.0 * c - d) * t2
                    + (3.0 * b - a - 3.0 * c + d) * t3)
            };
            let x = blend(p0.x, p1.x, p2.x, p3.x);
            let y = blend(p0.y, p1.y, p2.y, p3.y).min(floor);
            out.push(Pos2::new(x, y));
        }
    }
    if let Some(last) = points.last() {
        out.push(*last);
    }
    out
}

/// Shaded area between a line and `baseline`, which may lie above it.
pub fn area(points: &[Pos2], baseline: f32, color: Color32) -> Shape {
    let mut mesh = Mesh::default();
    let top = color.gamma_multiply(0.80);
    let bottom = color.gamma_multiply(0.30);
    for (i, p) in points.iter().enumerate() {
        mesh.colored_vertex(*p, top);
        mesh.colored_vertex(Pos2::new(p.x, baseline), bottom);
        if i > 0 {
            let n = (i * 2) as u32;
            mesh.add_triangle(n - 2, n - 1, n);
            mesh.add_triangle(n - 1, n, n + 1);
        }
    }
    Shape::mesh(mesh)
}

/// Live area chart of download and upload rates over the last `window` seconds.
/// Returns the time of the sample the user clicked, if any.
pub fn traffic_graph(
    ui: &mut Ui,
    history: &VecDeque<Sample>,
    now: f64,
    window: f64,
    height: f32,
    extras: &GraphExtras<'_>,
) -> Option<f64> {
    let (response, painter) =
        ui.allocate_painter(Vec2::new(ui.available_width(), height), Sense::click());
    let full = response.rect;
    // Leave room on the left for axis labels.
    let plot = Rect::from_min_max(
        Pos2::new(full.left() + 62.0, full.top() + 8.0),
        Pos2::new(full.right(), full.bottom() - 8.0),
    );

    let visible: Vec<&Sample> = history.iter().filter(|s| now - s.at <= window).collect();
    let peak = visible.iter().map(|s| s.down.max(s.up)).fold(0.0, f64::max);
    let max = axis_max(peak.max(1024.0));

    let x_of = |at: f64| plot.right() - ((now - at) / window) as f32 * plot.width();
    let mirrored = extras.style == LiveStyle::Mirrored;
    let middle = plot.center().y;
    // Rates rise from the bottom; mirrored, download rises from the middle
    // and upload hangs below it.
    let y_at = |value: f64, upload: bool| {
        let share = (value / max) as f32;
        match (mirrored, upload) {
            (false, _) => plot.bottom() - share * plot.height(),
            (true, false) => middle - share * plot.height() / 2.0,
            (true, true) => middle + share * plot.height() / 2.0,
        }
    };
    let y_of = |value: f64| y_at(value, false);

    let grid: Vec<(f32, f64)> = if mirrored {
        (-2..=2i32)
            .map(|s| {
                (
                    middle - s as f32 * plot.height() / 4.0,
                    max * f64::from(s.unsigned_abs()) / 2.0,
                )
            })
            .collect()
    } else {
        (0..=4)
            .map(|s| {
                let v = max * f64::from(s) / 4.0;
                (y_of(v), v)
            })
            .collect()
    };
    for (y, value) in grid {
        painter.hline(
            plot.x_range(),
            y,
            Stroke::new(1.0, theme::border().gamma_multiply(0.7)),
        );
        painter.text(
            Pos2::new(plot.left() - 10.0, y),
            Align2::RIGHT_CENTER,
            format::rate(value),
            FontId::proportional(11.0),
            theme::faint(),
        );
    }

    if visible.len() < 2 {
        painter.text(
            plot.center(),
            Align2::CENTER_CENTER,
            "Collecting…",
            FontId::proportional(13.0),
            theme::faint(),
        );
        return None;
    }

    let clip = painter.with_clip_rect(plot);
    // Idle stretches: shaded bands, like a dimmed screen.
    let mut run: Option<f32> = None;
    for pair in visible.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        if a.idle && run.is_none() {
            run = Some(x_of(a.at));
        }
        if !b.idle
            && let Some(start) = run.take()
        {
            clip.rect_filled(
                Rect::from_min_max(
                    Pos2::new(start, plot.top()),
                    Pos2::new(x_of(b.at), plot.bottom()),
                ),
                0,
                theme::deep().gamma_multiply(0.55),
            );
        }
    }
    if let (Some(start), Some(last)) = (run, visible.last()) {
        clip.rect_filled(
            Rect::from_min_max(
                Pos2::new(start, plot.top()),
                Pos2::new(x_of(last.at), plot.bottom()),
            ),
            0,
            theme::deep().gamma_multiply(0.55),
        );
    }
    /// Colour, the rate drawn, and whether it is the upload.
    type Series = (Color32, fn(&Sample) -> f64, bool);
    let series: [Series; 2] = [
        (theme::up(), |s: &Sample| s.up, true),
        (theme::down(), |s: &Sample| s.down, false),
    ];
    match extras.style {
        LiveStyle::Line | LiveStyle::Mirrored => {
            let baseline = if mirrored { middle } else { plot.bottom() };
            for (color, pick, upload) in series {
                let points: Vec<Pos2> = visible
                    .iter()
                    .map(|s| Pos2::new(x_of(s.at), y_at(pick(s), upload)))
                    .collect();
                // Keep the smoothed curve on its own side of the axis.
                let points = if mirrored && upload {
                    smooth(&points, plot.bottom())
                        .into_iter()
                        .map(|p| Pos2::new(p.x, p.y.max(middle)))
                        .collect()
                } else {
                    smooth(&points, baseline)
                };
                clip.add(area(&points, baseline, color));
                clip.line(points, Stroke::new(1.5, color));
            }
            if mirrored {
                clip.hline(
                    plot.x_range(),
                    middle,
                    Stroke::new(1.0, theme::muted().gamma_multiply(0.5)),
                );
            }
        }
        LiveStyle::Columns => {
            // A pair of bars per sample, ending at its time; as wide as
            // the usual gap between samples.
            let first = x_of(visible[0].at);
            let last = x_of(visible[visible.len() - 1].at);
            let gap = ((last - first) / (visible.len() - 1) as f32).max(2.0);
            for s in &visible {
                let x = x_of(s.at);
                for (i, (color, pick, _)) in series.iter().rev().enumerate() {
                    let left = x - gap * 0.92 + i as f32 * gap * 0.45;
                    let top = y_of(pick(s));
                    if top < plot.bottom() - 0.5 {
                        clip.rect_filled(
                            Rect::from_min_max(
                                Pos2::new(left, top),
                                Pos2::new(left + (gap * 0.42).max(1.0), plot.bottom()),
                            ),
                            CornerRadius::same(1),
                            *color,
                        );
                    }
                }
            }
        }
    }

    // Alerts on the time line: a small dot under the plot, with the text on hover.
    let mut marker_tip = None;
    for marker in extras.markers {
        if now - marker.at > window || marker.at > now {
            continue;
        }
        let center = Pos2::new(x_of(marker.at), plot.bottom() + 4.0);
        painter.circle_filled(center, 3.5, marker.color);
        if response
            .hover_pos()
            .is_some_and(|p| (p - center).length() < 7.0)
        {
            marker_tip = Some(marker.text.clone());
        }
    }
    if let Some(at) = extras.pinned.filter(|at| now - at <= window) {
        let x = x_of(at);
        painter.vline(
            x,
            plot.y_range(),
            Stroke::new(1.5, theme::text().gamma_multiply(0.8)),
        );
    }
    let nearest_to = |x: f32| {
        visible
            .iter()
            .min_by(|a, b| (x_of(a.at) - x).abs().total_cmp(&(x_of(b.at) - x).abs()))
            .map(|s| s.at)
    };
    let clicked = response
        .clicked()
        .then(|| response.interact_pointer_pos())
        .flatten()
        .filter(|p| plot.contains(*p))
        .and_then(|p| nearest_to(p.x));
    if let Some(text) = marker_tip {
        response.clone().on_hover_text(text);
        return clicked;
    }
    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    // Read-out for the sample nearest the pointer.
    if let Some(pointer) = response.hover_pos().filter(|p| plot.contains(*p)) {
        let nearest = visible.iter().min_by(|a, b| {
            (x_of(a.at) - pointer.x)
                .abs()
                .total_cmp(&(x_of(b.at) - pointer.x).abs())
        });
        if let Some(sample) = nearest {
            let x = x_of(sample.at);
            painter.vline(
                x,
                plot.y_range(),
                Stroke::new(1.0, theme::muted().gamma_multiply(0.6)),
            );
            if extras.style != LiveStyle::Columns {
                painter.circle_filled(Pos2::new(x, y_at(sample.down, false)), 3.5, theme::down());
                painter.circle_filled(Pos2::new(x, y_at(sample.up, true)), 3.5, theme::up());
            }
            let mut text = format!(
                "{} ago\n↓ {}\n↑ {}",
                format::age((now - sample.at).max(0.0) as u64),
                format::rate(sample.down),
                format::rate(sample.up)
            );
            if sample.idle {
                text.push_str("\nComputer idle");
            }
            if sample.moment.is_some() {
                text.push_str("\nClick to see who");
            }
            hover_tip(&painter, plot, x, text);
        }
    }
    clicked
}

/// A read-out box beside `x` at the top of `plot`, flipping to the left
/// near the right edge.
pub(crate) fn hover_tip(painter: &egui::Painter, plot: Rect, x: f32, text: String) {
    let galley = painter.layout_no_wrap(text, FontId::proportional(12.0), theme::text());
    let size = galley.size() + Vec2::new(20.0, 14.0);
    let left = if x + 12.0 + size.x > plot.right() {
        (x - 12.0 - size.x).max(plot.left() - 60.0)
    } else {
        x + 12.0
    };
    let tip = Rect::from_min_size(Pos2::new(left, plot.top() + 8.0), size);
    painter.rect_filled(tip, CornerRadius::same(8), theme::surface());
    painter.rect_stroke(
        tip,
        CornerRadius::same(8),
        Stroke::new(1.0, theme::border()),
        StrokeKind::Inside,
    );
    painter.galley(tip.min + Vec2::new(10.0, 7.0), galley, theme::text());
}

/// Horizontal bar showing `fraction` of the available width.
pub fn bar(ui: &mut Ui, fraction: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 6.0), Sense::hover());
    ui.painter().rect_filled(
        rect,
        CornerRadius::same(3),
        theme::border().gamma_multiply(0.6),
    );
    let mut filled = rect;
    filled.set_width(rect.width() * fraction.clamp(0.0, 1.0));
    ui.painter()
        .rect_filled(filled, CornerRadius::same(3), color);
}

/// Column heading that sorts the table when clicked, with an arrow showing
/// the direction. `sort` is the column and whether it sorts descending.
pub fn sort_header<C: TableColumn>(ui: &mut Ui, col: C, sort: &mut (C, bool), has_icons: bool) {
    let active = sort.0 == col;
    let color = if active {
        theme::text()
    } else {
        theme::muted()
    };
    let mut job = egui::text::LayoutJob::default();
    job.append(
        col.heading(),
        0.0,
        egui::TextFormat::simple(FontId::new(12.0, theme::semibold()), color),
    );
    if active {
        let (glyph, family) = match (sort.1, has_icons) {
            (true, true) => (icon::SORT_DESCENDING, theme::icons()),
            (false, true) => (icon::SORT_ASCENDING, theme::icons()),
            (true, false) => ("v", egui::FontFamily::Proportional),
            (false, false) => ("^", egui::FontFamily::Proportional),
        };
        job.append(
            glyph,
            if col.heading().is_empty() { 0.0 } else { 5.0 },
            egui::TextFormat::simple(FontId::new(9.0, family), theme::accent()),
        );
    }
    let label = egui::Label::new(job)
        .selectable(false)
        .sense(Sense::click());
    let response = if col.numeric() {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add(label)
        })
        .inner
    } else {
        ui.add(label)
    };
    let direction = match (active, sort.1) {
        (true, true) => "Sorted largest first. Click to reverse.",
        (true, false) => "Sorted smallest first. Click to reverse.",
        (false, _) => "Click to sort by this column.",
    };
    let response = response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(format!("{}\n{direction}", col.describe()));
    if response.clicked() {
        *sort = if active {
            (col, !sort.1)
        } else {
            // Numbers start with the largest, text from A.
            (col, col.numeric())
        };
    }
}

/// Menu of checkboxes to show and hide table columns. `fixed` cannot be
/// hidden. Returns true if anything changed.
pub fn column_menu<C: TableColumn>(
    ui: &mut Ui,
    visible: &mut Vec<C>,
    defaults: &[C],
    fixed: C,
    traffic: bool,
) -> bool {
    let mut changed = false;
    ui.menu_button("Columns", |ui| {
        ui.set_min_width(240.0);
        egui::ScrollArea::vertical()
            .max_height(460.0)
            .show(ui, |ui| {
                for &col in C::ALL {
                    let mut on = visible.contains(&col);
                    let mut text = RichText::new(col.label());
                    if col.needs_traffic() && !traffic {
                        text = text.color(theme::faint());
                    }
                    let response = ui
                        .add_enabled(col != fixed, egui::Checkbox::new(&mut on, text))
                        .on_hover_text(if col.needs_traffic() && !traffic {
                            format!("{}\nNeeds administrator rights to measure.", col.describe())
                        } else {
                            col.describe().to_owned()
                        });
                    if response.changed() {
                        crate::columns::toggle(visible, col, on);
                        changed = true;
                    }
                }
            });
        ui.separator();
        if ui.button("Reset to default").clicked() {
            *visible = defaults.to_vec();
            changed = true;
            ui.close();
        }
    });
    changed
}

/// Small stacked bar chart: download at the bottom, upload above it.
pub fn sparkline(ui: &mut Ui, down: &[f32], up: &[f32], size: Vec2) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(size, Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(
        rect,
        CornerRadius::same(3),
        theme::border().gamma_multiply(0.35),
    );
    let n = down.len().min(up.len());
    if n == 0 {
        return response;
    }
    let max = down
        .iter()
        .zip(up)
        .map(|(d, u)| d + u)
        .fold(0.0f32, f32::max)
        .max(1.0);
    let width = rect.width() / n as f32;
    for i in 0..n {
        let x = rect.left() + i as f32 * width;
        let d = down[i] / max * rect.height();
        let u = up[i] / max * rect.height();
        let bottom = rect.bottom();
        if d > 0.0 {
            painter.rect_filled(
                Rect::from_min_max(Pos2::new(x, bottom - d), Pos2::new(x + width * 0.8, bottom)),
                0,
                theme::down(),
            );
        }
        if u > 0.0 {
            painter.rect_filled(
                Rect::from_min_max(
                    Pos2::new(x, bottom - d - u),
                    Pos2::new(x + width * 0.8, bottom - d),
                ),
                0,
                theme::up(),
            );
        }
    }
    response
}

/// Colour for a usage pattern.
pub fn pattern_color(pattern: Pattern) -> Color32 {
    match pattern {
        Pattern::Sustained => theme::warning(),
        Pattern::Intermittent => theme::accent(),
        Pattern::Spiky => theme::outgoing(),
        Pattern::Quiet => theme::faint(),
    }
}

pub fn pattern_badge(ui: &mut Ui, pattern: Pattern) {
    let response = ui
        .scope(|ui| badge(ui, pattern.label(), pattern_color(pattern)))
        .response;
    response.on_hover_text(pattern.explain());
}

/// Bar split into download and upload, `fraction` of the width overall.
pub fn split_bar(ui: &mut Ui, fraction: f32, down: f64, up: f64) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 6.0), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        CornerRadius::same(3),
        theme::border().gamma_multiply(0.6),
    );
    let total = (down + up).max(f64::MIN_POSITIVE);
    let filled = rect.width() * fraction.clamp(0.0, 1.0);
    let down_width = filled * (down / total) as f32;
    let mut d = rect;
    d.set_width(down_width);
    let mut u = rect;
    u.set_left(rect.left() + down_width);
    u.set_width(filled - down_width);
    painter.rect_filled(d, CornerRadius::same(3), theme::incoming());
    painter.rect_filled(u, CornerRadius::same(3), theme::outgoing());
}

/// Card shown where per-program traffic would be, explaining why it is
/// missing. Returns true if the user asked to restart as administrator.
pub fn traffic_unavailable(ui: &mut Ui, reason: &str) -> bool {
    let mut restart = false;
    Frame::new()
        .fill(theme::warning().gamma_multiply(0.08))
        .stroke(Stroke::new(1.0, theme::warning().gamma_multiply(0.4)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(strong("Per-program traffic is off").color(theme::warning()));
            ui.add(
                egui::Label::new(muted(format!(
                    "{reason} Windows only reports which program sent or received each \
                     packet to programs running as administrator. Everything else keeps \
                     working without it."
                )))
                .wrap(),
            );
            ui.add_space(4.0);
            if ui.button("Restart as administrator").clicked() {
                restart = true;
            }
        });
    restart
}

/// A rate, or a dash when it is zero.
pub fn rate_text(rate: f64) -> RichText {
    if rate < 1.0 {
        RichText::new("–").color(theme::faint())
    } else {
        RichText::new(format::rate(rate))
    }
}

/// A byte count, or a dash when it is zero.
pub fn bytes_text(bytes: u64) -> RichText {
    if bytes == 0 {
        RichText::new("–").color(theme::faint())
    } else {
        RichText::new(format::bytes(bytes))
    }
}

/// Side of a program icon in lists and tables, in points. Fits the usual
/// table row without making it taller.
pub const PROGRAM_ICON: f32 = 16.0;

/// The program's own icon, [`PROGRAM_ICON`] points square, or a plain
/// window shape while it is being read or when it has none. Draws nothing
/// when program icons are switched off in Settings › Display. Put it before
/// the name in a horizontal layout (table cells are horizontal already).
pub fn program_icon<'a>(ui: &mut Ui, program: impl Into<Program<'a>>) {
    program_icon_sized(ui, program, PROGRAM_ICON);
}

/// [`program_icon`] at another size, such as in pop-ups.
pub fn program_icon_sized<'a>(ui: &mut Ui, program: impl Into<Program<'a>>, side: f32) {
    let image = crate::icons::image(ui.ctx(), program.into(), side);
    if matches!(image, crate::icons::Image::Off) {
        return;
    }
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(side), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let rect = egui::emath::GuiRounding::round_to_pixels(rect, ui.pixels_per_point());
    match image {
        crate::icons::Image::Texture(texture) => {
            ui.painter().image(
                texture.id(),
                rect,
                Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                Color32::WHITE,
            );
        }
        _ => {
            // A neutral window: frame with a title bar.
            let r = rect.shrink(side * 0.1);
            let stroke = Stroke::new(1.0, theme::faint());
            ui.painter().rect(
                r,
                CornerRadius::same(2),
                theme::faint().gamma_multiply(0.15),
                stroke,
                StrokeKind::Inside,
            );
            let bar = r.top() + r.height() * 0.3;
            ui.painter().hline(r.x_range(), bar, stroke);
        }
    }
}

/// A program's icon followed by its name. Returns the name's response.
pub fn program_label<'a>(
    ui: &mut Ui,
    program: impl Into<Program<'a>>,
    text: impl Into<egui::WidgetText>,
) -> egui::Response {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        program_icon(ui, program);
        ui.add(egui::Label::new(text).truncate())
    })
    .inner
}

impl<'a> From<&'a std::path::Path> for Program<'a> {
    fn from(path: &'a std::path::Path) -> Self {
        Program::path(path)
    }
}

impl<'a> From<&'a str> for Program<'a> {
    fn from(name: &'a str) -> Self {
        Program::name(name)
    }
}

impl<'a> From<&'a wiresight_core::ProcessInfo> for Program<'a> {
    fn from(info: &'a wiresight_core::ProcessInfo) -> Self {
        Program::new(info.exe.as_deref(), &info.name)
    }
}

/// Text that can be selected and copied, in the monospace font.
pub fn mono(ui: &mut Ui, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).monospace().size(12.5)).wrap());
}

#[cfg(test)]
mod tests {
    use super::axis_max;

    #[test]
    fn axis_rounds_up_to_tidy_values() {
        assert_eq!(axis_max(1.0), 1024.0);
        assert_eq!(axis_max(1024.0), 1024.0);
        assert_eq!(axis_max(1500.0), 2048.0);
        assert_eq!(axis_max(300.0 * 1024.0), 500.0 * 1024.0);
        assert_eq!(axis_max(600.0 * 1024.0), 1024.0 * 1024.0);
        assert_eq!(axis_max(41.0 * 1024.0 * 1024.0), 50.0 * 1024.0 * 1024.0);
    }
}
