//! Small reusable pieces of interface.

use std::collections::VecDeque;

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Frame, Margin, Mesh, Pos2, Rect, RichText, Sense,
    Shape, Stroke, StrokeKind, Ui, Vec2,
};

use crate::format;
use crate::theme::{self, BORDER, CARD, FAINT, MUTED, RADIUS};

/// One measurement of machine-wide network throughput.
#[derive(Debug, Clone, Copy)]
pub struct Sample {
    /// Seconds since the app started.
    pub at: f64,
    pub down: f64,
    pub up: f64,
}

pub fn card_frame() -> Frame {
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(RADIUS))
        .inner_margin(Margin::same(16))
}

pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    card_frame().show(ui, add).inner
}

pub fn muted(text: impl Into<String>) -> RichText {
    RichText::new(text).color(MUTED)
}

pub fn small(text: impl Into<String>) -> RichText {
    RichText::new(text).color(MUTED).size(12.0)
}

pub fn strong(text: impl Into<String>) -> RichText {
    RichText::new(text).family(theme::semibold())
}

/// Upper-case caption above a group of content.
pub fn caption(ui: &mut Ui, text: &str) {
    ui.label(
        RichText::new(text.to_uppercase())
            .color(FAINT)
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
fn axis_max(peak: f64) -> f64 {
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

fn area(points: &[Pos2], baseline: f32, color: Color32) -> Shape {
    let mut mesh = Mesh::default();
    let top = color.gamma_multiply(0.38);
    let bottom = color.gamma_multiply(0.02);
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
pub fn traffic_graph(ui: &mut Ui, history: &VecDeque<Sample>, now: f64, window: f64, height: f32) {
    let (response, painter) =
        ui.allocate_painter(Vec2::new(ui.available_width(), height), Sense::hover());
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
    let y_of = |value: f64| plot.bottom() - (value / max) as f32 * plot.height();

    for step in 0..=4 {
        let value = max * f64::from(step) / 4.0;
        let y = y_of(value);
        painter.hline(
            plot.x_range(),
            y,
            Stroke::new(1.0, BORDER.gamma_multiply(0.7)),
        );
        painter.text(
            Pos2::new(plot.left() - 10.0, y),
            Align2::RIGHT_CENTER,
            format::rate(value),
            FontId::proportional(11.0),
            FAINT,
        );
    }

    if visible.len() < 2 {
        painter.text(
            plot.center(),
            Align2::CENTER_CENTER,
            "Collecting…",
            FontId::proportional(13.0),
            FAINT,
        );
        return;
    }

    let clip = painter.with_clip_rect(plot);
    for (color, pick) in [
        (theme::DOWN, (|s: &Sample| s.down) as fn(&Sample) -> f64),
        (theme::UP, |s: &Sample| s.up),
    ] {
        let points: Vec<Pos2> = visible
            .iter()
            .map(|s| Pos2::new(x_of(s.at), y_of(pick(s))))
            .collect();
        clip.add(area(&points, plot.bottom(), color));
        clip.line(points, Stroke::new(1.8, color));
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
                Stroke::new(1.0, MUTED.gamma_multiply(0.6)),
            );
            painter.circle_filled(Pos2::new(x, y_of(sample.down)), 3.5, theme::DOWN);
            painter.circle_filled(Pos2::new(x, y_of(sample.up)), 3.5, theme::UP);
            let text = format!(
                "{} ago\n↓ {}\n↑ {}",
                format::age((now - sample.at).max(0.0) as u64),
                format::rate(sample.down),
                format::rate(sample.up)
            );
            let galley = painter.layout_no_wrap(text, FontId::proportional(12.0), theme::TEXT);
            let size = galley.size() + Vec2::new(20.0, 14.0);
            let left = if x + 12.0 + size.x > plot.right() {
                x - 12.0 - size.x
            } else {
                x + 12.0
            };
            let tip = Rect::from_min_size(Pos2::new(left, plot.top() + 8.0), size);
            painter.rect_filled(tip, CornerRadius::same(8), theme::SURFACE);
            painter.rect_stroke(
                tip,
                CornerRadius::same(8),
                Stroke::new(1.0, BORDER),
                StrokeKind::Inside,
            );
            painter.galley(tip.min + Vec2::new(10.0, 7.0), galley, theme::TEXT);
        }
    }
}

/// Horizontal bar showing `fraction` of the available width.
pub fn bar(ui: &mut Ui, fraction: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 6.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(3), BORDER.gamma_multiply(0.6));
    let mut filled = rect;
    filled.set_width(rect.width() * fraction.clamp(0.0, 1.0));
    ui.painter()
        .rect_filled(filled, CornerRadius::same(3), color);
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
