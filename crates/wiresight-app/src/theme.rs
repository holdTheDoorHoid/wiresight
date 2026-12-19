//! Colours, fonts and spacing for the whole interface.

use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Stroke,
    TextStyle, Vec2,
};
use wiresight_core::Severity;

pub const BG: Color32 = Color32::from_rgb(14, 16, 22);
pub const SURFACE: Color32 = Color32::from_rgb(20, 23, 31);
pub const CARD: Color32 = Color32::from_rgb(26, 30, 40);
pub const CARD_HOVER: Color32 = Color32::from_rgb(33, 38, 51);
pub const BORDER: Color32 = Color32::from_rgb(40, 46, 61);
pub const TEXT: Color32 = Color32::from_rgb(229, 233, 242);
pub const MUTED: Color32 = Color32::from_rgb(142, 151, 173);
pub const FAINT: Color32 = Color32::from_rgb(92, 100, 122);
pub const ACCENT: Color32 = Color32::from_rgb(94, 160, 255);
pub const DOWN: Color32 = Color32::from_rgb(56, 201, 176);
pub const UP: Color32 = Color32::from_rgb(170, 140, 255);
pub const OK: Color32 = Color32::from_rgb(70, 190, 125);
pub const NOTICE: Color32 = Color32::from_rgb(110, 160, 230);
pub const WARNING: Color32 = Color32::from_rgb(240, 176, 76);
pub const ALERT: Color32 = Color32::from_rgb(245, 90, 84);

pub const RADIUS: u8 = 10;
/// Background of pop-up cards.
pub const POPUP: Color32 = Color32::from_rgb(33, 38, 51);

/// Glyphs from Segoe MDL2 Assets, the icon font that ships with Windows.
pub mod icon {
    pub const OVERVIEW: &str = "\u{E80F}";
    pub const PROCESSES: &str = "\u{E71D}";
    pub const CONNECTIONS: &str = "\u{E774}";
    pub const ALERTS: &str = "\u{E7BA}";
    pub const SETTINGS: &str = "\u{E713}";
    pub const SEARCH: &str = "\u{E721}";
    pub const CLOSE: &str = "\u{E711}";
    pub const DOWN: &str = "\u{E896}";
    pub const UP: &str = "\u{E898}";
    pub const TRAFFIC: &str = "\u{E9D2}";
    pub const FIREWALL: &str = "\u{EA18}";
    pub const NETWORK: &str = "\u{E968}";
    pub const INTERNET: &str = "\u{EC4A}";
    pub const SORT_ASCENDING: &str = "\u{E96D}";
    pub const SORT_DESCENDING: &str = "\u{E96E}";
    pub const PAUSE: &str = "\u{E769}";
    pub const PLAY: &str = "\u{E768}";
}

pub fn severity_color(severity: Severity) -> Color32 {
    match severity {
        Severity::Notice => NOTICE,
        Severity::Warning => WARNING,
        Severity::Alert => ALERT,
    }
}

pub fn semibold() -> FontFamily {
    FontFamily::Name("semibold".into())
}

pub fn icons() -> FontFamily {
    FontFamily::Name("icons".into())
}

fn windows_font(file: &str) -> Option<Arc<FontData>> {
    let root = std::env::var_os("SystemRoot")?;
    let path = std::path::Path::new(&root).join("Fonts").join(file);
    std::fs::read(path)
        .ok()
        .map(|bytes| Arc::new(FontData::from_owned(bytes)))
}

/// Apply the theme. Returns whether the Windows icon font was found; without
/// it the interface falls back to text-only navigation.
pub fn install(ctx: &egui::Context) -> bool {
    let mut fonts = FontDefinitions::default();
    let fallback = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();

    // Use the system's own interface fonts so the app looks native. They are
    // read from the Windows fonts folder at start-up, not bundled.
    let mut proportional = fallback.clone();
    let mut bold = fallback.clone();
    if let Some(regular) = windows_font("segoeui.ttf") {
        fonts.font_data.insert("segoe".into(), regular);
        proportional.insert(0, "segoe".into());
        bold.insert(0, "segoe".into());
    }
    if let Some(semibold) = windows_font("seguisb.ttf") {
        fonts.font_data.insert("segoe-semibold".into(), semibold);
        bold.insert(0, "segoe-semibold".into());
    }
    if let Some(mono) = windows_font("consola.ttf") {
        fonts.font_data.insert("consolas".into(), mono);
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "consolas".into());
    }
    let mut icon_family = fallback;
    let has_icons = match windows_font("segmdl2.ttf") {
        Some(mdl2) => {
            fonts.font_data.insert("mdl2".into(), mdl2);
            icon_family.insert(0, "mdl2".into());
            true
        }
        None => false,
    };
    fonts
        .families
        .insert(FontFamily::Proportional, proportional);
    fonts.families.insert(semibold(), bold);
    fonts.families.insert(icons(), icon_family);
    ctx.set_fonts(fonts);

    ctx.set_theme(egui::Theme::Dark);
    ctx.global_style_mut(|style| {
        style.text_styles = [
            (
                TextStyle::Small,
                FontId::new(12.0, FontFamily::Proportional),
            ),
            (TextStyle::Body, FontId::new(14.0, FontFamily::Proportional)),
            (
                TextStyle::Button,
                FontId::new(14.0, FontFamily::Proportional),
            ),
            (
                TextStyle::Monospace,
                FontId::new(13.0, FontFamily::Monospace),
            ),
            (TextStyle::Heading, FontId::new(24.0, semibold())),
        ]
        .into();

        let spacing = &mut style.spacing;
        spacing.item_spacing = Vec2::new(10.0, 8.0);
        spacing.button_padding = Vec2::new(14.0, 7.0);
        spacing.interact_size.y = 30.0;
        spacing.scroll.bar_width = 8.0;
        spacing.scroll.floating = true;

        let visuals = &mut style.visuals;
        visuals.dark_mode = true;
        visuals.override_text_color = Some(TEXT);
        visuals.panel_fill = BG;
        visuals.window_fill = CARD;
        visuals.extreme_bg_color = Color32::from_rgb(10, 12, 17);
        visuals.faint_bg_color = Color32::from_rgb(19, 22, 30);
        visuals.hyperlink_color = ACCENT;
        visuals.warn_fg_color = WARNING;
        visuals.error_fg_color = ALERT;
        visuals.selection.bg_fill = ACCENT.gamma_multiply(0.28);
        visuals.selection.stroke = Stroke::new(1.0, ACCENT);
        visuals.window_corner_radius = CornerRadius::same(RADIUS);
        visuals.menu_corner_radius = CornerRadius::same(8);
        visuals.window_stroke = Stroke::new(1.0, BORDER);

        let radius = CornerRadius::same(7);
        let w = &mut visuals.widgets;
        w.noninteractive.bg_fill = CARD;
        w.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
        w.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
        w.noninteractive.corner_radius = radius;
        w.inactive.bg_fill = CARD_HOVER;
        w.inactive.weak_bg_fill = CARD_HOVER;
        w.inactive.bg_stroke = Stroke::new(1.0, BORDER);
        w.inactive.fg_stroke = Stroke::new(1.0, TEXT);
        w.inactive.corner_radius = radius;
        w.hovered.bg_fill = Color32::from_rgb(44, 51, 68);
        w.hovered.weak_bg_fill = Color32::from_rgb(44, 51, 68);
        w.hovered.bg_stroke = Stroke::new(1.0, FAINT);
        w.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
        w.hovered.corner_radius = radius;
        w.active.bg_fill = ACCENT.gamma_multiply(0.45);
        w.active.weak_bg_fill = ACCENT.gamma_multiply(0.45);
        w.active.bg_stroke = Stroke::new(1.0, ACCENT);
        w.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
        w.active.corner_radius = radius;
        w.open = w.hovered;

        let table = &mut visuals.table;
        table.striped = false;
        table.header_fill = Color32::TRANSPARENT;
        table.hovered_row_fill = Some(CARD);
        table.selected_row_fill = Some(ACCENT.gamma_multiply(0.20));
        table.outer_stroke = Stroke::NONE;
        table.header_stroke = Stroke::new(1.0, BORDER);
        table.row_stroke = Stroke::new(1.0, Color32::from_rgb(24, 28, 37));
        table.column_stroke = Stroke::NONE;
        table.cell_margin = Margin::symmetric(8, 0);
    });
    has_icons
}
