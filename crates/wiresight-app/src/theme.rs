//! Colours, fonts and spacing for the whole interface.

use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Stroke,
    TextStyle, Vec2,
};
use wiresight_core::Severity;

// Deep indigo surfaces, from darkest to lightest.
pub const DEEP: Color32 = Color32::from_rgb(52, 46, 110);
pub const BG: Color32 = Color32::from_rgb(63, 56, 131);
pub const SURFACE: Color32 = Color32::from_rgb(77, 67, 147);
pub const CARD: Color32 = Color32::from_rgb(72, 64, 142);
pub const CARD_HOVER: Color32 = Color32::from_rgb(86, 77, 160);
pub const BORDER: Color32 = Color32::from_rgb(95, 85, 162);
pub const TEXT: Color32 = Color32::from_rgb(242, 241, 252);
pub const MUTED: Color32 = Color32::from_rgb(188, 186, 230);
pub const FAINT: Color32 = Color32::from_rgb(140, 134, 200);
pub const ACCENT: Color32 = Color32::from_rgb(97, 149, 249);
pub const ACCENT_LIGHT: Color32 = Color32::from_rgb(150, 190, 255);
/// Incoming traffic: blue.
pub const DOWN: Color32 = Color32::from_rgb(98, 132, 240);
/// Outgoing traffic: pink.
pub const UP: Color32 = Color32::from_rgb(222, 115, 170);
pub const OK: Color32 = Color32::from_rgb(92, 214, 142);
pub const NOTICE: Color32 = Color32::from_rgb(120, 170, 252);
pub const WARNING: Color32 = Color32::from_rgb(248, 188, 92);
pub const ALERT: Color32 = Color32::from_rgb(240, 100, 112);

pub const RADIUS: u8 = 10;

/// Colour sets for the traffic graphs: incoming, then outgoing.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize,
)]
pub enum GraphColors {
    #[default]
    Wiresight,
    Ocean,
    Forest,
    Sunset,
    Mono,
    Custom,
}

impl GraphColors {
    pub const ALL: [GraphColors; 6] = [
        GraphColors::Wiresight,
        GraphColors::Ocean,
        GraphColors::Forest,
        GraphColors::Sunset,
        GraphColors::Mono,
        GraphColors::Custom,
    ];

    pub fn label(self) -> &'static str {
        match self {
            GraphColors::Wiresight => "Blue and pink",
            GraphColors::Ocean => "Teal and orange",
            GraphColors::Forest => "Green and gold",
            GraphColors::Sunset => "Violet and coral",
            GraphColors::Mono => "Light and grey",
            GraphColors::Custom => "My own colours",
        }
    }

    /// Incoming and outgoing colours. `custom` is used for [`Self::Custom`].
    pub fn colors(self, custom: ([u8; 3], [u8; 3])) -> (Color32, Color32) {
        let rgb = |c: [u8; 3]| Color32::from_rgb(c[0], c[1], c[2]);
        match self {
            GraphColors::Wiresight => (DOWN, UP),
            GraphColors::Ocean => (
                Color32::from_rgb(64, 196, 200),
                Color32::from_rgb(250, 160, 80),
            ),
            GraphColors::Forest => (
                Color32::from_rgb(96, 206, 130),
                Color32::from_rgb(236, 200, 90),
            ),
            GraphColors::Sunset => (
                Color32::from_rgb(160, 120, 255),
                Color32::from_rgb(255, 128, 110),
            ),
            GraphColors::Mono => (
                Color32::from_rgb(225, 228, 245),
                Color32::from_rgb(150, 150, 185),
            ),
            GraphColors::Custom => (rgb(custom.0), rgb(custom.1)),
        }
    }
}

static GRAPH_DOWN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static GRAPH_UP: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn pack(c: Color32) -> u32 {
    u32::from_be_bytes([c.r(), c.g(), c.b(), 1])
}

fn unpack(v: u32, fallback: Color32) -> Color32 {
    let [r, g, b, set] = v.to_be_bytes();
    if set == 0 {
        fallback
    } else {
        Color32::from_rgb(r, g, b)
    }
}

/// Use these colours for incoming and outgoing traffic in graphs.
pub fn set_graph_colors(down: Color32, up: Color32) {
    GRAPH_DOWN.store(pack(down), std::sync::atomic::Ordering::Relaxed);
    GRAPH_UP.store(pack(up), std::sync::atomic::Ordering::Relaxed);
}

/// Incoming traffic colour in graphs.
pub fn down() -> Color32 {
    unpack(GRAPH_DOWN.load(std::sync::atomic::Ordering::Relaxed), DOWN)
}

/// Outgoing traffic colour in graphs.
pub fn up() -> Color32 {
    unpack(GRAPH_UP.load(std::sync::atomic::Ordering::Relaxed), UP)
}
/// Background of pop-up cards.
pub const POPUP: Color32 = Color32::from_rgb(77, 67, 147);

/// Glyphs from Segoe MDL2 Assets, the icon font that ships with Windows.
pub mod icon {
    pub const OVERVIEW: &str = "\u{E80F}";
    pub const PROCESSES: &str = "\u{E71D}";
    pub const CONNECTIONS: &str = "\u{E774}";
    pub const ALERTS: &str = "\u{E7BA}";
    pub const SETTINGS: &str = "\u{E713}";
    pub const SEARCH: &str = "\u{E721}";
    pub const CLOSE: &str = "\u{E711}";
    /// Open in a new window.
    pub const OPEN: &str = "\u{E8A7}";
    pub const DOWN: &str = "\u{E896}";
    pub const UP: &str = "\u{E898}";
    pub const TRAFFIC: &str = "\u{E9D2}";
    pub const FIREWALL: &str = "\u{EA18}";
    pub const NETWORK: &str = "\u{E968}";
    pub const INTERNET: &str = "\u{EC4A}";
    pub const REPORTS: &str = "\u{E9F9}";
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
        visuals.extreme_bg_color = DEEP;
        visuals.faint_bg_color = Color32::from_rgb(68, 60, 138);
        visuals.hyperlink_color = ACCENT;
        visuals.warn_fg_color = WARNING;
        visuals.error_fg_color = ALERT;
        visuals.selection.bg_fill = ACCENT.gamma_multiply(0.45);
        visuals.selection.stroke = Stroke::new(1.0, ACCENT);
        visuals.window_corner_radius = CornerRadius::same(RADIUS);
        visuals.menu_corner_radius = CornerRadius::same(8);
        visuals.window_stroke = Stroke::new(1.0, BORDER);

        let radius = CornerRadius::same(9);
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
        w.hovered.bg_fill = Color32::from_rgb(101, 91, 178);
        w.hovered.weak_bg_fill = Color32::from_rgb(101, 91, 178);
        w.hovered.bg_stroke = Stroke::new(1.0, FAINT);
        w.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
        w.hovered.corner_radius = radius;
        w.active.bg_fill = ACCENT;
        w.active.weak_bg_fill = ACCENT;
        w.active.bg_stroke = Stroke::new(1.0, ACCENT);
        w.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
        w.active.corner_radius = radius;
        w.open = w.hovered;

        let table = &mut visuals.table;
        table.striped = false;
        table.header_fill = Color32::TRANSPARENT;
        table.hovered_row_fill = Some(CARD_HOVER);
        table.selected_row_fill = Some(ACCENT.gamma_multiply(0.35));
        table.outer_stroke = Stroke::NONE;
        table.header_stroke = Stroke::new(1.0, BORDER);
        table.row_stroke = Stroke::new(1.0, Color32::from_rgb(74, 66, 145));
        table.column_stroke = Stroke::NONE;
        table.cell_margin = Margin::symmetric(8, 0);
    });
    has_icons
}
