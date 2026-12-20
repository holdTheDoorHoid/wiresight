//! Colours, fonts and spacing for the whole interface.
//!
//! The colours come from the current [`Palette`], chosen with [`Theme`] in
//! Settings › Display. Read them through the functions below, such as
//! [`bg`], [`text`] and [`accent`]; they follow the theme as soon as it is
//! switched with [`apply`].

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Stroke,
    TextStyle, Vec2,
};
use wiresight_core::Severity;

/// Colour themes for the whole interface.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize,
)]
pub enum Theme {
    /// Neutral near-black and greys with a blue accent.
    #[default]
    Dark,
    /// White and very light grey with dark text.
    Light,
    /// The original deep indigo look.
    Classic,
    /// Cool blue-grey.
    Slate,
    /// Black, white and yellow, for the clearest edges and text.
    HighContrast,
}

impl Theme {
    pub const ALL: [Theme; 5] = [
        Theme::Dark,
        Theme::Light,
        Theme::Classic,
        Theme::Slate,
        Theme::HighContrast,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Theme::Dark => "Dark",
            Theme::Light => "Light",
            Theme::Classic => "Classic",
            Theme::Slate => "Slate",
            Theme::HighContrast => "High contrast",
        }
    }

    pub fn palette(self) -> &'static Palette {
        match self {
            Theme::Dark => &DARK,
            Theme::Light => &LIGHT,
            Theme::Classic => &CLASSIC,
            Theme::Slate => &SLATE,
            Theme::HighContrast => &HIGH_CONTRAST,
        }
    }

    fn from_index(i: u8) -> Theme {
        Theme::ALL.get(usize::from(i)).copied().unwrap_or_default()
    }

    fn index(self) -> u8 {
        Theme::ALL.iter().position(|t| *t == self).unwrap_or(0) as u8
    }
}

/// Every colour of one theme.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Palette {
    /// Light text on dark surfaces; false for dark text on light ones.
    pub dark: bool,
    /// Darkest surface: text fields, empty map areas.
    pub deep: Color32,
    /// Window background.
    pub bg: Color32,
    pub surface: Color32,
    pub card: Color32,
    pub card_hover: Color32,
    /// Fill of a hovered button.
    pub hover: Color32,
    pub border: Color32,
    /// Lines between table rows.
    pub row_line: Color32,
    pub faint_bg: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub faint: Color32,
    pub accent: Color32,
    /// Accent for text and thin lines; reads well on cards.
    pub accent_light: Color32,
    /// Text drawn on an `accent` fill.
    pub on_accent: Color32,
    /// Incoming traffic.
    pub down: Color32,
    /// Outgoing traffic.
    pub up: Color32,
    pub ok: Color32,
    pub notice: Color32,
    pub warning: Color32,
    pub alert: Color32,
    /// Background of pop-up cards.
    pub popup: Color32,
}

const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

pub const DARK: Palette = Palette {
    dark: true,
    deep: rgb(22, 22, 25),
    bg: rgb(30, 31, 34),
    surface: rgb(43, 45, 49),
    card: rgb(38, 39, 43),
    card_hover: rgb(50, 52, 57),
    hover: rgb(60, 63, 69),
    border: rgb(62, 64, 71),
    row_line: rgb(47, 49, 54),
    faint_bg: rgb(34, 35, 39),
    text: rgb(232, 234, 238),
    muted: rgb(174, 178, 188),
    faint: rgb(124, 129, 140),
    accent: rgb(56, 132, 230),
    accent_light: rgb(125, 180, 250),
    on_accent: Color32::WHITE,
    down: rgb(84, 150, 240),
    up: rgb(228, 120, 172),
    ok: rgb(84, 204, 132),
    notice: rgb(110, 165, 245),
    warning: rgb(240, 182, 82),
    alert: rgb(240, 98, 106),
    popup: rgb(43, 45, 49),
};

pub const LIGHT: Palette = Palette {
    dark: false,
    deep: rgb(234, 236, 240),
    bg: rgb(245, 246, 248),
    surface: rgb(236, 239, 243),
    card: rgb(255, 255, 255),
    card_hover: rgb(234, 239, 247),
    hover: rgb(222, 229, 240),
    border: rgb(208, 213, 222),
    row_line: rgb(229, 232, 237),
    faint_bg: rgb(240, 242, 246),
    text: rgb(26, 29, 35),
    muted: rgb(78, 85, 99),
    faint: rgb(118, 125, 139),
    accent: rgb(37, 99, 235),
    accent_light: rgb(29, 78, 196),
    on_accent: Color32::WHITE,
    down: rgb(37, 99, 235),
    up: rgb(200, 50, 128),
    ok: rgb(22, 140, 70),
    notice: rgb(36, 104, 214),
    warning: rgb(178, 106, 0),
    alert: rgb(206, 38, 54),
    popup: rgb(255, 255, 255),
};

pub const CLASSIC: Palette = Palette {
    dark: true,
    deep: rgb(52, 46, 110),
    bg: rgb(63, 56, 131),
    surface: rgb(77, 67, 147),
    card: rgb(72, 64, 142),
    card_hover: rgb(86, 77, 160),
    hover: rgb(101, 91, 178),
    border: rgb(95, 85, 162),
    row_line: rgb(74, 66, 145),
    faint_bg: rgb(68, 60, 138),
    text: rgb(242, 241, 252),
    muted: rgb(188, 186, 230),
    faint: rgb(140, 134, 200),
    accent: rgb(97, 149, 249),
    accent_light: rgb(150, 190, 255),
    on_accent: Color32::WHITE,
    down: rgb(98, 132, 240),
    up: rgb(222, 115, 170),
    ok: rgb(92, 214, 142),
    notice: rgb(120, 170, 252),
    warning: rgb(248, 188, 92),
    alert: rgb(240, 100, 112),
    popup: rgb(77, 67, 147),
};

pub const SLATE: Palette = Palette {
    dark: true,
    deep: rgb(21, 27, 37),
    bg: rgb(29, 37, 49),
    surface: rgb(42, 52, 68),
    card: rgb(36, 45, 59),
    card_hover: rgb(48, 60, 78),
    hover: rgb(58, 72, 93),
    border: rgb(63, 77, 99),
    row_line: rgb(43, 53, 69),
    faint_bg: rgb(33, 42, 55),
    text: rgb(227, 233, 241),
    muted: rgb(162, 176, 194),
    faint: rgb(114, 130, 152),
    accent: rgb(14, 150, 210),
    accent_light: rgb(110, 205, 250),
    on_accent: Color32::WHITE,
    down: rgb(70, 170, 240),
    up: rgb(240, 132, 160),
    ok: rgb(76, 216, 130),
    notice: rgb(100, 168, 250),
    warning: rgb(248, 188, 72),
    alert: rgb(246, 110, 110),
    popup: rgb(42, 52, 68),
};

pub const HIGH_CONTRAST: Palette = Palette {
    dark: true,
    deep: rgb(0, 0, 0),
    bg: rgb(0, 0, 0),
    surface: rgb(22, 22, 22),
    card: rgb(10, 10, 10),
    card_hover: rgb(38, 38, 38),
    hover: rgb(56, 56, 56),
    border: rgb(190, 190, 190),
    row_line: rgb(80, 80, 80),
    faint_bg: rgb(16, 16, 16),
    text: rgb(255, 255, 255),
    muted: rgb(228, 228, 228),
    faint: rgb(184, 184, 184),
    accent: rgb(255, 214, 0),
    accent_light: rgb(255, 228, 92),
    on_accent: Color32::BLACK,
    down: rgb(0, 200, 255),
    up: rgb(255, 110, 210),
    ok: rgb(40, 235, 100),
    notice: rgb(110, 200, 255),
    warning: rgb(255, 160, 0),
    alert: rgb(255, 84, 84),
    popup: rgb(22, 22, 22),
};

static CURRENT: AtomicU8 = AtomicU8::new(0);

/// The theme in use.
pub fn current() -> Theme {
    Theme::from_index(CURRENT.load(Ordering::Relaxed))
}

/// The colours in use.
pub fn palette() -> &'static Palette {
    current().palette()
}

/// Darkest surface: text fields, empty map areas.
pub fn deep() -> Color32 {
    palette().deep
}
/// Window background.
pub fn bg() -> Color32 {
    palette().bg
}
pub fn surface() -> Color32 {
    palette().surface
}
pub fn card() -> Color32 {
    palette().card
}
pub fn card_hover() -> Color32 {
    palette().card_hover
}
pub fn border() -> Color32 {
    palette().border
}
pub fn text() -> Color32 {
    palette().text
}
pub fn muted() -> Color32 {
    palette().muted
}
pub fn faint() -> Color32 {
    palette().faint
}
pub fn accent() -> Color32 {
    palette().accent
}
/// Accent for text and thin lines.
pub fn accent_light() -> Color32 {
    palette().accent_light
}
/// Incoming traffic, outside the graphs. Graphs use [`down`], which follows
/// the chosen graph colours.
pub fn incoming() -> Color32 {
    palette().down
}
/// Outgoing traffic, outside the graphs. Graphs use [`up`].
pub fn outgoing() -> Color32 {
    palette().up
}
pub fn ok() -> Color32 {
    palette().ok
}
pub fn notice() -> Color32 {
    palette().notice
}
pub fn warning() -> Color32 {
    palette().warning
}
pub fn alert() -> Color32 {
    palette().alert
}
/// Background of pop-up cards.
pub fn popup() -> Color32 {
    palette().popup
}
/// Whether the theme has light text on dark surfaces.
pub fn is_dark() -> bool {
    palette().dark
}

/// A fixed colour picked for dark backgrounds, darkened on light themes so it
/// still reads there. Use it for one-off chart and badge colours that are not
/// in the palette.
pub fn adapt(color: Color32) -> Color32 {
    if is_dark() {
        color
    } else {
        let f = |c: u8| (f32::from(c) * 0.6) as u8;
        Color32::from_rgba_unmultiplied(f(color.r()), f(color.g()), f(color.b()), color.a())
    }
}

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
    /// The built-in sets are darkened on light themes so they stay visible.
    pub fn colors(self, custom: ([u8; 3], [u8; 3])) -> (Color32, Color32) {
        let rgb = |c: [u8; 3]| Color32::from_rgb(c[0], c[1], c[2]);
        let dark = is_dark();
        match self {
            GraphColors::Wiresight => (incoming(), outgoing()),
            GraphColors::Ocean if dark => (rgb([64, 196, 200]), rgb([250, 160, 80])),
            GraphColors::Ocean => (rgb([0, 140, 150]), rgb([220, 110, 20])),
            GraphColors::Forest if dark => (rgb([96, 206, 130]), rgb([236, 200, 90])),
            GraphColors::Forest => (rgb([30, 150, 70]), rgb([190, 140, 0])),
            GraphColors::Sunset if dark => (rgb([160, 120, 255]), rgb([255, 128, 110])),
            GraphColors::Sunset => (rgb([120, 70, 230]), rgb([230, 80, 60])),
            GraphColors::Mono if dark => (rgb([225, 228, 245]), rgb([150, 150, 185])),
            GraphColors::Mono => (rgb([40, 44, 56]), rgb([140, 146, 160])),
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
    GRAPH_DOWN.store(pack(down), Ordering::Relaxed);
    GRAPH_UP.store(pack(up), Ordering::Relaxed);
}

/// Incoming traffic colour in graphs.
pub fn down() -> Color32 {
    unpack(GRAPH_DOWN.load(Ordering::Relaxed), incoming())
}

/// Outgoing traffic colour in graphs.
pub fn up() -> Color32 {
    unpack(GRAPH_UP.load(Ordering::Relaxed), outgoing())
}

/// Glyphs from Segoe MDL2 Assets, the icon font that ships with Windows.
pub mod icon {
    pub const OVERVIEW: &str = "\u{E80F}";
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
    pub const SORT_ASCENDING: &str = "\u{E96D}";
    pub const SORT_DESCENDING: &str = "\u{E96E}";
    pub const PAUSE: &str = "\u{E769}";
    pub const PLAY: &str = "\u{E768}";
}

pub fn severity_color(severity: Severity) -> Color32 {
    match severity {
        Severity::Notice => notice(),
        Severity::Warning => warning(),
        Severity::Alert => alert(),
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

/// Install fonts, sizes and spacing, and apply `theme`. Returns whether the
/// Windows icon font was found; without it the interface falls back to
/// text-only navigation.
pub fn install(ctx: &egui::Context, theme: Theme) -> bool {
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

    ctx.all_styles_mut(|style| {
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
    });
    apply(ctx, theme);
    has_icons
}

/// Switch to `theme`: the colour functions return its colours from now on,
/// and egui's own widgets, windows and selection follow it.
pub fn apply(ctx: &egui::Context, theme: Theme) {
    CURRENT.store(theme.index(), Ordering::Relaxed);
    let p = theme.palette();
    let egui_theme = if p.dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    };
    ctx.set_theme(egui_theme);
    ctx.style_mut_of(egui_theme, |style| style.visuals = visuals(p));
}

/// egui visuals for a palette.
pub fn visuals(p: &Palette) -> egui::Visuals {
    let mut visuals = if p.dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    visuals.dark_mode = p.dark;
    visuals.override_text_color = Some(p.text);
    visuals.panel_fill = p.bg;
    visuals.window_fill = p.card;
    visuals.extreme_bg_color = if p.dark { p.deep } else { p.card };
    visuals.text_edit_bg_color = Some(if p.dark { p.deep } else { p.card });
    visuals.faint_bg_color = p.faint_bg;
    visuals.hyperlink_color = p.accent_light;
    visuals.warn_fg_color = p.warning;
    visuals.error_fg_color = p.alert;
    visuals.selection.bg_fill = if p.dark {
        p.accent.gamma_multiply(0.45)
    } else {
        p.accent.gamma_multiply(0.25)
    };
    visuals.selection.stroke = Stroke::new(1.0, if p.dark { p.accent } else { p.text });
    visuals.window_corner_radius = CornerRadius::same(RADIUS);
    visuals.menu_corner_radius = CornerRadius::same(8);
    visuals.window_stroke = Stroke::new(1.0, p.border);

    let strong = if p.dark {
        Color32::WHITE
    } else {
        Color32::BLACK
    };
    let radius = CornerRadius::same(9);
    let w = &mut visuals.widgets;
    w.noninteractive.bg_fill = p.card;
    w.noninteractive.weak_bg_fill = p.card;
    w.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    w.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    w.noninteractive.corner_radius = radius;
    w.inactive.bg_fill = p.card_hover;
    w.inactive.weak_bg_fill = p.card_hover;
    w.inactive.bg_stroke = Stroke::new(1.0, p.border);
    w.inactive.fg_stroke = Stroke::new(1.0, p.text);
    w.inactive.corner_radius = radius;
    w.hovered.bg_fill = p.hover;
    w.hovered.weak_bg_fill = p.hover;
    w.hovered.bg_stroke = Stroke::new(1.0, p.faint);
    w.hovered.fg_stroke = Stroke::new(1.0, strong);
    w.hovered.corner_radius = radius;
    w.active.bg_fill = p.accent;
    w.active.weak_bg_fill = p.accent;
    w.active.bg_stroke = Stroke::new(1.0, p.accent);
    w.active.fg_stroke = Stroke::new(1.0, p.on_accent);
    w.active.corner_radius = radius;
    w.open = w.hovered;

    let table = &mut visuals.table;
    table.striped = false;
    table.header_fill = Color32::TRANSPARENT;
    table.hovered_row_fill = Some(p.card_hover);
    table.selected_row_fill = Some(if p.dark {
        p.accent.gamma_multiply(0.35)
    } else {
        p.accent.gamma_multiply(0.18)
    });
    table.outer_stroke = Stroke::NONE;
    table.header_stroke = Stroke::new(1.0, p.border);
    table.row_stroke = Stroke::new(1.0, p.row_line);
    table.column_stroke = Stroke::NONE;
    table.cell_margin = Margin::symmetric(8, 0);
    visuals
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_index_round_trips() {
        for theme in Theme::ALL {
            assert_eq!(Theme::from_index(theme.index()), theme);
        }
        assert_eq!(Theme::from_index(200), Theme::Dark);
    }

    #[test]
    fn only_light_is_light() {
        for theme in Theme::ALL {
            assert_eq!(theme.palette().dark, theme != Theme::Light);
        }
    }
}
