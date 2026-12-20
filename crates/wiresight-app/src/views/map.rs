//! World map: where this PC's internet connections go, by country.
//!
//! Country outlines are Natural Earth's 1:110m set (public domain), kept
//! in `assets/world-110m.txt` and built into the program, so the map needs
//! no download. Countries and cities come from the address databases the
//! user chose to download (Settings › Address lookup); without them the map
//! still draws but cannot place anything.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, Layout, Mesh, Pos2, Rect, RichText, Sense, Shape, Stroke, Ui, Vec2,
};
use wiresight_collect::firewall::{Action, Remote, Rule};
use wiresight_collect::{Breakdown, ReachFilter};
use wiresight_core::AddrScope;

use crate::app::App;
use crate::format;
use crate::theme;
use crate::views::firewall::Request;
use crate::views::remote;
use crate::widgets::{self, card};

const OUTLINES: &str = include_str!("../../assets/world-110m.txt");

/// Latitudes shown: Antarctica and the far north add little.
const LAT_TOP: f32 = 84.0;
const LAT_BOTTOM: f32 = -58.0;
/// How often data over a period is read again.
const PERIOD_EVERY: Duration = Duration::from_secs(30);
fn land() -> Color32 {
    theme::border()
}

/// One country's outline.
struct Country {
    /// ISO 3166 two-letter code, upper case; "--" when it has none.
    code: String,
    name: String,
    /// Outer rings in (longitude, latitude) degrees.
    rings: Vec<Vec<[f32; 2]>>,
    /// Triangles of each ring, as indices into it.
    triangles: Vec<Vec<[u32; 3]>>,
    /// Longitude and latitude bounds: min x, min y, max x, max y.
    bounds: [f32; 4],
}

fn world() -> &'static [Country] {
    static WORLD: OnceLock<Vec<Country>> = OnceLock::new();
    WORLD.get_or_init(|| parse(OUTLINES))
}

fn parse(text: &str) -> Vec<Country> {
    let mut out: Vec<Country> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("C ") {
            let (code, name) = rest.split_once(' ').unwrap_or((rest, rest));
            out.push(Country {
                code: code.to_owned(),
                name: name.to_owned(),
                rings: Vec::new(),
                triangles: Vec::new(),
                bounds: [f32::MAX, f32::MAX, f32::MIN, f32::MIN],
            });
        } else if let Some(rest) = line.strip_prefix("R ")
            && let Some(country) = out.last_mut()
        {
            let numbers: Vec<f32> = rest
                .split(' ')
                .filter_map(|n| n.parse::<i32>().ok())
                .map(|n| n as f32 / 10.0)
                .collect();
            let mut ring: Vec<[f32; 2]> = numbers.as_chunks::<2>().0.to_vec();
            if ring.len() > 1 && ring.first() == ring.last() {
                ring.pop();
            }
            if ring.len() < 3 {
                continue;
            }
            for p in &ring {
                let b = &mut country.bounds;
                b[0] = b[0].min(p[0]);
                b[1] = b[1].min(p[1]);
                b[2] = b[2].max(p[0]);
                b[3] = b[3].max(p[1]);
            }
            country.triangles.push(triangulate(&ring));
            country.rings.push(ring);
        }
    }
    out
}

/// Twice the signed area of a ring: positive when counter-clockwise.
fn area2(ring: &[[f32; 2]]) -> f32 {
    let mut sum = 0.0;
    for i in 0..ring.len() {
        let a = ring[i];
        let b = ring[(i + 1) % ring.len()];
        sum += a[0] * b[1] - b[0] * a[1];
    }
    sum
}

fn cross(o: [f32; 2], a: [f32; 2], b: [f32; 2]) -> f32 {
    (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0])
}

/// Ear clipping. Rings at this scale have a few hundred points at most,
/// and run once at start, so the simple quadratic method is enough. A ring
/// that cannot be fully clipped (a self-touching outline) gets its
/// remaining points fanned, which may overdraw a little but never panics.
fn triangulate(ring: &[[f32; 2]]) -> Vec<[u32; 3]> {
    let n = ring.len();
    let mut idx: Vec<u32> = (0..n as u32).collect();
    if area2(ring) < 0.0 {
        idx.reverse();
    }
    let mut out = Vec::with_capacity(n.saturating_sub(2));
    while idx.len() > 3 {
        let m = idx.len();
        let ear = (0..m).find(|&i| {
            let (ia, ib, ic) = (idx[(i + m - 1) % m], idx[i], idx[(i + 1) % m]);
            let (a, b, c) = (ring[ia as usize], ring[ib as usize], ring[ic as usize]);
            if cross(a, b, c) <= 0.0 {
                return false;
            }
            !idx.iter().any(|&j| {
                if j == ia || j == ib || j == ic {
                    return false;
                }
                let p = ring[j as usize];
                cross(a, b, p) >= 0.0 && cross(b, c, p) >= 0.0 && cross(c, a, p) >= 0.0
            })
        });
        let Some(i) = ear else {
            // No ear found: fan what is left.
            for k in 1..idx.len() - 1 {
                out.push([idx[0], idx[k], idx[k + 1]]);
            }
            return out;
        };
        out.push([idx[(i + m - 1) % m], idx[i], idx[(i + 1) % m]]);
        idx.remove(i);
    }
    if idx.len() == 3 {
        out.push([idx[0], idx[1], idx[2]]);
    }
    out
}

fn contains(ring: &[[f32; 2]], p: [f32; 2]) -> bool {
    let mut inside = false;
    let mut j = ring.len() - 1;
    for i in 0..ring.len() {
        let (a, b) = (ring[i], ring[j]);
        if (a[1] > p[1]) != (b[1] > p[1])
            && p[0] < (b[0] - a[0]) * (p[1] - a[1]) / (b[1] - a[1]) + a[0]
        {
            inside = !inside;
        }
        j = i;
    }
    inside
}

fn country_at(lon_lat: [f32; 2]) -> Option<&'static Country> {
    world().iter().find(|c| {
        let b = c.bounds;
        lon_lat[0] >= b[0]
            && lon_lat[0] <= b[2]
            && lon_lat[1] >= b[1]
            && lon_lat[1] <= b[3]
            && c.rings.iter().any(|r| contains(r, lon_lat))
    })
}

fn country_name(code: &str) -> Option<&'static str> {
    world()
        .iter()
        .find(|c| c.code.eq_ignore_ascii_case(code))
        .map(|c| c.name.as_str())
}

/// What the map shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum MapSpan {
    /// Connections open now.
    #[default]
    Now,
    Day,
    Week,
}

impl MapSpan {
    fn label(self) -> &'static str {
        match self {
            MapSpan::Now => "Now",
            MapSpan::Day => "Last 24 hours",
            MapSpan::Week => "Last 7 days",
        }
    }
}

/// Use per country code, shared between frames.
type Stats = Arc<HashMap<String, Stat>>;

/// One remote address in a country, open now.
#[derive(Debug, Clone)]
struct Host {
    ip: IpAddr,
    name: Option<String>,
    place: String,
    org: String,
    programs: Vec<String>,
    connections: usize,
    rate: f64,
}

#[derive(Debug, Clone, Default)]
struct Stat {
    connections: usize,
    down: f64,
    up: f64,
    hosts: Vec<Host>,
}

impl Stat {
    fn weight(&self) -> f64 {
        self.down + self.up + self.connections as f64
    }
}

/// A city with connections, for a dot.
#[derive(Debug, Clone)]
struct Dot {
    lon: f32,
    lat: f32,
    place: String,
    connections: usize,
    rate: f64,
}

#[derive(Debug, Default)]
pub(crate) struct Page {
    pub span: MapSpan,
    /// Zoom, 1 shows the whole world.
    zoom: f32,
    /// Longitude and latitude at the centre of the view.
    center: [f32; 2],
    /// Country picked by clicking.
    selected: Option<String>,
    period: Option<(MapSpan, Instant, Stats)>,
}

impl Page {
    fn zoom(&self) -> f32 {
        if self.zoom < 1.0 { 1.0 } else { self.zoom }
    }
}

/// Map (lon, lat) to the screen and back.
#[derive(Clone, Copy)]
struct View {
    rect: Rect,
    scale: f32,
    center: [f32; 2],
}

impl View {
    fn to_screen(self, p: [f32; 2]) -> Pos2 {
        self.rect.center()
            + Vec2::new(
                (p[0] - self.center[0]) * self.scale,
                -(p[1] - self.center[1]) * self.scale,
            )
    }

    fn to_lon_lat(self, p: Pos2) -> [f32; 2] {
        let d = p - self.rect.center();
        [
            self.center[0] + d.x / self.scale,
            self.center[1] - d.y / self.scale,
        ]
    }
}

fn heat(weight: f64, max: f64) -> Color32 {
    if weight <= 0.0 || max <= 0.0 {
        return land();
    }
    let t = ((weight.ln_1p() / max.ln_1p()) as f32).clamp(0.15, 1.0);
    lerp(land(), theme::accent(), t)
}

fn lerp(a: Color32, b: Color32, t: f32) -> Color32 {
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()))
}

impl App {
    /// Countries and cities of the connections open now.
    fn map_now(&self) -> (HashMap<String, Stat>, Vec<Dot>, usize) {
        let intel = &self.remote_page.intel;
        let mut stats: HashMap<String, Stat> = HashMap::new();
        let mut dots: HashMap<(i32, i32), Dot> = HashMap::new();
        let mut unplaced = 0;
        for h in &self.snapshot.remote_hosts {
            if h.scope != AddrScope::Public {
                continue;
            }
            let brief = remote::brief(intel, h.ip);
            let (down, up) = h
                .traffic
                .as_ref()
                .map_or((0.0, 0.0), |t| (t.down_per_sec, t.up_per_sec));
            if brief.country_code.is_empty() {
                unplaced += 1;
                continue;
            }
            let stat = stats.entry(brief.country_code.clone()).or_default();
            stat.connections += h.connections;
            stat.down += down;
            stat.up += up;
            stat.hosts.push(Host {
                ip: h.ip,
                name: h.host.clone(),
                place: brief.place.clone(),
                org: brief.org.clone(),
                programs: h.programs.clone(),
                connections: h.connections,
                rate: down + up,
            });
            let location = intel.get(h.ip).and_then(|i| i.location.clone());
            if let Some(loc) = location
                && let (Some(lat), Some(lon)) = (loc.latitude, loc.longitude)
            {
                let key = ((lon * 2.0) as i32, (lat * 2.0) as i32);
                let dot = dots.entry(key).or_insert_with(|| Dot {
                    lon: lon as f32,
                    lat: lat as f32,
                    place: if brief.place.is_empty() {
                        brief.country.clone()
                    } else {
                        format!("{}, {}", brief.place, brief.country_code)
                    },
                    connections: 0,
                    rate: 0.0,
                });
                dot.connections += h.connections;
                dot.rate += down + up;
            }
        }
        for s in stats.values_mut() {
            s.hosts.sort_by(|a, b| {
                b.rate
                    .total_cmp(&a.rate)
                    .then(b.connections.cmp(&a.connections))
            });
        }
        (stats, dots.into_values().collect(), unplaced)
    }

    /// Data per country over the last day or week, from usage history.
    fn map_period(&mut self, span: MapSpan) -> Arc<HashMap<String, Stat>> {
        if let Some((s, at, data)) = &self.map_page.period
            && *s == span
            && at.elapsed() < PERIOD_EVERY
        {
            return data.clone();
        }
        let now = App::wall_clock();
        let start = now.saturating_sub(match span {
            MapSpan::Week => 7 * 86_400,
            _ => 86_400,
        });
        let intel = self.remote_page.intel.clone();
        let code = move |ip| {
            let brief = remote::brief(&intel, ip);
            (!brief.country_code.is_empty()).then_some(brief.country_code)
        };
        let rows = self.collector.history().breakdown(
            start,
            now,
            ReachFilter::Internet,
            Breakdown::Countries,
            &code,
        );
        let mut stats = HashMap::new();
        for r in rows {
            if r.label.len() != 2 {
                continue;
            }
            stats.insert(
                r.label.to_ascii_uppercase(),
                Stat {
                    connections: r.count,
                    down: r.total_down as f64,
                    up: r.total_up as f64,
                    hosts: Vec::new(),
                },
            );
        }
        let data = Arc::new(stats);
        self.map_page.period = Some((span, Instant::now(), data.clone()));
        data
    }

    pub(crate) fn connection_map(&mut self, ui: &mut Ui) {
        let span = self.map_page.span;
        let (stats, dots, unplaced) = match span {
            MapSpan::Now => self.map_now(),
            other => ((*self.map_period(other)).clone(), Vec::new(), 0),
        };
        let has_databases = self.remote_page.intel.status().city.installed;

        ui.horizontal(|ui| {
            for s in [MapSpan::Now, MapSpan::Day, MapSpan::Week] {
                ui.selectable_value(&mut self.map_page.span, s, s.label());
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Whole world").clicked() {
                    self.map_page.zoom = 1.0;
                    self.map_page.center = [0.0, 0.0];
                }
                if ui.button("−").on_hover_text("Zoom out").clicked() {
                    self.map_page.zoom = (self.map_page.zoom() / 1.5).max(1.0);
                }
                if ui.button("+").on_hover_text("Zoom in").clicked() {
                    self.map_page.zoom = (self.map_page.zoom() * 1.5).min(12.0);
                }
            });
        });
        ui.add_space(6.0);

        if !has_databases {
            widgets::card(ui, |ui| {
                ui.label(widgets::muted(
                    "Countries and cities come from the address databases, which are not \
                     downloaded. Get them in Settings › Address lookup to place connections \
                     on the map.",
                ));
            });
            ui.add_space(6.0);
        }

        let clicked = widgets::card_frame()
            .inner_margin(egui::Margin::same(6))
            .show(ui, |ui| self.draw_map(ui, &stats, &dots))
            .inner;
        if let Some(code) = clicked {
            self.map_page.selected = if self.map_page.selected.as_deref() == Some(&code) {
                None
            } else {
                Some(code)
            };
        }
        ui.horizontal(|ui| {
            ui.label(widgets::small(
                "Drag to move, Ctrl and the mouse wheel to zoom, click a country for details.",
            ));
            if unplaced > 0 {
                ui.label(widgets::small(format!(
                    "{unplaced} address{} not placed yet.",
                    if unplaced == 1 { "" } else { "es" }
                )));
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(widgets::small("Outlines: Natural Earth (public domain)"));
            });
        });
        ui.add_space(8.0);

        egui::ScrollArea::vertical()
            .id_salt("map-lists")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.columns(2, |cols| {
                    self.map_country_list(&mut cols[0], &stats, span);
                    self.map_selected(&mut cols[1], &stats, span);
                });
            });
    }

    /// Draw the map; returns the code of a clicked country.
    fn draw_map(
        &mut self,
        ui: &mut Ui,
        stats: &HashMap<String, Stat>,
        dots: &[Dot],
    ) -> Option<String> {
        let width = ui.available_width();
        // Leave room below for the country lists.
        let room = (ui.available_height() - 280.0).max(240.0);
        let height = (width / 2.1).min(room).clamp(240.0, 560.0);
        let (rect, response) =
            ui.allocate_exact_size(Vec2::new(width, height), Sense::click_and_drag());
        let page = &mut self.map_page;
        let zoom = page.zoom();
        let fit = (rect.width() / 360.0).min(rect.height() / (LAT_TOP - LAT_BOTTOM));
        let scale = fit * zoom;

        if response.dragged() {
            let d = response.drag_delta();
            page.center[0] -= d.x / scale;
            page.center[1] += d.y / scale;
        }
        if response.hovered() {
            let z = ui.input(|i| i.zoom_delta());
            if (z - 1.0).abs() > f32::EPSILON {
                page.zoom = (zoom * z).clamp(1.0, 12.0);
            }
        }
        if response.double_clicked() {
            if let Some(p) = response.interact_pointer_pos() {
                let view = View {
                    rect,
                    scale,
                    center: page.center,
                };
                page.center = view.to_lon_lat(p);
            }
            page.zoom = (zoom * 2.0).min(12.0);
        }
        // Keep the world in view.
        let scale = fit * page.zoom();
        let half_w = rect.width() / 2.0 / scale;
        let half_h = rect.height() / 2.0 / scale;
        let mid_lat = (LAT_TOP + LAT_BOTTOM) / 2.0;
        page.center[0] =
            page.center[0].clamp((-180.0 + half_w).min(0.0), (180.0 - half_w).max(0.0));
        page.center[1] = page.center[1].clamp(
            (LAT_BOTTOM + half_h).min(mid_lat),
            (LAT_TOP - half_h).max(mid_lat),
        );
        if page.zoom <= 1.0 {
            page.center = [0.0, mid_lat];
        }
        let view = View {
            rect,
            scale,
            center: page.center,
        };
        let selected = page.selected.clone();

        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 6.0, theme::deep());

        let hover = response.hover_pos().map(|p| view.to_lon_lat(p));
        let hovered = hover.and_then(country_at);
        let max = stats.values().map(Stat::weight).fold(0.0, f64::max);

        let mut mesh = Mesh::default();
        let mut lines: Vec<Shape> = Vec::new();
        for c in world() {
            let weight = stats.get(&c.code).map_or(0.0, Stat::weight);
            let mut fill = heat(weight, max);
            if hovered.is_some_and(|h| std::ptr::eq(h, c)) {
                fill = lerp(fill, theme::text(), 0.18);
            }
            let is_selected = selected.as_deref() == Some(c.code.as_str());
            for (ring, tris) in c.rings.iter().zip(&c.triangles) {
                let base = mesh.vertices.len() as u32;
                let points: Vec<Pos2> = ring.iter().map(|&p| view.to_screen(p)).collect();
                for &p in &points {
                    mesh.colored_vertex(p, fill);
                }
                for t in tris {
                    mesh.add_triangle(base + t[0], base + t[1], base + t[2]);
                }
                let stroke = if is_selected {
                    Stroke::new(2.0, theme::accent_light())
                } else {
                    Stroke::new(0.6, theme::border())
                };
                lines.push(Shape::closed_line(points, stroke));
            }
        }
        painter.add(Shape::mesh(mesh));
        painter.extend(lines);

        // Cities: area follows the number of connections.
        let up = theme::up();
        let mut hovered_dot: Option<&Dot> = None;
        for d in dots {
            let p = view.to_screen([d.lon, d.lat]);
            let r = (2.5 + (d.connections as f32).sqrt() * 1.6).min(14.0);
            painter.circle_filled(p, r + 3.0, up.gamma_multiply(0.25));
            painter.circle_filled(p, r, up.gamma_multiply(0.9));
            painter.circle_stroke(p, r, Stroke::new(1.0, theme::text().gamma_multiply(0.7)));
            if response
                .hover_pos()
                .is_some_and(|h| h.distance(p) <= r + 2.0)
            {
                hovered_dot = Some(d);
            }
        }

        if let Some(d) = hovered_dot {
            response.clone().on_hover_ui_at_pointer(|ui| {
                ui.label(widgets::strong(&d.place));
                ui.label(format!(
                    "{} connection{}",
                    d.connections,
                    if d.connections == 1 { "" } else { "s" }
                ));
                if d.rate > 0.0 {
                    ui.label(format::rate(d.rate));
                }
            });
        } else if let Some(c) = hovered {
            let stat = stats.get(&c.code);
            response.clone().on_hover_ui_at_pointer(|ui| {
                ui.label(widgets::strong(&c.name));
                match stat {
                    Some(s) if self.map_page.span == MapSpan::Now => {
                        ui.label(format!(
                            "{} connection{} · {} down · {} up",
                            s.connections,
                            if s.connections == 1 { "" } else { "s" },
                            format::rate(s.down),
                            format::rate(s.up),
                        ));
                    }
                    Some(s) => {
                        ui.label(format!(
                            "{} down · {} up",
                            format::bytes(s.down as u64),
                            format::bytes(s.up as u64),
                        ));
                    }
                    None => {
                        ui.label(widgets::muted("Nothing recorded"));
                    }
                }
            });
        }

        if response.clicked() && !response.double_clicked() {
            return hovered.map(|c| c.code.clone());
        }
        None
    }

    fn map_country_list(&mut self, ui: &mut Ui, stats: &HashMap<String, Stat>, span: MapSpan) {
        card(ui, |ui| {
            ui.label(widgets::strong("Countries"));
            ui.add_space(4.0);
            let mut rows: Vec<(&String, &Stat)> = stats.iter().collect();
            rows.sort_by(|a, b| b.1.weight().total_cmp(&a.1.weight()));
            if rows.is_empty() {
                ui.label(widgets::muted(match span {
                    MapSpan::Now => "No internet connections placed right now.",
                    _ => "No internet traffic recorded in this time.",
                }));
                return;
            }
            egui::Grid::new("map-countries")
                .num_columns(3)
                .spacing([16.0, 6.0])
                .show(ui, |ui| {
                    for (code, s) in rows.into_iter().take(15) {
                        let name = country_name(code).unwrap_or(code);
                        let picked = self.map_page.selected.as_deref() == Some(code.as_str());
                        if ui
                            .selectable_label(picked, format!("{code}  {name}"))
                            .clicked()
                        {
                            self.map_page.selected = (!picked).then(|| code.clone());
                        }
                        let (first, second) = match span {
                            MapSpan::Now => (
                                format!("{} conn.", s.connections),
                                format!("{} / {}", format::rate(s.down), format::rate(s.up)),
                            ),
                            _ => (
                                format!("{} addr.", s.connections),
                                format!(
                                    "{} / {}",
                                    format::bytes(s.down as u64),
                                    format::bytes(s.up as u64)
                                ),
                            ),
                        };
                        ui.label(widgets::small(first));
                        ui.label(RichText::new(second).color(theme::muted()).size(12.0));
                        ui.end_row();
                    }
                });
        });
    }

    fn map_selected(&mut self, ui: &mut Ui, stats: &HashMap<String, Stat>, span: MapSpan) {
        card(ui, |ui| {
            let Some(code) = self.map_page.selected.clone() else {
                ui.label(widgets::strong("Country details"));
                ui.label(widgets::muted(
                    "Click a country on the map or in the list to see who connects there.",
                ));
                return;
            };
            let name = country_name(&code).unwrap_or(&code).to_owned();
            ui.horizontal(|ui| {
                ui.label(widgets::strong(&name));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .button("Block this country…")
                        .on_hover_text(
                            "Opens a firewall rule to review before it is added. It blocks \
                             every program from addresses the databases place in this country.",
                        )
                        .clicked()
                    {
                        let rule = Rule {
                            action: Action::Block,
                            remote: Some(Remote::Country(code.clone())),
                            note: format!("Block {name} (from the map)"),
                            ..Rule::default()
                        };
                        self.firewall_request(Request::Customize(rule));
                    }
                });
            });
            ui.add_space(4.0);
            let Some(stat) = stats.get(&code) else {
                ui.label(widgets::muted("Nothing recorded for this country."));
                return;
            };
            if span != MapSpan::Now {
                ui.label(format!(
                    "{} down and {} up, with {} address{}.",
                    format::bytes(stat.down as u64),
                    format::bytes(stat.up as u64),
                    stat.connections,
                    if stat.connections == 1 { "" } else { "es" }
                ));
                ui.label(widgets::small(
                    "Pick Now to see the addresses and programs connected at this moment.",
                ));
                return;
            }
            for h in stat.hosts.iter().take(12) {
                ui.add_space(2.0);
                let title = h.name.clone().unwrap_or_else(|| h.ip.to_string());
                ui.label(RichText::new(title).color(theme::text()));
                let mut facts = Vec::new();
                if h.name.is_some() {
                    facts.push(h.ip.to_string());
                }
                if !h.place.is_empty() {
                    facts.push(h.place.clone());
                }
                if !h.org.is_empty() {
                    facts.push(h.org.clone());
                }
                ui.label(
                    RichText::new(facts.join(" · "))
                        .color(theme::faint())
                        .size(12.0),
                );
                if !h.programs.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        for name in &h.programs {
                            widgets::program_icon_sized(ui, name.as_str(), 14.0);
                            ui.label(
                                RichText::new(name.as_str())
                                    .color(theme::faint())
                                    .size(12.0),
                            );
                            ui.add_space(4.0);
                        }
                    });
                }
            }
            if stat.hosts.len() > 12 {
                ui.label(widgets::small(format!(
                    "and {} more",
                    stat.hosts.len() - 12
                )));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outlines_load_with_codes_and_triangles() {
        let w = world();
        assert!(w.len() > 170);
        let fr = w.iter().find(|c| c.code == "FR").expect("France");
        assert_eq!(fr.name, "France");
        for (ring, tris) in fr.rings.iter().zip(&fr.triangles) {
            assert_eq!(tris.len(), ring.len() - 2);
        }
    }

    #[test]
    fn points_find_their_country() {
        // Paris, Berlin, Tokyo, Sydney.
        assert_eq!(
            country_at([2.35, 48.85]).map(|c| c.code.as_str()),
            Some("FR")
        );
        assert_eq!(
            country_at([13.4, 52.5]).map(|c| c.code.as_str()),
            Some("DE")
        );
        assert_eq!(
            country_at([139.7, 35.7]).map(|c| c.code.as_str()),
            Some("JP")
        );
        assert_eq!(
            country_at([151.2, -33.9]).map(|c| c.code.as_str()),
            Some("AU")
        );
        // Mid-Atlantic.
        assert!(country_at([-30.0, 30.0]).is_none());
    }

    #[test]
    fn triangles_cover_a_concave_ring() {
        // An L shape: area 3.
        let ring = [
            [0.0, 0.0],
            [2.0, 0.0],
            [2.0, 1.0],
            [1.0, 1.0],
            [1.0, 2.0],
            [0.0, 2.0],
        ];
        let tris = triangulate(&ring);
        assert_eq!(tris.len(), 4);
        let area: f32 = tris
            .iter()
            .map(|t| {
                cross(
                    ring[t[0] as usize],
                    ring[t[1] as usize],
                    ring[t[2] as usize],
                )
                .abs()
                    / 2.0
            })
            .sum();
        assert!((area - 3.0).abs() < 1e-4);
    }
}
