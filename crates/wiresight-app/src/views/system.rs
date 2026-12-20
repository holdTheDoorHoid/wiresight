//! System: how busy the hardware is. Processor cores, memory, disks and
//! graphics engines, each with a short history, and the programs using the
//! graphics processor most. Reached from the tabs on the Processes page.

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontId, Layout, Mesh, Pos2, Rect, RichText, Sense,
    Ui, Vec2,
};
use wiresight_core::{CpuUse, DiskUse, GpuUse, MemoryUse, Reading, Snapshot};

use crate::app::App;
use crate::format;
use crate::theme;
use crate::widgets::{self, card};

/// Which part of the Processes page is shown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Tab {
    #[default]
    Processes,
    System,
}

fn tab_id() -> egui::Id {
    egui::Id::unique("processes-tab")
}

/// The tab chosen on the Processes page.
pub(crate) fn tab(ctx: &egui::Context) -> Tab {
    ctx.data(|d| d.get_temp::<Tab>(tab_id()).unwrap_or_default())
}

fn set_tab(ctx: &egui::Context, tab: Tab) {
    ctx.data_mut(|d| d.insert_temp(tab_id(), tab));
}

/// "Processes | System" switch at the start of the page's toolbar.
pub(crate) fn tabs(ui: &mut Ui) {
    let mut current = tab(ui.ctx());
    ui.selectable_value(&mut current, Tab::Processes, "Processes");
    ui.selectable_value(&mut current, Tab::System, "System");
    set_tab(ui.ctx(), current);
}

/// Used by the screenshot tour: the `processes-system` step shows this
/// page without the detail panel; every other step shows the process list.
pub(crate) fn tour_step(ctx: &egui::Context, name: &str, selected: &mut Option<u32>) {
    if name == "processes-system" {
        set_tab(ctx, Tab::System);
        *selected = None;
    } else {
        set_tab(ctx, Tab::Processes);
    }
}

/// Engine types always listed, even when idle.
const MAIN_ENGINES: [&str; 4] = ["3D", "Copy", "Video Decode", "Video Encode"];

/// Rows in the "top programs" list.
const TOP_PROGRAMS: usize = 8;

/// Slots across a history chart: as many values as the collector keeps.
const HISTORY_SLOTS: usize = 90;

const ROW: f32 = 20.0;

fn load_color(percent: f32, normal: Color32) -> Color32 {
    if percent >= 95.0 {
        theme::alert()
    } else if percent >= 80.0 {
        theme::warning()
    } else {
        normal
    }
}

/// Tighter rows for lists of meters and charts.
fn compact(ui: &mut Ui) {
    ui.spacing_mut().item_spacing.y = 4.0;
    ui.spacing_mut().interact_size.y = ROW;
}

/// Text in a box of fixed width, left-aligned and clipped.
fn fixed_text(ui: &mut Ui, width: f32, text: &str, size: f32, color: Color32) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, ROW), Sense::hover());
    ui.painter_at(rect.shrink2(Vec2::new(0.0, -2.0))).text(
        rect.left_center(),
        Align2::LEFT_CENTER,
        text,
        FontId::proportional(size),
        color,
    );
    response
}

/// A labelled bar with a value at the right, painted in one row.
fn meter_row(
    ui: &mut Ui,
    label: &str,
    label_width: f32,
    fraction: f32,
    color: Color32,
    value: &str,
    value_width: f32,
) -> egui::Response {
    let (rect, response) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW), Sense::click());
    let font = FontId::proportional(12.5);
    let label_rect = Rect::from_min_max(
        rect.min,
        Pos2::new(rect.left() + label_width - 6.0, rect.bottom()),
    );
    ui.painter_at(label_rect).text(
        label_rect.left_center(),
        Align2::LEFT_CENTER,
        label,
        font.clone(),
        theme::muted(),
    );
    let painter = ui.painter();
    painter.text(
        rect.right_center(),
        Align2::RIGHT_CENTER,
        value,
        font,
        theme::text(),
    );
    let bar = Rect::from_min_max(
        Pos2::new(rect.left() + label_width, rect.center().y - 3.0),
        Pos2::new(
            (rect.right() - value_width).max(rect.left() + label_width + 10.0),
            rect.center().y + 3.0,
        ),
    );
    painter.rect_filled(
        bar,
        CornerRadius::same(3),
        theme::border().gamma_multiply(0.6),
    );
    let mut filled = bar;
    filled.set_width(bar.width() * fraction.clamp(0.0, 1.0));
    painter.rect_filled(filled, CornerRadius::same(3), color);
    response
}

/// Small area chart of values between 0 and `max`, newest on the right.
fn history_chart(ui: &mut Ui, values: &[f32], max: f32, color: Color32, size: Vec2) {
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(
        rect,
        CornerRadius::same(3),
        theme::border().gamma_multiply(0.35),
    );
    if values.len() < 2 || max <= 0.0 {
        return;
    }
    let step = rect.width() / (HISTORY_SLOTS - 1) as f32;
    // A short history fills from the right, so time keeps the same scale.
    let start = rect.right() - step * (values.len() - 1) as f32;
    let points: Vec<Pos2> = values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let y = rect.bottom() - (v / max).clamp(0.0, 1.0) * (rect.height() - 2.0);
            Pos2::new((start + step * i as f32).max(rect.left()), y)
        })
        .collect();
    let mut mesh = Mesh::default();
    let top = color.gamma_multiply(0.35);
    let bottom = color.gamma_multiply(0.03);
    for (i, p) in points.iter().enumerate() {
        mesh.colored_vertex(*p, top);
        mesh.colored_vertex(Pos2::new(p.x, rect.bottom()), bottom);
        if i > 0 {
            let n = (i * 2) as u32;
            mesh.add_triangle(n - 2, n - 1, n);
            mesh.add_triangle(n - 1, n, n + 1);
        }
    }
    painter.add(egui::Shape::mesh(mesh));
    painter.line(points, egui::Stroke::new(1.4, color));
}

/// "the last 3 min" for a history of `len` values `secs` apart.
fn span_text(len: usize, secs: f32) -> String {
    let total = (len as f32 * secs).round() as u64;
    if total < 60 {
        format!("the last {total} s")
    } else {
        format!("the last {} min", total.div_ceil(60))
    }
}

/// What to show instead of a reading that is not ready. True if shown.
fn not_ready<T>(ui: &mut Ui, reading: &Reading<T>) -> bool {
    match reading {
        Reading::Ready(_) => false,
        Reading::Waiting => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(widgets::muted("Measuring…"));
            });
            true
        }
        Reading::Unavailable(why) => {
            ui.label(widgets::strong("Not available").color(theme::muted()));
            ui.add(egui::Label::new(widgets::small(why.as_str())).wrap());
            true
        }
    }
}

fn big_number(ui: &mut Ui, value: &str, detail: &str, color: Color32) {
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(value)
                .size(26.0)
                .family(theme::semibold())
                .color(color),
        );
        ui.add_space(4.0);
        ui.label(widgets::small(detail));
    });
}

fn cpu_card(ui: &mut Ui, cpu: &Reading<CpuUse>, secs: f32) {
    widgets::caption(ui, "Processor");
    if not_ready(ui, cpu) {
        return;
    }
    let Some(cpu) = cpu.ready() else { return };
    big_number(
        ui,
        &format!("{:.0} %", cpu.total),
        &format!("{} logical cores", cpu.cores.len()),
        load_color(cpu.total, theme::accent()),
    );
    history_chart(
        ui,
        &cpu.total_history,
        100.0,
        theme::accent(),
        Vec2::new(ui.available_width(), 46.0),
    );
    ui.label(widgets::small(format!(
        "All cores over {}",
        span_text(cpu.total_history.len(), secs)
    )));
    ui.add_space(6.0);
    let per_column = cpu.cores.len().div_ceil(2).max(1);
    ui.columns(2, |columns| {
        for (column, chunk) in columns.iter_mut().zip(cpu.cores.chunks(per_column)) {
            column.spacing_mut().item_spacing.y = 1.0;
            for core in chunk {
                meter_row(
                    column,
                    &core.name,
                    56.0,
                    core.percent / 100.0,
                    load_color(core.percent, theme::accent()),
                    &format!("{:.0} %", core.percent),
                    48.0,
                );
            }
        }
    });
    ui.add_space(4.0);
    ui.label(widgets::small(format!("Windows counter: {}", cpu.counter)).color(theme::faint()));
}

fn gauge(ui: &mut Ui, label: &str, part: u64, whole: u64, color: Color32, tip: &str) {
    let share = if whole == 0 {
        0.0
    } else {
        part as f32 / whole as f32
    };
    ui.horizontal(|ui| {
        ui.label(widgets::muted(label)).on_hover_text(tip);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(format!(
                "{} of {} ({:.0} %)",
                format::bytes(part),
                format::bytes(whole),
                share * 100.0
            ));
        });
    });
    widgets::bar(ui, share, load_color(share * 100.0, color));
}

fn memory_card(ui: &mut Ui, memory: &Reading<MemoryUse>, secs: f32) {
    widgets::caption(ui, "Memory");
    if not_ready(ui, memory) {
        return;
    }
    let Some(m) = memory.ready() else { return };
    let in_use = m.physical_in_use();
    big_number(
        ui,
        &format::bytes(in_use),
        &format!("in use of {}", format::bytes(m.physical_total)),
        theme::outgoing(),
    );
    history_chart(
        ui,
        &m.commit_history,
        100.0,
        theme::outgoing(),
        Vec2::new(ui.available_width(), 46.0),
    );
    ui.label(widgets::small(format!(
        "Committed share over {}",
        span_text(m.commit_history.len(), secs)
    )));
    ui.add_space(8.0);
    gauge(
        ui,
        "Committed",
        m.commit_total,
        m.commit_limit,
        theme::outgoing(),
        "Memory promised to programs, out of physical memory plus page files. \
         Near the limit, programs can fail to start or crash.",
    );
    ui.add_space(6.0);
    gauge(
        ui,
        "Physical",
        in_use,
        m.physical_total,
        theme::outgoing(),
        "Physical memory (RAM) in use",
    );
    ui.add_space(8.0);
    let lines = [
        (
            "Available",
            m.physical_available,
            "Memory programs can have at once: free plus cache",
        ),
        (
            "Cached",
            m.cached,
            "File data kept in memory in case it is needed again",
        ),
        (
            "Commit peak",
            m.commit_peak,
            "Most memory promised to programs since Windows started",
        ),
        (
            "Paged pool",
            m.paged_pool,
            "Kernel memory that can be moved to the page file",
        ),
        (
            "Non-paged pool",
            m.nonpaged_pool,
            "Kernel memory that must stay in physical memory",
        ),
    ];
    egui::Grid::new("memory-breakdown")
        .num_columns(4)
        .spacing([14.0, 4.0])
        .show(ui, |ui| {
            for (i, (label, value, tip)) in lines.iter().enumerate() {
                ui.label(widgets::muted(*label)).on_hover_text(*tip);
                ui.label(format::bytes(*value));
                if i % 2 == 1 {
                    ui.end_row();
                }
            }
        });
}

fn disk_row(ui: &mut Ui, disk: &DiskUse) {
    ui.horizontal(|ui| {
        fixed_text(ui, 150.0, &disk.name, 14.0, theme::text());
        fixed_text(
            ui,
            86.0,
            &format!("{:.0} % busy", disk.active_percent),
            13.0,
            load_color(disk.active_percent, theme::text()),
        )
        .on_hover_text("Share of time the disk was working");
        fixed_text(
            ui,
            76.0,
            &format!("queue {:.0}", disk.queue),
            13.0,
            if disk.queue >= 2.0 {
                theme::warning()
            } else {
                theme::muted()
            },
        )
        .on_hover_text(
            "Requests waiting or in progress. More than one or two for a long time \
             means the disk is holding things up.",
        );
        fixed_text(
            ui,
            120.0,
            &format!("read {}", format::rate(disk.read_per_sec)),
            13.0,
            theme::incoming(),
        );
        fixed_text(
            ui,
            120.0,
            &format!("write {}", format::rate(disk.write_per_sec)),
            13.0,
            theme::outgoing(),
        );
        let width = ui.available_width().max(60.0);
        widgets::sparkline(
            ui,
            &disk.read_history,
            &disk.write_history,
            Vec2::new(width, 24.0),
        )
        .on_hover_text("Read (teal) and write (purple), scaled to the busiest moment");
    });
}

fn disks_card(ui: &mut Ui, disks: &Reading<Vec<DiskUse>>, secs: f32) {
    widgets::caption(ui, "Disks");
    compact(ui);
    if not_ready(ui, disks) {
        return;
    }
    let Some(disks) = disks.ready() else { return };
    for disk in disks {
        disk_row(ui, disk);
    }
    let len = disks.first().map_or(0, |d| d.read_history.len());
    ui.label(widgets::small(format!(
        "Charts cover {}. Physical disks, not drive letters: a disk can hold several.",
        span_text(len, secs)
    )));
}

/// "3D" from "GPU 1 3D" or "3D".
fn engine_kind(name: &str) -> &str {
    match name.strip_prefix("GPU ") {
        Some(rest) => rest.split_once(' ').map_or(rest, |(_, kind)| kind),
        None => name,
    }
}

fn gpu_card(ui: &mut Ui, gpu: &Reading<GpuUse>, secs: f32) {
    widgets::caption(ui, "Graphics engines");
    compact(ui);
    if not_ready(ui, gpu) {
        return;
    }
    let Some(gpu) = gpu.ready() else { return };
    let shown: Vec<_> = gpu
        .engines
        .iter()
        .filter(|e| {
            MAIN_ENGINES.contains(&engine_kind(&e.name)) || e.history.iter().any(|v| *v >= 0.5)
        })
        .collect();
    for engine in &shown {
        ui.horizontal(|ui| {
            fixed_text(ui, 150.0, &engine.name, 12.5, theme::muted());
            fixed_text(
                ui,
                44.0,
                &format!("{:.0} %", engine.percent),
                12.5,
                load_color(engine.percent, theme::text()),
            );
            history_chart(
                ui,
                &engine.history,
                100.0,
                theme::ok(),
                Vec2::new(ui.available_width(), 22.0),
            );
        });
    }
    let hidden = gpu.engines.len() - shown.len();
    let mut notes = vec![format!(
        "Charts cover {}.",
        span_text(shown.first().map_or(0, |e| e.history.len()), secs)
    )];
    if hidden > 0 {
        notes.push(format!("{hidden} idle engines hidden."));
    }
    if let Some(bytes) = gpu.dedicated_used {
        notes.push(format!(
            "{} of dedicated memory in use.",
            format::bytes(bytes)
        ));
    }
    ui.add_space(2.0);
    ui.add(egui::Label::new(widgets::small(notes.join(" "))).wrap());
}

/// Top programs by graphics use. Returns a process ID the user clicked.
fn top_gpu_card(ui: &mut Ui, snapshot: &Snapshot) -> Option<u32> {
    widgets::caption(ui, "Top programs by graphics use");
    let gpu = &snapshot.resources.gpu;
    if not_ready(ui, gpu) {
        return None;
    }
    let gpu = gpu.ready()?;
    let mut list: Vec<_> = gpu
        .processes
        .iter()
        .filter(|p| p.percent >= 0.05 || p.dedicated_bytes.unwrap_or(0) > 0)
        .collect();
    list.sort_by(|a, b| {
        b.percent
            .total_cmp(&a.percent)
            .then(b.dedicated_bytes.cmp(&a.dedicated_bytes))
    });
    if list.is_empty() {
        ui.label(widgets::muted(
            "No program is using the graphics processor.",
        ));
        return None;
    }
    let top = list.first().map_or(1.0, |p| p.percent).max(1.0);
    let mut clicked = None;
    ui.spacing_mut().item_spacing.y = 2.0;
    for p in list.into_iter().take(TOP_PROGRAMS) {
        let name = snapshot
            .process(p.pid)
            .map_or_else(|| format!("Process {}", p.pid), |e| e.info.name.clone());
        let memory = p
            .dedicated_bytes
            .filter(|b| *b > 0)
            .map_or_else(String::new, |b| format!("  ·  {}", format::bytes(b)));
        let value = if p.percent >= 0.05 {
            format!("{:.1} %{memory}", p.percent)
        } else {
            format!("–{memory}")
        };
        let response = ui
            .horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let before = ui.cursor().min.x;
                match snapshot.process(p.pid) {
                    Some(e) => widgets::program_icon(ui, &e.info),
                    None => widgets::program_icon(ui, ""),
                }
                // Keep the meters lined up whether or not icons are shown.
                let used = ui.cursor().min.x - before;
                let label_width = 170.0 - used;
                meter_row(
                    ui,
                    &name,
                    label_width,
                    p.percent / top,
                    theme::ok(),
                    &value,
                    130.0,
                )
            })
            .inner
            .on_hover_text(format!(
                "Process {}. Busiest engine: {}. Click for details.",
                p.pid,
                if p.engine.is_empty() {
                    "none"
                } else {
                    p.engine.as_str()
                }
            ))
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        if response.clicked() {
            clicked = Some(p.pid);
        }
    }
    ui.add_space(4.0);
    ui.add(
        egui::Label::new(widgets::small(
            "Use of each program's busiest engine, as Task Manager shows it, and its \
             dedicated graphics memory.",
        ))
        .wrap(),
    );
    clicked
}

impl App {
    /// The System tab of the Processes page.
    pub(crate) fn system(&mut self, ui: &mut Ui) {
        let snapshot = self.snapshot.clone();
        let r = &snapshot.resources;
        self.header(
            ui,
            "Processes",
            "Processor, memory, disk and graphics use on this PC",
            false,
        );
        ui.horizontal(|ui| {
            tabs(ui);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                self.pause_button(ui);
            });
        });
        ui.add_space(6.0);

        let secs = if r.sample_secs > 0.0 {
            r.sample_secs
        } else {
            self.prefs.refresh_secs
        };
        let mut open = None;
        egui::ScrollArea::vertical()
            .id_salt("system-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width(ui.available_width() - 12.0);
                ui.columns(2, |columns| {
                    card(&mut columns[0], |ui| {
                        ui.set_min_width(ui.available_width());
                        cpu_card(ui, &r.cpu, secs);
                    });
                    card(&mut columns[1], |ui| {
                        ui.set_min_width(ui.available_width());
                        memory_card(ui, &r.memory, secs);
                    });
                });
                ui.add_space(8.0);
                card(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    disks_card(ui, &r.disks, secs);
                });
                ui.add_space(8.0);
                ui.columns(2, |columns| {
                    card(&mut columns[0], |ui| {
                        ui.set_min_width(ui.available_width());
                        gpu_card(ui, &r.gpu, secs);
                    });
                    card(&mut columns[1], |ui| {
                        ui.set_min_width(ui.available_width());
                        open = top_gpu_card(ui, &snapshot);
                    });
                });
            });
        if let Some(pid) = open {
            self.selected = Some(pid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describes_history_span() {
        assert_eq!(span_text(90, 2.0), "the last 3 min");
        assert_eq!(span_text(10, 2.0), "the last 20 s");
        assert_eq!(span_text(0, 2.0), "the last 0 s");
    }

    #[test]
    fn finds_engine_kind() {
        assert_eq!(engine_kind("3D"), "3D");
        assert_eq!(engine_kind("GPU 1 Video Decode"), "Video Decode");
        assert_eq!(engine_kind("Copy"), "Copy");
    }
}
