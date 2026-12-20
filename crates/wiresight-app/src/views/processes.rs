//! Processes: a table of everything running, with columns the user picks,
//! and the detail panel.

use std::cmp::Ordering;
use std::path::{Path, PathBuf};

use eframe::egui::{self, Align, Color32, Layout, RichText, Sense, Ui};
use egui_extras::TableBuilder;
use wiresight_core::vt::permalink;
use wiresight_core::{
    AddrScope, ProcessEntry, ProcessGpu, Reading, SignatureStatus, Snapshot, TcpState, Traffic,
    VtLookup, VtState,
};

use crate::app::App;
use crate::columns::{ProcCol, TableColumn};
use crate::format;
use crate::theme::{self, icon};
use crate::views::table::{self, ROW_HEIGHT, directed, text_cmp};
use crate::widgets;

fn publisher_text(signature: &SignatureStatus) -> RichText {
    let text = RichText::new(signature.short_label());
    match signature {
        SignatureStatus::Signed { .. } => text.color(theme::muted()),
        SignatureStatus::Unsigned => text.color(theme::warning()),
        SignatureStatus::Invalid { .. } => text.color(theme::alert()),
        SignatureStatus::Pending | SignatureStatus::Unavailable { .. } => {
            text.color(theme::faint())
        }
    }
}

fn matches(process: &ProcessEntry, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let info = &process.info;
    info.name.to_lowercase().contains(needle)
        || info.pid.to_string() == needle
        || process
            .image
            .signature
            .short_label()
            .to_lowercase()
            .contains(needle)
        || info
            .user
            .as_deref()
            .is_some_and(|u| u.to_lowercase().contains(needle))
        || info
            .exe
            .as_deref()
            .is_some_and(|p| p.to_string_lossy().to_lowercase().contains(needle))
        || info.services.iter().any(|s| {
            s.name.to_lowercase().contains(needle) || s.display_name.to_lowercase().contains(needle)
        })
}

/// A process with the counts its columns need.
pub(crate) struct Row<'a> {
    pub process: &'a ProcessEntry,
    /// Established connections to other machines.
    pub connections: usize,
    /// Ports open for incoming connections.
    pub listening: usize,
    /// Graphics use, when the process has any.
    pub gpu: Option<&'a ProcessGpu>,
}

impl<'a> Row<'a> {
    pub fn new(process: &'a ProcessEntry, snapshot: &'a Snapshot) -> Self {
        let mut connections = 0;
        let mut listening = 0;
        for &i in &process.sockets {
            let socket = &snapshot.sockets[i];
            if socket.state == Some(TcpState::Established) && socket.leaves_machine() {
                connections += 1;
            }
            if socket.is_listener() {
                listening += 1;
            }
        }
        Row {
            process,
            connections,
            listening,
            gpu: snapshot.resources.gpu_of(process.info.pid),
        }
    }

    fn gpu_percent(&self) -> f32 {
        self.gpu.map_or(0.0, |g| g.percent)
    }

    fn gpu_memory(&self) -> u64 {
        self.gpu.and_then(|g| g.dedicated_bytes).unwrap_or(0)
    }

    fn traffic(&self) -> Traffic {
        self.process.traffic.unwrap_or_default()
    }
}

/// VirusTotal result as a number for sorting: engines flagging the file,
/// or below zero when there is no answer.
fn vt_score(state: &VtState) -> i64 {
    match state {
        VtState::Done(VtLookup::Found(v)) => i64::from(v.malicious + v.suspicious),
        VtState::Done(VtLookup::NotFound) => -1,
        VtState::Queued | VtState::Checking => -2,
        VtState::Failed(_) => -3,
        VtState::NotChecked => -4,
    }
}

fn vt_text(state: &VtState) -> RichText {
    match state {
        VtState::NotChecked => RichText::new("–").color(theme::faint()),
        VtState::Queued => RichText::new("Queued").color(theme::faint()),
        VtState::Checking => RichText::new("Checking…").color(theme::muted()),
        VtState::Failed(_) => RichText::new("Error").color(theme::warning()),
        VtState::Done(VtLookup::NotFound) => RichText::new("Unknown").color(theme::muted()),
        VtState::Done(VtLookup::Found(v)) => {
            let flagged = v.malicious + v.suspicious;
            let color = match flagged {
                0 => theme::ok(),
                1 | 2 => theme::warning(),
                _ => theme::alert(),
            };
            RichText::new(format!("{flagged} / {}", v.engines())).color(color)
        }
    }
}

fn compare(a: &Row, b: &Row, col: ProcCol) -> Ordering {
    let (x, y) = (&a.process.info, &b.process.info);
    match col {
        ProcCol::Status => a
            .process
            .worst()
            .cmp(&b.process.worst())
            .then(a.process.sockets.len().cmp(&b.process.sockets.len())),
        ProcCol::Name => text_cmp(&x.name, &y.name),
        ProcCol::Pid => x.pid.cmp(&y.pid),
        ProcCol::ParentPid => x.parent_pid.cmp(&y.parent_pid),
        ProcCol::Publisher => text_cmp(
            a.process.image.signature.short_label(),
            b.process.image.signature.short_label(),
        ),
        ProcCol::Cpu => x.cpu_percent.total_cmp(&y.cpu_percent),
        ProcCol::Memory => x.memory_bytes.cmp(&y.memory_bytes),
        ProcCol::PrivateBytes => x.private_bytes.cmp(&y.private_bytes),
        ProcCol::Threads => x.threads.cmp(&y.threads),
        ProcCol::Handles => x.handles.cmp(&y.handles),
        ProcCol::DiskRead => x.io_read_per_sec.total_cmp(&y.io_read_per_sec),
        ProcCol::DiskWrite => x.io_write_per_sec.total_cmp(&y.io_write_per_sec),
        ProcCol::Gpu => a.gpu_percent().total_cmp(&b.gpu_percent()),
        ProcCol::GpuMemory => a.gpu_memory().cmp(&b.gpu_memory()),
        ProcCol::NetDown => a
            .traffic()
            .down_per_sec
            .total_cmp(&b.traffic().down_per_sec),
        ProcCol::NetUp => a.traffic().up_per_sec.total_cmp(&b.traffic().up_per_sec),
        ProcCol::NetRate => a.traffic().rate().total_cmp(&b.traffic().rate()),
        ProcCol::TotalDown => a.traffic().total_down.cmp(&b.traffic().total_down),
        ProcCol::TotalUp => a.traffic().total_up.cmp(&b.traffic().total_up),
        ProcCol::NetTotal => a.traffic().total().cmp(&b.traffic().total()),
        ProcCol::Connections => a.connections.cmp(&b.connections),
        ProcCol::Listening => a.listening.cmp(&b.listening),
        ProcCol::Sockets => a.process.sockets.len().cmp(&b.process.sockets.len()),
        ProcCol::User => text_cmp(
            x.user.as_deref().unwrap_or(""),
            y.user.as_deref().unwrap_or(""),
        ),
        ProcCol::Session => x.session_id.cmp(&y.session_id),
        // Running for longer means started earlier.
        ProcCol::Running => y.start_time.cmp(&x.start_time),
        ProcCol::Services => text_cmp(&services_text(a.process), &services_text(b.process)),
        ProcCol::Path => x.exe.cmp(&y.exe),
        ProcCol::VirusTotal => {
            vt_score(&a.process.virustotal).cmp(&vt_score(&b.process.virustotal))
        }
    }
}

fn services_text(process: &ProcessEntry) -> String {
    process
        .info
        .services
        .iter()
        .map(|s| s.name.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The detail panel's graphics line, and a note on hover when it is
/// missing.
fn gpu_line(snapshot: &Snapshot, pid: u32) -> (RichText, Option<String>) {
    match &snapshot.resources.gpu {
        Reading::Ready(_) => match snapshot.resources.gpu_of(pid) {
            Some(g) => {
                let mut text = if g.percent >= 0.05 {
                    format!("{:.1} % ({})", g.percent, g.engine)
                } else {
                    "Idle".to_owned()
                };
                if let Some(bytes) = g.dedicated_bytes.filter(|b| *b > 0) {
                    text.push_str(&format!(", {} dedicated memory", format::bytes(bytes)));
                }
                (RichText::new(text), None)
            }
            None => (RichText::new("Not used"), None),
        },
        Reading::Waiting => (RichText::new("Measuring…").color(theme::faint()), None),
        Reading::Unavailable(why) => (
            RichText::new("Not available").color(theme::faint()),
            Some(why.clone()),
        ),
    }
}

fn count_text(n: usize) -> RichText {
    if n == 0 {
        RichText::new("–").color(theme::faint())
    } else {
        RichText::new(n.to_string())
    }
}

/// How a cell looks. `now` is the Unix time; `measuring` is whether
/// traffic is being counted.
fn cell_text(row: &Row, col: ProcCol, now: u64, measuring: bool) -> RichText {
    let process = row.process;
    let info = &process.info;
    let traffic = row.traffic();
    let unmeasured = || RichText::new("–").color(theme::faint());
    match col {
        ProcCol::Status => RichText::new(""),
        ProcCol::Name => RichText::new(info.name.as_str()),
        ProcCol::Pid => RichText::new(info.pid.to_string()).color(theme::muted()),
        ProcCol::ParentPid => match info.parent_pid {
            Some(ppid) => RichText::new(ppid.to_string()).color(theme::muted()),
            None => unmeasured(),
        },
        ProcCol::Publisher => publisher_text(&process.image.signature),
        ProcCol::Cpu => {
            let cpu = info.cpu_percent;
            if cpu < 0.05 {
                RichText::new("–").color(theme::faint())
            } else if info.pid == 0 {
                // Idle time, not load.
                RichText::new(format!("{cpu:.1}")).color(theme::faint())
            } else {
                RichText::new(format!("{cpu:.1}")).color(if cpu >= 25.0 {
                    theme::warning()
                } else {
                    theme::text()
                })
            }
        }
        ProcCol::Memory => RichText::new(format::bytes(info.memory_bytes)),
        ProcCol::PrivateBytes => RichText::new(format::bytes(info.private_bytes)),
        ProcCol::Threads => RichText::new(info.threads.to_string()),
        ProcCol::Handles => RichText::new(info.handles.to_string()),
        ProcCol::DiskRead => widgets::rate_text(info.io_read_per_sec),
        ProcCol::DiskWrite => widgets::rate_text(info.io_write_per_sec),
        ProcCol::Gpu => {
            let gpu = row.gpu_percent();
            if gpu < 0.05 {
                unmeasured()
            } else {
                RichText::new(format!("{gpu:.1}")).color(if gpu >= 25.0 {
                    theme::warning()
                } else {
                    theme::text()
                })
            }
        }
        ProcCol::GpuMemory => widgets::bytes_text(row.gpu_memory()),
        ProcCol::NetDown if measuring => {
            widgets::rate_text(traffic.down_per_sec).color(theme::incoming())
        }
        ProcCol::NetUp if measuring => {
            widgets::rate_text(traffic.up_per_sec).color(theme::outgoing())
        }
        ProcCol::NetRate if measuring => widgets::rate_text(traffic.rate()),
        ProcCol::TotalDown if measuring => widgets::bytes_text(traffic.total_down),
        ProcCol::TotalUp if measuring => widgets::bytes_text(traffic.total_up),
        ProcCol::NetTotal if measuring => widgets::bytes_text(traffic.total()),
        ProcCol::NetDown
        | ProcCol::NetUp
        | ProcCol::NetRate
        | ProcCol::TotalDown
        | ProcCol::TotalUp
        | ProcCol::NetTotal => unmeasured(),
        ProcCol::Connections => count_text(row.connections),
        ProcCol::Listening => {
            let text = count_text(row.listening);
            if row.listening > 0 {
                text.color(theme::warning())
            } else {
                text
            }
        }
        ProcCol::Sockets => count_text(process.sockets.len()),
        ProcCol::User => RichText::new(info.user.as_deref().unwrap_or("–")).color(theme::muted()),
        ProcCol::Session => RichText::new(info.session_id.to_string()).color(theme::muted()),
        ProcCol::Running if info.start_time > 0 => {
            RichText::new(format::age(now.saturating_sub(info.start_time))).color(theme::muted())
        }
        ProcCol::Running => unmeasured(),
        ProcCol::Services if info.services.is_empty() => unmeasured(),
        ProcCol::Services => RichText::new(services_text(process)).color(theme::muted()),
        ProcCol::Path => match &info.exe {
            Some(exe) => RichText::new(exe.display().to_string()).color(theme::muted()),
            None => unmeasured(),
        },
        ProcCol::VirusTotal => vt_text(&process.virustotal),
    }
}

/// A cell as plain text, for copying.
fn plain(row: &Row, col: ProcCol, now: u64, measuring: bool) -> String {
    match col {
        ProcCol::Status => row
            .process
            .worst()
            .map_or(String::new(), |s| format!("{s:?}")),
        _ => {
            let text = cell_text(row, col, now, measuring).text().to_owned();
            if text == "–" { String::new() } else { text }
        }
    }
}

pub(crate) fn open_folder(path: &Path) {
    // Start Explorer by full path so a planted `explorer.exe` elsewhere on the
    // search path can never be picked up instead.
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let explorer = Path::new(&root).join("explorer.exe");
    let mut arg = std::ffi::OsString::from("/select,");
    arg.push(path);
    let _ = std::process::Command::new(explorer).arg(arg).spawn();
}

/// Something chosen from a row's right-click menu.
pub(crate) enum RowAction {
    VirusTotal(PathBuf),
    Copied(&'static str),
    Firewall(crate::views::firewall::Request),
}

/// Right-click menu entries for a process.
pub(crate) fn process_menu(
    ui: &mut Ui,
    process: &ProcessEntry,
    vt_ready: bool,
    action: &mut Option<RowAction>,
) {
    let info = &process.info;
    if ui.button("Copy name").clicked() {
        ui.ctx().copy_text(info.name.clone());
        *action = Some(RowAction::Copied("Name copied"));
        ui.close();
    }
    if ui.button("Copy process ID").clicked() {
        ui.ctx().copy_text(info.pid.to_string());
        *action = Some(RowAction::Copied("Process ID copied"));
        ui.close();
    }
    if let Some(exe) = &info.exe {
        if ui.button("Copy path").clicked() {
            ui.ctx().copy_text(exe.display().to_string());
            *action = Some(RowAction::Copied("Path copied"));
            ui.close();
        }
        if let Some(hash) = &process.image.sha256
            && ui.button("Copy SHA-256").clicked()
        {
            ui.ctx().copy_text(hash.clone());
            *action = Some(RowAction::Copied("SHA-256 copied"));
            ui.close();
        }
        ui.separator();
        if ui.button("Open file location").clicked() {
            open_folder(exe);
            ui.close();
        }
        if ui
            .add_enabled(vt_ready, egui::Button::new("Check on VirusTotal"))
            .on_disabled_hover_text("Add a VirusTotal API key in Settings first.")
            .clicked()
        {
            *action = Some(RowAction::VirusTotal(exe.clone()));
            ui.close();
        }
    }
    crate::views::firewall::process_menu(ui, process, action);
}

impl App {
    pub(crate) fn processes(&mut self, ui: &mut Ui) {
        if crate::views::system::tab(ui.ctx()) == crate::views::system::Tab::System {
            self.system(ui);
            return;
        }
        let snapshot = self.snapshot.clone();
        let needle = self.search.trim().to_lowercase();
        let measuring = snapshot.traffic_source.is_measuring();
        let now = App::wall_clock();
        let mut rows: Vec<Row> = snapshot
            .processes
            .iter()
            .filter(|p| matches(p, &needle))
            .map(|p| Row::new(p, &snapshot))
            .collect();
        let (by, descending) = self.prefs.process_sort;
        rows.sort_by(|a, b| {
            // Ties keep a stable, readable order instead of jumping about.
            directed(compare(a, b, by), descending)
                .then_with(|| text_cmp(&a.process.info.name, &b.process.info.name))
                .then(a.process.info.pid.cmp(&b.process.info.pid))
        });

        let subtitle = if needle.is_empty() {
            format!("{} running", snapshot.processes.len())
        } else {
            format!("{} of {} match", rows.len(), snapshot.processes.len())
        };
        self.header(ui, "Processes", &subtitle, true);

        let mut columns = self.prefs.process_columns.clone();
        let mut restart = false;
        ui.horizontal(|ui| {
            crate::views::system::tabs(ui);
            ui.add_space(10.0);
            widgets::column_menu(
                ui,
                &mut columns,
                &ProcCol::DEFAULT,
                ProcCol::Name,
                measuring,
            );
            if ui
                .button("Copy as CSV")
                .on_hover_text("Copy the rows and columns shown, for a spreadsheet")
                .clicked()
            {
                let text = table::csv(
                    &columns,
                    rows.iter().map(|r| {
                        columns
                            .iter()
                            .map(|&c| plain(r, c, now, measuring))
                            .collect()
                    }),
                );
                ui.ctx().copy_text(text);
                self.notify(format!("Copied {} rows", rows.len()));
            }
            if !measuring && columns.iter().any(|c| c.needs_traffic()) {
                ui.add_space(10.0);
                ui.label(
                    widgets::small("Network columns need administrator rights.")
                        .color(theme::warning()),
                );
                if ui.link("Restart as administrator").clicked() {
                    restart = true;
                }
            }
        });
        if restart {
            self.restart_as_admin(&ui.ctx().clone());
        }
        self.prefs.process_columns = columns.clone();
        ui.add_space(6.0);

        let mut sort = self.prefs.process_sort;
        let mut clicked = None;
        let mut action = None;
        let selected = self.selected;
        let has_icons = self.has_icons;
        let vt_ready = self.key_form.stored;
        egui::ScrollArea::horizontal()
            .id_salt("processes-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let table = TableBuilder::new(ui)
                    .id_salt(("processes", &columns))
                    .sense(Sense::click())
                    .cell_layout(Layout::left_to_right(Align::Center));
                table::columns(table, &columns)
                    .header(32.0, |mut header| {
                        for &col in &columns {
                            header.col(|ui| widgets::sort_header(ui, col, &mut sort, has_icons));
                        }
                    })
                    .body(|body| {
                        body.rows(ROW_HEIGHT, rows.len(), |mut row| {
                            let entry = &rows[row.index()];
                            let process = entry.process;
                            row.set_selected(selected == Some(process.info.pid));
                            for &col in &columns {
                                row.col(|ui| match col {
                                    ProcCol::Status => {
                                        if let Some(severity) = process.worst() {
                                            widgets::dot(ui, theme::severity_color(severity));
                                        }
                                    }
                                    ProcCol::Services if !process.info.services.is_empty() => {
                                        let tip = process
                                            .info
                                            .services
                                            .iter()
                                            .map(|s| format!("{} ({})", s.display_name, s.name))
                                            .collect::<Vec<_>>()
                                            .join("\n");
                                        ui.add(
                                            egui::Label::new(cell_text(entry, col, now, measuring))
                                                .selectable(false)
                                                .truncate(),
                                        )
                                        .on_hover_text(tip);
                                    }
                                    ProcCol::Name => {
                                        widgets::program_icon(ui, &process.info);
                                        table::cell(ui, col, cell_text(entry, col, now, measuring));
                                    }
                                    _ => {
                                        table::cell(ui, col, cell_text(entry, col, now, measuring))
                                    }
                                });
                            }
                            let response = row.response();
                            if response.clicked() {
                                clicked = Some(process.info.pid);
                            }
                            response.context_menu(|ui| {
                                process_menu(ui, process, vt_ready, &mut action);
                            });
                        });
                    });
            });
        self.prefs.process_sort = sort;
        match action {
            Some(RowAction::VirusTotal(path)) => {
                self.collector.check_virustotal(&path);
                self.notify("Queued for VirusTotal");
            }
            Some(RowAction::Copied(what)) => self.notify(what),
            Some(RowAction::Firewall(request)) => self.firewall_request(request),
            None => {}
        }
        if let Some(pid) = clicked {
            self.selected = if self.selected == Some(pid) {
                None
            } else {
                Some(pid)
            };
        }
    }

    /// Side panel describing one process.
    pub(crate) fn detail(&mut self, ui: &mut Ui, pid: u32) {
        let snapshot = self.snapshot.clone();
        let Some(process) = snapshot.process(pid) else {
            self.selected = None;
            return;
        };
        let info = &process.info;

        ui.horizontal(|ui| {
            widgets::program_icon_sized(ui, info, 32.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.add(
                    egui::Label::new(
                        RichText::new(info.name.as_str())
                            .size(20.0)
                            .family(theme::semibold()),
                    )
                    .truncate(),
                );
                ui.label(widgets::muted(format!("Process {}", info.pid)));
            });
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                let close = if self.has_icons {
                    RichText::new(icon::CLOSE).family(theme::icons()).size(12.0)
                } else {
                    RichText::new("Close")
                };
                if ui
                    .add(egui::Button::new(close).frame(false))
                    .on_hover_text("Close")
                    .clicked()
                {
                    self.selected = None;
                }
            });
        });
        ui.add_space(10.0);

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Keep everything inside the panel: long lines wrap rather
                // than widen it past its edge.
                ui.set_max_width(ui.available_width() - 8.0);
                for finding in &process.findings {
                    let color = theme::severity_color(finding.severity);
                    egui::Frame::new()
                        .fill(color.gamma_multiply(0.10))
                        .stroke(egui::Stroke::new(1.0, color.gamma_multiply(0.45)))
                        .corner_radius(egui::CornerRadius::same(8))
                        .inner_margin(egui::Margin::same(12))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.spacing_mut().item_spacing.y = 3.0;
                            ui.label(
                                RichText::new(finding.title.as_str())
                                    .color(color)
                                    .family(theme::semibold()),
                            );
                            ui.add(
                                egui::Label::new(widgets::muted(finding.detail.as_str())).wrap(),
                            );
                        });
                }
                if !process.findings.is_empty() {
                    ui.add_space(6.0);
                }

                widgets::caption(ui, "Program file");
                match &info.exe {
                    Some(exe) => {
                        widgets::mono(ui, &exe.display().to_string());
                        if ui.button("Open file location").clicked() {
                            open_folder(exe);
                        }
                    }
                    None => {
                        ui.label(widgets::muted(
                            "Part of the Windows kernel; there is no program file.",
                        ));
                    }
                }
                ui.add_space(10.0);

                widgets::caption(ui, "Publisher");
                match &process.image.signature {
                    SignatureStatus::Signed {
                        subject,
                        via_catalog,
                    } => {
                        ui.horizontal(|ui| {
                            widgets::dot(ui, theme::ok());
                            ui.label(subject.as_str());
                        });
                        ui.label(widgets::small(if *via_catalog {
                            "Valid signature, through a Windows security catalog"
                        } else {
                            "Valid signature embedded in the file"
                        }));
                    }
                    SignatureStatus::Unsigned => {
                        ui.horizontal(|ui| {
                            widgets::dot(ui, theme::warning());
                            ui.label("Not signed");
                        });
                        ui.label(widgets::small(
                            "Nothing vouches for who made this file. Common for open source \
                             and in-house tools; unusual for commercial software.",
                        ));
                    }
                    SignatureStatus::Invalid { reason } => {
                        ui.horizontal(|ui| {
                            widgets::dot(ui, theme::alert());
                            ui.label("Signature does not verify");
                        });
                        ui.add(egui::Label::new(widgets::small(reason.as_str())).wrap());
                    }
                    SignatureStatus::Pending => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(widgets::muted("Checking signature…"));
                        });
                    }
                    SignatureStatus::Unavailable { reason } => {
                        ui.label(widgets::muted("Could not be checked"));
                        ui.add(egui::Label::new(widgets::small(reason.as_str())).wrap());
                    }
                }
                ui.add_space(10.0);

                widgets::caption(ui, "Activity");
                let age = App::wall_clock().saturating_sub(info.start_time);
                let parent = info.parent_pid.map(|ppid| match snapshot.process(ppid) {
                    Some(p) => format!("{} ({ppid})", p.info.name),
                    None => format!("exited ({ppid})"),
                });
                egui::Grid::new("activity")
                    .num_columns(2)
                    .max_col_width(ui.available_width() - 110.0)
                    .spacing([18.0, 5.0])
                    .show(ui, |ui| {
                        let line = |ui: &mut Ui, label: &str, value: String| {
                            ui.label(widgets::muted(label));
                            ui.label(value);
                            ui.end_row();
                        };
                        line(ui, "CPU", format!("{:.1} %", info.cpu_percent));
                        line(
                            ui,
                            "Memory",
                            format!(
                                "{} in use, {} private",
                                format::bytes(info.memory_bytes),
                                format::bytes(info.private_bytes)
                            ),
                        );
                        line(
                            ui,
                            "Disk",
                            format!(
                                "{} read, {} write",
                                format::rate(info.io_read_per_sec),
                                format::rate(info.io_write_per_sec)
                            ),
                        );
                        ui.label(widgets::muted("GPU"));
                        let (text, tip) = gpu_line(&snapshot, info.pid);
                        let label = ui.label(text);
                        if let Some(tip) = tip {
                            label.on_hover_text(tip);
                        }
                        ui.end_row();
                        line(
                            ui,
                            "Threads",
                            format!("{}, {} handles", info.threads, info.handles),
                        );
                        if info.start_time > 0 {
                            line(ui, "Running for", format::age(age));
                        }
                        if let Some(parent) = parent {
                            line(ui, "Started by", parent);
                        }
                        line(
                            ui,
                            "User",
                            match (&info.user, info.session_id) {
                                (Some(user), _) => user.clone(),
                                (None, 0) => "A system account (service session)".to_owned(),
                                (None, _) => "Another account".to_owned(),
                            },
                        );
                    });
                ui.add_space(10.0);

                self.network_section(ui, process, &snapshot);
                ui.add_space(10.0);

                if !info.services.is_empty() {
                    widgets::caption(ui, &format!("Services ({})", info.services.len()));
                    for service in &info.services {
                        ui.horizontal(|ui| {
                            ui.add(egui::Label::new(service.display_name.as_str()).truncate());
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(widgets::small(service.name.as_str()));
                            });
                        });
                    }
                    ui.add_space(10.0);
                }

                if let Some(exe) = &info.exe {
                    self.fingerprint(ui, process, exe);
                    ui.add_space(10.0);
                }

                widgets::caption(ui, &format!("Sockets ({})", process.sockets.len()));
                if process.sockets.is_empty() {
                    ui.label(widgets::muted("No network sockets."));
                }
                for &index in process.sockets.iter().take(60) {
                    let socket = &snapshot.sockets[index];
                    let extra = snapshot.socket_info(index);
                    let (reach, color) = super::connections::reach(socket);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.label(
                            RichText::new(socket.protocol.label())
                                .color(theme::faint())
                                .size(11.5),
                        );
                        let host = extra.and_then(|e| e.host.as_deref());
                        let text = match socket.remote {
                            Some(remote) => match host {
                                Some(host) => format!("{host}:{}", remote.port()),
                                None => remote.to_string(),
                            },
                            None => format!(
                                "{} port {}",
                                socket.state_label().to_lowercase(),
                                socket.local.port()
                            ),
                        };
                        let label = ui.add(
                            egui::Label::new(RichText::new(text).monospace().size(12.5)).truncate(),
                        );
                        if host.is_some()
                            && let Some(remote) = socket.remote
                        {
                            label.on_hover_text(remote.to_string());
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new(reach).color(color).size(11.5));
                            if let Some(t) = extra.and_then(|e| e.traffic)
                                && t.rate() >= 1.0
                            {
                                ui.label(
                                    RichText::new(format::rate(t.rate()))
                                        .color(theme::muted())
                                        .size(11.5),
                                );
                            }
                        });
                    });
                }
                if process.sockets.len() > 60 {
                    ui.label(widgets::small(format!(
                        "and {} more",
                        process.sockets.len() - 60
                    )));
                }
            });
    }

    /// Traffic now, since start, and over time for this program.
    fn network_section(&mut self, ui: &mut Ui, process: &ProcessEntry, snapshot: &Snapshot) {
        widgets::caption(ui, "Network");
        let row = Row::new(process, snapshot);
        let internet = process
            .sockets
            .iter()
            .filter(|&&i| {
                let s = &snapshot.sockets[i];
                s.state == Some(TcpState::Established)
                    && s.remote_scope() == Some(AddrScope::Public)
            })
            .count();
        let Some(traffic) = process.traffic else {
            ui.label(widgets::muted(format!(
                "{} connections ({internet} to the internet), {} open ports.",
                row.connections, row.listening
            )));
            ui.label(widgets::small(
                "Traffic per program is measured when running as administrator.",
            ));
            return;
        };
        egui::Grid::new("network")
            .num_columns(2)
            .max_col_width(ui.available_width() - 110.0)
            .spacing([18.0, 5.0])
            .show(ui, |ui| {
                ui.label(widgets::muted("Now"));
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("↓ {}", format::rate(traffic.down_per_sec)))
                            .color(theme::incoming()),
                    );
                    ui.label(
                        RichText::new(format!("↑ {}", format::rate(traffic.up_per_sec)))
                            .color(theme::outgoing()),
                    );
                });
                ui.end_row();
                ui.label(widgets::muted("Since start"));
                ui.label(format!(
                    "{} down, {} up",
                    format::bytes(traffic.total_down),
                    format::bytes(traffic.total_up)
                ));
                ui.end_row();
                ui.label(widgets::muted("Connections"));
                ui.label(format!(
                    "{} ({internet} to the internet), {} open ports",
                    row.connections, row.listening
                ));
                ui.end_row();
            });

        // Usage history is kept per program, so all its processes count.
        let window = self.prefs.detail_window;
        let key = match &process.info.exe {
            Some(exe) => exe.to_string_lossy().to_lowercase(),
            None => format!("name:{}", process.info.name.to_lowercase()),
        };
        let usage = self.usage(window);
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(widgets::small("Over"));
            egui::ComboBox::from_id_salt("detail-window")
                .selected_text(window.label())
                .width(90.0)
                .show_ui(ui, |ui| {
                    for w in crate::prefs::UsageWindow::ALL {
                        ui.selectable_value(&mut self.prefs.detail_window, w, w.label());
                    }
                });
        });
        match usage.iter().find(|u| u.key == key) {
            Some(u) => {
                widgets::sparkline(
                    ui,
                    &u.series_down,
                    &u.series_up,
                    egui::Vec2::new(ui.available_width(), 46.0),
                );
                ui.horizontal_wrapped(|ui| {
                    widgets::pattern_badge(ui, u.pattern);
                    ui.label(widgets::small(format!(
                        "{} total, average {}, peak {}, {:.0}% of all traffic",
                        format::bytes(u.total()),
                        format::rate(u.average),
                        format::rate(u.peak),
                        u.share * 100.0
                    )));
                });
            }
            None => {
                ui.label(widgets::small(format!(
                    "No traffic in {}.",
                    window.phrase()
                )));
            }
        }
    }

    /// File hash and VirusTotal section of the detail panel.
    fn fingerprint(&mut self, ui: &mut Ui, process: &ProcessEntry, exe: &Path) {
        widgets::caption(ui, "Fingerprint (SHA-256)");
        match &process.image.sha256 {
            Some(hash) => {
                widgets::mono(ui, hash);
                if ui.button("Copy").clicked() {
                    ui.ctx().copy_text(hash.clone());
                }
            }
            None => {
                self.collector.request_hash(exe);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(widgets::muted("Calculating…"));
                });
            }
        }
        ui.add_space(10.0);

        widgets::caption(ui, "VirusTotal");
        let ask = |ui: &mut Ui, app: &mut App, label: &str| {
            if app.key_form.stored {
                if ui.button(label).clicked() {
                    app.collector.check_virustotal(exe);
                }
                ui.label(widgets::small(
                    "Sends this file's fingerprint, never the file, to virustotal.com.",
                ));
            } else {
                ui.label(widgets::muted(
                    "Add your VirusTotal API key in Settings to check files.",
                ));
                if ui.link("Open Settings").clicked() {
                    app.view = crate::app::View::Settings;
                }
            }
        };
        match &process.virustotal {
            VtState::NotChecked => ask(ui, self, "Check on VirusTotal"),
            VtState::Checking => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(widgets::muted("Asking VirusTotal…"));
                });
            }
            VtState::Queued => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(widgets::muted("Waiting its turn for VirusTotal…"));
                });
                ui.label(widgets::small(
                    "Free keys allow a few lookups a minute; checks you ask for go first.",
                ));
            }
            VtState::Done(VtLookup::Found(verdict)) => {
                let flagged = verdict.malicious + verdict.suspicious;
                let color: Color32 = match flagged {
                    0 => theme::ok(),
                    1 | 2 => theme::warning(),
                    _ => theme::alert(),
                };
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(flagged.to_string())
                            .size(26.0)
                            .family(theme::semibold())
                            .color(color),
                    );
                    ui.label(widgets::muted(format!(
                        "of {} engines flag this file",
                        verdict.engines()
                    )));
                });
                if let Some(when) = verdict.last_analysis {
                    let ago = App::wall_clock().saturating_sub(when.max(0) as u64);
                    ui.label(widgets::small(format!(
                        "Last scanned {} ago",
                        format::age(ago)
                    )));
                }
                if let Some(hash) = &process.image.sha256
                    && let Ok(url) = permalink(hash)
                    && ui.link("Open the full report").clicked()
                {
                    ui.ctx().open_url(egui::OpenUrl::new_tab(url));
                }
            }
            VtState::Done(VtLookup::NotFound) => {
                ui.label("VirusTotal has never seen this file.");
                ui.label(widgets::small(
                    "That is normal for software you built yourself or that updates often. \
                     For anything else, an unknown file deserves caution.",
                ));
            }
            VtState::Failed(why) => {
                ui.add(
                    egui::Label::new(RichText::new(why.as_str()).color(theme::warning())).wrap(),
                );
                ask(ui, self, "Try again");
            }
        }
    }
}
