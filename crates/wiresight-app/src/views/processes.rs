//! Processes: a sortable table of everything running, and the detail panel.

use std::cmp::Ordering;
use std::path::Path;

use eframe::egui::{self, Align, Color32, Layout, RichText, Sense, Ui};
use egui_extras::{Column, TableBuilder};
use wiresight_core::vt::permalink;
use wiresight_core::{ProcessEntry, SignatureStatus, VtLookup, VtState};

use crate::app::{App, SortBy};
use crate::format;
use crate::theme::{self, FAINT, MUTED, icon};
use crate::widgets;

const ROW_HEIGHT: f32 = 30.0;

fn publisher_text(signature: &SignatureStatus) -> RichText {
    let text = RichText::new(signature.short_label());
    match signature {
        SignatureStatus::Signed { .. } => text.color(MUTED),
        SignatureStatus::Unsigned => text.color(theme::WARNING),
        SignatureStatus::Invalid { .. } => text.color(theme::ALERT),
        SignatureStatus::Pending | SignatureStatus::Unavailable { .. } => text.color(FAINT),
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
}

fn compare(a: &ProcessEntry, b: &ProcessEntry, by: SortBy) -> Ordering {
    match by {
        SortBy::Attention => a
            .worst()
            .cmp(&b.worst())
            .then(a.sockets.len().cmp(&b.sockets.len())),
        SortBy::Name => b.info.name.to_lowercase().cmp(&a.info.name.to_lowercase()),
        SortBy::Pid => a.info.pid.cmp(&b.info.pid),
        SortBy::Publisher => b
            .image
            .signature
            .short_label()
            .to_lowercase()
            .cmp(&a.image.signature.short_label().to_lowercase()),
        SortBy::Cpu => a.info.cpu_percent.total_cmp(&b.info.cpu_percent),
        SortBy::Memory => a.info.memory_bytes.cmp(&b.info.memory_bytes),
        SortBy::Connections => a.sockets.len().cmp(&b.sockets.len()),
        SortBy::User => b.info.user.cmp(&a.info.user),
    }
}

/// Column heading that sorts the table when clicked.
fn sort_header(ui: &mut Ui, label: &str, by: SortBy, sort: &mut (SortBy, bool)) {
    let active = sort.0 == by;
    let arrow = match (active, sort.1) {
        (false, _) => "",
        (true, true) => "  ▾",
        (true, false) => "  ▴",
    };
    let text = RichText::new(format!("{label}{arrow}"))
        .size(12.0)
        .family(theme::semibold())
        .color(if active { theme::TEXT } else { MUTED });
    let response = ui
        .add(
            egui::Label::new(text)
                .selectable(false)
                .sense(Sense::click()),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    if response.clicked() {
        *sort = if active { (by, !sort.1) } else { (by, true) };
    }
}

fn open_folder(path: &Path) {
    // Start Explorer by full path so a planted `explorer.exe` elsewhere on the
    // search path can never be picked up instead.
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let explorer = Path::new(&root).join("explorer.exe");
    let mut arg = std::ffi::OsString::from("/select,");
    arg.push(path);
    let _ = std::process::Command::new(explorer).arg(arg).spawn();
}

impl App {
    pub(crate) fn processes(&mut self, ui: &mut Ui) {
        let snapshot = self.snapshot.clone();
        let needle = self.search.trim().to_lowercase();
        let mut rows: Vec<&ProcessEntry> = snapshot
            .processes
            .iter()
            .filter(|p| matches(p, &needle))
            .collect();
        let (by, descending) = self.sort;
        rows.sort_by(|a, b| {
            let order = compare(a, b, by);
            let order = if descending { order.reverse() } else { order };
            // Ties keep a stable, readable order instead of jumping about.
            order
                .then_with(|| a.info.name.to_lowercase().cmp(&b.info.name.to_lowercase()))
                .then(a.info.pid.cmp(&b.info.pid))
        });

        let subtitle = if needle.is_empty() {
            format!("{} running", snapshot.processes.len())
        } else {
            format!("{} of {} match", rows.len(), snapshot.processes.len())
        };
        self.header(ui, "Processes", &subtitle, true);

        let mut sort = self.sort;
        let mut clicked = None;
        let selected = self.selected;
        // With the detail panel open there is less room, so the user column,
        // which the panel shows anyway, is left out.
        let compact = ui.available_width() < 860.0;
        let mut table = TableBuilder::new(ui)
            .id_salt(if compact {
                "processes-compact"
            } else {
                "processes"
            })
            .sense(Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::exact(14.0))
            .column(Column::remainder().at_least(110.0).clip(true))
            .column(Column::exact(56.0))
            .column(Column::remainder().at_least(90.0).clip(true))
            .column(Column::exact(50.0))
            .column(Column::exact(76.0))
            .column(Column::exact(58.0));
        if !compact {
            table = table.column(Column::exact(130.0).clip(true));
        }
        table
            .header(32.0, |mut header| {
                header.col(|_| {});
                header.col(|ui| sort_header(ui, "Name", SortBy::Name, &mut sort));
                header.col(|ui| sort_header(ui, "PID", SortBy::Pid, &mut sort));
                header.col(|ui| sort_header(ui, "Publisher", SortBy::Publisher, &mut sort));
                header.col(|ui| sort_header(ui, "CPU", SortBy::Cpu, &mut sort));
                header.col(|ui| sort_header(ui, "Memory", SortBy::Memory, &mut sort));
                header.col(|ui| sort_header(ui, "Sockets", SortBy::Connections, &mut sort));
                if !compact {
                    header.col(|ui| sort_header(ui, "User", SortBy::User, &mut sort));
                }
            })
            .body(|body| {
                body.rows(ROW_HEIGHT, rows.len(), |mut row| {
                    let process = rows[row.index()];
                    let info = &process.info;
                    row.set_selected(selected == Some(info.pid));
                    row.col(|ui| {
                        if let Some(severity) = process.worst() {
                            widgets::dot(ui, theme::severity_color(severity))
                        }
                    });
                    row.col(|ui| {
                        ui.add(
                            egui::Label::new(info.name.as_str())
                                .selectable(false)
                                .truncate(),
                        );
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(info.pid.to_string()).color(MUTED));
                    });
                    row.col(|ui| {
                        ui.add(
                            egui::Label::new(publisher_text(&process.image.signature))
                                .selectable(false)
                                .truncate(),
                        );
                    });
                    row.col(|ui| {
                        let cpu = info.cpu_percent;
                        let text = if cpu < 0.05 {
                            RichText::new("–").color(FAINT)
                        } else if info.pid == 0 {
                            // Idle time, not load.
                            RichText::new(format!("{cpu:.1}")).color(FAINT)
                        } else {
                            RichText::new(format!("{cpu:.1}")).color(if cpu >= 25.0 {
                                theme::WARNING
                            } else {
                                theme::TEXT
                            })
                        };
                        ui.label(text);
                    });
                    row.col(|ui| {
                        ui.label(format::bytes(info.memory_bytes));
                    });
                    row.col(|ui| {
                        let n = process.sockets.len();
                        ui.label(if n == 0 {
                            RichText::new("–").color(FAINT)
                        } else {
                            RichText::new(n.to_string())
                        });
                    });
                    if !compact {
                        row.col(|ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(info.user.as_deref().unwrap_or("–")).color(MUTED),
                                )
                                .selectable(false)
                                .truncate(),
                            );
                        });
                    }
                    if row.response().clicked() {
                        clicked = Some(info.pid);
                    }
                });
            });
        self.sort = sort;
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
                            widgets::dot(ui, theme::OK);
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
                            widgets::dot(ui, theme::WARNING);
                            ui.label("Not signed");
                        });
                        ui.label(widgets::small(
                            "Nothing vouches for who made this file. Common for open source \
                             and in-house tools; unusual for commercial software.",
                        ));
                    }
                    SignatureStatus::Invalid { reason } => {
                        ui.horizontal(|ui| {
                            widgets::dot(ui, theme::ALERT);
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
                    let (reach, color) = super::connections::reach(socket);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.label(
                            RichText::new(socket.protocol.label())
                                .color(FAINT)
                                .size(11.5),
                        );
                        let text = match socket.remote {
                            Some(remote) => remote.to_string(),
                            None => format!(
                                "{} port {}",
                                socket.state_label().to_lowercase(),
                                socket.local.port()
                            ),
                        };
                        ui.add(
                            egui::Label::new(RichText::new(text).monospace().size(12.5)).truncate(),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new(reach).color(color).size(11.5));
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
            VtState::Done(VtLookup::Found(verdict)) => {
                let flagged = verdict.malicious + verdict.suspicious;
                let color: Color32 = match flagged {
                    0 => theme::OK,
                    1 | 2 => theme::WARNING,
                    _ => theme::ALERT,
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
                ui.add(egui::Label::new(RichText::new(why.as_str()).color(theme::WARNING)).wrap());
                ask(ui, self, "Try again");
            }
        }
    }
}
