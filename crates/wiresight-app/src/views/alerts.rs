//! Alerts: every finding, grouped by program and ordered by severity.

use std::path::PathBuf;

use eframe::egui::{self, Align, CornerRadius, Layout, Stroke, Ui};
use wiresight_core::{Finding, Severity, Snapshot};

use crate::app::App;
use crate::theme::{self, BORDER, CARD};
use crate::widgets;

/// Findings for one program, which may be running as several processes.
#[derive(Debug)]
pub struct Group {
    pub name: String,
    pub exe: Option<PathBuf>,
    pub publisher: String,
    pub pids: Vec<u32>,
    pub findings: Vec<Finding>,
    pub worst: Severity,
}

/// Flagged programs, worst first. Processes that share an executable are
/// combined so one program appears once however many copies are running.
pub fn groups(snapshot: &Snapshot) -> Vec<Group> {
    let mut out: Vec<Group> = Vec::new();
    for process in &snapshot.processes {
        let Some(worst) = process.worst() else {
            continue;
        };
        match out
            .iter_mut()
            .find(|g| g.name == process.info.name && g.exe == process.info.exe)
        {
            Some(group) => {
                group.pids.push(process.info.pid);
                // Different copies can trip different rules; show the union.
                for finding in &process.findings {
                    match group.findings.iter_mut().find(|f| f.rule == finding.rule) {
                        Some(existing) if finding.severity > existing.severity => {
                            *existing = finding.clone();
                        }
                        Some(_) => {}
                        None => group.findings.push(finding.clone()),
                    }
                }
                group.worst = group.worst.max(worst);
            }
            None => out.push(Group {
                name: process.info.name.clone(),
                exe: process.info.exe.clone(),
                publisher: process.image.signature.short_label().to_owned(),
                pids: vec![process.info.pid],
                findings: process.findings.clone(),
                worst,
            }),
        }
    }
    for group in &mut out {
        group
            .findings
            .sort_by_key(|f| std::cmp::Reverse(f.severity));
    }
    out.sort_by(|a, b| {
        b.worst
            .cmp(&a.worst)
            .then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    out
}

impl App {
    pub(crate) fn alerts(&mut self, ui: &mut Ui) {
        let snapshot = self.snapshot.clone();
        let flagged = groups(&snapshot);
        let subtitle = match flagged.len() {
            0 => "Nothing has been flagged".to_owned(),
            1 => "1 program flagged".to_owned(),
            n => format!("{n} programs flagged"),
        };
        self.header(ui, "Alerts", &subtitle, false);

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width(ui.available_width() - 12.0);
                if flagged.is_empty() {
                    widgets::card(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            widgets::dot(ui, theme::OK);
                            ui.label("No running program matches any of the warning signs.");
                        });
                        ui.label(widgets::small(
                            "These checks are hints, not a virus scan. They look at signatures, \
                             file locations and network behaviour.",
                        ));
                    });
                }
                for group in &flagged {
                    let color = theme::severity_color(group.worst);
                    let frame = egui::Frame::new()
                        .fill(CARD)
                        .stroke(Stroke::new(1.0, BORDER))
                        .corner_radius(CornerRadius::same(theme::RADIUS))
                        .inner_margin(egui::Margin {
                            left: 20,
                            right: 16,
                            top: 14,
                            bottom: 14,
                        });
                    let shown = frame.show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(widgets::strong(group.name.as_str()).size(16.0));
                            if group.pids.len() > 1 {
                                ui.label(widgets::muted(format!("× {}", group.pids.len())));
                            }
                            ui.label(widgets::muted(group.publisher.as_str()));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.button("Show process").clicked() {
                                    self.show_process(group.pids[0]);
                                }
                            });
                        });
                        if let Some(exe) = &group.exe {
                            ui.label(widgets::small(exe.display().to_string()));
                        }
                        ui.add_space(4.0);
                        for finding in &group.findings {
                            ui.horizontal_top(|ui| {
                                ui.allocate_ui(egui::vec2(72.0, 22.0), |ui| {
                                    widgets::badge(
                                        ui,
                                        finding.severity.label(),
                                        theme::severity_color(finding.severity),
                                    );
                                });
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    ui.label(finding.title.as_str());
                                    ui.add(
                                        egui::Label::new(widgets::muted(finding.detail.as_str()))
                                            .wrap(),
                                    );
                                });
                            });
                            ui.add_space(2.0);
                        }
                    });
                    // Coloured stripe down the card's left edge.
                    let rect = shown.response.rect;
                    let stripe = egui::Rect::from_min_max(
                        rect.min + egui::vec2(1.0, 10.0),
                        egui::pos2(rect.left() + 4.0, rect.bottom() - 10.0),
                    );
                    ui.painter()
                        .rect_filled(stripe, CornerRadius::same(2), color);
                    ui.add_space(4.0);
                }
            });
    }
}
