//! The per-program settings panel: a program's default action and what it
//! may reach. Saving turns the choices into ordinary rules, marked
//! "Program setting", that show in the rule list.

use super::*;
use wiresight_collect::firewall::program::{DefaultAction, Settings, settings_of};

/// The panel while it is open.
#[derive(Debug, Clone)]
pub(super) struct Panel {
    /// The program's full path, as typed or chosen.
    program: String,
    settings: Settings,
    /// The path `settings` were read for.
    loaded_for: String,
}

impl App {
    /// Open the panel for `program` (empty: let the user choose).
    pub(super) fn firewall_program_open(&mut self, program: &Path) {
        let text = program.display().to_string();
        let settings = settings_of(&self.firewall_page.file.rules, program);
        self.firewall_page.program_panel = Some(Panel {
            program: text.clone(),
            settings,
            loaded_for: text,
        });
    }

    /// Draw the panel, if open.
    pub(super) fn firewall_program_panel(&mut self, ctx: &egui::Context) {
        if self.firewall_page.program_panel.is_none() {
            return;
        }
        let programs = running_programs(&self.snapshot);
        let page = &mut self.firewall_page;
        let rules = &page.file.rules;
        let mode = page.file.mode;
        let Some(panel) = page.program_panel.as_mut() else {
            return;
        };
        if panel.program != panel.loaded_for {
            let path = PathBuf::from(panel.program.trim().trim_matches('"'));
            panel.settings = settings_of(rules, &path);
            panel.loaded_for = panel.program.clone();
        }
        let mut save = false;
        let mut close = false;
        egui::Modal::new(egui::Id::unique("firewall-program-settings")).show(ctx, |ui| {
            ui.set_width(560.0);
            let path = PathBuf::from(panel.program.trim().trim_matches('"'));
            let valid = path.is_absolute();
            ui.horizontal(|ui| {
                if valid {
                    widgets::program_icon_sized(ui, path.as_path(), 24.0);
                }
                ui.label(
                    widgets::strong(if valid {
                        format!("Firewall settings for {}", program_name(&path))
                    } else {
                        "Firewall settings for a program".to_owned()
                    })
                    .size(18.0),
                );
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut panel.program)
                        .hint_text(r"C:\Program Files\App\app.exe")
                        .desired_width(340.0),
                );
                program_picker(ui, "fw-program-panel", &programs, &mut panel.program);
            });
            ui.add_space(8.0);
            let s = &mut panel.settings;
            egui::Grid::new("fw-program-grid")
                .num_columns(2)
                .spacing([16.0, 8.0])
                .show(ui, |ui| {
                    ui.label(widgets::muted("By default"));
                    ui.horizontal_wrapped(|ui| {
                        for d in DefaultAction::ALL {
                            ui.selectable_value(&mut s.default, d, d.label())
                                .on_hover_text(match d {
                                    DefaultAction::Mode => {
                                        format!("No rule of its own: {} decides.", mode.label())
                                    }
                                    DefaultAction::Allow => {
                                        "May connect out, also in lockdown.".to_owned()
                                    }
                                    DefaultAction::Block => {
                                        "Blocked in and out unless a narrower rule allows it."
                                            .to_owned()
                                    }
                                    DefaultAction::Ask => {
                                        "Held back when it tries to connect out, and you are \
                                         asked, also in normal mode."
                                            .to_owned()
                                    }
                                });
                        }
                    });
                    ui.end_row();
                    ui.label(widgets::muted("Always block"));
                    ui.vertical(|ui| {
                        ui.checkbox(&mut s.block_internet, "The internet")
                            .on_hover_text("Anything outside your local network.");
                        ui.checkbox(&mut s.block_local, "The local network")
                            .on_hover_text(
                                "Other devices at home or in the office: printers, NAS, other PCs.",
                            );
                        ui.checkbox(&mut s.block_this_pc, "Other programs on this PC")
                            .on_hover_text(
                                "Connections that never leave this PC (loopback), such as to \
                                 a local web server or database. Some programs need these to \
                                 work.",
                            );
                        ui.checkbox(&mut s.block_incoming, "Incoming connections")
                            .on_hover_text("Others connecting to this program.");
                    });
                    ui.end_row();
                });
            ui.add_space(6.0);
            wrap(
                ui,
                widgets::small(
                    "Each choice becomes a rule marked \"Program setting\" in the rule list. \
                     The \"Always block\" choices name a place, so they win over an Allow \
                     default. Other rules for this program stay as they are.",
                ),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(valid, egui::Button::new(widgets::strong("Save")))
                    .clicked()
                {
                    save = true;
                }
                if ui.button("Cancel").clicked() {
                    close = true;
                }
                if !valid && !panel.program.trim().is_empty() {
                    ui.label(widgets::small(
                        "Give the program's full path, such as C:\\Program Files\\App\\app.exe",
                    ));
                }
            });
        });
        if save {
            let path = PathBuf::from(panel.program.trim().trim_matches('"'));
            let settings = panel.settings;
            page.program_panel = None;
            if let Some(fw) = &page.firewall {
                fw.set_program_settings(&path, settings);
                page.loaded = None;
            }
            self.notify(format!(
                "Firewall settings saved for {}",
                program_name(&path)
            ));
        } else if close {
            page.program_panel = None;
        }
    }
}
