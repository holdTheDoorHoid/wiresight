//! Settings: VirusTotal key, refresh rate, and what the app does with data.

use std::time::Duration;

use eframe::egui::{self, RichText, Ui};
use wiresight_collect::virustotal;
use wiresight_core::APP_NAME;

use crate::app::App;
use crate::theme;
use crate::widgets::{self, card};

impl App {
    pub(crate) fn settings(&mut self, ui: &mut Ui) {
        self.header(
            ui,
            "Settings",
            "Preferences are kept on this computer",
            false,
        );

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width(720.0);

                card(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(widgets::strong("VirusTotal").size(16.0));
                    ui.add(
                        egui::Label::new(widgets::muted(
                            "VirusTotal checks a file against about 70 antivirus engines. With \
                             your own free API key you can check any running program from its \
                             detail panel. Only the file's fingerprint is sent, and only when \
                             you press the button.",
                        ))
                        .wrap(),
                    );
                    ui.add_space(6.0);
                    if self.key_form.stored {
                        ui.horizontal(|ui| {
                            widgets::dot(ui, theme::OK);
                            ui.label("An API key is saved in the Windows Credential Manager.");
                        });
                        ui.horizontal(|ui| {
                            if !self.key_form.replacing && ui.button("Replace key").clicked() {
                                self.key_form.replacing = true;
                                self.key_form.message = None;
                            }
                            if ui.button("Remove key").clicked() {
                                self.key_form.message = Some(match virustotal::clear_api_key() {
                                    Ok(()) => (true, "Key removed.".to_owned()),
                                    Err(e) => (false, e),
                                });
                                self.key_form.stored = virustotal::has_api_key();
                                self.key_form.replacing = false;
                                self.key_form.input.clear();
                            }
                        });
                    }
                    if !self.key_form.stored || self.key_form.replacing {
                        self.key_entry(ui);
                    }
                    if !self.key_form.stored {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            ui.label(widgets::small("Create a free account at"));
                            ui.hyperlink_to(
                                RichText::new("virustotal.com").size(12.0).color(theme::ACCENT),
                                "https://www.virustotal.com/gui/my-apikey",
                            );
                            ui.label(widgets::small("to get one. Free keys allow 500 checks a day."));
                        });
                    }
                    if let Some((ok, text)) = &self.key_form.message {
                        ui.label(RichText::new(text.as_str()).color(if *ok {
                            theme::OK
                        } else {
                            theme::WARNING
                        }));
                    }
                });
                ui.add_space(6.0);

                card(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(widgets::strong("Refresh").size(16.0));
                    ui.label(widgets::muted("How often the lists and the traffic chart update."));
                    let mut seconds = self.collector.interval().as_secs_f32();
                    let before = seconds;
                    ui.horizontal(|ui| {
                        for (label, value) in [("1 second", 1.0), ("2 seconds", 2.0), ("5 seconds", 5.0)] {
                            ui.radio_value(&mut seconds, value, label);
                        }
                    });
                    if seconds != before {
                        self.collector.set_interval(Duration::from_secs_f32(seconds));
                    }
                });
                ui.add_space(6.0);

                card(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(widgets::strong("Privacy").size(16.0));
                    for line in [
                        "No account, no telemetry, no crash reports, no update checks.",
                        "Signature checks use only this computer's certificate store and never go online.",
                        "The one outbound request this app can make is a VirusTotal lookup you start yourself.",
                    ] {
                        ui.horizontal_top(|ui| {
                            ui.add_space(2.0);
                            ui.label(widgets::muted("•"));
                            ui.add(egui::Label::new(widgets::muted(line)).wrap());
                        });
                    }
                });
                ui.add_space(6.0);

                card(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(widgets::strong("About").size(16.0));
                    ui.label(widgets::muted(format!(
                        "{APP_NAME} {} — free software under the GNU General Public License, \
                         version 3 or later.",
                        env!("CARGO_PKG_VERSION")
                    )));
                    ui.label(widgets::small(
                        "This build runs without administrator rights. Per-program traffic \
                         totals, history and blocking arrive with the background service.",
                    ));
                });
            });
    }

    /// Text box for typing or pasting a key, with show/hide, a length
    /// counter and Save (Enter also saves).
    fn key_entry(&mut self, ui: &mut Ui) {
        let form = &mut self.key_form;
        let mut save = false;
        ui.horizontal(|ui| {
            let response = ui.add(
                egui::TextEdit::singleline(&mut form.input)
                    .password(!form.reveal)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("Paste your API key (Ctrl+V)")
                    .desired_width(420.0)
                    .margin(egui::Margin::symmetric(10, 7)),
            );
            if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                save = true;
            }
            let eye = if form.reveal { "Hide" } else { "Show" };
            if ui.button(eye).clicked() {
                form.reveal = !form.reveal;
            }
            let ready = !form.input.trim().is_empty();
            if ui
                .add_enabled(ready, egui::Button::new("Save key"))
                .clicked()
            {
                save = true;
            }
            if form.replacing && ui.button("Cancel").clicked() {
                form.replacing = false;
                form.input.clear();
            }
        });

        // Pasted keys often carry spaces, line breaks or quotes; drop them.
        let cleaned: String = form
            .input
            .chars()
            .filter(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '`'))
            .collect();
        if cleaned != form.input {
            form.input = cleaned;
        }
        let len = form.input.chars().count();
        if len > 0 {
            let valid = len == 64 && form.input.chars().all(|c| c.is_ascii_hexdigit());
            let (text, color) = if valid {
                ("64 of 64 characters - looks right".to_owned(), theme::OK)
            } else if form.input.chars().all(|c| c.is_ascii_hexdigit()) {
                (format!("{len} of 64 characters"), theme::WARNING)
            } else {
                (
                    "Only digits 0-9 and letters a-f belong in a key".to_owned(),
                    theme::WARNING,
                )
            };
            ui.label(RichText::new(text).size(12.0).color(color));
        }

        if save && !form.input.is_empty() {
            form.message = Some(match virustotal::set_api_key(&form.input) {
                Ok(()) => (true, "Key saved.".to_owned()),
                Err(e) => (false, e),
            });
            if matches!(form.message, Some((true, _))) {
                form.stored = virustotal::has_api_key();
                form.replacing = false;
                form.reveal = false;
                form.input.clear();
            }
        }
    }
}
