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
                        if ui.button("Remove key").clicked() {
                            self.key_form.message = Some(match virustotal::clear_api_key() {
                                Ok(()) => (true, "Key removed.".to_owned()),
                                Err(e) => (false, e),
                            });
                            self.key_form.stored = virustotal::has_api_key();
                        }
                    } else {
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.key_form.input)
                                    .password(true)
                                    .hint_text("Paste your API key")
                                    .desired_width(360.0)
                                    .margin(egui::Margin::symmetric(10, 7)),
                            );
                            let ready = !self.key_form.input.trim().is_empty();
                            if ui.add_enabled(ready, egui::Button::new("Save key")).clicked() {
                                self.key_form.message =
                                    Some(match virustotal::set_api_key(&self.key_form.input) {
                                        Ok(()) => (true, "Key saved.".to_owned()),
                                        Err(e) => (false, e),
                                    });
                                self.key_form.stored = virustotal::has_api_key();
                                if self.key_form.stored {
                                    self.key_form.input.clear();
                                }
                            }
                        });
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
}
