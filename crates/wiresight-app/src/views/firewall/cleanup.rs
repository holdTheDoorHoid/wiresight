//! Automatic rule cleanup: its part of Settings › Firewall, with the
//! removals it made.

use super::*;

impl App {
    pub(super) fn firewall_cleanup_settings(&mut self, ui: &mut Ui) {
        ui.add_space(10.0);
        ui.label(widgets::strong("Automatic rule cleanup"));
        wrap(
            ui,
            widgets::small(
                "Rules for programs that are gone only make the list longer. Wiresight looks \
                 every 15 minutes. A program counts as gone when its file has been missing for \
                 at least an hour; programs on a drive that is not connected are left alone. \
                 Rules for Windows' own programs are never removed.",
            ),
        );
        let config = &mut self.prefs.firewall;
        ui.checkbox(
            &mut config.cleanup_missing,
            "Remove rules for programs whose file is gone",
        );
        ui.horizontal(|ui| {
            ui.checkbox(
                &mut config.cleanup_unseen,
                "Remove rules for programs not seen using the network for",
            );
            ui.add_enabled(
                config.cleanup_unseen,
                egui::DragValue::new(&mut config.cleanup_days)
                    .range(1..=365)
                    .suffix(" days"),
            );
        });
        if config.cleanup_unseen {
            ui.label(widgets::small(
                "Programs are seen while Wiresight runs. A program you use rarely, such as a \
                 yearly tax program, loses its rules after this time and is treated as new.",
            ));
        }
        let Some(fw) = &self.firewall_page.firewall else {
            return;
        };
        let removals = fw.cleanups();
        let mut run = false;
        ui.horizontal(|ui| {
            if ui.button("Clean up now").clicked() {
                run = true;
            }
            ui.label(widgets::small(match removals.len() {
                0 => "Nothing removed so far.".to_owned(),
                1 => "1 rule removed so far.".to_owned(),
                n => format!("{n} rules removed so far."),
            }));
        });
        if !removals.is_empty() {
            let now = App::wall_clock();
            egui::CollapsingHeader::new(widgets::muted("Recent cleanups"))
                .id_salt("fw-cleanups")
                .show(ui, |ui| {
                    for r in removals.iter().rev().take(20) {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                widgets::small(format!(
                                    "{} ago",
                                    format::age(now.saturating_sub(r.at))
                                ))
                                .color(theme::faint()),
                            );
                            ui.label(widgets::small(r.rule.summary()));
                            ui.label(
                                widgets::small(format!("({})", r.reason.text()))
                                    .color(theme::muted()),
                            );
                        });
                    }
                });
        }
        if run {
            let n = fw.clean_up_now();
            self.firewall_page.loaded = None;
            self.notify(match n {
                0 => "Cleanup found nothing to remove".to_owned(),
                1 => "Cleanup removed 1 rule".to_owned(),
                n => format!("Cleanup removed {n} rules"),
            });
        }
    }
}
