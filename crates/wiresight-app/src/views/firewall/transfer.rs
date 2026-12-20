//! Export and import of rules and firewall settings: its part of
//! Settings › Firewall.

use wiresight_collect::firewall::transfer::{self as tf, Export, Outcome};

use super::*;

/// What the export and import controls hold between frames.
#[derive(Debug, Default)]
pub(super) struct State {
    export_path: String,
    export_settings: bool,
    import_path: String,
    /// A file read and checked, with what it would do.
    preview: Option<Preview>,
    /// The last problem or result, shown under the buttons.
    message: Option<(bool, String)>,
}

#[derive(Debug)]
pub(super) struct Preview {
    path: PathBuf,
    export: Export,
    merge: Outcome,
    replace: Outcome,
    settings_changes: Vec<&'static str>,
    downloads: Vec<&'static str>,
    use_settings: bool,
}

fn plural(n: usize, one: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {one}s")
    }
}

/// The preview's lines for one way of importing.
fn outcome_lines(outcome: &Outcome) -> Vec<String> {
    let mut lines = vec![format!("{} added", plural(outcome.added.len(), "rule"))];
    if outcome.removed > 0 {
        lines.push(format!(
            "{} you have now removed",
            plural(outcome.removed, "rule")
        ));
    }
    if outcome.duplicates > 0 {
        lines.push(format!(
            "{} already there, left alone",
            plural(outcome.duplicates, "rule")
        ));
    }
    if outcome.temporary > 0 {
        lines.push(format!(
            "{} left out: temporary rules are not imported",
            plural(outcome.temporary, "rule")
        ));
    }
    if !outcome.new_profiles.is_empty() {
        lines.push(format!("New profiles: {}", outcome.new_profiles.join(", ")));
    }
    lines
}

impl App {
    pub(super) fn firewall_transfer_settings(&mut self, ui: &mut Ui) {
        let now = App::wall_clock();
        ui.add_space(10.0);
        ui.label(widgets::strong("Export and import"));
        wrap(
            ui,
            widgets::small(
                "Save your rules, profiles and mode to a file, as a backup or to use on \
                 another PC. Temporary rules are left out. Importing shows what would change \
                 first; nothing is replaced without asking.",
            ),
        );
        let state = &mut self.firewall_page.transfer;
        if state.export_path.is_empty() {
            state.export_path = tf::default_path(now).display().to_string();
        }
        let mut do_export = false;
        let mut do_read = false;
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut state.export_path)
                    .desired_width(420.0)
                    .hint_text("File to save to"),
            );
            if ui.button("Export").clicked() {
                do_export = true;
            }
        });
        ui.checkbox(
            &mut state.export_settings,
            "Include the firewall settings on this page",
        );
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut state.import_path)
                    .desired_width(420.0)
                    .hint_text("File to import, such as one made with Export"),
            );
            if ui.button("Read file…").clicked() {
                do_read = true;
            }
        });

        if do_export {
            let path = PathBuf::from(state.export_path.trim());
            let settings = state.export_settings.then_some(&self.prefs.firewall);
            let export = tf::export(&self.firewall_page.file, settings, now);
            state.message = Some(match tf::write(&path, &export) {
                Ok(()) => (
                    true,
                    format!(
                        "Saved {} to {}.",
                        plural(export.rules.len(), "rule"),
                        path.display()
                    ),
                ),
                Err(e) => (false, e),
            });
        }
        if do_read {
            let path = PathBuf::from(state.import_path.trim().trim_matches('"'));
            match tf::read(&path) {
                Ok(export) => {
                    let file = &self.firewall_page.file;
                    let (_, merge) = tf::merge(file, &export, now);
                    let (_, replace) = tf::replace(file, &export, now);
                    let (settings_changes, downloads) = match &export.settings {
                        Some(s) => (
                            tf::settings_changes(&self.prefs.firewall, s),
                            tf::downloads_turned_on(&self.prefs.firewall, s),
                        ),
                        None => (Vec::new(), Vec::new()),
                    };
                    state.preview = Some(Preview {
                        path,
                        export,
                        merge,
                        replace,
                        settings_changes,
                        downloads,
                        use_settings: false,
                    });
                    state.message = None;
                }
                Err(e) => {
                    state.preview = None;
                    state.message = Some((false, e));
                }
            }
        }
        if let Some((ok, text)) = &state.message {
            ui.label(widgets::small(text.as_str()).color(if *ok { allow() } else { block() }));
        }

        let mut add = false;
        let mut replace = false;
        let mut cancel = false;
        if let Some(preview) = &mut state.preview {
            ui.add_space(6.0);
            notice(ui, theme::accent(), |ui| {
                ui.label(widgets::strong(format!(
                    "{} — {} in the file, mode {}",
                    program_name(&preview.path),
                    plural(preview.export.rules.len(), "rule"),
                    preview.export.mode.label()
                )));
                if preview.export.exported > 0 {
                    ui.label(widgets::small(format!(
                        "Exported {} ago",
                        format::age(now.saturating_sub(preview.export.exported))
                    )));
                }
                ui.add_space(4.0);
                ui.label(widgets::small("Add to your rules:").color(theme::muted()));
                for line in outcome_lines(&preview.merge) {
                    ui.label(widgets::small(format!("  • {line}")));
                }
                ui.label(
                    widgets::small("Replace your rules, profiles and mode:").color(theme::muted()),
                );
                for line in outcome_lines(&preview.replace) {
                    ui.label(widgets::small(format!("  • {line}")));
                }
                let skipped = &preview.merge.skipped;
                if !skipped.is_empty() {
                    egui::CollapsingHeader::new(widgets::small(format!(
                        "{} not usable and left out either way",
                        plural(skipped.len(), "rule")
                    )))
                    .id_salt("fw-import-skipped")
                    .show(ui, |ui| {
                        for (what, why) in skipped.iter().take(50) {
                            ui.label(widgets::small(format!("{what}: {why}")));
                        }
                    });
                }
                if preview.export.settings.is_some() {
                    ui.add_space(4.0);
                    if preview.settings_changes.is_empty() {
                        ui.label(widgets::small(
                            "The file's firewall settings are the same as yours.",
                        ));
                    } else {
                        ui.checkbox(
                            &mut preview.use_settings,
                            format!(
                                "Also use the file's firewall settings (changes: {})",
                                preview.settings_changes.join(", ").to_lowercase()
                            ),
                        );
                        if !preview.downloads.is_empty() {
                            ui.label(
                                widgets::small(format!(
                                    "These settings turn on downloading threat lists from \
                                     the internet: {}.",
                                    preview.downloads.join(", ")
                                ))
                                .color(theme::warning()),
                            );
                        }
                    }
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let adds = !preview.merge.added.is_empty() || preview.use_settings;
                    if ui
                        .add_enabled(adds, egui::Button::new("Add to my rules"))
                        .clicked()
                    {
                        add = true;
                    }
                    if ui
                        .button(RichText::new("Replace my rules…").color(block()))
                        .clicked()
                    {
                        replace = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
        }
        if cancel {
            state.preview = None;
        }
        if replace {
            self.firewall_page.confirm = Some(Confirm::ImportReplace);
        }
        if add {
            self.firewall_import(false);
        }
    }

    /// Carry out the import shown in the preview.
    pub(super) fn firewall_import(&mut self, replace: bool) {
        let Some(preview) = self.firewall_page.transfer.preview.take() else {
            return;
        };
        let outcome = self
            .firewall_handle()
            .map(|fw| fw.import(&preview.export, replace));
        if preview.use_settings
            && let Some(settings) = &preview.export.settings
        {
            self.prefs.firewall = settings.clone();
        }
        self.firewall_page.loaded = None;
        let added = outcome.map_or(0, |o| o.added.len());
        let text = format!(
            "Imported {}{}",
            plural(added, "rule"),
            if preview.use_settings {
                " and the firewall settings"
            } else {
                ""
            }
        );
        self.firewall_page.transfer.message = Some((true, format!("{text}.")));
        self.notify(text);
    }

    /// Words for the replace confirmation.
    pub(super) fn firewall_import_question(&self) -> String {
        let Some(preview) = &self.firewall_page.transfer.preview else {
            return String::new();
        };
        let mut text = format!(
            "Your {} and your profiles are replaced by the {} from {}, and the mode becomes \
             {}. This cannot be undone, unless you export your rules first.",
            plural(self.firewall_page.file.rules.len(), "rule"),
            plural(preview.replace.added.len(), "usable rule"),
            program_name(&preview.path),
            preview.export.mode.label()
        );
        if preview.use_settings {
            text.push_str(" Your firewall settings are replaced too.");
        }
        text
    }
}
