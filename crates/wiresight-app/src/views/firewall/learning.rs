//! Learning mode, and rules from application profiles and Windows
//! exceptions (data adapted from TinyWall, see `profiles.rs`).

use super::*;
use wiresight_collect::firewall::profiles::{
    self, APP_PROFILES, Profile, Source, Trust, WINDOWS_PROFILES,
};

impl App {
    /// While learning mode is on, allow the programs in a new snapshot that
    /// lockdown would block.
    pub(super) fn firewall_learn(&mut self) {
        if self.firewall_page.file.learning.is_none() {
            return;
        }
        let Some(fw) = &self.firewall_page.firewall else {
            return;
        };
        let rules = fw.learn(&self.snapshot);
        if rules.is_empty() {
            return;
        }
        fw.add_rules(rules);
        self.firewall_page.loaded = None;
    }

    /// The strip under the mode tiles: learning mode's state and switch.
    pub(super) fn firewall_learning_card(&mut self, ui: &mut Ui) {
        let file = &self.firewall_page.file;
        let learning = file.learning;
        let blocked_all = file.block_all.is_some();
        let now = App::wall_clock();
        let learned = learning.map_or(0, |l| file.learned_since(l.since).count());
        let minutes = self.prefs.firewall.learn_minutes;
        let then_lockdown = self.prefs.firewall.learn_then_lockdown;
        let mut start = false;
        let mut stop = None;
        match learning {
            Some(l) => notice(ui, theme::accent(), |ui| {
                ui.horizontal(|ui| {
                    widgets::dot(ui, theme::accent());
                    ui.label(widgets::strong("Learning mode is on"));
                    ui.label(widgets::muted(format!(
                        "{} · {learned} program rule{} learned",
                        lasts(Lifetime::Until(l.until), now),
                        if learned == 1 { "" } else { "s" }
                    )));
                });
                wrap(
                    ui,
                    widgets::small(if l.then_lockdown {
                        "Use your programs as usual. Each one that goes online gets an Allow \
                         rule. When learning ends, lockdown switches on, so anything not \
                         learned must ask first."
                    } else {
                        "Use your programs as usual. Each one that goes online gets an Allow \
                         rule. When learning ends, the firewall stays in normal mode."
                    }),
                );
                ui.horizontal(|ui| {
                    if ui.button("Stop and switch to lockdown").clicked() {
                        stop = Some(true);
                    }
                    if ui.button("Stop, stay in normal mode").clicked() {
                        stop = Some(false);
                    }
                });
            }),
            None => {
                ui.horizontal_wrapped(|ui| {
                    ui.label(widgets::strong("Learning mode"));
                    ui.label(widgets::muted(
                        "Getting ready for lockdown? Let Wiresight learn which programs you use.",
                    ));
                    if ui
                        .add_enabled(
                            !blocked_all,
                            egui::Button::new(format!("Learn for {}", minutes_text(minutes))),
                        )
                        .on_hover_text(format!(
                            "For {}, every program that goes online gets an Allow rule (Windows \
                             service hosts and the System process are left to lockdown's own \
                             exceptions). {} Change the length in Settings › Firewall. Malware \
                             already running would be learned too, so only use this on a PC \
                             you trust.",
                            minutes_text(minutes),
                            if then_lockdown {
                                "Then lockdown switches on."
                            } else {
                                "Then the firewall stays in normal mode."
                            }
                        ))
                        .clicked()
                    {
                        start = true;
                    }
                });
            }
        }
        let page = &mut self.firewall_page;
        let Some(fw) = &page.firewall else {
            return;
        };
        if start {
            fw.start_learning(minutes, then_lockdown);
            page.loaded = None;
        }
        if let Some(lockdown) = stop {
            fw.stop_learning(lockdown);
            page.review_since = learning.map(|l| l.since);
            // Show the learned rules for review.
            page.tab = Tab::Blocked;
            page.blocked_part = BlockedPart::Learned;
            page.loaded = None;
        }
    }

    /// Learned & profiles, on the Blocked tab: rules from learning and
    /// profiles, and the profiles that can be added.
    pub(super) fn firewall_learned(&mut self, ui: &mut Ui) {
        let now = App::wall_clock();
        let file = self.firewall_page.file.clone();
        let mut remove: Vec<u64> = Vec::new();
        let mut add: Option<Vec<Rule>> = None;
        let windows_dir = self
            .firewall_handle()
            .map_or_else(|| PathBuf::from(r"C:\Windows"), Firewall::windows_dir);

        if let Some(since) = self.firewall_page.review_since {
            let count = file.learned_since(since).count();
            let mut done = false;
            notice(ui, theme::notice(), |ui| {
                ui.label(widgets::strong(format!(
                    "Learning ended: {count} rule{} added",
                    if count == 1 { "" } else { "s" }
                )));
                wrap(
                    ui,
                    widgets::small(
                        "Look through the list below and remove anything you do not recognise.",
                    ),
                );
                if ui.button("Done").clicked() {
                    done = true;
                }
            });
            if done {
                self.firewall_page.review_since = None;
            }
            ui.add_space(8.0);
        }

        let made: Vec<&Rule> = file
            .rules
            .iter()
            .filter(|r| r.origin != Origin::User)
            .collect();
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(widgets::strong("Learned and suggested rules").size(16.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let learned: Vec<u64> = made
                        .iter()
                        .filter(|r| r.origin == Origin::Learned)
                        .map(|r| r.id)
                        .collect();
                    if !learned.is_empty()
                        && ui
                            .button("Remove all learned")
                            .on_hover_text("Rules from profiles are kept")
                            .clicked()
                    {
                        remove = learned;
                    }
                });
            });
            wrap(
                ui,
                widgets::small(
                    "Rules added by learning mode or from a profile. They are ordinary rules: \
                     edit or remove them here or on the Rules tab.",
                ),
            );
            ui.add_space(6.0);
            if made.is_empty() {
                ui.label(widgets::muted("None yet."));
                return;
            }
            egui::Grid::new("fw-learned")
                .num_columns(4)
                .spacing([18.0, 8.0])
                .striped(false)
                .show(ui, |ui| {
                    for rule in &made {
                        action_badge(ui, rule.action);
                        ui.horizontal(|ui| {
                            if let Some(p) = &rule.program {
                                widgets::program_icon(ui, p.as_path());
                            }
                            ui.label(rule.summary()).on_hover_text(rule.note.as_str());
                        });
                        let source = match &rule.origin {
                            Origin::Profile(id) => profiles::by_id(id)
                                .map_or_else(|| "Profile".to_owned(), |p| p.name.to_owned()),
                            other => other.label().to_owned(),
                        };
                        ui.label(widgets::small(format!(
                            "{source}, {} ago",
                            format::age(now.saturating_sub(rule.created))
                        )));
                        if ui.small_button("Remove").clicked() {
                            remove.push(rule.id);
                        }
                        ui.end_row();
                    }
                });
        });
        ui.add_space(8.0);

        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section(
                ui,
                "Windows exceptions",
                "Parts of Windows that need the network for a feature. Useful in lockdown, \
                 which blocks them otherwise. Each adds a few narrow Allow rules.",
            );
            for profile in &WINDOWS_PROFILES {
                if profile_row(ui, profile, None, None) {
                    add = Some(profile.rules(None, &windows_dir));
                }
            }
        });
        ui.add_space(8.0);

        // Known programs that are running now.
        let mut known: Vec<(&'static Profile, Trust, PathBuf)> = Vec::new();
        for process in &self.snapshot.processes {
            let Some(path) = program_of(process) else {
                continue;
            };
            if let Some((profile, trust)) =
                profiles::match_program(&path, process.image.signature.signer())
                && !known.iter().any(|(_, _, p)| same_program(p, &path))
            {
                known.push((profile, trust, path));
            }
        }
        known.sort_by(|a, b| a.0.name.cmp(b.0.name));
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section(
                ui,
                "Known programs running now",
                "Wiresight knows what these programs need. Adding their suggested rules lets \
                 them work in lockdown without allowing everything.",
            );
            if known.is_empty() {
                ui.label(widgets::muted(format!(
                    "None of the {} known programs is running.",
                    APP_PROFILES.len()
                )));
            }
            for (profile, trust, path) in &known {
                if profile_row(ui, profile, Some(*trust), Some(path)) {
                    add = Some(profile.rules(Some(path), &windows_dir));
                }
            }
        });

        if let Some(rules) = add {
            self.firewall_add_many(rules);
        }
        if !remove.is_empty()
            && let Some(fw) = self.firewall_handle()
        {
            for id in remove {
                fw.remove_rule(id);
            }
            self.firewall_page.loaded = None;
        }
    }
}

fn minutes_text(minutes: u32) -> String {
    match minutes {
        m if m % (24 * 60) == 0 => {
            let d = m / (24 * 60);
            format!("{d} day{}", if d == 1 { "" } else { "s" })
        }
        m if m % 60 == 0 => {
            let h = m / 60;
            format!("{h} hour{}", if h == 1 { "" } else { "s" })
        }
        m => format!("{m} minutes"),
    }
}

/// One profile with its Add button; returns whether it was clicked.
fn profile_row(
    ui: &mut Ui,
    profile: &Profile,
    trust: Option<Trust>,
    path: Option<&PathBuf>,
) -> bool {
    let mut clicked = false;
    ui.horizontal(|ui| {
        let name = ui.label(widgets::strong(profile.name));
        if let Some(p) = path {
            name.on_hover_text(p.display().to_string());
        }
        if profile.recommended {
            widgets::badge(ui, "Recommended", allow());
        }
        if trust == Some(Trust::NameOnly) {
            widgets::badge(ui, "Not signed by its publisher", theme::warning());
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let button = ui.small_button("Add rules");
            let button = if trust == Some(Trust::NameOnly) {
                button.on_hover_text(
                    "This file has a known program's name but is not signed by its publisher. \
                     Check it before allowing it.",
                )
            } else {
                button
            };
            clicked = button.clicked();
        });
    });
    wrap(
        ui,
        widgets::small(format!(
            "{}{}",
            profile.explain,
            if profile.source == Source::TinyWall {
                " (From TinyWall's profiles.)"
            } else {
                ""
            }
        ))
        .color(theme::muted()),
    );
    ui.add_space(4.0);
    clicked
}
