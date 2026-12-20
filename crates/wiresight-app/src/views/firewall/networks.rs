//! Firewall profiles by network: the card on the Firewall page that shows
//! the network this PC is on and the profile in force, switches profiles,
//! and links networks to them; and the profile choice in the rule form.

use super::*;
use wiresight_collect::firewall::netprofile::{MAX_PROFILES, NetworkId, Profiles};

/// The names of the profiles `rule` belongs to, such as "Home, Work".
pub(super) fn profile_names(profiles: &Profiles, rule: &Rule) -> String {
    rule.profiles
        .ids()
        .iter()
        .map(|id| profiles.name(*id))
        .collect::<Vec<_>>()
        .join(", ")
}

/// "Applies in: every profile / only these", for the rule form.
pub(super) fn profile_picker(ui: &mut Ui, profiles: &Profiles, chosen: &mut Vec<u32>) {
    // Forget profiles that no longer exist.
    chosen.retain(|id| profiles.get(*id).is_some());
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.label(widgets::muted("Applies in"));
        if ui
            .selectable_label(chosen.is_empty(), "Every profile")
            .on_hover_text("The rule is in force whichever network profile is.")
            .clicked()
        {
            chosen.clear();
        }
        for p in &profiles.list {
            let mut on = chosen.contains(&p.id);
            if ui
                .checkbox(&mut on, &p.name)
                .on_hover_text(format!(
                    "Only in force while the {} profile is. Choose none for every profile.",
                    p.name
                ))
                .changed()
            {
                if on {
                    chosen.push(p.id);
                    chosen.sort_unstable();
                } else {
                    chosen.retain(|id| *id != p.id);
                }
            }
        }
    });
}

/// A change made on the card, applied after drawing.
enum Change {
    Switch(u32),
    Automatic(bool),
    Link(u32, NetworkId),
    Unlink(NetworkId),
    Unknown(u32),
    Mode(u32, Mode),
    Add(String),
    Remove(u32),
}

impl App {
    /// The "Network profiles" card on the Firewall page.
    pub(super) fn firewall_networks(&mut self, ui: &mut Ui) {
        let Some(fw) = self.firewall_handle() else {
            return;
        };
        let networks = fw.networks();
        let page = &mut self.firewall_page;
        let file = &page.file;
        let new_profile = &mut page.new_profile;
        let profiles = &file.profiles;
        let active = profiles.active;
        let mut changes = Vec::new();
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(widgets::strong("Network profiles").size(16.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let mut automatic = profiles.automatic;
                    if ui
                        .checkbox(&mut automatic, "Switch automatically by network")
                        .on_hover_text(
                            "When this PC joins a network you linked to a profile, that profile \
                             is put in force. Networks you have not linked use the profile for \
                             unknown networks.",
                        )
                        .changed()
                    {
                        changes.push(Change::Automatic(automatic));
                    }
                });
            });
            wrap(
                ui,
                widgets::small(
                    "Each profile has its own mode, and a rule can belong to every profile or \
                     only to some. Use a stricter profile on networks you do not trust, such as \
                     cafés and hotels. Networks are told apart by their router's hardware \
                     address, which this PC already knows; nothing is sent.",
                ),
            );
            ui.add_space(6.0);

            // Where this PC is.
            let here = networks.first();
            ui.horizontal_wrapped(|ui| {
                ui.label(widgets::muted("This PC is on"));
                match here {
                    Some(n) => {
                        ui.label(widgets::strong(n.describe()));
                        if networks.len() > 1 {
                            ui.label(widgets::small(format!(
                                "and {} more network{}",
                                networks.len() - 1,
                                if networks.len() == 2 { "" } else { "s" }
                            )))
                            .on_hover_text(
                                networks
                                    .iter()
                                    .skip(1)
                                    .map(NetworkId::describe)
                                    .collect::<Vec<_>>()
                                    .join("\n"),
                            );
                        }
                    }
                    None => {
                        ui.label(widgets::small(
                            "no network with a router right now (or it is still being read)",
                        ));
                    }
                }
            });
            if let Some(here) = here {
                ui.horizontal_wrapped(|ui| {
                    ui.label(widgets::muted("Profile for this network"));
                    let linked = profiles.linked(here);
                    let shown = linked.map_or_else(
                        || {
                            format!(
                                "Not linked ({} as unknown)",
                                profiles.name(profiles.unknown)
                            )
                        },
                        |id| profiles.name(id),
                    );
                    egui::ComboBox::from_id_salt("fw-net-link")
                        .selected_text(shown)
                        .show_ui(ui, |ui| {
                            if ui
                                .selectable_label(linked.is_none(), "Not linked")
                                .clicked()
                                && linked.is_some()
                            {
                                changes.push(Change::Unlink(here.clone()));
                            }
                            for p in &profiles.list {
                                if ui.selectable_label(linked == Some(p.id), &p.name).clicked()
                                    && linked != Some(p.id)
                                {
                                    changes.push(Change::Link(p.id, here.clone()));
                                }
                            }
                        });
                    if here.gateway_mac.is_empty() {
                        ui.label(widgets::small(
                            "The router's hardware address is not known yet, so this network \
                             is recognised by its adapter name only.",
                        ));
                    }
                });
            }
            ui.add_space(6.0);

            // One click to switch.
            ui.horizontal_wrapped(|ui| {
                ui.label(widgets::muted("In force"));
                for p in &profiles.list {
                    let mode = file.profile_mode(p.id).unwrap_or(p.mode);
                    let text = RichText::new(format!("{} · {}", p.name, mode_word(mode)));
                    let text = if p.id == active { text.strong() } else { text };
                    let tip = format!(
                        "{}{}{}",
                        match p.id == active {
                            true => "In force now.".to_owned(),
                            false => format!("Click to put {} in force now.", p.name),
                        },
                        match p.networks.len() {
                            0 => String::new(),
                            1 => " Linked to 1 network.".to_owned(),
                            n => format!(" Linked to {n} networks."),
                        },
                        if p.id == profiles.unknown {
                            " Used on unknown networks."
                        } else {
                            ""
                        }
                    );
                    if ui
                        .selectable_label(p.id == active, text)
                        .on_hover_text(tip)
                        .clicked()
                        && p.id != active
                    {
                        changes.push(Change::Switch(p.id));
                    }
                }
            });
            if file.learning.is_some() {
                ui.label(widgets::small(
                    "Learning mode decides the mode while it runs; switching profiles changes \
                     which rules are in force.",
                ));
            }

            ui.add_space(2.0);
            egui::CollapsingHeader::new(widgets::muted("Manage profiles"))
                .id_salt("fw-net-manage")
                .show(ui, |ui| {
                    egui::Grid::new("fw-net-profiles")
                        .num_columns(4)
                        .spacing([16.0, 6.0])
                        .show(ui, |ui| {
                            for p in &profiles.list {
                                ui.label(widgets::strong(&p.name));
                                let mode = file.profile_mode(p.id).unwrap_or(p.mode);
                                egui::ComboBox::from_id_salt(("fw-net-mode", p.id))
                                    .selected_text(mode.label())
                                    .width(170.0)
                                    .show_ui(ui, |ui| {
                                        for m in Mode::ALL {
                                            if ui.selectable_label(mode == m, m.label()).clicked()
                                                && mode != m
                                            {
                                                changes.push(Change::Mode(p.id, m));
                                            }
                                        }
                                    });
                                ui.label(widgets::small(match p.networks.len() {
                                    0 => "No networks linked".to_owned(),
                                    1 => "1 network linked".to_owned(),
                                    n => format!("{n} networks linked"),
                                }))
                                .on_hover_text(
                                    p.networks
                                        .iter()
                                        .map(NetworkId::describe)
                                        .collect::<Vec<_>>()
                                        .join("\n"),
                                );
                                ui.horizontal(|ui| {
                                    if p.id == profiles.unknown {
                                        ui.label(widgets::small("For unknown networks"));
                                    } else if ui.small_button("Use for unknown networks").clicked()
                                    {
                                        changes.push(Change::Unknown(p.id));
                                    }
                                    let removable = profiles.list.len() > 1
                                        && p.id != active
                                        && p.id != profiles.unknown;
                                    if removable
                                        && ui
                                            .small_button("Remove")
                                            .on_hover_text(
                                                "Remove this profile. Rules that belong only to \
                                                 it are removed too.",
                                            )
                                            .clicked()
                                    {
                                        changes.push(Change::Remove(p.id));
                                    }
                                });
                                ui.end_row();
                            }
                        });
                    if profiles.list.len() < MAX_PROFILES {
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(new_profile)
                                    .hint_text("New profile name")
                                    .desired_width(180.0),
                            );
                            if ui.button("Add profile").clicked() {
                                changes.push(Change::Add(new_profile.clone()));
                            }
                        });
                    }
                });
        });
        ui.add_space(8.0);
        if changes.is_empty() {
            return;
        }
        let page = &mut self.firewall_page;
        if changes.iter().any(|c| matches!(c, Change::Add(_))) {
            page.new_profile.clear();
        }
        let Some(fw) = &page.firewall else { return };
        let mut notices = Vec::new();
        for change in changes {
            match change {
                Change::Switch(id) => {
                    fw.switch_profile(id);
                    notices.push(format!(
                        "Firewall profile {} is in force",
                        page.file.profiles.name(id)
                    ));
                }
                Change::Automatic(on) => fw.set_profiles_automatic(on),
                Change::Link(id, network) => {
                    fw.update(|file| file.profiles.link(id, network));
                    if page.file.profiles.automatic {
                        fw.recheck_network();
                    }
                }
                Change::Unlink(network) => {
                    fw.update(|file| file.profiles.unlink(&network));
                    if page.file.profiles.automatic {
                        fw.recheck_network();
                    }
                }
                Change::Unknown(id) => fw.update(|file| file.profiles.unknown = id),
                Change::Mode(id, mode) => {
                    if id == page.file.profiles.active {
                        fw.set_mode(mode);
                    } else {
                        fw.update(|file| {
                            if let Some(p) = file.profiles.get_mut(id) {
                                p.mode = mode;
                            }
                        });
                    }
                }
                Change::Add(name) => {
                    let mut added = false;
                    fw.update(|file| added = file.profiles.add(&name, Mode::Normal).is_some());
                    if !added {
                        notices.push("Give the new profile a name".to_owned());
                    }
                }
                Change::Remove(id) => {
                    fw.update(|file| {
                        file.remove_profile(id);
                    });
                }
            }
        }
        page.loaded = None;
        for text in notices {
            self.notify(text);
        }
    }
}

/// A mode in one word, for the profile buttons.
fn mode_word(mode: Mode) -> &'static str {
    match mode {
        Mode::Normal => "Normal",
        Mode::Ask => "Ask",
        Mode::Lockdown => "Lockdown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_rule() {
        let profiles = Profiles::default();
        let rule = Rule {
            profiles: [1, 3].into_iter().collect(),
            ..Rule::default()
        };
        assert_eq!(profile_names(&profiles, &rule), "Home, Public");
    }
}
