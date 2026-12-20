//! Bulk actions on the rule list and the blocked list: tick several lines,
//! then allow, block, delete or change how long they last in one go.

use super::*;

/// What the bar asked for.
enum Bulk {
    Action(Action),
    Length,
    Delete,
    Clear,
}

/// The lengths offered for a bulk change.
fn length_combo(ui: &mut Ui, id: &str, length: &mut Length) {
    let shown = LENGTHS
        .iter()
        .find(|(l, _)| l == length)
        .map_or("Always", |(_, label)| label);
    egui::ComboBox::from_id_salt(id)
        .selected_text(shown)
        .width(170.0)
        .show_ui(ui, |ui| {
            for (l, label) in LENGTHS {
                ui.selectable_value(length, l, label);
            }
        });
}

/// A "select all" box for a table header: ticked when every visible line
/// is. Returns `Some(true)` to select all, `Some(false)` to clear.
pub(super) fn select_all(ui: &mut Ui, all: bool, any: bool) -> Option<bool> {
    let mut on = all;
    let response = ui
        .add(egui::Checkbox::new(&mut on, "").indeterminate(any && !all))
        .on_hover_text(if all {
            "Clear the selection"
        } else {
            "Select all shown"
        });
    response.changed().then_some(on)
}

impl App {
    /// The bar above the rule list while rules are ticked.
    pub(super) fn firewall_rules_bulk_bar(&mut self, ui: &mut Ui) {
        let page = &mut self.firewall_page;
        // Forget ticks on rules that are gone.
        let existing: std::collections::BTreeSet<u64> =
            page.file.rules.iter().map(|r| r.id).collect();
        page.selected_rules.retain(|id| existing.contains(id));
        let count = page.selected_rules.len();
        if count == 0 {
            return;
        }
        let mut asked = None;
        notice(ui, theme::accent(), |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(widgets::strong(format!(
                    "{count} rule{} selected",
                    if count == 1 { "" } else { "s" }
                )));
                ui.add_space(8.0);
                if ui
                    .button(RichText::new("Make Allow").color(allow()))
                    .clicked()
                {
                    asked = Some(Bulk::Action(Action::Allow));
                }
                if ui
                    .button(RichText::new("Make Block").color(block()))
                    .clicked()
                {
                    asked = Some(Bulk::Action(Action::Block));
                }
                ui.add_space(8.0);
                length_combo(ui, "fw-bulk-rule-length", &mut page.bulk_length);
                if ui
                    .button("Set duration")
                    .on_hover_text("Make the selected rules last this long, from now.")
                    .clicked()
                {
                    asked = Some(Bulk::Length);
                }
                ui.add_space(8.0);
                if ui.button(RichText::new("Delete").color(block())).clicked() {
                    asked = Some(Bulk::Delete);
                }
                if ui.button("Clear selection").clicked() {
                    asked = Some(Bulk::Clear);
                }
            });
        });
        ui.add_space(6.0);
        let Some(asked) = asked else { return };
        let ids: Vec<u64> = page.selected_rules.iter().copied().collect();
        let now = App::wall_clock();
        let boot = page.boot();
        let length = page.bulk_length;
        match asked {
            Bulk::Clear => page.selected_rules.clear(),
            Bulk::Delete => page.confirm = Some(Confirm::DeleteMany(ids)),
            Bulk::Action(action) => {
                if let Some(fw) = &page.firewall {
                    fw.update_rules(&ids, |r| r.action = action);
                }
                page.loaded = None;
                self.notify(format!(
                    "{} rule{} now {}",
                    ids.len(),
                    if ids.len() == 1 { "" } else { "s" },
                    if action == Action::Allow {
                        "allow"
                    } else {
                        "block"
                    }
                ));
            }
            Bulk::Length => {
                if let Some(fw) = &page.firewall {
                    fw.update_rules(&ids, |r| {
                        r.lifetime = length.lifetime(now, boot, r.lifetime);
                    });
                }
                page.loaded = None;
                self.notify(format!(
                    "{} rule{} changed",
                    ids.len(),
                    if ids.len() == 1 { "" } else { "s" }
                ));
            }
        }
    }

    /// The bar above the blocked list while lines are ticked.
    pub(super) fn firewall_blocked_bulk_bar(&mut self, ui: &mut Ui) {
        let page = &mut self.firewall_page;
        let blocked = &page.blocked;
        page.selected_blocked
            .retain(|s| blocked.iter().any(|b| b.same_group(s)));
        let count = page.selected_blocked.len();
        if count == 0 {
            return;
        }
        let mut asked = None;
        notice(ui, theme::accent(), |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(widgets::strong(format!(
                    "{count} line{} selected",
                    if count == 1 { "" } else { "s" }
                )));
                ui.add_space(8.0);
                length_combo(ui, "fw-bulk-blocked-length", &mut page.bulk_length);
                if ui
                    .button(RichText::new("Allow").color(allow()))
                    .on_hover_text(
                        "Add a rule that lets each of these through, where an exception can win \
                         over what blocked it.",
                    )
                    .clicked()
                {
                    asked = Some(Bulk::Action(Action::Allow));
                }
                if ui
                    .button(RichText::new("Block the programs").color(block()))
                    .on_hover_text("Add a rule blocking each program, in and out.")
                    .clicked()
                {
                    asked = Some(Bulk::Action(Action::Block));
                }
                if ui
                    .button("Remove from list")
                    .on_hover_text("Take these lines off the list. Nothing is allowed.")
                    .clicked()
                {
                    asked = Some(Bulk::Delete);
                }
                if ui.button("Clear selection").clicked() {
                    asked = Some(Bulk::Clear);
                }
            });
        });
        ui.add_space(6.0);
        let Some(asked) = asked else { return };
        let entries = std::mem::take(&mut page.selected_blocked);
        let now = App::wall_clock();
        let lifetime = page
            .bulk_length
            .lifetime(now, page.boot(), Lifetime::Always);
        match asked {
            Bulk::Clear | Bulk::Length => {}
            Bulk::Delete => {
                if let Some(fw) = &page.firewall {
                    fw.forget_entries(&entries);
                }
                page.loaded = None;
            }
            Bulk::Action(Action::Allow) => {
                let file = page.file.clone();
                let mut rules: Vec<Rule> = Vec::new();
                for entry in &entries {
                    if let Some(rule) = allow_rule_for(entry, &file)
                        && !rules.contains(&rule)
                    {
                        rules.push(Rule { lifetime, ..rule });
                    }
                }
                let skipped = entries.len() - rules.len().min(entries.len());
                if rules.is_empty() {
                    self.notify("No exception would win over what blocked these");
                } else {
                    self.firewall_add_many(rules);
                    if skipped > 0 {
                        self.notify(format!(
                            "{skipped} could not be allowed by an exception; see their rules"
                        ));
                    }
                }
            }
            Bulk::Action(Action::Block) => {
                let mut rules: Vec<Rule> = Vec::new();
                for program in entries.iter().filter_map(|e| e.program.clone()) {
                    if rules.iter().any(|r| {
                        r.program
                            .as_deref()
                            .is_some_and(|p| same_program(p, &program))
                    }) {
                        continue;
                    }
                    rules.push(Rule {
                        program: Some(program),
                        direction: Direction::Both,
                        lifetime,
                        ..Rule::default()
                    });
                }
                if rules.is_empty() {
                    self.notify("These lines have no program to block");
                } else {
                    self.firewall_add_many(rules);
                }
            }
        }
    }
}
