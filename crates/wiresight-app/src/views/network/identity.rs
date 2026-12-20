//! Device names, what devices announce about themselves, and private
//! (randomised) hardware addresses: their part of the device detail, and
//! their settings in Settings › Network scan.

use eframe::egui::{self, Id, RichText, Ui};
use wiresight_collect::discovery::announce::{self, Group};
use wiresight_collect::discovery::identity::{
    self, IdentityConfig, NameSource, SerialDisplay, Strictness,
};
use wiresight_collect::discovery::{Device, DeviceView, NetworkView};

use super::{ago, notice, sub};
use crate::app::App;
use crate::theme;
use crate::widgets;

/// Settings for names, private addresses and serial numbers.
pub(crate) fn identity_settings(ui: &mut Ui, config: &mut IdentityConfig) {
    sub(ui, "Device names");
    ui.checkbox(
        &mut config.llmnr,
        "Ask Windows PCs their names directly (LLMNR)",
    )
    .on_hover_text(
        "Sends one small question to each device found on your network. Windows PCs answer \
         with their computer name.",
    );
    ui.checkbox(
        &mut config.mdns_reverse,
        "Ask Apple and Linux devices their names directly (Bonjour)",
    )
    .on_hover_text(
        "Asks each device found which name goes with its address. Macs, iPhones, printers \
         and Linux computers usually answer.",
    );
    ui.label(widgets::small(
        "Which name to show when a device has several. Your own name for a device always \
         comes first.",
    ));
    config.name_order = config.order();
    let mut swap = None;
    let count = config.name_order.len();
    for (i, source) in config.name_order.iter().enumerate() {
        ui.horizontal(|ui| {
            ui.label(widgets::muted(format!("{}.", i + 1)));
            if ui
                .add_enabled(i > 0, egui::Button::new("↑").small())
                .on_hover_text("Prefer this name")
                .clicked()
            {
                swap = Some((i, i - 1));
            }
            if ui
                .add_enabled(i + 1 < count, egui::Button::new("↓").small())
                .on_hover_text("Prefer this name less")
                .clicked()
            {
                swap = Some((i, i + 1));
            }
            ui.label(source.label()).on_hover_text(source.explain());
        });
    }
    if let Some((a, b)) = swap {
        config.name_order.swap(a, b);
    }
    if config.name_order != NameSource::DEFAULT_ORDER
        && ui.button("Restore the usual order").clicked()
    {
        config.name_order = NameSource::DEFAULT_ORDER.to_vec();
    }

    sub(ui, "Private addresses");
    ui.add(
        egui::Label::new(widgets::small(
            "Phones, tablets and laptops often make up their own hardware address for \
             privacy, and may change it. They then look like a new device. Wiresight can \
             recognise them by the names they give.",
        ))
        .wrap(),
    );
    ui.checkbox(
        &mut config.auto_merge,
        "Recognise known devices that come back with a new private address",
    )
    .on_hover_text(
        "Instead of a \u{201c}new device\u{201d} alert, the device keeps its history. You can \
         split it off again in its details.",
    );
    ui.add_enabled_ui(config.auto_merge, |ui| {
        for strictness in Strictness::ALL {
            ui.radio_value(&mut config.strictness, strictness, strictness.label());
        }
    });

    sub(ui, "Serial numbers");
    ui.label(widgets::small(
        "Some devices report their serial number. It identifies that one device, so treat \
         it as private.",
    ));
    for mode in SerialDisplay::ALL {
        ui.radio_value(&mut config.serials, mode, mode.label());
    }
}

/// Something chosen in the identity part of the device detail.
enum Choice {
    Merge { keep: String, other: String },
    Unmerge { key: String, merged: String },
}

fn short_name(view: &DeviceView) -> String {
    match (&view.name, view.device.ip) {
        (Some(name), Some(ip)) => format!("{name} ({ip})"),
        (Some(name), None) => name.clone(),
        (None, Some(ip)) => ip.to_string(),
        (None, None) => view.device.key.clone(),
    }
}

fn grid_line(ui: &mut Ui, label: &str, value: RichText) {
    ui.label(widgets::muted(label));
    ui.add(egui::Label::new(value).wrap());
    ui.end_row();
}

impl App {
    /// The device's names, private address, merged devices and what it
    /// announces, for the device detail.
    pub(crate) fn identity_detail(&mut self, ui: &mut Ui, view: &NetworkView, entry: &DeviceView) {
        let d = &entry.device;
        let config = self.prefs.discovery.identity.clone();
        let mut choice = None;

        if entry.randomised() {
            notice(
                ui,
                theme::accent(),
                "Private address",
                "This device made up its own hardware address for privacy, as phones, \
                 tablets and laptops do. It may use another one on other networks or after a \
                 while, and then looks like a new device. Wiresight recognises it again by \
                 its names when it can.",
            );
            ui.add_space(8.0);
        }

        names_section(ui, d, entry, &config);
        merged_section(ui, view, entry, &mut choice);
        announced_section(ui, d, config.serials);

        if let Some(choice) = choice {
            let discovery = self.network_page.discovery.as_ref();
            match choice {
                Choice::Merge { keep, other } => {
                    if let Some(net) = discovery {
                        net.merge_devices(&keep, &other);
                    }
                    self.network_page.selected = Some(keep);
                    self.notify("Merged: one device from now on");
                }
                Choice::Unmerge { key, merged } => {
                    if let Some(net) = discovery {
                        net.unmerge_device(&key, &merged);
                    }
                    self.notify("Split off: two devices from now on");
                }
            }
        }
    }
}

fn names_section(ui: &mut Ui, d: &Device, entry: &DeviceView, config: &IdentityConfig) {
    let order = config.order();
    let shown = identity::best_name(d, &order).map(|(source, _)| source);
    let mut rows: Vec<(String, String, bool)> = Vec::new();
    if let Some(label) = &d.label {
        rows.push(("Your name".into(), label.clone(), true));
    }
    for source in &order {
        if let Some(name) = identity::name_from(d, *source) {
            rows.push((
                source.label().to_owned(),
                name.to_owned(),
                shown == Some(Some(*source)),
            ));
        }
    }
    if let Some(host) = &d.mdns_name
        && identity::name_from(d, NameSource::Mdns) != Some(host.as_str())
    {
        rows.push(("Bonjour host name".into(), format!("{host}.local"), false));
    }
    if rows.is_empty() && entry.name.is_none() {
        return;
    }
    widgets::caption(ui, "Names");
    egui::Grid::new(("device-names", &d.key))
        .num_columns(2)
        .spacing([16.0, 5.0])
        .show(ui, |ui| {
            for (label, name, used) in rows {
                let value = if used {
                    RichText::new(format!("{name}  · shown")).color(theme::text())
                } else {
                    RichText::new(name).color(theme::muted())
                };
                grid_line(ui, &label, value);
            }
        });
    let others: Vec<&str> = d
        .mdns_instances
        .iter()
        .map(String::as_str)
        .filter(|n| identity::name_from(d, NameSource::Mdns) != Some(*n))
        .take(4)
        .collect();
    if !others.is_empty() {
        ui.add(
            egui::Label::new(widgets::small(format!(
                "Also announces itself as: {}",
                others.join(", ")
            )))
            .wrap(),
        );
    }
    ui.add_space(10.0);
}

fn merged_section(
    ui: &mut Ui,
    view: &NetworkView,
    entry: &DeviceView,
    choice: &mut Option<Choice>,
) {
    let d = &entry.device;
    if d.this_pc {
        return;
    }
    let now = crate::app::App::wall_clock();
    if !d.ident.merged.is_empty() {
        widgets::caption(ui, "Same device, other addresses");
        for record in d.ident.merged.iter().rev().take(8) {
            ui.horizontal(|ui| {
                let mac = record
                    .mac
                    .map_or_else(|| record.key.clone(), |m| m.to_string());
                ui.label(RichText::new(mac).monospace().size(12.5));
                let how = if record.automatic {
                    format!("recognised {}", ago(now, record.at))
                } else {
                    format!("merged by you {}", ago(now, record.at))
                };
                ui.label(widgets::small(how))
                    .on_hover_text(record.reason.as_str());
                if ui
                    .small_button("Split off")
                    .on_hover_text(
                        "Not the same device: make it a device of its own again. Wiresight \
                         will not merge them again.",
                    )
                    .clicked()
                {
                    *choice = Some(Choice::Unmerge {
                        key: d.key.clone(),
                        merged: record.key.clone(),
                    });
                }
            });
        }
        ui.add_space(10.0);
    }

    // Devices that may be this one, for the user to decide.
    let all: Vec<&Device> = view.devices.iter().map(|v| &v.device).collect();
    let offered: Vec<(String, String, String)> = identity::possible_matches(&all, &d.key)
        .into_iter()
        .filter_map(|(other, why)| {
            let other_view = view.device(&other.key)?;
            // Two devices online at once are two devices.
            (!(entry.online && other_view.online))
                .then(|| (other.key.clone(), short_name(other_view), why))
        })
        .collect();
    for (key, name, why) in offered {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("Maybe the same device as {name}")).color(theme::warning()),
            );
            ui.label(widgets::small(why));
            if ui.small_button("Merge").clicked() {
                *choice = Some(merge_choice(view, &d.key, &key));
            }
        });
    }

    // Merging by hand.
    let picked_id = Id::unique(("merge-pick", &d.key));
    let mut picked: Option<String> = ui.data(|m| m.get_temp(picked_id)).flatten();
    ui.horizontal(|ui| {
        let text = picked
            .as_deref()
            .and_then(|k| view.device(k))
            .map_or("Merge with another device…".to_owned(), short_name);
        egui::ComboBox::from_id_salt(("merge-with", &d.key))
            .selected_text(text)
            .width(240.0)
            .show_ui(ui, |ui| {
                for other in view
                    .devices
                    .iter()
                    .filter(|o| o.device.key != d.key && !o.device.this_pc)
                    .take(500)
                {
                    let selected = picked.as_deref() == Some(other.device.key.as_str());
                    if ui.selectable_label(selected, short_name(other)).clicked() {
                        picked = Some(other.device.key.clone());
                    }
                }
            })
            .response
            .on_hover_text(
                "When one device shows up twice, for example after it changed its private \
                 address, merge the two so it keeps one history.",
            );
        if let Some(other) = &picked
            && ui.button("Merge").clicked()
        {
            *choice = Some(merge_choice(view, &d.key, other));
            picked = None;
        }
    });
    ui.data_mut(|m| m.insert_temp(picked_id, picked));
    ui.add_space(10.0);
}

/// Merge two devices, keeping the one seen first so its key (and the
/// user's settings for it) stay.
fn merge_choice(view: &NetworkView, a: &str, b: &str) -> Choice {
    let first = |k: &str| view.device(k).map_or(u64::MAX, |v| v.device.first_seen);
    if first(b) < first(a) {
        Choice::Merge {
            keep: b.to_owned(),
            other: a.to_owned(),
        }
    } else {
        Choice::Merge {
            keep: a.to_owned(),
            other: b.to_owned(),
        }
    }
}

fn announced_section(ui: &mut Ui, d: &Device, serials: SerialDisplay) {
    let details = announce::details(d);
    if details.is_empty() {
        return;
    }
    widgets::caption(ui, "What it announces");
    let mut groups: Vec<Group> = details.iter().map(|x| x.group).collect();
    groups.dedup();
    let link = d
        .upnp
        .as_ref()
        .zip(d.ip)
        .and_then(|(u, ip)| u.presentation_link(ip));
    for group in groups {
        ui.add_space(2.0);
        ui.label(widgets::strong(group.heading()).size(13.0));
        egui::Grid::new(("announced", &d.key, group.heading()))
            .num_columns(2)
            .spacing([16.0, 4.0])
            .show(ui, |ui| {
                for detail in details.iter().filter(|x| x.group == group) {
                    if detail.sensitive {
                        if serials == SerialDisplay::Hidden {
                            continue;
                        }
                        ui.label(widgets::muted(&detail.label));
                        serial_value(ui, &d.key, &detail.value, serials);
                        ui.end_row();
                    } else if detail.group == Group::Upnp
                        && detail.label == "Web page"
                        && let Some(url) = &link
                    {
                        ui.label(widgets::muted(&detail.label));
                        ui.hyperlink_to(url.as_str(), url.as_str())
                            .on_hover_text("Opens the device's own page in your browser");
                        ui.end_row();
                    } else {
                        grid_line(ui, &detail.label, RichText::new(detail.value.as_str()));
                    }
                }
            });
    }
    ui.add_space(10.0);
}

/// A serial number: masked until clicked, unless the setting shows it.
pub(super) fn serial_value(ui: &mut Ui, key: &str, value: &str, mode: SerialDisplay) {
    let id = Id::unique(("serial-shown", key));
    let mut shown = mode == SerialDisplay::Shown || ui.data(|m| m.get_temp(id).unwrap_or(false));
    ui.horizontal(|ui| {
        if shown {
            ui.label(RichText::new(value).monospace());
            if mode == SerialDisplay::Masked && ui.small_button("Hide").clicked() {
                shown = false;
            }
        } else if ui
            .add(egui::Button::new(RichText::new("•••••••• Show").color(theme::muted())).small())
            .on_hover_text("Identifies this one device; keep it private")
            .clicked()
        {
            shown = true;
        }
    });
    if mode == SerialDisplay::Masked {
        ui.data_mut(|m| m.insert_temp(id, shown));
    }
}
