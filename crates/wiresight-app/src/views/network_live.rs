//! Settings and device details for passive listening and IPv6 discovery.

use eframe::egui::{self, RichText, Ui};
use wiresight_collect::discovery::ipv6;
use wiresight_collect::discovery::{Device, ListenConfig, ListenStatus};

use crate::theme;
use crate::views::settings::{field, sub};
use crate::widgets;

/// The "Listening" and "IPv6" parts of Settings › Network scan.
pub(crate) fn settings(
    ui: &mut Ui,
    config: &mut ListenConfig,
    status: &ListenStatus,
    auto_on: bool,
) {
    sub(ui, "Listening between scans");
    ui.add(
        egui::Label::new(widgets::small(
            "Many devices say hello on their own when they join the network or wake up. \
             Wiresight can listen for this and add them within seconds, without sending \
             anything.",
        ))
        .wrap(),
    );
    if !auto_on {
        ui.label(widgets::small("Works while automatic discovery is on.").color(theme::warning()));
    }
    ui.checkbox(
        &mut config.enabled,
        "Listen for devices announcing themselves (sends nothing)",
    );
    ui.add_enabled_ui(config.enabled, |ui| {
        ui.indent("listen-protocols", |ui| {
            ui.checkbox(
                &mut config.mdns,
                "Bonjour (mDNS): Apple devices, printers, TVs, speakers",
            );
            ui.checkbox(
                &mut config.ssdp,
                "UPnP (SSDP): TVs, media players, routers, consoles",
            );
            ui.checkbox(&mut config.netbios, "NetBIOS: Windows PCs and file servers");
            ui.checkbox(
                &mut config.llmnr,
                "LLMNR: Windows PCs looking up names (only shows they are there)",
            );
        });
        if config.enabled && status.running {
            ui.label(widgets::small(format!(
                "Heard {} packets; ignored {} (not from this network, or too many at once).",
                status.accepted, status.dropped
            )));
        }
        for (what, problem) in &status.sockets {
            if let Some(problem) = problem {
                ui.label(widgets::small(format!("{what}: {problem}.")).color(theme::warning()));
            }
        }
    });
    ui.checkbox(
        &mut config.watch_neighbours,
        "Check Windows' list of nearby devices every few seconds",
    )
    .on_hover_text(
        "Windows keeps a list of the devices this PC has talked to. Reading it sends \
         nothing, and keeps \u{201c}last seen\u{201d} up to date between scans.",
    );
    ui.checkbox(
        &mut config.alert_new,
        "Alert when a new device is heard this way",
    );
    ui.add_enabled_ui(config.alert_new, |ui| {
        field(ui, "Wait after starting or changing network", |ui| {
            ui.add(
                egui::DragValue::new(&mut config.alert_grace_secs)
                    .range(0..=3600)
                    .suffix(" s"),
            );
        });
    });
    ui.label(widgets::small(
        "The wait stops devices that were already there from all being reported as new.",
    ));

    sub(ui, "IPv6");
    ui.checkbox(&mut config.ipv6, "Find the devices' IPv6 addresses");
    ui.add_enabled(
        config.ipv6,
        egui::Checkbox::new(
            &mut config.all_nodes_ping,
            "During a network scan, ping every IPv6 device on the network at once",
        ),
    )
    .on_hover_text(
        "Sends one ping to the \u{201c}all devices\u{201d} address of each network \
         (ff02::1). It never leaves your local network.",
    );
    ui.label(widgets::small(
        "Phones and PCs change their IPv6 address often for privacy. These are shown \
         with the device, not counted as new devices.",
    ));
}

/// One line per address of `device`, with what kind of address it is, for
/// the device details grid.
pub(crate) fn address_lines(ui: &mut Ui, device: &Device) {
    for ip in device.other_ips.iter().take(8) {
        ui.label(widgets::muted("Also"));
        let kind = ipv6::describe(device, *ip).map_or(String::new(), |k| format!("  {k}"));
        ui.add(
            egui::Label::new(
                RichText::new(format!("{ip}{kind}"))
                    .monospace()
                    .color(theme::muted()),
            )
            .wrap(),
        );
        ui.end_row();
    }
    if let Some(hint) = ipv6::outside_hint(device) {
        ui.label(widgets::muted("IPv6"));
        let colour = if device.ports.is_empty() {
            theme::muted()
        } else {
            theme::warning()
        };
        ui.add(egui::Label::new(widgets::small(hint).color(colour)).wrap());
        ui.end_row();
    }
}
