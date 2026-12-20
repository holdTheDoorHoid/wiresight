//! Settings › Network scan: speed limits and how scans are planned
//! (probe order, second looks, quick rescans, rescans on a new network).

use eframe::egui::{self, Align, Layout, Ui};
use wiresight_collect::discovery::{Config, Intensity, ScanEngine};

use crate::widgets;

fn sub(ui: &mut Ui, title: &str) {
    ui.add_space(10.0);
    ui.label(widgets::strong(title));
}

fn field(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            egui::Vec2::new(230.0, 22.0),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.set_min_width(230.0);
                ui.label(widgets::muted(label));
            },
        );
        add(ui);
    });
}

/// Switch to Custom intensity, keeping the current preset's numbers.
fn make_custom(config: &mut Config) {
    if config.intensity == Intensity::Custom {
        return;
    }
    let t = config.tuning();
    config.workers = t.workers as u32;
    config.rate_per_sec = t.rate;
    config.min_timeout_ms = t.min_timeout.as_millis() as u32;
    config.max_timeout_ms = t.max_timeout.as_millis() as u32;
    config.intensity = Intensity::Custom;
}

/// Speed limits and scan planning, drawn inside the Network scan settings.
pub(crate) fn settings(ui: &mut Ui, config: &mut Config) {
    sub(ui, "Speed limits");
    let t = config.tuning();
    let mut in_flight = t.workers as u32;
    let mut rate = t.rate;
    field(ui, "Probes in flight", |ui| {
        ui.add(egui::DragValue::new(&mut in_flight).range(1..=512))
            .on_hover_text("How many probes may wait for an answer at the same time.");
    });
    field(ui, "Packets per second", |ui| {
        ui.add(egui::DragValue::new(&mut rate).range(5..=5000))
            .on_hover_text(
                "The most probes Wiresight sends each second, for every kind together. \
                 Lower it if your router or Wi-Fi struggles during a scan.",
            );
    });
    if in_flight != t.workers as u32 || rate != t.rate {
        make_custom(config);
        config.workers = in_flight;
        config.rate_per_sec = rate;
    }
    ui.label(widgets::small(
        "Set by Scan intensity above; changing them switches it to Custom.",
    ));

    let engine: &mut ScanEngine = &mut config.engine;
    sub(ui, "Smarter scans");
    ui.checkbox(
        &mut engine.smart_order,
        "Check the router and devices seen before first",
    );
    ui.checkbox(
        &mut engine.use_neighbour_table,
        "Use what Windows already knows to confirm devices and skip empty addresses",
    )
    .on_hover_text(
        "Pinging makes Windows ask each address for its hardware address. Devices that \
         answer are counted even if they ignore ping; addresses where nobody answers are \
         not probed again. Nothing extra is sent.",
    );
    ui.checkbox(
        &mut engine.second_pass,
        "Take a second, slower look at addresses that did not answer",
    )
    .on_hover_text("Phones and smart gadgets often sleep and miss the first ping.");
    if engine.second_pass {
        let (low, high) = ScanEngine::SECOND_PASS_MS;
        field(ui, "Second look waits", |ui| {
            ui.add(
                egui::DragValue::new(&mut engine.second_pass_timeout_ms)
                    .range(low..=high)
                    .suffix(" ms"),
            );
        });
    }
    ui.checkbox(
        &mut engine.quick_rescans,
        "Quick rescans between full sweeps",
    )
    .on_hover_text(
        "Automatic scans only re-check devices already known and those Windows has newly \
         seen. Faster and quieter, but a new device that stays silent is only found at the \
         next full sweep.",
    );
    if engine.quick_rescans {
        let (low, high) = ScanEngine::FULL_EVERY;
        field(ui, "Full sweep every", |ui| {
            ui.add(
                egui::DragValue::new(&mut engine.full_sweep_every)
                    .range(low..=high)
                    .suffix(" scans"),
            );
        });
        ui.label(widgets::small(
            "Pressing Scan, and the first scan on a network, always cover every address.",
        ));
    }
    ui.checkbox(
        &mut engine.rescan_on_network_change,
        "Scan again when this PC joins a different network",
    )
    .on_hover_text(
        "Uses the Automatic discovery choice above: nothing happens when it is Off, and \
         Passive only reads what Windows knows.",
    );
}
