//! Network: devices on the local network, and an audit of open ports on this
//! PC and on those devices.

use eframe::egui::{self, Ui};

use crate::app::App;
use crate::widgets;

/// State of this feature kept by the app: background services, results
/// and anything the page needs between frames.
#[derive(Debug, Default)]
pub(crate) struct Page {}

impl Page {
    pub(crate) fn new(_ctx: &egui::Context, _prefs: &crate::prefs::Prefs) -> Self {
        Page::default()
    }
}

impl App {
    pub(crate) fn network(&mut self, ui: &mut Ui) {
        self.header(
            ui,
            "Network",
            "Devices on your network and the ports they leave open",
            false,
        );
        ui.label(widgets::muted("Coming soon."));
    }

    /// This feature's section of Settings.
    pub(crate) fn network_settings(&mut self, ui: &mut Ui) {
        ui.label(widgets::muted("Nothing to set yet."));
    }

    /// Runs every frame, whichever page is shown: collect background
    /// results, apply changed preferences, raise alerts.
    pub(crate) fn network_tick(&mut self, _ctx: &egui::Context) {}
}
