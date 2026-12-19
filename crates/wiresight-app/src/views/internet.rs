//! Internet: connection quality over time — speed, latency, loss, DNS — and
//! what it says about the connection and the provider.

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
    pub(crate) fn internet(&mut self, ui: &mut Ui) {
        self.header(
            ui,
            "Internet",
            "How good your connection is, and when it is not",
            false,
        );
        ui.label(widgets::muted("Coming soon."));
    }

    /// This feature's section of Settings.
    pub(crate) fn internet_settings(&mut self, ui: &mut Ui) {
        ui.label(widgets::muted("Nothing to set yet."));
    }

    /// Runs every frame, whichever page is shown: collect background
    /// results, apply changed preferences, raise alerts.
    pub(crate) fn internet_tick(&mut self, _ctx: &egui::Context) {}
}
