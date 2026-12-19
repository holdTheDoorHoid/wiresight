//! Remote address information: location and network owner of the other end
//! of a connection. Shown in Connections and Traffic; no tab of its own.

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
    /// This feature's section of Settings.
    pub(crate) fn remote_settings(&mut self, ui: &mut Ui) {
        ui.label(widgets::muted("Nothing to set yet."));
    }

    /// Runs every frame, whichever page is shown: collect background
    /// results, apply changed preferences, raise alerts.
    pub(crate) fn remote_tick(&mut self, _ctx: &egui::Context) {}
}
