//! Firewall: block and allow programs and connections, with rules that are
//! simple to read and as detailed as needed.

use eframe::egui::{self, Ui};
use wiresight_core::{ProcessEntry, Socket};

use crate::views::processes::RowAction;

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

/// Something to block or allow, chosen from a right-click menu elsewhere.
#[derive(Debug, Clone)]
pub(crate) enum Request {}

/// Firewall entries for a process's right-click menu.
pub(crate) fn process_menu(_ui: &mut Ui, _process: &ProcessEntry, _action: &mut Option<RowAction>) {
}

/// Firewall entries for a connection's right-click menu.
pub(crate) fn connection_menu(
    _ui: &mut Ui,
    _socket: &Socket,
    _process: Option<&ProcessEntry>,
    _action: &mut Option<RowAction>,
) {
}

impl App {
    pub(crate) fn firewall(&mut self, ui: &mut Ui) {
        self.header(
            ui,
            "Firewall",
            "Block and allow programs and connections",
            false,
        );
        ui.label(widgets::muted("Coming soon."));
    }

    /// This feature's section of Settings.
    pub(crate) fn firewall_settings(&mut self, ui: &mut Ui) {
        ui.label(widgets::muted("Nothing to set yet."));
    }

    /// Runs every frame, whichever page is shown: collect background
    /// results, apply changed preferences, raise alerts.
    pub(crate) fn firewall_tick(&mut self, _ctx: &egui::Context) {}

    /// Act on a firewall request from a right-click menu.
    pub(crate) fn firewall_request(&mut self, request: Request) {
        match request {}
    }
}
