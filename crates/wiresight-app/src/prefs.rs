//! Preferences, saved as JSON in the app's data folder whenever they change.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use wiresight_collect::Config;

use crate::columns::{ConnCol, ProcCol, UsageCol};

/// Time spans offered for usage over time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UsageWindow {
    Min5,
    Min15,
    Hour1,
    Hour6,
    Day1,
    Day7,
}

impl UsageWindow {
    pub const ALL: [UsageWindow; 6] = [
        UsageWindow::Min5,
        UsageWindow::Min15,
        UsageWindow::Hour1,
        UsageWindow::Hour6,
        UsageWindow::Day1,
        UsageWindow::Day7,
    ];

    pub fn seconds(self) -> u64 {
        match self {
            UsageWindow::Min5 => 300,
            UsageWindow::Min15 => 900,
            UsageWindow::Hour1 => 3600,
            UsageWindow::Hour6 => 6 * 3600,
            UsageWindow::Day1 => 86_400,
            UsageWindow::Day7 => 7 * 86_400,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            UsageWindow::Min5 => "5 min",
            UsageWindow::Min15 => "15 min",
            UsageWindow::Hour1 => "1 hour",
            UsageWindow::Hour6 => "6 hours",
            UsageWindow::Day1 => "24 hours",
            UsageWindow::Day7 => "7 days",
        }
    }

    pub fn phrase(self) -> &'static str {
        match self {
            UsageWindow::Min5 => "the last 5 minutes",
            UsageWindow::Min15 => "the last 15 minutes",
            UsageWindow::Hour1 => "the last hour",
            UsageWindow::Hour6 => "the last 6 hours",
            UsageWindow::Day1 => "the last 24 hours",
            UsageWindow::Day7 => "the last 7 days",
        }
    }
}

/// Cards on the overview, and how they are set up.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OverviewPrefs {
    pub stats: bool,
    pub chart: bool,
    /// Minutes of history in the traffic chart.
    pub chart_minutes: u32,
    pub top_now: bool,
    pub top_over_time: bool,
    pub over_time_window: UsageWindow,
    pub attention: bool,
    pub most_connected: bool,
    pub remote_hosts: bool,
    pub open_ports: bool,
    pub adapters: bool,
    /// Rows per list card.
    pub rows: usize,
    /// Combine processes that share a program name (browser tabs and the
    /// like) in the overview lists.
    pub group_by_program: bool,
}

impl Default for OverviewPrefs {
    fn default() -> Self {
        OverviewPrefs {
            stats: true,
            chart: true,
            chart_minutes: 3,
            top_now: true,
            top_over_time: true,
            over_time_window: UsageWindow::Hour1,
            attention: true,
            most_connected: false,
            remote_hosts: true,
            open_ports: false,
            adapters: false,
            rows: 6,
            group_by_program: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    pub refresh_secs: f32,
    pub collector: Config,
    pub overview: OverviewPrefs,
    pub process_columns: Vec<ProcCol>,
    pub process_sort: (ProcCol, bool),
    pub connection_columns: Vec<ConnCol>,
    pub connection_sort: (ConnCol, bool),
    pub hide_loopback: bool,
    pub listening_only: bool,
    /// Connections younger than this many seconds are highlighted.
    pub highlight_new_secs: u64,
    pub traffic_window: UsageWindow,
    pub usage_sort: (UsageCol, bool),
    /// Window of the per-program chart in the detail panel.
    pub detail_window: UsageWindow,
    pub firewall: wiresight_collect::firewall::Config,
    pub discovery: wiresight_collect::discovery::Config,
    pub intel: wiresight_collect::intel::Config,
    pub quality: wiresight_collect::quality::Config,
    pub alerts: wiresight_collect::alerting::Config,
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            refresh_secs: 2.0,
            collector: Config::default(),
            overview: OverviewPrefs::default(),
            process_columns: ProcCol::DEFAULT.to_vec(),
            process_sort: (ProcCol::Status, true),
            connection_columns: ConnCol::DEFAULT.to_vec(),
            connection_sort: (ConnCol::Reach, false),
            hide_loopback: true,
            listening_only: false,
            highlight_new_secs: 15,
            traffic_window: UsageWindow::Hour1,
            usage_sort: (UsageCol::Total, true),
            detail_window: UsageWindow::Min15,
            firewall: Default::default(),
            discovery: Default::default(),
            intel: Default::default(),
            quality: Default::default(),
            alerts: Default::default(),
        }
    }
}

impl Prefs {
    fn file() -> Option<PathBuf> {
        wiresight_collect::data_dir().map(|d| d.join("settings.json"))
    }

    /// Saved preferences, or defaults if there are none or they cannot be
    /// read.
    pub fn load() -> Self {
        Self::file()
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|bytes| serde_json::from_slice::<Prefs>(&bytes).ok())
            .map(Prefs::repaired)
            .unwrap_or_default()
    }

    /// Fix values a hand-edited or older file could get wrong.
    fn repaired(mut self) -> Self {
        self.refresh_secs = self.refresh_secs.clamp(0.5, 60.0);
        self.overview.rows = self.overview.rows.clamp(3, 20);
        self.overview.chart_minutes = self.overview.chart_minutes.clamp(1, 60);
        self.process_columns.dedup();
        self.connection_columns.dedup();
        if !self.process_columns.contains(&ProcCol::Name) {
            self.process_columns.insert(0, ProcCol::Name);
        }
        if !self.connection_columns.contains(&ConnCol::Program) {
            self.connection_columns.insert(0, ConnCol::Program);
        }
        // DNS servers added to the built-in benchmark list since these
        // settings were saved.
        self.quality.dns.migrate();
        self
    }

    pub fn save(&self) -> Result<(), String> {
        let file = Self::file().ok_or("no data folder")?;
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let temp = file.with_extension("tmp");
        std::fs::write(&temp, json).map_err(|e| e.to_string())?;
        std::fs::rename(&temp, &file).map_err(|e| e.to_string())
    }
}
