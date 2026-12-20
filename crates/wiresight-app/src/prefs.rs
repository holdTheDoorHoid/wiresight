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

/// How the usage chart on the Traffic page is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ChartStyle {
    /// Download and upload rates as lines with a shaded area.
    #[default]
    Line,
    /// Per period: lowest to highest rate, with the middle half as a body.
    Candles,
    /// Bytes per period, download and upload side by side.
    Columns,
    /// Bytes per period, upload stacked on download.
    StackedColumns,
    /// Rate per period split into the busiest programs.
    Programs,
    /// Hour of day by day, coloured by traffic.
    Heatmap,
    /// Download above the axis, upload below.
    Mirrored,
}

impl ChartStyle {
    pub const ALL: [ChartStyle; 7] = [
        ChartStyle::Line,
        ChartStyle::Candles,
        ChartStyle::Columns,
        ChartStyle::StackedColumns,
        ChartStyle::Programs,
        ChartStyle::Heatmap,
        ChartStyle::Mirrored,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ChartStyle::Line => "Line over time",
            ChartStyle::Candles => "Candlesticks",
            ChartStyle::Columns => "Columns",
            ChartStyle::StackedColumns => "Stacked columns",
            ChartStyle::Programs => "Top programs",
            ChartStyle::Heatmap => "Hour grid",
            ChartStyle::Mirrored => "Mirrored area",
        }
    }

    /// Short name for the buttons on the chart.
    pub fn short(self) -> &'static str {
        match self {
            ChartStyle::Line => "Line",
            ChartStyle::Candles => "Candles",
            ChartStyle::Columns => "Columns",
            ChartStyle::StackedColumns => "Stacked",
            ChartStyle::Programs => "Programs",
            ChartStyle::Heatmap => "Grid",
            ChartStyle::Mirrored => "Mirrored",
        }
    }

    pub fn explain(self) -> &'static str {
        match self {
            ChartStyle::Line => "Download and upload speed over time.",
            ChartStyle::Candles => {
                "One pair of candles per period. The thin line runs from the slowest to the \
                 fastest moment, the thick body covers the middle half of the moments, and \
                 the tick marks the typical (median) speed."
            }
            ChartStyle::Columns => "How much was downloaded and uploaded in each period.",
            ChartStyle::StackedColumns => {
                "How much was moved in each period, upload stacked on download."
            }
            ChartStyle::Programs => {
                "Speed over time, split into the five busiest programs and everything else."
            }
            ChartStyle::Heatmap => {
                "Each square is one hour of one day; brighter squares moved more. Needs the \
                 7-day window."
            }
            ChartStyle::Mirrored => "Download above the line, upload below it.",
        }
    }
}

/// How the live graph on the overview is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum LiveStyle {
    #[default]
    Line,
    Mirrored,
    Columns,
}

impl LiveStyle {
    pub const ALL: [LiveStyle; 3] = [LiveStyle::Line, LiveStyle::Mirrored, LiveStyle::Columns];

    pub fn label(self) -> &'static str {
        match self {
            LiveStyle::Line => "Line",
            LiveStyle::Mirrored => "Mirrored area",
            LiveStyle::Columns => "Columns",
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
    /// How the traffic chart is drawn.
    pub chart_style: LiveStyle,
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
            chart_style: LiveStyle::Line,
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

/// A column of the program list on the Usage page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProgramCol {
    /// Allowed or blocked by the firewall, with a menu to change it.
    Access,
    Pattern,
    /// Use over the span, as a line or candles.
    Trend,
    /// Rate this moment.
    Now,
    Down,
    Up,
    Total,
    /// Connections this program opened to others.
    Out,
    /// Connections others opened to this program, and its open ports.
    In,
}

impl ProgramCol {
    pub const ALL: [ProgramCol; 9] = [
        ProgramCol::Access,
        ProgramCol::Pattern,
        ProgramCol::Trend,
        ProgramCol::Now,
        ProgramCol::Down,
        ProgramCol::Up,
        ProgramCol::Total,
        ProgramCol::Out,
        ProgramCol::In,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ProgramCol::Access => "Firewall",
            ProgramCol::Pattern => "Pattern",
            ProgramCol::Trend => "Over time",
            ProgramCol::Now => "Right now",
            ProgramCol::Down => "Downloaded",
            ProgramCol::Up => "Uploaded",
            ProgramCol::Total => "Total",
            ProgramCol::Out => "Out",
            ProgramCol::In => "In",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            ProgramCol::Access => "Allowed or blocked by the firewall; click to change",
            ProgramCol::Pattern => "Steady, on and off, short bursts, or quiet",
            ProgramCol::Trend => "Use over the period, as a line or candles",
            ProgramCol::Now => "Download and upload rate this moment",
            ProgramCol::Down => "Downloaded in the period",
            ProgramCol::Up => "Uploaded in the period",
            ProgramCol::Total => "Downloaded plus uploaded in the period",
            ProgramCol::Out => "Connections this program opened to other devices, now",
            ProgramCol::In => "Connections others opened to this program, now, and its open ports",
        }
    }
}

/// How the "Over time" column of the program list is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TrendStyle {
    #[default]
    Line,
    /// Slowest, typical and fastest moments per stretch, as small candles.
    Candles,
}

/// What the Usage page shows; set with its Customize menu.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UsagePrefs {
    /// Downloaded, Uploaded, Biggest user and Steady users.
    pub stats: bool,
    pub chart: bool,
    /// Who this PC talks to now, and network adapters.
    pub more: bool,
    pub columns: Vec<ProgramCol>,
    pub trend: TrendStyle,
}

impl Default for UsagePrefs {
    fn default() -> Self {
        UsagePrefs {
            stats: true,
            chart: true,
            more: true,
            columns: vec![
                ProgramCol::Access,
                ProgramCol::Pattern,
                ProgramCol::Trend,
                ProgramCol::Now,
                ProgramCol::Total,
                ProgramCol::Out,
                ProgramCol::In,
            ],
            trend: TrendStyle::Line,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    pub refresh_secs: f32,
    pub collector: Config,
    pub overview: OverviewPrefs,
    pub usage: UsagePrefs,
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
    /// Style the Traffic page's usage chart starts with.
    pub traffic_chart: ChartStyle,
    /// Window of the per-program chart in the detail panel.
    pub detail_window: UsageWindow,
    pub firewall: wiresight_collect::firewall::Config,
    pub discovery: wiresight_collect::discovery::Config,
    pub intel: wiresight_collect::intel::Config,
    pub quality: wiresight_collect::quality::Config,
    pub alerts: wiresight_collect::alerting::Config,
    pub appearance: Appearance,
    pub background: Background,
    pub mini: MiniViewer,
    pub data_plan: crate::views::dataplan::DataPlan,
}

/// How things look.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Appearance {
    /// Colour theme of the whole interface.
    pub theme: crate::theme::Theme,
    pub graph: crate::theme::GraphColors,
    /// Incoming and outgoing colours for [`crate::theme::GraphColors::Custom`].
    pub custom_down: [u8; 3],
    pub custom_up: [u8; 3],
    /// Rates in bits per second instead of bytes.
    pub bits: bool,
    /// Each program's own icon beside its name.
    pub program_icons: bool,
}

impl Default for Appearance {
    fn default() -> Self {
        Appearance {
            theme: crate::theme::Theme::Dark,
            graph: crate::theme::GraphColors::Wiresight,
            custom_down: [98, 132, 240],
            custom_up: [222, 115, 170],
            bits: false,
            program_icons: true,
        }
    }
}

/// Running in the background.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Background {
    /// Show an icon in the notification area.
    pub tray: bool,
    /// Closing the window keeps Wiresight running in the notification area.
    pub close_to_tray: bool,
    /// Ask Windows for administrator rights whenever Wiresight starts.
    pub always_admin: bool,
}

impl Default for Background {
    fn default() -> Self {
        Background {
            tray: true,
            close_to_tray: true,
            always_admin: false,
        }
    }
}

/// The small always-on-top traffic graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MiniViewer {
    pub open: bool,
    /// Top-left corner in screen points; `None` puts it above the taskbar.
    pub position: Option<(f32, f32)>,
    pub width: f32,
    pub height: f32,
    /// Minutes of history shown.
    pub minutes: u32,
    /// 0.3 (see-through) to 1.0 (solid).
    pub opacity: f32,
}

impl Default for MiniViewer {
    fn default() -> Self {
        MiniViewer {
            open: false,
            position: None,
            width: 280.0,
            height: 120.0,
            minutes: 2,
            opacity: 0.92,
        }
    }
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            refresh_secs: 2.0,
            collector: Config::default(),
            overview: OverviewPrefs::default(),
            usage: UsagePrefs::default(),
            process_columns: ProcCol::DEFAULT.to_vec(),
            process_sort: (ProcCol::Status, true),
            connection_columns: ConnCol::DEFAULT.to_vec(),
            connection_sort: (ConnCol::Reach, false),
            hide_loopback: true,
            listening_only: false,
            highlight_new_secs: 15,
            traffic_window: UsageWindow::Hour1,
            usage_sort: (UsageCol::Total, true),
            traffic_chart: ChartStyle::Line,
            detail_window: UsageWindow::Min15,
            firewall: Default::default(),
            discovery: Default::default(),
            intel: Default::default(),
            quality: Default::default(),
            alerts: Default::default(),
            appearance: Appearance::default(),
            background: Background::default(),
            mini: MiniViewer::default(),
            data_plan: Default::default(),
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
        self.alerts.add_new_defaults();
        self.mini.width = self.mini.width.clamp(160.0, 900.0);
        self.mini.height = self.mini.height.clamp(70.0, 600.0);
        self.mini.minutes = self.mini.minutes.clamp(1, 60);
        self.mini.opacity = self.mini.opacity.clamp(0.3, 1.0);
        self.data_plan.repair();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_without_a_theme_get_dark() {
        let old = r#"{"appearance": {"graph": "Ocean", "bits": true}}"#;
        let prefs: Prefs = serde_json::from_str(old).expect("loads");
        assert_eq!(prefs.appearance.theme, crate::theme::Theme::Dark);
        assert_eq!(prefs.appearance.graph, crate::theme::GraphColors::Ocean);
        let light = r#"{"appearance": {"theme": "Light"}}"#;
        let prefs: Prefs = serde_json::from_str(light).expect("loads");
        assert_eq!(prefs.appearance.theme, crate::theme::Theme::Light);
    }

    #[test]
    fn older_settings_load_with_chart_defaults() {
        let old = r#"{"refresh_secs": 5.0, "overview": {"rows": 8}}"#;
        let prefs: Prefs = serde_json::from_str(old).expect("loads");
        assert_eq!(prefs.traffic_chart, ChartStyle::Line);
        assert_eq!(prefs.overview.chart_style, LiveStyle::Line);
        assert_eq!(prefs.overview.rows, 8);
        let prefs = Prefs {
            traffic_chart: ChartStyle::Candles,
            overview: OverviewPrefs {
                chart_style: LiveStyle::Mirrored,
                ..OverviewPrefs::default()
            },
            ..Prefs::default()
        };
        let json = serde_json::to_string(&prefs).expect("saves");
        let back: Prefs = serde_json::from_str(&json).expect("loads");
        assert_eq!(back.traffic_chart, ChartStyle::Candles);
        assert_eq!(back.overview.chart_style, LiveStyle::Mirrored);
    }
}
