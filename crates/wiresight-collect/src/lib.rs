//! Gathers processes, sockets and facts about executables into snapshots.
//!
//! Everything here is safe Rust. Calls into Windows go through `wiresight-win`.
#![forbid(unsafe_code)]

pub mod alerting;
mod collector;
pub mod config;
pub mod crowdsec;
pub mod discovery;
pub mod firewall;
mod hash;
pub mod history;
mod hosts;
pub mod icons;
mod images;
pub mod intel;
pub mod monitors;
pub mod quality;
pub mod reports;
mod resources;
pub mod usage;
pub mod usage_chart;
pub mod virustotal;

pub use collector::{Handle, restart_elevated, spawn};
pub use config::{Config, HostNames, SkipSigned, VtAuto, VtScope, data_dir};
pub use hash::sha256_file;
pub use history::History;
pub use images::VtStatus;
pub use usage::{Breakdown, BreakdownRow, Pattern, ReachFilter, UsageRow};
pub use usage_chart::UsageChart;
/// Call once at start-up, before any window opens, so host names can be
/// read from the DNS cache.
pub use wiresight_win::init_com_security;
/// The tray icon, starting with Windows, idle time and the local clock.
pub use wiresight_win::{
    SignInTask, Tray, TrayEvent, TrayState, idle_seconds, is_elevated, remove_sign_in_task,
    set_sign_in_task, set_startup_command, sign_in_task, startup_command, utc_offset_minutes,
    work_area,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("could not read system information: {0}")]
    System(String),
    #[error("could not start a background thread: {0}")]
    Thread(#[from] std::io::Error),
}
