//! Wiresight: see which programs are using the network, and whether any
//! of them deserve a closer look.
#![forbid(unsafe_code)]
// Release builds are a window with no console behind it.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod charts;
mod cli;
mod columns;
mod format;
mod icons;
mod prefs;
mod theme;
mod views;
mod widgets;

use std::process::ExitCode;

use eframe::egui;
use wiresight_core::APP_NAME;

fn run_window(screenshots: Option<std::path::PathBuf>, start_hidden: bool) -> Result<(), String> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(APP_NAME)
            .with_icon(views::shell::window_icon())
            .with_inner_size([1400.0, 860.0])
            .with_min_inner_size([1160.0, 640.0]),
        ..Default::default()
    };
    eframe::run_native(
        APP_NAME,
        options,
        Box::new(move |cc| Ok(Box::new(app::App::new(cc, screenshots, start_hidden)?))),
    )
    .map_err(|e| e.to_string())
}

const RELAUNCHED: &str = "--relaunched";

fn main() -> ExitCode {
    // Before the window starts using COM: lets host names be read from the
    // DNS cache. Without it, addresses are shown without names.
    let _ = wiresight_collect::init_com_security();
    let mut args = std::env::args().skip(1).peekable();
    // Added when Wiresight restarts itself as administrator, so it never
    // tries again if Windows still starts it without those rights.
    let relaunched = args.next_if(|a| a == RELAUNCHED).is_some();
    let first = args.peek().cloned();
    let window = matches!(first.as_deref(), None | Some(views::shell::START_HIDDEN));
    if window
        && !relaunched
        && prefs::Prefs::load().background.always_admin
        && !wiresight_collect::is_elevated()
    {
        let arguments = match first.as_deref() {
            Some(hidden) => format!("{RELAUNCHED} {hidden}"),
            None => RELAUNCHED.to_owned(),
        };
        // If the prompt is declined, carry on without administrator rights.
        if wiresight_collect::restart_elevated(&arguments).is_ok() {
            return ExitCode::SUCCESS;
        }
    }
    let result = match args.next().as_deref() {
        None => run_window(None, false),
        Some(views::shell::START_HIDDEN) => run_window(None, true),
        Some("--screenshots") => match args.next() {
            Some(folder) => run_window(Some(folder.into()), false),
            None => Err("--screenshots needs a folder to save into".to_owned()),
        },
        Some("--snapshot") => cli::text().map(|text| println!("{text}")),
        Some("--json") => cli::json().map(|text| println!("{text}")),
        Some("--firewall-off") => {
            wiresight_collect::firewall::emergency_off().map(|text| println!("{text}"))
        }
        Some(_) => Err(format!(
            "usage: wiresight [--background | --snapshot | --json | --screenshots <folder> | --firewall-off]\n\n\
             With no argument, opens the {APP_NAME} window.\n  \
             --background  start in the notification area, without a window\n  \
             --snapshot  print a summary of processes, sockets and findings\n  \
             --json      print the full snapshot as JSON\n  \
             --screenshots <folder>  save a picture of every view, then exit\n  \
             --firewall-off  remove every Wiresight firewall rule from Windows\n                  \
             (run as administrator)"
        )),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
