//! Alerts: what fired and when, the warning signs on running programs, and
//! (in Settings) the rules that decide what to watch and how to respond.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, CornerRadius, Layout, RichText, Stroke, Ui};
use wiresight_collect::alerting::{
    self, AlertEvent, AlertRule, Direction, Engine, EventLevel, EventLog, External, ExternalKind,
    Notifier, Trigger,
};
use wiresight_collect::monitors::{
    self, Monitors, away::AwaySummary, away::AwayTracker, away::DataMeter, devices::DeviceWatch,
    tamper::SettingsWatch,
};
use wiresight_core::{Finding, RuleId, Severity, Snapshot};

use crate::app::App;
use crate::format;
use crate::theme;
use crate::views::settings::{field, section, sub};
use crate::widgets;

/// Largest the alert log file grows before it is rotated.
const LOG_LIMIT: u64 = 5 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Tab {
    #[default]
    Activity,
    Signs,
    /// Weekly and monthly reports.
    Reports,
}

/// Alert state kept by the app.
#[derive(Debug)]
pub(crate) struct AlertState {
    pub engine: Engine,
    pub tab: Tab,
    /// Only show alerts at or above this severity in the activity list.
    pub min_severity: Severity,
    /// Rule being edited in Settings.
    pub editing: Option<u64>,
    notifier: Option<Notifier>,
    notifier_failed: bool,
    pending: Vec<External>,
    pub popups: crate::views::popups::PopupState,
    pub(crate) monitor: MonitorState,
}

/// The security monitors and the checks the app runs itself.
#[derive(Debug, Default)]
pub(crate) struct MonitorState {
    service: Option<Monitors>,
    start_error: Option<String>,
    /// Settings last handed to the service.
    applied: Option<alerting::Monitors>,
    /// Snapshot last handed to the service.
    sent: Option<Arc<Snapshot>>,
    findings_revision: u64,
    settings_file: SettingsWatch,
    settings_checked: Option<Instant>,
    away: AwayTracker,
    idle_checked: Option<Instant>,
    meter: DataMeter,
    /// `taken_at` of the snapshot last added to the meter.
    metered: u64,
    pub(crate) devices: DeviceWatch,
    pub(crate) devices_checked: Option<Instant>,
    event_log: Option<EventLog>,
    event_log_error: Option<String>,
    status: Option<(Instant, monitors::Status)>,
}

/// Warning signs from the domain heuristics, by lower-case program path.
/// Kept here so every list of warning signs ([`groups`]) shows them.
static NAME_FINDINGS: Mutex<Option<Arc<HashMap<String, Finding>>>> = Mutex::new(None);

fn name_findings() -> Option<Arc<HashMap<String, Finding>>> {
    NAME_FINDINGS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// How often the settings file is compared with what the app wrote.
const SETTINGS_CHECK: Duration = Duration::from_secs(3);

/// Snooze lengths offered on the Alerts page and in the tray menu.
pub(crate) const SNOOZE_CHOICES: [(&str, Duration); 3] = [
    ("1 hour", Duration::from_secs(3600)),
    ("8 hours", Duration::from_secs(8 * 3600)),
    ("24 hours", Duration::from_secs(24 * 3600)),
];

impl AlertState {
    pub fn new() -> Self {
        let file = wiresight_collect::data_dir().map(|d| d.join("alerts.json"));
        AlertState {
            engine: Engine::load(file),
            tab: Tab::default(),
            min_severity: Severity::Notice,
            editing: None,
            notifier: None,
            notifier_failed: false,
            pending: Vec::new(),
            popups: Default::default(),
            monitor: MonitorState::default(),
        }
    }
}

const ALL_RULE_IDS: [RuleId; 10] = [
    RuleId::InvalidSignature,
    RuleId::SystemNameOutsideWindows,
    RuleId::VirusTotalDetections,
    RuleId::UnsignedWithNetwork,
    RuleId::RunsFromRiskyFolder,
    RuleId::ScriptHostOnInternet,
    RuleId::ListensOnAllInterfaces,
    RuleId::InboundRemoteDesktop,
    RuleId::ImageMissing,
    RuleId::RandomLookingNames,
];

fn rule_id_label(id: RuleId) -> &'static str {
    match id {
        RuleId::InvalidSignature => "Signature does not verify",
        RuleId::SystemNameOutsideWindows => "Windows program name outside Windows",
        RuleId::VirusTotalDetections => "Flagged by VirusTotal engines",
        RuleId::UnsignedWithNetwork => "Unsigned program using the network",
        RuleId::RunsFromRiskyFolder => "Runs from a temp or downloads folder",
        RuleId::ScriptHostOnInternet => "Script or system tool on the internet",
        RuleId::ListensOnAllInterfaces => "Accepts connections from the network",
        RuleId::InboundRemoteDesktop => "Remote Desktop connection from outside",
        RuleId::ImageMissing => "Program file is missing",
        RuleId::RandomLookingNames => "Random-looking host names",
    }
}

/// Findings for one program, which may be running as several processes.
#[derive(Debug)]
pub struct Group {
    pub name: String,
    pub exe: Option<PathBuf>,
    pub publisher: String,
    pub pids: Vec<u32>,
    pub findings: Vec<Finding>,
    pub worst: Severity,
}

/// Flagged programs, worst first. Processes that share an executable are
/// combined so one program appears once however many copies are running.
/// Muted warning signs and trusted programs are left out.
pub fn groups(snapshot: &Snapshot, config: &alerting::Config) -> Vec<Group> {
    let mut out: Vec<Group> = Vec::new();
    let extra = name_findings();
    for process in &snapshot.processes {
        if config.trusts(&process.info.name, process.info.exe.as_deref()) {
            continue;
        }
        let added = extra
            .as_ref()
            .zip(process.info.exe.as_ref())
            .and_then(|(map, exe)| {
                map.get(&monitors::names::program_key(exe))
                    .filter(|f| !process.findings.iter().any(|p| p.rule == f.rule))
            });
        let findings: Vec<&Finding> = process
            .findings
            .iter()
            .chain(added)
            .filter(|f| !config.muted_findings.contains(&f.rule))
            .collect();
        let Some(worst) = findings.iter().map(|f| f.severity).max() else {
            continue;
        };
        match out
            .iter_mut()
            .find(|g| g.name == process.info.name && g.exe == process.info.exe)
        {
            Some(group) => {
                group.pids.push(process.info.pid);
                // Different copies can trip different rules; show the union.
                for finding in findings {
                    match group.findings.iter_mut().find(|f| f.rule == finding.rule) {
                        Some(existing) if finding.severity > existing.severity => {
                            *existing = finding.clone();
                        }
                        Some(_) => {}
                        None => group.findings.push(finding.clone()),
                    }
                }
                group.worst = group.worst.max(worst);
            }
            None => out.push(Group {
                name: process.info.name.clone(),
                exe: process.info.exe.clone(),
                publisher: process.image.signature.short_label().to_owned(),
                pids: vec![process.info.pid],
                findings: findings.into_iter().cloned().collect(),
                worst,
            }),
        }
    }
    for group in &mut out {
        group
            .findings
            .sort_by_key(|f| std::cmp::Reverse(f.severity));
    }
    out.sort_by(|a, b| {
        b.worst
            .cmp(&a.worst)
            .then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    out
}

/// The program an alert is about, when it is about one (not a device, a
/// host or the internet connection).
pub(crate) fn event_program(event: &AlertEvent) -> Option<widgets::Program<'_>> {
    // Some program alerts are titled with the address it talked to.
    let named = event.pid.is_some() && event.subject.parse::<std::net::IpAddr>().is_err();
    (event.exe.is_some() || named)
        .then(|| widgets::Program::new(event.exe.as_deref(), &event.subject))
}

fn append_log(event: &AlertEvent) {
    let Some(dir) = wiresight_collect::data_dir() else {
        return;
    };
    let file = dir.join("alerts.log");
    if std::fs::metadata(&file).is_ok_and(|m| m.len() > LOG_LIMIT) {
        let _ = std::fs::rename(&file, dir.join("alerts.old.log"));
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&file)
    {
        let _ = writeln!(f, "{}", alerting::log_line(event));
    }
}

fn severity_combo(ui: &mut Ui, id: impl std::hash::Hash + std::fmt::Debug, value: &mut Severity) {
    egui::ComboBox::from_id_salt(id)
        .selected_text(value.label())
        .show_ui(ui, |ui| {
            for s in [Severity::Notice, Severity::Warning, Severity::Alert] {
                ui.selectable_value(value, s, s.label());
            }
        });
}

fn direction_combo(ui: &mut Ui, id: impl std::hash::Hash + std::fmt::Debug, value: &mut Direction) {
    egui::ComboBox::from_id_salt(id)
        .selected_text(match value {
            Direction::Download => "Download",
            Direction::Upload => "Upload",
            Direction::Either => "Both together",
        })
        .show_ui(ui, |ui| {
            ui.selectable_value(value, Direction::Download, "Download");
            ui.selectable_value(value, Direction::Upload, "Upload");
            ui.selectable_value(value, Direction::Either, "Both together");
        });
}

/// Edit a list of patterns, one per line.
fn pattern_list(ui: &mut Ui, list: &mut Vec<String>, hint: &str) {
    let mut text = list.join("\n");
    let edit = egui::TextEdit::multiline(&mut text)
        .desired_rows(2)
        .desired_width(320.0)
        .hint_text(hint);
    if ui.add(edit).changed() {
        *list = text.split('\n').map(str::to_owned).collect();
        if list.iter().all(|s| s.trim().is_empty()) {
            list.clear();
        }
    }
}

fn trigger_fields(ui: &mut Ui, id: u64, trigger: &mut Trigger) {
    match trigger {
        Trigger::Finding { min_severity } => {
            field(ui, "Lowest rating", |ui| {
                severity_combo(ui, (id, "min"), min_severity);
            });
        }
        Trigger::ProgramRate {
            direction,
            kib_per_sec,
            for_secs,
        }
        | Trigger::TotalRate {
            direction,
            kib_per_sec,
            for_secs,
        } => {
            field(ui, "Direction", |ui| {
                direction_combo(ui, (id, "dir"), direction)
            });
            field(ui, "Faster than", |ui| {
                ui.add(
                    egui::DragValue::new(kib_per_sec)
                        .range(1..=10_000_000)
                        .speed(16)
                        .suffix(" KB/s"),
                );
            });
            field(ui, "For at least", |ui| {
                ui.add(
                    egui::DragValue::new(for_secs)
                        .range(0..=86_400)
                        .speed(5)
                        .suffix(" s"),
                );
            });
        }
        Trigger::ProgramVolume {
            direction,
            mib,
            within_mins,
        } => {
            field(ui, "Direction", |ui| {
                direction_combo(ui, (id, "dir"), direction)
            });
            field(ui, "More than", |ui| {
                ui.add(
                    egui::DragValue::new(mib)
                        .range(1..=1_000_000)
                        .speed(5)
                        .suffix(" MB"),
                );
            });
            field(ui, "Within", |ui| {
                ui.add(
                    egui::DragValue::new(within_mins)
                        .range(1..=1440)
                        .suffix(" min"),
                );
            });
        }
        Trigger::ManyConnections { count } | Trigger::ManyRemoteHosts { count } => {
            field(ui, "More than", |ui| {
                ui.add(egui::DragValue::new(count).range(1..=100_000));
            });
        }
        Trigger::NewProgramOnNetwork | Trigger::NewListeningPort | Trigger::External { .. } => {}
    }
}

impl App {
    /// Report an event from another part of the app to the alert rules.
    pub(crate) fn raise_alert(&mut self, event: External) {
        self.alert_state.pending.push(event);
    }

    /// Run the alert rules on a new snapshot and on reported events, and
    /// carry out the responses. Called every frame.
    pub(crate) fn run_alerts(&mut self, ctx: &egui::Context, new_snapshot: bool) {
        // Right after the settings were saved, before anything else in this
        // frame can change them.
        self.check_settings_file();
        // The screenshot tour runs on sample data; keep it quiet.
        if self.touring() {
            return;
        }
        self.take_name_findings();
        if new_snapshot && !self.prefs.alerts.watched_countries.is_empty() {
            self.watch_countries();
        }
        let now = Self::wall_clock();
        let config = &self.prefs.alerts;
        let state = &mut self.alert_state;
        let mut fired = Vec::new();
        if new_snapshot {
            fired = state.engine.evaluate(&self.snapshot, config, now);
        }
        for event in std::mem::take(&mut state.pending) {
            fired.extend(state.engine.external(&event, config, now));
        }
        if new_snapshot {
            state.engine.save();
        }
        if fired.is_empty() {
            return;
        }
        state.engine.save();
        let (_, hour, _) = alerting::local_time();
        let quiet = config.is_quiet(hour) || config.is_snoozed(now);
        let event_log_all = config.event_log_all;
        let desktop_allowed = config.desktop_notifications;
        let mut toast = None;
        let mut sound = false;
        let mut flash = false;
        let mut block = Vec::new();
        let mut pop = Vec::new();
        let popups = config.popups.clone();
        for event in &fired {
            let r = &event.responses;
            if r.log_file {
                append_log(event);
            }
            if r.event_log || event_log_all {
                Self::write_event_log(&mut state.monitor, event);
            }
            if r.block_program
                && let Some(exe) = &event.exe
            {
                block.push((exe.clone(), event.rule_name.clone()));
            }
            if quiet {
                continue;
            }
            if r.in_app {
                toast = Some(format!("{}: {}", event.rule_name, event.message));
            }
            if r.desktop
                && desktop_allowed
                && event.severity >= popups.min_severity
                && popups.style.own()
            {
                pop.push(event.clone());
            }
            if r.desktop
                && desktop_allowed
                && popups.style.windows()
                && event.severity >= popups.min_severity
            {
                let title = format!("{} · {}", event.rule_name, event.subject);
                let warning = event.severity >= Severity::Warning;
                // The program's own icon in place of the warning symbol.
                let image =
                    event_program(event).and_then(|p| crate::icons::notification_icon(ctx, p));
                // The tray icon shows the notification when there is one, so
                // only one Wiresight icon is ever in the notification area.
                if let Some(tray) = self.shell.tray() {
                    tray.notify(&title, &event.message, warning, image);
                } else {
                    if state.notifier.is_none() && !state.notifier_failed {
                        state.notifier = Notifier::new();
                        state.notifier_failed = state.notifier.is_none();
                    }
                    if let Some(n) = &state.notifier {
                        n.show(&title, &event.message, warning, image);
                    }
                }
            }
            sound |= r.sound;
            flash |= r.flash;
        }
        if let Some(text) = toast {
            self.notify(text);
        }
        for event in &pop {
            self.popup(event);
        }
        if sound {
            alerting::warning_sound();
        }
        if flash {
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                egui::UserAttentionType::Informational,
            ));
        }
        for (exe, rule_name) in block {
            self.block_from_alert(&exe, &rule_name);
        }
        ctx.request_repaint();
    }

    /// Hold back pop-ups, notifications, sounds and flashing for
    /// `duration`. Alerts are still listed. For the tray menu and the
    /// Alerts page; [`SNOOZE_CHOICES`] lists the usual lengths.
    pub(crate) fn snooze(&mut self, duration: Duration) {
        let until = Self::wall_clock().saturating_add(duration.as_secs());
        self.prefs.alerts.snoozed_until = Some(until);
        self.alert_state.popups.clear();
        self.notify(format!(
            "Pop-ups and sounds snoozed for {}",
            format::age(duration.as_secs())
        ));
    }

    /// When a snooze ends (Unix seconds), while one is running.
    pub(crate) fn snoozed_until(&self) -> Option<u64> {
        self.prefs
            .alerts
            .snoozed_until
            .filter(|&until| until > Self::wall_clock())
    }

    /// End a snooze now.
    pub(crate) fn resume_alerts(&mut self) {
        self.prefs.alerts.snoozed_until = None;
    }

    /// "Snooze" with its choices, or the time left and "Resume now". In a
    /// right-to-left row when `rtl`.
    fn snooze_control(&mut self, ui: &mut Ui, rtl: bool) {
        let now = Self::wall_clock();
        match self.snoozed_until() {
            Some(until) => {
                ui.ctx().request_repaint_after(Duration::from_secs(30));
                let label = |ui: &mut Ui| {
                    ui.label(
                        RichText::new(format!(
                            "Snoozed, {} left",
                            format::age(until.saturating_sub(now).max(60))
                        ))
                        .color(theme::warning()),
                    )
                    .on_hover_text(
                        "Pop-ups, notifications, sounds and flashing are held back. Alerts are \
                         still listed.",
                    );
                };
                if !rtl {
                    label(ui);
                }
                if ui.button("Resume now").clicked() {
                    self.resume_alerts();
                }
                if rtl {
                    label(ui);
                }
            }
            None => {
                let mut chosen = None;
                ui.menu_button("Snooze", |ui| {
                    for (label, duration) in SNOOZE_CHOICES {
                        if ui.button(label).clicked() {
                            chosen = Some(duration);
                            ui.close();
                        }
                    }
                })
                .response
                .on_hover_text(
                    "Hold back pop-ups, notifications and sounds for a while. Alerts are still \
                     listed.",
                );
                if let Some(duration) = chosen {
                    self.snooze(duration);
                }
            }
        }
    }

    /// Compare the settings file with what the app last wrote. Runs right
    /// after the app saves its settings, so a difference is someone else's.
    fn check_settings_file(&mut self) {
        let monitor = &mut self.alert_state.monitor;
        if !self.prefs.alerts.monitors.settings_file {
            monitor.settings_file = SettingsWatch::default();
            return;
        }
        if self.prefs_error.is_some()
            || monitor
                .settings_checked
                .is_some_and(|t| t.elapsed() < SETTINGS_CHECK)
        {
            return;
        }
        monitor.settings_checked = Some(Instant::now());
        let Some(file) = wiresight_collect::data_dir().map(|d| d.join("settings.json")) else {
            return;
        };
        let bytes = std::fs::read(&file).ok();
        let hash = bytes.as_deref().map(monitors::tamper::hash);
        let prefs = &self.prefs;
        let event = monitor
            .settings_file
            .check(hash.clone(), &file.display().to_string(), || {
                let written = serde_json::to_vec_pretty(prefs)
                    .ok()
                    .map(|json| monitors::tamper::hash(&json));
                written == hash
                    || bytes
                        .as_deref()
                        .and_then(|b| serde_json::from_slice::<crate::prefs::Prefs>(b).ok())
                        .is_some_and(|saved| saved == *prefs)
            });
        if let Some(event) = event {
            self.raise_alert(event);
        }
    }

    /// Pick up new warning signs from the domain heuristics.
    fn take_name_findings(&mut self) {
        let monitor = &mut self.alert_state.monitor;
        let Some(service) = &monitor.service else {
            return;
        };
        let (revision, findings) = service.findings();
        if revision == monitor.findings_revision {
            return;
        }
        monitor.findings_revision = revision;
        *NAME_FINDINGS.lock().unwrap_or_else(|e| e.into_inner()) =
            (!findings.is_empty()).then(|| findings.clone());
        self.alert_state.engine.set_extra_findings(findings);
    }

    /// Write one alert to the Windows event log.
    fn write_event_log(monitor: &mut MonitorState, event: &AlertEvent) {
        if monitor.event_log.is_none() && monitor.event_log_error.is_none() {
            match EventLog::open() {
                Ok(log) => monitor.event_log = Some(log),
                Err(e) => monitor.event_log_error = Some(e.to_string()),
            }
        }
        let Some(log) = &monitor.event_log else {
            return;
        };
        let (level, id) = match event.severity {
            Severity::Notice => (EventLevel::Information, 1),
            Severity::Warning => (EventLevel::Warning, 2),
            Severity::Alert => (EventLevel::Error, 3),
        };
        let text = format!(
            "Wiresight alert: {}\r\nSubject: {}\r\n{}",
            event.rule_name, event.subject, event.message
        );
        if let Err(e) = log.write(level, id, &text) {
            monitor.event_log_error = Some(e.to_string());
        }
    }

    /// Runs every frame: start and feed the security monitors, collect
    /// what they found, and notice the user coming back.
    pub(crate) fn monitors_tick(&mut self, ctx: &egui::Context) {
        // The screenshot tour runs on sample data; keep it quiet.
        if self.touring() {
            return;
        }
        let settings = self.prefs.alerts.monitors.clone();
        let snapshot = self.snapshot.clone();
        let monitor = &mut self.alert_state.monitor;
        if monitor.service.is_none() && monitor.start_error.is_none() {
            let repaint = ctx.clone();
            match Monitors::spawn(settings.clone(), wiresight_collect::data_dir(), move || {
                repaint.request_repaint();
            }) {
                Ok(service) => {
                    monitor.service = Some(service);
                    monitor.applied = Some(settings.clone());
                }
                Err(e) => monitor.start_error = Some(e.to_string()),
            }
        }
        let mut events = Vec::new();
        if let Some(service) = &monitor.service {
            if monitor.applied.as_ref() != Some(&settings) {
                service.set_settings(settings.clone());
                monitor.applied = Some(settings);
            }
            if !monitor
                .sent
                .as_ref()
                .is_some_and(|s| Arc::ptr_eq(s, &snapshot))
            {
                service.snapshot(snapshot.clone());
                monitor.sent = Some(snapshot.clone());
            }
            events = service.take_events();
        }
        if snapshot.taken_at != monitor.metered {
            monitor.metered = snapshot.taken_at;
            monitor.meter.add(
                snapshot.taken_at,
                snapshot.net.received_per_sec + snapshot.net.sent_per_sec,
            );
        }
        // A snooze that has run out is cleared, so Settings says so.
        if self
            .prefs
            .alerts
            .snoozed_until
            .is_some_and(|until| until <= Self::wall_clock())
        {
            self.prefs.alerts.snoozed_until = None;
        }
        for event in events {
            self.raise_alert(event);
        }
        self.away_tick();
    }

    /// Notice the user coming back after being away, and sum up what
    /// happened meanwhile.
    fn away_tick(&mut self) {
        let minutes = self.prefs.alerts.monitors.away_minutes;
        let monitor = &mut self.alert_state.monitor;
        if minutes == 0 {
            monitor.away = AwayTracker::default();
            return;
        }
        if monitor
            .idle_checked
            .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
        {
            return;
        }
        monitor.idle_checked = Some(Instant::now());
        let Some((from, to)) = monitor.away.update(
            Self::wall_clock(),
            alerting::idle_seconds(),
            alerting::session_locked(),
            u64::from(minutes) * 60,
        ) else {
            return;
        };
        let mut summary = AwaySummary::from_history(
            from,
            to,
            self.alert_state.engine.history(),
            &self.prefs.alerts,
        );
        summary.bytes = self.alert_state.monitor.meter.between(from, to);
        summary.blocked = self.blocked_between(from, to);
        if summary.is_quiet() && !self.prefs.alerts.monitors.away_always {
            return;
        }
        self.raise_alert(External {
            kind: ExternalKind::WhileAway,
            subject: "While you were away".to_owned(),
            message: summary.message(),
            pid: None,
            exe: None,
        });
    }

    /// Blocked connection attempts between two times, as far as the alert
    /// history knows them (only when a rule lists firewall blocks).
    fn blocked_between(&self, from: u64, to: u64) -> Option<u64> {
        // The firewall's own block log is the better count when it has one.
        if let Some(n) = self.firewall_page.blocked_between(from, to) {
            return Some(n);
        }
        let rules: Vec<u64> = self
            .prefs
            .alerts
            .rules
            .iter()
            .filter(|r| {
                r.enabled
                    && r.trigger
                        == (Trigger::External {
                            kind: ExternalKind::FirewallBlocked,
                        })
            })
            .map(|r| r.id)
            .collect();
        if rules.is_empty() {
            return None;
        }
        let count = self
            .alert_state
            .engine
            .history()
            .iter()
            .filter(|e| rules.contains(&e.rule_id) && e.at >= from && e.at <= to)
            .count();
        Some(count as u64)
    }

    /// The monitor status, read at most once a second.
    fn monitor_status(&mut self) -> Option<monitors::Status> {
        let monitor = &mut self.alert_state.monitor;
        let service = monitor.service.as_ref()?;
        if monitor
            .status
            .as_ref()
            .is_none_or(|(at, _)| at.elapsed() >= Duration::from_secs(1))
        {
            monitor.status = Some((Instant::now(), service.status()));
        }
        monitor.status.as_ref().map(|(_, s)| s.clone())
    }

    /// Settings › Alerts: the security monitors, the away summary and the
    /// event log.
    fn monitor_settings(&mut self, ui: &mut Ui) {
        section(
            ui,
            "Security monitors",
            "These watch settings and files that malware likes to change and raise the alert \
             rules above. They only read: none of them changes anything, sends anything or \
             needs administrator rights.",
        );
        let status = self.monitor_status();
        if let Some(e) = &self.alert_state.monitor.start_error {
            ui.label(
                widgets::small(format!("The monitors could not start: {e}")).color(theme::alert()),
            );
        }
        let note = |ui: &mut Ui, text: String| {
            ui.horizontal(|ui| {
                ui.add_space(26.0);
                ui.add(egui::Label::new(widgets::small(text)).wrap());
            });
        };
        let m = &mut self.prefs.alerts.monitors;
        ui.checkbox(
            &mut m.proxy,
            "Proxy settings, for you and for Windows services",
        );
        if m.proxy
            && let Some(s) = &status
        {
            match (&s.proxy, &s.proxy_error) {
                (_, Some(e)) => note(ui, format!("Could not read them: {e}")),
                (Some(p), None) => note(ui, format!("{p}.")),
                _ => {}
            }
        }
        ui.checkbox(&mut m.dns, "DNS servers of each network adapter");
        if m.dns
            && let Some(s) = &status
            && !s.dns.is_empty()
        {
            let list: Vec<String> = s
                .dns
                .iter()
                .map(|(adapter, servers)| {
                    let servers: Vec<String> = servers.iter().map(ToString::to_string).collect();
                    format!("{adapter}: {}", servers.join(", "))
                })
                .collect();
            note(ui, list.join("; "));
        }
        ui.checkbox(
            &mut m.programs,
            "Program files: updates, and files that lose or change their signature",
        );
        if m.programs
            && let Some(s) = &status
        {
            note(
                ui,
                if s.programs_waiting > 0 {
                    format!(
                        "{} program files known; {} more being checked.",
                        s.programs_known, s.programs_waiting
                    )
                } else {
                    format!("{} program files known.", s.programs_known)
                },
            );
        }
        ui.checkbox(
            &mut m.system_files,
            "The hosts file and the other network files in drivers\\etc",
        );
        if m.system_files
            && let Some(s) = &status
        {
            if let Some(e) = &s.system_files_error {
                note(ui, format!("Could not read one of them: {e}"));
            } else if !s.system_files.is_empty() {
                let present: Vec<&str> = s
                    .system_files
                    .iter()
                    .filter(|(_, exists)| *exists)
                    .map(|(name, _)| name.as_str())
                    .collect();
                note(ui, format!("Watching {}.", present.join(", ")));
            }
        }
        ui.checkbox(&mut m.wifi, "WiFi networks that imitate yours (evil twins)");
        if m.wifi
            && let Some(s) = &status
        {
            note(ui, s.wifi.text());
        }
        ui.checkbox(
            &mut m.remote_desktop,
            "Remote Desktop connections to this PC",
        );
        if m.remote_desktop
            && let Some(s) = &status
            && s.rdp_port > 0
        {
            note(
                ui,
                format!(
                    "Remote Desktop port {}; {} open session{}.",
                    s.rdp_port,
                    s.rdp_sessions,
                    plural(s.rdp_sessions)
                ),
            );
        }
        ui.checkbox(
            &mut m.settings_file,
            "Wiresight's settings file changed by another program",
        );
        ui.checkbox(
            &mut m.domain_names,
            "Programs looking up many random-looking names (a warning sign)",
        )
        .on_hover_text(
            "Uses the host names Wiresight already knows from this PC's DNS cache. Names \
             under content delivery networks are left out.",
        );

        sub(ui, "While you were away");
        ui.label(widgets::small(
            "When you come back to the PC, one pop-up sums up the alerts, new programs, data \
             used and blocked attempts since you left.",
        ));
        let m = &mut self.prefs.alerts.monitors;
        field(ui, "Away after no input for", |ui| {
            ui.add(
                egui::DragValue::new(&mut m.away_minutes)
                    .range(0..=720)
                    .suffix(" min"),
            );
            ui.label(widgets::small(if m.away_minutes == 0 {
                "off"
            } else {
                "or while the PC is locked"
            }));
        });
        if m.away_minutes > 0 {
            ui.checkbox(
                &mut m.away_always,
                "Show the summary even when nothing happened",
            );
        }

        sub(ui, "Windows event log");
        ui.checkbox(
            &mut self.prefs.alerts.event_log_all,
            "Write every alert to the Windows event log",
        );
        ui.add(
            egui::Label::new(widgets::small(
                "Alerts go to the Application log under the source \u{201c}Wiresight\u{201d}. \
                 Each rule can also do this on its own. Event Viewer shows a note that the \
                 event's description cannot be found before the text, because Wiresight does \
                 not register itself in the registry.",
            ))
            .wrap(),
        );
        if let Some(e) = &self.alert_state.monitor.event_log_error {
            ui.label(
                widgets::small(format!("The event log could not be written: {e}"))
                    .color(theme::warning()),
            );
        }
    }

    /// Raise an alert for connections to countries on the watch list.
    fn watch_countries(&mut self) {
        let snapshot = self.snapshot.clone();
        for host in &snapshot.remote_hosts {
            if host.scope != wiresight_core::AddrScope::Public || host.connections == 0 {
                continue;
            }
            let Some(country) = self.address_country(host.ip) else {
                continue;
            };
            if !self.prefs.alerts.watches_country(&country) {
                continue;
            }
            let programs = if host.programs.is_empty() {
                "A program".to_owned()
            } else {
                host.programs.join(", ")
            };
            let place = host.host.as_deref().unwrap_or_default();
            let pid = snapshot
                .sockets
                .iter()
                .find(|s| s.remote.is_some_and(|r| r.ip() == host.ip))
                .map(|s| s.pid);
            let exe = pid
                .and_then(|pid| snapshot.process(pid))
                .and_then(|p| p.info.exe.clone());
            self.raise_alert(External {
                kind: alerting::ExternalKind::WatchedCountry,
                subject: host.ip.to_string(),
                message: format!(
                    "{programs} connected to {}{} in {country}, a country on your watch list.",
                    host.ip,
                    if place.is_empty() {
                        String::new()
                    } else {
                        format!(" ({place})")
                    }
                ),
                pid,
                exe,
            });
        }
    }

    /// The "block the program" response: a firewall rule, unless the
    /// program is already blocked. Programs that ship with Windows are
    /// still confirmed first when the firewall settings ask for that.
    pub(crate) fn block_from_alert(&mut self, exe: &Path, rule_name: &str) {
        use wiresight_collect::firewall::{Action, Rule};
        let already = self.firewall_page.file.rules.iter().any(|r| {
            r.action == Action::Block
                && r.enabled
                && r.remote.is_none()
                && r.program.as_deref().is_some_and(|p| p == exe)
        });
        if already {
            return;
        }
        self.firewall_request(crate::views::firewall::Request::Add(Rule {
            action: Action::Block,
            program: Some(exe.to_path_buf()),
            note: format!("Added by the alert rule \u{201c}{rule_name}\u{201d}"),
            created: Self::wall_clock(),
            ..Rule::default()
        }));
    }

    pub(crate) fn alerts(&mut self, ui: &mut Ui) {
        let snapshot = self.snapshot.clone();
        let flagged = groups(&snapshot, &self.prefs.alerts);
        let unread = self.alert_state.engine.unacknowledged();
        let subtitle = match (unread, flagged.len()) {
            (0, 0) => "Nothing needs attention".to_owned(),
            (0, n) => format!("{n} program{} with warning signs", plural(n)),
            (u, 0) => format!("{u} new alert{}", plural(u)),
            (u, n) => format!(
                "{u} new alert{}, {n} program{} with warning signs",
                plural(u),
                plural(n)
            ),
        };
        let subtitle = if self.alert_state.tab == Tab::Reports {
            "A week or a month at a glance, from what is kept on this PC".to_owned()
        } else {
            subtitle
        };
        self.header(ui, "Alerts & Reports", &subtitle, false);

        ui.horizontal(|ui| {
            let tab = &mut self.alert_state.tab;
            ui.selectable_value(tab, Tab::Activity, format!("Activity ({unread} new)"));
            ui.selectable_value(
                tab,
                Tab::Signs,
                format!("Warning signs ({})", flagged.len()),
            );
            ui.selectable_value(tab, Tab::Reports, "Reports");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Alert rules…").clicked() {
                    self.settings_section = crate::views::settings::Section::Alerts;
                    self.view = crate::app::View::Settings;
                }
                self.snooze_control(ui, true);
            });
        });
        ui.add_space(8.0);

        match self.alert_state.tab {
            Tab::Activity => self.alert_activity(ui),
            Tab::Signs => self.warning_signs(ui, &flagged),
            Tab::Reports => self.reports(ui),
        }
    }

    fn alert_activity(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.label(widgets::muted("Show"));
            egui::ComboBox::from_id_salt("alert-filter")
                .selected_text(match self.alert_state.min_severity {
                    Severity::Notice => "Everything",
                    Severity::Warning => "Warnings and alerts",
                    Severity::Alert => "Alerts only",
                })
                .show_ui(ui, |ui| {
                    let v = &mut self.alert_state.min_severity;
                    ui.selectable_value(v, Severity::Notice, "Everything");
                    ui.selectable_value(v, Severity::Warning, "Warnings and alerts");
                    ui.selectable_value(v, Severity::Alert, "Alerts only");
                });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Clear list").clicked() {
                    self.alert_state.engine.clear_history();
                    self.alert_state.engine.save();
                }
                if ui.button("Mark all as read").clicked() {
                    self.alert_state.engine.acknowledge_all();
                    self.alert_state.engine.save();
                }
            });
        });
        ui.add_space(6.0);

        let now = Self::wall_clock();
        let min = self.alert_state.min_severity;
        let events: Vec<AlertEvent> = self
            .alert_state
            .engine
            .history()
            .iter()
            .rev()
            .filter(|e| e.severity >= min)
            .take(500)
            .cloned()
            .collect();
        let mut acknowledge = None;
        let mut show = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width(ui.available_width() - 12.0);
                if events.is_empty() {
                    widgets::card(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            widgets::dot(ui, theme::ok());
                            ui.label("No alerts yet.");
                        });
                        ui.label(widgets::small(
                            "Alerts appear here when one of your alert rules matches: a \
                             program going online for the first time, a new open port, heavy \
                             uploads, a new device on the network, an internet outage and \
                             more. Choose what to watch in Alert rules.",
                        ));
                    });
                }
                for event in &events {
                    let color = theme::severity_color(event.severity);
                    widgets::card_frame().show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.allocate_ui(egui::vec2(72.0, 22.0), |ui| {
                                widgets::badge(ui, event.severity.label(), color);
                            });
                            if let Some(program) = event_program(event) {
                                widgets::program_icon(ui, program);
                            }
                            let title = widgets::strong(event.subject.as_str());
                            ui.label(if event.acknowledged {
                                title
                            } else {
                                title.color(theme::text())
                            });
                            ui.label(widgets::muted(event.rule_name.as_str()));
                            if !event.acknowledged {
                                widgets::dot(ui, theme::accent());
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(widgets::small(format!(
                                    "{} ago",
                                    format::age(now.saturating_sub(event.at))
                                )));
                                if !event.acknowledged && ui.small_button("Mark read").clicked() {
                                    acknowledge = Some(event.seq);
                                }
                                if let Some(pid) = event.pid
                                    && ui.small_button("Show process").clicked()
                                {
                                    show = Some((event.seq, pid));
                                }
                            });
                        });
                        ui.add(egui::Label::new(widgets::muted(event.message.as_str())).wrap());
                    });
                    ui.add_space(4.0);
                }
            });
        if let Some(seq) = acknowledge {
            self.alert_state.engine.acknowledge(seq);
            self.alert_state.engine.save();
        }
        if let Some((seq, pid)) = show {
            self.alert_state.engine.acknowledge(seq);
            self.alert_state.engine.save();
            if self.snapshot.process(pid).is_some() {
                self.show_process(pid);
            } else {
                self.notify("That process is no longer running");
            }
        }
    }

    fn warning_signs(&mut self, ui: &mut Ui, flagged: &[Group]) {
        let mut trust = None;
        let mut mute = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width(ui.available_width() - 12.0);
                if flagged.is_empty() {
                    widgets::card(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            widgets::dot(ui, theme::ok());
                            ui.label("No running program matches any of the warning signs.");
                        });
                        ui.label(widgets::small(
                            "These checks are hints, not a virus scan. They look at signatures, \
                             file locations and network behaviour.",
                        ));
                    });
                }
                for group in flagged {
                    let color = theme::severity_color(group.worst);
                    let frame = egui::Frame::new()
                        .fill(theme::card())
                        .stroke(Stroke::new(1.0, theme::border()))
                        .corner_radius(CornerRadius::same(theme::RADIUS))
                        .inner_margin(egui::Margin {
                            left: 20,
                            right: 16,
                            top: 14,
                            bottom: 14,
                        });
                    let shown = frame.show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            widgets::program_icon_sized(
                                ui,
                                widgets::Program::new(group.exe.as_deref(), &group.name),
                                20.0,
                            );
                            ui.label(widgets::strong(group.name.as_str()).size(16.0));
                            if group.pids.len() > 1 {
                                ui.label(widgets::muted(format!("× {}", group.pids.len())));
                            }
                            ui.label(widgets::muted(group.publisher.as_str()));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.button("Show process").clicked() {
                                    self.show_process(group.pids[0]);
                                }
                                if ui
                                    .button("Trust")
                                    .on_hover_text(
                                        "Stop showing warning signs for this program. You can \
                                         undo this in Settings › Alerts.",
                                    )
                                    .clicked()
                                {
                                    trust = Some(match &group.exe {
                                        Some(exe) => exe.display().to_string(),
                                        None => group.name.clone(),
                                    });
                                }
                            });
                        });
                        if let Some(exe) = &group.exe {
                            ui.label(widgets::small(exe.display().to_string()));
                        }
                        ui.add_space(4.0);
                        for finding in &group.findings {
                            ui.horizontal_top(|ui| {
                                ui.allocate_ui(egui::vec2(72.0, 22.0), |ui| {
                                    widgets::badge(
                                        ui,
                                        finding.severity.label(),
                                        theme::severity_color(finding.severity),
                                    );
                                });
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    ui.horizontal(|ui| {
                                        ui.label(finding.title.as_str());
                                        if ui
                                            .small_button("Mute")
                                            .on_hover_text(
                                                "Turn this warning sign off for every program.",
                                            )
                                            .clicked()
                                        {
                                            mute = Some(finding.rule);
                                        }
                                    });
                                    ui.add(
                                        egui::Label::new(widgets::muted(finding.detail.as_str()))
                                            .wrap(),
                                    );
                                });
                            });
                            ui.add_space(2.0);
                        }
                    });
                    // Coloured stripe down the card's left edge.
                    let rect = shown.response.rect;
                    let stripe = egui::Rect::from_min_max(
                        rect.min + egui::vec2(1.0, 10.0),
                        egui::pos2(rect.left() + 4.0, rect.bottom() - 10.0),
                    );
                    ui.painter()
                        .rect_filled(stripe, CornerRadius::same(2), color);
                    ui.add_space(4.0);
                }
            });
        if let Some(program) = trust {
            self.notify(format!("Trusted {program}"));
            self.prefs.alerts.trusted_programs.push(program);
        }
        if let Some(rule) = mute {
            self.notify(format!("Muted \u{201c}{}\u{201d}", rule_id_label(rule)));
            self.prefs.alerts.muted_findings.push(rule);
        }
    }

    /// Settings › Alerts: rules with thresholds and responses, quiet hours,
    /// trusted programs and muted warning signs.
    pub(crate) fn alert_settings(&mut self, ui: &mut Ui) {
        section(
            ui,
            "Pop-ups",
            "Rules that pop up show a small window in the corner of the screen, even \
             while Wiresight is minimised. Choose how they look here; each rule decides \
             whether it pops up.",
        );
        let config = &mut self.prefs.alerts;
        ui.checkbox(&mut config.desktop_notifications, "Allow pop-ups")
            .on_hover_text("Turn off to silence every rule's pop-up at once.");
        if config.desktop_notifications {
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    crate::views::popups::settings(ui, &mut config.popups);
                });
                ui.add_space(16.0);
                ui.vertical(|ui| {
                    ui.label(widgets::small("Preview"));
                    let now = Self::wall_clock();
                    let buttons = config.popups.buttons;
                    let _ = crate::views::popups::card(
                        ui,
                        &crate::views::popups::sample_event(now),
                        now,
                        buttons,
                        340.0,
                    );
                });
            });
            if ui.button("Show a test pop-up").clicked() {
                self.test_popup();
            }
        }
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(widgets::muted("Snooze"));
            self.snooze_control(ui, false);
        });
        ui.add_space(12.0);
        ui.separator();
        ui.add_space(4.0);
        section(
            ui,
            "Alert rules",
            "Each rule watches for one thing and says what to do when it happens. Every \
             alert is listed under Alerts; the rule decides whether it also interrupts you.",
        );
        let measuring = self.snapshot.traffic_source.is_measuring();
        let mut delete = None;
        let mut editing = self.alert_state.editing;
        let config = &mut self.prefs.alerts;
        for rule in &mut config.rules {
            widgets::card_frame().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.checkbox(&mut rule.enabled, "");
                    widgets::badge(
                        ui,
                        rule.severity.label(),
                        theme::severity_color(rule.severity),
                    );
                    ui.label(widgets::strong(if rule.name.is_empty() {
                        rule.trigger.kind_label()
                    } else {
                        rule.name.as_str()
                    }));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let open = editing == Some(rule.id);
                        if ui.button(if open { "Done" } else { "Edit" }).clicked() {
                            editing = if open { None } else { Some(rule.id) };
                        }
                    });
                });
                let sentence = RichText::new(rule.sentence()).color(if rule.enabled {
                    theme::muted()
                } else {
                    theme::faint()
                });
                ui.add(egui::Label::new(sentence).wrap());
                if rule.trigger.needs_traffic() && !measuring {
                    ui.label(
                        widgets::small(
                            "Needs per-program traffic: restart as administrator for this \
                             rule to work.",
                        )
                        .color(theme::warning()),
                    );
                }
                if editing != Some(rule.id) {
                    return;
                }
                ui.add_space(6.0);
                field(ui, "Name", |ui| {
                    ui.add(egui::TextEdit::singleline(&mut rule.name).desired_width(260.0));
                });
                field(ui, "Rating", |ui| {
                    severity_combo(ui, (rule.id, "sev"), &mut rule.severity);
                });
                trigger_fields(ui, rule.id, &mut rule.trigger);
                if !matches!(rule.trigger, Trigger::TotalRate { .. }) {
                    sub(ui, "Which programs");
                    field(ui, "Only these (empty: all)", |ui| {
                        pattern_list(ui, &mut rule.scope.only, "name or path, one per line");
                    });
                    field(ui, "Never these", |ui| {
                        pattern_list(ui, &mut rule.scope.except, "name or path, one per line");
                    });
                    ui.checkbox(
                        &mut rule.scope.unsigned_only,
                        "Only programs without a valid signature",
                    );
                }
                sub(ui, "What to do");
                let r = &mut rule.responses;
                ui.checkbox(&mut r.in_app, "Show a message in the app");
                ui.checkbox(&mut r.desktop, "Send a Windows notification");
                ui.checkbox(&mut r.sound, "Play the warning sound");
                ui.checkbox(&mut r.flash, "Flash the taskbar button");
                ui.checkbox(&mut r.log_file, "Write it to the alert log file");
                ui.checkbox(&mut r.event_log, "Write it to the Windows event log");
                ui.checkbox(&mut r.block_program, "Block the program with the firewall")
                    .on_hover_text(
                        "Adds a firewall rule that stops the program from connecting. Needs \
                         administrator rights; undo it on the Firewall page.",
                    );
                field(ui, "Wait before repeating", |ui| {
                    ui.add(
                        egui::DragValue::new(&mut rule.cooldown_mins)
                            .range(0..=10_080)
                            .suffix(" min"),
                    );
                    ui.label(widgets::small("for the same program or address"));
                });
                ui.add_space(4.0);
                if ui.button("Delete rule").clicked() {
                    delete = Some(rule.id);
                }
            });
            ui.add_space(4.0);
        }
        if let Some(id) = delete {
            config.rules.retain(|r| r.id != id);
        }
        ui.horizontal(|ui| {
            ui.menu_button("Add rule", |ui| {
                for trigger in Trigger::templates() {
                    if ui.button(trigger.kind_label()).clicked() {
                        let id = config.next_id();
                        config.rules.push(AlertRule {
                            id,
                            name: trigger.kind_label().to_owned(),
                            trigger,
                            ..AlertRule::default()
                        });
                        editing = Some(id);
                        ui.close();
                    }
                }
            });
            if ui.button("Restore the default rules").clicked() {
                config.rules = alerting::Config::default().rules;
                editing = None;
            }
        });
        self.alert_state.editing = editing;

        ui.add_space(12.0);
        ui.separator();
        ui.add_space(4.0);
        self.monitor_settings(ui);

        ui.add_space(12.0);
        ui.separator();
        sub(ui, "Quiet hours");
        let config = &mut self.prefs.alerts;
        let mut quiet = config.quiet_hours.is_some();
        ui.checkbox(&mut quiet, "Only list alerts during these hours")
            .on_hover_text("Alerts are still listed, but nothing pops up, sounds or flashes.");
        if quiet {
            let (mut start, mut end) = config.quiet_hours.unwrap_or((22, 7));
            field(ui, "From / until", |ui| {
                ui.add(egui::DragValue::new(&mut start).range(0..=23).suffix(":00"));
                ui.label("to");
                ui.add(egui::DragValue::new(&mut end).range(0..=23).suffix(":00"));
            });
            config.quiet_hours = Some((start, end));
        } else {
            config.quiet_hours = None;
        }

        sub(ui, "Watched countries");
        ui.label(widgets::small(
            "Two-letter country codes, one per line (for example RU or CN). A connection to \
             one of them raises \u{201c}A connection to a watched country\u{201d}. Needs the \
             address lookup databases (Settings › Address lookup) or registration lookups.",
        ));
        pattern_list(ui, &mut config.watched_countries, "e.g. RU");
        let has_rule = config.rules.iter().any(|r| {
            r.enabled
                && r.trigger
                    == (Trigger::External {
                        kind: alerting::ExternalKind::WatchedCountry,
                    })
        });
        if !config.watched_countries.is_empty() && !has_rule {
            ui.horizontal(|ui| {
                ui.label(
                    widgets::small("No rule responds to watched countries yet.")
                        .color(theme::warning()),
                );
                if ui.small_button("Add one").clicked() {
                    let id = config.next_id();
                    config.rules.push(AlertRule {
                        id,
                        name: "Connection to a watched country".to_owned(),
                        trigger: Trigger::External {
                            kind: alerting::ExternalKind::WatchedCountry,
                        },
                        ..AlertRule::default()
                    });
                }
            });
        }

        sub(ui, "Trusted programs");
        ui.label(widgets::small(
            "Warning signs are not shown for these programs. Use names or paths, one per line.",
        ));
        pattern_list(
            ui,
            &mut config.trusted_programs,
            "e.g. C:\\Tools\\myapp.exe",
        );

        sub(ui, "Warning signs");
        ui.label(widgets::small(
            "Turn off built-in warning signs you do not want to see.",
        ));
        for id in ALL_RULE_IDS {
            let mut on = !config.muted_findings.contains(&id);
            if ui.checkbox(&mut on, rule_id_label(id)).changed() {
                if on {
                    config.muted_findings.retain(|r| *r != id);
                } else {
                    config.muted_findings.push(id);
                }
            }
        }

        sub(ui, "History");
        ui.horizontal(|ui| {
            if ui
                .button("Forget known programs and ports")
                .on_hover_text(
                    "The next look learns what is running again without alerting, as on \
                     first start.",
                )
                .clicked()
            {
                self.alert_state.engine.relearn();
                self.alert_state.engine.save();
                self.notify("Known programs and ports forgotten");
            }
            if ui.button("Clear alert history").clicked() {
                self.alert_state.engine.clear_history();
                self.alert_state.engine.save();
                self.notify("Alert history cleared");
            }
        });
        if let Some(dir) = wiresight_collect::data_dir() {
            ui.label(widgets::small(format!(
                "The alert log file, when a rule writes to it, is {}",
                dir.join("alerts.log").display()
            )));
        }
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}
