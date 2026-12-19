//! Alerts: what fired and when, the warning signs on running programs, and
//! (in Settings) the rules that decide what to watch and how to respond.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use eframe::egui::{self, Align, CornerRadius, Layout, RichText, Stroke, Ui};
use wiresight_collect::alerting::{
    self, AlertEvent, AlertRule, Direction, Engine, External, Notifier, Trigger,
};
use wiresight_core::{Finding, RuleId, Severity, Snapshot};

use crate::app::App;
use crate::format;
use crate::theme::{self, BORDER, CARD};
use crate::views::settings::{field, section, sub};
use crate::widgets;

/// Largest the alert log file grows before it is rotated.
const LOG_LIMIT: u64 = 5 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Tab {
    #[default]
    Activity,
    Signs,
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
}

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
        }
    }
}

const ALL_RULE_IDS: [RuleId; 9] = [
    RuleId::InvalidSignature,
    RuleId::SystemNameOutsideWindows,
    RuleId::VirusTotalDetections,
    RuleId::UnsignedWithNetwork,
    RuleId::RunsFromRiskyFolder,
    RuleId::ScriptHostOnInternet,
    RuleId::ListensOnAllInterfaces,
    RuleId::InboundRemoteDesktop,
    RuleId::ImageMissing,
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
    for process in &snapshot.processes {
        if config.trusts(&process.info.name, process.info.exe.as_deref()) {
            continue;
        }
        let findings: Vec<&Finding> = process
            .findings
            .iter()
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
        // The screenshot tour runs on sample data; keep it quiet.
        if self.touring() {
            return;
        }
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
        let quiet = config.is_quiet(hour);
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
                if state.notifier.is_none() && !state.notifier_failed {
                    state.notifier = Notifier::new();
                    state.notifier_failed = state.notifier.is_none();
                }
                if let Some(n) = &state.notifier {
                    n.show(
                        &format!("{} · {}", event.rule_name, event.subject),
                        &event.message,
                        event.severity >= Severity::Warning,
                    );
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
        self.header(ui, "Alerts", &subtitle, false);

        ui.horizontal(|ui| {
            let tab = &mut self.alert_state.tab;
            ui.selectable_value(tab, Tab::Activity, format!("Activity ({unread} new)"));
            ui.selectable_value(
                tab,
                Tab::Signs,
                format!("Warning signs ({})", flagged.len()),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Alert rules…").clicked() {
                    self.settings_section = crate::views::settings::Section::Alerts;
                    self.view = crate::app::View::Settings;
                }
            });
        });
        ui.add_space(8.0);

        match self.alert_state.tab {
            Tab::Activity => self.alert_activity(ui),
            Tab::Signs => self.warning_signs(ui, &flagged),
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
                            widgets::dot(ui, theme::OK);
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
                            let title = widgets::strong(event.subject.as_str());
                            ui.label(if event.acknowledged {
                                title
                            } else {
                                title.color(theme::TEXT)
                            });
                            ui.label(widgets::muted(event.rule_name.as_str()));
                            if !event.acknowledged {
                                widgets::dot(ui, theme::ACCENT);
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
                            widgets::dot(ui, theme::OK);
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
                        .fill(CARD)
                        .stroke(Stroke::new(1.0, BORDER))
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
                    theme::MUTED
                } else {
                    theme::FAINT
                });
                ui.add(egui::Label::new(sentence).wrap());
                if rule.trigger.needs_traffic() && !measuring {
                    ui.label(
                        widgets::small(
                            "Needs per-program traffic: restart as administrator for this \
                             rule to work.",
                        )
                        .color(theme::WARNING),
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
                        .color(theme::WARNING),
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
