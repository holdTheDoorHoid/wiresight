//! CrowdSec: the local engine link, built-in auto-block with its Decisions
//! list, reputation lookups and the blocklist integration. Settings live in
//! Settings › Firewall › CrowdSec; the lists appear under Threat lists.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

use super::*;
use wiresight_collect::crowdsec::detect::{
    self, Detector, LOGIN_PORTS, MAX_BAN_MINUTES, MIN_BAN_MINUTES, Observation, Scenario,
};
use wiresight_collect::crowdsec::{self, BLOCKLIST, LAPI, cti, lapi};
use wiresight_collect::firewall::feeds::FeedChoice;
use wiresight_core::TcpState;

/// Most connections remembered between snapshots.
const MAX_SEEN: usize = 50_000;
/// Most auto-block rules standing at once; beyond it, alert only.
const MAX_ACTIVE_BLOCKS: usize = 300;
/// Most automatic reputation lookups asked for per snapshot.
const MAX_AUTO_LOOKUPS: usize = 2;

/// A group of blocked incoming attempts: address, local port, protocol,
/// program.
type BlockedGroup = (IpAddr, u16, u8, Option<PathBuf>);

/// A secret being typed.
#[derive(Debug, Default)]
pub(crate) struct SecretForm {
    input: String,
    reveal: bool,
    replacing: bool,
    message: Option<(bool, String)>,
}

/// CrowdSec's state kept by the firewall page.
#[derive(Debug)]
pub(crate) struct State {
    lapi: Option<lapi::Service>,
    lapi_revision: u64,
    pub(crate) cti: Option<cti::Service>,
    sent: Option<crowdsec::Settings>,
    detector: Detector,
    decisions_changed: bool,
    /// Incoming connections in the last snapshot, by remote end and local
    /// port; `None` before the first look.
    inbound: Option<HashSet<(SocketAddr, u16)>>,
    /// Blocked incoming attempts counted so far, by group.
    blocked_counts: Option<HashMap<BlockedGroup, u64>>,
    /// Addresses already handed to automatic reputation lookups.
    auto_asked: HashSet<IpAddr>,
    last_tidy: u64,
    lapi_key: SecretForm,
    lapi_key_stored: bool,
    cti_key: SecretForm,
    pub(crate) cti_key_stored: bool,
    login_user: String,
    login_password: String,
    login_stored: Option<String>,
    login_message: Option<(bool, String)>,
    allow_text: String,
    /// The user ticked "I understand" for an address off this PC.
    confirm_other: bool,
}

fn decisions_file() -> Option<PathBuf> {
    wiresight_collect::data_dir().map(|d| d.join("crowdsec-decisions.json"))
}

impl State {
    pub(crate) fn new(ctx: &egui::Context, settings: &crowdsec::Settings) -> State {
        let repaint = ctx.clone();
        let lapi =
            lapi::Service::start(settings.lapi.clone(), move || repaint.request_repaint()).ok();
        let repaint = ctx.clone();
        let cti = cti::Service::start(settings.cti.clone(), move || repaint.request_repaint()).ok();
        let saved: Vec<detect::Decision> = decisions_file()
            .and_then(|f| std::fs::read(f).ok())
            .filter(|b| b.len() < 4 * 1024 * 1024)
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        State {
            lapi,
            lapi_revision: 0,
            cti,
            sent: Some(settings.clone()),
            detector: Detector::with_decisions(saved),
            decisions_changed: false,
            inbound: None,
            blocked_counts: None,
            auto_asked: HashSet::new(),
            last_tidy: 0,
            lapi_key: SecretForm::default(),
            lapi_key_stored: lapi::has_api_key(),
            cti_key: SecretForm::default(),
            cti_key_stored: cti::has_api_key(),
            login_user: String::new(),
            login_password: String::new(),
            login_stored: crowdsec::blocklist_user(),
            login_message: None,
            allow_text: String::new(),
            confirm_other: settings.lapi.allow_other_host,
        }
    }

    /// Decisions standing now.
    pub(crate) fn active_decisions(&self, now: u64) -> usize {
        self.detector
            .decisions()
            .iter()
            .filter(|d| d.active(now))
            .count()
    }

    fn save_decisions(&mut self) {
        if !self.decisions_changed {
            return;
        }
        self.decisions_changed = false;
        let Some(file) = decisions_file() else { return };
        if let Ok(json) = serde_json::to_vec(self.detector.decisions()) {
            if let Some(dir) = file.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(file, json);
        }
    }
}

/// A password box with Show and Save. Returns the text when saved.
fn secret_entry(ui: &mut Ui, form: &mut SecretForm, hint: &str) -> Option<String> {
    let mut save = false;
    ui.horizontal(|ui| {
        let response = ui.add(
            egui::TextEdit::singleline(&mut form.input)
                .password(!form.reveal)
                .font(egui::TextStyle::Monospace)
                .hint_text(hint)
                .desired_width(360.0),
        );
        if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            save = true;
        }
        if ui
            .button(if form.reveal { "Hide" } else { "Show" })
            .clicked()
        {
            form.reveal = !form.reveal;
        }
        if ui
            .add_enabled(!form.input.trim().is_empty(), egui::Button::new("Save key"))
            .clicked()
        {
            save = true;
        }
        if form.replacing && ui.button("Cancel").clicked() {
            form.replacing = false;
            form.input.clear();
        }
    });
    let cleaned: String = form
        .input
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '`'))
        .collect();
    if cleaned != form.input {
        form.input = cleaned;
    }
    (save && !form.input.is_empty()).then(|| form.input.clone())
}

/// Saved-key line with Replace and Remove, or the entry box. Returns
/// whether the key changed.
fn key_block(
    ui: &mut Ui,
    form: &mut SecretForm,
    stored: &mut bool,
    hint: &str,
    set: fn(&str) -> Result<(), String>,
    clear: fn() -> Result<(), String>,
    has: fn() -> bool,
) -> bool {
    let mut changed = false;
    if *stored {
        ui.horizontal(|ui| {
            widgets::dot(ui, theme::ok());
            ui.label("A key is saved in the Windows Credential Manager.");
            if !form.replacing && ui.small_button("Replace").clicked() {
                form.replacing = true;
                form.message = None;
            }
            if ui.small_button("Remove").clicked() {
                form.message = Some(match clear() {
                    Ok(()) => (true, "Key removed.".to_owned()),
                    Err(e) => (false, e),
                });
                *stored = has();
                form.replacing = false;
                changed = true;
            }
        });
    }
    if (!*stored || form.replacing)
        && let Some(key) = secret_entry(ui, form, hint)
    {
        form.message = Some(match set(&key) {
            Ok(()) => (true, "Key saved.".to_owned()),
            Err(e) => (false, e),
        });
        if matches!(form.message, Some((true, _))) {
            form.input.clear();
            form.reveal = false;
            form.replacing = false;
            changed = true;
        }
        *stored = has();
    }
    if let Some((ok, text)) = &form.message {
        ui.label(widgets::small(text.as_str()).color(if *ok {
            theme::ok()
        } else {
            theme::warning()
        }));
    }
    changed
}

/// "2 hours", "3 days".
fn length(minutes: u32) -> String {
    format::age(u64::from(minutes) * 60)
}

/// A slider row: label, slider, value text.
fn slider_row(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui)) {
    crate::views::settings::field(ui, label, add);
}

impl App {
    /// Runs every frame from the firewall tick: hand settings and the
    /// engine's decisions on, watch new snapshots for incoming abuse.
    pub(super) fn crowdsec_tick(&mut self, new_snapshot: bool) {
        let settings = self.prefs.firewall.crowdsec.clone();
        let page = &mut self.firewall_page;
        let state = &mut page.crowdsec;
        if state.sent.as_ref() != Some(&settings) {
            if let Some(l) = &state.lapi {
                l.set_settings(settings.lapi.clone());
            }
            if let Some(c) = &state.cti {
                c.set_settings(settings.cti.clone());
            }
            state.sent = Some(settings.clone());
        }
        if let (Some(l), Some(feeds)) = (&state.lapi, &page.feeds) {
            let revision = l.revision();
            if revision != state.lapi_revision {
                state.lapi_revision = revision;
                feeds.set_external(&LAPI, l.list(), l.feed_status());
            }
        }
        if !new_snapshot {
            return;
        }
        let now = App::wall_clock();
        let observations = self.inbound_observations(now);
        let state = &mut self.firewall_page.crowdsec;
        let detect = &settings.detect;
        let mut made = Vec::new();
        if detect.on {
            let allow = detect.allow_set();
            for obs in &observations {
                made.extend(state.detector.observe(*obs, detect, &allow));
            }
        }
        if now.saturating_sub(state.last_tidy) > 300 {
            state.last_tidy = now;
            state.detector.tidy(now, detect);
        }
        // Automatic reputation lookups of new incoming internet addresses.
        if settings.cti.auto_inbound
            && state.cti_key_stored
            && let Some(cti) = &state.cti
        {
            let mut asked = 0;
            for obs in &observations {
                if asked >= MAX_AUTO_LOOKUPS {
                    break;
                }
                if AddrScope::of(obs.ip) != AddrScope::Public || !state.auto_asked.insert(obs.ip) {
                    continue;
                }
                if state.auto_asked.len() > MAX_SEEN {
                    state.auto_asked.clear();
                }
                if cti.lookup(obs.ip, false).is_ok() {
                    asked += 1;
                }
            }
        }
        for decision in made {
            self.crowdsec_act(decision, now);
        }
        self.firewall_page.crowdsec.save_decisions();
    }

    /// Incoming connections new since the last snapshot, and blocked
    /// incoming attempts new since the last look.
    fn inbound_observations(&mut self, now: u64) -> Vec<Observation> {
        let snapshot = self.snapshot.clone();
        let page = &mut self.firewall_page;
        let state = &mut page.crowdsec;
        let at = if snapshot.taken_at > 0 {
            snapshot.taken_at
        } else {
            now
        };
        let listening: HashSet<u16> = snapshot
            .sockets
            .iter()
            .filter(|s| s.protocol == SocketProtocol::Tcp && s.is_listener())
            .map(|s| s.local.port())
            .collect();
        let current: HashSet<(SocketAddr, u16)> = snapshot
            .sockets
            .iter()
            .filter(|s| {
                s.protocol == SocketProtocol::Tcp
                    && matches!(s.state, Some(TcpState::Established | TcpState::SynReceived))
                    && listening.contains(&s.local.port())
            })
            .filter_map(|s| s.remote.map(|r| (r, s.local.port())))
            .filter(|(r, _)| !matches!(AddrScope::of(r.ip()), AddrScope::Loopback))
            .take(MAX_SEEN)
            .collect();
        let mut out = Vec::new();
        if let Some(before) = &state.inbound {
            for (remote, port) in current.difference(before) {
                out.push(Observation {
                    ip: remote.ip(),
                    port: *port,
                    count: 1,
                    at,
                });
            }
        }
        state.inbound = Some(current);

        // Blocked incoming attempts, from the firewall's log.
        let mut counts = HashMap::new();
        for b in page.blocked.iter().filter(|b| !b.outbound) {
            let Some(ip) = b.remote else { continue };
            counts.insert((ip, b.port, b.protocol, b.program.clone()), b.count);
        }
        if let Some(before) = &state.blocked_counts {
            for (key, count) in &counts {
                let old = before.get(key).copied().unwrap_or(0);
                if *count > old {
                    out.push(Observation {
                        ip: key.0,
                        port: key.1,
                        count: u32::try_from(count - old).unwrap_or(u32::MAX).min(10_000),
                        at: now,
                    });
                }
            }
        }
        state.blocked_counts = Some(counts);
        out.truncate(5000);
        out
    }

    /// Tell the user about a new decision and, if chosen, block for a time.
    fn crowdsec_act(&mut self, decision: detect::Decision, now: u64) {
        let block_mode = self.prefs.firewall.crowdsec.detect.block;
        let standing_blocks = self
            .firewall_page
            .crowdsec
            .detector
            .decisions()
            .iter()
            .filter(|d| d.active(now) && d.rule.is_some())
            .count();
        let mut blocked = None;
        if block_mode
            && standing_blocks < MAX_ACTIVE_BLOCKS
            && let Some(fw) = self.firewall_handle()
        {
            let rule = Rule {
                action: Action::Block,
                remote: Some(Remote::Address(decision.ip)),
                direction: Direction::Both,
                lifetime: Lifetime::Until(decision.until),
                note: format!("Auto-block: {}", decision.scenario.label().to_lowercase()),
                ..Rule::default()
            };
            if rule.validate().is_ok() {
                blocked = Some(fw.add_rule(rule));
            }
        }
        if blocked.is_some() {
            self.firewall_page.loaded = None;
        }
        let state = &mut self.firewall_page.crowdsec;
        if let Some(d) = state
            .detector
            .decision_mut(decision.ip, decision.scenario, decision.at)
        {
            d.rule = blocked;
        }
        state.decisions_changed = true;
        let what = match blocked {
            Some(_) => format!(
                " Wiresight blocks it for {}.",
                format::age(decision.until.saturating_sub(decision.at))
            ),
            None if block_mode => {
                " It could not be blocked (the firewall is not available or too many blocks \
                 stand); alert only."
                    .to_owned()
            }
            None => " Alert only: nothing was blocked. Choose \"Block for a time\" in \
                     Settings › Firewall › CrowdSec to block such addresses."
                .to_owned(),
        };
        self.raise_alert(External {
            kind: ExternalKind::InboundAbuse,
            subject: decision.ip.to_string(),
            message: format!("{}{what}", decision.describe()),
            pid: None,
            exe: None,
        });
    }

    /// Decisions, on the Threat lists tab: auto-block decisions and the
    /// engine link.
    pub(super) fn firewall_decisions(&mut self, ui: &mut Ui) {
        let now = App::wall_clock();
        let settings = self.prefs.firewall.crowdsec.clone();
        let mut lift = None;
        let mut clear = false;
        let mut open_settings = false;
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section(
                ui,
                "Decisions",
                "Addresses Wiresight's auto-block caught flooding, scanning or repeatedly \
                 trying to log in to this PC, worked out on this PC from your own connections \
                 (CrowdSec's scenario idea, nothing installed, nothing sent).",
            );
            ui.horizontal_wrapped(|ui| {
                if settings.detect.on {
                    widgets::badge(ui, "On", allow());
                    ui.label(if settings.detect.block {
                        "Mode: block for a time"
                    } else {
                        "Mode: alert only"
                    });
                } else {
                    widgets::badge(ui, "Off", theme::warning());
                    ui.label("Auto-block is off.");
                }
                if ui.small_button("Settings…").clicked() {
                    open_settings = true;
                }
            });
            ui.add_space(6.0);
            let decisions: Vec<detect::Decision> = self
                .firewall_page
                .crowdsec
                .detector
                .decisions()
                .iter()
                .rev()
                .cloned()
                .collect();
            if decisions.is_empty() {
                ui.label(widgets::muted("No decisions yet."));
                return;
            }
            egui::Grid::new("crowdsec-decisions")
                .num_columns(6)
                .striped(true)
                .spacing([16.0, 6.0])
                .show(ui, |ui| {
                    for h in ["Address", "Scenario", "When", "Ends", "Action", ""] {
                        ui.label(widgets::muted(h));
                    }
                    ui.end_row();
                    for d in &decisions {
                        ui.label(RichText::new(d.ip.to_string()).monospace())
                            .on_hover_text(d.describe());
                        ui.label(d.scenario.label());
                        ui.label(format!("{} ago", format::age(now.saturating_sub(d.at))));
                        let ends = if d.lifted {
                            RichText::new("Lifted").color(theme::faint())
                        } else if d.until <= now {
                            RichText::new("Ended").color(theme::faint())
                        } else {
                            RichText::new(format!("in {}", countdown(d.until - now)))
                                .color(theme::accent())
                        };
                        ui.label(ends);
                        if d.rule.is_some() && d.active(now) {
                            widgets::badge(ui, "Blocked", block());
                        } else {
                            ui.label(widgets::muted("Alert"));
                        }
                        if d.active(now) {
                            let label = if d.rule.is_some() {
                                "Unblock"
                            } else {
                                "Dismiss"
                            };
                            if ui
                                .small_button(label)
                                .on_hover_text(
                                    "End this decision now. The address is not caught again \
                                     for the same reason until its time would have ended.",
                                )
                                .clicked()
                            {
                                lift = Some((d.ip, d.scenario, d.at));
                            }
                        } else {
                            ui.label("");
                        }
                        ui.end_row();
                    }
                });
            ui.add_space(6.0);
            if ui
                .small_button("Clear the list")
                .on_hover_text("Forget every decision and lift the blocks that still stand")
                .clicked()
            {
                clear = true;
            }
        });
        ui.add_space(8.0);
        self.lapi_card(ui, now);

        if let Some((ip, scenario, at)) = lift {
            let rule = self.firewall_page.crowdsec.detector.lift(ip, scenario, at);
            self.firewall_page.crowdsec.decisions_changed = true;
            if let (Some(id), Some(fw)) = (rule, self.firewall_handle()) {
                fw.remove_rule(id);
                self.firewall_page.loaded = None;
            }
            self.notify(format!("Decision for {ip} ended"));
        }
        if clear {
            let rules: Vec<u64> = self
                .firewall_page
                .crowdsec
                .detector
                .decisions()
                .iter()
                .filter(|d| d.active(now))
                .filter_map(|d| d.rule)
                .collect();
            if let Some(fw) = self.firewall_handle() {
                fw.remove_rules(&rules);
            }
            self.firewall_page.crowdsec.detector.clear();
            self.firewall_page.crowdsec.decisions_changed = true;
            self.firewall_page.loaded = None;
        }
        self.firewall_page.crowdsec.save_decisions();
        if open_settings {
            self.view = View::Settings;
            self.settings_section = crate::views::settings::Section::Firewall;
        }
        if self
            .firewall_page
            .crowdsec
            .detector
            .decisions()
            .iter()
            .any(|d| d.active(now))
        {
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }
    }

    /// The engine link's status, with some of its decisions.
    fn lapi_card(&mut self, ui: &mut Ui, now: u64) {
        let on = self.prefs.firewall.crowdsec.lapi.on;
        let Some(service) = &self.firewall_page.crowdsec.lapi else {
            return;
        };
        let status = service.status();
        let sample = if on { service.sample() } else { Vec::new() };
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section(
                ui,
                "CrowdSec engine on this PC",
                "Ban decisions from the CrowdSec Security Engine, if you installed it and \
                 linked it in Settings › Firewall › CrowdSec.",
            );
            if !on {
                ui.label(widgets::muted("The link is off."));
                return;
            }
            lapi_status(ui, &status, now);
            if !sample.is_empty() {
                ui.add_space(4.0);
                ui.collapsing(format!("Decisions applied ({})", status.applied), |ui| {
                    egui::Grid::new("crowdsec-lapi-sample")
                        .num_columns(4)
                        .striped(true)
                        .spacing([16.0, 4.0])
                        .show(ui, |ui| {
                            for h in ["Address", "Scenario", "From", "Ends"] {
                                ui.label(widgets::muted(h));
                            }
                            ui.end_row();
                            for d in &sample {
                                ui.label(RichText::new(&d.value).monospace());
                                ui.label(widgets::small(&d.scenario));
                                ui.label(widgets::small(&d.origin));
                                ui.label(widgets::small(if d.until == u64::MAX {
                                    "when the engine says".to_owned()
                                } else {
                                    format!("in {}", countdown(d.until.saturating_sub(now)))
                                }));
                                ui.end_row();
                            }
                        });
                    if status.applied > sample.len() {
                        ui.label(widgets::small(format!(
                            "The {} that end soonest are shown.",
                            sample.len()
                        )));
                    }
                });
            }
        });
    }

    /// The CrowdSec cards on the Threat lists tab.
    pub(super) fn crowdsec_threat_cards(
        &mut self,
        ui: &mut Ui,
        now: u64,
        update: &mut Option<&'static str>,
    ) {
        let lists = &mut self.prefs.firewall.threat_lists;
        let lapi_on = self.prefs.firewall.crowdsec.lapi.on;
        let status = &self.firewall_page.feed_status;
        let mut open_settings = false;
        // The engine link.
        if lapi_on {
            let mut choice = lists.choice(&LAPI);
            let before = choice;
            let state = status.get(LAPI.id).cloned().unwrap_or_default();
            card(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(widgets::strong(LAPI.name).size(15.0));
                    ui.label(widgets::muted("from the CrowdSec engine on this PC"));
                    widgets::badge(ui, "On", allow());
                });
                wrap(ui, LAPI.contents);
                choice_row(ui, &mut choice);
                ui.horizontal_wrapped(|ui| {
                    let line = if state.loaded {
                        format!(
                            "{} decisions applied, {} addresses",
                            state.entries, state.addresses
                        )
                    } else {
                        "Waiting for the engine…".to_owned()
                    };
                    ui.label(widgets::small(line));
                    if let Some(at) = state.last_ok {
                        ui.label(widgets::small(format!(
                            "· last sync {} ago",
                            format::age(now.saturating_sub(at))
                        )));
                    }
                    if ui.small_button("Settings…").clicked() {
                        open_settings = true;
                    }
                });
                if let Some(e) = &state.error {
                    wrap(ui, widgets::small(e.as_str()).color(theme::warning()));
                }
            });
            if choice != before {
                lists.set_choice(&LAPI, choice);
            }
            ui.add_space(8.0);
        }

        // The blocklist integration.
        let mut choice = lists.choice(&BLOCKLIST);
        let before = choice;
        let state = status.get(BLOCKLIST.id).cloned().unwrap_or_default();
        let url = lists.crowdsec_url.trim().to_owned();
        let host = crowdsec::check_blocklist_url(&url);
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.checkbox(&mut choice.on, widgets::strong(BLOCKLIST.name).size(15.0));
                ui.label(widgets::muted("by CrowdSec, with your console account"));
                if choice.on {
                    widgets::badge(ui, "On", allow());
                }
            });
            wrap(
                ui,
                "Blocklists you subscribe to in the CrowdSec console (app.crowdsec.net), \
                 downloaded through a \"blocklist integration\" address with its own username \
                 and password. The free Community plan allows 3 blocklists, for personal use \
                 under CrowdSec's terms.",
            );
            ui.horizontal_wrapped(|ui| {
                ui.hyperlink_to(widgets::small("Open app.crowdsec.net"), BLOCKLIST.home);
                ui.hyperlink_to(widgets::small("CrowdSec's terms"), BLOCKLIST.terms_url);
                if ui.small_button("Address and login…").clicked() {
                    open_settings = true;
                }
            });
            match (&host, url.is_empty()) {
                (_, true) => {
                    ui.label(
                        widgets::small("No address yet: add it in Settings › Firewall › CrowdSec.")
                            .color(theme::muted()),
                    );
                }
                (Ok(h), false) => {
                    ui.label(
                        widgets::small(format!(
                            "Downloaded from {h} with your username and password.{}",
                            if crowdsec::is_crowdsec_host(h) {
                                ""
                            } else {
                                " This is not a crowdsec.net address."
                            }
                        ))
                        .color(theme::faint()),
                    );
                }
                (Err(e), false) => {
                    ui.label(widgets::small(e.as_str()).color(theme::warning()));
                }
            }
            ui.add_enabled_ui(choice.on, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut choice.alert, "Alert me");
                    ui.checkbox(&mut choice.block, "Block");
                    ui.add_space(12.0);
                    ui.label(widgets::muted("Update every"));
                    let mut hours = if choice.every_hours == 0 {
                        BLOCKLIST.default_hours
                    } else {
                        choice.every_hours
                    };
                    if ui
                        .add(
                            egui::DragValue::new(&mut hours)
                                .range(BLOCKLIST.min_hours..=24 * 30)
                                .suffix(" hours"),
                        )
                        .changed()
                    {
                        choice.every_hours = hours;
                    }
                });
            });
            ui.horizontal_wrapped(|ui| {
                if state.downloading {
                    ui.label(widgets::small("Downloading…").color(theme::accent()));
                } else if let Some(e) = &state.error {
                    ui.label(widgets::small(e.as_str()).color(theme::warning()));
                } else if let Some(at) = state.last_ok {
                    ui.label(widgets::small(format!(
                        "{} entries, {} addresses, updated {} ago",
                        state.entries,
                        state.addresses,
                        format::age(now.saturating_sub(at))
                    )));
                } else if choice.on {
                    ui.label(widgets::small("Not downloaded yet.").color(theme::muted()));
                }
                if ui
                    .add_enabled(
                        choice.on && !state.downloading && host.is_ok(),
                        egui::Button::new("Update now").small(),
                    )
                    .clicked()
                {
                    *update = Some(BLOCKLIST.id);
                }
            });
        });
        if choice != before {
            lists.set_choice(&BLOCKLIST, choice);
        }
        if open_settings {
            self.view = View::Settings;
            self.settings_section = crate::views::settings::Section::Firewall;
        }
    }

    /// Settings › Firewall › CrowdSec.
    pub(super) fn crowdsec_settings(&mut self, ui: &mut Ui) {
        ui.add_space(14.0);
        ui.separator();
        ui.add_space(6.0);
        if self.tour_name() == Some("settings-crowdsec") {
            ui.scroll_to_cursor(Some(Align::TOP));
        }
        section(
            ui,
            "CrowdSec",
            "Four optional parts that use CrowdSec's security community and ideas. Each is off \
             until you turn it on, and each says what is sent where.",
        );
        self.crowdsec_lapi_settings(ui);
        self.crowdsec_detect_settings(ui);
        self.crowdsec_cti_settings(ui);
        self.crowdsec_blocklist_settings(ui);
    }

    fn crowdsec_lapi_settings(&mut self, ui: &mut Ui) {
        crate::views::settings::sub(ui, "Local engine link");
        wrap(
            ui,
            widgets::small(
                "If the CrowdSec Security Engine runs on this PC, Wiresight blocks what it bans. \
                 Wiresight asks the engine's local API for changes every few seconds; only the \
                 key goes to it, and only to this PC unless you confirm another host.",
            ),
        );
        let state = &mut self.firewall_page.crowdsec;
        let config = &mut self.prefs.firewall.crowdsec.lapi;
        ui.checkbox(&mut config.on, "Link to the CrowdSec engine on this PC");
        crate::views::settings::field(ui, "Local API address", |ui| {
            ui.add(
                egui::TextEdit::singleline(&mut config.url)
                    .hint_text(lapi::DEFAULT_URL)
                    .desired_width(240.0),
            );
            if ui.small_button("Default").clicked() {
                config.url = lapi::DEFAULT_URL.to_owned();
            }
        });
        match lapi::endpoint(&config.url, true) {
            Ok(ep) if !ep.local => {
                ui.checkbox(
                    &mut state.confirm_other,
                    format!("Allow {}, which is not this PC", ep.host),
                )
                .on_hover_text(
                    "The key is sent to that host with every request. Only do this for an engine \
                     you run yourself.",
                );
                if !ep.https {
                    ui.label(
                        widgets::small(
                            "Without https:// the key crosses the network readable by anyone \
                             on the way.",
                        )
                        .color(theme::warning()),
                    );
                }
                config.allow_other_host = state.confirm_other;
            }
            Ok(_) => {
                config.allow_other_host = false;
                state.confirm_other = false;
            }
            Err(e) => {
                ui.label(widgets::small(e).color(theme::warning()));
            }
        }
        ui.label(widgets::muted("Bouncer key"));
        if key_block(
            ui,
            &mut state.lapi_key,
            &mut state.lapi_key_stored,
            "Paste the key from \"cscli bouncers add wiresight\"",
            lapi::set_api_key,
            lapi::clear_api_key,
            lapi::has_api_key,
        ) && let Some(l) = &state.lapi
        {
            l.wake();
        }
        if !state.lapi_key_stored {
            wrap(
                ui,
                widgets::small(
                    "Make one in a command prompt run as administrator: cscli bouncers add \
                     wiresight",
                )
                .color(theme::faint()),
            );
        }
        slider_row(ui, "Ask for changes every", |ui| {
            ui.add(egui::Slider::new(&mut config.poll_secs, lapi::MIN_POLL..=120).suffix(" s"));
        });
        ui.label(widgets::muted("Apply ban decisions from"));
        ui.horizontal_wrapped(|ui| {
            let o = &mut config.origins;
            ui.checkbox(&mut o.crowdsec, "the engine's scenarios");
            ui.checkbox(&mut o.cscli, "cscli (by hand)");
            ui.checkbox(&mut o.lists, "blocklists");
            ui.checkbox(&mut o.capi, "the community blocklist (CAPI)");
            ui.checkbox(&mut o.other, "anything else");
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(widgets::muted("For"));
            ui.checkbox(&mut config.scope_ip, "single addresses");
            ui.checkbox(&mut config.scope_range, "address ranges");
            ui.checkbox(
                &mut config.captcha_as_ban,
                "treat captcha decisions as bans",
            )
            .on_hover_text("A firewall cannot show a captcha; without this they are ignored.");
        });
        ui.horizontal(|ui| {
            let testing = state.lapi.as_ref().is_some_and(|l| l.status().testing);
            if ui
                .add_enabled(
                    !testing && state.lapi_key_stored,
                    egui::Button::new("Test connection"),
                )
                .clicked()
                && let Some(l) = &state.lapi
            {
                l.test();
            }
            if testing {
                ui.spinner();
            }
        });
        if let Some(l) = &state.lapi {
            let status = l.status();
            if let Some((ok, text)) = &status.test {
                wrap(
                    ui,
                    widgets::small(text.as_str()).color(if *ok {
                        theme::ok()
                    } else {
                        theme::warning()
                    }),
                );
            }
            if config.on {
                lapi_status(ui, &status, App::wall_clock());
            }
        }
        wrap(
            ui,
            widgets::small(
                "The engine's decisions appear as \"CrowdSec (local engine)\" under Firewall › \
                 Threat lists, where you choose whether they alert and block.",
            )
            .color(theme::faint()),
        );
    }

    fn crowdsec_detect_settings(&mut self, ui: &mut Ui) {
        crate::views::settings::sub(ui, "Built-in auto-block");
        wrap(
            ui,
            widgets::small(
                "Watches incoming connections on this PC for floods, port scans and repeated \
                 logins, as CrowdSec's scenarios do, and alerts or blocks the address for a \
                 time. Works entirely on this PC; nothing is sent.",
            ),
        );
        let state = &mut self.firewall_page.crowdsec;
        let config = &mut self.prefs.firewall.crowdsec.detect;
        ui.checkbox(&mut config.on, "Watch incoming connections for abuse");
        ui.add_enabled_ui(config.on, |ui| {
            ui.horizontal(|ui| {
                ui.radio_value(&mut config.block, false, "Alert only");
                ui.radio_value(&mut config.block, true, "Block for a time");
            });
            if config.block {
                wrap(
                    ui,
                    widgets::small(
                        "Blocks are temporary firewall rules (in and out) that end by \
                         themselves; see Firewall › Decisions. Blocking needs administrator \
                         rights.",
                    )
                    .color(theme::faint()),
                );
            }
            for scenario in Scenario::ALL {
                let bucket = config.bucket_mut(scenario);
                ui.add_space(4.0);
                ui.checkbox(&mut bucket.on, widgets::strong(scenario.label()))
                    .on_hover_text(scenario.explain());
                ui.add_enabled_ui(bucket.on, |ui| {
                    wrap(ui, widgets::small(scenario.explain()).color(theme::faint()));
                    slider_row(ui, "Act after", |ui| {
                        let max = if scenario == Scenario::PortScan {
                            100
                        } else {
                            500
                        };
                        ui.add(
                            egui::Slider::new(&mut bucket.threshold, 2..=max)
                                .logarithmic(true)
                                .suffix(format!(" {}", scenario.unit())),
                        );
                    });
                    slider_row(ui, "within", |ui| {
                        ui.add(
                            egui::Slider::new(&mut bucket.window_secs, 10..=3600)
                                .logarithmic(true)
                                .suffix(" s"),
                        );
                    });
                    slider_row(ui, "Block or remember for", |ui| {
                        ui.add(
                            egui::Slider::new(
                                &mut bucket.ban_minutes,
                                MIN_BAN_MINUTES..=MAX_BAN_MINUTES,
                            )
                            .logarithmic(true)
                            .show_value(false),
                        );
                        ui.label(length(bucket.ban_minutes));
                    });
                });
            }
            let ports: Vec<String> = LOGIN_PORTS
                .iter()
                .map(|(p, name)| format!("{p} {name}"))
                .collect();
            wrap(
                ui,
                widgets::small(format!(
                    "Login ports watched: {}. A bucket fills by one for each connection and \
                     empties at the rate set (its size within its time), so a steady trickle \
                     never sets it off, a burst does.",
                    ports.join(", ")
                ))
                .color(theme::faint()),
            );
            ui.add_space(4.0);
            ui.checkbox(
                &mut config.allow_local,
                "Never act on addresses of the local network",
            );
            ui.label(widgets::muted("Also never act on"));
            let mut remove = None;
            for (i, text) in config.allowlist.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(text).monospace());
                    if ui.small_button("Remove").clicked() {
                        remove = Some(i);
                    }
                });
            }
            if let Some(i) = remove {
                config.allowlist.remove(i);
            }
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.allow_text)
                        .hint_text("1.2.3.4, 1.2.3.0/24 or 1.2.3.4-1.2.3.9")
                        .desired_width(260.0),
                );
                let text = state.allow_text.trim().to_owned();
                let valid = matches!(
                    Remote::parse(&text),
                    Ok(Remote::Address(_) | Remote::Network { .. } | Remote::Range { .. })
                );
                if ui.add_enabled(valid, egui::Button::new("Add")).clicked() {
                    if !config.allowlist.contains(&text)
                        && config.allowlist.len() < detect::MAX_ALLOW
                    {
                        config.allowlist.push(text.clone());
                    }
                    state.allow_text.clear();
                }
                if !text.is_empty() && !valid {
                    ui.label(widgets::small("Not an address or network").color(theme::warning()));
                }
            });
        });
        let active = state.active_decisions(App::wall_clock());
        ui.label(widgets::small(format!(
            "{active} decision{} standing now; see Firewall › Decisions.",
            if active == 1 { "" } else { "s" }
        )));
    }

    fn crowdsec_cti_settings(&mut self, ui: &mut Ui) {
        if self.tour_name() == Some("settings-crowdsec-more") {
            ui.scroll_to_cursor(Some(Align::TOP));
        }
        crate::views::settings::sub(ui, "Address reputation (CTI)");
        wrap(
            ui,
            widgets::small(
                "Look up what CrowdSec's network knows about an address, from its details \
                 window. Sends that address and your key to cti.api.crowdsec.net over HTTPS, \
                 only when you press the button unless you turn on automatic lookups below.",
            ),
        );
        let state = &mut self.firewall_page.crowdsec;
        let config = &mut self.prefs.firewall.crowdsec.cti;
        ui.label(widgets::muted("CTI API key"));
        key_block(
            ui,
            &mut state.cti_key,
            &mut state.cti_key_stored,
            "Paste your CrowdSec CTI API key",
            cti::set_api_key,
            cti::clear_api_key,
            cti::has_api_key,
        );
        if !state.cti_key_stored {
            ui.horizontal_wrapped(|ui| {
                ui.label(widgets::small("Get a free Community key at"));
                ui.hyperlink_to(
                    widgets::small("app.crowdsec.net"),
                    "https://app.crowdsec.net",
                );
                ui.label(widgets::small(
                    "(Settings › API Keys); it allows 120 lookups a month.",
                ));
            });
        }
        slider_row(ui, "Lookups allowed per month", |ui| {
            ui.add(
                egui::DragValue::new(&mut config.monthly_limit)
                    .range(1..=1_000_000)
                    .speed(5),
            );
            ui.label(widgets::small("free Community key: 120"));
        });
        slider_row(ui, "Reuse answers for", |ui| {
            ui.add(
                egui::Slider::new(&mut config.cache_hours, 1..=720)
                    .logarithmic(true)
                    .suffix(" h"),
            );
        });
        ui.checkbox(
            &mut config.auto_inbound,
            "Look up new incoming internet addresses automatically",
        )
        .on_hover_text(
            "Each new address that connects to this PC from the internet is sent to CrowdSec, \
             within the monthly allowance.",
        );
        if config.auto_inbound {
            slider_row(ui, "Keep for your own lookups", |ui| {
                ui.add(egui::DragValue::new(&mut config.keep_for_manual).range(0..=1000));
            });
            ui.label(
                widgets::small(
                    "Automatic lookups tell CrowdSec which addresses connect to this PC.",
                )
                .color(theme::warning()),
            );
        }
        if let Some(c) = &state.cti {
            let usage = c.usage();
            ui.label(widgets::small(format!(
                "{} of {} lookups used in {} (counted on this PC), {} left. {} answers saved.",
                usage.used,
                config.monthly_limit,
                usage.month,
                c.remaining(),
                c.cached()
            )));
            if usage.refused {
                ui.label(
                    widgets::small("CrowdSec said this month's allowance is used up.")
                        .color(theme::warning()),
                );
            }
            if ui.small_button("Forget saved answers").clicked() {
                c.clear_cache();
            }
        }
    }

    fn crowdsec_blocklist_settings(&mut self, ui: &mut Ui) {
        crate::views::settings::sub(ui, "Blocklist integration");
        wrap(
            ui,
            widgets::small(
                "Downloads the blocklists you chose in the CrowdSec console as a threat list. \
                 Sends the username and password you enter here to that address over HTTPS, \
                 on the threat list's schedule.",
            ),
        );
        wrap(
            ui,
            widgets::small(
                "In app.crowdsec.net, open Blocklists › Integrations, create a \"Firewall\" \
                 (raw IP list) integration, subscribe it to blocklists, and copy its address, \
                 username and password here. The free Community plan allows 3 blocklists, for \
                 personal use.",
            )
            .color(theme::faint()),
        );
        let state = &mut self.firewall_page.crowdsec;
        let lists = &mut self.prefs.firewall.threat_lists;
        crate::views::settings::field(ui, "Integration address", |ui| {
            ui.add(
                egui::TextEdit::singleline(&mut lists.crowdsec_url)
                    .hint_text("https://admin.api.crowdsec.net/v1/integrations/…/content")
                    .desired_width(380.0),
            );
        });
        if !lists.crowdsec_url.trim().is_empty() {
            match crowdsec::check_blocklist_url(&lists.crowdsec_url) {
                Ok(host) if !crowdsec::is_crowdsec_host(&host) => {
                    ui.label(
                        widgets::small(format!(
                            "{host} is not a crowdsec.net address; your login will be sent there."
                        ))
                        .color(theme::warning()),
                    );
                }
                Ok(_) => {}
                Err(e) => {
                    ui.label(widgets::small(e).color(theme::warning()));
                }
            }
        }
        match state.login_stored.clone() {
            Some(user) => {
                ui.horizontal(|ui| {
                    widgets::dot(ui, theme::ok());
                    ui.label(format!(
                        "Login for \"{user}\" saved in the Windows Credential Manager."
                    ));
                    if ui.small_button("Remove").clicked() {
                        state.login_message = Some(match crowdsec::clear_blocklist_login() {
                            Ok(()) => (true, "Login removed.".to_owned()),
                            Err(e) => (false, e),
                        });
                        state.login_stored = crowdsec::blocklist_user();
                    }
                });
            }
            None => {
                crate::views::settings::field(ui, "Username", |ui| {
                    ui.add(egui::TextEdit::singleline(&mut state.login_user).desired_width(240.0));
                });
                crate::views::settings::field(ui, "Password", |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.login_password)
                            .password(true)
                            .desired_width(240.0),
                    );
                    if ui
                        .add_enabled(
                            !state.login_user.trim().is_empty() && !state.login_password.is_empty(),
                            egui::Button::new("Save login"),
                        )
                        .clicked()
                    {
                        state.login_message = Some(
                            match crowdsec::set_blocklist_login(
                                &state.login_user,
                                &state.login_password,
                            ) {
                                Ok(()) => (true, "Login saved.".to_owned()),
                                Err(e) => (false, e),
                            },
                        );
                        state.login_password.clear();
                        state.login_stored = crowdsec::blocklist_user();
                    }
                });
            }
        }
        if let Some((ok, text)) = &state.login_message {
            ui.label(widgets::small(text.as_str()).color(if *ok {
                theme::ok()
            } else {
                theme::warning()
            }));
        }
        let mut choice = lists.choice(&BLOCKLIST);
        if ui
            .checkbox(
                &mut choice.on,
                "Use the blocklist (shown under Firewall › Threat lists)",
            )
            .changed()
        {
            lists.set_choice(
                &BLOCKLIST,
                FeedChoice {
                    on: choice.on,
                    ..lists.choice(&BLOCKLIST)
                },
            );
        }
    }
}

/// Connected, last sync, counts and problems of the engine link.
fn lapi_status(ui: &mut Ui, status: &lapi::Status, now: u64) {
    ui.horizontal_wrapped(|ui| {
        if status.connected {
            widgets::dot(ui, theme::ok());
            ui.label("Connected");
        } else {
            widgets::dot(ui, theme::warning());
            ui.label("Not connected");
        }
        if let Some(at) = status.last_sync {
            ui.label(widgets::small(format!(
                "· last sync {} ago",
                format::age(now.saturating_sub(at))
            )));
        }
        ui.label(widgets::small(format!(
            "· {} decisions known, {} applied",
            status.known, status.applied
        )));
    });
    if status.dropped > 0 {
        ui.label(
            widgets::small(format!(
                "{} ranges were over the limit of {} and are not blocked.",
                status.dropped,
                lapi::MAX_APPLIED
            ))
            .color(theme::warning()),
        );
    }
    if let Some(e) = &status.error {
        wrap(ui, widgets::small(e.as_str()).color(theme::warning()));
    }
}

/// Alert and Block switches for a list.
fn choice_row(ui: &mut Ui, choice: &mut FeedChoice) {
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(&mut choice.alert, "Alert me")
            .on_hover_text("Raise an alert when a program connects to a listed address.");
        ui.checkbox(&mut choice.block, "Block").on_hover_text(
            "Block listed addresses with the firewall, in and out, until the decision ends.",
        );
    });
}
