//! The router's ports open to the internet, the ping monitor, risky
//! services and Wake-on-LAN: their cards on the Network page, their part
//! of the device detail, and their settings in Settings › Network scan.

use std::net::IpAddr;
use std::sync::Arc;

use eframe::egui::{self, Align, Color32, Layout, RichText, Sense, Ui};
use wiresight_collect::alerting::{External, ExternalKind};
use wiresight_collect::discovery::guard::igd::{RouterReport, UpnpState};
use wiresight_collect::discovery::guard::pings::{PingHistory, RECENT_SECS};
use wiresight_collect::discovery::guard::risks::{self, Finding};
use wiresight_collect::discovery::guard::{WatchScope, wol};
use wiresight_collect::discovery::{
    DeviceView, Guard, GuardConfig, GuardEvent, GuardView, NetworkView,
};
use wiresight_core::Severity;

use super::{ago, clock, field, notice, sub};
use crate::app::App;
use crate::format;
use crate::theme;
use crate::widgets::{self, card};

/// The guard service and what the page keeps between frames.
#[derive(Debug)]
pub(crate) struct GuardPage {
    guard: Option<Guard>,
    start_error: Option<String>,
    applied: GuardConfig,
    view: Arc<GuardView>,
    /// Network view generation and watched devices last handed over.
    fed: (u64, Vec<String>),
    /// Device whose wake-up waits for the user to confirm.
    confirm_wake: Option<String>,
    /// Days shown by the ping chart: 1, 7 or 30.
    chart_days: u64,
}

impl GuardPage {
    pub(crate) fn new(ctx: &egui::Context, prefs: &crate::prefs::Prefs) -> Self {
        let config = prefs.discovery.guard.clone();
        let dir = (prefs.discovery.history_days > 0)
            .then(wiresight_collect::data_dir)
            .flatten();
        let ctx = ctx.clone();
        let (guard, start_error) =
            match Guard::spawn_in(config.clone(), dir, move || ctx.request_repaint()) {
                Ok(g) => (Some(g), None),
                Err(e) => (None, Some(e.to_string())),
            };
        GuardPage {
            guard,
            start_error,
            applied: config,
            view: Arc::default(),
            fed: (u64::MAX, Vec::new()),
            confirm_wake: None,
            chart_days: 1,
        }
    }

    /// Devices whose going away the ping monitor reports, so the slower
    /// check from discovery sightings can leave them alone.
    pub(crate) fn pinged_alerting(&self, config: &GuardConfig) -> Vec<String> {
        if !config.monitor || !config.notify_down_up {
            return Vec::new();
        }
        self.view
            .links
            .iter()
            .filter(|(_, l)| l.alerting && l.answering)
            .map(|(k, _)| k.clone())
            .collect()
    }
}

fn severity_color(severity: Severity) -> Color32 {
    theme::severity_color(severity)
}

fn severity_word(severity: Severity) -> &'static str {
    match severity {
        Severity::Alert => "High risk",
        Severity::Warning => "Worth fixing",
        Severity::Notice => "Good to know",
    }
}

/// "99.8%"
fn percent(value: f32) -> String {
    if value >= 99.95 || value <= 0.05 {
        format!("{value:.0}%")
    } else {
        format!("{value:.1}%")
    }
}

fn lease_text(secs: u32) -> String {
    if secs == 0 {
        "permanent".into()
    } else {
        format!("{} left", format::age(u64::from(secs)))
    }
}

fn device_label(view: &NetworkView, ip: IpAddr) -> Option<(String, String)> {
    let d = view.devices.iter().find(|d| d.device.has_ip(ip))?;
    let name = d.name.clone().unwrap_or_else(|| ip.to_string());
    Some((d.device.key.clone(), name))
}

/// Settings for the router check, the ping monitor, risk checks and
/// Wake-on-LAN, drawn inside Settings › Network scan.
pub(crate) fn guard_settings(ui: &mut Ui, config: &mut GuardConfig) {
    sub(ui, "Router: ports open to the internet");
    ui.checkbox(
        &mut config.router_check,
        "Ask the router which ports it has opened to the internet (UPnP)",
    )
    .on_hover_text(
        "Many routers let devices open ports to the internet by themselves (UPnP). \
         Wiresight asks your router for that list. It only reads it: nothing is ever added \
         or removed, and only the router's own address is contacted.",
    );
    ui.add_enabled_ui(config.router_check, |ui| {
        field(ui, "Check every", |ui| {
            let (low, high) = GuardConfig::ROUTER_MINUTES;
            ui.add(
                egui::DragValue::new(&mut config.router_every_minutes)
                    .range(low..=high)
                    .suffix(" min"),
            );
        });
        ui.checkbox(
            &mut config.notify_new_mapping,
            "Alert when the router opens a new port to the internet",
        );
    });

    sub(ui, "Ping monitor");
    ui.checkbox(
        &mut config.monitor,
        "Ping watched devices regularly to chart their response time and uptime",
    )
    .on_hover_text(
        "One small ping per device each time. Only devices on your own network are pinged. \
         Mark a device with \u{201c}Watch this device\u{201d} in its details to add it.",
    );
    ui.add_enabled_ui(config.monitor, |ui| {
        field(ui, "Ping every", |ui| {
            let (low, high) = GuardConfig::MONITOR_SECS;
            ui.add(
                egui::DragValue::new(&mut config.monitor_every_secs)
                    .range(low..=high)
                    .suffix(" s"),
            );
        });
        ui.label(widgets::muted("Which devices"));
        for scope in WatchScope::ALL {
            ui.radio_value(&mut config.watch, scope, scope.label());
        }
        field(ui, "Keep hourly summaries for", |ui| {
            ui.add(
                egui::DragValue::new(&mut config.monitor_days)
                    .range(1..=366)
                    .suffix(" days"),
            );
        });
        ui.label(widgets::small(
            "Every ping of the last 24 hours is kept; older ones are summed up per hour.",
        ));
        ui.checkbox(
            &mut config.notify_down_up,
            "Alert when a watched device stops answering or comes back",
        );
        ui.add_enabled_ui(config.notify_down_up, |ui| {
            field(ui, "Down after", |ui| {
                ui.add(
                    egui::DragValue::new(&mut config.down_after)
                        .range(1..=60)
                        .suffix(" missed pings"),
                );
            });
            field(ui, "Back after", |ui| {
                ui.add(
                    egui::DragValue::new(&mut config.up_after)
                        .range(1..=60)
                        .suffix(" answers"),
                );
            });
            let every = config.monitor_every().as_secs();
            ui.label(widgets::small(format!(
                "So a device counts as down after about {} without an answer. Raise it if \
                 a device that naps (a phone) gives false alarms.",
                format::age(every * u64::from(config.down_after.clamp(1, 60)))
            )));
        });
    });

    sub(ui, "Risky services");
    ui.checkbox(
        &mut config.risks,
        "Point out risky services on devices (from port scans and the router check)",
    )
    .on_hover_text(
        "Looks at what is already known, such as the open ports found by port scans. \
         Sends nothing by itself.",
    );
    ui.add_enabled_ui(config.risks, |ui| {
        for rule in risks::RULES {
            let mut on = !config.disabled_rules.contains(rule.id);
            if ui
                .checkbox(&mut on, rule.name)
                .on_hover_text(rule.why)
                .changed()
            {
                if on {
                    config.disabled_rules.remove(rule.id);
                } else {
                    config.disabled_rules.insert(rule.id.to_owned());
                }
            }
        }
        ui.checkbox(&mut config.notify_risks, "Alert when a new risk is found");
    });

    sub(ui, "Wake-on-LAN");
    field(ui, "Send wake-up packets to port", |ui| {
        for port in wol::PORTS {
            ui.radio_value(&mut config.wol_port, port, port.to_string());
        }
    });
    ui.label(widgets::small(
        "Port 9 works for almost every device; try 7 if one does not wake. Packets only go \
         to the network the device was seen on.",
    ));
}

impl App {
    /// Runs every frame: hand the guard what it needs, apply settings, and
    /// raise its alerts.
    pub(crate) fn guard_tick(&mut self) {
        let config = self.prefs.discovery.guard.clone();
        let page = &mut self.network_page.guard;
        let Some(guard) = &page.guard else {
            return;
        };
        if config != page.applied {
            guard.set_config(config.clone());
            page.applied = config.clone();
        }
        let net = &self.network_page.view;
        let watched = &self.prefs.alerts.watched_devices;
        if page.fed.0 != net.generation || page.fed.1 != *watched {
            guard.set_inputs(net.clone(), watched.clone());
            page.fed = (net.generation, watched.clone());
        }
        page.view = guard.view();
        let events = guard.take_events();
        if events.is_empty() {
            return;
        }
        let alerts: Vec<External> = events
            .iter()
            .filter_map(|(_, e)| {
                let kind = match e {
                    GuardEvent::PortMappingAdded { .. } if config.notify_new_mapping => {
                        ExternalKind::RouterPortMapping
                    }
                    GuardEvent::DeviceDown { .. } | GuardEvent::DeviceUp { .. }
                        if config.notify_down_up =>
                    {
                        ExternalKind::DeviceOnlineOffline
                    }
                    GuardEvent::RiskFound { .. } if config.notify_risks => {
                        ExternalKind::RiskyService
                    }
                    _ => return None,
                };
                Some(External {
                    kind,
                    subject: e.title(),
                    message: e.detail(),
                    pid: None,
                    exe: None,
                })
            })
            .collect();
        if let Some(discovery) = &self.network_page.discovery {
            discovery.record_events(events);
        }
        for alert in alerts {
            self.raise_alert(alert);
        }
    }

    /// The "Network risks" and "Router" cards above the device list.
    pub(crate) fn guard_cards(&mut self, ui: &mut Ui, view: &NetworkView) {
        if let Some(e) = &self.network_page.guard.start_error {
            notice(
                ui,
                theme::warning(),
                "Router check and ping monitor could not start",
                e,
            );
            ui.add_space(6.0);
            return;
        }
        let config = self.prefs.discovery.guard.clone();
        let guard = self.network_page.guard.view.clone();
        let mut open = None;
        if config.risks {
            self.risks_card(ui, view, &guard, &mut open);
            ui.add_space(6.0);
        }
        if config.router_check || !guard.routers.is_empty() {
            self.router_card(ui, view, &guard, &mut open);
            ui.add_space(6.0);
        }
        if let Some(key) = open {
            self.network_page.selected = Some(key);
        }
    }

    fn risks_card(
        &mut self,
        ui: &mut Ui,
        view: &NetworkView,
        guard: &GuardView,
        open: &mut Option<String>,
    ) {
        let active: Vec<&Finding> = guard.findings.iter().filter(|f| !f.dismissed).collect();
        let count = |s: Severity| active.iter().filter(|f| f.severity == s).count();
        let (high, medium, low) = (
            count(Severity::Alert),
            count(Severity::Warning),
            count(Severity::Notice),
        );
        let worst = active.iter().map(|f| f.severity).max();
        let title = if active.is_empty() {
            "Network risks: nothing found".to_owned()
        } else {
            let mut parts = Vec::new();
            for (n, word) in [
                (high, "high"),
                (medium, "worth fixing"),
                (low, "good to know"),
            ] {
                if n > 0 {
                    parts.push(format!("{n} {word}"));
                }
            }
            format!("Network risks: {}", parts.join(", "))
        };
        let color = worst.map_or(theme::ok(), severity_color);
        egui::CollapsingHeader::new(widgets::strong(title).color(color))
            .id_salt("guard-risks")
            .default_open(high > 0)
            .show(ui, |ui| {
                card(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    if active.is_empty() {
                        ui.add(
                            egui::Label::new(widgets::muted(
                                "No risky services found in what is known. Port scans tell \
                                 more: scan a device's ports, or turn on \u{201c}Also scan \
                                 every device's ports\u{201d} in Settings.",
                            ))
                            .wrap(),
                        );
                    }
                    let mut sorted = active.clone();
                    sorted.sort_by_key(|f| std::cmp::Reverse(f.severity));
                    for f in sorted.iter().take(12) {
                        let name = view
                            .device(&f.device)
                            .map(|d| {
                                d.name.clone().unwrap_or_else(|| {
                                    d.device.ip.map_or(f.device.clone(), |ip| ip.to_string())
                                })
                            })
                            .unwrap_or_else(|| f.device.clone());
                        ui.horizontal(|ui| {
                            widgets::dot(ui, severity_color(f.severity));
                            ui.add(egui::Label::new(format!("{} · {name}", f.title)).truncate())
                                .on_hover_text(format!("{}\n\nWhat to do: {}", f.why, f.todo));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.link("Show device").clicked() {
                                    *open = Some(f.device.clone());
                                }
                            });
                        });
                    }
                    if sorted.len() > 12 {
                        ui.label(widgets::small(format!(
                            "and {} more; each device's details list its own.",
                            sorted.len() - 12
                        )));
                    }
                    let ignored = guard.findings.len() - active.len();
                    if ignored > 0 {
                        ui.label(widgets::small(format!(
                            "{ignored} you chose to ignore are not counted."
                        )));
                    }
                });
            });
    }

    fn router_card(
        &mut self,
        ui: &mut Ui,
        view: &NetworkView,
        guard: &GuardView,
        open: &mut Option<String>,
    ) {
        let now = App::wall_clock();
        let mappings: usize = guard.routers.iter().map(|r| r.mappings.len()).sum();
        let risky: usize = guard.routers.iter().map(|r| r.risky().count()).sum();
        let upnp = guard.routers.iter().any(|r| r.state == UpnpState::On);
        let title = match (guard.routers.is_empty(), upnp) {
            (true, _) => "Router: ports open to the internet (not checked yet)".to_owned(),
            (false, false) => "Router: UPnP is off, no ports opened by devices".to_owned(),
            (false, true) => format!(
                "Router: {mappings} port{} open to the internet{}",
                if mappings == 1 { "" } else { "s" },
                if risky > 0 {
                    format!(", {risky} risky")
                } else {
                    String::new()
                }
            ),
        };
        let color = if risky > 0 {
            theme::alert()
        } else if upnp {
            theme::warning()
        } else {
            theme::text()
        };
        let mut check = false;
        egui::CollapsingHeader::new(widgets::strong(title).color(color))
            .id_salt("guard-router")
            .default_open(risky > 0)
            .show(ui, |ui| {
                card(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        if guard.router_busy {
                            ui.spinner();
                            ui.label(widgets::muted("Asking the router…"));
                        } else if ui
                            .button("Check now")
                            .on_hover_text(
                                "Read the router's list again. Nothing is changed on the router.",
                            )
                            .clicked()
                        {
                            check = true;
                        }
                    });
                    if guard.routers.is_empty() {
                        ui.add(
                            egui::Label::new(widgets::muted(
                                "Wiresight asks your router which ports it has opened to the \
                                 internet. It only reads the list; nothing is changed.",
                            ))
                            .wrap(),
                        );
                    }
                    for report in &guard.routers {
                        router_report(ui, view, report, now, open);
                    }
                });
            });
        if check && let Some(g) = &self.network_page.guard.guard {
            g.check_router();
        }
    }

    /// The device detail's part: risks, pings, router forwards and Wake.
    pub(crate) fn guard_detail(
        &mut self,
        ui: &mut Ui,
        view: &NetworkView,
        entry: &DeviceView,
        now: u64,
    ) {
        let d = &entry.device;
        if d.this_pc {
            return;
        }
        let guard = self.network_page.guard.view.clone();
        let config = self.prefs.discovery.guard.clone();

        // Risks.
        let findings: Vec<&Finding> = guard.findings_for(&d.key).collect();
        let mut dismiss = None;
        if config.risks && !findings.is_empty() {
            widgets::caption(ui, "Risks");
            for f in findings.iter().filter(|f| !f.dismissed) {
                let color = severity_color(f.severity);
                notice(
                    ui,
                    color,
                    &format!("{} · {}", f.title, severity_word(f.severity)),
                    &format!("{}\n\nWhat to do: {}", f.why, f.todo),
                );
                ui.horizontal(|ui| {
                    if ui
                        .small_button("I know, ignore this")
                        .on_hover_text("Hide this finding for this device and stop alerting on it")
                        .clicked()
                    {
                        dismiss = Some((f.key(), true));
                    }
                });
                ui.add_space(4.0);
            }
            let ignored: Vec<&&Finding> = findings.iter().filter(|f| f.dismissed).collect();
            if !ignored.is_empty() {
                egui::CollapsingHeader::new(widgets::small(format!("{} ignored", ignored.len())))
                    .id_salt(("guard-ignored", &d.key))
                    .show(ui, |ui| {
                        for f in ignored {
                            ui.horizontal(|ui| {
                                ui.label(widgets::small(f.title.as_str()));
                                if ui.small_button("Show again").clicked() {
                                    dismiss = Some((f.key(), false));
                                }
                            });
                        }
                    });
            }
            ui.add_space(8.0);
        }
        if let (Some((key, on)), Some(g)) = (dismiss, &self.network_page.guard.guard) {
            g.dismiss(&key, on);
        }

        // Ports the router forwards here.
        let forwards: Vec<_> = guard
            .routers
            .iter()
            .flat_map(|r| r.mappings.iter())
            .filter(|m| m.internal_ip.is_some_and(|ip| d.has_ip(ip)))
            .collect();
        if !forwards.is_empty() {
            widgets::caption(ui, "Open to the internet");
            ui.add(
                egui::Label::new(widgets::small(
                    "The router forwards these internet ports to this device, so anyone on \
                     the internet can try to connect.",
                ))
                .wrap(),
            );
            for m in forwards.iter().take(16) {
                let risk = m.risk();
                let line = format!(
                    "Internet port {} ({}) → port {}{}",
                    m.external_port,
                    m.protocol,
                    m.internal_port,
                    if m.description.is_empty() {
                        String::new()
                    } else {
                        format!(" · {}", m.description)
                    }
                );
                let text = RichText::new(line).size(12.5).color(if risk.is_some() {
                    theme::alert()
                } else {
                    theme::text()
                });
                let response = ui.add(egui::Label::new(text).truncate());
                if let Some(why) = risk {
                    response.on_hover_text(format!("Risky: {why}"));
                }
            }
            ui.add_space(8.0);
        }

        self.ping_section(ui, entry, &guard, &config, now);
        self.wake_section(ui, view, entry, &guard, &config, now);
    }

    fn ping_section(
        &mut self,
        ui: &mut Ui,
        entry: &DeviceView,
        guard: &GuardView,
        config: &GuardConfig,
        now: u64,
    ) {
        let d = &entry.device;
        widgets::caption(ui, "Response time and uptime");
        let link = guard.links.get(&d.key).copied();
        let history = self
            .network_page
            .guard
            .guard
            .as_ref()
            .and_then(|g| g.history(&d.key));
        if !config.monitor {
            ui.label(widgets::small(
                "The ping monitor is off (Settings › Network scan).",
            ));
            if history.is_none() {
                ui.add_space(8.0);
                return;
            }
        } else if link.is_none() {
            let marked = self.prefs.alerts.watched_devices.contains(&d.key);
            let in_scope = marked
                || (d.gateway && config.watch != WatchScope::Marked)
                || (entry.online && config.watch == WatchScope::AllOnline);
            let why = if d.ip.is_none_or(|ip| !ip.is_ipv4()) {
                "Only devices with an IPv4 address can be pinged."
            } else if in_scope {
                "Waiting for the first ping…"
            } else {
                match config.watch {
                    WatchScope::AllOnline => {
                        "Devices are pinged while they are online, and always when you watch \
                         them (tick \u{201c}Watch this device\u{201d} above)."
                    }
                    _ => {
                        "Tick \u{201c}Watch this device\u{201d} above to ping it every so often \
                         and chart its response time and uptime here."
                    }
                }
            };
            ui.add(egui::Label::new(widgets::small(why)).wrap());
        }
        if let Some(link) = link {
            ui.horizontal(|ui| {
                let (color, text) = match link.up {
                    Some(true) => (theme::ok(), "Answering pings".to_owned()),
                    Some(false) => (
                        theme::warning(),
                        format!("Not answering since {}", clock(link.since, now)),
                    ),
                    None if link.last.is_some_and(|s| s.1.is_some()) => {
                        (theme::ok(), "Answering pings".to_owned())
                    }
                    None => (theme::faint(), "Pinging…".to_owned()),
                };
                widgets::dot(ui, color);
                ui.label(RichText::new(text).color(color));
                if let Some(sample) = link.last {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let last = match sample.1 {
                            Some(ms) => format!("{ms} ms, {}", ago(now, sample.0)),
                            None => format!("no answer, {}", ago(now, sample.0)),
                        };
                        ui.label(widgets::small(last));
                    });
                }
            });
            if !link.answering && link.up == Some(false) {
                ui.add(
                    egui::Label::new(widgets::small(
                        "It has not answered a ping in the last day. Some devices (many \
                         phones, and PCs with a strict firewall) never answer pings.",
                    ))
                    .wrap(),
                );
            }
        }
        let Some(history) = history.filter(|h| !h.is_empty()) else {
            ui.add_space(8.0);
            return;
        };
        ui.horizontal(|ui| {
            let page = &mut self.network_page.guard;
            ui.selectable_value(&mut page.chart_days, 1, "24 hours");
            ui.selectable_value(&mut page.chart_days, 7, "7 days");
            ui.selectable_value(&mut page.chart_days, 30, "30 days");
        });
        let days = self.network_page.guard.chart_days.clamp(1, 30);
        let from = now.saturating_sub(days * 86_400);
        ping_chart(ui, &history, from, now, days);
        let mut parts = Vec::new();
        let mut counted = 0;
        for (label, secs) in [
            ("24 h", RECENT_SECS),
            ("7 days", 7 * 86_400),
            ("30 days", 30 * 86_400),
        ] {
            let tally = history.tally(now.saturating_sub(secs));
            // A longer period with no more pings says nothing new.
            if tally.sent == counted {
                continue;
            }
            counted = tally.sent;
            if let Some(pct) = tally.availability() {
                parts.push(format!("{} over {label}", percent(pct)));
            }
        }
        if !parts.is_empty() {
            ui.label(format!("Answered {}", parts.join(" · ")))
                .on_hover_text("Share of pings answered: the device's availability");
        }
        if let Some(avg) = history.tally(from).avg_ms() {
            ui.label(widgets::small(format!(
                "Average response {avg:.1} ms over the period shown"
            )));
        }
        ui.add_space(8.0);
    }

    fn wake_section(
        &mut self,
        ui: &mut Ui,
        view: &NetworkView,
        entry: &DeviceView,
        guard: &GuardView,
        config: &GuardConfig,
        now: u64,
    ) {
        let d = &entry.device;
        let Some(mac) = d.mac.filter(|m| m.is_unicast()) else {
            return;
        };
        widgets::caption(ui, "Wake-on-LAN");
        let port = config.wake_port();
        let confirming = self.network_page.guard.confirm_wake.as_deref() == Some(d.key.as_str());
        let mut result = None;
        if confirming {
            let target = wol::wake_target(d, &view.networks);
            match &target {
                Ok((_, broadcast)) => notice(
                    ui,
                    theme::accent(),
                    "Send a wake-up packet?",
                    &format!(
                        "Wiresight sends a small \u{201c}magic packet\u{201d} for {mac} to every \
                         device on this network ({broadcast}, port {port}). Only this device \
                         reacts, and only if Wake-on-LAN is turned on in its settings (often \
                         in the BIOS or the network adapter's power options) and it is \
                         plugged in."
                    ),
                ),
                Err(e) => notice(ui, theme::warning(), "Cannot wake it from here", e),
            }
            ui.horizontal(|ui| {
                if target.is_ok() && ui.button("Send").clicked() {
                    result = Some(
                        self.network_page
                            .guard
                            .guard
                            .as_ref()
                            .map_or(Err("Not running.".to_owned()), |g| {
                                g.wake(d, &view.networks, port)
                            }),
                    );
                }
                if ui.button("Cancel").clicked() {
                    self.network_page.guard.confirm_wake = None;
                }
            });
        } else {
            ui.horizontal(|ui| {
                if ui
                    .button("Wake…")
                    .on_hover_text("Turn on a sleeping or switched-off device over the network")
                    .clicked()
                {
                    self.network_page.guard.confirm_wake = Some(d.key.clone());
                }
                if let Some(at) = guard.woken.get(&d.key) {
                    ui.label(widgets::small(format!(
                        "You last woke it {}",
                        ago(now, *at)
                    )));
                }
            });
            ui.add(
                egui::Label::new(widgets::small(
                    "Works only if the device has Wake-on-LAN turned on and is connected by \
                     cable or supports it over Wi-Fi.",
                ))
                .wrap(),
            );
        }
        if let Some(result) = result {
            self.network_page.guard.confirm_wake = None;
            match result {
                Ok(text) => self.notify(text),
                Err(e) => self.notify(e),
            }
        }
        ui.add_space(8.0);
    }
}

fn router_report(
    ui: &mut Ui,
    view: &NetworkView,
    report: &RouterReport,
    now: u64,
    open: &mut Option<String>,
) {
    let gateway = report
        .gateway
        .map_or("Router".to_owned(), |g| g.to_string());
    let name = report
        .model
        .as_deref()
        .map_or(String::new(), |m| format!(" · {m}"));
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(widgets::strong(format!("{gateway}{name}")));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(widgets::small(format!("checked {}", ago(now, report.at))));
        });
    });
    let (color, text) = match report.state {
        UpnpState::On => (
            theme::warning(),
            "UPnP is on. It lets programs and gadgets on your network open ports to the \
             internet by themselves, without asking you. Handy for game consoles and video \
             calls, but malware uses it too. If nothing you use needs it, turn it off in the \
             router's settings.",
        ),
        UpnpState::Off => (
            theme::ok(),
            "The router did not answer a UPnP request, so UPnP is off (or hidden). Devices \
             cannot open ports to the internet by themselves; only port forwards set up by \
             hand in the router's settings exist, and those are not listed here.",
        ),
        UpnpState::NoService => (
            theme::muted(),
            "The router answers UPnP but offers no way to open ports through it.",
        ),
        UpnpState::Unknown => (theme::faint(), "Not checked yet."),
    };
    ui.add(egui::Label::new(RichText::new(text).color(color).size(12.5)).wrap());
    let mut facts = Vec::new();
    if let Some(ip) = &report.external_ip {
        facts.push(format!("Internet address {ip}"));
    }
    if let Some(status) = &report.status {
        facts.push(status.clone());
    }
    if let Some(up) = report.uptime_secs {
        facts.push(format!("up {}", format::age(up)));
    }
    if !facts.is_empty() {
        ui.label(widgets::small(facts.join(" · ")));
    }
    if let Some(e) = &report.error {
        ui.label(widgets::small(e.as_str()).color(theme::warning()));
    }
    if report.state != UpnpState::On {
        return;
    }
    if report.mappings.is_empty() {
        ui.label(widgets::muted(
            "No ports are open to the internet through UPnP.",
        ));
        return;
    }
    egui::Grid::new(("guard-mappings", gateway.as_str()))
        .num_columns(6)
        .spacing([14.0, 4.0])
        .striped(true)
        .show(ui, |ui| {
            for heading in [
                "Internet port",
                "Protocol",
                "Goes to",
                "Description",
                "Lease",
                "On",
            ] {
                ui.label(widgets::small(heading));
            }
            ui.end_row();
            for m in &report.mappings {
                let risk = m.risk();
                let color = if risk.is_some() {
                    theme::alert()
                } else {
                    theme::text()
                };
                let port = ui.label(
                    RichText::new(m.external_port.to_string())
                        .monospace()
                        .color(color),
                );
                if let Some(why) = risk {
                    port.on_hover_text(format!("Risky: {why}"));
                }
                ui.label(m.protocol.as_str());
                let target = format!("{}:{}", m.internal_client, m.internal_port);
                match m.internal_ip.and_then(|ip| device_label(view, ip)) {
                    Some((key, name)) => {
                        if ui
                            .link(format!("{name} ({target})"))
                            .on_hover_text("Show this device")
                            .clicked()
                        {
                            *open = Some(key);
                        }
                    }
                    None => {
                        ui.label(RichText::new(target).monospace());
                    }
                }
                ui.add(
                    egui::Label::new(if m.description.is_empty() {
                        widgets::muted("–")
                    } else {
                        RichText::new(m.description.as_str())
                    })
                    .truncate(),
                );
                ui.label(widgets::small(lease_text(m.lease_secs)));
                ui.label(if m.enabled {
                    RichText::new("yes")
                } else {
                    widgets::muted("no")
                });
                ui.end_row();
            }
        });
    if !report.complete {
        ui.label(widgets::small("The list may be incomplete."));
    }
}

/// Response time over time, with lost pings marked. A day shows every
/// ping; longer spans show hourly averages and the share lost.
fn ping_chart(ui: &mut Ui, history: &PingHistory, from: u64, now: u64, days: u64) {
    let width = ui.available_width().max(120.0);
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 96.0), Sense::hover());
    let painter = ui.painter_at(rect);
    let plot = egui::Rect::from_min_max(rect.min, egui::pos2(rect.right(), rect.bottom() - 14.0));
    painter.rect_filled(plot, 4.0, theme::card());
    let span = now.saturating_sub(from).max(1) as f32;
    let x = |t: u64| plot.left() + (t.clamp(from, now) - from) as f32 / span * plot.width();

    // (time, round trip, lost share) points.
    let mut points: Vec<(u64, Option<f32>, f32)> = Vec::new();
    if days <= 1 {
        for s in history.recent.iter().filter(|s| s.0 >= from) {
            points.push((
                s.0,
                s.1.map(f32::from),
                if s.1.is_none() { 1.0 } else { 0.0 },
            ));
        }
    } else {
        let mut hours: std::collections::BTreeMap<u64, (u32, u32, u64)> = Default::default();
        for h in history.hourly.iter().filter(|h| h.start + 3600 > from) {
            let e = hours.entry(h.start).or_default();
            e.0 += h.sent;
            e.1 += h.lost;
            e.2 += h.sum_ms;
        }
        for s in history.recent.iter().filter(|s| s.0 >= from) {
            let e = hours.entry(s.0 - s.0 % 3600).or_default();
            e.0 += 1;
            match s.1 {
                Some(ms) => e.2 += u64::from(ms),
                None => e.1 += 1,
            }
        }
        for (start, (sent, lost, sum)) in hours {
            let answered = sent.saturating_sub(lost);
            let avg = (answered > 0).then(|| sum as f32 / answered as f32);
            let share = if sent > 0 {
                lost as f32 / sent as f32
            } else {
                0.0
            };
            points.push((start + 1800, avg, share));
        }
    }
    let peak = points
        .iter()
        .filter_map(|p| p.1)
        .fold(0.0f32, f32::max)
        .max(4.0)
        * 1.2;
    let y = |ms: f32| plot.bottom() - (ms / peak).clamp(0.0, 1.0) * (plot.height() - 6.0) - 3.0;
    // Lost pings: red marks from the bottom.
    for &(t, _, share) in &points {
        if share > 0.0 {
            let px = x(t);
            let top = plot.bottom() - share.clamp(0.15, 1.0) * plot.height();
            painter.line_segment(
                [egui::pos2(px, plot.bottom()), egui::pos2(px, top)],
                egui::Stroke::new(1.5, theme::alert().gamma_multiply(0.6)),
            );
        }
    }
    // The round trip, broken where pings were lost.
    let mut line: Vec<egui::Pos2> = Vec::new();
    let stroke = egui::Stroke::new(1.5, theme::accent());
    for &(t, ms, _) in &points {
        match ms {
            Some(ms) => line.push(egui::pos2(x(t), y(ms))),
            None => {
                if line.len() > 1 {
                    painter.add(egui::Shape::line(std::mem::take(&mut line), stroke));
                }
                line.clear();
            }
        }
    }
    if line.len() > 1 {
        painter.add(egui::Shape::line(line, stroke));
    } else if let Some(&p) = line.first() {
        painter.circle_filled(p, 2.0, theme::accent());
    }
    let font = egui::FontId::proportional(10.5);
    painter.text(
        plot.left_top() + egui::vec2(4.0, 2.0),
        egui::Align2::LEFT_TOP,
        format!("{peak:.0} ms"),
        font.clone(),
        theme::faint(),
    );
    painter.text(
        egui::pos2(plot.left(), rect.bottom()),
        egui::Align2::LEFT_BOTTOM,
        clock(from, now),
        font.clone(),
        theme::faint(),
    );
    painter.text(
        egui::pos2(plot.right(), rect.bottom()),
        egui::Align2::RIGHT_BOTTOM,
        "now",
        font,
        theme::faint(),
    );
    if let Some(pos) = response.hover_pos()
        && plot.contains(pos)
    {
        let t = from + (((pos.x - plot.left()) / plot.width()).clamp(0.0, 1.0) * span) as u64;
        if let Some(&(at, ms, share)) = points.iter().min_by_key(|p| p.0.abs_diff(t)) {
            let value = match (ms, days <= 1) {
                (Some(ms), true) => format!("{ms:.0} ms"),
                (None, true) => "no answer".to_owned(),
                (Some(ms), false) => format!("{ms:.1} ms average, {} lost", percent(share * 100.0)),
                (None, false) => "no answers".to_owned(),
            };
            painter.line_segment(
                [
                    egui::pos2(x(at), plot.top()),
                    egui::pos2(x(at), plot.bottom()),
                ],
                egui::Stroke::new(1.0, theme::text().gamma_multiply(0.5)),
            );
            widgets::hover_tip(
                &painter,
                plot,
                x(at),
                format!("{}: {value}", clock(at, now)),
            );
        }
    }
}
