//! Network: devices on the local network, and an audit of open ports on this
//! PC and on those devices.

use std::cmp::Ordering;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use eframe::egui::{self, Align, Color32, Frame, Layout, Margin, RichText, Sense, Ui};
use egui_extras::TableBuilder;
use wiresight_collect::discovery::audit::port_note;
use wiresight_collect::discovery::oui::REGISTRY_URL;
use wiresight_collect::discovery::{
    self, AutoMode, Config, DeviceKind, DeviceView, Discovery, Event, Exposure, Intensity,
    ListeningPort, LocalNetwork, NetworkView, OuiSource, PortPreset, ProgressView, Risk,
};
use wiresight_core::{Protocol, Severity};

use crate::app::App;
use crate::columns::TableColumn;
use crate::format;
use crate::theme::{self, icon};
use crate::views::table::{self, ROW_HEIGHT, directed, text_cmp};
use crate::widgets::{self, card};
use wiresight_collect::alerting::{External, ExternalKind};
use wiresight_collect::discovery::Session;
use wiresight_collect::monitors::devices::DeviceNow;
use wiresight_collect::quality::time::{self as qtime, WEEKDAYS};

/// The parts of the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Devices,
    ThisPc,
    Changes,
    Networks,
}

/// Columns of the device table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DevCol {
    Status,
    Ip,
    Name,
    Vendor,
    Mac,
    Kind,
    State,
    FirstSeen,
    LastSeen,
    Ports,
}

impl TableColumn for DevCol {
    const ALL: &'static [DevCol] = &[
        DevCol::Status,
        DevCol::Ip,
        DevCol::Name,
        DevCol::Vendor,
        DevCol::Mac,
        DevCol::Kind,
        DevCol::State,
        DevCol::FirstSeen,
        DevCol::LastSeen,
        DevCol::Ports,
    ];

    fn label(self) -> &'static str {
        match self {
            DevCol::Status => "Status",
            DevCol::Ip => "Address",
            DevCol::Name => "Name",
            DevCol::Vendor => "Maker",
            DevCol::Mac => "Hardware address",
            DevCol::Kind => "Type",
            DevCol::State => "Online",
            DevCol::FirstSeen => "First seen",
            DevCol::LastSeen => "Last seen",
            DevCol::Ports => "Open ports",
        }
    }

    fn heading(self) -> &'static str {
        match self {
            DevCol::Status => "",
            DevCol::Mac => "MAC",
            other => other.label(),
        }
    }

    fn describe(self) -> &'static str {
        match self {
            DevCol::Status => "Green when the device was seen recently",
            DevCol::Ip => "IP address on your network",
            DevCol::Name => "Your name for it, or the name it gives itself",
            DevCol::Vendor => "Manufacturer, from the hardware address",
            DevCol::Mac => "Hardware (MAC) address",
            DevCol::Kind => "What the device probably is, and how sure that guess is",
            DevCol::State => "Online now (and for how long), or when it was last seen",
            DevCol::FirstSeen => "When Wiresight first saw it",
            DevCol::LastSeen => "When Wiresight last saw it",
            DevCol::Ports => "Ports that answered the latest port scan",
        }
    }

    fn width(self) -> f32 {
        match self {
            DevCol::Status => 26.0,
            DevCol::Ip => 130.0,
            DevCol::Name => 190.0,
            DevCol::Vendor => 140.0,
            DevCol::Mac => 140.0,
            DevCol::Kind => 170.0,
            DevCol::State => 170.0,
            DevCol::FirstSeen | DevCol::LastSeen => 96.0,
            DevCol::Ports => 90.0,
        }
    }

    fn numeric(self) -> bool {
        matches!(
            self,
            DevCol::FirstSeen | DevCol::LastSeen | DevCol::Ports | DevCol::State
        )
    }
}

/// State of this feature kept by the app: background services, results
/// and anything the page needs between frames.
#[derive(Debug)]
pub(crate) struct Page {
    discovery: Option<Discovery>,
    start_error: Option<String>,
    /// Settings last handed to the service.
    applied: Config,
    view: Arc<NetworkView>,
    tab: Tab,
    sort: (DevCol, bool),
    /// Key of the device shown in the detail panel.
    selected: Option<String>,
    preset: PortPreset,
    custom_ports: String,
    /// Addresses typed for a port scan.
    targets: String,
    target_error: Option<String>,
    /// Device being renamed, and the text so far.
    rename: Option<(String, String)>,
    /// Id of the newest event already announced.
    announced: Option<u64>,
    anomalies_only: bool,
    /// Days shown by the "Seen online" strip: 1 or 7.
    presence_days: u64,
    /// The Changes tab shows only this device's changes.
    changes_device: Option<String>,
    /// The Changes tab also lists devices coming online and going offline.
    comings_and_goings: bool,
}

impl Page {
    pub(crate) fn new(ctx: &egui::Context, prefs: &crate::prefs::Prefs) -> Self {
        let config = prefs.discovery.clone();
        let ctx = ctx.clone();
        let (discovery, start_error) = match Discovery::spawn(config.clone(), move || {
            ctx.request_repaint();
        }) {
            Ok(d) => (Some(d), None),
            Err(e) => (None, Some(e.to_string())),
        };
        Page {
            discovery,
            start_error,
            preset: config.preset,
            custom_ports: config.custom_ports.clone(),
            applied: config,
            view: Arc::default(),
            tab: Tab::Devices,
            sort: (DevCol::Ip, false),
            selected: None,
            targets: String::new(),
            target_error: None,
            rename: None,
            announced: None,
            anomalies_only: false,
            presence_days: 1,
            changes_device: None,
            comings_and_goings: false,
        }
    }
}

fn ago(now: u64, at: u64) -> String {
    if at == 0 {
        "–".into()
    } else if now <= at + 5 {
        "just now".into()
    } else {
        format!("{} ago", format::age(now - at))
    }
}

/// "08:12" in local time, with the day in front when it is not today:
/// "Mon 14 Dec 08:12".
fn clock(at: u64, now: u64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let local = qtime::local(at, qtime::offset_at(at));
    let today = qtime::local(now, qtime::offset_at(now));
    let time = format!("{:02}:{:02}", local.hour, local.minute);
    if local.day_number == today.day_number {
        time
    } else if local.day_number + 1 == today.day_number {
        format!("yesterday {time}")
    } else {
        format!(
            "{} {} {} {time}",
            WEEKDAYS[usize::from(local.weekday) % 7],
            local.day,
            MONTHS[(local.month as usize + 11) % 12]
        )
    }
}

/// "3 h 28 min", or "under a minute".
fn span_text(seconds: u64) -> String {
    if seconds < 60 {
        "under a minute".into()
    } else {
        format::age(seconds)
    }
}

/// One online session as a sentence: "Online 08:12–11:40, 3 h 28 min".
fn session_text(session: &Session, now: u64, ongoing: bool) -> String {
    if ongoing {
        format!(
            "Online since {}, {} so far",
            clock(session.start, now),
            span_text(now.saturating_sub(session.start))
        )
    } else if session.seconds() < 60 {
        format!("Seen at {}", clock(session.start, now))
    } else {
        let end = clock(session.end, now);
        // Leave the day off the end when it is the start's day.
        let same_day = qtime::local(session.start, qtime::offset_at(session.start)).day_number
            == qtime::local(session.end, qtime::offset_at(session.end)).day_number;
        let end = if same_day {
            end.rsplit(' ').next().unwrap_or(&end).to_owned()
        } else {
            end
        };
        format!(
            "Online {}–{end}, {}",
            clock(session.start, now),
            span_text(session.seconds())
        )
    }
}

fn risk_color(risk: Risk) -> Color32 {
    match risk {
        Risk::High => theme::alert(),
        Risk::Medium => theme::warning(),
        Risk::Low => theme::notice(),
        Risk::None => theme::faint(),
    }
}

fn event_color(event: &Event) -> Color32 {
    event
        .severity()
        .map_or(theme::faint(), theme::severity_color)
}

fn kind_text(view: &DeviceView) -> RichText {
    let guess = &view.guess;
    let text = RichText::new(guess.kind.label());
    match guess.confidence {
        _ if guess.kind == DeviceKind::Unknown => RichText::new("–").color(theme::faint()),
        discovery::Confidence::Sure => text,
        discovery::Confidence::Likely => text.color(theme::muted()),
        discovery::Confidence::Possible => {
            RichText::new(format!("{}?", guess.kind.label())).color(theme::faint())
        }
    }
}

fn device_name(view: &DeviceView) -> String {
    match view.device.name() {
        Some(name) => name.to_owned(),
        None if view.device.this_pc => "This PC".into(),
        None => String::new(),
    }
}

fn vendor_text(view: &DeviceView) -> RichText {
    match &view.vendor {
        Some(v) => RichText::new(v.as_str()).color(theme::muted()),
        None if view.randomised() => RichText::new("Private address").color(theme::faint()),
        None => RichText::new("–").color(theme::faint()),
    }
}

fn compare(a: &DeviceView, b: &DeviceView, col: DevCol) -> Ordering {
    let (x, y) = (&a.device, &b.device);
    match col {
        DevCol::Status => a.online.cmp(&b.online),
        DevCol::State => (a.online, x.last_seen).cmp(&(b.online, y.last_seen)),
        DevCol::Ip => x.ip.cmp(&y.ip),
        DevCol::Name => text_cmp(&device_name(a), &device_name(b)),
        DevCol::Vendor => text_cmp(
            a.vendor.as_deref().unwrap_or(""),
            b.vendor.as_deref().unwrap_or(""),
        ),
        DevCol::Mac => x.mac.cmp(&y.mac),
        DevCol::Kind => a.guess.kind.label().cmp(b.guess.kind.label()),
        DevCol::FirstSeen => x.first_seen.cmp(&y.first_seen),
        DevCol::LastSeen => x.last_seen.cmp(&y.last_seen),
        DevCol::Ports => {
            let count = |d: &discovery::Device| {
                if d.scans.is_empty() {
                    -1
                } else {
                    d.ports.len() as i64
                }
            };
            count(x).cmp(&count(y))
        }
    }
}

fn matches(view: &DeviceView, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let d = &view.device;
    d.addresses().any(|ip| ip.to_string().contains(needle))
        || d.mac.is_some_and(|m| m.to_string().contains(needle))
        || device_name(view).to_lowercase().contains(needle)
        || view
            .vendor
            .as_deref()
            .is_some_and(|v| v.to_lowercase().contains(needle))
        || view.guess.kind.label().to_lowercase().contains(needle)
        || [&d.dns_name, &d.mdns_name, &d.netbios_name]
            .into_iter()
            .flatten()
            .any(|n| n.to_lowercase().contains(needle))
}

fn cell_text(view: &DeviceView, col: DevCol, now: u64) -> RichText {
    let d = &view.device;
    let dash = || RichText::new("–").color(theme::faint());
    match col {
        DevCol::Status => RichText::new(""),
        DevCol::Ip => match d.ip {
            Some(ip) => RichText::new(ip.to_string()).monospace(),
            None => dash(),
        },
        DevCol::Name => {
            let name = device_name(view);
            if name.is_empty() {
                dash()
            } else if d.label.is_some() {
                widgets::strong(name)
            } else {
                RichText::new(name)
            }
        }
        DevCol::Vendor => vendor_text(view),
        DevCol::Mac => match d.mac {
            Some(mac) => RichText::new(mac.to_string())
                .monospace()
                .color(theme::muted()),
            None => dash(),
        },
        DevCol::Kind => kind_text(view),
        DevCol::State => match d.presence.last() {
            Some(s) if view.online && !d.this_pc && now.saturating_sub(s.start) >= 60 => {
                RichText::new(format!("Online now · {}", format::age(now - s.start)))
                    .color(theme::ok())
            }
            _ if view.online => RichText::new("Online now").color(theme::ok()),
            _ if d.last_seen == 0 => dash(),
            _ => RichText::new(format!("Offline · seen {}", ago(now, d.last_seen)))
                .color(theme::faint()),
        },
        DevCol::FirstSeen => RichText::new(ago(now, d.first_seen)).color(theme::muted()),
        DevCol::LastSeen => {
            if view.online {
                RichText::new(ago(now, d.last_seen)).color(theme::muted())
            } else {
                RichText::new(ago(now, d.last_seen)).color(theme::faint())
            }
        }
        DevCol::Ports => {
            if d.scans.is_empty() {
                RichText::new("not scanned").color(theme::faint())
            } else if d.ports.is_empty() {
                RichText::new("none").color(theme::muted())
            } else {
                let worst = d
                    .ports
                    .keys()
                    .filter_map(|&p| port_note(Protocol::Tcp, p))
                    .map(|n| n.risk)
                    .max()
                    .unwrap_or(Risk::Low);
                let list: Vec<String> = d.ports.keys().take(6).map(u16::to_string).collect();
                let more = if d.ports.len() > 6 { ", …" } else { "" };
                RichText::new(format!("{}{more}", list.join(", "))).color(
                    if worst >= Risk::Medium {
                        risk_color(worst)
                    } else {
                        theme::text()
                    },
                )
            }
        }
    }
}

/// One line of the Changes tab.
#[derive(Clone, Copy)]
enum Row<'a> {
    Event(&'a Event),
    /// A device came online: the start of a session.
    Came(&'a DeviceView, &'a Session),
    /// A device went offline: the end of a finished session.
    Left(&'a DeviceView, &'a Session),
}

/// Something chosen from a device's menu or detail panel.
enum DeviceAction {
    ScanPorts(Vec<IpAddr>),
    Rename(String),
    Forget(String),
    Copied(&'static str),
    /// Start or stop alerting when the device goes offline or comes back.
    Watch(String),
}

fn device_menu(ui: &mut Ui, view: &DeviceView, watched: bool, action: &mut Option<DeviceAction>) {
    let d = &view.device;
    if let Some(ip) = d.ip {
        if ui.button("Copy address").clicked() {
            ui.ctx().copy_text(ip.to_string());
            *action = Some(DeviceAction::Copied("Address copied"));
            ui.close();
        }
        if ui.button("Scan its ports").clicked() {
            *action = Some(DeviceAction::ScanPorts(vec![ip]));
            ui.close();
        }
    }
    if let Some(mac) = d.mac
        && ui.button("Copy hardware address").clicked()
    {
        ui.ctx().copy_text(mac.to_string());
        *action = Some(DeviceAction::Copied("Hardware address copied"));
        ui.close();
    }
    if ui.button("Rename…").clicked() {
        *action = Some(DeviceAction::Rename(d.key.clone()));
        ui.close();
    }
    if !d.this_pc
        && ui
            .button(if watched {
                "Stop watching"
            } else {
                "Watch this device"
            })
            .on_hover_text("Alert when it goes offline or comes back")
            .clicked()
    {
        *action = Some(DeviceAction::Watch(d.key.clone()));
        ui.close();
    }
    if !d.this_pc && ui.button("Forget this device").clicked() {
        *action = Some(DeviceAction::Forget(d.key.clone()));
        ui.close();
    }
}

/// A coloured panel with a title and text, as the process detail uses for
/// findings.
fn notice(ui: &mut Ui, color: Color32, title: &str, text: &str) {
    Frame::new()
        .fill(color.gamma_multiply(0.10))
        .stroke(egui::Stroke::new(1.0, color.gamma_multiply(0.45)))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 3.0;
            ui.label(RichText::new(title).color(color).family(theme::semibold()));
            if !text.is_empty() {
                ui.add(egui::Label::new(widgets::muted(text)).wrap());
            }
        });
}

fn section(ui: &mut Ui, title: &str, explain: &str) {
    ui.label(widgets::strong(title).size(16.0));
    if !explain.is_empty() {
        ui.add(egui::Label::new(widgets::muted(explain)).wrap());
    }
    ui.add_space(4.0);
}

fn sub(ui: &mut Ui, title: &str) {
    ui.add_space(10.0);
    ui.label(widgets::strong(title));
}

fn field(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            egui::Vec2::new(230.0, 22.0),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.set_min_width(230.0);
                ui.label(widgets::muted(label));
            },
        );
        add(ui);
    });
}

fn preset_picker(ui: &mut Ui, id: &str, preset: &mut PortPreset, custom: &mut String) {
    egui::ComboBox::from_id_salt(id)
        .selected_text(preset.short())
        .width(110.0)
        .show_ui(ui, |ui| {
            for p in PortPreset::ALL {
                ui.selectable_value(preset, p, p.label());
            }
        });
    if *preset == PortPreset::Custom {
        ui.add(
            egui::TextEdit::singleline(custom)
                .hint_text("22, 80, 8000-8100")
                .desired_width(180.0),
        );
    }
}

impl App {
    fn net(&self) -> Option<&Discovery> {
        self.network_page.discovery.as_ref()
    }

    pub(crate) fn network(&mut self, ui: &mut Ui) {
        let view = self.network_page.view.clone();
        let now = App::wall_clock();
        let online = view.devices.iter().filter(|d| d.online).count();
        let subtitle = match view.last_round {
            _ if view.devices.is_empty() => {
                "Devices on your network and the ports they leave open".to_owned()
            }
            Some((at, active)) => format!(
                "{} devices, {online} online · {} {}",
                view.devices.len(),
                if active { "scanned" } else { "checked" },
                ago(now, at)
            ),
            None => format!("{} devices, {online} online", view.devices.len()),
        };
        let searchable = self.network_page.tab == Tab::Devices;
        self.header(ui, "Network", &subtitle, searchable);

        if let Some(e) = &self.network_page.start_error {
            notice(ui, theme::alert(), "Network discovery could not start", e);
            return;
        }
        self.toolbar(ui, &view);
        ui.add_space(8.0);
        match self.network_page.tab {
            Tab::Devices => self.devices_tab(ui, &view, now),
            Tab::ThisPc => self.this_pc_tab(ui),
            Tab::Changes => self.changes_tab(ui, &view, now),
            Tab::Networks => self.networks_tab(ui, &view),
        }
    }

    fn toolbar(&mut self, ui: &mut Ui, view: &NetworkView) {
        let progress = self.net().and_then(Discovery::progress);
        let queued = self.net().map_or(0, Discovery::queued);
        let page = &mut self.network_page;
        ui.horizontal(|ui| {
            let changes = view
                .events
                .iter()
                .filter(|e| e.severity().is_some())
                .count();
            for (tab, label) in [
                (Tab::Devices, format!("Devices ({})", view.devices.len())),
                (Tab::ThisPc, "This PC's open ports".to_owned()),
                (
                    Tab::Changes,
                    if changes > 0 {
                        format!("Changes ({changes})")
                    } else {
                        "Changes".to_owned()
                    },
                ),
                (Tab::Networks, format!("Networks ({})", view.networks.len())),
            ] {
                ui.selectable_value(&mut page.tab, tab, label);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| match &progress {
                Some(p) => {
                    if ui.button("Cancel").clicked()
                        && let Some(d) = &page.discovery
                    {
                        d.cancel();
                    }
                    progress_bar(ui, p, queued);
                }
                None => {
                    let scan = ui
                        .add(
                            egui::Button::new(widgets::strong("Scan network"))
                                .fill(theme::accent().gamma_multiply(0.35)),
                        )
                        .on_hover_text(
                            "Look for every device on your networks: ping and ARP each \
                             address, then ask devices their names. Only addresses on \
                             networks this PC is connected to are contacted.",
                        );
                    if scan.clicked()
                        && let Some(d) = &page.discovery
                    {
                        d.scan_network();
                    }
                    if ui
                        .button("Refresh")
                        .on_hover_text(
                            "Re-read the devices Windows already knows about. Sends nothing.",
                        )
                        .clicked()
                        && let Some(d) = &page.discovery
                    {
                        d.refresh();
                    }
                }
            });
        });
        if let Some(e) = &view.error {
            ui.label(RichText::new(e.as_str()).color(theme::warning()));
        }
    }

    fn devices_tab(&mut self, ui: &mut Ui, view: &Arc<NetworkView>, now: u64) {
        // The detail panel sits to the right, inside this page.
        let selected = self
            .network_page
            .selected
            .clone()
            .and_then(|key| view.device(&key).cloned());
        if self.network_page.selected.is_some() && selected.is_none() {
            self.network_page.selected = None;
        }
        let mut action = None;
        if let Some(device) = &selected {
            egui::Panel::right("network-detail")
                .exact_size(384.0)
                .resizable(false)
                .show_separator_line(false)
                .frame(
                    Frame::new()
                        .fill(theme::surface())
                        .inner_margin(Margin::same(18)),
                )
                .show(ui, |ui| {
                    self.device_detail(ui, view, device, now, &mut action)
                });
        }

        // What changed in the latest round.
        if let Some((at, _)) = view.last_round {
            let recent: Vec<&Event> = view
                .events
                .iter()
                .rev()
                .filter(|e| e.at + 5 >= at && e.severity().is_some())
                .take(4)
                .collect();
            if !recent.is_empty() {
                let worst = recent
                    .iter()
                    .filter_map(|e| e.severity())
                    .max()
                    .unwrap_or(Severity::Notice);
                let color = theme::severity_color(worst);
                Frame::new()
                    .fill(color.gamma_multiply(0.08))
                    .stroke(egui::Stroke::new(1.0, color.gamma_multiply(0.35)))
                    .corner_radius(egui::CornerRadius::same(8))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(widgets::strong("Since the previous scan").color(color));
                        for event in &recent {
                            ui.horizontal(|ui| {
                                widgets::dot(ui, event_color(event));
                                ui.label(event.title()).on_hover_text(event.detail());
                            });
                        }
                        if ui.link("See all changes").clicked() {
                            self.network_page.tab = Tab::Changes;
                        }
                    });
                ui.add_space(8.0);
            }
        }

        self.target_scan(ui, view);

        let needle = self.search.trim().to_lowercase();
        let mut rows: Vec<&DeviceView> = view
            .devices
            .iter()
            .filter(|d| matches(d, &needle))
            .collect();
        if view.devices.is_empty() {
            card(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(widgets::strong("No devices yet"));
                ui.add(
                    egui::Label::new(widgets::muted(
                        "Press Scan network to look for the devices on your network. Wiresight \
                         pings and asks for the hardware address of each address on the \
                         networks this PC is connected to, and nothing beyond them. Devices \
                         this PC has already talked to are listed without scanning.",
                    ))
                    .wrap(),
                );
            });
            return;
        }
        let (by, descending) = self.network_page.sort;
        rows.sort_by(|a, b| {
            directed(compare(a, b, by), descending).then_with(|| a.device.ip.cmp(&b.device.ip))
        });

        let mut sort = self.network_page.sort;
        let mut clicked = None;
        let has_icons = self.has_icons;
        let selected_key = self.network_page.selected.clone();
        let columns = DevCol::ALL;
        egui::ScrollArea::horizontal()
            .id_salt("devices-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let table = TableBuilder::new(ui)
                    .id_salt("devices")
                    .sense(Sense::click())
                    .cell_layout(Layout::left_to_right(Align::Center));
                table::columns(table, columns)
                    .header(32.0, |mut header| {
                        for &col in columns {
                            header.col(|ui| widgets::sort_header(ui, col, &mut sort, has_icons));
                        }
                    })
                    .body(|body| {
                        body.rows(ROW_HEIGHT, rows.len(), |mut row| {
                            let entry = rows[row.index()];
                            row.set_selected(
                                selected_key.as_deref() == Some(entry.device.key.as_str()),
                            );
                            for &col in columns {
                                row.col(|ui| match col {
                                    DevCol::Status => {
                                        let color = if entry.device.this_pc {
                                            theme::accent()
                                        } else if entry.online {
                                            theme::ok()
                                        } else {
                                            theme::faint().gamma_multiply(0.6)
                                        };
                                        widgets::dot(ui, color);
                                    }
                                    DevCol::Kind => {
                                        let reasons = entry.guess.reasons.join("\n");
                                        let tip = if reasons.is_empty() {
                                            entry.guess.describe()
                                        } else {
                                            format!("{}\n\n{reasons}", entry.guess.describe())
                                        };
                                        ui.add(
                                            egui::Label::new(cell_text(entry, col, now))
                                                .selectable(false)
                                                .truncate(),
                                        )
                                        .on_hover_text(tip);
                                    }
                                    DevCol::Vendor if entry.randomised() => {
                                        ui.add(
                                            egui::Label::new(cell_text(entry, col, now))
                                                .selectable(false)
                                                .truncate(),
                                        )
                                        .on_hover_text(
                                            "This device uses a private (randomised) hardware \
                                             address, so its maker cannot be read from it.",
                                        );
                                    }
                                    _ => table::cell(ui, col, cell_text(entry, col, now)),
                                });
                            }
                            let response = row.response();
                            if response.clicked() {
                                clicked = Some(entry.device.key.clone());
                            }
                            let watched = self
                                .prefs
                                .alerts
                                .watched_devices
                                .contains(&entry.device.key);
                            response.context_menu(|ui| {
                                device_menu(ui, entry, watched, &mut action);
                            });
                        });
                    });
            });
        self.network_page.sort = sort;
        if let Some(key) = clicked {
            self.network_page.selected =
                if self.network_page.selected.as_deref() == Some(key.as_str()) {
                    None
                } else {
                    Some(key)
                };
        }
        self.device_action(action, view);
    }

    /// Port scan of addresses the user types.
    fn target_scan(&mut self, ui: &mut Ui, view: &NetworkView) {
        let mut action = None;
        egui::CollapsingHeader::new(widgets::muted("Scan ports on chosen addresses"))
            .id_salt("target-scan")
            .show(ui, |ui| {
                let page = &mut self.network_page;
                ui.horizontal(|ui| {
                    let edit = ui.add(
                        egui::TextEdit::singleline(&mut page.targets)
                            .hint_text("192.168.1.20, 192.168.1.30-40, 192.168.1.0/28")
                            .desired_width(320.0),
                    );
                    if edit.changed() {
                        page.target_error = None;
                    }
                    preset_picker(
                        ui,
                        "target-preset",
                        &mut page.preset,
                        &mut page.custom_ports,
                    );
                    if ui.button("Scan ports").clicked() {
                        match discovery::parse_targets(&page.targets, &view.attached(), 1024) {
                            Ok(list) => action = Some(DeviceAction::ScanPorts(list)),
                            Err(e) => page.target_error = Some(e),
                        }
                    }
                });
                match &page.target_error {
                    Some(e) => {
                        ui.label(widgets::small(e.as_str()).color(theme::warning()));
                    }
                    None => {
                        ui.label(widgets::small(
                            "Addresses on your own networks only, up to 1,024 at a time.",
                        ));
                    }
                }
            });
        ui.add_space(4.0);
        self.device_action(action, view);
    }

    fn device_action(&mut self, action: Option<DeviceAction>, view: &NetworkView) {
        match action {
            Some(DeviceAction::ScanPorts(targets)) => {
                let attached = view.attached();
                if let Some(refused) = targets
                    .iter()
                    .find_map(|ip| discovery::check_target(*ip, &attached).err())
                {
                    self.notify(refused.to_string());
                    return;
                }
                let preset = self.network_page.preset;
                let custom = self.network_page.custom_ports.clone();
                if let Err(e) = preset.ports(&custom) {
                    self.notify(e);
                    return;
                }
                if let Some(d) = self.net() {
                    d.scan_ports(targets, preset, custom);
                }
                self.notify(format!("Port scan queued ({})", preset.short()));
            }
            Some(DeviceAction::Rename(key)) => {
                let current = view
                    .device(&key)
                    .and_then(|d| d.device.label.clone())
                    .unwrap_or_default();
                self.network_page.selected = Some(key.clone());
                self.network_page.rename = Some((key, current));
            }
            Some(DeviceAction::Forget(key)) => {
                if let Some(d) = self.net() {
                    d.forget(&key);
                }
                self.network_page.selected = None;
                self.notify("Device forgotten");
            }
            Some(DeviceAction::Copied(what)) => self.notify(what),
            Some(DeviceAction::Watch(key)) => {
                let name = view
                    .device(&key)
                    .map(watch_name)
                    .unwrap_or_else(|| key.clone());
                let list = &mut self.prefs.alerts.watched_devices;
                if list.contains(&key) {
                    list.retain(|k| *k != key);
                    self.notify(format!("No longer watching {name}"));
                } else {
                    list.push(key);
                    self.notify(format!(
                        "Watching {name}: an alert when it goes offline or comes back"
                    ));
                }
            }
            None => {}
        }
    }

    fn device_detail(
        &mut self,
        ui: &mut Ui,
        view: &NetworkView,
        entry: &DeviceView,
        now: u64,
        action: &mut Option<DeviceAction>,
    ) {
        let d = &entry.device;
        let title = match device_name(entry) {
            name if name.is_empty() => d.ip.map_or("Device".to_owned(), |ip| ip.to_string()),
            name => name,
        };
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.add(
                    egui::Label::new(RichText::new(title).size(20.0).family(theme::semibold()))
                        .truncate(),
                );
                ui.label(widgets::muted(entry.guess.describe()));
            });
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                let close = if self.has_icons {
                    RichText::new(icon::CLOSE).family(theme::icons()).size(12.0)
                } else {
                    RichText::new("Close")
                };
                if ui
                    .add(egui::Button::new(close).frame(false))
                    .on_hover_text("Close")
                    .clicked()
                {
                    self.network_page.selected = None;
                    self.network_page.rename = None;
                }
            });
        });
        ui.add_space(8.0);

        egui::ScrollArea::vertical()
            .id_salt("device-detail")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Warnings about this device.
                for event in view
                    .events
                    .iter()
                    .rev()
                    .filter(|e| e.device.as_deref() == Some(d.key.as_str()) && e.is_anomaly())
                    .take(3)
                {
                    notice(ui, event_color(event), &event.title(), &event.detail());
                    ui.add_space(4.0);
                }

                ui.horizontal(|ui| {
                    if entry.online {
                        widgets::dot(ui, theme::ok());
                        ui.label(format!("Online, seen {}", ago(now, d.last_seen)));
                    } else {
                        widgets::dot(ui, theme::faint());
                        ui.label(widgets::muted(format!(
                            "Offline, last seen {}",
                            ago(now, d.last_seen)
                        )));
                    }
                });
                ui.add_space(6.0);

                // Renaming.
                let renaming = self
                    .network_page
                    .rename
                    .as_ref()
                    .is_some_and(|(k, _)| *k == d.key);
                if renaming {
                    let mut done = None;
                    if let Some((_, text)) = &mut self.network_page.rename {
                        ui.horizontal(|ui| {
                            let edit = ui.add(
                                egui::TextEdit::singleline(text)
                                    .hint_text("Your name for it")
                                    .desired_width(200.0)
                                    .char_limit(60),
                            );
                            edit.request_focus();
                            if ui.button("Save").clicked()
                                || (edit.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                            {
                                done = Some(Some(text.clone()));
                            }
                            if ui.button("Cancel").clicked() {
                                done = Some(None);
                            }
                        });
                    }
                    if let Some(result) = done {
                        if let (Some(label), Some(net)) = (result, self.net()) {
                            let label = label.trim().to_owned();
                            net.rename(&d.key, (!label.is_empty()).then_some(label));
                        }
                        self.network_page.rename = None;
                    }
                } else {
                    ui.horizontal(|ui| {
                        if ui.button("Rename").clicked() {
                            self.network_page.rename =
                                Some((d.key.clone(), d.label.clone().unwrap_or_default()));
                        }
                        if !d.this_pc && ui.button("Forget").on_hover_text(
                            "Remove it and its history. If it shows up again it counts as new.",
                        ).clicked() {
                            *action = Some(DeviceAction::Forget(d.key.clone()));
                        }
                    });
                }
                if !d.this_pc {
                    let mut watched = self.prefs.alerts.watched_devices.contains(&d.key);
                    if ui
                        .checkbox(&mut watched, "Watch this device")
                        .on_hover_text(
                            "Alert when it has been offline for 10 minutes, and when it comes \
                             back. The alert rule \u{201c}Watched device online or offline\u{201d} \
                             decides how.",
                        )
                        .changed()
                    {
                        *action = Some(DeviceAction::Watch(d.key.clone()));
                    }
                }
                ui.add_space(8.0);

                self.presence_section(ui, view, entry, now);
                ui.add_space(10.0);

                widgets::caption(ui, "Identity");
                egui::Grid::new("device-facts")
                    .num_columns(2)
                    .spacing([16.0, 5.0])
                    .show(ui, |ui| {
                        let line = |ui: &mut Ui, label: &str, value: RichText| {
                            ui.label(widgets::muted(label));
                            ui.add(egui::Label::new(value).wrap());
                            ui.end_row();
                        };
                        if let Some(ip) = d.ip {
                            line(ui, "Address", RichText::new(ip.to_string()).monospace());
                        }
                        for ip in d.other_ips.iter().take(4) {
                            line(
                                ui,
                                "Also",
                                RichText::new(ip.to_string())
                                    .monospace()
                                    .color(theme::muted()),
                            );
                        }
                        if let Some(mac) = d.mac {
                            line(ui, "Hardware", RichText::new(mac.to_string()).monospace());
                        }
                        match (&entry.vendor, entry.randomised()) {
                            (_, true) => line(
                                ui,
                                "Maker",
                                widgets::muted(
                                    "Unknown: a private (randomised) hardware address, as \
                                     phones and laptops use for privacy",
                                ),
                            ),
                            (Some(v), false) => line(ui, "Maker", RichText::new(v.as_str())),
                            (None, false) if d.mac.is_some() => {
                                line(ui, "Maker", widgets::muted("Not in the manufacturer list"))
                            }
                            _ => {}
                        }
                        if let Some(name) = &d.label {
                            line(ui, "Your name", RichText::new(name.as_str()));
                        }
                        if let Some(name) = &d.dns_name {
                            line(ui, "DNS name", RichText::new(name.as_str()));
                        }
                        if let Some(name) = &d.mdns_name {
                            line(ui, "Bonjour name", RichText::new(format!("{name}.local")));
                        }
                        if let Some(name) = &d.netbios_name {
                            let group = d
                                .workgroup
                                .as_deref()
                                .map_or(String::new(), |g| format!(" (workgroup {g})"));
                            line(ui, "Windows name", RichText::new(format!("{name}{group}")));
                        }
                        if let Some(upnp) = &d.upnp {
                            if let Some(name) = &upnp.friendly_name {
                                line(ui, "UPnP name", RichText::new(name.as_str()));
                            }
                            if let Some(model) = upnp.model() {
                                line(ui, "Model", RichText::new(model));
                            }
                            if let Some(server) = &upnp.server {
                                line(ui, "Software", widgets::muted(server.as_str()));
                            }
                        }
                        for (key, value) in d.mdns_txt.iter().take(4) {
                            let label = match key.as_str() {
                                "md" | "model" | "mdl" | "usb_mdl" | "ty" => "Model",
                                "manufacturer" | "usb_mfg" | "vendor" => "Maker (reported)",
                                "fn" => "Friendly name",
                                _ => "Reported",
                            };
                            line(ui, label, RichText::new(value.as_str()));
                        }
                        if d.gateway {
                            line(ui, "Role", RichText::new("Default gateway (router)"));
                        }
                        line(ui, "First seen", RichText::new(ago(now, d.first_seen)));
                        if let Some(rtt) = d.rtt_ms {
                            let ttl = d.ttl.map_or(String::new(), |t| format!(", TTL {t}"));
                            line(ui, "Ping", RichText::new(format!("{rtt:.0} ms{ttl}")));
                        }
                        if !d.sources.is_empty() {
                            let seen: Vec<&str> = d.sources.iter().map(|s| s.label()).collect();
                            line(ui, "Seen by", widgets::muted(seen.join(", ")));
                        }
                    });
                ui.add_space(10.0);

                widgets::caption(ui, "What it is");
                ui.label(entry.guess.describe());
                for reason in entry.guess.reasons.iter().take(6) {
                    ui.add(egui::Label::new(widgets::small(format!("• {reason}"))).wrap());
                }
                if entry.guess.reasons.is_empty() {
                    ui.label(widgets::small(
                        "Not enough clues yet. A port scan or a network scan can tell more.",
                    ));
                }
                if !d.mdns_services.is_empty() {
                    ui.add_space(4.0);
                    let list: Vec<&str> = d
                        .mdns_services
                        .iter()
                        .map(String::as_str)
                        .take(16)
                        .collect();
                    ui.add(
                        egui::Label::new(widgets::small(format!("Announces: {}", list.join(", "))))
                            .wrap(),
                    );
                }
                ui.add_space(10.0);

                self.device_ports(ui, entry, now, action);
                ui.add_space(10.0);

                if d.ip_history.len() > 1 {
                    widgets::caption(ui, "Addresses used");
                    let mut history = d.ip_history.clone();
                    history.sort_by_key(|a| std::cmp::Reverse(a.last));
                    for seen in history.iter().take(8) {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(seen.ip.to_string()).monospace().size(12.5));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(widgets::small(format!(
                                    "{} – {}",
                                    ago(now, seen.first),
                                    ago(now, seen.last)
                                )));
                            });
                        });
                    }
                    ui.add_space(10.0);
                }

                let history: Vec<&Event> = view
                    .events
                    .iter()
                    .rev()
                    .filter(|e| e.device.as_deref() == Some(d.key.as_str()))
                    .take(12)
                    .collect();
                if !history.is_empty() {
                    ui.horizontal(|ui| {
                        widgets::caption(ui, "History");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.link(widgets::small("All its changes")).clicked() {
                                self.network_page.changes_device = Some(d.key.clone());
                                self.network_page.tab = Tab::Changes;
                            }
                        });
                    });
                    for event in history {
                        ui.horizontal(|ui| {
                            widgets::dot(ui, event_color(event));
                            ui.add(egui::Label::new(event.title()).truncate())
                                .on_hover_text(event.detail());
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(widgets::small(ago(now, event.at)));
                            });
                        });
                    }
                }
            });
    }

    /// When the device was online: a strip for the last day or week, the
    /// total, and its recent sessions.
    fn presence_section(&mut self, ui: &mut Ui, view: &NetworkView, entry: &DeviceView, now: u64) {
        let d = &entry.device;
        widgets::caption(ui, "Seen online");
        ui.horizontal(|ui| {
            let page = &mut self.network_page;
            ui.selectable_value(&mut page.presence_days, 1, "Last 24 hours");
            ui.selectable_value(&mut page.presence_days, 7, "Last 7 days");
        });
        let days = self.network_page.presence_days.clamp(1, 7);
        let from = now.saturating_sub(days * 86_400);
        let window = view.online_window.max(60);
        // A session still going on, or Wiresight still watching, reaches
        // up to now rather than to the last sighting.
        let reach = |list: &[Session]| -> Vec<(u64, u64)> {
            list.iter()
                .map(|s| {
                    let end = if now.saturating_sub(s.end) <= window {
                        now.max(s.end)
                    } else {
                        s.end
                    };
                    (s.start, end)
                })
                .filter_map(|(a, b)| {
                    let (a, b) = (a.max(from), b.min(now));
                    (a <= b).then_some((a, b))
                })
                .collect()
        };
        let online = reach(&d.presence);
        let watched = reach(&view.watched);
        presence_strip(ui, &online, &watched, from, now, days);
        let total: u64 = online.iter().map(|(a, b)| b - a).sum();
        let watching: u64 = watched.iter().map(|(a, b)| b - a).sum();
        let period = if days == 1 { "24 hours" } else { "7 days" };
        ui.label(format!(
            "Online {} in the last {period}",
            if total == 0 && !online.is_empty() {
                "briefly".to_owned()
            } else {
                span_text(total)
            }
        ));
        let length = now - from;
        if watching + 60 < length {
            ui.add(
                egui::Label::new(widgets::small(format!(
                    "Wiresight was looking at the network for {} of that time. The dark parts \
                     are when it was closed or not checking, so the device may have been \
                     online then too.",
                    span_text(watching)
                )))
                .wrap(),
            );
        }
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            for (color, label) in [
                (theme::ok(), "online"),
                (offline(), "offline"),
                (not_watching(), "not watched"),
            ] {
                let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), Sense::hover());
                ui.painter().rect_filled(rect, 2.0, color);
                ui.label(widgets::small(label));
                ui.add_space(6.0);
            }
        });
        if d.presence.is_empty() {
            ui.label(widgets::small("No sightings recorded yet."));
            return;
        }
        ui.add_space(4.0);
        let current = d.current_session(now, window).copied();
        for session in d.presence.iter().rev().take(8) {
            let ongoing = entry.online && current.as_ref() == Some(session);
            ui.horizontal(|ui| {
                widgets::dot(ui, if ongoing { theme::ok() } else { theme::faint() });
                // The address first, from the right, so a long line is cut
                // short instead of running into it.
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if let Some(ip) = session.ip {
                        ui.label(widgets::small(ip.to_string()).monospace());
                    }
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(session_text(session, now, ongoing)).size(12.5),
                            )
                            .truncate(),
                        );
                    });
                });
            });
        }
        if d.presence.len() > 8 {
            let days = self.prefs.discovery.history_days;
            ui.label(widgets::small(format!(
                "Showing the latest 8 of {} sessions, kept {}.",
                d.presence.len(),
                if days == 0 {
                    "for this run only".to_owned()
                } else {
                    format!("for {days} days")
                }
            )));
        }
    }

    fn device_ports(
        &mut self,
        ui: &mut Ui,
        entry: &DeviceView,
        now: u64,
        action: &mut Option<DeviceAction>,
    ) {
        let d = &entry.device;
        widgets::caption(ui, "Open ports");
        let busy = self.net().and_then(Discovery::progress).is_some();
        if let Some(ip) = d.ip {
            ui.horizontal(|ui| {
                let page = &mut self.network_page;
                preset_picker(
                    ui,
                    "device-preset",
                    &mut page.preset,
                    &mut page.custom_ports,
                );
                let label = if busy { "Queue scan" } else { "Scan ports" };
                if ui
                    .button(label)
                    .on_hover_text(
                        "Try to connect to each port and note which answer. Open ports are \
                         asked what they are (greeting, web page title, TLS).",
                    )
                    .clicked()
                {
                    *action = Some(DeviceAction::ScanPorts(vec![ip]));
                }
            });
        }
        let Some(last) = d.last_scan() else {
            ui.label(widgets::small("Not scanned yet."));
            return;
        };
        ui.label(widgets::small(format!(
            "{} scan of {} ports {}{}",
            last.preset,
            last.covered_count(),
            ago(now, last.at),
            if last.complete {
                ""
            } else {
                " (stopped early)"
            }
        )));
        if d.ports.is_empty() {
            ui.label(widgets::muted("No open ports found."));
        }
        for open in d.ports.values() {
            let service = discovery::services::lookup(open.port);
            let note = port_note(Protocol::Tcp, open.port);
            ui.horizontal(|ui| {
                let color = note.map_or(theme::text(), |n| {
                    if n.risk >= Risk::Medium {
                        risk_color(n.risk)
                    } else {
                        theme::text()
                    }
                });
                ui.add_sized(
                    [52.0, 18.0],
                    egui::Label::new(
                        RichText::new(open.port.to_string())
                            .monospace()
                            .color(color),
                    ),
                );
                let name = service.map_or("unknown service", |s| s.description);
                let response = ui.add(egui::Label::new(name).truncate());
                if let Some(n) = note {
                    response.on_hover_text(format!("{}\n\n{}\n\n{}", n.what, n.why, n.advice));
                }
            });
            let summary = open.detail.summary();
            if !summary.is_empty() {
                ui.horizontal(|ui| {
                    ui.add_space(62.0);
                    ui.add(egui::Label::new(widgets::small(summary)).truncate());
                });
            }
            if last.opened.contains(&open.port) {
                ui.horizontal(|ui| {
                    ui.add_space(62.0);
                    ui.label(
                        widgets::small("newly open since the previous scan")
                            .color(theme::warning()),
                    );
                });
            }
        }
        if d.scans.len() > 1 {
            ui.add_space(6.0);
            widgets::caption(ui, "Scan history");
            for scan in d.scans.iter().rev().take(8) {
                let mut changes = Vec::new();
                if !scan.opened.is_empty() {
                    changes.push(format!(
                        "+{}",
                        scan.opened
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(", +")
                    ));
                }
                if !scan.closed.is_empty() {
                    changes.push(format!(
                        "−{}",
                        scan.closed
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(", −")
                    ));
                }
                ui.label(widgets::small(format!(
                    "{}: {}, {} open{}",
                    ago(now, scan.at),
                    scan.preset,
                    scan.open.len(),
                    if changes.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", changes.join(" "))
                    }
                )));
            }
        }
    }

    fn this_pc_tab(&mut self, ui: &mut Ui) {
        let ports = discovery::audit(&self.snapshot);
        let exposed: Vec<&ListeningPort> = ports.iter().filter(|p| p.risk > Risk::None).collect();
        let high = exposed.iter().filter(|p| p.risk == Risk::High).count();
        let medium = exposed.iter().filter(|p| p.risk == Risk::Medium).count();
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 20.0) / 3.0;
            ui.allocate_ui(egui::Vec2::new(width, 0.0), |ui| {
                widgets::stat(
                    ui,
                    "Reachable from the network",
                    &exposed.len().to_string(),
                    "ports other devices can try to connect to",
                    theme::text(),
                );
            });
            ui.allocate_ui(egui::Vec2::new(width, 0.0), |ui| {
                widgets::stat(
                    ui,
                    "High risk",
                    &high.to_string(),
                    "remote control, file sharing, databases",
                    if high > 0 {
                        theme::alert()
                    } else {
                        theme::ok()
                    },
                );
            });
            ui.allocate_ui(egui::Vec2::new(width, 0.0), |ui| {
                widgets::stat(
                    ui,
                    "Worth a look",
                    &medium.to_string(),
                    "development servers, older protocols",
                    if medium > 0 {
                        theme::warning()
                    } else {
                        theme::ok()
                    },
                );
            });
        });
        ui.add_space(6.0);
        ui.label(widgets::small(
            "Ports this PC listens on, from Windows' own socket list. \"Every network\" \
             means any network this PC joins can reach it unless Windows Firewall blocks it; \
             set untrusted networks to Public in Windows settings.",
        ));
        ui.add_space(6.0);

        let mut open_process = None;
        egui::ScrollArea::vertical()
            .id_salt("this-pc-ports")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for port in &ports {
                    let color = risk_color(port.risk);
                    let frame = Frame::new()
                        .fill(theme::card())
                        .stroke(egui::Stroke::new(
                            1.0,
                            if port.risk >= Risk::Medium {
                                color.gamma_multiply(0.45)
                            } else {
                                theme::border()
                            },
                        ))
                        .corner_radius(egui::CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(12, 8));
                    frame.show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [74.0, 20.0],
                                egui::Label::new(
                                    RichText::new(format!(
                                        "{} {}",
                                        port.protocol.label(),
                                        port.port
                                    ))
                                    .monospace(),
                                ),
                            );
                            ui.scope(|ui| widgets::badge(ui, port.risk.label(), color));
                            let what = port
                                .note
                                .map(|n| n.what)
                                .or(port.service)
                                .unwrap_or("Unknown service");
                            ui.add(egui::Label::new(widgets::strong(what)).truncate());
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let exposure = port.exposure.label();
                                let tint = match port.exposure {
                                    Exposure::AllNetworks => theme::warning(),
                                    Exposure::ThisPcOnly => theme::faint(),
                                    Exposure::Addresses(_) => theme::muted(),
                                };
                                ui.label(RichText::new(exposure).color(tint).size(12.0))
                                    .on_hover_text(port.exposure.explain());
                            });
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.add_space(84.0);
                            for (pid, name) in port.programs.iter().take(4) {
                                widgets::program_icon(ui, name.as_str());
                                if ui
                                    .link(RichText::new(format!("{name} ({pid})")).size(12.5))
                                    .on_hover_text("Show this process")
                                    .clicked()
                                {
                                    open_process = Some(*pid);
                                }
                            }
                        });
                        if let Some(note) = port.note.filter(|_| port.risk >= Risk::Low) {
                            ui.horizontal(|ui| {
                                ui.add_space(84.0);
                                ui.vertical(|ui| {
                                    ui.add(egui::Label::new(widgets::small(note.why)).wrap());
                                    ui.add(
                                        egui::Label::new(
                                            widgets::small(format!("What to do: {}", note.advice))
                                                .color(theme::text()),
                                        )
                                        .wrap(),
                                    );
                                });
                            });
                        }
                    });
                    ui.add_space(4.0);
                }
                if ports.is_empty() {
                    ui.label(widgets::muted("This PC is not listening on any port."));
                }
            });
        if let Some(pid) = open_process {
            self.show_process(pid);
        }
    }

    fn changes_tab(&mut self, ui: &mut Ui, view: &NetworkView, now: u64) {
        /// Most rows listed at once.
        const MAX_ROWS: usize = 400;
        // A device picked before may have been forgotten since.
        if let Some(key) = &self.network_page.changes_device
            && view.device(key).is_none()
        {
            self.network_page.changes_device = None;
        }
        ui.horizontal(|ui| {
            let page = &mut self.network_page;
            let chosen = page
                .changes_device
                .as_deref()
                .and_then(|k| view.device(k))
                .map_or("All devices".to_owned(), watch_name);
            egui::ComboBox::from_id_salt("changes-device")
                .selected_text(chosen)
                .width(220.0)
                .height(360.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut page.changes_device, None, "All devices");
                    let mut devices: Vec<&DeviceView> = view.devices.iter().collect();
                    devices.sort_by_cached_key(|d| watch_name(d).to_lowercase());
                    for d in devices {
                        ui.selectable_value(
                            &mut page.changes_device,
                            Some(d.device.key.clone()),
                            watch_name(d),
                        );
                    }
                });
            ui.checkbox(&mut page.anomalies_only, "Only warnings");
            ui.add_enabled(
                !page.anomalies_only,
                egui::Checkbox::new(
                    &mut page.comings_and_goings,
                    "Devices coming online and going offline",
                ),
            );
        });
        ui.label(widgets::small(
            "New devices, router hardware address changes, address conflicts (possible ARP \
             spoofing), address changes and ports opening or closing. Kept with the device \
             history, across restarts.",
        ));
        ui.add_space(6.0);
        let only = self.network_page.anomalies_only;
        let device = self.network_page.changes_device.clone();
        let for_device = |key: Option<&String>| device.is_none() || key == device.as_ref();
        let mut rows: Vec<(u64, Row)> = view
            .events
            .iter()
            .filter(|e| !only || e.severity().is_some_and(|s| s >= Severity::Warning))
            .filter(|e| for_device(e.device.as_ref()))
            .map(|e| (e.at, Row::Event(e)))
            .collect();
        if self.network_page.comings_and_goings && !only {
            let window = view.online_window.max(60);
            for d in view
                .devices
                .iter()
                .filter(|d| !d.device.this_pc && for_device(Some(&d.device.key)))
            {
                for s in &d.device.presence {
                    rows.push((s.start, Row::Came(d, s)));
                    if now.saturating_sub(s.end) > window {
                        rows.push((s.end, Row::Left(d, s)));
                    }
                }
            }
        }
        rows.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
        if rows.is_empty() {
            ui.label(widgets::muted(if device.is_some() {
                "Nothing has changed for this device yet."
            } else {
                "Nothing has changed yet."
            }));
            return;
        }
        let total = rows.len();
        rows.truncate(MAX_ROWS);
        let mut open_device = None;
        egui::ScrollArea::vertical()
            .id_salt("network-changes")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (_, row) in rows {
                    let event = match row {
                        Row::Event(e) => e,
                        Row::Came(d, s) | Row::Left(d, s) => {
                            let came = matches!(row, Row::Came(..));
                            ui.horizontal(|ui| {
                                ui.add_space(16.0);
                                widgets::dot(ui, if came { theme::ok() } else { theme::faint() });
                                let ip = s.ip.map_or(String::new(), |ip| format!(" at {ip}"));
                                let text = if came {
                                    format!("{} came online{ip}", watch_name(d))
                                } else {
                                    format!(
                                        "{} went offline after {}",
                                        watch_name(d),
                                        span_text(s.seconds())
                                    )
                                };
                                ui.label(RichText::new(text).color(theme::muted()));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let at = if came { s.start } else { s.end };
                                    ui.label(widgets::small(clock(at, now)))
                                        .on_hover_text(ago(now, at));
                                    if ui.link("Show device").clicked() {
                                        open_device = Some(d.device.key.clone());
                                    }
                                });
                            });
                            ui.add_space(2.0);
                            continue;
                        }
                    };
                    let color = event_color(event);
                    card(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            widgets::dot(ui, color);
                            ui.label(widgets::strong(event.title()));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(widgets::small(ago(now, event.at)));
                                if let Some(key) = &event.device
                                    && view.device(key).is_some()
                                    && ui.link("Show device").clicked()
                                {
                                    open_device = Some(key.clone());
                                }
                            });
                        });
                        ui.add(egui::Label::new(widgets::muted(event.detail())).wrap());
                    });
                    ui.add_space(4.0);
                }
                if total > MAX_ROWS {
                    ui.label(widgets::small(format!(
                        "Showing the latest {MAX_ROWS} of {total}. Pick a device to see its own."
                    )));
                }
            });
        if let Some(key) = open_device {
            self.network_page.selected = Some(key);
            self.network_page.tab = Tab::Devices;
        }
    }

    fn networks_tab(&mut self, ui: &mut Ui, view: &NetworkView) {
        if view.networks.is_empty() {
            ui.label(widgets::muted("No connected network adapters found."));
            return;
        }
        egui::ScrollArea::vertical()
            .id_salt("networks")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for network in &view.networks {
                    card(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        network_card(ui, network, view);
                    });
                    ui.add_space(8.0);
                }
            });
    }

    /// This feature's section of Settings.
    pub(crate) fn network_settings(&mut self, ui: &mut Ui) {
        section(
            ui,
            "Network scan",
            "Wiresight can list the devices on your network and check which ports they and \
             this PC leave open. It only ever contacts private addresses on networks this PC \
             is connected to; internet addresses are refused.",
        );
        let view = self.network_page.view.clone();
        let config = &mut self.prefs.discovery;

        sub(ui, "Automatic discovery");
        for mode in AutoMode::ALL {
            ui.radio_value(&mut config.auto, mode, mode.label());
        }
        if config.auto != AutoMode::Off {
            field(ui, "Every", |ui| {
                ui.add(
                    egui::DragValue::new(&mut config.interval_minutes)
                        .range(1..=1440)
                        .suffix(" min"),
                );
            });
        }

        sub(ui, "Networks");
        if view.networks.is_empty() {
            ui.label(widgets::small("No connected networks found."));
        }
        for network in &view.networks {
            let mut on = !config.excluded_networks.contains(&network.id);
            let label = format!("{} ({}, {})", network.id, network.adapter, network.kind);
            let response = ui.add_enabled(network.scannable, egui::Checkbox::new(&mut on, label));
            let response = if network.scannable {
                response
            } else {
                response.on_disabled_hover_text("No private IPv4 network on this adapter to scan.")
            };
            if response.changed() {
                config.excluded_networks.retain(|id| *id != network.id);
                if !on {
                    config.excluded_networks.push(network.id.clone());
                }
            }
        }
        field(ui, "Largest sweep per network", |ui| {
            ui.add(
                egui::DragValue::new(&mut config.max_hosts)
                    .range(16..=16_384)
                    .suffix(" addresses"),
            );
        });
        ui.label(widgets::small(
            "Bigger networks are swept around this PC's own address.",
        ));

        sub(ui, "How devices are found");
        ui.checkbox(&mut config.ping, "Ping each address");
        ui.checkbox(
            &mut config.arp,
            "Ask for the hardware address (ARP) of those that ignore ping",
        );
        ui.checkbox(
            &mut config.tcp_probe,
            "Try a few common ports on addresses that still did not answer",
        );
        ui.checkbox(
            &mut config.mdns,
            "Ask for Bonjour names and services (mDNS)",
        );
        ui.checkbox(
            &mut config.ssdp,
            "Ask UPnP devices to announce themselves (SSDP)",
        );
        ui.add_enabled(
            config.ssdp,
            egui::Checkbox::new(
                &mut config.upnp_details,
                "Read UPnP descriptions (name, maker, model) from the devices that announce them",
            ),
        );
        ui.checkbox(
            &mut config.netbios,
            "Ask Windows and Samba devices their names (NetBIOS)",
        );
        ui.checkbox(
            &mut config.reverse_dns,
            "Ask the network's DNS server for device names",
        )
        .on_hover_text(
            "Only used when the DNS server is itself on your local network (usually the \
                 router), so device addresses are never sent to an outside DNS service.",
        );

        sub(ui, "Scan intensity");
        for intensity in Intensity::ALL {
            ui.radio_value(&mut config.intensity, intensity, intensity.label());
        }
        if config.intensity == Intensity::Custom {
            field(ui, "Attempts at once", |ui| {
                ui.add(egui::DragValue::new(&mut config.workers).range(1..=512));
            });
            field(ui, "Attempts per second", |ui| {
                ui.add(egui::DragValue::new(&mut config.rate_per_sec).range(5..=5000));
            });
            field(ui, "Shortest wait", |ui| {
                ui.add(
                    egui::DragValue::new(&mut config.min_timeout_ms)
                        .range(50..=5000)
                        .suffix(" ms"),
                );
            });
            field(ui, "Longest wait", |ui| {
                ui.add(
                    egui::DragValue::new(&mut config.max_timeout_ms)
                        .range(50..=10_000)
                        .suffix(" ms"),
                );
            });
        }
        let t = config.tuning();
        ui.label(widgets::small(format!(
            "{} at once, at most {} per second, waiting {}–{} ms for an answer.",
            t.workers,
            t.rate,
            t.min_timeout.as_millis(),
            t.max_timeout.as_millis()
        )));
        ui.checkbox(
            &mut config.adaptive_timeout,
            "Wait longer for slow devices (measured with ping)",
        );

        sub(ui, "Port scans");
        field(ui, "Ports to try", |ui| {
            preset_picker(
                ui,
                "settings-preset",
                &mut config.preset,
                &mut config.custom_ports,
            );
        });
        if config.preset == PortPreset::Custom
            && let Err(e) = config.preset.ports(&config.custom_ports)
        {
            ui.label(widgets::small(e).color(theme::warning()));
        }
        ui.checkbox(
            &mut config.banners,
            "Ask open ports what they are (greeting, web page title, TLS)",
        );
        ui.checkbox(
            &mut config.ports_with_network_scan,
            "Also scan every device's ports when scanning the network",
        );
        if config.preset == PortPreset::Full {
            ui.label(widgets::small(
                "A full scan tries 65,535 ports per device and takes minutes each.",
            ));
        }

        sub(ui, "History");
        field(ui, "Keep devices and changes for", |ui| {
            ui.add(
                egui::DragValue::new(&mut config.history_days)
                    .range(0..=365)
                    .suffix(" days"),
            );
            ui.label(widgets::small(if config.history_days == 0 {
                "this run only, nothing saved"
            } else {
                "saved in this PC's app data folder"
            }));
        });
        let mut clear = false;
        if ui.button("Clear device history").clicked() {
            clear = true;
        }

        sub(ui, "Notifications");
        ui.checkbox(
            &mut config.notify_new_device,
            "A new device joins the network",
        );
        ui.checkbox(
            &mut config.notify_anomalies,
            "The router's hardware address changes or two devices claim one address",
        );
        ui.checkbox(&mut config.notify_new_ports, "A device opens a new port");

        sub(ui, "Manufacturer names");
        let (busy, message) = self
            .network_page
            .discovery
            .as_ref()
            .map_or((false, None), Discovery::oui_status);
        let now = App::wall_clock();
        match &view.oui {
            Some(OuiSource::Registry { entries, at }) => {
                ui.label(format!(
                    "Using the IEEE registry: {entries} manufacturers, downloaded {}.",
                    ago(now, *at)
                ));
            }
            Some(OuiSource::BuiltIn { entries }) => {
                ui.label(format!(
                    "Using the built-in list of common manufacturers ({entries} address ranges)."
                ));
            }
            None => {}
        }
        ui.add(
            egui::Label::new(widgets::small(format!(
                "For names of every manufacturer, download the public IEEE registry ({REGISTRY_URL}, \
                 about 4 MB) into this PC's app data folder. It is a plain download over HTTPS; \
                 nothing about your network is sent. Devices with private (randomised) \
                 addresses never have a manufacturer."
            )))
            .wrap(),
        );
        let mut download = false;
        let mut delete = false;
        ui.horizontal(|ui| {
            let registry = matches!(view.oui, Some(OuiSource::Registry { .. }));
            if busy {
                ui.spinner();
                ui.label(widgets::muted("Downloading…"));
            } else {
                download = ui
                    .button(if registry {
                        "Update registry"
                    } else {
                        "Download registry"
                    })
                    .clicked();
                if registry {
                    delete = ui.button("Delete").clicked();
                }
            }
        });
        if let Some((ok, text)) = message {
            ui.add(
                egui::Label::new(widgets::small(text).color(if ok {
                    theme::ok()
                } else {
                    theme::warning()
                }))
                .wrap(),
            );
        }
        let config = &mut self.prefs.discovery;
        ui.checkbox(
            &mut config.oui_auto_update,
            "Keep the IEEE registry up to date",
        )
        .on_hover_text(
            "Download the registry again when the copy on this PC gets old. If a download \
                 fails, the copy you have is kept and it is tried again later.",
        );
        ui.add_enabled_ui(config.oui_auto_update, |ui| {
            field(ui, "Check every", |ui| {
                ui.add(
                    egui::Slider::new(&mut config.oui_update_days, 1..=365)
                        .suffix(" days")
                        .step_by(1.0)
                        .integer(),
                );
            });
        });
        match &view.oui {
            Some(OuiSource::Registry { at, .. }) => {
                let mut line = format!("Last downloaded {}", ago(now, *at));
                match config.oui_next_update(*at) {
                    Some(next) if next > now => {
                        line.push_str(&format!(" · next update in {}", format::age(next - now)));
                    }
                    Some(_) if busy => {}
                    Some(_) => line.push_str(" · next update soon"),
                    None => {}
                }
                ui.label(widgets::small(line));
            }
            _ if config.oui_auto_update => {
                ui.label(
                    widgets::small(
                        "Press Download registry once; after that Wiresight keeps it up to date.",
                    )
                    .color(theme::warning()),
                );
            }
            _ => {}
        }
        if let Some(d) = &self.network_page.discovery {
            if download {
                d.download_oui();
            }
            if delete {
                d.delete_oui();
            }
            if clear {
                d.clear_history();
                self.network_page.selected = None;
            }
        }
        if clear {
            self.notify("Device history cleared");
        }
    }

    /// For the screenshot tour: open the detail panel of a device, so the
    /// picture shows it.
    pub(crate) fn tour_network(page: &mut Page) {
        let pick = page
            .view
            .devices
            .iter()
            .filter(|d| !d.device.this_pc)
            .max_by_key(|d| (d.online, d.device.presence.len()))
            .or_else(|| page.view.devices.first());
        page.selected = pick.map(|d| d.device.key.clone());
        page.tab = Tab::Devices;
    }

    /// Runs every frame, whichever page is shown: collect background
    /// results, apply changed preferences, raise alerts.
    pub(crate) fn network_tick(&mut self, ctx: &egui::Context) {
        self.watch_devices(false);
        let Some(discovery) = &self.network_page.discovery else {
            return;
        };
        if self.prefs.discovery != self.network_page.applied {
            discovery.set_config(self.prefs.discovery.clone());
            self.network_page.applied = self.prefs.discovery.clone();
            self.network_page.preset = self.prefs.discovery.preset;
            self.network_page.custom_ports = self.prefs.discovery.custom_ports.clone();
        }
        let view = discovery.view();
        if discovery.progress().is_some() || discovery.oui_status().0 {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        if view.generation == self.network_page.view.generation {
            return;
        }
        // Announce new changes; those loaded from disk at start are old news.
        let newest = view.events.last().map_or(0, |e| e.id);
        let since = *self.network_page.announced.get_or_insert(newest);
        let config = &self.prefs.discovery;
        let fresh: Vec<External> = view
            .events
            .iter()
            .filter(|e| e.id > since)
            .filter_map(|e| {
                let kind = match e.kind {
                    discovery::EventKind::NewDevice { .. } if config.notify_new_device => {
                        ExternalKind::NewDevice
                    }
                    discovery::EventKind::PortOpened { .. } if config.notify_new_ports => {
                        ExternalKind::DevicePortOpened
                    }
                    _ if e.is_anomaly() && config.notify_anomalies => ExternalKind::NetworkAnomaly,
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
        self.network_page.announced = Some(newest.max(since));
        self.network_page.view = view;
        self.watch_devices(true);
        // The alert rules decide how each change is announced.
        for event in fresh {
            self.raise_alert(event);
        }
    }
}

impl App {
    /// Alert when a watched device goes offline or comes back. Runs on
    /// each new device list, and every half minute so an absence that
    /// lasts is noticed without one.
    fn watch_devices(&mut self, fresh: bool) {
        let watched = &self.prefs.alerts.watched_devices;
        let monitor = &mut self.alert_state.monitor;
        if watched.is_empty()
            || (!fresh
                && monitor
                    .devices_checked
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(30)))
        {
            return;
        }
        monitor.devices_checked = Some(std::time::Instant::now());
        let devices: Vec<DeviceNow> = self
            .network_page
            .view
            .devices
            .iter()
            .filter(|d| watched.contains(&d.device.key))
            .map(|d| DeviceNow {
                key: d.device.key.clone(),
                name: watch_name(d),
                online: d.online,
            })
            .collect();
        let events = monitor
            .devices
            .update(&devices, watched, Self::wall_clock());
        for event in events {
            self.raise_alert(event);
        }
    }
}

/// A device's name for alerts: yours, its own, or its address.
fn watch_name(view: &DeviceView) -> String {
    let name = device_name(view);
    if !name.is_empty() {
        return name;
    }
    match (view.device.ip, view.device.mac) {
        (Some(ip), _) => ip.to_string(),
        (None, Some(mac)) => mac.to_string(),
        (None, None) => view.device.key.clone(),
    }
}

/// Strip colour for time Wiresight watched and the device was away.
fn offline() -> Color32 {
    theme::border()
}
/// Strip colour for time nobody was watching.
fn not_watching() -> Color32 {
    theme::deep()
}

/// A strip from `from` to `now`: dark where Wiresight was not watching,
/// lighter where it watched, green where the device was online. Hovering
/// tells the time and state at the pointer.
fn presence_strip(
    ui: &mut Ui,
    online: &[(u64, u64)],
    watched: &[(u64, u64)],
    from: u64,
    now: u64,
    days: u64,
) {
    let width = ui.available_width().max(120.0);
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 38.0), Sense::hover());
    let bar = egui::Rect::from_min_size(rect.min, egui::vec2(rect.width(), 22.0));
    let painter = ui.painter_at(rect);
    let length = now.saturating_sub(from).max(1) as f32;
    let x = |t: u64| bar.left() + (t.clamp(from, now) - from) as f32 / length * bar.width();
    let band = |a: u64, b: u64, min: f32| {
        let (left, right) = (x(a), x(b));
        egui::Rect::from_x_y_ranges(left..=right.max(left + min), bar.y_range())
    };
    painter.rect_filled(bar, 4.0, not_watching());
    for &(a, b) in watched {
        painter.rect_filled(band(a, b, 1.0), 0.0, offline());
    }
    for &(a, b) in online {
        painter.rect_filled(band(a, b, 2.0), 0.0, theme::ok());
    }

    // Marks every six hours, or at each midnight, in local time.
    let offset = i64::from(qtime::offset_at(now)) * 60;
    let step: i64 = if days <= 1 { 6 * 3600 } else { 86_400 };
    let local_from = from as i64 + offset;
    let mut mark = (local_from.div_euclid(step) + 1) * step;
    let font = egui::FontId::proportional(10.5);
    while mark - offset < now as i64 {
        let t = (mark - offset) as u64;
        let px = x(t);
        painter.line_segment(
            [egui::pos2(px, bar.top()), egui::pos2(px, bar.bottom())],
            egui::Stroke::new(1.0, theme::bg().gamma_multiply(0.8)),
        );
        let local = qtime::local(t, qtime::offset_at(t));
        // Hours sit on their mark; a day's name sits in the middle of it.
        let (label, at) = if days <= 1 {
            (format!("{:02}:00", local.hour), px)
        } else {
            let end = x(t.saturating_add(86_400).min(now));
            (
                WEEKDAYS[usize::from(local.weekday) % 7].to_owned(),
                (px + end) / 2.0,
            )
        };
        if at + 12.0 <= bar.right() {
            painter.text(
                egui::pos2(at, bar.bottom() + 3.0),
                egui::Align2::CENTER_TOP,
                label,
                font.clone(),
                theme::faint(),
            );
        }
        mark += step;
    }

    if let Some(pos) = response.hover_pos() {
        let fraction = ((pos.x - bar.left()) / bar.width()).clamp(0.0, 1.0);
        let t = from + (fraction * length) as u64;
        let near = |list: &[(u64, u64)], slack: u64| {
            list.iter().any(|&(a, b)| t + slack >= a && t <= b + slack)
        };
        // Half a pixel's worth of time either side, so thin marks count.
        let slack = (length / bar.width().max(1.0)) as u64;
        let state = if near(online, slack) {
            "online"
        } else if near(watched, slack) {
            "not seen"
        } else {
            "Wiresight was not watching"
        };
        painter.line_segment(
            [
                egui::pos2(pos.x, bar.top()),
                egui::pos2(pos.x, bar.bottom()),
            ],
            egui::Stroke::new(1.0, theme::text()),
        );
        response.on_hover_text(format!("{}: {state}", clock(t, now)));
    }
}

fn progress_bar(ui: &mut Ui, p: &ProgressView, queued: usize) {
    let mut text = if p.total > 0 {
        format!("{} · {}/{}", p.phase, p.done, p.total)
    } else if p.phase.is_empty() {
        p.title.clone()
    } else {
        p.phase.clone()
    };
    if p.found > 0 {
        text.push_str(&format!(" · {} found", p.found));
    }
    if queued > 0 {
        text.push_str(&format!(" · {queued} waiting"));
    }
    let bar = egui::ProgressBar::new(p.fraction())
        .desired_width(380.0)
        .text(RichText::new(text).size(12.0))
        .animate(p.total == 0);
    ui.add(bar).on_hover_text(format!(
        "{}\nRunning for {}",
        p.title,
        format::age(p.elapsed.as_secs())
    ));
}

fn network_card(ui: &mut Ui, network: &LocalNetwork, view: &NetworkView) {
    ui.horizontal(|ui| {
        widgets::dot(
            ui,
            if network.included {
                theme::ok()
            } else {
                theme::faint()
            },
        );
        ui.label(widgets::strong(network.adapter.as_str()).size(15.0));
        ui.label(widgets::muted(network.kind));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if !network.included {
                ui.label(widgets::small("left out in Settings"));
            } else if !network.scannable {
                ui.label(widgets::small("not scanned"));
            }
        });
    });
    ui.label(widgets::small(network.description.as_str()));
    ui.add_space(4.0);
    egui::Grid::new(("network-facts", network.if_index))
        .num_columns(2)
        .spacing([16.0, 4.0])
        .show(ui, |ui| {
            let line = |ui: &mut Ui, label: &str, value: String| {
                ui.label(widgets::muted(label));
                ui.add(egui::Label::new(RichText::new(value).monospace().size(12.5)).wrap());
                ui.end_row();
            };
            for (ip, prefix) in &network.addresses {
                line(ui, "This PC", format!("{ip}/{prefix}"));
            }
            let subnets: Vec<String> = network.subnets.iter().map(ToString::to_string).collect();
            if !subnets.is_empty() {
                line(ui, "Networks", subnets.join(", "));
            }
            if let Some(range) = network.sweep {
                line(ui, "Swept part", range.to_string());
            }
            for gateway in &network.gateways {
                let router = view
                    .devices
                    .iter()
                    .find(|d| d.device.has_ip(*gateway))
                    .map(|d| {
                        let mac = d.device.mac.map_or(String::new(), |m| format!(" · {m}"));
                        let vendor = d
                            .vendor
                            .as_deref()
                            .map_or(String::new(), |v| format!(" · {v}"));
                        format!("{mac}{vendor}")
                    })
                    .unwrap_or_default();
                line(ui, "Router", format!("{gateway}{router}"));
            }
            if !network.dns_servers.is_empty() {
                let list: Vec<String> = network
                    .dns_servers
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                line(ui, "DNS servers", list.join(", "));
            }
            if let Some(dhcp) = network.dhcp_server {
                line(ui, "DHCP server", dhcp.to_string());
            }
            if !network.dns_suffix.is_empty() {
                line(ui, "DNS suffix", network.dns_suffix.clone());
            }
            if let Some(mac) = network.mac {
                line(ui, "Hardware", mac.to_string());
            }
            if network.speed_bps > 0 {
                let mbps = network.speed_bps / 1_000_000;
                line(
                    ui,
                    "Link speed",
                    if mbps >= 1000 {
                        format!("{:.1} Gbit/s", mbps as f64 / 1000.0)
                    } else {
                        format!("{mbps} Mbit/s")
                    },
                );
            }
        });
}
