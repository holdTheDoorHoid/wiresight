//! Remote address information: location and network owner of the other end
//! of a connection. Shown in Connections and Traffic; no tab of its own.
//!
//! Other features ask about an address through [`App::address_info`],
//! [`App::address_country`], [`App::address_asn`] and
//! [`App::address_organisation`], or the [`Intel`] service itself
//! (`self.remote_page.intel`). Answers never block: `None` means "not known
//! yet", and the window repaints when a background lookup finishes.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use eframe::egui::{self, Color32, CornerRadius, Frame, Margin, RichText, Stroke, Ui};
use wiresight_collect::intel::{
    self, AddressInfo, DbKind, Intel, NetworkKind, RdapState, Registration, geo, rdap,
};
use wiresight_core::Snapshot;

use crate::app::{App, View};
use crate::format;
use crate::theme;
use crate::widgets;

/// State of this feature kept by the app: background services, results
/// and anything the page needs between frames.
#[derive(Debug)]
pub(crate) struct Page {
    /// The address information service, shared with background threads.
    pub(crate) intel: Intel,
    /// Address shown in the detail window.
    open: Option<IpAddr>,
    /// Snapshot whose addresses were last handed to the service.
    fed: Option<Arc<Snapshot>>,
    /// Download result already reported.
    reported: Option<(DbKind, Option<String>)>,
}

impl Page {
    pub(crate) fn new(ctx: &egui::Context, prefs: &crate::prefs::Prefs) -> Self {
        let ctx = ctx.clone();
        Page {
            intel: Intel::new(prefs.intel.clone(), move || ctx.request_repaint()),
            open: None,
            fed: None,
            reported: None,
        }
    }
}

/// What the tables show about an address.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Brief {
    pub country_code: String,
    /// Country name, or the code when only that is known.
    pub country: String,
    /// "City, Region".
    pub place: String,
    pub org: String,
    pub asn: Option<u32>,
    /// Name of a special range (private network, multicast…).
    pub special: Option<&'static str>,
}

/// "Nuremberg, Bavaria" from a location, leaving out empty parts.
fn place(location: &intel::Location) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for p in [location.city.as_str(), location.region.as_str()] {
        if !p.is_empty() && !parts.contains(&p) {
            parts.push(p);
        }
    }
    parts.join(", ")
}

/// Table facts for `ip`: from the offline databases, else a cached
/// registration record.
pub(crate) fn brief(intel: &Intel, ip: IpAddr) -> Brief {
    let mut b = Brief::default();
    let info = intel.get(ip);
    if let Some(info) = &info {
        b.special = info.special.as_ref().filter(|s| !s.global).map(|s| s.name);
        if b.special.is_some() {
            return b;
        }
        if let Some(loc) = &info.location {
            b.country_code = loc.country_code.clone();
            b.country = if loc.country.is_empty() {
                loc.country_code.clone()
            } else {
                loc.country.clone()
            };
            b.place = place(loc);
        }
        if let Some(net) = &info.network {
            b.org = net.organisation.clone();
            b.asn = Some(net.number);
        }
    }
    if (b.country.is_empty() || b.org.is_empty())
        && info.as_ref().is_none_or(|i| i.is_internet())
        && let Some(r) = intel.registration(ip)
    {
        if b.country.is_empty() && r.country.len() == 2 {
            b.country_code = r.country.to_ascii_uppercase();
            b.country = b.country_code.clone();
        }
        if b.org.is_empty() {
            b.org = if r.organisation.is_empty() {
                r.name.clone()
            } else {
                r.organisation.clone()
            };
        }
    }
    b
}

/// Several lines about `ip`, for a tooltip.
pub(crate) fn hover_text(intel: &Intel, ip: IpAddr) -> String {
    let mut lines = vec![ip.to_string()];
    let info = intel.get(ip);
    let mut from_dbip = false;
    if let Some(info) = &info {
        if let Some(s) = &info.special {
            lines.push(format!("{} ({})", s.name, s.cidr));
            lines.push(s.explain.to_owned());
        }
        if let Some(name) = info.well_known {
            lines.push(name.to_owned());
        }
        if let Some(loc) = &info.location {
            let place = place(loc);
            lines.push(if place.is_empty() {
                loc.country.clone()
            } else {
                format!("{} · {place}", loc.country)
            });
            from_dbip = true;
        }
        if let Some(net) = &info.network {
            let mut line = format!("AS{} {}", net.number, net.organisation);
            if info.kind != NetworkKind::Unknown {
                line.push_str(&format!(" ({})", info.kind.label().to_lowercase()));
            }
            lines.push(line);
            lines.push(format!("Network {}", net.network));
            from_dbip = true;
        }
    }
    if let Some(r) = intel.registration(ip) {
        let who = if r.organisation.is_empty() {
            &r.name
        } else {
            &r.organisation
        };
        lines.push(format!("Registered to {who} ({})", short_registry(&r)));
    }
    if lines.len() == 1 && info.as_ref().is_none_or(|i| i.is_internet()) {
        lines.push(if intel.has_databases() {
            "Not in the location database.".to_owned()
        } else {
            "No location database installed (Settings › Address lookup).".to_owned()
        });
    }
    if from_dbip {
        lines.push(geo::ATTRIBUTION.to_owned());
    }
    lines.push("Click for details.".to_owned());
    lines.join("\n")
}

fn short_registry(r: &Registration) -> &str {
    r.registry.split(" (").next().unwrap_or(&r.registry)
}

/// A sentence saying what an address is, for the detail window.
fn sentence(info: &AddressInfo, reg: Option<&Registration>) -> String {
    if let Some(s) = info.special.as_ref().filter(|s| !s.global) {
        return format!("{}: {}", s.name, s.explain);
    }
    let mut text = String::from("An internet address");
    if let Some(loc) = &info.location {
        let place = place(loc);
        let country = if loc.country.is_empty() {
            &loc.country_code
        } else {
            &loc.country
        };
        if !country.is_empty() {
            if place.is_empty() {
                text.push_str(&format!(" in {country}"));
            } else {
                text.push_str(&format!(" in {place}, {country}"));
            }
        }
    }
    let owner = info.organisation().map(str::to_owned).or_else(|| {
        reg.map(|r| r.organisation.clone())
            .filter(|o| !o.is_empty())
    });
    if let Some(owner) = owner {
        text.push_str(&format!(", on the network of {owner}"));
        if info.kind != NetworkKind::Unknown {
            text.push_str(&format!(" ({})", info.kind.label().to_lowercase()));
        }
    }
    if let Some(name) = info.well_known {
        text.push_str(&format!(". This is {name}"));
    }
    text.push('.');
    text
}

fn date(text: &str) -> &str {
    text.get(..10).unwrap_or(text)
}

/// Settings heading, matching the rest of Settings.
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
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.set_min_width(230.0);
                ui.label(widgets::muted(label));
            },
        );
        add(ui);
    });
}

fn note_frame(color: Color32) -> Frame {
    Frame::new()
        .fill(color.gamma_multiply(0.08))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.4)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
}

/// "IP geolocation by DB-IP", linked, as the licence requires.
pub(crate) fn attribution(ui: &mut Ui) {
    ui.hyperlink_to(
        RichText::new(geo::ATTRIBUTION)
            .size(11.5)
            .color(theme::faint()),
        geo::ATTRIBUTION_URL,
    )
    .on_hover_text("Location and network owner data: DB-IP Lite, CC BY 4.0");
}

/// Something the detail window asks the app to do.
enum Action {
    Copied(&'static str),
    Lookup {
        refresh: bool,
    },
    OpenSettings,
    /// Look the address up on CrowdSec's CTI.
    Reputation,
    OpenFirewallSettings,
}

/// One label and value row in a grid, with an optional copy button.
fn row(ui: &mut Ui, label: &str, value: &str, copy: bool, action: &mut Option<Action>) {
    if value.is_empty() {
        return;
    }
    ui.label(widgets::muted(label));
    ui.horizontal(|ui| {
        ui.add(egui::Label::new(value).wrap());
        if copy
            && ui
                .small_button("Copy")
                .on_hover_text(format!("Copy {}", label.to_lowercase()))
                .clicked()
        {
            ui.ctx().copy_text(value.to_owned());
            *action = Some(Action::Copied("Copied"));
        }
    });
    ui.end_row();
}

fn grid(ui: &mut Ui, id: &str, add: impl FnOnce(&mut Ui)) {
    egui::Grid::new(id)
        .num_columns(2)
        .spacing([14.0, 5.0])
        .min_col_width(110.0)
        .show(ui, add);
}

/// Everything known about an address, as text for the clipboard.
fn report(ip: IpAddr, info: Option<&AddressInfo>, reg: Option<&Registration>) -> String {
    let mut out = vec![format!("Address: {ip}")];
    if let Some(info) = info {
        out.push(sentence(info, reg));
        if let Some(s) = &info.special {
            out.push(format!("Range: {} {} ({})", s.name, s.cidr, s.reference));
        }
        if let Some(l) = &info.location {
            out.push(format!("Country: {} {}", l.country, l.country_code));
            out.push(format!("Region: {}", l.region));
            out.push(format!("City: {}", l.city));
            out.push(format!("Location network: {}", l.network));
        }
        if let Some(n) = &info.network {
            out.push(format!("AS: AS{} {}", n.number, n.organisation));
            out.push(format!("Network: {}", n.network));
            out.push(format!("Kind (guess): {}", info.kind.label()));
        }
        if info.location.is_some() || info.network.is_some() {
            out.push(format!("({} – {})", geo::ATTRIBUTION, geo::ATTRIBUTION_URL));
        }
    }
    if let Some(r) = reg {
        out.push(format!("Registry: {}", r.registry));
        out.push(format!("Network name: {} ({})", r.name, r.handle));
        if let (Some(s), Some(e)) = (r.start, r.end) {
            out.push(format!("Range: {s} – {e}"));
        }
        if !r.cidrs.is_empty() {
            out.push(format!("CIDR: {}", r.cidrs.join(", ")));
        }
        out.push(format!("Organisation: {}", r.organisation));
        out.push(format!("Country: {}", r.country));
        out.push(format!("Abuse e-mail: {}", r.abuse_email));
        out.push(format!("Abuse phone: {}", r.abuse_phone));
        out.push(format!("Registered: {}", r.registered));
        out.push(format!("Last changed: {}", r.last_changed));
        out.push(format!("Source: {}", r.source));
    }
    // Leave out fields with nothing in them.
    out.retain(|l| !l.trim_end().ends_with(':'));
    out.join("\r\n")
}

// The address_* methods are the interface for other features, such as alert
// rules on countries or networks.
#[allow(dead_code, reason = "API for other features")]
impl App {
    /// What is known locally about `ip` (offline databases and built-in
    /// ranges). `None` until a background lookup finishes.
    pub(crate) fn address_info(&self, ip: IpAddr) -> Option<Arc<AddressInfo>> {
        self.remote_page.intel.get(ip)
    }

    /// Two-letter country code of `ip`, upper case, if known.
    pub(crate) fn address_country(&self, ip: IpAddr) -> Option<String> {
        self.remote_page.intel.country(ip)
    }

    /// AS number of `ip`, if known.
    pub(crate) fn address_asn(&self, ip: IpAddr) -> Option<u32> {
        self.remote_page.intel.asn(ip)
    }

    /// Organisation running the network of `ip`, if known.
    pub(crate) fn address_organisation(&self, ip: IpAddr) -> Option<String> {
        self.remote_page.intel.organisation(ip)
    }

    /// Open the detail window for `ip`.
    pub(crate) fn show_address(&mut self, ip: IpAddr) {
        self.remote_page.open = Some(ip);
    }

    /// Runs every frame, whichever page is shown: collect background
    /// results, apply changed preferences, raise alerts.
    pub(crate) fn remote_tick(&mut self, ctx: &egui::Context) {
        let page = &mut self.remote_page;
        if page.intel.config() != self.prefs.intel.clone().repaired() {
            page.intel.set_config(self.prefs.intel.clone());
        }
        if page
            .fed
            .as_ref()
            .is_none_or(|s| !Arc::ptr_eq(s, &self.snapshot))
        {
            let snapshot = self.snapshot.clone();
            let ips = snapshot
                .remote_hosts
                .iter()
                .map(|h| h.ip)
                .chain(
                    snapshot
                        .sockets
                        .iter()
                        .filter_map(|s| s.remote.map(|r| r.ip())),
                )
                .filter(|ip| !ip.is_unspecified() && !ip.is_loopback());
            page.intel.want(ips);
            page.fed = Some(snapshot);
        }
        let status = page.intel.status();
        if status.download.is_some() {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        if status.last_download != page.reported {
            page.reported = status.last_download.clone();
            if let Some((kind, result)) = status.last_download {
                let text = match result {
                    None => format!("{} installed", kind.label()),
                    Some(e) => format!("Download failed: {e}"),
                };
                self.notify(text);
            }
        }
        if let Some(ip) = self.remote_page.open {
            let mut open = true;
            let mut action = None;
            egui::Window::new(
                RichText::new("About this address")
                    .family(theme::semibold())
                    .size(15.0),
            )
            .id(egui::Id::unique("address-window"))
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_width(460.0)
            .default_height(640.0)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(ctx.content_rect().height() * 0.75)
                    .show(ui, |ui| self.address_panel(ui, ip, &mut action));
            });
            if !open {
                self.remote_page.open = None;
            }
            match action {
                Some(Action::Copied(what)) => self.notify(what),
                Some(Action::Lookup { refresh }) => {
                    let asn = self.remote_page.intel.asn(ip);
                    if !self
                        .remote_page
                        .intel
                        .request_registration(ip, asn, refresh)
                    {
                        self.notify("Registration lookups are turned off in Settings");
                    }
                }
                Some(Action::OpenSettings) => {
                    self.view = View::Settings;
                    self.settings_section = crate::views::settings::Section::RemoteInfo;
                }
                Some(Action::OpenFirewallSettings) => {
                    self.view = View::Settings;
                    self.settings_section = crate::views::settings::Section::Firewall;
                }
                Some(Action::Reputation) => {
                    let result = self
                        .firewall_page
                        .crowdsec
                        .cti
                        .as_ref()
                        .map(|c| c.lookup(ip, true));
                    if let Some(Err(e)) = result {
                        self.notify(e.to_string());
                    }
                }
                None => {}
            }
        }
    }

    fn address_panel(&self, ui: &mut Ui, ip: IpAddr, action: &mut Option<Action>) {
        let intel = &self.remote_page.intel;
        let info = intel.get(ip);
        let state = intel.rdap_state(ip);
        let reg = match &state {
            RdapState::Done(r) => Some(r.clone()),
            _ => None,
        };
        let host = self
            .snapshot
            .remote_hosts
            .iter()
            .find(|h| h.ip == ip)
            .and_then(|h| h.host.clone());

        ui.horizontal(|ui| {
            ui.label(
                RichText::new(ip.to_string())
                    .monospace()
                    .size(17.0)
                    .color(theme::text()),
            );
            if ui.small_button("Copy").clicked() {
                ui.ctx().copy_text(ip.to_string());
                *action = Some(Action::Copied("Address copied"));
            }
        });
        if let Some(host) = &host {
            ui.label(widgets::muted(host.as_str()));
        }
        ui.add_space(4.0);
        let Some(info) = info else {
            ui.label(widgets::muted("Looking it up…"));
            return;
        };
        ui.add(egui::Label::new(sentence(&info, reg.as_deref())).wrap());
        ui.add_space(8.0);

        if let Some(s) = &info.special {
            note_frame(if s.global {
                theme::notice()
            } else {
                theme::incoming()
            })
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(widgets::strong(format!("{} · {}", s.name, s.cidr)));
                ui.add(egui::Label::new(widgets::muted(s.explain)).wrap());
                ui.label(widgets::small(format!(
                    "Reserved range, explained from a built-in list ({}). Nothing was sent.",
                    s.reference
                )));
            });
            ui.add_space(8.0);
        }

        let users: Vec<_> = self
            .snapshot
            .remote_hosts
            .iter()
            .filter(|h| h.ip == ip)
            .collect();
        if let Some(h) = users.first() {
            widgets::caption(ui, "On this PC");
            grid(ui, "addr-local", |ui| {
                if !h.programs.is_empty() {
                    ui.label(widgets::muted("Programs"));
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        for name in &h.programs {
                            widgets::program_label(ui, name.as_str(), name.as_str());
                        }
                    });
                    ui.end_row();
                }
                row(
                    ui,
                    "Open connections",
                    &h.connections.to_string(),
                    false,
                    action,
                );
                if let Some(t) = h.traffic {
                    row(
                        ui,
                        "Traffic",
                        &format!(
                            "↓ {}  ↑ {}  ({} in all)",
                            format::rate(t.down_per_sec),
                            format::rate(t.up_per_sec),
                            format::bytes(t.total())
                        ),
                        false,
                        action,
                    );
                }
            });
            ui.add_space(8.0);
        }

        if !info.is_internet() {
            return;
        }

        widgets::caption(ui, "Location and network");
        if info.location.is_none() && info.network.is_none() {
            if intel.has_databases() {
                ui.label(widgets::muted("Not in the installed databases."));
            } else {
                ui.add(
                    egui::Label::new(widgets::muted(
                        "Install DB-IP's free databases to see the country, city and network \
                         owner of every address, offline.",
                    ))
                    .wrap(),
                );
                if ui.button("Set up in Settings").clicked() {
                    *action = Some(Action::OpenSettings);
                }
            }
        } else {
            grid(ui, "addr-geo", |ui| {
                if let Some(l) = &info.location {
                    let country = if l.country_code.is_empty() {
                        l.country.clone()
                    } else {
                        format!("{} ({})", l.country, l.country_code)
                    };
                    row(ui, "Country", &country, false, action);
                    row(ui, "Region", &l.region, false, action);
                    row(ui, "City", &l.city, false, action);
                    row(ui, "Continent", &l.continent, false, action);
                    if l.in_eu {
                        row(ui, "European Union", "Yes", false, action);
                    }
                    if let (Some(lat), Some(lon)) = (l.latitude, l.longitude) {
                        row(
                            ui,
                            "Approx. position",
                            &format!("{lat:.2}, {lon:.2} (city level, not exact)"),
                            false,
                            action,
                        );
                    }
                }
                if let Some(n) = &info.network {
                    row(ui, "AS number", &format!("AS{}", n.number), true, action);
                    row(ui, "ISP / organisation", &n.organisation, true, action);
                    row(ui, "Network", &n.network, true, action);
                }
                if info.network.is_some() {
                    ui.label(widgets::muted("Kind of network"));
                    ui.label(format!("{} (best guess)", info.kind.label()))
                        .on_hover_text(info.kind.explain());
                    ui.end_row();
                }
            });
            attribution(ui);
        }
        ui.add_space(10.0);

        widgets::caption(ui, "Registration (RDAP)");
        let config = intel.config();
        match &state {
            RdapState::None | RdapState::Failed(_) => {
                if let RdapState::Failed(e) = &state {
                    ui.label(RichText::new(e).color(theme::warning()).size(12.5));
                }
                ui.add(
                    egui::Label::new(widgets::small(
                        "Who the address block is registered to, its abuse contact and dates, \
                         from the regional internet registry. Looking it up sends this address \
                         to that registry (ARIN, RIPE NCC, APNIC, LACNIC or AFRINIC).",
                    ))
                    .wrap(),
                );
                if config.rdap {
                    if ui
                        .button("Look up registration (RDAP)")
                        .on_hover_text("Sends this address to the registry over HTTPS")
                        .clicked()
                    {
                        *action = Some(Action::Lookup { refresh: false });
                    }
                } else {
                    ui.label(widgets::muted("Registration lookups are off in Settings."));
                }
            }
            RdapState::Queued | RdapState::Running => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(widgets::muted(if matches!(state, RdapState::Running) {
                        "Asking the registry…"
                    } else {
                        "Waiting to ask the registry…"
                    }));
                });
            }
            RdapState::Done(r) => {
                grid(ui, "addr-rdap", |ui| {
                    row(ui, "Organisation", &r.organisation, true, action);
                    row(ui, "Address", &r.organisation_address, false, action);
                    row(ui, "Network name", &r.name, true, action);
                    row(ui, "Handle", &r.handle, true, action);
                    if let (Some(s), Some(e)) = (r.start, r.end) {
                        row(ui, "Range", &format!("{s} – {e}"), true, action);
                    }
                    row(ui, "CIDR", &r.cidrs.join(", "), true, action);
                    row(ui, "Type", &r.kind, false, action);
                    row(ui, "Country", &r.country, false, action);
                    row(ui, "Abuse e-mail", &r.abuse_email, true, action);
                    row(ui, "Abuse phone", &r.abuse_phone, true, action);
                    row(ui, "Registered", date(&r.registered), false, action);
                    row(ui, "Last changed", date(&r.last_changed), false, action);
                    row(ui, "Parent block", &r.parent_handle, false, action);
                    row(ui, "Registry", &r.registry, false, action);
                });
                if let Some(asn) = info.asn()
                    && let Some(a) = intel.as_registration(asn)
                {
                    ui.add_space(4.0);
                    grid(ui, "addr-asn", |ui| {
                        row(ui, "AS name", &a.name, true, action);
                        row(ui, "AS holder", &a.organisation, true, action);
                        row(ui, "AS registered", date(&a.registered), false, action);
                        row(ui, "AS abuse e-mail", &a.abuse_email, true, action);
                    });
                }
                if !r.remarks.is_empty() {
                    ui.collapsing("Remarks from the registry", |ui| {
                        for line in &r.remarks {
                            ui.add(egui::Label::new(widgets::small(line.as_str())).wrap());
                        }
                    });
                }
                ui.horizontal(|ui| {
                    ui.label(widgets::small(format!(
                        "Fetched {} from {}",
                        geo::date_text(r.fetched_at),
                        rdap::registry_of(&r.source).map_or("the registry", |_| short_registry(r))
                    )));
                    if config.rdap && ui.small_button("Refresh").clicked() {
                        *action = Some(Action::Lookup { refresh: true });
                    }
                });
            }
        }
        ui.add_space(10.0);
        self.crowdsec_reputation(ui, ip, action);
        ui.add_space(10.0);
        ui.separator();
        ui.horizontal(|ui| {
            if ui
                .button("Copy all")
                .on_hover_text("Copy everything shown here as text")
                .clicked()
            {
                ui.ctx().copy_text(report(ip, Some(&info), reg.as_deref()));
                *action = Some(Action::Copied("Address details copied"));
            }
            ui.hyperlink_to(
                "WHOIS page in your browser",
                format!("https://search.arin.net/rdap/?query={ip}"),
            )
            .on_hover_text(
                "Opens search.arin.net in your web browser. That sends this address to ARIN, \
                 which finds the record at whichever registry holds it.",
            );
        });
    }

    /// CrowdSec's reputation of an internet address, on request.
    fn crowdsec_reputation(&self, ui: &mut Ui, ip: IpAddr, action: &mut Option<Action>) {
        use wiresight_collect::crowdsec::cti::{Answer, Item, State};
        widgets::caption(ui, "Reputation (CrowdSec)");
        let Some(cti) = &self.firewall_page.crowdsec.cti else {
            ui.label(widgets::muted("The lookup service could not start."));
            return;
        };
        let limit = self.prefs.firewall.crowdsec.cti.monthly_limit;
        let remaining = cti.remaining();
        let has_key = self.firewall_page.crowdsec.cti_key_stored;
        let ask = |ui: &mut Ui, action: &mut Option<Action>, label: &str| {
            if has_key {
                if ui
                    .add_enabled(remaining > 0, egui::Button::new(label))
                    .on_hover_text("Sends this address and your key to cti.api.crowdsec.net")
                    .clicked()
                {
                    *action = Some(Action::Reputation);
                }
                ui.label(widgets::small(format!(
                    "{remaining} of {limit} lookups left this month"
                )));
            } else if ui.button("Add a CrowdSec key in Settings").clicked() {
                *action = Some(Action::OpenFirewallSettings);
            }
        };
        let state = cti.state(ip);
        match state {
            State::None | State::Failed(_) => {
                if let State::Failed(e) = &state {
                    ui.label(RichText::new(e).color(theme::warning()).size(12.5));
                }
                ui.add(
                    egui::Label::new(widgets::small(
                        "What CrowdSec's network of sensors has seen this address do: its \
                         reputation, behaviours and attacks. Looking it up sends this address \
                         and your CTI key to cti.api.crowdsec.net and uses one of your monthly \
                         lookups.",
                    ))
                    .wrap(),
                );
                ui.horizontal(|ui| ask(ui, action, "Look up on CrowdSec"));
            }
            State::Queued | State::Running => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(widgets::muted("Asking CrowdSec…"));
                });
            }
            State::Done { answer, fetched_at } => {
                match &*answer {
                    Answer::NotKnown => {
                        ui.label("CrowdSec has no reports of this address.");
                    }
                    Answer::Found(r) => {
                        let color = match r.reputation.as_str() {
                            "malicious" => theme::alert(),
                            "suspicious" => theme::warning(),
                            "safe" | "benign" => theme::ok(),
                            _ => theme::muted(),
                        };
                        ui.horizontal(|ui| {
                            let word = if r.reputation.is_empty() {
                                "unknown"
                            } else {
                                r.reputation.as_str()
                            };
                            widgets::badge(ui, word, color);
                            if !r.confidence.is_empty() {
                                ui.label(widgets::small(format!("{} confidence", r.confidence)));
                            }
                        });
                        let titles = |items: &[Item]| {
                            items
                                .iter()
                                .map(|i| i.title().to_owned())
                                .collect::<Vec<_>>()
                                .join(", ")
                        };
                        grid(ui, "addr-crowdsec", |ui| {
                            if let Some(n) = r.background_noise_score {
                                let word = if r.background_noise.is_empty() {
                                    String::new()
                                } else {
                                    format!(" ({})", r.background_noise)
                                };
                                ui.label(widgets::muted("Background noise"));
                                ui.label(format!("{n} of 10{word}")).on_hover_text(
                                    "How much of the internet this address scans: 10 means it \
                                     knocks on everyone's door, 0 that it picks its targets.",
                                );
                                ui.end_row();
                            }
                            row(ui, "Behaviours", &titles(&r.behaviors), false, action);
                            row(
                                ui,
                                "Classified as",
                                &titles(&r.classifications),
                                false,
                                action,
                            );
                            row(
                                ui,
                                "Known false alarm",
                                &titles(&r.false_positives),
                                false,
                                action,
                            );
                            row(
                                ui,
                                "Attacks seen",
                                &titles(&r.attack_details),
                                false,
                                action,
                            );
                            let mitre = r
                                .mitre_techniques
                                .iter()
                                .map(|m| {
                                    if m.label.is_empty() {
                                        m.name.clone()
                                    } else {
                                        format!("{} {}", m.name, m.label)
                                    }
                                })
                                .collect::<Vec<_>>()
                                .join(", ");
                            row(ui, "MITRE techniques", &mitre, false, action);
                            row(ui, "CVEs", &r.cves.join(", "), true, action);
                            row(ui, "First seen", date(&r.first_seen), false, action);
                            row(ui, "Last seen", date(&r.last_seen), false, action);
                            let total: i64 = r.target_countries.iter().map(|(_, n)| *n).sum();
                            let targets = r
                                .target_countries
                                .iter()
                                .take(6)
                                .map(|(c, n)| {
                                    if total > 0 {
                                        format!("{c} {}%", n * 100 / total)
                                    } else {
                                        c.clone()
                                    }
                                })
                                .collect::<Vec<_>>()
                                .join(", ");
                            row(ui, "Targets in", &targets, false, action);
                            if let Some(s) = r.overall {
                                row(
                                    ui,
                                    "Scores (of 5)",
                                    &format!(
                                        "threat {}, aggressiveness {}, trust {}, anomaly {}",
                                        s.threat, s.aggressiveness, s.trust, s.anomaly
                                    ),
                                    false,
                                    action,
                                );
                            }
                            let network = match (r.ip_range.is_empty(), r.ip_range_score) {
                                (false, Some(score)) => {
                                    format!("{} (range score {score} of 5)", r.ip_range)
                                }
                                _ => r.ip_range.clone(),
                            };
                            row(ui, "Range", &network, false, action);
                            if r.proxy_or_vpn == Some(true) {
                                row(ui, "Proxy or VPN", "Yes", false, action);
                            }
                        });
                    }
                }
                ui.horizontal(|ui| {
                    ui.label(widgets::small(format!(
                        "Fetched {} ago from CrowdSec",
                        format::age(App::wall_clock().saturating_sub(fetched_at))
                    )));
                    ask(ui, action, "Look up again");
                });
            }
        }
    }

    /// This feature's section of Settings.
    /// Automatic checks for newer releases of the installed databases.
    fn database_updates(&mut self, ui: &mut Ui, status: &intel::Status) {
        let config = &mut self.prefs.intel;
        ui.checkbox(
            &mut config.auto_update,
            "Check for new releases of installed databases",
        )
        .on_hover_text(
            "Asks download.db-ip.com whether a newer release exists, and downloads it if so. \
             Nothing about your connections is sent.",
        );
        ui.add_enabled_ui(config.auto_update, |ui| {
            field(ui, "Check every", |ui| {
                ui.add(
                    egui::Slider::new(&mut config.update_days, 1..=90)
                        .suffix(" days")
                        .step_by(1.0)
                        .integer(),
                );
            });
        });
        ui.label(widgets::small(
            "DB-IP publishes a new release once a month, usually on the first day. A new file \
             is only downloaded when a newer month's release exists; checking more often picks \
             it up sooner after it appears.",
        ));
        let check = &status.update_check;
        let now = App::wall_clock();
        let mut parts = Vec::new();
        if check.running {
            parts.push("Checking now…".to_owned());
        } else if check.at == 0 {
            parts.push("Not checked yet".to_owned());
        } else {
            parts.push(format!(
                "Last checked {} ago",
                format::age(now.saturating_sub(check.at))
            ));
        }
        let installed = status.city.installed || status.asn.installed;
        match config
            .clone()
            .repaired()
            .next_update_check(check.at, check.failed)
        {
            Some(_) if !installed => parts.push("checks start once a database is installed".into()),
            Some(next) if next > now && !check.running => {
                parts.push(format!("next check in {}", format::age(next - now)))
            }
            Some(_) if !check.running => parts.push("next check soon".into()),
            _ => {}
        }
        ui.horizontal(|ui| {
            ui.label(widgets::small(parts.join(" · ")));
            if installed
                && !check.running
                && status.download.is_none()
                && ui
                    .small_button("Check now")
                    .on_hover_text("Look for a newer release now")
                    .clicked()
                && !self.remote_page.intel.check_for_updates()
            {
                self.notify("Could not start the check");
            }
        });
        if !check.note.is_empty() && !check.running {
            ui.add(
                egui::Label::new(widgets::small(check.note.as_str()).color(if check.failed {
                    theme::warning()
                } else {
                    theme::muted()
                }))
                .wrap(),
            );
        }
    }

    pub(crate) fn remote_settings(&mut self, ui: &mut Ui) {
        let status = self.remote_page.intel.status();
        section(
            ui,
            "Address lookup",
            "Where the other end of a connection is and who runs it: country, city, \
             internet provider or company, AS number, and the registration record.",
        );
        note_frame(theme::ok()).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(widgets::strong("What is sent where"));
            for line in [
                "Private, reserved and special addresses (home network, carrier-grade NAT, \
                 multicast, documentation ranges…) are explained from a built-in list. \
                 Nothing is sent.",
                "Location databases: downloaded from download.db-ip.com only when you press \
                 Download (or when a newer release is out, if you turn on update checks). \
                 After that every lookup \
                 happens on this PC.",
                "Registration lookups (RDAP): send the address to its regional registry \
                 (ARIN, RIPE NCC, APNIC, LACNIC or AFRINIC) over HTTPS, after fetching the \
                 registries' list from data.iana.org. Only when you press the button, \
                 unless you turn on automatic lookups.",
                "The WHOIS link in an address's details opens your browser at search.arin.net.",
            ] {
                ui.horizontal_top(|ui| {
                    ui.label(widgets::small("•"));
                    ui.add(egui::Label::new(widgets::small(line)).wrap());
                });
            }
        });

        sub(ui, "Offline databases (DB-IP Lite)");
        ui.checkbox(
            &mut self.prefs.intel.use_databases,
            "Use the databases when they are installed",
        );
        ui.add_space(4.0);
        let downloading = status.download.clone();
        let dir = wiresight_collect::data_dir().map(|d| d.join("intel"));
        let mut act: Option<(DbKind, bool)> = None;
        for kind in DbKind::ALL {
            let db = status.db(kind);
            widgets::card(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(widgets::strong(kind.label()));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if db.installed
                            && ui
                                .add_enabled(downloading.is_none(), egui::Button::new("Delete"))
                                .on_hover_text("Delete the file from this PC")
                                .clicked()
                        {
                            act = Some((kind, false));
                        }
                        let word = if db.installed { "Update" } else { "Download" };
                        if ui
                            .add_enabled(downloading.is_none(), egui::Button::new(word))
                            .on_hover_text(format!(
                                "Download the latest release from {} ({})",
                                geo::DOWNLOAD_HOST,
                                kind.approx_size()
                            ))
                            .clicked()
                        {
                            act = Some((kind, true));
                        }
                    });
                });
                ui.label(widgets::small(kind.what()));
                let line = if db.installed {
                    let mut parts = vec![format!("Installed, {}", format::bytes(db.size))];
                    if !db.release.is_empty() {
                        parts.push(format!("release {}", db.release));
                    } else if db.build_epoch > 0 {
                        parts.push(format!("built {}", geo::date_text(db.build_epoch)));
                    }
                    if db.downloaded_at > 0 {
                        parts.push(format!("downloaded {}", geo::date_text(db.downloaded_at)));
                    }
                    parts.join(" · ")
                } else {
                    format!("Not installed. {}.", kind.approx_size())
                };
                ui.label(RichText::new(line).size(12.5).color(if db.installed {
                    theme::ok()
                } else {
                    theme::muted()
                }));
                if let Some(e) = &db.error {
                    ui.label(
                        RichText::new(format!("Could not open it: {e}"))
                            .color(theme::warning())
                            .size(12.5),
                    );
                }
                if let Some(d) = downloading.as_ref().filter(|d| d.kind == kind) {
                    let fraction = if d.total > 0 {
                        d.received as f32 / d.total as f32
                    } else {
                        0.0
                    };
                    ui.horizontal(|ui| {
                        ui.add(egui::ProgressBar::new(fraction).desired_width(280.0).text(
                            if d.total > 0 {
                                format!(
                                    "{} of {}",
                                    format::bytes(d.received),
                                    format::bytes(d.total)
                                )
                            } else {
                                format::bytes(d.received)
                            },
                        ));
                        if ui.button("Cancel").clicked() {
                            self.remote_page.intel.cancel_download();
                        }
                    });
                }
            });
            ui.add_space(4.0);
        }
        if let Some((kind, Some(e))) = &status.last_download {
            ui.label(
                RichText::new(format!("{}: {e}", kind.label()))
                    .color(theme::warning())
                    .size(12.5),
            );
        }
        match act {
            Some((kind, true)) => {
                if self.remote_page.intel.download(kind) {
                    self.notify(format!("Downloading {}", kind.label()));
                } else {
                    self.notify("Could not start the download");
                }
            }
            Some((kind, false)) => match self.remote_page.intel.delete(kind) {
                Ok(()) => self.notify(format!("{} deleted", kind.label())),
                Err(e) => self.notify(e),
            },
            None => {}
        }
        self.database_updates(ui, &status);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            ui.label(widgets::small("Data by DB-IP, licensed under "));
            ui.hyperlink_to(RichText::new("CC BY 4.0").size(12.0), geo::LICENCE_URL)
                .on_hover_text(geo::LICENCE);
            ui.label(widgets::small(". Wiresight shows “"));
            attribution(ui);
            ui.label(widgets::small("” wherever it uses it. Stored in "));
            ui.label(
                widgets::small(dir.as_ref().map_or("the app data folder".to_owned(), |d| {
                    d.display().to_string()
                }))
                .monospace(),
            );
            ui.label(widgets::small("."));
        });

        sub(ui, "Registration lookups (RDAP)");
        let config = &mut self.prefs.intel;
        ui.checkbox(
            &mut config.rdap,
            "Allow looking up registration records (when you press the button)",
        );
        ui.add_enabled_ui(config.rdap, |ui| {
            ui.checkbox(
                &mut config.rdap_auto,
                "Also look up internet addresses automatically",
            )
            .on_hover_text(
                "Every new internet address this PC talks to is sent to its registry, a few \
                 a minute. Answers cover whole address blocks and are reused.",
            );
            if config.rdap_auto {
                ui.label(
                    widgets::small(
                        "Automatic lookups tell the registries which addresses this PC \
                         talks to.",
                    )
                    .color(theme::warning()),
                );
            }
            field(ui, "Automatic lookups per minute", |ui| {
                ui.add(egui::Slider::new(&mut config.rdap_per_minute, 1..=60));
            });
            field(ui, "Reuse answers for", |ui| {
                ui.add(
                    egui::DragValue::new(&mut config.rdap_cache_days)
                        .range(1..=365)
                        .suffix(" days"),
                );
                ui.label(widgets::small("registrations rarely change"));
            });
        });

        sub(ui, "Saved answers");
        field(ui, "Keep at most", |ui| {
            ui.add(
                egui::DragValue::new(&mut self.prefs.intel.cache_entries)
                    .range(100..=50_000)
                    .speed(10)
                    .suffix(" records"),
            );
        });
        let line = |ui: &mut Ui, label: &str, value: String| {
            field(ui, label, |ui| {
                ui.label(value);
            });
        };
        line(
            ui,
            "Registration records saved",
            status.rdap_cached.to_string(),
        );
        line(ui, "Lookups sent since start", status.rdap_sent.to_string());
        line(ui, "Waiting", status.rdap_queued.to_string());
        line(ui, "Addresses described", status.local_cached.to_string());
        if let Some(until) = status.rdap_paused_until {
            line(
                ui,
                "Paused by a registry",
                format!(
                    "rate limit, resuming in {}",
                    format::age(until.saturating_sub(App::wall_clock()))
                ),
            );
        }
        if let Some(e) = &status.last_rdap_error {
            ui.add(
                egui::Label::new(
                    RichText::new(format!("Last problem: {e}"))
                        .color(theme::warning())
                        .size(12.5),
                )
                .wrap(),
            );
        }
        if ui
            .button("Forget saved answers")
            .on_hover_text("Delete every saved registration record")
            .clicked()
        {
            self.remote_page.intel.clear_cache();
            self.notify("Saved registration records deleted");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentences_read_naturally() {
        let intel = Intel::with_dir(None, intel::Config::default(), || {});
        let private = intel.lookup_now("192.168.1.1".parse().expect("ip"));
        assert!(sentence(&private, None).starts_with("Private network: "));
        let public = intel.lookup_now("8.8.8.8".parse().expect("ip"));
        assert_eq!(
            sentence(&public, None),
            "An internet address. This is Google Public DNS."
        );
        let reg = Registration {
            organisation: "Google LLC".into(),
            ..Registration::default()
        };
        assert_eq!(
            sentence(&public, Some(&reg)),
            "An internet address, on the network of Google LLC. This is Google Public DNS."
        );
        let text = report("8.8.8.8".parse().expect("ip"), Some(&public), Some(&reg));
        assert!(text.contains("Organisation: Google LLC"));
        assert!(!text.contains("Abuse e-mail"));
    }

    #[test]
    fn brief_is_empty_without_sources() {
        let intel = Intel::with_dir(None, intel::Config::default(), || {});
        let ip: IpAddr = "10.0.0.1".parse().expect("ip");
        let _ = intel.lookup_now(ip);
        let b = brief(&intel, ip);
        assert_eq!(b.special, Some("Private network"));
        assert!(b.country.is_empty() && b.org.is_empty() && b.asn.is_none());
    }
}
