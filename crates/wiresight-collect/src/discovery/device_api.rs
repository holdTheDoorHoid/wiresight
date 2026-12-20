//! Asking smart devices about themselves: the small, read-only information
//! pages that Google Cast, Roku, Sonos, Philips Hue, Shelly, WLED, Elgato
//! and network printers (IPP) answer without a login, plus what ESPHome
//! devices announce over Bonjour.
//!
//! A device is only asked when there is a clue it is that kind of device:
//! a Bonjour service, a UPnP type, its maker, or an open port. Every
//! request goes to one private address on a network this PC is attached to
//! ([`check_target`]), to a fixed path, with a short deadline and a byte
//! limit. Redirects are never followed. Replies are hostile until cleaned:
//! every text is cut short and stripped of control characters.
//!
//! The settings ([`AskConfig`]) also hold the web and certificate options
//! used when reading open ports ([`super::banner`]), and [`clues`] turns
//! all of it into evidence for the device guess.

use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::banner::{self, WebOptions, decode_entities, host_header};
use super::cert::CertInfo;
use super::classify::DeviceKind;
use super::net::{IpNet, Mac, check_target};
use super::pool::{JobProgress, for_each};
use super::ssdp;
use super::store::{Device, Store};

/// Most bytes read from one reply.
const MAX_REPLY: usize = 64 * 1024;
/// Longest text kept from a reply.
const MAX_TEXT: usize = 80;
/// Extra facts kept per reply.
const MAX_EXTRA: usize = 8;
/// Devices asked per round at most.
const MAX_DEVICES: usize = 256;
/// Devices are asked again after this long, unless the user asks.
const REASK: u64 = 12 * 3600;

/// A kind of device that can be asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Api {
    Cast,
    Roku,
    Sonos,
    Hue,
    Shelly,
    EspHome,
    Printer,
    Wled,
    Elgato,
}

impl Api {
    pub const ALL: [Api; 9] = [
        Api::Cast,
        Api::Roku,
        Api::Sonos,
        Api::Hue,
        Api::Shelly,
        Api::EspHome,
        Api::Printer,
        Api::Wled,
        Api::Elgato,
    ];

    /// Saved with the reply; never changes.
    pub fn key(self) -> &'static str {
        match self {
            Api::Cast => "cast",
            Api::Roku => "roku",
            Api::Sonos => "sonos",
            Api::Hue => "hue",
            Api::Shelly => "shelly",
            Api::EspHome => "esphome",
            Api::Printer => "ipp",
            Api::Wled => "wled",
            Api::Elgato => "elgato",
        }
    }

    pub fn from_key(key: &str) -> Option<Api> {
        Api::ALL.into_iter().find(|a| a.key() == key)
    }

    pub fn label(self) -> &'static str {
        match self {
            Api::Cast => "Google Cast (Chromecast, Nest)",
            Api::Roku => "Roku",
            Api::Sonos => "Sonos",
            Api::Hue => "Philips Hue bridge",
            Api::Shelly => "Shelly",
            Api::EspHome => "ESPHome",
            Api::Printer => "Network printers (IPP)",
            Api::Wled => "WLED light strips",
            Api::Elgato => "Elgato lights",
        }
    }

    /// What is asked, in plain words.
    pub fn explain(self) -> &'static str {
        match self {
            Api::Cast => "Reads the name, model and software version from port 8008.",
            Api::Roku => "Reads the model, name and software version from port 8060.",
            Api::Sonos => "Reads the room, model and software version from port 1400.",
            Api::Hue => "Reads the bridge's public settings page: name, model, software.",
            Api::Shelly => "Reads the model, software version and whether a password is set.",
            Api::EspHome => "Uses what the device announces; nothing is sent to it.",
            Api::Printer => "Asks for the make, model, status and firmware (IPP, port 631).",
            Api::Wled => "Reads the name, version and number of lights.",
            Api::Elgato => "Reads the model, name and firmware from port 9123.",
        }
    }
}

/// Which kinds of device to ask. All on by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Brands {
    pub cast: bool,
    pub roku: bool,
    pub sonos: bool,
    pub hue: bool,
    pub shelly: bool,
    pub esphome: bool,
    pub printers: bool,
    pub wled: bool,
    pub elgato: bool,
}

impl Default for Brands {
    fn default() -> Self {
        Brands {
            cast: true,
            roku: true,
            sonos: true,
            hue: true,
            shelly: true,
            esphome: true,
            printers: true,
            wled: true,
            elgato: true,
        }
    }
}

impl Brands {
    pub fn get_mut(&mut self, api: Api) -> &mut bool {
        match api {
            Api::Cast => &mut self.cast,
            Api::Roku => &mut self.roku,
            Api::Sonos => &mut self.sonos,
            Api::Hue => &mut self.hue,
            Api::Shelly => &mut self.shelly,
            Api::EspHome => &mut self.esphome,
            Api::Printer => &mut self.printers,
            Api::Wled => &mut self.wled,
            Api::Elgato => &mut self.elgato,
        }
    }

    pub fn get(&self, api: Api) -> bool {
        match api {
            Api::Cast => self.cast,
            Api::Roku => self.roku,
            Api::Sonos => self.sonos,
            Api::Hue => self.hue,
            Api::Shelly => self.shelly,
            Api::EspHome => self.esphome,
            Api::Printer => self.printers,
            Api::Wled => self.wled,
            Api::Elgato => self.elgato,
        }
    }
}

/// Settings for web details, certificates and asking smart devices, in
/// Settings › Network scan. Everything is read-only, needs no login and
/// stays on the local network, so it is all on by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AskConfig {
    /// Read web pages' title, `Server` and `X-Powered-By` (`GET /`).
    pub web_details: bool,
    /// Fetch and fingerprint `/favicon.ico`.
    pub favicon: bool,
    /// Read TLS certificates.
    pub certificates: bool,
    /// Ask smart devices about themselves.
    pub smart_devices: bool,
    pub brands: Brands,
    /// Longest wait for one request.
    pub timeout_ms: u32,
}

impl Default for AskConfig {
    fn default() -> Self {
        AskConfig {
            web_details: true,
            favicon: true,
            certificates: true,
            smart_devices: true,
            brands: Brands::default(),
            timeout_ms: 3000,
        }
    }
}

impl AskConfig {
    pub fn timeout(&self) -> Duration {
        Duration::from_millis(u64::from(self.timeout_ms.clamp(500, 10_000)))
    }

    /// What to ask open web and TLS ports.
    pub fn web(&self) -> WebOptions {
        WebOptions {
            details: self.web_details,
            favicon: self.web_details && self.favicon,
            cert: self.certificates,
            timeout: self.timeout(),
        }
    }
}

/// What one device said when asked.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiReport {
    /// Which kind of question ([`Api::key`]).
    pub api: String,
    /// Unix seconds.
    pub at: u64,
    pub name: Option<String>,
    pub maker: Option<String>,
    pub model: Option<String>,
    pub firmware: Option<String>,
    /// Identifies this one device: shown masked, as the identity settings
    /// say.
    pub serial: Option<String>,
    /// What it is doing: "Idle", "Standby", "Printing".
    pub state: Option<String>,
    /// More facts, label and value.
    pub extra: Vec<(String, String)>,
}

impl ApiReport {
    fn new(api: Api) -> Self {
        ApiReport {
            api: api.key().to_owned(),
            ..Default::default()
        }
    }

    pub fn kind(&self) -> Option<Api> {
        Api::from_key(&self.api)
    }

    fn extra(&mut self, label: &str, value: Option<String>) {
        if let Some(value) = value
            && self.extra.len() < MAX_EXTRA
        {
            self.extra.push((label.to_owned(), value));
        }
    }

    fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.maker.is_none()
            && self.model.is_none()
            && self.firmware.is_none()
            && self.serial.is_none()
            && self.state.is_none()
            && self.extra.is_empty()
    }

    /// Maker and model in one line.
    pub fn product(&self) -> Option<String> {
        match (&self.maker, &self.model) {
            (Some(maker), Some(model))
                if !model.to_lowercase().starts_with(&maker.to_lowercase()) =>
            {
                Some(format!("{maker} {model}"))
            }
            (_, Some(model)) => Some(model.clone()),
            (Some(maker), None) => Some(maker.clone()),
            (None, None) => None,
        }
    }
}

/// What a device said about itself when asked. Part of [`Device`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceFacts {
    /// When it was last asked, Unix seconds.
    pub asked_at: u64,
    /// One reply per kind of question, newest kept.
    pub reports: Vec<ApiReport>,
}

impl DeviceFacts {
    pub fn is_empty(&self) -> bool {
        self.reports.is_empty()
    }

    fn put(&mut self, report: ApiReport) {
        self.reports.retain(|r| r.api != report.api);
        if self.reports.len() < Api::ALL.len() {
            self.reports.push(report);
        }
    }

    pub(crate) fn absorb(&mut self, other: DeviceFacts) {
        self.asked_at = self.asked_at.max(other.asked_at);
        for report in other.reports {
            if !self.reports.iter().any(|r| r.api == report.api) {
                self.put(report);
            }
        }
    }

    /// The model a device reported, for names and the guess.
    pub fn product(&self) -> Option<String> {
        self.reports.iter().find_map(ApiReport::product)
    }
}

/// Printable text from an untrusted value: control characters dropped,
/// trimmed, at most [`MAX_TEXT`] characters.
fn clean(text: &str) -> Option<String> {
    let out: String = text
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT)
        .collect::<String>()
        .trim()
        .to_owned();
    (!out.is_empty()).then_some(out)
}

fn json_text(value: &Value, path: &[&str]) -> Option<String> {
    let mut v = value;
    for key in path {
        v = v.get(key)?;
    }
    match v {
        Value::String(s) => clean(s),
        Value::Number(n) => clean(&n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn json(body: &[u8]) -> Option<Value> {
    if body.len() > MAX_REPLY {
        return None;
    }
    serde_json::from_slice::<Value>(body)
        .ok()
        .filter(Value::is_object)
}

/// The text of the first `<name>` element.
fn xml_tag(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&format!("</{name}>"))?;
    clean(&decode_entities(xml.get(start..end)?))
}

/// Google Cast: `/setup/eureka_info`.
pub fn parse_cast(body: &[u8]) -> Option<ApiReport> {
    let v = json(body)?;
    let mut r = ApiReport::new(Api::Cast);
    r.name = json_text(&v, &["name"]);
    r.model = json_text(&v, &["device_info", "model_name"]);
    r.maker = json_text(&v, &["device_info", "manufacturer"]);
    r.firmware = json_text(&v, &["build_info", "cast_build_revision"])
        .or_else(|| json_text(&v, &["cast_build_revision"]))
        .or_else(|| json_text(&v, &["build_info", "system_build_number"]))
        .or_else(|| json_text(&v, &["build_version"]));
    (!r.is_empty()).then_some(r)
}

/// Roku: `/query/device-info`.
pub fn parse_roku(body: &[u8]) -> Option<ApiReport> {
    let xml = String::from_utf8_lossy(body.get(..body.len().min(MAX_REPLY))?);
    if !xml.contains("<device-info") {
        return None;
    }
    let mut r = ApiReport::new(Api::Roku);
    r.name = xml_tag(&xml, "user-device-name").or_else(|| xml_tag(&xml, "friendly-device-name"));
    r.maker = xml_tag(&xml, "vendor-name");
    r.model = match (xml_tag(&xml, "model-name"), xml_tag(&xml, "model-number")) {
        (Some(name), Some(number)) => Some(format!("{name} ({number})")),
        (name, number) => name.or(number),
    };
    r.firmware = match (
        xml_tag(&xml, "software-version"),
        xml_tag(&xml, "software-build"),
    ) {
        (Some(v), Some(b)) => Some(format!("{v} build {b}")),
        (v, b) => v.or(b),
    };
    r.serial = xml_tag(&xml, "serial-number");
    r.state = xml_tag(&xml, "power-mode").map(|m| match m.as_str() {
        "PowerOn" => "On".to_owned(),
        "DisplayOff" => "Screen off".to_owned(),
        "Ready" | "Headless" => "Standby".to_owned(),
        other => other.to_owned(),
    });
    if xml_tag(&xml, "is-tv").as_deref() == Some("true") {
        r.extra("Type", Some("Roku TV".into()));
    }
    (!r.is_empty()).then_some(r)
}

/// Sonos: `/xml/device_description.xml`.
pub fn parse_sonos(body: &[u8]) -> Option<ApiReport> {
    let xml = String::from_utf8_lossy(body.get(..body.len().min(MAX_REPLY))?);
    let upnp = ssdp::parse_description(&xml);
    let mut r = ApiReport::new(Api::Sonos);
    r.name = xml_tag(&xml, "roomName").or(upnp.friendly_name);
    r.maker = upnp.manufacturer;
    r.model = xml_tag(&xml, "displayName").or(upnp.model_name);
    r.firmware = match (xml_tag(&xml, "displayVersion"), upnp.firmware) {
        (Some(display), Some(build)) => Some(format!("{display} ({build})")),
        (display, build) => display.or(build),
    };
    r.serial = upnp.serial_number;
    (r.model.is_some() || r.name.is_some()).then_some(r)
}

/// Philips Hue: `/api/config`, which answers a few public fields without
/// a login.
pub fn parse_hue(body: &[u8]) -> Option<ApiReport> {
    let v = json(body)?;
    // Anything else (an error list) is not a bridge.
    v.get("bridgeid").or(v.get("swversion"))?;
    let mut r = ApiReport::new(Api::Hue);
    r.maker = Some("Philips Hue".into());
    r.name = json_text(&v, &["name"]);
    r.model = json_text(&v, &["modelid"]).map(|m| match m.as_str() {
        "BSB001" => "Bridge (round, first generation)".to_owned(),
        "BSB002" => "Bridge (square)".to_owned(),
        "BSB003" => "Bridge Pro".to_owned(),
        other => format!("Bridge {other}"),
    });
    r.firmware = json_text(&v, &["swversion"]);
    r.serial = json_text(&v, &["bridgeid"]);
    r.extra("API version", json_text(&v, &["apiversion"]));
    if json_text(&v, &["factorynew"]).as_deref() == Some("true") {
        r.state = Some("Not set up yet".into());
    }
    Some(r)
}

/// Shelly: `/shelly`, first and later generations.
pub fn parse_shelly(body: &[u8]) -> Option<ApiReport> {
    let v = json(body)?;
    let mut r = ApiReport::new(Api::Shelly);
    r.maker = Some("Shelly".into());
    if v.get("gen").is_some() {
        r.name = json_text(&v, &["name"]);
        r.model = match (json_text(&v, &["app"]), json_text(&v, &["model"])) {
            (Some(app), Some(model)) => Some(format!("{app} ({model})")),
            (app, model) => app.or(model),
        };
        r.firmware = json_text(&v, &["ver"]).or_else(|| json_text(&v, &["fw_id"]));
        r.extra("Generation", json_text(&v, &["gen"]));
        r.extra("Password", login(json_text(&v, &["auth_en"])));
    } else {
        r.model = json_text(&v, &["type"]);
        r.firmware = json_text(&v, &["fw"]);
        r.extra("Password", login(json_text(&v, &["auth"])));
    }
    r.model.as_ref()?;
    Some(r)
}

fn login(on: Option<String>) -> Option<String> {
    match on.as_deref() {
        Some("true") => Some("Set".into()),
        Some("false") => Some("Not set: anyone on your network can control it".into()),
        _ => None,
    }
}

/// WLED: `/json/info`.
pub fn parse_wled(body: &[u8]) -> Option<ApiReport> {
    let v = json(body)?;
    json_text(&v, &["ver"])?;
    let mut r = ApiReport::new(Api::Wled);
    r.name = json_text(&v, &["name"]);
    r.maker = json_text(&v, &["brand"]).or(Some("WLED".into()));
    r.model = match (json_text(&v, &["product"]), json_text(&v, &["arch"])) {
        (Some(p), Some(a)) => Some(format!("{p} ({a})")),
        (p, a) => p.or(a),
    };
    r.firmware = json_text(&v, &["ver"]);
    r.extra("Lights", json_text(&v, &["leds", "count"]));
    Some(r)
}

/// Elgato lights: `/elgato/accessory-info`.
pub fn parse_elgato(body: &[u8]) -> Option<ApiReport> {
    let v = json(body)?;
    let mut r = ApiReport::new(Api::Elgato);
    r.model = json_text(&v, &["productName"]);
    r.model.as_ref()?;
    r.maker = Some("Elgato".into());
    r.name = json_text(&v, &["displayName"]);
    r.firmware = json_text(&v, &["firmwareVersion"]);
    r.serial = json_text(&v, &["serialNumber"]);
    Some(r)
}

/// ESPHome devices announce their details over Bonjour; their own API
/// needs a handshake, so nothing is sent to them.
pub fn esphome_report(d: &Device) -> Option<ApiReport> {
    let txt = |key: &str| d.ident.txt_value("_esphomelib._tcp", key).and_then(clean);
    let version = txt("version");
    let mut r = ApiReport::new(Api::EspHome);
    r.name = txt("friendly_name");
    r.model = txt("project_name").or_else(|| match (txt("board"), txt("platform")) {
        (Some(b), Some(p)) => Some(format!("{b} ({p})")),
        (b, p) => b.or(p),
    });
    r.firmware = match (txt("project_version"), &version) {
        (Some(p), Some(v)) => Some(format!("{p}, ESPHome {v}")),
        (None, Some(v)) => Some(format!("ESPHome {v}")),
        (p, None) => p,
    };
    (!r.is_empty()).then_some(r)
}

// IPP (RFC 8011): one Get-Printer-Attributes request.

const IPP_ATTRIBUTES: [&str; 7] = [
    "printer-make-and-model",
    "printer-state",
    "printer-state-reasons",
    "printer-firmware-string-version",
    "printer-info",
    "printer-name",
    "printer-device-id",
];

fn ipp_attribute(out: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

/// A Get-Printer-Attributes request for `uri`.
pub fn ipp_request(uri: &str) -> Vec<u8> {
    let mut out = vec![0x01, 0x01, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01, 0x01];
    ipp_attribute(&mut out, 0x47, "attributes-charset", b"utf-8");
    ipp_attribute(&mut out, 0x48, "attributes-natural-language", b"en");
    ipp_attribute(&mut out, 0x45, "printer-uri", uri.as_bytes());
    for (i, name) in IPP_ATTRIBUTES.iter().enumerate() {
        let label = if i == 0 { "requested-attributes" } else { "" };
        ipp_attribute(&mut out, 0x44, label, name.as_bytes());
    }
    out.push(0x03);
    out
}

/// Attribute values in an IPP reply, by name, as text.
fn ipp_values(body: &[u8]) -> Option<Vec<(String, String)>> {
    if body.len() < 8 || body.len() > MAX_REPLY {
        return None;
    }
    let status = u16::from_be_bytes([body[2], body[3]]);
    if status >= 0x0100 {
        return None;
    }
    let mut out: Vec<(String, String)> = Vec::new();
    let mut pos = 8;
    let mut name = String::new();
    let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
        let slice = body.get(*pos..pos.checked_add(n)?)?;
        *pos += n;
        Some(slice)
    };
    for _ in 0..1024 {
        let &tag = body.get(pos)?;
        pos += 1;
        if tag == 0x03 {
            break;
        }
        if tag <= 0x0F {
            continue;
        }
        let name_len = usize::from(u16::from_be_bytes(take(&mut pos, 2)?.try_into().ok()?));
        let this = take(&mut pos, name_len)?;
        let value_len = usize::from(u16::from_be_bytes(take(&mut pos, 2)?.try_into().ok()?));
        let value = take(&mut pos, value_len)?;
        if name_len > 0 {
            name = String::from_utf8_lossy(this).chars().take(64).collect();
        }
        if !IPP_ATTRIBUTES.contains(&name.as_str()) {
            continue;
        }
        let text = match tag {
            0x21 | 0x23 if value.len() == 4 => {
                Some(i32::from_be_bytes([value[0], value[1], value[2], value[3]]).to_string())
            }
            0x35 | 0x36 => {
                // Language, then text, each with a length.
                let lang = usize::from(u16::from_be_bytes([*value.first()?, *value.get(1)?]));
                let at = 2 + lang;
                let len = usize::from(u16::from_be_bytes([*value.get(at)?, *value.get(at + 1)?]));
                value
                    .get(at + 2..at + 2 + len)
                    .and_then(|t| clean(&String::from_utf8_lossy(t)))
            }
            0x41..=0x49 => clean(&String::from_utf8_lossy(value)),
            _ => None,
        };
        if let Some(text) = text
            && out.iter().filter(|(n, _)| *n == name).count() < 4
            && out.len() < 64
        {
            out.push((name.clone(), text));
        }
    }
    Some(out)
}

/// A printer's reply to Get-Printer-Attributes.
pub fn parse_ipp(body: &[u8]) -> Option<ApiReport> {
    let values = ipp_values(body)?;
    let first = |name: &str| {
        values
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    };
    let mut r = ApiReport::new(Api::Printer);
    r.model = first("printer-make-and-model");
    r.name = first("printer-info").or_else(|| first("printer-name"));
    r.firmware = first("printer-firmware-string-version");
    let state = first("printer-state").map(|s| match s.as_str() {
        "3" => "Idle".to_owned(),
        "4" => "Printing".to_owned(),
        "5" => "Stopped".to_owned(),
        other => format!("State {other}"),
    });
    let reasons: Vec<String> = values
        .iter()
        .filter(|(n, v)| n == "printer-state-reasons" && v != "none")
        .map(|(_, v)| {
            v.trim_end_matches("-report")
                .trim_end_matches("-warning")
                .trim_end_matches("-error")
                .replace('-', " ")
        })
        .collect();
    r.state = match (state, reasons.is_empty()) {
        (Some(s), false) => Some(format!("{s}: {}", reasons.join(", "))),
        (s, _) => s,
    };
    // The IEEE 1284 device ID: "MFG:HP;MDL:...;SN:...;".
    if let Some(id) = first("printer-device-id") {
        for part in id.split(';') {
            let Some((key, value)) = part.split_once(':') else {
                continue;
            };
            match key.trim().to_ascii_uppercase().as_str() {
                "MFG" | "MANUFACTURER" if r.maker.is_none() => r.maker = clean(value),
                "SN" | "SERN" | "SERIALNUMBER" if r.serial.is_none() => r.serial = clean(value),
                _ => {}
            }
        }
    }
    (!r.is_empty()).then_some(r)
}

/// The printing path a printer announces (`rp`), or the usual one.
fn ipp_path(d: &Device) -> String {
    let announced = d
        .ident
        .txt_value("_ipp._tcp", "rp")
        .filter(|rp| {
            rp.len() <= 64
                && rp
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.'))
                && !rp.contains("..")
        })
        .map(|rp| rp.trim_start_matches('/').to_owned());
    format!("/{}", announced.unwrap_or_else(|| "ipp/print".into()))
}

/// The questions worth asking `d`, by the clues it gave.
pub fn plan(d: &Device, vendor: Option<&str>, brands: &Brands) -> Vec<Api> {
    let service = |s: &str| d.mdns_services.iter().any(|x| x == s);
    let port = |p: u16| d.ports.contains_key(&p);
    let maker = |words: &[&str]| {
        let v = vendor.unwrap_or("").to_lowercase();
        let u = d
            .upnp
            .as_ref()
            .and_then(|u| u.manufacturer.as_deref())
            .unwrap_or("")
            .to_lowercase();
        words.iter().any(|w| v.contains(w) || u.contains(w))
    };
    let named = |word: &str| {
        d.mdns_name
            .iter()
            .chain(d.mdns_instances.iter())
            .chain(d.dns_name.iter())
            .any(|n| n.to_lowercase().contains(word))
    };
    let upnp_model = |word: &str| {
        d.upnp
            .as_ref()
            .and_then(|u| u.model_name.as_deref())
            .is_some_and(|m| m.to_lowercase().contains(word))
    };
    let mut out = Vec::new();
    let mut want = |api: Api, clue: bool| {
        if clue && brands.get(api) {
            out.push(api);
        }
    };
    want(Api::Cast, service("_googlecast._tcp") || port(8008));
    want(
        Api::Roku,
        port(8060) || d.ssdp_types.iter().any(|t| t.contains("roku")) || maker(&["roku"]),
    );
    want(
        Api::Sonos,
        service("_sonos._tcp")
            || port(1400)
            || maker(&["sonos"])
            || d.upnp.as_ref().and_then(|u| u.kind()) == Some("ZonePlayer"),
    );
    want(
        Api::Hue,
        service("_hue._tcp") || upnp_model("hue bridge") || maker(&["signify", "philips lighting"]),
    );
    want(
        Api::Shelly,
        service("_shelly._tcp") || named("shelly") || maker(&["shelly", "allterco"]),
    );
    want(Api::EspHome, d.ident.txt.contains_key("_esphomelib._tcp"));
    want(Api::Printer, port(631));
    want(Api::Wled, service("_wled._tcp") || named("wled"));
    want(Api::Elgato, service("_elg._tcp") || port(9123));
    out
}

/// Ask one question. `None` when there is no answer worth keeping.
fn ask(api: Api, ip: IpAddr, ipp_path: &str, timeout: Duration) -> Option<ApiReport> {
    let get = |port: u16, path: &str, parse: fn(&[u8]) -> Option<ApiReport>| {
        let addr = SocketAddr::new(ip, port);
        let host = format!("{}:{port}", host_header(ip));
        match banner::http_get(addr, &host, path, MAX_REPLY, timeout) {
            Some((200, _, body)) => parse(&body),
            _ => None,
        }
    };
    match api {
        Api::Cast => get(
            8008,
            "/setup/eureka_info?params=name,build_info,device_info",
            parse_cast,
        ),
        Api::Roku => get(8060, "/query/device-info", parse_roku),
        Api::Sonos => get(1400, "/xml/device_description.xml", parse_sonos),
        Api::Hue => get(80, "/api/config", parse_hue),
        Api::Shelly => get(80, "/shelly", parse_shelly),
        Api::Wled => get(80, "/json/info", parse_wled),
        Api::Elgato => get(9123, "/elgato/accessory-info", parse_elgato),
        Api::Printer => {
            let host = format!("{}:631", host_header(ip));
            let request = ipp_request(&format!("ipp://{host}{ipp_path}"));
            match banner::http_request(
                SocketAddr::new(ip, 631),
                &host,
                "POST",
                ipp_path,
                Some(("application/ipp", &request)),
                MAX_REPLY,
                timeout,
            ) {
                Some((200, _, body)) => parse_ipp(&body),
                _ => None,
            }
        }
        // Read from what it announced; nothing is sent.
        Api::EspHome => None,
    }
}

/// Ask the devices in `store` that gave a clue. With `only`, just those
/// addresses; with `force`, even those asked recently. Every address is
/// checked against `attached` first.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run(
    store: &mut Store,
    config: &AskConfig,
    attached: &[IpNet],
    only: Option<&[IpAddr]>,
    force: bool,
    now: u64,
    vendor: impl Fn(Mac) -> Option<String>,
    cancel: &AtomicBool,
    progress: &JobProgress,
) {
    if !config.smart_devices {
        return;
    }
    struct Job {
        ip: IpAddr,
        apis: Vec<Api>,
        ipp_path: String,
        announced: Option<ApiReport>,
    }
    let mut jobs: Vec<Job> = Vec::new();
    for d in &store.devices {
        let Some(ip) = d.ip else { continue };
        if d.this_pc
            || only.is_some_and(|list| !list.contains(&ip))
            || (!force && now.saturating_sub(d.asked.asked_at) < REASK)
            || check_target(ip, attached).is_err()
        {
            continue;
        }
        let apis = plan(d, d.mac.and_then(&vendor).as_deref(), &config.brands);
        if apis.is_empty() {
            continue;
        }
        jobs.push(Job {
            ip,
            announced: apis
                .contains(&Api::EspHome)
                .then(|| esphome_report(d))
                .flatten(),
            apis,
            ipp_path: ipp_path(d),
        });
        if jobs.len() >= MAX_DEVICES {
            break;
        }
    }
    if jobs.is_empty() {
        return;
    }
    progress.phase("Asking smart devices about themselves", jobs.len() as u64);
    let timeout = config.timeout();
    let results: Mutex<Vec<(IpAddr, Vec<ApiReport>)>> = Mutex::new(Vec::new());
    for_each(&jobs, 8, cancel, |job| {
        let mut reports: Vec<ApiReport> = job.announced.iter().cloned().collect();
        for &api in &job.apis {
            if let Some(report) = ask(api, job.ip, &job.ipp_path, timeout) {
                reports.push(report);
            }
        }
        results
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((job.ip, reports));
        progress.step();
    });
    let results = results.into_inner().unwrap_or_else(|e| e.into_inner());
    for (ip, reports) in results {
        let Some(device) = store
            .devices
            .iter_mut()
            .filter(|d| d.ip == Some(ip))
            .max_by_key(|d| d.last_seen)
        else {
            continue;
        };
        device.asked.asked_at = now;
        for mut report in reports {
            report.at = now;
            device.asked.put(report);
        }
    }
}

/// Words in web pages, server names, icons and certificates that name a
/// kind of device.
const WEB_WORDS: &[(&str, DeviceKind, &str)] = &[
    ("fritz!box", DeviceKind::Router, "FRITZ!Box"),
    ("fritz.box", DeviceKind::Router, "FRITZ!Box"),
    ("openwrt", DeviceKind::Router, "OpenWrt"),
    ("luci", DeviceKind::Router, "OpenWrt (LuCI)"),
    ("pfsense", DeviceKind::Router, "pfSense"),
    ("opnsense", DeviceKind::Router, "OPNsense"),
    ("routeros", DeviceKind::Router, "MikroTik RouterOS"),
    ("mikrotik", DeviceKind::Router, "MikroTik"),
    ("dd-wrt", DeviceKind::Router, "DD-WRT"),
    ("asuswrt", DeviceKind::Router, "ASUSWRT"),
    ("edgeos", DeviceKind::Router, "Ubiquiti EdgeOS"),
    ("speedport", DeviceKind::Router, "Speedport"),
    ("livebox", DeviceKind::Router, "Livebox"),
    ("draytek", DeviceKind::Router, "DrayTek"),
    ("router", DeviceKind::Router, "a router"),
    ("unifi", DeviceKind::NetworkGear, "UniFi"),
    ("omada", DeviceKind::NetworkGear, "TP-Link Omada"),
    ("diskstation", DeviceKind::Nas, "Synology DiskStation"),
    ("synology", DeviceKind::Nas, "Synology"),
    ("qnap", DeviceKind::Nas, "QNAP"),
    ("truenas", DeviceKind::Nas, "TrueNAS"),
    ("freenas", DeviceKind::Nas, "FreeNAS"),
    ("openmediavault", DeviceKind::Nas, "openmediavault"),
    ("unraid", DeviceKind::Nas, "Unraid"),
    ("readynas", DeviceKind::Nas, "NETGEAR ReadyNAS"),
    ("asustor", DeviceKind::Nas, "ASUSTOR"),
    ("terramaster", DeviceKind::Nas, "TerraMaster"),
    ("hikvision", DeviceKind::Camera, "Hikvision"),
    ("dahua", DeviceKind::Camera, "Dahua"),
    ("reolink", DeviceKind::Camera, "Reolink"),
    ("amcrest", DeviceKind::Camera, "Amcrest"),
    ("foscam", DeviceKind::Camera, "Foscam"),
    ("vivotek", DeviceKind::Camera, "VIVOTEK"),
    ("blue iris", DeviceKind::Camera, "Blue Iris"),
    ("network camera", DeviceKind::Camera, "a network camera"),
    ("ip camera", DeviceKind::Camera, "an IP camera"),
    ("laserjet", DeviceKind::Printer, "HP LaserJet"),
    ("officejet", DeviceKind::Printer, "HP OfficeJet"),
    ("deskjet", DeviceKind::Printer, "HP DeskJet"),
    ("jetdirect", DeviceKind::Printer, "HP Jetdirect"),
    ("hp http server", DeviceKind::Printer, "an HP printer"),
    ("embedded web server", DeviceKind::Printer, "a printer"),
    ("epson", DeviceKind::Printer, "Epson"),
    ("brother", DeviceKind::Printer, "Brother"),
    ("debut/", DeviceKind::Printer, "Brother"),
    ("web image monitor", DeviceKind::Printer, "Ricoh"),
    ("lexmark", DeviceKind::Printer, "Lexmark"),
    ("kyocera", DeviceKind::Printer, "Kyocera"),
    ("command center rx", DeviceKind::Printer, "Kyocera"),
    ("xerox", DeviceKind::Printer, "Xerox"),
    ("printer", DeviceKind::Printer, "a printer"),
    ("home assistant", DeviceKind::SmartHome, "Home Assistant"),
    ("homebridge", DeviceKind::SmartHome, "Homebridge"),
    ("openhab", DeviceKind::SmartHome, "openHAB"),
    ("tasmota", DeviceKind::SmartHome, "Tasmota"),
    ("shelly", DeviceKind::SmartHome, "Shelly"),
    ("esphome", DeviceKind::SmartHome, "ESPHome"),
    ("wled", DeviceKind::SmartHome, "WLED"),
    ("proxmox", DeviceKind::LinuxPc, "Proxmox"),
];

/// The first entry in [`WEB_WORDS`] that `text` (lower case) contains.
fn web_word(text: &str) -> Option<(DeviceKind, &'static str)> {
    WEB_WORDS
        .iter()
        .find(|(word, _, _)| text.contains(word))
        .map(|(_, kind, product)| (*kind, *product))
}

fn cert_text(c: &CertInfo) -> String {
    [
        c.subject_cn.as_deref(),
        c.subject_org.as_deref(),
        c.issuer.as_deref(),
    ]
    .into_iter()
    .flatten()
    .chain(c.sans.iter().map(String::as_str))
    .collect::<Vec<_>>()
    .join(" ")
    .to_lowercase()
}

/// Evidence for the device guess from its web pages, certificates and
/// what it said when asked: kind, weight and the reason in plain words.
pub fn clues(d: &Device) -> Vec<(DeviceKind, u32, String)> {
    let mut out: Vec<(DeviceKind, u32, String)> = Vec::new();
    let mut add = |kind: DeviceKind, weight: u32, reason: String| {
        if !out.iter().any(|(_, _, r)| *r == reason) && out.len() < 8 {
            out.push((kind, weight, reason));
        }
    };
    for open in d.ports.values() {
        if let Some(http) = &open.detail.http {
            if let Some(product) = http.favicon.as_ref().and_then(|f| f.product.as_deref())
                && let Some((kind, _)) = web_word(&product.to_lowercase())
            {
                add(kind, 5, format!("Its web page icon is {product}'s"));
            }
            let text = [
                http.title.as_deref(),
                http.server.as_deref(),
                http.powered_by.as_deref(),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
            if let Some((kind, product)) = web_word(&text) {
                add(kind, 5, format!("Its web page names {product}"));
            }
        }
        if let Some(cert) = &open.detail.cert
            && let Some((kind, product)) = web_word(&cert_text(cert))
        {
            add(kind, 3, format!("Its certificate names {product}"));
        }
    }
    for report in &d.asked.reports {
        let model = report.product().unwrap_or_default();
        let said = |what: &str| {
            if model.is_empty() {
                format!("Answered as {what}")
            } else {
                format!("Answered as {what}: {model}")
            }
        };
        match report.kind() {
            Some(Api::Cast) => add(
                super::announce::cast_kind(&model),
                6,
                said("a Google Cast device"),
            ),
            Some(Api::Roku) => add(DeviceKind::Tv, 7, said("a Roku player")),
            Some(Api::Sonos) => add(DeviceKind::Speaker, 7, said("a Sonos speaker")),
            Some(Api::Hue) => add(DeviceKind::SmartHome, 7, said("a Philips Hue bridge")),
            Some(Api::Shelly) => add(DeviceKind::SmartHome, 7, said("a Shelly device")),
            Some(Api::EspHome) => add(DeviceKind::SmartHome, 6, said("an ESPHome device")),
            Some(Api::Wled) => add(DeviceKind::SmartHome, 7, said("a WLED light controller")),
            Some(Api::Elgato) => add(DeviceKind::SmartHome, 6, said("an Elgato light")),
            Some(Api::Printer) => add(DeviceKind::Printer, 8, said("a printer")),
            None => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::banner::{HttpInfo, PortDetail};
    use crate::discovery::store::OpenPort;

    const CAST: &[u8] = br#"{"bssid":"aa:bb","build_info":{"cast_build_revision":"1.56.500000","system_build_number":"12345"},"device_info":{"manufacturer":"Google Inc.","model_name":"Chromecast Ultra","mac_address":"00:11:22:33:44:55"},"name":"Living Room\u0007 TV","ssid":"Home"}"#;

    const ROKU: &[u8] = br#"<?xml version="1.0" encoding="UTF-8" ?>
<device-info>
	<udn>28001240-0000-1000-8000-d8312cb3a2c1</udn>
	<serial-number>X01234567890</serial-number>
	<vendor-name>Roku</vendor-name>
	<model-name>Roku Ultra</model-name>
	<model-number>4800X</model-number>
	<user-device-name>Bedroom &amp; Den</user-device-name>
	<software-version>12.5.0</software-version>
	<software-build>4178</software-build>
	<power-mode>PowerOn</power-mode>
	<is-tv>false</is-tv>
</device-info>"#;

    const SONOS: &[u8] = br#"<?xml version="1.0" encoding="utf-8" ?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
<device>
<deviceType>urn:schemas-upnp-org:device:ZonePlayer:1</deviceType>
<friendlyName>192.168.1.30 - Sonos One - RINCON_48A6B8000000001400</friendlyName>
<manufacturer>Sonos, Inc.</manufacturer>
<modelNumber>S18</modelNumber>
<modelName>Sonos One</modelName>
<softwareVersion>78.1-52020</softwareVersion>
<swGen>2</swGen>
<serialNumber>48-A6-B8-00-00-00:A</serialNumber>
<displayVersion>16.1</displayVersion>
<roomName>Kitchen</roomName>
<displayName>One</displayName>
<deviceList><device><roomName>Embedded</roomName></device></deviceList>
</device>
</root>"#;

    const HUE: &[u8] = br#"{"name":"Philips hue","datastoreversion":"163","swversion":"1962154010","apiversion":"1.62.0","mac":"00:17:88:00:00:00","bridgeid":"001788FFFE000000","factorynew":false,"replacesbridgeid":null,"modelid":"BSB002","starterkitid":""}"#;

    const SHELLY1: &[u8] =
        br#"{"type":"SHSW-1","mac":"A4CF12000000","auth":false,"fw":"20230913-112003/v1.14.0-gcb84623","longid":1,"num_outputs":1}"#;

    const SHELLY2: &[u8] = br#"{"name":"Porch","id":"shellyplus1-a8032ab00000","mac":"A8032AB00000","slot":0,"model":"SNSW-001X16EU","gen":2,"fw_id":"20231107-164738/1.0.8-g8c7bb8d","ver":"1.0.8","app":"Plus1","auth_en":true,"auth_domain":"shellyplus1-a8032ab00000"}"#;

    const WLED: &[u8] = br#"{"ver":"0.14.0","vid":2310130,"leds":{"count":120,"pwr":0},"name":"Desk strip","brand":"WLED","product":"FOSS","arch":"esp32","mac":"aabbccddeeff"}"#;

    const ELGATO: &[u8] = br#"{"productName":"Elgato Key Light","hardwareBoardType":53,"firmwareBuildNumber":218,"firmwareVersion":"1.0.3","serialNumber":"CW00J1A00000","displayName":"Left light","features":["lights"]}"#;

    /// A printer's answer: status OK, then printer attributes.
    fn ipp_reply() -> Vec<u8> {
        let mut out = vec![0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01];
        ipp_attribute(&mut out, 0x47, "attributes-charset", b"utf-8");
        out.push(0x04);
        ipp_attribute(
            &mut out,
            0x41,
            "printer-make-and-model",
            b"HP LaserJet Pro M404dn",
        );
        ipp_attribute(&mut out, 0x23, "printer-state", &3i32.to_be_bytes());
        ipp_attribute(
            &mut out,
            0x44,
            "printer-state-reasons",
            b"toner-low-warning",
        );
        ipp_attribute(&mut out, 0x44, "", b"none");
        ipp_attribute(
            &mut out,
            0x41,
            "printer-firmware-string-version",
            b"002.2304A",
        );
        // nameWithLanguage: language "en", then the name.
        let mut named = Vec::new();
        named.extend_from_slice(&2u16.to_be_bytes());
        named.extend_from_slice(b"en");
        named.extend_from_slice(&6u16.to_be_bytes());
        named.extend_from_slice(b"Office");
        ipp_attribute(&mut out, 0x36, "printer-info", &named);
        ipp_attribute(
            &mut out,
            0x41,
            "printer-device-id",
            b"MFG:HP;MDL:HP LaserJet Pro M404dn;CMD:PJL,PCL;SN:PHB1234567;",
        );
        ipp_attribute(&mut out, 0x41, "printer-location", b"ignored");
        out.push(0x03);
        out
    }

    #[test]
    fn google_cast() {
        let r = parse_cast(CAST).expect("cast");
        assert_eq!(r.name.as_deref(), Some("Living Room TV"));
        assert_eq!(r.model.as_deref(), Some("Chromecast Ultra"));
        assert_eq!(r.maker.as_deref(), Some("Google Inc."));
        assert_eq!(r.firmware.as_deref(), Some("1.56.500000"));
        // Network names and hardware addresses are not kept.
        let all = format!("{r:?}");
        assert!(!all.contains("Home\"") && !all.contains("00:11:22"));
        assert!(parse_cast(b"[]").is_none());
        assert!(parse_cast(b"{}").is_none());
        assert!(parse_cast(b"not json").is_none());
    }

    #[test]
    fn roku() {
        let r = parse_roku(ROKU).expect("roku");
        assert_eq!(r.name.as_deref(), Some("Bedroom & Den"));
        assert_eq!(r.product().as_deref(), Some("Roku Ultra (4800X)"));
        assert_eq!(r.firmware.as_deref(), Some("12.5.0 build 4178"));
        assert_eq!(r.serial.as_deref(), Some("X01234567890"));
        assert_eq!(r.state.as_deref(), Some("On"));
        assert!(parse_roku(b"<html>nope</html>").is_none());
    }

    #[test]
    fn sonos() {
        let r = parse_sonos(SONOS).expect("sonos");
        assert_eq!(r.name.as_deref(), Some("Kitchen"));
        assert_eq!(r.model.as_deref(), Some("One"));
        assert_eq!(r.product().as_deref(), Some("Sonos, Inc. One"));
        assert_eq!(r.firmware.as_deref(), Some("16.1 (78.1-52020)"));
        assert_eq!(r.serial.as_deref(), Some("48-A6-B8-00-00-00:A"));
        assert!(parse_sonos(b"<root></root>").is_none());
    }

    #[test]
    fn hue() {
        let r = parse_hue(HUE).expect("hue");
        assert_eq!(r.model.as_deref(), Some("Bridge (square)"));
        assert_eq!(r.firmware.as_deref(), Some("1962154010"));
        assert_eq!(r.serial.as_deref(), Some("001788FFFE000000"));
        assert_eq!(r.state, None);
        assert!(!format!("{r:?}").contains("00:17:88"));
        // The error a bridge sends for other paths is not a bridge.
        assert!(parse_hue(br#"[{"error":{"type":1}}]"#).is_none());
        assert!(parse_hue(br#"{"name":"x"}"#).is_none());
    }

    #[test]
    fn shelly_generations() {
        let r = parse_shelly(SHELLY1).expect("gen1");
        assert_eq!(r.model.as_deref(), Some("SHSW-1"));
        assert!(r.firmware.as_deref().is_some_and(|f| f.contains("v1.14.0")));
        assert_eq!(
            r.extra[0],
            (
                "Password".to_owned(),
                "Not set: anyone on your network can control it".to_owned()
            )
        );
        let r = parse_shelly(SHELLY2).expect("gen2");
        assert_eq!(r.name.as_deref(), Some("Porch"));
        assert_eq!(r.model.as_deref(), Some("Plus1 (SNSW-001X16EU)"));
        assert_eq!(r.firmware.as_deref(), Some("1.0.8"));
        assert!(r.extra.contains(&("Password".into(), "Set".into())));
        assert!(parse_shelly(br#"{"hello":1}"#).is_none());
    }

    #[test]
    fn wled_and_elgato() {
        let r = parse_wled(WLED).expect("wled");
        assert_eq!(r.name.as_deref(), Some("Desk strip"));
        assert_eq!(r.firmware.as_deref(), Some("0.14.0"));
        assert_eq!(r.model.as_deref(), Some("FOSS (esp32)"));
        assert!(r.extra.contains(&("Lights".into(), "120".into())));
        let r = parse_elgato(ELGATO).expect("elgato");
        assert_eq!(r.product().as_deref(), Some("Elgato Key Light"));
        assert_eq!(r.name.as_deref(), Some("Left light"));
        assert_eq!(r.serial.as_deref(), Some("CW00J1A00000"));
    }

    #[test]
    fn esphome_from_announcements() {
        let mut d = Device::default();
        assert!(esphome_report(&d).is_none());
        let txt = d.ident.txt.entry("_esphomelib._tcp".into()).or_default();
        txt.insert("version".into(), "2024.6.1".into());
        txt.insert("friendly_name".into(), "Garage door".into());
        txt.insert("platform".into(), "ESP32".into());
        txt.insert("board".into(), "esp32dev".into());
        let r = esphome_report(&d).expect("esphome");
        assert_eq!(r.name.as_deref(), Some("Garage door"));
        assert_eq!(r.model.as_deref(), Some("esp32dev (ESP32)"));
        assert_eq!(r.firmware.as_deref(), Some("ESPHome 2024.6.1"));
    }

    #[test]
    fn printer_ipp() {
        let request = ipp_request("ipp://192.168.1.5:631/ipp/print");
        assert_eq!(&request[..4], &[0x01, 0x01, 0x00, 0x0B]);
        assert_eq!(request.last(), Some(&0x03));
        // The request reads back as a valid IPP message.
        assert!(ipp_values(&request).is_some());

        let r = parse_ipp(&ipp_reply()).expect("ipp");
        assert_eq!(r.model.as_deref(), Some("HP LaserJet Pro M404dn"));
        assert_eq!(r.maker.as_deref(), Some("HP"));
        assert_eq!(r.product().as_deref(), Some("HP LaserJet Pro M404dn"));
        assert_eq!(r.state.as_deref(), Some("Idle: toner low"));
        assert_eq!(r.firmware.as_deref(), Some("002.2304A"));
        assert_eq!(r.name.as_deref(), Some("Office"));
        assert_eq!(r.serial.as_deref(), Some("PHB1234567"));

        // An error status is no answer.
        let mut error = ipp_reply();
        error[2] = 0x04;
        assert!(parse_ipp(&error).is_none());
    }

    #[test]
    fn hostile_replies() {
        // Truncated IPP at every length, and lengths pointing past the end.
        let reply = ipp_reply();
        for n in 0..reply.len() {
            let _ = parse_ipp(&reply[..n]);
        }
        let mut bad = reply[..9].to_vec();
        bad.extend_from_slice(&[0x41, 0xFF, 0xFF, b'a']);
        assert!(parse_ipp(&bad).is_none());
        // Too big.
        assert!(parse_ipp(&vec![0u8; MAX_REPLY + 1]).is_none());
        let mut huge = b"{\"name\":\"".to_vec();
        huge.extend(std::iter::repeat_n(b'a', MAX_REPLY));
        huge.extend_from_slice(b"\"}");
        assert!(parse_cast(&huge).is_none());
        // Long text is cut, control characters dropped.
        let long = format!("{{\"productName\":\"{}\\u001b[2J\"}}", "x".repeat(500));
        let r = parse_elgato(long.as_bytes()).expect("elgato");
        assert_eq!(r.model.map(|m| m.chars().count()), Some(MAX_TEXT));
        // Deep nesting is refused by the JSON reader rather than
        // overflowing the stack.
        let deep = format!("{}{}", "[".repeat(30_000), "]".repeat(30_000));
        assert!(parse_wled(deep.as_bytes()).is_none());
        // Unknown keys and odd types are ignored.
        assert!(parse_wled(br#"{"ver":{"x":1}}"#).is_none());
    }

    fn with_port(d: &mut Device, port: u16, detail: PortDetail) {
        d.ports.insert(
            port,
            OpenPort {
                port,
                detail,
                ..Default::default()
            },
        );
    }

    #[test]
    fn plans_follow_clues_and_settings() {
        let mut d = Device::default();
        let all = Brands::default();
        assert!(plan(&d, None, &all).is_empty());
        d.mdns_services.insert("_googlecast._tcp".into());
        with_port(&mut d, 631, PortDetail::default());
        assert_eq!(plan(&d, None, &all), vec![Api::Cast, Api::Printer]);
        assert_eq!(plan(&d, Some("Sonos, Inc."), &all).len(), 3);
        let mut some = Brands::default();
        *some.get_mut(Api::Cast) = false;
        assert_eq!(plan(&d, None, &some), vec![Api::Printer]);
        // An announced printing path is used only when it is tidy.
        d.ident
            .txt
            .entry("_ipp._tcp".into())
            .or_default()
            .insert("rp".into(), "ipp/printer".into());
        assert_eq!(ipp_path(&d), "/ipp/printer");
        d.ident
            .txt
            .entry("_ipp._tcp".into())
            .or_default()
            .insert("rp".into(), "../x\r\nHost: evil".into());
        assert_eq!(ipp_path(&d), "/ipp/print");
    }

    #[test]
    fn clues_from_web_pages_certificates_and_answers() {
        let mut d = Device::default();
        with_port(
            &mut d,
            5000,
            PortDetail {
                http: Some(HttpInfo {
                    status: 200,
                    title: Some("Synology DiskStation - nas".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        with_port(
            &mut d,
            443,
            PortDetail {
                tls: true,
                cert: Some(CertInfo {
                    subject_cn: Some("fritz.box".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        let found = clues(&d);
        assert!(found.contains(&(
            DeviceKind::Nas,
            5,
            "Its web page names Synology DiskStation".into()
        )));
        assert!(found.contains(&(
            DeviceKind::Router,
            3,
            "Its certificate names FRITZ!Box".into()
        )));
        d.asked.put(parse_ipp(&ipp_reply()).expect("ipp"));
        let found = clues(&d);
        assert!(
            found
                .iter()
                .any(|(k, w, r)| *k == DeviceKind::Printer && *w == 8 && r.contains("LaserJet"))
        );
        // The guess follows.
        let guess = crate::discovery::classify::classify(&d, None);
        assert_eq!(guess.kind, DeviceKind::Printer);
    }

    #[test]
    fn old_settings_and_devices_load() {
        let config: AskConfig = serde_json::from_str("{}").expect("json");
        assert_eq!(config, AskConfig::default());
        let config: AskConfig =
            serde_json::from_str(r#"{"brands":{"roku":false},"timeout_ms":1}"#).expect("json");
        assert!(!config.brands.get(Api::Roku) && config.brands.get(Api::Cast));
        assert_eq!(config.timeout(), Duration::from_millis(500));
        let facts: DeviceFacts =
            serde_json::from_str(r#"{"reports":[{"api":"future-thing","model":"X"}]}"#)
                .expect("json");
        assert_eq!(facts.reports[0].kind(), None);
        let web = AskConfig {
            web_details: false,
            ..AskConfig::default()
        }
        .web();
        assert!(!web.details && !web.favicon && web.cert);
    }

    #[test]
    fn only_local_addresses_are_asked() {
        let mut store = Store::default();
        let mut d = Device {
            key: "ip:8.8.8.8".into(),
            ip: Some("8.8.8.8".parse().expect("ip")),
            ..Default::default()
        };
        d.mdns_services.insert("_googlecast._tcp".into());
        store.devices.push(d);
        let attached: Vec<IpNet> = vec!["192.168.1.0/24".parse().expect("net")];
        let cancel = AtomicBool::new(false);
        let progress = JobProgress::new("test");
        run(
            &mut store,
            &AskConfig::default(),
            &attached,
            None,
            true,
            1000,
            |_| None,
            &cancel,
            &progress,
        );
        // Refused before anything was sent: never marked as asked.
        assert_eq!(store.devices[0].asked.asked_at, 0);
    }
}
