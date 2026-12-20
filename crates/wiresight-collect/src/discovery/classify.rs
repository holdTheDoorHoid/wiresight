//! A guess at what kind of device something is, from its maker, the
//! services it announces, its open ports and its names. Each clue adds
//! weight to a kind; the reasons are kept so the guess can be explained.

use serde::{Deserialize, Serialize};

use super::announce;
use super::store::Device;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DeviceKind {
    ThisPc,
    Router,
    NetworkGear,
    Printer,
    Phone,
    Tv,
    Speaker,
    Nas,
    WindowsPc,
    Mac,
    AppleDevice,
    LinuxPc,
    Computer,
    SingleBoard,
    Camera,
    GameConsole,
    SmartHome,
    VirtualMachine,
    Unknown,
}

impl DeviceKind {
    pub fn label(self) -> &'static str {
        match self {
            DeviceKind::ThisPc => "This PC",
            DeviceKind::Router => "Router",
            DeviceKind::NetworkGear => "Network equipment",
            DeviceKind::Printer => "Printer",
            DeviceKind::Phone => "Phone or tablet",
            DeviceKind::Tv => "TV or streamer",
            DeviceKind::Speaker => "Speaker",
            DeviceKind::Nas => "NAS or file server",
            DeviceKind::WindowsPc => "Windows PC",
            DeviceKind::Mac => "Mac",
            DeviceKind::AppleDevice => "Apple device",
            DeviceKind::LinuxPc => "Linux computer",
            DeviceKind::Computer => "Computer",
            DeviceKind::SingleBoard => "Raspberry Pi or similar",
            DeviceKind::Camera => "Camera",
            DeviceKind::GameConsole => "Game console",
            DeviceKind::SmartHome => "Smart-home device",
            DeviceKind::VirtualMachine => "Virtual machine",
            DeviceKind::Unknown => "Unknown",
        }
    }

    /// With an article, for sentences: "a printer".
    fn phrase(self) -> &'static str {
        match self {
            DeviceKind::ThisPc => "this PC",
            DeviceKind::Router => "a router",
            DeviceKind::NetworkGear => "network equipment",
            DeviceKind::Printer => "a printer",
            DeviceKind::Phone => "a phone or tablet",
            DeviceKind::Tv => "a TV or streamer",
            DeviceKind::Speaker => "a speaker",
            DeviceKind::Nas => "a NAS or file server",
            DeviceKind::WindowsPc => "a Windows PC",
            DeviceKind::Mac => "a Mac",
            DeviceKind::AppleDevice => "an Apple device",
            DeviceKind::LinuxPc => "a Linux computer",
            DeviceKind::Computer => "a computer",
            DeviceKind::SingleBoard => "a Raspberry Pi or similar",
            DeviceKind::Camera => "a camera",
            DeviceKind::GameConsole => "a game console",
            DeviceKind::SmartHome => "a smart-home device",
            DeviceKind::VirtualMachine => "a virtual machine",
            DeviceKind::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Confidence {
    /// Only a weak clue.
    Possible,
    /// Several clues, or one strong one.
    Likely,
    /// Clear evidence.
    Sure,
}

/// The guess and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Guess {
    pub kind: DeviceKind,
    pub confidence: Confidence,
    pub reasons: Vec<String>,
}

impl Guess {
    /// "Printer", "Probably a printer", "Possibly a printer".
    pub fn describe(&self) -> String {
        match (self.kind, self.confidence) {
            (DeviceKind::Unknown, _) => "Unknown".into(),
            (kind, Confidence::Sure) => kind.label().into(),
            (kind, Confidence::Likely) => format!("Probably {}", kind.phrase()),
            (kind, Confidence::Possible) => format!("Possibly {}", kind.phrase()),
        }
    }
}

struct Scores(Vec<(DeviceKind, u32, String)>);

impl Scores {
    fn add(&mut self, kind: DeviceKind, weight: u32, reason: impl Into<String>) {
        self.0.push((kind, weight, reason.into()));
    }
}

fn vendor_clues(vendor: &str, s: &mut Scores) {
    let v = vendor.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| v.contains(w));
    let made = format!("Made by {vendor}");
    if has(&["apple"]) {
        s.add(DeviceKind::AppleDevice, 2, made);
    } else if has(&["raspberry"]) {
        s.add(DeviceKind::SingleBoard, 4, made);
    } else if has(&["espressif", "tuya", "shelly", "sonoff", "itead"]) {
        s.add(
            DeviceKind::SmartHome,
            3,
            format!("{made}, whose Wi-Fi chips are used in smart plugs, lights and sensors"),
        );
    } else if has(&[
        "vmware",
        "virtualbox",
        "pcs systemtechnik",
        "qemu",
        "parallels",
    ]) {
        s.add(DeviceKind::VirtualMachine, 4, made);
    } else if has(&[
        "sonos",
        "bose",
        "denon",
        "marantz",
        "yamaha",
        "harman",
        "bang & olufsen",
    ]) {
        s.add(DeviceKind::Speaker, 3, made);
    } else if has(&["roku", "vizio", "tcl", "hisense"]) {
        s.add(DeviceKind::Tv, 3, made);
    } else if has(&[
        "brother",
        "canon",
        "epson",
        "seiko epson",
        "xerox",
        "lexmark",
        "ricoh",
        "kyocera",
        "konica",
    ]) {
        s.add(DeviceKind::Printer, 3, made);
    } else if has(&["synology", "qnap", "western digital", "buffalo", "asustor"]) {
        s.add(DeviceKind::Nas, 3, made);
    } else if has(&["nintendo", "sony interactive", "playstation"]) {
        s.add(DeviceKind::GameConsole, 4, made);
    } else if has(&[
        "philips", "signify", "nest", "ecobee", "wyze", "irobot", "withings", "belkin", "ring",
        "arlo", "tado", "netatmo", "lifx", "ikea",
    ]) {
        s.add(DeviceKind::SmartHome, 3, made);
    } else if has(&[
        "hikvision",
        "dahua",
        "axis comm",
        "reolink",
        "amcrest",
        "ezviz",
    ]) {
        s.add(DeviceKind::Camera, 3, made);
    } else if has(&[
        "tp-link",
        "netgear",
        "ubiquiti",
        "cisco",
        "linksys",
        "d-link",
        "avm",
        "mikrotik",
        "zyxel",
        "aruba",
        "fortinet",
        "juniper",
        "ruckus",
        "eero",
        "arris",
        "technicolor",
        "sagemcom",
        "huawei technologies",
        "draytek",
    ]) {
        s.add(
            DeviceKind::NetworkGear,
            2,
            format!("{made}, a maker of network equipment"),
        );
    } else if has(&[
        "intel",
        "realtek",
        "dell",
        "lenovo",
        "gigabyte",
        "micro-star",
        "supermicro",
        "asrock",
        "hewlett",
        "hp",
    ]) {
        s.add(
            DeviceKind::Computer,
            1,
            format!("{made}, a maker of computers and their parts"),
        );
    } else if has(&[
        "xiaomi", "oneplus", "oppo", "vivo", "motorola", "huawei", "honor", "samsung",
    ]) {
        s.add(DeviceKind::Phone, 1, format!("{made}, a phone maker"));
    } else if has(&["amazon"]) {
        s.add(
            DeviceKind::SmartHome,
            1,
            format!("{made} (Echo, Fire TV, Ring)"),
        );
    } else if has(&["google"]) {
        s.add(DeviceKind::Tv, 1, format!("{made} (Chromecast, Nest)"));
    } else if has(&["nvidia"]) {
        s.add(DeviceKind::Tv, 1, format!("{made} (Shield)"));
    } else if has(&["lg electronics", "sony"]) {
        s.add(DeviceKind::Tv, 1, made);
    }
}

fn service_clues(device: &Device, s: &mut Scores) {
    let services = &device.mdns_services;
    let has = |name: &str| services.iter().any(|x| x == name);
    for printer in [
        "_ipp._tcp",
        "_ipps._tcp",
        "_printer._tcp",
        "_pdl-datastream._tcp",
    ] {
        if has(printer) {
            s.add(
                DeviceKind::Printer,
                5,
                format!("Announces a printing service ({printer})"),
            );
            break;
        }
    }
    if has("_uscan._tcp") || has("_scanner._tcp") {
        s.add(DeviceKind::Printer, 2, "Announces a scanner service");
    }
    if has("_googlecast._tcp") {
        s.add(DeviceKind::Tv, 4, "Supports Google Cast");
    }
    if has("_sonos._tcp") {
        s.add(DeviceKind::Speaker, 5, "Announces Sonos");
    }
    if has("_spotify-connect._tcp") {
        s.add(DeviceKind::Speaker, 2, "Supports Spotify Connect");
    }
    if has("_airplay._tcp") || has("_raop._tcp") {
        s.add(DeviceKind::Tv, 2, "Accepts AirPlay");
        s.add(DeviceKind::Speaker, 1, "Accepts AirPlay audio");
    }
    if has("_amzn-wplay._tcp") {
        s.add(DeviceKind::Tv, 4, "Announces Amazon Fire TV");
    }
    if has("_androidtvremote2._tcp") || has("_androidtvremote._tcp") {
        s.add(DeviceKind::Tv, 5, "Offers an Android TV remote");
    }
    if has("_companion-link._tcp") {
        s.add(
            DeviceKind::AppleDevice,
            2,
            "Announces Apple's companion link",
        );
    }
    if has("_apple-mobdev2._tcp") {
        s.add(DeviceKind::Phone, 3, "Announces Apple mobile device sync");
    }
    if has("_rdlink._tcp") {
        s.add(DeviceKind::Mac, 2, "Announces Apple remote desktop link");
    }
    if has("_hap._tcp") || has("_matter._tcp") || has("_matterc._udp") {
        s.add(DeviceKind::SmartHome, 3, "Announces HomeKit or Matter");
    }
    if has("_hue._tcp") {
        s.add(DeviceKind::SmartHome, 5, "Announces a Philips Hue bridge");
    }
    if has("_esphomelib._tcp") {
        s.add(DeviceKind::SmartHome, 5, "Runs ESPHome");
    }
    if has("_home-assistant._tcp") {
        s.add(DeviceKind::SmartHome, 3, "Runs Home Assistant");
    }
    if has("_axis-video._tcp") || has("_rtsp._tcp") {
        s.add(DeviceKind::Camera, 2, "Announces a video stream");
    }
    if has("_workstation._tcp") {
        s.add(
            DeviceKind::LinuxPc,
            2,
            "Announces itself as a workstation (Avahi)",
        );
    }
    if has("_ssh._tcp") || has("_sftp-ssh._tcp") {
        s.add(DeviceKind::LinuxPc, 1, "Announces remote login (SSH)");
    }
    if has("_smb._tcp") || has("_afpovertcp._tcp") || has("_nfs._tcp") {
        s.add(DeviceKind::Nas, 1, "Announces file sharing");
    }

    // Apple devices name their model in the device-info TXT record.
    if let Some(model) = device.mdns_txt.get("model").or(device.mdns_txt.get("md")) {
        let m = model.to_lowercase();
        let say = format!("Reports model \"{model}\"");
        if m.starts_with("iphone") || m.starts_with("ipad") || m.starts_with("ipod") {
            s.add(DeviceKind::Phone, 6, say);
        } else if m.starts_with("appletv") {
            s.add(DeviceKind::Tv, 6, say);
        } else if m.starts_with("audioaccessory") || m.contains("homepod") {
            s.add(DeviceKind::Speaker, 6, say);
        } else if [
            "macbook", "imac", "macmini", "macpro", "mac1", "mac", "xserve",
        ]
        .iter()
        .any(|p| m.starts_with(p))
        {
            s.add(DeviceKind::Mac, 6, say);
        } else if m.contains("chromecast") || m.contains("google tv") || m.contains("shield") {
            s.add(DeviceKind::Tv, 5, say);
        } else if m.contains("nest") || m.contains("home mini") || m.contains("speaker") {
            s.add(DeviceKind::Speaker, 4, say);
        }
    }
    if let Some(ty) = device.mdns_txt.get("ty").or(device.mdns_txt.get("usb_mdl")) {
        s.add(DeviceKind::Printer, 2, format!("Printer model \"{ty}\""));
    }
}

/// Clues from what the device announced about itself in detail: model
/// codes, HomeKit categories, AirPlay abilities, printer and Cast models,
/// NetBIOS roles.
fn announced_clues(device: &Device, s: &mut Scores) {
    let txt = |service: &str, key: &str| device.ident.txt_value(service, key);
    if let Some(code) = announce::apple_code(device)
        && let Some((name, kind)) = announce::apple_model(code)
    {
        s.add(kind, 7, format!("Reports its model: {name} ({code})"));
    }
    if let Some(model) = txt("_googlecast._tcp", "md") {
        s.add(
            announce::cast_kind(model),
            5,
            format!("A Google Cast device reporting model \"{model}\""),
        );
    }
    if let Some(ci) = txt("_hap._tcp", "ci").and_then(|c| c.trim().parse::<u32>().ok())
        && let Some((category, kind)) = announce::homekit_category(ci)
    {
        s.add(
            kind,
            5,
            format!("A HomeKit accessory of the category \"{category}\""),
        );
    }
    for service in ["_ipp._tcp", "_ipps._tcp", "_printer._tcp"] {
        if let Some(model) = txt(service, "ty").or_else(|| txt(service, "product")) {
            s.add(
                DeviceKind::Printer,
                4,
                format!("Its printing service names the model \"{model}\""),
            );
            break;
        }
    }
    for service in ["_airplay._tcp", "_raop._tcp"] {
        if let Some(features) = txt(service, "features")
            .or_else(|| txt(service, "ft"))
            .and_then(announce::airplay_features)
        {
            if features.video && features.screen {
                s.add(
                    DeviceKind::Tv,
                    2,
                    "Accepts AirPlay video and screen mirroring",
                );
            } else if features.audio && !features.video {
                s.add(DeviceKind::Speaker, 2, "Accepts AirPlay audio only");
            }
            break;
        }
    }
    if device
        .ident
        .netbios_names
        .iter()
        .any(|n| n.group && n.suffix == 0x1C)
    {
        s.add(
            DeviceKind::WindowsPc,
            3,
            "Registers as a Windows domain controller (NetBIOS)",
        );
    }
    if device.ident.llmnr_name.is_some() {
        s.add(
            DeviceKind::WindowsPc,
            1,
            "Answers Windows link-local name queries (LLMNR)",
        );
    }
}

fn upnp_clues(device: &Device, s: &mut Scores) {
    if let Some(upnp) = &device.upnp {
        match upnp.kind().unwrap_or("") {
            "InternetGatewayDevice" | "WANDevice" | "WANConnectionDevice" => s.add(
                DeviceKind::Router,
                4,
                "Describes itself as an internet gateway (UPnP)",
            ),
            "WFADevice" => s.add(
                DeviceKind::NetworkGear,
                3,
                "Describes itself as a Wi-Fi device (UPnP)",
            ),
            "MediaRenderer" => s.add(
                DeviceKind::Tv,
                2,
                "Plays media sent to it (UPnP media renderer)",
            ),
            "MediaServer" => s.add(DeviceKind::Nas, 2, "Shares media (UPnP media server)"),
            "Printer" => s.add(
                DeviceKind::Printer,
                4,
                "Describes itself as a printer (UPnP)",
            ),
            "ZonePlayer" => s.add(DeviceKind::Speaker, 4, "Describes itself as a Sonos player"),
            "DigitalSecurityCamera" => s.add(DeviceKind::Camera, 4, "Describes itself as a camera"),
            _ => {}
        }
        let text = [
            upnp.friendly_name.as_deref(),
            upnp.model_name.as_deref(),
            upnp.model_description.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
        if text.contains("xbox") || text.contains("playstation") {
            s.add(
                DeviceKind::GameConsole,
                4,
                "Its UPnP description names a game console",
            );
        } else if text.contains(" tv") || text.starts_with("tv") || text.contains("television") {
            s.add(DeviceKind::Tv, 2, "Its UPnP description mentions a TV");
        } else if text.contains("router") || text.contains("gateway") || text.contains("fritz") {
            s.add(
                DeviceKind::Router,
                2,
                "Its UPnP description mentions a router",
            );
        } else if text.contains("nas") || text.contains("diskstation") {
            s.add(DeviceKind::Nas, 2, "Its UPnP description mentions storage");
        }
    }
    if device
        .ssdp_types
        .iter()
        .any(|t| t.contains("dial-multiscreen"))
    {
        s.add(DeviceKind::Tv, 3, "Supports DIAL (casting to a TV)");
    }
    if device.ssdp_types.iter().any(|t| t.contains("roku")) {
        s.add(DeviceKind::Tv, 4, "Announces itself as a Roku player");
    }
}

fn port_clues(device: &Device, s: &mut Scores) {
    let open = |p: u16| device.ports.contains_key(&p);
    if open(3389) {
        s.add(
            DeviceKind::WindowsPc,
            3,
            "Remote Desktop (port 3389) is open",
        );
    }
    if open(135) && open(445) {
        s.add(
            DeviceKind::WindowsPc,
            2,
            "Windows RPC and file sharing ports are open",
        );
    }
    if open(5985) || open(5986) {
        s.add(
            DeviceKind::WindowsPc,
            2,
            "Windows Remote Management is open",
        );
    }
    if open(9100) || open(515) {
        s.add(
            DeviceKind::Printer,
            3,
            "A printing port (9100 or 515) is open",
        );
    } else if open(631) {
        s.add(DeviceKind::Printer, 2, "The printing port 631 is open");
    }
    if open(62078) {
        s.add(
            DeviceKind::Phone,
            4,
            "The iPhone and iPad sync port (62078) is open",
        );
    }
    if open(8008) && open(8009) {
        s.add(DeviceKind::Tv, 3, "Chromecast ports (8008, 8009) are open");
    }
    if open(8060) {
        s.add(DeviceKind::Tv, 4, "The Roku remote port (8060) is open");
    }
    if open(6466) || open(6467) {
        s.add(DeviceKind::Tv, 4, "Android TV remote ports are open");
    }
    if open(1400) {
        s.add(
            DeviceKind::Speaker,
            4,
            "The Sonos control port (1400) is open",
        );
    }
    if open(37777) {
        s.add(
            DeviceKind::Camera,
            4,
            "A camera recorder port (37777) is open",
        );
    } else if open(554) {
        s.add(
            DeviceKind::Camera,
            2,
            "A video streaming port (554) is open",
        );
    }
    if open(7547) {
        s.add(
            DeviceKind::Router,
            3,
            "The ISP management port (7547) is open",
        );
    }
    if open(53) && (open(80) || open(443)) {
        s.add(
            DeviceKind::Router,
            2,
            "Serves DNS and a web page, as routers do",
        );
    }
    if open(548) {
        s.add(DeviceKind::Nas, 1, "Apple file sharing (548) is open");
    }
    if open(5000) && open(5001) {
        s.add(
            DeviceKind::Nas,
            2,
            "Ports 5000 and 5001 are open, as on Synology boxes",
        );
    }
    if open(22) && !open(3389) && !open(445) {
        s.add(DeviceKind::LinuxPc, 1, "Remote login (SSH) is open");
    }
}

fn name_clues(device: &Device, s: &mut Scores) {
    let names: Vec<String> = [
        device.mdns_name.as_deref(),
        device.netbios_name.as_deref(),
        device.dns_name.as_deref(),
        device
            .upnp
            .as_ref()
            .and_then(|u| u.friendly_name.as_deref()),
    ]
    .into_iter()
    .flatten()
    .chain(device.mdns_instances.iter().map(String::as_str))
    .map(str::to_lowercase)
    .collect();
    let any = |words: &[&str]| names.iter().any(|n| words.iter().any(|w| n.contains(w)));
    let said = |what: &str| format!("Its name suggests {what}");
    if any(&["iphone", "ipad", "android", "galaxy", "pixel"]) {
        s.add(DeviceKind::Phone, 4, said("a phone or tablet"));
    }
    if any(&["macbook", "imac", "mac-mini", "macmini", "mac-pro"]) {
        s.add(DeviceKind::Mac, 4, said("a Mac"));
    }
    if any(&["desktop-", "laptop-"]) {
        s.add(
            DeviceKind::WindowsPc,
            3,
            said("a Windows PC (Windows' default names)"),
        );
    }
    if any(&["raspberrypi"]) {
        s.add(DeviceKind::SingleBoard, 4, said("a Raspberry Pi"));
    }
    if any(&[
        "printer",
        "laserjet",
        "officejet",
        "deskjet",
        "envy",
        "epson",
        "brother",
    ]) {
        s.add(DeviceKind::Printer, 3, said("a printer"));
    }
    if any(&[
        "chromecast",
        "roku",
        "firetv",
        "fire-tv",
        "appletv",
        "apple-tv",
        "bravia",
        "-tv",
        "tv-",
        "smarttv",
    ]) {
        s.add(DeviceKind::Tv, 3, said("a TV or streamer"));
    }
    if any(&[
        "echo",
        "alexa",
        "homepod",
        "sonos",
        "nest-mini",
        "nest-audio",
    ]) {
        s.add(DeviceKind::Speaker, 3, said("a speaker"));
    }
    if any(&["xbox", "playstation", "ps4", "ps5", "nintendo", "switch"]) {
        s.add(DeviceKind::GameConsole, 4, said("a game console"));
    }
    if any(&["diskstation", "synology", "qnap", "nas"]) {
        s.add(DeviceKind::Nas, 3, said("a NAS"));
    }
    if any(&[
        "router",
        "fritz",
        "gateway",
        "modem",
        "speedport",
        "livebox",
    ]) {
        s.add(DeviceKind::Router, 3, said("a router"));
    }
    if any(&["cam", "doorbell"]) {
        s.add(DeviceKind::Camera, 1, said("a camera"));
    }
}

/// Guess what `device` is. `vendor` is its maker, when known.
pub fn classify(device: &Device, vendor: Option<&str>) -> Guess {
    if device.this_pc {
        return Guess {
            kind: DeviceKind::ThisPc,
            confidence: Confidence::Sure,
            reasons: vec!["One of this PC's own network adapters".into()],
        };
    }
    let mut s = Scores(Vec::new());
    if device.gateway {
        s.add(
            DeviceKind::Router,
            6,
            "It is this network's default gateway",
        );
    }
    if let Some(vendor) = vendor {
        vendor_clues(vendor, &mut s);
    }
    if device.mac.is_some_and(|m| m.is_locally_administered()) {
        s.add(
            DeviceKind::Phone,
            2,
            "Uses a private (randomised) hardware address, as phones, tablets and some \
             laptops do",
        );
    }
    service_clues(device, &mut s);
    announced_clues(device, &mut s);
    upnp_clues(device, &mut s);
    port_clues(device, &mut s);
    for (kind, weight, reason) in super::device_api::clues(device) {
        s.add(kind, weight, reason);
    }
    name_clues(device, &mut s);
    for (kind, weight, reason) in super::osguess::kind_clues(device) {
        s.add(kind, weight, reason);
    }
    if device.netbios_name.is_some() {
        s.add(
            DeviceKind::WindowsPc,
            2,
            "Answers Windows (NetBIOS) name queries",
        );
    }
    match device.ttl {
        Some(128) => s.add(
            DeviceKind::WindowsPc,
            1,
            "Ping replies start with a TTL of 128, as Windows sets",
        ),
        Some(255) => s.add(
            DeviceKind::NetworkGear,
            1,
            "Ping replies start with a TTL of 255, common on network equipment",
        ),
        _ => {}
    }

    // Kinds that also count towards a broader one.
    let broader = |kind: DeviceKind| match kind {
        DeviceKind::Mac | DeviceKind::Phone | DeviceKind::Tv | DeviceKind::Speaker => {
            Some(DeviceKind::AppleDevice)
        }
        _ => None,
    };
    let mut totals: Vec<(DeviceKind, u32)> = Vec::new();
    for (kind, weight, _) in &s.0 {
        match totals.iter_mut().find(|(k, _)| k == kind) {
            Some((_, total)) => *total += weight,
            None => totals.push((*kind, *weight)),
        }
    }
    // An Apple device with a more specific clue is that specific thing.
    if let Some(apple) = totals
        .iter()
        .find(|(k, _)| *k == DeviceKind::AppleDevice)
        .map(|(_, w)| *w)
    {
        for (kind, total) in &mut totals {
            if broader(*kind) == Some(DeviceKind::AppleDevice) {
                *total += apple;
            }
        }
    }
    // A router clue on network equipment makes it the router.
    let Some(&(kind, score)) = totals
        .iter()
        .max_by_key(|(k, w)| (*w, std::cmp::Reverse(*k)))
    else {
        return Guess {
            kind: DeviceKind::Unknown,
            confidence: Confidence::Possible,
            reasons: Vec::new(),
        };
    };
    let confidence = match score {
        0..=2 => Confidence::Possible,
        3..=5 => Confidence::Likely,
        _ => Confidence::Sure,
    };
    let reasons =
        s.0.iter()
            .filter(|(k, _, _)| *k == kind || broader(kind) == Some(*k))
            .map(|(_, _, r)| r.clone())
            .collect();
    Guess {
        kind,
        confidence,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::ssdp::UpnpInfo;
    use crate::discovery::store::OpenPort;

    fn with_ports(ports: &[u16]) -> Device {
        let mut d = Device::default();
        for &p in ports {
            d.ports.insert(
                p,
                OpenPort {
                    port: p,
                    ..Default::default()
                },
            );
        }
        d
    }

    #[test]
    fn guesses() {
        let mut router = Device {
            gateway: true,
            ..Default::default()
        };
        let guess = classify(&router, Some("AVM (FRITZ!Box)"));
        assert_eq!(guess.kind, DeviceKind::Router);
        assert_eq!(guess.confidence, Confidence::Sure);
        assert_eq!(guess.describe(), "Router");
        router.gateway = false;
        assert_eq!(
            classify(&router, Some("Netgear")).kind,
            DeviceKind::NetworkGear
        );

        let mut printer = with_ports(&[9100, 80]);
        printer.mdns_services.insert("_ipp._tcp".into());
        let guess = classify(&printer, Some("Brother"));
        assert_eq!(guess.kind, DeviceKind::Printer);
        assert_eq!(guess.confidence, Confidence::Sure);
        assert!(guess.reasons.len() >= 3);

        let mut iphone = with_ports(&[62078]);
        iphone.mac = Some("da:00:00:00:00:01".parse().expect("mac"));
        assert_eq!(classify(&iphone, None).kind, DeviceKind::Phone);

        let mut mac = Device::default();
        mac.mdns_txt.insert("model".into(), "MacBookPro18,3".into());
        let guess = classify(&mac, Some("Apple"));
        assert_eq!(guess.kind, DeviceKind::Mac);
        assert_eq!(guess.describe(), "Mac");

        let windows = Device {
            netbios_name: Some("DESKTOP-ABC123".into()),
            ttl: Some(128),
            ..with_ports(&[135, 445, 3389])
        };
        assert_eq!(
            classify(&windows, Some("Intel")).kind,
            DeviceKind::WindowsPc
        );

        let tv = Device {
            upnp: Some(UpnpInfo {
                device_type: Some("urn:schemas-upnp-org:device:MediaRenderer:1".into()),
                friendly_name: Some("Living Room TV".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let guess = classify(&tv, None);
        assert_eq!(guess.kind, DeviceKind::Tv);
        assert_eq!(guess.describe(), "Probably a TV or streamer");

        let plug = Device::default();
        let guess = classify(&plug, Some("Espressif"));
        assert_eq!(guess.kind, DeviceKind::SmartHome);
        assert_eq!(guess.confidence, Confidence::Likely);

        let nothing = classify(&Device::default(), None);
        assert_eq!(nothing.kind, DeviceKind::Unknown);
        assert_eq!(nothing.describe(), "Unknown");

        let me = Device {
            this_pc: true,
            ..Default::default()
        };
        assert_eq!(classify(&me, None).kind, DeviceKind::ThisPc);
    }

    #[test]
    fn guesses_from_announcements() {
        let with = |service: &str, key: &str, value: &str| {
            let mut d = Device::default();
            d.ident
                .txt
                .entry(service.into())
                .or_default()
                .insert(key.into(), value.into());
            d
        };
        // A private address alone says "phone"; the model says HomePod.
        let mut homepod = with("_airplay._tcp", "model", "AudioAccessory5,1");
        homepod.mac = Some("da:00:00:00:00:01".parse().expect("mac"));
        let guess = classify(&homepod, None);
        assert_eq!(guess.kind, DeviceKind::Speaker);
        assert_eq!(guess.confidence, Confidence::Sure);
        assert!(guess.reasons.iter().any(|r| r.contains("HomePod mini")));

        let cast = with("_googlecast._tcp", "md", "Google Nest Mini");
        assert_eq!(classify(&cast, None).kind, DeviceKind::Speaker);
        let plug = with("_hap._tcp", "ci", "7");
        assert_eq!(classify(&plug, None).kind, DeviceKind::SmartHome);
        let camera = with("_hap._tcp", "ci", "17");
        assert_eq!(classify(&camera, None).kind, DeviceKind::Camera);
        let printer = with("_ipps._tcp", "ty", "Brother HL-L2350DW");
        assert_eq!(classify(&printer, None).kind, DeviceKind::Printer);
        let mut dc = Device::default();
        dc.ident
            .netbios_names
            .push(crate::discovery::netbios::NbName {
                name: "CORP".into(),
                suffix: 0x1C,
                group: true,
            });
        assert_eq!(classify(&dc, None).kind, DeviceKind::WindowsPc);
    }
}
