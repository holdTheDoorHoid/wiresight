//! What devices announce about themselves, made readable: model codes
//! turned into product names, HomeKit categories, AirPlay abilities,
//! printer details, UPnP fields and NetBIOS roles.
//!
//! Every table here is written by hand for Wiresight. Sources, all public
//! facts rather than copied data files:
//! - Apple model identifiers: Apple's own support pages that list how to
//!   identify each iPhone, iPad, Mac, Apple TV, HomePod and Apple Watch
//!   model, which give the identifier ("iPhone15,2") per product.
//! - HomeKit categories (`ci`): Apple's HomeKit Accessory Protocol
//!   specification (non-commercial version), "Accessory Categories".
//! - AirPlay feature bits: the publicly documented meaning of the low bits
//!   of the `features` TXT value (video, photo, screen mirroring, audio).
//! - Google Cast, IPP, Spotify Connect and `_device-info` keys: the
//!   services' published TXT key descriptions (RFC 6763 conventions; IPP
//!   Everywhere / Bonjour Printing for `ty`, `product`, `note`).

use super::classify::DeviceKind;
use super::mdns::INSTANCE_KEY;
use super::store::Device;

/// Apple model identifiers and the product they name.
const APPLE_MODELS: &[(&str, &str)] = &[
    // iPhone
    ("iPhone10,1", "iPhone 8"),
    ("iPhone10,4", "iPhone 8"),
    ("iPhone10,2", "iPhone 8 Plus"),
    ("iPhone10,5", "iPhone 8 Plus"),
    ("iPhone10,3", "iPhone X"),
    ("iPhone10,6", "iPhone X"),
    ("iPhone11,2", "iPhone XS"),
    ("iPhone11,4", "iPhone XS Max"),
    ("iPhone11,6", "iPhone XS Max"),
    ("iPhone11,8", "iPhone XR"),
    ("iPhone12,1", "iPhone 11"),
    ("iPhone12,3", "iPhone 11 Pro"),
    ("iPhone12,5", "iPhone 11 Pro Max"),
    ("iPhone12,8", "iPhone SE (2nd generation)"),
    ("iPhone13,1", "iPhone 12 mini"),
    ("iPhone13,2", "iPhone 12"),
    ("iPhone13,3", "iPhone 12 Pro"),
    ("iPhone13,4", "iPhone 12 Pro Max"),
    ("iPhone14,2", "iPhone 13 Pro"),
    ("iPhone14,3", "iPhone 13 Pro Max"),
    ("iPhone14,4", "iPhone 13 mini"),
    ("iPhone14,5", "iPhone 13"),
    ("iPhone14,6", "iPhone SE (3rd generation)"),
    ("iPhone14,7", "iPhone 14"),
    ("iPhone14,8", "iPhone 14 Plus"),
    ("iPhone15,2", "iPhone 14 Pro"),
    ("iPhone15,3", "iPhone 14 Pro Max"),
    ("iPhone15,4", "iPhone 15"),
    ("iPhone15,5", "iPhone 15 Plus"),
    ("iPhone16,1", "iPhone 15 Pro"),
    ("iPhone16,2", "iPhone 15 Pro Max"),
    ("iPhone17,1", "iPhone 16 Pro"),
    ("iPhone17,2", "iPhone 16 Pro Max"),
    ("iPhone17,3", "iPhone 16"),
    ("iPhone17,4", "iPhone 16 Plus"),
    ("iPhone17,5", "iPhone 16e"),
    // iPad
    ("iPad7,11", "iPad (7th generation)"),
    ("iPad7,12", "iPad (7th generation)"),
    ("iPad11,6", "iPad (8th generation)"),
    ("iPad11,7", "iPad (8th generation)"),
    ("iPad12,1", "iPad (9th generation)"),
    ("iPad12,2", "iPad (9th generation)"),
    ("iPad13,18", "iPad (10th generation)"),
    ("iPad13,19", "iPad (10th generation)"),
    ("iPad11,1", "iPad mini (5th generation)"),
    ("iPad11,2", "iPad mini (5th generation)"),
    ("iPad14,1", "iPad mini (6th generation)"),
    ("iPad14,2", "iPad mini (6th generation)"),
    ("iPad11,3", "iPad Air (3rd generation)"),
    ("iPad11,4", "iPad Air (3rd generation)"),
    ("iPad13,1", "iPad Air (4th generation)"),
    ("iPad13,2", "iPad Air (4th generation)"),
    ("iPad13,16", "iPad Air (5th generation)"),
    ("iPad13,17", "iPad Air (5th generation)"),
    ("iPad13,4", "iPad Pro 11-inch (3rd generation)"),
    ("iPad13,5", "iPad Pro 11-inch (3rd generation)"),
    ("iPad13,6", "iPad Pro 11-inch (3rd generation)"),
    ("iPad13,7", "iPad Pro 11-inch (3rd generation)"),
    ("iPad13,8", "iPad Pro 12.9-inch (5th generation)"),
    ("iPad13,9", "iPad Pro 12.9-inch (5th generation)"),
    ("iPad13,10", "iPad Pro 12.9-inch (5th generation)"),
    ("iPad13,11", "iPad Pro 12.9-inch (5th generation)"),
    ("iPad14,3", "iPad Pro 11-inch (4th generation)"),
    ("iPad14,4", "iPad Pro 11-inch (4th generation)"),
    ("iPad14,5", "iPad Pro 12.9-inch (6th generation)"),
    ("iPad14,6", "iPad Pro 12.9-inch (6th generation)"),
    // Mac
    ("MacBookAir8,1", "MacBook Air (Retina, 13-inch, 2018)"),
    ("MacBookAir9,1", "MacBook Air (Retina, 13-inch, 2020)"),
    ("MacBookAir10,1", "MacBook Air (M1, 2020)"),
    ("MacBookPro15,1", "MacBook Pro (15-inch, 2018)"),
    ("MacBookPro16,1", "MacBook Pro (16-inch, 2019)"),
    ("MacBookPro17,1", "MacBook Pro (13-inch, M1, 2020)"),
    ("MacBookPro18,1", "MacBook Pro (16-inch, 2021)"),
    ("MacBookPro18,2", "MacBook Pro (16-inch, 2021)"),
    ("MacBookPro18,3", "MacBook Pro (14-inch, 2021)"),
    ("MacBookPro18,4", "MacBook Pro (14-inch, 2021)"),
    ("Macmini8,1", "Mac mini (2018)"),
    ("Macmini9,1", "Mac mini (M1, 2020)"),
    ("iMac20,1", "iMac (Retina 5K, 27-inch, 2020)"),
    ("iMac20,2", "iMac (Retina 5K, 27-inch, 2020)"),
    ("iMac21,1", "iMac (24-inch, M1, 2021)"),
    ("iMac21,2", "iMac (24-inch, M1, 2021)"),
    ("MacPro7,1", "Mac Pro (2019)"),
    ("Mac13,1", "Mac Studio (2022)"),
    ("Mac13,2", "Mac Studio (2022)"),
    ("Mac14,2", "MacBook Air (M2, 2022)"),
    ("Mac14,7", "MacBook Pro (13-inch, M2, 2022)"),
    ("Mac14,3", "Mac mini (2023)"),
    ("Mac14,12", "Mac mini (2023)"),
    ("Mac14,5", "MacBook Pro (14-inch, 2023)"),
    ("Mac14,9", "MacBook Pro (14-inch, 2023)"),
    ("Mac14,6", "MacBook Pro (16-inch, 2023)"),
    ("Mac14,10", "MacBook Pro (16-inch, 2023)"),
    ("Mac14,15", "MacBook Air (15-inch, M2, 2023)"),
    ("Mac14,13", "Mac Studio (2023)"),
    ("Mac14,14", "Mac Studio (2023)"),
    ("Mac14,8", "Mac Pro (2023)"),
    ("Mac15,3", "MacBook Pro (14-inch, M3, Nov 2023)"),
    ("Mac15,4", "iMac (24-inch, 2023)"),
    ("Mac15,5", "iMac (24-inch, 2023)"),
    ("Mac15,6", "MacBook Pro (14-inch, Nov 2023)"),
    ("Mac15,8", "MacBook Pro (14-inch, Nov 2023)"),
    ("Mac15,10", "MacBook Pro (14-inch, Nov 2023)"),
    ("Mac15,7", "MacBook Pro (16-inch, Nov 2023)"),
    ("Mac15,9", "MacBook Pro (16-inch, Nov 2023)"),
    ("Mac15,11", "MacBook Pro (16-inch, Nov 2023)"),
    ("Mac15,12", "MacBook Air (13-inch, M3, 2024)"),
    ("Mac15,13", "MacBook Air (15-inch, M3, 2024)"),
    ("Mac16,1", "MacBook Pro (14-inch, M4, 2024)"),
    ("Mac16,6", "MacBook Pro (14-inch, 2024)"),
    ("Mac16,8", "MacBook Pro (14-inch, 2024)"),
    ("Mac16,5", "MacBook Pro (16-inch, 2024)"),
    ("Mac16,7", "MacBook Pro (16-inch, 2024)"),
    ("Mac16,2", "iMac (24-inch, 2024)"),
    ("Mac16,3", "iMac (24-inch, 2024)"),
    ("Mac16,10", "Mac mini (2024)"),
    ("Mac16,11", "Mac mini (2024)"),
    ("Mac16,12", "MacBook Air (13-inch, M4, 2025)"),
    ("Mac16,13", "MacBook Air (15-inch, M4, 2025)"),
    // Apple TV, HomePod
    ("AppleTV5,3", "Apple TV HD"),
    ("AppleTV6,2", "Apple TV 4K"),
    ("AppleTV11,1", "Apple TV 4K (2nd generation)"),
    ("AppleTV14,1", "Apple TV 4K (3rd generation)"),
    ("AudioAccessory1,1", "HomePod"),
    ("AudioAccessory1,2", "HomePod"),
    ("AudioAccessory5,1", "HomePod mini"),
    ("AudioAccessory6,1", "HomePod (2nd generation)"),
];

/// Families, for identifiers not in the table above: prefix, product,
/// kind. Longer prefixes first.
const APPLE_FAMILIES: &[(&str, &str, DeviceKind)] = &[
    ("MacBookPro", "MacBook Pro", DeviceKind::Mac),
    ("MacBookAir", "MacBook Air", DeviceKind::Mac),
    ("MacBook", "MacBook", DeviceKind::Mac),
    ("Macmini", "Mac mini", DeviceKind::Mac),
    ("MacPro", "Mac Pro", DeviceKind::Mac),
    ("iMacPro", "iMac Pro", DeviceKind::Mac),
    ("iMac", "iMac", DeviceKind::Mac),
    ("Mac", "Mac", DeviceKind::Mac),
    ("iPhone", "iPhone", DeviceKind::Phone),
    ("iPad", "iPad", DeviceKind::Phone),
    ("iPod", "iPod touch", DeviceKind::Phone),
    ("Watch", "Apple Watch", DeviceKind::Phone),
    ("AppleTV", "Apple TV", DeviceKind::Tv),
    ("AudioAccessory", "HomePod", DeviceKind::Speaker),
    ("AirPort", "AirPort base station", DeviceKind::NetworkGear),
];

/// An Apple model identifier as a product name and kind:
/// `"iPhone15,2"` is an iPhone 14 Pro, a phone. Unknown generations of a
/// known family give the family name.
pub fn apple_model(code: &str) -> Option<(String, DeviceKind)> {
    let code = code.trim();
    let family = APPLE_FAMILIES
        .iter()
        .find(|(prefix, _, _)| {
            code.strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        })
        .map(|&(_, name, kind)| (name, kind))?;
    match APPLE_MODELS
        .iter()
        .find(|(id, _)| id.eq_ignore_ascii_case(code))
    {
        Some((_, name)) => Some(((*name).to_owned(), family.1)),
        None => Some((family.0.to_owned(), family.1)),
    }
}

/// A HomeKit accessory category (`ci`) in words, with the kind it
/// suggests.
pub fn homekit_category(ci: u32) -> Option<(&'static str, DeviceKind)> {
    use DeviceKind::{Camera, NetworkGear, SmartHome, Speaker, Tv};
    Some(match ci {
        1 => ("Other accessory", SmartHome),
        2 => ("Bridge", SmartHome),
        3 => ("Fan", SmartHome),
        4 => ("Garage door opener", SmartHome),
        5 => ("Light", SmartHome),
        6 => ("Door lock", SmartHome),
        7 => ("Outlet", SmartHome),
        8 => ("Switch", SmartHome),
        9 => ("Thermostat", SmartHome),
        10 => ("Sensor", SmartHome),
        11 => ("Security system", SmartHome),
        12 => ("Door", SmartHome),
        13 => ("Window", SmartHome),
        14 => ("Window covering", SmartHome),
        15 => ("Programmable switch", SmartHome),
        16 => ("Range extender", NetworkGear),
        17 => ("IP camera", Camera),
        18 => ("Video doorbell", Camera),
        19 => ("Air purifier", SmartHome),
        20 => ("Heater", SmartHome),
        21 => ("Air conditioner", SmartHome),
        22 => ("Humidifier", SmartHome),
        23 => ("Dehumidifier", SmartHome),
        28 => ("Sprinkler", SmartHome),
        29 => ("Faucet", SmartHome),
        30 => ("Shower", SmartHome),
        31 => ("Television", Tv),
        32 => ("Remote control", SmartHome),
        33 => ("Wi-Fi router", NetworkGear),
        34 => ("Audio receiver", Speaker),
        35 => ("TV set-top box", Tv),
        36 => ("TV streaming stick", Tv),
        _ => return None,
    })
}

/// What an AirPlay receiver says it can do.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AirPlayFeatures {
    pub video: bool,
    pub photo: bool,
    pub screen: bool,
    pub audio: bool,
}

impl AirPlayFeatures {
    /// "video, photos, screen mirroring, audio".
    pub fn describe(&self) -> String {
        let parts: Vec<&str> = [
            (self.video, "video"),
            (self.photo, "photos"),
            (self.screen, "screen mirroring"),
            (self.audio, "audio"),
        ]
        .into_iter()
        .filter_map(|(on, word)| on.then_some(word))
        .collect();
        if parts.is_empty() {
            "nothing listed".into()
        } else {
            parts.join(", ")
        }
    }
}

/// Read an AirPlay `features` value: `0x5A7FFFF7,0x1E` (low 32 bits, then
/// high 32 bits) or a single hexadecimal number.
pub fn airplay_features(text: &str) -> Option<AirPlayFeatures> {
    let low = text.split(',').next()?.trim();
    let low = low
        .strip_prefix("0x")
        .or_else(|| low.strip_prefix("0X"))
        .unwrap_or(low);
    if low.is_empty() || low.len() > 16 {
        return None;
    }
    let bits = u64::from_str_radix(low, 16).ok()?;
    Some(AirPlayFeatures {
        video: bits & 1 != 0,
        photo: bits & (1 << 1) != 0,
        screen: bits & (1 << 7) != 0,
        audio: bits & (1 << 9) != 0,
    })
}

/// The kind a Google Cast model name (`md`) suggests.
pub fn cast_kind(model: &str) -> DeviceKind {
    let m = model.to_lowercase();
    if m.contains("hub") || m.contains("display") {
        DeviceKind::SmartHome
    } else if [
        "mini",
        "audio",
        "speaker",
        "home max",
        "google home",
        "nest wifi point",
    ]
    .iter()
    .any(|w| m.contains(w))
        && !m.contains("tv")
    {
        DeviceKind::Speaker
    } else {
        DeviceKind::Tv
    }
}

/// The group a detail belongs to, which is its heading in the device
/// detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Group {
    Apple,
    AirPlay,
    Cast,
    Printer,
    HomeKit,
    Spotify,
    Upnp,
    NetBios,
}

impl Group {
    pub fn heading(self) -> &'static str {
        match self {
            Group::Apple => "Apple device",
            Group::AirPlay => "AirPlay",
            Group::Cast => "Google Cast",
            Group::Printer => "Printer",
            Group::HomeKit => "HomeKit",
            Group::Spotify => "Spotify Connect",
            Group::Upnp => "UPnP description",
            Group::NetBios => "Windows network names (NetBIOS)",
        }
    }
}

/// One thing a device announced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detail {
    pub group: Group,
    pub label: String,
    pub value: String,
    /// Identifies this one device (a serial number): masked unless asked.
    pub sensitive: bool,
}

fn txt<'a>(d: &'a Device, service: &str, key: &str) -> Option<&'a str> {
    d.ident.txt_value(service, key).filter(|v| !v.is_empty())
}

/// The Apple model code a device gives, and where.
pub fn apple_code(d: &Device) -> Option<&str> {
    txt(d, "_device-info._tcp", "model")
        .or_else(|| txt(d, "_airplay._tcp", "model"))
        .or_else(|| txt(d, "_airplay._tcp", "am"))
        .or_else(|| txt(d, "_raop._tcp", "am"))
        .or_else(|| txt(d, "_companion-link._tcp", "model"))
        .or_else(|| d.mdns_txt.get("model").map(String::as_str))
        .or_else(|| d.mdns_txt.get("am").map(String::as_str))
        .filter(|code| apple_model(code).is_some())
}

/// The product the device says it is, in words, from the most specific
/// announcement: an Apple model, a Google Cast model, a printer model, a
/// HomeKit model, then the UPnP model.
pub fn product(d: &Device) -> Option<String> {
    if let Some((name, _)) = apple_code(d).and_then(apple_model) {
        return Some(name);
    }
    txt(d, "_googlecast._tcp", "md")
        .or_else(|| txt(d, "_ipp._tcp", "ty"))
        .or_else(|| txt(d, "_ipps._tcp", "ty"))
        .or_else(|| txt(d, "_printer._tcp", "ty"))
        .or_else(|| txt(d, "_hap._tcp", "md"))
        .map(str::to_owned)
        .or_else(|| d.upnp.as_ref().and_then(|u| u.model()))
}

/// Everything a device announced, grouped, for the device detail.
pub fn details(d: &Device) -> Vec<Detail> {
    let mut out = Vec::new();
    fn add(out: &mut Vec<Detail>, group: Group, label: &str, value: &str, sensitive: bool) {
        let value = value.trim();
        if !value.is_empty() && out.len() < 64 {
            out.push(Detail {
                group,
                label: label.to_owned(),
                value: value.to_owned(),
                sensitive,
            });
        }
    }

    if let Some(code) = apple_code(d)
        && let Some((name, _)) = apple_model(code)
    {
        add(
            &mut out,
            Group::Apple,
            "Model",
            &format!("{name} ({code})"),
            false,
        );
    }
    if let Some(name) = txt(d, "_device-info._tcp", INSTANCE_KEY) {
        add(&mut out, Group::Apple, "Device name", name, false);
    }
    if let Some(v) = txt(d, "_device-info._tcp", "osxvers") {
        add(&mut out, Group::Apple, "macOS major version", v, false);
    }

    for service in ["_airplay._tcp", "_raop._tcp"] {
        if let Some(features) = txt(d, service, "features")
            .or_else(|| txt(d, service, "ft"))
            .and_then(airplay_features)
        {
            add(
                &mut out,
                Group::AirPlay,
                "Accepts",
                &features.describe(),
                false,
            );
            break;
        }
    }
    for (key, label) in [
        ("srcvers", "AirPlay version"),
        ("vs", "AirPlay version"),
        ("fv", "Firmware"),
        ("osvers", "System version"),
        ("ov", "System version"),
    ] {
        if let Some(v) = txt(d, "_airplay._tcp", key).or_else(|| txt(d, "_raop._tcp", key)) {
            if label == "AirPlay version" && out.iter().any(|x| x.label == label) {
                continue;
            }
            add(&mut out, Group::AirPlay, label, v, false);
        }
    }

    if let Some(v) = txt(d, "_googlecast._tcp", "fn") {
        add(&mut out, Group::Cast, "Name", v, false);
    }
    if let Some(v) = txt(d, "_googlecast._tcp", "md") {
        add(&mut out, Group::Cast, "Model", v, false);
    }

    for service in [
        "_ipp._tcp",
        "_ipps._tcp",
        "_printer._tcp",
        "_pdl-datastream._tcp",
    ] {
        for (key, label) in [
            ("ty", "Model"),
            ("product", "Product"),
            ("usb_mfg", "Maker"),
            ("usb_mdl", "Model code"),
            ("note", "Location"),
        ] {
            if let Some(v) = txt(d, service, key)
                && !out
                    .iter()
                    .any(|x| x.group == Group::Printer && x.label == label)
            {
                // `product` is written in parentheses: "(HP LaserJet)".
                let v = v.trim_start_matches('(').trim_end_matches(')');
                add(&mut out, Group::Printer, label, v, false);
            }
        }
    }

    if let Some(ci) = txt(d, "_hap._tcp", "ci").and_then(|c| c.trim().parse::<u32>().ok()) {
        let category = homekit_category(ci).map_or("Unknown category", |(name, _)| name);
        add(
            &mut out,
            Group::HomeKit,
            "Category",
            &format!("{category} ({ci})"),
            false,
        );
    }
    if let Some(v) = txt(d, "_hap._tcp", "md") {
        add(&mut out, Group::HomeKit, "Model", v, false);
    }

    if let Some(name) = txt(d, "_spotify-connect._tcp", INSTANCE_KEY) {
        add(&mut out, Group::Spotify, "Name", name, false);
    }
    if let Some(v) = txt(d, "_spotify-connect._tcp", "version") {
        add(&mut out, Group::Spotify, "Version", v, false);
    } else if d.mdns_services.contains("_spotify-connect._tcp") {
        add(
            &mut out,
            Group::Spotify,
            "Plays",
            "Music sent from the Spotify app",
            false,
        );
    }

    if let Some(u) = &d.upnp {
        let fields = [
            ("Name", u.friendly_name.as_deref(), false),
            ("Maker", u.manufacturer.as_deref(), false),
            ("Model", u.model_name.as_deref(), false),
            ("Model number", u.model_number.as_deref(), false),
            ("Description", u.model_description.as_deref(), false),
            ("Type", u.kind(), false),
            ("Firmware", u.firmware.as_deref(), false),
            ("Software", u.server.as_deref(), false),
            ("Web page", u.presentation_url.as_deref(), false),
            ("Serial number", u.serial_number.as_deref(), true),
        ];
        for (label, value, sensitive) in fields {
            if let Some(v) = value {
                add(&mut out, Group::Upnp, label, v, sensitive);
            }
        }
    }

    for name in &d.ident.netbios_names {
        let kind = if name.group { "group" } else { "unique" };
        add(
            &mut out,
            Group::NetBios,
            &format!("{} {}", name.name, name.suffix_text()),
            &format!("{} ({kind})", name.role()),
            false,
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::netbios::NbName;
    use crate::discovery::ssdp::UpnpInfo;

    #[test]
    fn apple_models() {
        assert_eq!(
            apple_model("iPhone15,2"),
            Some(("iPhone 14 Pro".into(), DeviceKind::Phone))
        );
        assert_eq!(
            apple_model("MacBookPro18,3"),
            Some(("MacBook Pro (14-inch, 2021)".into(), DeviceKind::Mac))
        );
        assert_eq!(
            apple_model("AudioAccessory5,1"),
            Some(("HomePod mini".into(), DeviceKind::Speaker))
        );
        assert_eq!(
            apple_model("AppleTV14,1").map(|m| m.1),
            Some(DeviceKind::Tv)
        );
        // A newer generation than the table knows: the family.
        assert_eq!(
            apple_model("iPhone99,1"),
            Some(("iPhone".into(), DeviceKind::Phone))
        );
        assert_eq!(apple_model("Mac99,9").map(|m| m.1), Some(DeviceKind::Mac));
        // Not Apple codes.
        assert_eq!(apple_model("MacGyver"), None);
        assert_eq!(apple_model("HP LaserJet"), None);
        assert_eq!(apple_model(""), None);
    }

    #[test]
    fn homekit_and_airplay() {
        assert_eq!(homekit_category(5).map(|c| c.0), Some("Light"));
        assert_eq!(homekit_category(17).map(|c| c.1), Some(DeviceKind::Camera));
        assert_eq!(homekit_category(999), None);
        let tv = airplay_features("0x5A7FFFF7,0x1E").expect("features");
        assert!(tv.video && tv.photo && tv.screen && tv.audio);
        let speaker = airplay_features("0x4A7FCA00,0xBC354BD0").expect("features");
        assert!(!speaker.video && !speaker.screen && speaker.audio);
        assert_eq!(airplay_features("zz"), None);
        assert_eq!(airplay_features(""), None);
        assert_eq!(airplay_features(&"f".repeat(40)), None);
        assert_eq!(cast_kind("Chromecast"), DeviceKind::Tv);
        assert_eq!(cast_kind("Google Nest Mini"), DeviceKind::Speaker);
        assert_eq!(cast_kind("Google Nest Hub"), DeviceKind::SmartHome);
    }

    #[test]
    fn details_of_a_device() {
        let mut d = Device::default();
        let set = |d: &mut Device, service: &str, key: &str, value: &str| {
            d.ident
                .txt
                .entry(service.into())
                .or_default()
                .insert(key.into(), value.into());
        };
        set(&mut d, "_device-info._tcp", "model", "MacBookPro18,3");
        set(&mut d, "_device-info._tcp", INSTANCE_KEY, "Jane's MacBook");
        set(&mut d, "_airplay._tcp", "features", "0x5A7FFFF7,0x1E");
        set(&mut d, "_airplay._tcp", "srcvers", "770.8.1");
        set(&mut d, "_ipp._tcp", "product", "(HP LaserJet M110)");
        set(&mut d, "_ipp._tcp", "note", "Upstairs");
        set(&mut d, "_hap._tcp", "ci", "7");
        d.upnp = Some(UpnpInfo {
            serial_number: Some("SN123".into()),
            firmware: Some("1.2.3".into()),
            ..Default::default()
        });
        d.ident.netbios_names = vec![
            NbName {
                name: "NAS".into(),
                suffix: 0x20,
                group: false,
            },
            NbName {
                name: "CORP".into(),
                suffix: 0x1C,
                group: true,
            },
        ];
        let all = details(&d);
        let find = |label: &str| {
            all.iter()
                .find(|x| x.label == label)
                .map(|x| x.value.as_str())
        };
        assert_eq!(
            find("Model"),
            Some("MacBook Pro (14-inch, 2021) (MacBookPro18,3)")
        );
        assert_eq!(find("Device name"), Some("Jane's MacBook"));
        assert_eq!(
            find("Accepts"),
            Some("video, photos, screen mirroring, audio")
        );
        assert_eq!(find("AirPlay version"), Some("770.8.1"));
        assert_eq!(find("Product"), Some("HP LaserJet M110"));
        assert_eq!(find("Location"), Some("Upstairs"));
        assert_eq!(find("Category"), Some("Outlet (7)"));
        assert_eq!(find("Firmware"), Some("1.2.3"));
        assert_eq!(find("NAS <20>"), Some("File and printer sharing (unique)"));
        assert_eq!(find("CORP <1C>"), Some("Domain controller (group)"));
        let serial = all
            .iter()
            .find(|x| x.label == "Serial number")
            .expect("serial");
        assert!(serial.sensitive);
        assert_eq!(product(&d).as_deref(), Some("MacBook Pro (14-inch, 2021)"));
    }
}
