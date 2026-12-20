//! SSDP and UPnP: devices that announce themselves (TVs, media players,
//! routers, printers, consoles) answer a search with the address of an XML
//! description holding their name, maker and model.
//!
//! The description is fetched only from the device that answered, over
//! plain HTTP on the local network, with tight size and time limits.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::banner::{decode_entities, http_get};
use super::net::{IpNet, check_target};

pub const SSDP_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
pub const SSDP_PORT: u16 = 1900;

/// Most bytes of a description read.
const MAX_DESCRIPTION: usize = 64 * 1024;
const MAX_FIELD: usize = 100;

/// The search request, asking every device to answer within `mx` seconds.
pub fn build_search(mx: u8) -> String {
    format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: {mx}\r\nST: ssdp:all\r\nUSER-AGENT: Windows/10 UPnP/1.1 Wiresight/{}\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    )
}

/// One answer to a search.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsdpReply {
    pub location: Option<String>,
    pub server: Option<String>,
    pub search_type: Option<String>,
}

fn field(value: &str) -> String {
    value
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect()
}

/// Parse an answer (or an announcement) to a search.
pub fn parse_reply(bytes: &[u8]) -> Option<SsdpReply> {
    let text = String::from_utf8_lossy(bytes.get(..bytes.len().min(4096))?);
    let mut lines = text.lines();
    let first = lines.next()?;
    if !(first.starts_with("HTTP/1.1 200") || first.starts_with("NOTIFY ")) {
        return None;
    }
    let mut reply = SsdpReply::default();
    for line in lines.take(40) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "location" => reply.location = Some(field(value)),
            "server" => reply.server = Some(field(value)),
            "st" | "nt" => reply.search_type = Some(field(value)),
            _ => {}
        }
    }
    Some(reply)
}

/// Where to fetch a description from: only plain HTTP, and only from the
/// address that answered. Returns the socket address, Host header and path.
pub fn description_target(location: &str, from: IpAddr) -> Option<(SocketAddr, String, String)> {
    let rest = location.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None => 80,
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (authority, 80),
        }
    };
    let ip: IpAddr = host.parse().ok()?;
    if ip != from || port == 0 {
        return None;
    }
    Some((
        SocketAddr::new(ip, port),
        authority.to_owned(),
        path.to_owned(),
    ))
}

/// What a device's UPnP description says about it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpnpInfo {
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub model_description: Option<String>,
    /// Such as `urn:schemas-upnp-org:device:MediaRenderer:1`.
    pub device_type: Option<String>,
    /// The `SERVER` header of the answer, naming its software.
    pub server: Option<String>,
    /// A serial number. Identifies this one device, so it is shown
    /// masked unless the user asks.
    pub serial_number: Option<String>,
    /// Firmware or software version, when the description gives one
    /// (`firmwareVersion`, `softwareVersion`, or a vendor's equivalent).
    pub firmware: Option<String>,
    /// The device's own web page, as it gives it. Shown as text; only
    /// opened when it points at the device's own address.
    pub presentation_url: Option<String>,
}

impl UpnpInfo {
    /// The short device type: "MediaRenderer", "InternetGatewayDevice".
    pub fn kind(&self) -> Option<&str> {
        let full = self.device_type.as_deref()?;
        full.split(':').rev().nth(1)
    }

    /// Maker and model in one line.
    pub fn model(&self) -> Option<String> {
        // "Roku" + "Roku Ultra" reads better as "Roku Ultra".
        let maker = self.manufacturer.as_deref().filter(|m| {
            !self
                .model_name
                .as_deref()
                .is_some_and(|n| n.to_lowercase().starts_with(&m.to_lowercase()))
        });
        let parts: Vec<&str> = [
            maker,
            self.model_name.as_deref(),
            self.model_number.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect();
        (!parts.is_empty()).then(|| parts.join(" "))
    }
}

/// The text of the first `<tag>` element.
fn tag(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&format!("</{name}>"))?;
    let value: String = decode_entities(xml.get(start..end)?)
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_FIELD)
        .collect::<String>()
        .trim()
        .to_owned();
    (!value.is_empty()).then_some(value)
}

/// Parse a UPnP device description. Only the root device's fields are
/// read, which come first in the document.
pub fn parse_description(xml: &str) -> UpnpInfo {
    // The root device's own fields precede its embedded devices.
    let root = match xml.find("<deviceList>") {
        Some(i) => &xml[..i],
        None => xml,
    };
    UpnpInfo {
        friendly_name: tag(root, "friendlyName"),
        manufacturer: tag(root, "manufacturer"),
        model_name: tag(root, "modelName"),
        model_number: tag(root, "modelNumber"),
        model_description: tag(root, "modelDescription"),
        device_type: tag(root, "deviceType"),
        server: None,
        serial_number: tag(root, "serialNumber"),
        firmware: [
            "firmwareVersion",
            "softwareVersion",
            "swVersion",
            "fwVersion",
            "X_firmwareVersion",
        ]
        .iter()
        .find_map(|name| tag_any_ns(root, name)),
        presentation_url: tag(root, "presentationURL").filter(|u| {
            let lower = u.to_ascii_lowercase();
            lower.starts_with("http://") || lower.starts_with("https://") || u.starts_with('/')
        }),
    }
}

/// As [`tag`], also accepting a namespace prefix (`<dlna:softwareVersion>`),
/// as vendors put their own fields in their own namespaces.
fn tag_any_ns(xml: &str, name: &str) -> Option<String> {
    if let Some(value) = tag(xml, name) {
        return Some(value);
    }
    let needle = format!(":{name}>");
    let at = xml.find(&needle)?;
    let open = xml[..at].rfind('<')?;
    let prefix = &xml[open + 1..at];
    if prefix.is_empty()
        || prefix.len() > 16
        || !prefix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    tag(xml, &format!("{prefix}:{name}"))
}

impl UpnpInfo {
    /// The presentation page as a full address, only when it points at
    /// `ip` itself over HTTP or HTTPS; otherwise `None`.
    pub fn presentation_link(&self, ip: IpAddr) -> Option<String> {
        let url = self.presentation_url.as_deref()?;
        if url.starts_with('/') {
            let host = match ip {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => format!("[{v6}]"),
            };
            return Some(format!("http://{host}{url}"));
        }
        let lower = url.to_ascii_lowercase();
        let rest = lower
            .strip_prefix("http://")
            .or_else(|| lower.strip_prefix("https://"))?;
        let authority = rest.split(['/', '?', '#']).next()?;
        if authority.contains('@') {
            return None;
        }
        let host = if let Some(v6) = authority.strip_prefix('[') {
            v6.split_once(']')?.0
        } else {
            authority.rsplit_once(':').map_or(authority, |(h, _)| h)
        };
        (host.parse::<IpAddr>().ok()? == ip).then(|| url.to_owned())
    }
}

/// What one device said over SSDP.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsdpFacts {
    pub server: Option<String>,
    pub locations: BTreeSet<String>,
    pub types: BTreeSet<String>,
    pub upnp: Option<UpnpInfo>,
}

/// Search the links of `locals` for UPnP devices, listen for `listen`,
/// then (when `fetch` is set) read each device's description.
pub(crate) fn discover(
    locals: &[Ipv4Addr],
    attached: &[IpNet],
    listen: Duration,
    fetch: bool,
    cancel: &AtomicBool,
) -> HashMap<IpAddr, SsdpFacts> {
    let mut out: HashMap<IpAddr, SsdpFacts> = HashMap::new();
    let mut sockets = Vec::new();
    for &local in locals {
        let Ok(socket) = UdpSocket::bind((local, 0)) else {
            continue;
        };
        let _ = wiresight_win::set_multicast_interface_v4(&socket, local);
        let _ = socket.set_multicast_ttl_v4(2);
        let _ = socket.set_read_timeout(Some(Duration::from_millis(100)));
        sockets.push(socket);
    }
    let search = build_search(2);
    let target = SocketAddr::from((SSDP_V4, SSDP_PORT));
    // Sent twice, as UDP may drop one.
    for round in 0..2 {
        for socket in &sockets {
            let _ = socket.send_to(search.as_bytes(), target);
        }
        if round == 0 {
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    let deadline = Instant::now() + listen;
    let mut buf = vec![0u8; 4096];
    let mut packets = 0;
    while Instant::now() < deadline && !cancel.load(Ordering::Relaxed) && packets < 2000 {
        for socket in &sockets {
            let Ok((n, from)) = socket.recv_from(&mut buf) else {
                continue;
            };
            packets += 1;
            if check_target(from.ip(), attached).is_err() {
                continue;
            }
            let Some(reply) = parse_reply(&buf[..n]) else {
                continue;
            };
            if out.len() >= 512 && !out.contains_key(&from.ip()) {
                continue;
            }
            let facts = out.entry(from.ip()).or_default();
            if facts.server.is_none() {
                facts.server = reply.server;
            }
            if let Some(location) = reply.location
                && facts.locations.len() < 8
            {
                facts.locations.insert(location);
            }
            if let Some(kind) = reply.search_type
                && facts.types.len() < 32
            {
                facts.types.insert(kind);
            }
        }
    }
    if fetch {
        for (ip, facts) in out.iter_mut().take(64) {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            // Prefer the root device's description.
            let mut locations: Vec<&String> = facts.locations.iter().collect();
            locations.sort_by_key(|l| !l.to_ascii_lowercase().contains("desc"));
            for location in locations.into_iter().take(2) {
                let Some((addr, host, path)) = description_target(location, *ip) else {
                    continue;
                };
                let Some((200, _, body)) =
                    http_get(addr, &host, &path, MAX_DESCRIPTION, Duration::from_secs(3))
                else {
                    continue;
                };
                let mut info = parse_description(&String::from_utf8_lossy(&body));
                info.server = facts.server.clone();
                if info.friendly_name.is_some() || info.manufacturer.is_some() {
                    facts.upnp = Some(info);
                    break;
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: http://192.168.1.40:49152/description.xml\r\nSERVER: Linux/4.9 UPnP/1.0 Roku/12.5\r\nST: urn:roku-com:device:player:1-0\r\nUSN: uuid:abc::urn:roku-com:device:player:1-0\r\n\r\n";

    const DESCRIPTION: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
    <friendlyName>Living Room &amp; Kitchen TV</friendlyName>
    <manufacturer>Roku</manufacturer>
    <modelName>Roku Ultra</modelName>
    <modelNumber>4800X</modelNumber>
    <deviceList>
      <device><friendlyName>Embedded</friendlyName></device>
    </deviceList>
  </device>
</root>"#;

    #[test]
    fn builds_search() {
        let search = build_search(2);
        assert!(search.starts_with("M-SEARCH * HTTP/1.1\r\n"));
        assert!(search.contains("MAN: \"ssdp:discover\"\r\n"));
        assert!(search.contains("ST: ssdp:all\r\n"));
        assert!(search.ends_with("\r\n\r\n"));
    }

    #[test]
    fn parses_replies() {
        let reply = parse_reply(REPLY).expect("reply");
        assert_eq!(
            reply.location.as_deref(),
            Some("http://192.168.1.40:49152/description.xml")
        );
        assert_eq!(
            reply.server.as_deref(),
            Some("Linux/4.9 UPnP/1.0 Roku/12.5")
        );
        assert_eq!(
            reply.search_type.as_deref(),
            Some("urn:roku-com:device:player:1-0")
        );
        assert!(parse_reply(b"M-SEARCH * HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_reply(b"").is_none());
        assert!(parse_reply(&[0xFF; 9000]).is_none());
    }

    #[test]
    fn fetches_only_from_the_device_that_answered() {
        let from: IpAddr = "192.168.1.40".parse().expect("ip");
        let (addr, host, path) =
            description_target("http://192.168.1.40:49152/description.xml", from).expect("ok");
        assert_eq!(addr, "192.168.1.40:49152".parse().expect("addr"));
        assert_eq!(host, "192.168.1.40:49152");
        assert_eq!(path, "/description.xml");
        assert_eq!(
            description_target("http://192.168.1.40", from).map(|t| t.0.port()),
            Some(80)
        );
        // Another address, a host name, HTTPS or a bad port: refused.
        assert!(description_target("http://192.168.1.41:80/d.xml", from).is_none());
        assert!(description_target("http://evil.example/d.xml", from).is_none());
        assert!(description_target("https://192.168.1.40/d.xml", from).is_none());
        assert!(description_target("http://192.168.1.40:0/d.xml", from).is_none());
        assert!(description_target("http://192.168.1.40:99999/", from).is_none());
        let v6: IpAddr = "fe80::1".parse().expect("ip");
        assert!(description_target("http://[fe80::1]:8080/x", v6).is_some());
    }

    #[test]
    fn parses_descriptions() {
        let info = parse_description(DESCRIPTION);
        assert_eq!(
            info.friendly_name.as_deref(),
            Some("Living Room & Kitchen TV")
        );
        assert_eq!(info.manufacturer.as_deref(), Some("Roku"));
        assert_eq!(info.model().as_deref(), Some("Roku Ultra 4800X"));
        assert_eq!(info.kind(), Some("MediaRenderer"));
        let empty = parse_description("<root><device></device></root>");
        assert_eq!(empty, UpnpInfo::default());
        let hostile = parse_description("<friendlyName>never closed");
        assert_eq!(hostile.friendly_name, None);
    }

    /// A router's description: serial number, firmware in a vendor
    /// namespace, and its web page.
    const ROUTER: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0" xmlns:avm="urn:avm-de">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:2</deviceType>
    <friendlyName>FRITZ!Box 7590</friendlyName>
    <manufacturer>AVM</manufacturer>
    <modelName>FRITZ!Box 7590</modelName>
    <modelNumber>avm</modelNumber>
    <modelDescription>FRITZ!Box 7590</modelDescription>
    <serialNumber>3C:A6:2F:00:00:01</serialNumber>
    <avm:softwareVersion>7.57</avm:softwareVersion>
    <presentationURL>http://192.168.178.1</presentationURL>
    <deviceList><device><serialNumber>inner</serialNumber></device></deviceList>
  </device>
</root>"#;

    #[test]
    fn parses_serials_firmware_and_web_pages() {
        let info = parse_description(ROUTER);
        assert_eq!(info.serial_number.as_deref(), Some("3C:A6:2F:00:00:01"));
        assert_eq!(info.firmware.as_deref(), Some("7.57"));
        assert_eq!(info.model_description.as_deref(), Some("FRITZ!Box 7590"));
        let router: IpAddr = "192.168.178.1".parse().expect("ip");
        assert_eq!(
            info.presentation_link(router).as_deref(),
            Some("http://192.168.178.1")
        );
        // A page on another host is shown but never opened.
        assert_eq!(
            info.presentation_link("192.168.178.2".parse().expect("ip")),
            None
        );
        let relative = UpnpInfo {
            presentation_url: Some("/index.html".into()),
            ..Default::default()
        };
        assert_eq!(
            relative.presentation_link(router).as_deref(),
            Some("http://192.168.178.1/index.html")
        );
        let tricky = UpnpInfo {
            presentation_url: Some("http://192.168.178.1@evil.example/".into()),
            ..Default::default()
        };
        assert_eq!(tricky.presentation_link(router), None);
        // Other schemes are dropped while parsing.
        let js = parse_description(
            "<root><device><presentationURL>javascript:alert(1)</presentationURL></device></root>",
        );
        assert_eq!(js.presentation_url, None);
        // Older saved descriptions without the new fields still load.
        let old: UpnpInfo = serde_json::from_str("{\"friendly_name\":\"TV\"}").expect("json");
        assert_eq!(old.serial_number, None);
    }
}
