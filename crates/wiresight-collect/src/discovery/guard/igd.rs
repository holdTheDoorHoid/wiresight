//! Ports the router opened to the internet, read from its UPnP Internet
//! Gateway Device (IGD) service.
//!
//! Only read-only actions are called (`GetGenericPortMappingEntry`,
//! `GetExternalIPAddress`, `GetStatusInfo`), and only on the router's own
//! private address. Mappings are never added or removed. Every reply has a
//! byte limit and a deadline, and every field is cleaned before it is kept.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::super::banner::{decode_entities, http_get, split_http};
use super::super::net::{IpNet, check_target};
use super::super::ssdp::{self, SSDP_PORT, SSDP_V4};

/// Most mappings read from one router.
pub const MAX_MAPPINGS: u32 = 256;
/// Most bytes of a device description read.
const MAX_DESCRIPTION: usize = 64 * 1024;
/// Most bytes of one SOAP reply read.
pub const MAX_SOAP: usize = 16 * 1024;
/// Time allowed for one SOAP call.
const CALL_TIMEOUT: Duration = Duration::from_secs(3);
/// Time allowed for the whole check of one router.
const CHECK_TIMEOUT: Duration = Duration::from_secs(60);
/// Services inside a description looked at, at most.
const MAX_SERVICES: usize = 64;

/// One port the router forwards from the internet to a device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortMapping {
    /// The port on the router's internet side.
    pub external_port: u16,
    /// "TCP" or "UDP".
    pub protocol: String,
    /// The device it forwards to, as the router gives it.
    pub internal_client: String,
    /// The same, when it is an address.
    pub internal_ip: Option<IpAddr>,
    pub internal_port: u16,
    /// What the program that asked for it called it.
    pub description: String,
    pub enabled: bool,
    /// Seconds left; zero means until removed.
    pub lease_secs: u32,
    /// Only this internet address may use it; empty means anyone.
    pub remote_host: String,
}

impl PortMapping {
    /// Identity used to notice new mappings.
    pub fn key(&self) -> String {
        format!(
            "{}:{}>{}:{}",
            self.protocol, self.external_port, self.internal_client, self.internal_port
        )
    }

    /// Why this mapping is dangerous, when it is.
    pub fn risk(&self) -> Option<&'static str> {
        risky_port(self.internal_port).or_else(|| risky_port(self.external_port))
    }
}

/// Ports that should never be reachable from the internet, and why.
pub fn risky_port(port: u16) -> Option<&'static str> {
    Some(match port {
        3389 => "Remote Desktop: attackers try passwords on it all day",
        445 | 139 => "Windows file sharing (SMB): a favourite target of worms and ransomware",
        23 | 2323 => "Telnet: unencrypted remote login, a favourite of botnets",
        5900..=5903 => "VNC remote control: often weakly protected",
        21 => "FTP: sends passwords unencrypted",
        3306 => "MySQL database",
        5432 => "PostgreSQL database",
        1433 => "Microsoft SQL Server database",
        27017 => "MongoDB database",
        6379 => "Redis database: often has no password at all",
        9200 | 9300 => "Elasticsearch: often has no password at all",
        11211 => "Memcached: no password, used to amplify attacks",
        554 | 8554 => "a camera's video stream (RTSP)",
        37777 | 34567 => "a security camera recorder (DVR/NVR) service",
        1883 => "MQTT smart-home messages, unencrypted",
        161 => "SNMP device management",
        _ => return None,
    })
}

/// Whether UPnP was found on the router.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpnpState {
    /// Not checked yet.
    #[default]
    Unknown,
    /// The router did not answer a UPnP search: UPnP is off, or hidden.
    Off,
    /// The router announced itself but offers no port-forwarding service.
    NoService,
    /// The router lets devices open ports by themselves.
    On,
}

/// What one router check found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RouterReport {
    /// Unix seconds.
    pub at: u64,
    pub gateway: Option<IpAddr>,
    pub state: UpnpState,
    /// The router's own name for itself.
    pub model: Option<String>,
    /// "WANIPConnection:2" and the like.
    pub service: Option<String>,
    /// The internet address the router reports.
    pub external_ip: Option<String>,
    /// "Connected" and the like.
    pub status: Option<String>,
    pub uptime_secs: Option<u64>,
    pub mappings: Vec<PortMapping>,
    /// False when the list could not be read to the end.
    pub complete: bool,
    pub error: Option<String>,
}

impl RouterReport {
    pub fn risky(&self) -> impl Iterator<Item = (&PortMapping, &'static str)> {
        self.mappings
            .iter()
            .filter_map(|m| m.risk().map(|why| (m, why)))
    }
}

/// Clean untrusted text: entities decoded, control characters dropped, at
/// most `max` characters.
pub fn clean_text(text: &str, max: usize) -> String {
    decode_entities(text)
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// The text of the first element called `name`, with or without a
/// namespace prefix (`<NewExternalPort>` or `<m:NewExternalPort>`).
pub fn element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let mut from = 0;
    // Bounded: each pass moves past one '<'.
    for _ in 0..10_000 {
        let open = from + xml.get(from..)?.find('<')?;
        let rest = &xml[open + 1..];
        let end = rest.find(['>', ' ', '/', '\t', '\r', '\n'])?;
        let tag = &rest[..end];
        let local = tag.rsplit(':').next().unwrap_or(tag);
        from = open + 1;
        if local != name || tag.starts_with('/') {
            continue;
        }
        let gt = open + 1 + rest.find('>')?;
        if xml[..gt].ends_with('/') {
            return Some("");
        }
        let body = &xml[gt + 1..];
        let close = format!("</{tag}>");
        let stop = body.find(&close)?;
        return Some(&body[..stop]);
    }
    None
}

/// A WAN connection service in a description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanService {
    pub service_type: String,
    pub control_url: String,
}

/// The service type, kept only when it is plain (it goes in a header).
fn plain_service_type(text: &str) -> Option<String> {
    let text = text.trim();
    (text.len() <= 100
        && !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '-' | '_')))
    .then(|| text.to_owned())
}

/// The port-forwarding services (WANIPConnection or WANPPPConnection) in a
/// router's description, best first.
pub fn wan_services(xml: &str) -> Vec<WanService> {
    let mut out = Vec::new();
    let mut rest = xml;
    for _ in 0..MAX_SERVICES {
        let Some(start) = rest.find("<service>") else {
            break;
        };
        let after = &rest[start + 9..];
        let Some(end) = after.find("</service>") else {
            break;
        };
        let block = &after[..end];
        rest = &after[end..];
        let Some(kind) = element(block, "serviceType").and_then(plain_service_type) else {
            continue;
        };
        if !(kind.contains(":WANIPConnection:") || kind.contains(":WANPPPConnection:")) {
            continue;
        }
        let Some(control) = element(block, "controlURL") else {
            continue;
        };
        let control = clean_text(control, 256);
        if control.is_empty() {
            continue;
        }
        out.push(WanService {
            service_type: kind,
            control_url: control,
        });
    }
    // IP connections are the usual ones; version 2 before version 1.
    out.sort_by_key(|s| {
        (
            !s.service_type.contains("WANIPConnection"),
            std::cmp::Reverse(s.service_type.clone()),
        )
    });
    out
}

/// Where to send SOAP calls: `control` resolved against the description's
/// `location`, only on `router` itself over plain HTTP. Returns the socket
/// address, Host header and path.
pub fn control_target(
    location: &str,
    url_base: Option<&str>,
    control: &str,
    router: IpAddr,
) -> Option<(SocketAddr, String, String)> {
    if control.starts_with("http://") {
        return ssdp::description_target(control, router);
    }
    if control.contains("://") {
        return None;
    }
    let base = url_base
        .filter(|b| b.starts_with("http://"))
        .unwrap_or(location);
    let (addr, host, base_path) = ssdp::description_target(base, router)?;
    let path = if control.starts_with('/') {
        control.to_owned()
    } else {
        let dir = match base_path.rfind('/') {
            Some(i) => &base_path[..=i],
            None => "/",
        };
        format!("{dir}{control}")
    };
    Some((addr, host, path))
}

/// The HTTP request for one SOAP action.
pub fn soap_request(
    host: &str,
    path: &str,
    service: &str,
    action: &str,
    args: &[(&str, String)],
) -> String {
    let host: String = host
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(100)
        .collect();
    let path: String = path
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(512)
        .collect();
    let mut inner = String::new();
    for (name, value) in args {
        inner.push_str(&format!("<{name}>{value}</{name}>"));
    }
    let body = format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
         <u:{action} xmlns:u=\"{service}\">{inner}</u:{action}></s:Body></s:Envelope>\r\n"
    );
    format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\n\
         SOAPAction: \"{service}#{action}\"\r\nContent-Length: {}\r\nConnection: close\r\n\
         User-Agent: Windows/10 UPnP/1.1 Wiresight\r\n\r\n{body}",
        body.len()
    )
}

/// Why a SOAP call gave nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SoapError {
    /// The router answered with a UPnP error code (713: no entry at that
    /// index, the end of the list).
    Fault(u32),
    /// No usable answer.
    Bad,
}

/// Read a SOAP reply body: the fields of `<{action}Response>`, by name.
pub fn parse_soap(
    status: u16,
    body: &[u8],
    action: &str,
) -> Result<BTreeMap<String, String>, SoapError> {
    let body = body.get(..body.len().min(MAX_SOAP)).unwrap_or_default();
    let text = String::from_utf8_lossy(body);
    if let Some(code) = element(&text, "errorCode") {
        return Err(SoapError::Fault(code.trim().parse().unwrap_or(0)));
    }
    if status != 200 {
        return Err(SoapError::Bad);
    }
    let response = element(&text, &format!("{action}Response")).ok_or(SoapError::Bad)?;
    let mut out = BTreeMap::new();
    let mut rest = response;
    for _ in 0..32 {
        let Some(open) = rest.find('<') else { break };
        let tail = &rest[open + 1..];
        let Some(end) = tail.find(['>', ' ', '/']) else {
            break;
        };
        let tag = &tail[..end];
        if tag.starts_with('/') || tag.is_empty() {
            rest = tail;
            continue;
        }
        let local = tag.rsplit(':').next().unwrap_or(tag);
        if local.len() > 40 || !local.chars().all(|c| c.is_ascii_alphanumeric()) {
            rest = tail;
            continue;
        }
        let value = element(rest, local).unwrap_or("");
        out.insert(local.to_owned(), clean_text(value, 120));
        let close = format!("</{tag}>");
        rest = match tail.find(&close) {
            Some(i) => &tail[i + close.len()..],
            None => tail,
        };
    }
    Ok(out)
}

/// A mapping from the fields of a `GetGenericPortMappingEntry` reply.
pub fn mapping_from(fields: &BTreeMap<String, String>) -> Option<PortMapping> {
    let get = |name: &str| fields.get(name).map(String::as_str).unwrap_or("");
    let external_port: u16 = get("NewExternalPort").trim().parse().ok()?;
    let protocol = get("NewProtocol").trim().to_ascii_uppercase();
    let protocol = match protocol.as_str() {
        "TCP" | "UDP" => protocol,
        _ => "?".to_owned(),
    };
    let internal_client: String = get("NewInternalClient").chars().take(64).collect();
    let enabled = matches!(
        get("NewEnabled").trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    );
    Some(PortMapping {
        external_port,
        protocol,
        internal_ip: internal_client.trim().parse().ok(),
        internal_client,
        internal_port: get("NewInternalPort").trim().parse().unwrap_or(0),
        description: get("NewPortMappingDescription").chars().take(80).collect(),
        enabled,
        lease_secs: get("NewLeaseDuration").trim().parse().unwrap_or(0),
        remote_host: get("NewRemoteHost").chars().take(64).collect(),
    })
}

/// Read until `limit` bytes, the peer closes, or `deadline`.
fn read_limited(stream: &mut TcpStream, limit: usize, deadline: Instant) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 2048];
    while out.len() < limit {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let _ = stream.set_read_timeout(Some((deadline - now).max(Duration::from_millis(1))));
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n.min(limit - out.len())]),
        }
    }
    out
}

/// Call one read-only action. The caller has checked the address.
fn call(
    addr: SocketAddr,
    host: &str,
    path: &str,
    service: &str,
    action: &str,
    args: &[(&str, String)],
) -> Result<BTreeMap<String, String>, SoapError> {
    let deadline = Instant::now() + CALL_TIMEOUT;
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(|_| SoapError::Bad)?;
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    stream
        .write_all(soap_request(host, path, service, action, args).as_bytes())
        .map_err(|_| SoapError::Bad)?;
    let reply = read_limited(&mut stream, MAX_SOAP, deadline);
    let (status, _, body) = split_http(&reply).ok_or(SoapError::Bad)?;
    parse_soap(status, &body, action)
}

/// The search for routers, sent to `target`.
fn search(st: &str) -> String {
    format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {st}\r\nUSER-AGENT: Windows/10 UPnP/1.1 Wiresight/{}\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    )
}

/// Ask the router at `gateway` (through this PC's address `local`) where its
/// UPnP descriptions are. Only answers from the router itself count.
fn find_descriptions(gateway: Ipv4Addr, local: Ipv4Addr, cancel: &AtomicBool) -> Vec<String> {
    let Ok(socket) = UdpSocket::bind((local, 0)) else {
        return Vec::new();
    };
    let _ = wiresight_win::set_multicast_interface_v4(&socket, local);
    let _ = socket.set_multicast_ttl_v4(2);
    let _ = socket.set_read_timeout(Some(Duration::from_millis(100)));
    let kinds = [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
    ];
    for round in 0..2 {
        for st in kinds {
            let request = search(st);
            let _ = socket.send_to(request.as_bytes(), (SSDP_V4, SSDP_PORT));
            let _ = socket.send_to(request.as_bytes(), (gateway, SSDP_PORT));
        }
        if round == 0 {
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    let deadline = Instant::now() + Duration::from_millis(2500);
    let mut buf = vec![0u8; 4096];
    let mut out: Vec<String> = Vec::new();
    let mut packets = 0;
    while Instant::now() < deadline && !cancel.load(Ordering::Relaxed) && packets < 200 {
        let Ok((n, from)) = socket.recv_from(&mut buf) else {
            continue;
        };
        packets += 1;
        if from.ip() != IpAddr::V4(gateway) {
            continue;
        }
        if let Some(location) = ssdp::parse_reply(&buf[..n]).and_then(|r| r.location)
            && !out.contains(&location)
            && out.len() < 8
        {
            out.push(location);
        }
    }
    // Root descriptions first.
    out.sort_by_key(|l| !l.to_ascii_lowercase().contains("desc"));
    out
}

/// Check the router at `gateway`: is UPnP on, and which ports has it
/// opened to the internet. `local` is this PC's address on that network.
pub fn check_router(
    gateway: Ipv4Addr,
    local: Ipv4Addr,
    attached: &[IpNet],
    now: u64,
    cancel: &AtomicBool,
) -> RouterReport {
    let router = IpAddr::V4(gateway);
    let mut report = RouterReport {
        at: now,
        gateway: Some(router),
        ..Default::default()
    };
    if let Err(e) = check_target(router, attached) {
        report.error = Some(e.to_string());
        return report;
    }
    let started = Instant::now();
    let locations = find_descriptions(gateway, local, cancel);
    if locations.is_empty() {
        report.state = UpnpState::Off;
        return report;
    }
    report.state = UpnpState::NoService;
    let mut target = None;
    for location in locations.iter().take(4) {
        let Some((addr, host, path)) = ssdp::description_target(location, router) else {
            continue;
        };
        let Some((200, _, body)) = http_get(addr, &host, &path, MAX_DESCRIPTION, CALL_TIMEOUT)
        else {
            continue;
        };
        let xml = String::from_utf8_lossy(&body);
        let info = ssdp::parse_description(&xml);
        if report.model.is_none() {
            report.model = info.model().or(info.friendly_name);
        }
        let base = element(&xml, "URLBase").map(|b| clean_text(b, 200));
        for service in wan_services(&xml) {
            if let Some(t) = control_target(location, base.as_deref(), &service.control_url, router)
            {
                target = Some((t, service.service_type));
                break;
            }
        }
        if target.is_some() {
            break;
        }
    }
    let Some(((addr, host, path), service)) = target else {
        return report;
    };
    report.state = UpnpState::On;
    report.service = Some(service.rsplit(':').nth(1).map_or(service.clone(), |kind| {
        format!("{kind}:{}", service.rsplit(':').next().unwrap_or(""))
    }));
    if let Ok(fields) = call(addr, &host, &path, &service, "GetExternalIPAddress", &[]) {
        report.external_ip = fields
            .get("NewExternalIPAddress")
            .filter(|ip| ip.parse::<IpAddr>().is_ok())
            .cloned();
    }
    if let Ok(fields) = call(addr, &host, &path, &service, "GetStatusInfo", &[]) {
        report.status = fields
            .get("NewConnectionStatus")
            .map(|s| s.chars().take(40).collect());
        report.uptime_secs = fields.get("NewUptime").and_then(|u| u.parse().ok());
    }
    for index in 0..MAX_MAPPINGS {
        if cancel.load(Ordering::Relaxed) || started.elapsed() > CHECK_TIMEOUT {
            report.error = Some("The router was too slow; the list may be incomplete.".into());
            break;
        }
        match call(
            addr,
            &host,
            &path,
            &service,
            "GetGenericPortMappingEntry",
            &[("NewPortMappingIndex", index.to_string())],
        ) {
            Ok(fields) => {
                if let Some(mapping) = mapping_from(&fields) {
                    report.mappings.push(mapping);
                }
            }
            // 713 (or 714, or any fault): past the end of the list.
            Err(SoapError::Fault(_)) => {
                report.complete = true;
                break;
            }
            Err(SoapError::Bad) => {
                if index > 0 {
                    report.error =
                        Some("The router stopped answering; the list may be incomplete.".into());
                } else {
                    // Some routers answer an empty list with nothing at all.
                    report.complete = true;
                }
                break;
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    const DESCRIPTION: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <URLBase>http://192.168.1.1:5000/</URLBase>
 <device>
  <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
  <friendlyName>Home Router</friendlyName>
  <serviceList><service>
   <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
   <controlURL>/ctl/L3F</controlURL>
  </service></serviceList>
  <deviceList><device>
   <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
   <deviceList><device>
    <serviceList>
     <service>
      <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
      <controlURL>/ctl/PPP</controlURL>
     </service>
     <service>
      <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
      <controlURL>ctl/IPConn</controlURL>
     </service>
    </serviceList>
   </device></deviceList>
  </device></deviceList>
 </device>
</root>"#;

    const ENTRY: &str = r#"HTTP/1.1 200 OK
Content-Type: text/xml; charset="utf-8"
Connection: close

<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
<u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
<NewRemoteHost></NewRemoteHost>
<NewExternalPort>3389</NewExternalPort>
<NewProtocol>TCP</NewProtocol>
<NewInternalPort>3389</NewInternalPort>
<NewInternalClient>192.168.1.23</NewInternalClient>
<NewEnabled>1</NewEnabled>
<NewPortMappingDescription>Remote &amp; desktop&#x1b;[31m</NewPortMappingDescription>
<NewLeaseDuration>0</NewLeaseDuration>
</u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>"#;

    const FAULT: &str = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/xml\r\n\r\n\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault>\
<faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail>\
<UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>713</errorCode>\
<errorDescription>SpecifiedArrayIndexInvalid</errorDescription></UPnPError></detail>\
</s:Fault></s:Body></s:Envelope>";

    fn router() -> IpAddr {
        "192.168.1.1".parse().expect("ip")
    }

    fn crlf(text: &str) -> String {
        text.replace("\r\n", "\n").replace('\n', "\r\n")
    }

    fn reply(text: &str) -> Result<BTreeMap<String, String>, SoapError> {
        let text = crlf(text);
        let (status, _, body) = split_http(text.as_bytes()).expect("http");
        parse_soap(status, &body, "GetGenericPortMappingEntry")
    }

    #[test]
    fn finds_the_port_forwarding_service() {
        let services = wan_services(DESCRIPTION);
        assert_eq!(services.len(), 2);
        assert_eq!(
            services[0].service_type,
            "urn:schemas-upnp-org:service:WANIPConnection:1"
        );
        assert_eq!(services[0].control_url, "ctl/IPConn");
        let base = element(DESCRIPTION, "URLBase");
        let (addr, host, path) = control_target(
            "http://192.168.1.1:5000/rootDesc.xml",
            base,
            &services[0].control_url,
            router(),
        )
        .expect("target");
        assert_eq!(addr, "192.168.1.1:5000".parse().expect("addr"));
        assert_eq!(host, "192.168.1.1:5000");
        assert_eq!(path, "/ctl/IPConn");
        // A control address on another host, or not HTTP: refused.
        assert!(
            control_target(
                "http://192.168.1.1:5000/d.xml",
                None,
                "http://192.168.1.99/ctl",
                router()
            )
            .is_none()
        );
        assert!(
            control_target(
                "http://192.168.1.1:5000/d.xml",
                None,
                "https://192.168.1.1/ctl",
                router()
            )
            .is_none()
        );
        assert!(
            control_target(
                "http://192.168.1.1:5000/d.xml",
                Some("http://8.8.8.8/"),
                "/ctl",
                router()
            )
            .is_none()
        );
        // A service type that could break the request header is dropped.
        let evil = "<service><serviceType>urn:x:service:WANIPConnection:1\r\nX: y</serviceType>\
                    <controlURL>/c</controlURL></service>";
        assert!(wan_services(evil).is_empty());
    }

    #[test]
    fn reads_mapping_entries_and_faults() {
        let fields = reply(ENTRY).expect("fields");
        let mapping = mapping_from(&fields).expect("mapping");
        assert_eq!(mapping.external_port, 3389);
        assert_eq!(mapping.protocol, "TCP");
        assert_eq!(
            mapping.internal_ip,
            Some("192.168.1.23".parse().expect("ip"))
        );
        assert!(mapping.enabled);
        assert_eq!(mapping.lease_secs, 0);
        assert!(mapping.description.starts_with("Remote & desktop"));
        assert!(!mapping.description.contains('\u{1b}'));
        assert!(mapping.risk().is_some());
        assert_eq!(reply(FAULT), Err(SoapError::Fault(713)));
    }

    #[test]
    fn malformed_and_huge_replies_give_nothing() {
        assert_eq!(parse_soap(200, b"", "GetStatusInfo"), Err(SoapError::Bad));
        assert_eq!(
            parse_soap(200, b"<not xml at all", "GetStatusInfo"),
            Err(SoapError::Bad)
        );
        assert_eq!(
            parse_soap(
                200,
                b"<u:GetStatusInfoResponse><NewConnectionStatus>Connected",
                "GetStatusInfo"
            ),
            Err(SoapError::Bad)
        );
        // An unterminated mapping has no port: no mapping.
        let fields = parse_soap(
            200,
            b"<GetGenericPortMappingEntryResponse><NewExternalPort>99999</NewExternalPort></GetGenericPortMappingEntryResponse>",
            "GetGenericPortMappingEntry",
        )
        .expect("fields");
        assert!(mapping_from(&fields).is_none());
        // A huge reply is cut to the limit before it is read, so the
        // closing tag past the limit is never found.
        let mut huge = b"<GetStatusInfoResponse><NewConnectionStatus>".to_vec();
        huge.extend(std::iter::repeat_n(b'A', 4 * 1024 * 1024));
        huge.extend_from_slice(b"</NewConnectionStatus></GetStatusInfoResponse>");
        let started = Instant::now();
        assert_eq!(parse_soap(200, &huge, "GetStatusInfo"), Err(SoapError::Bad));
        assert!(started.elapsed() < Duration::from_secs(2));
        // Many nested tags are walked with a bound.
        let deep = "<a>".repeat(50_000);
        assert!(element(&deep, "NewExternalPort").is_none());
        assert!(wan_services(&"<service>".repeat(10_000)).is_empty());
        // A good status reply.
        let ok = parse_soap(
            200,
            b"<s:Body><u:GetStatusInfoResponse xmlns:u=\"x\"><NewConnectionStatus>Connected</NewConnectionStatus><NewUptime>3600</NewUptime></u:GetStatusInfoResponse></s:Body>",
            "GetStatusInfo",
        )
        .expect("ok");
        assert_eq!(
            ok.get("NewConnectionStatus").map(String::as_str),
            Some("Connected")
        );
        assert_eq!(ok.get("NewUptime").map(String::as_str), Some("3600"));
    }

    #[test]
    fn builds_read_only_requests() {
        let request = soap_request(
            "192.168.1.1:5000",
            "/ctl/IPConn",
            "urn:schemas-upnp-org:service:WANIPConnection:1",
            "GetGenericPortMappingEntry",
            &[("NewPortMappingIndex", "3".into())],
        );
        assert!(request.starts_with("POST /ctl/IPConn HTTP/1.1\r\n"));
        assert!(request.contains(
            "SOAPAction: \"urn:schemas-upnp-org:service:WANIPConnection:1#GetGenericPortMappingEntry\""
        ));
        assert!(request.contains("<NewPortMappingIndex>3</NewPortMappingIndex>"));
        let (head, body) = request.split_once("\r\n\r\n").expect("split");
        assert!(head.contains(&format!("Content-Length: {}", body.len())));
        // A hostile path cannot add header lines.
        let evil = soap_request("h", "/a\r\nX-Evil: 1", "s", "GetStatusInfo", &[]);
        assert!(!evil.contains("\r\nX-Evil"));
    }

    #[test]
    fn talks_to_a_fake_router_on_loopback() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        std::thread::spawn(move || {
            for (i, stream) in listener.incoming().take(2).enumerate() {
                let Ok(mut s) = stream else { continue };
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let text = if i == 0 {
                    crlf(ENTRY)
                } else {
                    FAULT.to_owned()
                };
                let _ = s.write_all(text.as_bytes());
            }
        });
        let service = "urn:schemas-upnp-org:service:WANIPConnection:1";
        let args = [("NewPortMappingIndex", "0".to_owned())];
        let first = call(
            addr,
            "127.0.0.1",
            "/ctl",
            service,
            "GetGenericPortMappingEntry",
            &args,
        )
        .expect("entry");
        assert_eq!(mapping_from(&first).map(|m| m.external_port), Some(3389));
        let second = call(
            addr,
            "127.0.0.1",
            "/ctl",
            service,
            "GetGenericPortMappingEntry",
            &args,
        );
        assert_eq!(second, Err(SoapError::Fault(713)));
    }
}
