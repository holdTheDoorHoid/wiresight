//! What answers on an open port: greetings that servers send first (SSH,
//! FTP, mail, VNC, MySQL), web servers' `Server` and `X-Powered-By` headers,
//! page title and icon, and whether the port speaks TLS, with what
//! certificate.
//!
//! Web requests are a plain `GET /` and `GET /favicon.ico`, to the same
//! address and port only; redirects are never followed. Every read has a
//! byte limit and a deadline, and everything received is cleaned to
//! printable text before it is kept.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::cert::{self, CertInfo};
use super::favicon::{self, Favicon};

/// Longest banner kept.
const MAX_BANNER: usize = 160;
/// Most bytes read from a greeting.
const GREETING_BYTES: usize = 1024;
/// Most bytes read from a web page.
const HTTP_BYTES: usize = 16 * 1024;
/// Most bytes read during a TLS handshake.
const HANDSHAKE_BYTES: usize = 64 * 1024;

/// What a web server said.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpInfo {
    pub status: u16,
    pub server: Option<String>,
    pub title: Option<String>,
    /// The `X-Powered-By` header: the software behind the page.
    pub powered_by: Option<String>,
    /// The page's icon, `/favicon.ico`.
    pub favicon: Option<Favicon>,
}

/// Facts learned from talking to an open port.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortDetail {
    /// First line the server sent, cleaned.
    pub banner: Option<String>,
    /// Software name and version, when the banner gives them.
    pub product: Option<String>,
    pub http: Option<HttpInfo>,
    /// The port answered a TLS hello: its traffic is encrypted.
    pub tls: bool,
    /// The certificate it presented.
    pub cert: Option<CertInfo>,
}

/// What to ask web and TLS ports, from the settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebOptions {
    /// Read the page title and headers (`GET /`).
    pub details: bool,
    /// Fetch `/favicon.ico` and hash it.
    pub favicon: bool,
    /// Complete a TLS handshake to read the certificate.
    pub cert: bool,
    /// Longest wait for one web request or handshake.
    pub timeout: Duration,
}

impl Default for WebOptions {
    fn default() -> Self {
        WebOptions {
            details: true,
            favicon: true,
            cert: true,
            timeout: Duration::from_secs(3),
        }
    }
}

impl PortDetail {
    pub fn is_empty(&self) -> bool {
        self.banner.is_none()
            && self.product.is_none()
            && self.http.is_none()
            && !self.tls
            && self.cert.is_none()
    }

    /// One line for a table.
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(product) = &self.product {
            parts.push(product.clone());
        }
        if let Some(http) = &self.http {
            if let Some(server) = &http.server
                && self.product.as_deref() != Some(server)
            {
                parts.push(server.clone());
            }
            if let Some(title) = &http.title {
                parts.push(format!("\"{title}\""));
            }
            if let Some(product) = http.favicon.as_ref().and_then(|f| f.product.as_ref()) {
                parts.push(product.clone());
            }
            if parts.is_empty() {
                parts.push(format!("web server (HTTP {})", http.status));
            }
        }
        if parts.is_empty()
            && let Some(banner) = &self.banner
        {
            parts.push(banner.clone());
        }
        if self.tls {
            parts.push("TLS".into());
        }
        parts.join(" · ")
    }
}

/// Printable text from untrusted bytes: the first line, control characters
/// dropped, at most `MAX_BANNER` characters.
pub fn clean(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let line = text
        .split(['\r', '\n'])
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    line.chars()
        .filter(|c| !c.is_control())
        .take(MAX_BANNER)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Read a greeting a server sends on its own. Returns the banner and, when
/// recognised, the product.
pub fn parse_greeting(bytes: &[u8]) -> Option<(String, Option<String>)> {
    if bytes.is_empty() {
        return None;
    }
    // MySQL and MariaDB: a length-prefixed packet, protocol 10, then the
    // version as a NUL-terminated string.
    if bytes.len() > 6 && bytes[3] == 0 && bytes[4] == 10 {
        let version: Vec<u8> = bytes[5..]
            .iter()
            .take_while(|&&b| b != 0)
            .take(40)
            .copied()
            .collect();
        if !version.is_empty() && version.iter().all(|b| b.is_ascii_graphic()) {
            let version = String::from_utf8_lossy(&version).into_owned();
            let product = if version.to_lowercase().contains("mariadb") {
                format!("MariaDB {}", version.split('-').next().unwrap_or(&version))
            } else {
                format!("MySQL {version}")
            };
            return Some((product.clone(), Some(product)));
        }
    }
    let banner = clean(bytes);
    if banner.is_empty() {
        return None;
    }
    let product = if let Some(rest) = banner.strip_prefix("SSH-") {
        // SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13
        let software = rest.split_once('-').map_or(rest, |(_, s)| s);
        let software = software.split_whitespace().next().unwrap_or(software);
        Some(format!("SSH: {}", software.replace('_', " ")))
    } else if let Some(version) = banner.strip_prefix("RFB ") {
        let version = version.trim();
        let pretty = match version {
            "003.003" => "3.3",
            "003.007" => "3.7",
            "003.008" => "3.8",
            other => other,
        };
        Some(format!("VNC remote control (RFB {pretty})"))
    } else if let Some(text) = banner.strip_prefix("220") {
        let text = text.trim_start_matches(['-', ' ']);
        let lower = text.to_lowercase();
        if lower.contains("ftp") {
            Some(format!(
                "FTP: {}",
                text.chars().take(60).collect::<String>()
            ))
        } else if lower.contains("smtp") || lower.contains("esmtp") || lower.contains("mail") {
            Some(format!(
                "Mail server: {}",
                text.chars().take(60).collect::<String>()
            ))
        } else {
            None
        }
    } else if banner.starts_with("+OK") {
        Some("Mail (POP3)".into())
    } else if banner.starts_with("* OK") {
        Some("Mail (IMAP)".into())
    } else {
        None
    };
    Some((banner, product))
}

/// An HTTP reply: status, headers (names in lower case) and body.
pub type HttpReply = (u16, Vec<(String, String)>, Vec<u8>);

/// Split an HTTP response into status, headers and body.
pub fn split_http(bytes: &[u8]) -> Option<HttpReply> {
    let end = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, i + 4))
        .or_else(|| {
            bytes
                .windows(2)
                .position(|w| w == b"\n\n")
                .map(|i| (i, i + 2))
        });
    let (head_end, body_start) = end.unwrap_or((bytes.len(), bytes.len()));
    let head = String::from_utf8_lossy(&bytes[..head_end]);
    let mut lines = head.lines();
    let status_line = lines.next()?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    let status: u16 = parts.next()?.parse().ok()?;
    let headers: Vec<(String, String)> = lines
        .take(100)
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((
                name.trim().to_ascii_lowercase(),
                value.trim().chars().take(400).collect(),
            ))
        })
        .collect();
    let mut body = bytes[body_start..].to_vec();
    let chunked = headers
        .iter()
        .any(|(n, v)| n == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        body = dechunk(&body);
    }
    Some((status, headers, body))
}

/// Undo chunked transfer encoding, stopping at anything malformed.
fn dechunk(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..10_000 {
        let Some(line_end) = body.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_text = String::from_utf8_lossy(&body[..line_end]);
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            break;
        };
        if size == 0 {
            break;
        }
        let start = line_end + 2;
        let end = start.saturating_add(size).min(body.len());
        out.extend_from_slice(&body[start..end]);
        if end + 2 > body.len() {
            break;
        }
        body = &body[end + 2..];
    }
    out
}

/// Decode the few XML and HTML entities that appear in names and titles.
pub fn decode_entities(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
}

/// The page title in an HTML body.
pub fn html_title(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let lower = text.to_ascii_lowercase();
    let open = lower.find("<title")?;
    let start = open + lower[open..].find('>')? + 1;
    let end = start + lower[start..].find("</title")?;
    let title: String = decode_entities(text.get(start..end)?)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect();
    (!title.is_empty()).then_some(title)
}

/// Read a web server's reply to a small GET.
pub fn parse_http(bytes: &[u8]) -> Option<HttpInfo> {
    let (status, headers, body) = split_http(bytes)?;
    Some(HttpInfo {
        status,
        server: header(&headers, "server"),
        title: html_title(&body),
        powered_by: header(&headers, "x-powered-by"),
        favicon: None,
    })
}

/// A header's value, cleaned and cut to 80 characters.
pub fn header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| {
            v.chars()
                .filter(|c| !c.is_control())
                .take(80)
                .collect::<String>()
                .trim()
                .to_owned()
        })
        .filter(|v| !v.is_empty())
}

/// A TLS record (handshake or alert) in reply to a hello.
pub fn is_tls_reply(bytes: &[u8]) -> bool {
    bytes.len() >= 5 && matches!(bytes[0], 0x15 | 0x16) && bytes[1] == 0x03 && bytes[2] <= 0x04
}

/// A minimal TLS 1.2 ClientHello. Enough for any TLS server to answer with a
/// ServerHello or an alert, which is all that is checked.
pub fn client_hello() -> Vec<u8> {
    let suites: [u16; 11] = [
        0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009C, 0x002F,
    ];
    let mut extensions = Vec::new();
    // supported_groups: x25519, secp256r1, secp384r1
    extensions.extend_from_slice(&[
        0x00, 0x0A, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1D, 0x00, 0x17, 0x00, 0x18,
    ]);
    // ec_point_formats: uncompressed
    extensions.extend_from_slice(&[0x00, 0x0B, 0x00, 0x02, 0x01, 0x00]);
    // signature_algorithms
    let sigs: [u16; 8] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ];
    extensions.extend_from_slice(&[0x00, 0x0D]);
    extensions.extend_from_slice(&((sigs.len() * 2 + 2) as u16).to_be_bytes());
    extensions.extend_from_slice(&((sigs.len() * 2) as u16).to_be_bytes());
    for s in sigs {
        extensions.extend_from_slice(&s.to_be_bytes());
    }

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    // The random value only needs to differ between hellos in principle;
    // nothing secret is negotiated here.
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    for i in 0..32u64 {
        body.push((seed.rotate_left((i * 7) as u32) ^ (i * 0x9E)) as u8);
    }
    body.push(0); // no session id
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // compression: none
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = vec![0x01];
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Read until `limit` bytes, the peer closes, or `deadline`.
fn read_until(stream: &mut TcpStream, limit: usize, deadline: Instant) -> Vec<u8> {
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

/// Ports where TLS is expected from the first byte.
fn tls_first(port: u16) -> bool {
    matches!(
        port,
        443 | 465
            | 636
            | 853
            | 990
            | 992
            | 993
            | 995
            | 2083
            | 2376
            | 4443
            | 5001
            | 5061
            | 5986
            | 6443
            | 7443
            | 8443
            | 8843
            | 8883
            | 9443
            | 10250
            | 10443
    )
}

/// TLS ports that usually carry web pages.
fn https_port(port: u16) -> bool {
    matches!(
        port,
        443 | 2083 | 4443 | 5001 | 6443 | 7443 | 8443 | 8843 | 9443 | 10443
    )
}

/// Ports where the client speaks first but is not HTTP: sending a web
/// request there is pointless or rude.
fn quiet_protocol(port: u16) -> bool {
    matches!(
        port,
        53 | 135 | 139 | 445 | 1433 | 1521 | 2049 | 3389 | 5432 | 6379 | 9100 | 11211 | 27017
    )
}

pub(crate) fn host_header(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

/// A connection with a deadline and a cap on the bytes it will read, so a
/// slow or endless peer cannot hold a probe for long.
#[derive(Debug)]
pub(crate) struct Bounded {
    stream: TcpStream,
    deadline: Instant,
    budget: usize,
}

impl Bounded {
    /// Connect to `addr`; everything must be done within `timeout`.
    pub(crate) fn connect(addr: SocketAddr, timeout: Duration, budget: usize) -> Option<Self> {
        let timeout = timeout.clamp(Duration::from_millis(200), Duration::from_secs(15));
        let stream = TcpStream::connect_timeout(&addr, timeout.min(Duration::from_secs(3))).ok()?;
        Some(Bounded {
            stream,
            deadline: Instant::now() + timeout,
            budget,
        })
    }

    fn remaining(&self) -> io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(left.max(Duration::from_millis(1)))
        }
    }
}

impl Read for Bounded {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.budget == 0 || buf.is_empty() {
            return Ok(0);
        }
        let left = self.remaining()?;
        self.stream.set_read_timeout(Some(left))?;
        let cap = buf.len().min(self.budget);
        let n = self.stream.read(&mut buf[..cap])?;
        self.budget -= n;
        Ok(n)
    }
}

impl Write for Bounded {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let left = self.remaining()?;
        self.stream.set_write_timeout(Some(left))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Send `request`, then read until `limit` bytes, the end, or an error
/// (including the connection's deadline).
fn exchange<S: Read + Write>(stream: &mut S, request: &[u8], limit: usize) -> Option<Vec<u8>> {
    stream.write_all(request).ok()?;
    let _ = stream.flush();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while out.len() < limit {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n.min(limit - out.len())]),
        }
    }
    Some(out)
}

/// An HTTP request with only printable characters in the host and path.
/// With a body it is HTTP/1.1, as IPP needs; otherwise HTTP/1.0, so the
/// reply is not chunked.
fn build_request(
    method: &str,
    host: &str,
    path: &str,
    accept: &str,
    body: Option<(&str, &[u8])>,
) -> Vec<u8> {
    let clean = |s: &str, n: usize| -> String {
        s.chars().filter(|c| c.is_ascii_graphic()).take(n).collect()
    };
    let (path, host) = (clean(path, 512), clean(host, 100));
    let path = if path.starts_with('/') {
        path
    } else {
        format!("/{path}")
    };
    let mut out = match body {
        Some((content_type, bytes)) => format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Wiresight\r\nAccept: {accept}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            clean(content_type, 64),
            bytes.len()
        )
        .into_bytes(),
        None => format!(
            "{method} {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: Wiresight\r\nAccept: {accept}\r\nConnection: close\r\n\r\n"
        )
        .into_bytes(),
    };
    if let Some((_, bytes)) = body {
        out.extend_from_slice(bytes);
    }
    out
}

/// One plain HTTP request with byte and time limits. Redirects are not
/// followed. LAN use only: the caller has already checked the address.
pub(crate) fn http_request(
    addr: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    body: Option<(&str, &[u8])>,
    limit: usize,
    timeout: Duration,
) -> Option<HttpReply> {
    let mut stream = Bounded::connect(addr, timeout, limit.saturating_add(1))?;
    let request = build_request(method, host, path, "*/*", body);
    let reply = exchange(&mut stream, &request, limit)?;
    split_http(&reply)
}

/// A plain HTTP/1.0 GET with byte and time limits. LAN use only: the caller
/// has already checked the address.
pub(crate) fn http_get(
    addr: SocketAddr,
    host: &str,
    path: &str,
    limit: usize,
    timeout: Duration,
) -> Option<HttpReply> {
    http_request(addr, host, "GET", path, None, limit, timeout)
}

/// Bytes read for an icon: the icon and room for headers.
const ICON_READ: usize = favicon::MAX_ICON + 8 * 1024;

/// The icon in a reply to `GET /favicon.ico`, if it is one.
pub fn favicon_from(reply: &[u8]) -> Option<Favicon> {
    let (status, headers, body) = split_http(reply)?;
    if status != 200 {
        return None;
    }
    // Larger than allowed, whether announced or cut off.
    if header(&headers, "content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .is_some_and(|n| n > favicon::MAX_ICON)
    {
        return None;
    }
    if reply.len() >= ICON_READ {
        return None;
    }
    let content_type = header(&headers, "content-type");
    if !favicon::looks_like_image(content_type.as_deref(), &body) {
        return None;
    }
    favicon::fingerprint(&body)
}

/// What a TLS port showed.
#[derive(Debug, Default)]
struct TlsFacts {
    cert: Option<CertInfo>,
    http: Option<HttpInfo>,
}

fn tls_connector() -> Option<native_tls::TlsConnector> {
    // Any certificate is accepted: it is only read and shown, and nothing
    // secret is ever sent over these connections.
    native_tls::TlsConnector::builder()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true)
        .use_sni(false)
        .min_protocol_version(Some(native_tls::Protocol::Tlsv10))
        .build()
        .ok()
}

fn tls_open(
    connector: &native_tls::TlsConnector,
    addr: SocketAddr,
    timeout: Duration,
    budget: usize,
) -> Option<native_tls::TlsStream<Bounded>> {
    let stream = Bounded::connect(addr, timeout, HANDSHAKE_BYTES + budget)?;
    connector.connect(&host_header(addr.ip()), stream).ok()
}

fn tls_facts(addr: SocketAddr, opts: WebOptions, web: bool) -> Option<TlsFacts> {
    let connector = tls_connector()?;
    let host = host_header(addr.ip());
    let mut tls = tls_open(&connector, addr, opts.timeout, HTTP_BYTES)?;
    let mut facts = TlsFacts::default();
    if opts.cert {
        facts.cert = tls
            .peer_certificate()
            .ok()
            .flatten()
            .and_then(|c| c.to_der().ok())
            .and_then(|der| cert::parse(&der));
    }
    if web && opts.details {
        let request = build_request("GET", &host, "/", "text/html", None);
        facts.http = exchange(&mut tls, &request, HTTP_BYTES).and_then(|r| parse_http(&r));
    }
    let _ = tls.shutdown();
    drop(tls);
    if opts.favicon
        && let Some(http) = &mut facts.http
        && let Some(mut tls) = tls_open(&connector, addr, opts.timeout, ICON_READ)
    {
        let request = build_request("GET", &host, "/favicon.ico", "image/*", None);
        http.favicon = exchange(&mut tls, &request, ICON_READ).and_then(|r| favicon_from(&r));
    }
    Some(facts)
}

/// Complete a TLS handshake (and, for web ports, read the page) on a
/// thread of its own: Windows' TLS needs more stack than probe threads
/// have.
fn tls_details(addr: SocketAddr, opts: WebOptions, web: bool) -> Option<TlsFacts> {
    std::thread::Builder::new()
        .name("wiresight-tls".into())
        .stack_size(1024 * 1024)
        .spawn(move || tls_facts(addr, opts, web))
        .ok()?
        .join()
        .ok()
        .flatten()
}

/// A TLS hello on a new connection: does the port speak TLS?
fn speaks_tls(addr: SocketAddr, connect_timeout: Duration) -> bool {
    let Some(mut stream) =
        Bounded::connect(addr, connect_timeout + Duration::from_millis(1500), 512)
    else {
        return false;
    };
    exchange(&mut stream, &client_hello(), 512).is_some_and(|reply| is_tls_reply(&reply))
}

/// Talk briefly to an open port to learn what it is. Takes a few seconds
/// at most and reads a bounded number of bytes.
pub(crate) fn grab(addr: SocketAddr, connect_timeout: Duration, opts: &WebOptions) -> PortDetail {
    let mut detail = PortDetail::default();
    let opts = *opts;
    let connect_timeout = connect_timeout.clamp(Duration::from_millis(300), Duration::from_secs(3));
    let port = addr.port();

    if tls_first(port) {
        let web = https_port(port);
        if (opts.cert || (opts.details && web))
            && let Some(facts) = tls_details(addr, opts, web)
        {
            detail.tls = true;
            detail.cert = facts.cert;
            detail.http = facts.http;
            return detail;
        }
        detail.tls = speaks_tls(addr, connect_timeout);
        return detail;
    }

    let Ok(mut stream) = TcpStream::connect_timeout(&addr, connect_timeout) else {
        return detail;
    };
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));

    // Servers that greet first do so at once.
    let greeting = read_until(
        &mut stream,
        GREETING_BYTES,
        Instant::now() + Duration::from_millis(1200),
    );
    if let Some(info) = parse_http(&greeting) {
        detail.http = Some(info);
        return detail;
    }
    if let Some((banner, product)) = parse_greeting(&greeting) {
        detail.banner = Some(banner);
        detail.product = product;
        return detail;
    }
    if quiet_protocol(port) {
        return detail;
    }

    // Silent: try a small web request on the same connection.
    if opts.details {
        let request = build_request("GET", &host_header(addr.ip()), "/", "text/html", None);
        if stream.write_all(&request).is_ok() {
            let reply = read_until(&mut stream, HTTP_BYTES, Instant::now() + opts.timeout);
            if let Some(mut info) = parse_http(&reply) {
                drop(stream);
                // "Plain HTTP sent to an HTTPS port": the page is behind TLS.
                if info.status == 400
                    && let Some(facts) = tls_details(addr, opts, true)
                {
                    detail.tls = true;
                    detail.cert = facts.cert;
                    detail.http = facts.http.or(Some(info));
                    return detail;
                }
                if opts.favicon {
                    info.favicon = plain_favicon(addr, opts.timeout);
                }
                detail.http = Some(info);
                return detail;
            }
            detail.tls = is_tls_reply(&reply);
        }
    }
    drop(stream);

    // Still nothing: maybe TLS on an unusual port.
    if !detail.tls {
        detail.tls = speaks_tls(addr, connect_timeout);
    }
    if detail.tls
        && opts.cert
        && let Some(facts) = tls_details(addr, opts, false)
    {
        detail.cert = facts.cert;
    }
    detail
}

/// `GET /favicon.ico` over plain HTTP.
fn plain_favicon(addr: SocketAddr, timeout: Duration) -> Option<Favicon> {
    let mut stream = Bounded::connect(addr, timeout, ICON_READ + 1)?;
    let request = build_request(
        "GET",
        &host_header(addr.ip()),
        "/favicon.ico",
        "image/*",
        None,
    );
    let reply = exchange(&mut stream, &request, ICON_READ)?;
    favicon_from(&reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn greetings() {
        let (banner, product) =
            parse_greeting(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n").expect("ssh");
        assert_eq!(banner, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13");
        assert_eq!(product.as_deref(), Some("SSH: OpenSSH 9.6p1"));
        let (_, product) = parse_greeting(b"SSH-2.0-dropbear_2022.83\r\n").expect("ssh");
        assert_eq!(product.as_deref(), Some("SSH: dropbear 2022.83"));
        let (_, product) = parse_greeting(b"220 (vsFTPd 3.0.5)\r\n").expect("ftp");
        assert_eq!(product.as_deref(), Some("FTP: (vsFTPd 3.0.5)"));
        let (_, product) = parse_greeting(b"220 nas FTP server ready.\r\n").expect("ftp");
        assert_eq!(product.as_deref(), Some("FTP: nas FTP server ready."));
        let (_, product) = parse_greeting(b"220 mail.example ESMTP Postfix\r\n").expect("smtp");
        assert_eq!(
            product.as_deref(),
            Some("Mail server: mail.example ESMTP Postfix")
        );
        assert_eq!(
            parse_greeting(b"+OK Dovecot ready.\r\n")
                .and_then(|g| g.1)
                .as_deref(),
            Some("Mail (POP3)")
        );
        assert_eq!(
            parse_greeting(b"* OK [CAPABILITY IMAP4rev1] ready\r\n")
                .and_then(|g| g.1)
                .as_deref(),
            Some("Mail (IMAP)")
        );
        assert_eq!(
            parse_greeting(b"RFB 003.008\n")
                .and_then(|g| g.1)
                .as_deref(),
            Some("VNC remote control (RFB 3.8)")
        );
        let mut mysql = vec![0x4a, 0, 0, 0, 10];
        mysql.extend_from_slice(b"8.0.36\0rest");
        assert_eq!(
            parse_greeting(&mysql).and_then(|g| g.1).as_deref(),
            Some("MySQL 8.0.36")
        );
        let mut maria = vec![0x4a, 0, 0, 0, 10];
        maria.extend_from_slice(b"5.5.5-10.11.6-MariaDB-0+deb12u1\0");
        assert_eq!(
            parse_greeting(&maria).and_then(|g| g.1).as_deref(),
            Some("MariaDB 5.5.5")
        );
        assert!(parse_greeting(b"").is_none());
        assert!(parse_greeting(b"\x00\x01\x02").is_none());
        // Control characters and escapes never reach the screen.
        let (banner, _) = parse_greeting(b"\x1b[31mhello\x07 world\r\nsecond").expect("text");
        assert_eq!(banner, "[31mhello world");
        let long = vec![b'a'; 5000];
        assert_eq!(parse_greeting(&long).expect("long").0.len(), MAX_BANNER);
    }

    #[test]
    fn http_replies() {
        let reply = b"HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.59\r\nContent-Type: text/html\r\n\r\n<html><head><TITLE>\n  Router &amp; Login </TITLE></head></html>";
        let info = parse_http(reply).expect("http");
        assert_eq!(info.status, 200);
        assert_eq!(info.server.as_deref(), Some("lighttpd/1.4.59"));
        assert_eq!(info.title.as_deref(), Some("Router & Login"));

        let chunked = b"HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n<title>\r\n5\r\nNAS12\r\n8\r\n</title>\r\n0\r\n\r\n";
        let info = parse_http(chunked).expect("chunked");
        assert_eq!(info.status, 401);
        assert_eq!(info.title.as_deref(), Some("NAS12"));
        assert_eq!(info.server, None);

        assert!(parse_http(b"SSH-2.0-x\r\n").is_none());
        assert!(parse_http(b"HTTP/1.1 abc\r\n\r\n").is_none());
        assert!(parse_http(b"").is_none());
        let bad_chunks = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFF\r\nabc";
        assert_eq!(parse_http(bad_chunks).expect("http").status, 200);
        let summary = PortDetail {
            http: Some(HttpInfo {
                status: 200,
                server: Some("nginx".into()),
                title: Some("Hello".into()),
                ..Default::default()
            }),
            ..Default::default()
        }
        .summary();
        assert_eq!(summary, "nginx · \"Hello\"");
    }

    #[test]
    fn tls_hello_and_reply() {
        let hello = client_hello();
        assert_eq!(&hello[..3], &[0x16, 0x03, 0x01]);
        let record_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        assert_eq!(record_len + 5, hello.len());
        assert_eq!(hello[5], 0x01);
        let hs_len = u32::from_be_bytes([0, hello[6], hello[7], hello[8]]) as usize;
        assert_eq!(hs_len + 4, record_len);
        assert!(is_tls_reply(&[0x16, 0x03, 0x03, 0x00, 0x5a, 0x02]));
        assert!(is_tls_reply(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46]));
        assert!(!is_tls_reply(b"HTTP/1.1 400 Bad Request"));
        assert!(!is_tls_reply(&[0x16, 0x03]));
    }

    #[test]
    fn grabs_from_loopback_servers() {
        // A greeting server and a web server on 127.0.0.1 only.
        let ssh = TcpListener::bind("127.0.0.1:0").expect("bind");
        let ssh_addr = ssh.local_addr().expect("addr");
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = ssh.accept() {
                let _ = s.write_all(b"SSH-2.0-TestSSH_1.0\r\n");
                std::thread::sleep(Duration::from_millis(200));
            }
        });
        let web = TcpListener::bind("127.0.0.1:0").expect("bind");
        let web_addr = web.local_addr().expect("addr");
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = web.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.0 200 OK\r\nServer: TestServer/2\r\n\r\n<title>Test page</title>",
                );
            }
        });
        let opts = WebOptions {
            favicon: false,
            ..WebOptions::default()
        };
        let detail = grab(ssh_addr, Duration::from_secs(1), &opts);
        assert_eq!(detail.product.as_deref(), Some("SSH: TestSSH 1.0"));
        let detail = grab(web_addr, Duration::from_secs(1), &opts);
        let http = detail.http.expect("http");
        assert_eq!(http.server.as_deref(), Some("TestServer/2"));
        assert_eq!(http.title.as_deref(), Some("Test page"));
    }

    /// A web server on 127.0.0.1 answering `/` and `/favicon.ico`, and
    /// recording the paths asked for.
    fn web_server(icon: Vec<u8>) -> (SocketAddr, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let paths = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = paths.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(4).flatten() {
                let mut s = stream;
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = text.split_whitespace().nth(1).unwrap_or("").to_owned();
                seen.lock().expect("lock").push(path.clone());
                if path == "/favicon.ico" {
                    let head = format!(
                        "HTTP/1.0 200 OK\r\nContent-Type: image/x-icon\r\nContent-Length: {}\r\n\r\n",
                        icon.len()
                    );
                    let _ = s.write_all(head.as_bytes());
                    let _ = s.write_all(&icon);
                } else {
                    let _ = s.write_all(
                        b"HTTP/1.0 302 Found\r\nServer: Boa/0.94\r\nX-Powered-By: PHP/7.4\x07\r\nLocation: http://203.0.113.9/\r\n\r\n<title>DiskStation</title>",
                    );
                }
            }
        });
        (addr, paths)
    }

    #[test]
    fn reads_headers_and_the_icon_without_following_redirects() {
        let icon = vec![0u8, 0, 1, 0, 1, 0, 16, 16, 0, 0];
        let (addr, paths) = web_server(icon.clone());
        let detail = grab(addr, Duration::from_secs(1), &WebOptions::default());
        let http = detail.http.expect("http");
        assert_eq!(http.status, 302);
        assert_eq!(http.server.as_deref(), Some("Boa/0.94"));
        assert_eq!(http.powered_by.as_deref(), Some("PHP/7.4"));
        assert_eq!(http.title.as_deref(), Some("DiskStation"));
        let favicon = http.favicon.expect("icon");
        assert_eq!(favicon.mmh3, favicon::shodan_hash(&icon));
        assert_eq!(favicon.bytes, icon.len() as u32);
        // Only `/` and the icon, on the same host and port; the redirect
        // elsewhere is not followed.
        let asked = paths.lock().expect("lock").clone();
        assert_eq!(asked, vec!["/", "/favicon.ico"]);
    }

    #[test]
    fn web_details_off_sends_no_web_request() {
        let (addr, paths) = web_server(Vec::new());
        let opts = WebOptions {
            details: false,
            cert: false,
            ..WebOptions::default()
        };
        let detail = grab(addr, Duration::from_millis(300), &opts);
        assert!(detail.http.is_none());
        let asked = paths.lock().expect("lock").clone();
        assert!(!asked.iter().any(|p| p == "/" || p == "/favicon.ico"));
    }

    #[test]
    fn icons_over_the_size_limit_are_refused() {
        let mut big = b"HTTP/1.0 200 OK\r\nContent-Type: image/png\r\n\r\n".to_vec();
        big.extend(std::iter::repeat_n(7u8, favicon::MAX_ICON + 1));
        assert!(favicon_from(&big).is_none());
        let announced = format!(
            "HTTP/1.0 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\n\r\nGIF89a",
            favicon::MAX_ICON + 1
        );
        assert!(favicon_from(announced.as_bytes()).is_none());
        // An error page is not an icon.
        assert!(favicon_from(b"HTTP/1.0 404 Not Found\r\n\r\n\x89PNG").is_none());
        assert!(
            favicon_from(b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n<html>").is_none()
        );
        let ok = favicon_from(b"HTTP/1.0 200 OK\r\nContent-Type: image/png\r\n\r\n\x89PNGdata")
            .expect("icon");
        assert_eq!(ok.bytes, 8);
    }

    #[test]
    fn requests_are_clean() {
        let get = build_request("GET", "1.2.3.4\r\nX: y", "/a b\r\n", "*/*", None);
        let text = String::from_utf8(get).expect("utf8");
        assert!(text.starts_with("GET /ab HTTP/1.0\r\nHost: 1.2.3.4X:y\r\n"));
        let post = build_request(
            "POST",
            "h",
            "ipp/print",
            "application/ipp",
            Some(("application/ipp", b"\x01\x01")),
        );
        let text = String::from_utf8_lossy(&post);
        assert!(text.starts_with("POST /ipp/print HTTP/1.1\r\n"));
        assert!(text.contains("Content-Length: 2\r\n"));
        assert!(post.ends_with(b"\r\n\r\n\x01\x01"));
    }

    /// `WIRESIGHT_GRAB=192.168.1.1:443 cargo test -- --ignored grab_one`
    #[test]
    #[ignore = "talks to a device on the local network; run by hand"]
    fn grab_one() {
        let Some(addr) = std::env::var("WIRESIGHT_GRAB")
            .ok()
            .and_then(|a| a.parse::<SocketAddr>().ok())
        else {
            return;
        };
        assert!(crate::discovery::is_private_scope(addr.ip()));
        let start = Instant::now();
        let detail = grab(addr, Duration::from_secs(1), &WebOptions::default());
        println!("{:?} {detail:#?}", start.elapsed());
    }

    #[test]
    fn slow_servers_are_cut_off() {
        // Trickles a byte at a time forever; the read ends at the deadline.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                for _ in 0..200 {
                    if s.write_all(b"a").is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        });
        let start = Instant::now();
        let reply = http_get(addr, "h", "/", 1 << 20, Duration::from_millis(500));
        assert!(start.elapsed() < Duration::from_secs(3));
        assert!(reply.is_none());
    }
}
