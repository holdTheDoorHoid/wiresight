//! What answers on an open port: greetings that servers send first (SSH,
//! FTP, mail, VNC, MySQL), web servers' `Server` header and page title, and
//! whether the port speaks TLS.
//!
//! Every read has a byte limit and a deadline, and everything received is
//! cleaned to printable text before it is kept.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Longest banner kept.
const MAX_BANNER: usize = 160;
/// Most bytes read from a greeting.
const GREETING_BYTES: usize = 1024;
/// Most bytes read from a web page.
const HTTP_BYTES: usize = 16 * 1024;

/// What a web server said.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpInfo {
    pub status: u16,
    pub server: Option<String>,
    pub title: Option<String>,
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
}

impl PortDetail {
    pub fn is_empty(&self) -> bool {
        self.banner.is_none() && self.product.is_none() && self.http.is_none() && !self.tls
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
    let server = headers
        .iter()
        .find(|(n, _)| n == "server")
        .map(|(_, v)| {
            v.chars()
                .filter(|c| !c.is_control())
                .take(80)
                .collect::<String>()
        })
        .filter(|v| !v.is_empty());
    Some(HttpInfo {
        status,
        server,
        title: html_title(&body),
    })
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
            | 8443
            | 8843
            | 8883
            | 9443
            | 10250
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

fn host_header(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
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
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&addr, timeout.min(Duration::from_secs(2))).ok()?;
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let path: String = path
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(512)
        .collect();
    let host: String = host
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(100)
        .collect();
    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: Wiresight\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).ok()?;
    let reply = read_until(&mut stream, limit, deadline);
    split_http(&reply)
}

/// Talk briefly to an open port to learn what it is. Takes at most a few
/// seconds and reads at most a few kilobytes.
pub(crate) fn grab(addr: SocketAddr, connect_timeout: Duration) -> PortDetail {
    let mut detail = PortDetail::default();
    let connect_timeout = connect_timeout.clamp(Duration::from_millis(300), Duration::from_secs(3));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, connect_timeout) else {
        return detail;
    };
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let port = addr.port();

    if tls_first(port) {
        if stream.write_all(&client_hello()).is_ok() {
            let reply = read_until(
                &mut stream,
                512,
                Instant::now() + Duration::from_millis(1500),
            );
            detail.tls = is_tls_reply(&reply);
        }
        return detail;
    }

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
    let request = format!(
        "GET / HTTP/1.0\r\nHost: {}\r\nUser-Agent: Wiresight\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
        host_header(addr.ip())
    );
    if stream.write_all(request.as_bytes()).is_ok() {
        let reply = read_until(
            &mut stream,
            HTTP_BYTES,
            Instant::now() + Duration::from_secs(2),
        );
        if let Some(info) = parse_http(&reply) {
            detail.http = Some(info);
            return detail;
        }
        if is_tls_reply(&reply) {
            detail.tls = true;
            return detail;
        }
    }
    drop(stream);

    // Still nothing: maybe TLS on an unusual port.
    if let Ok(mut stream) = TcpStream::connect_timeout(&addr, connect_timeout) {
        let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
        if stream.write_all(&client_hello()).is_ok() {
            let reply = read_until(
                &mut stream,
                512,
                Instant::now() + Duration::from_millis(1500),
            );
            detail.tls = is_tls_reply(&reply);
        }
    }
    detail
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
        let detail = grab(ssh_addr, Duration::from_secs(1));
        assert_eq!(detail.product.as_deref(), Some("SSH: TestSSH 1.0"));
        let detail = grab(web_addr, Duration::from_secs(1));
        let http = detail.http.expect("http");
        assert_eq!(http.server.as_deref(), Some("TestServer/2"));
        assert_eq!(http.title.as_deref(), Some("Test page"));
    }
}
