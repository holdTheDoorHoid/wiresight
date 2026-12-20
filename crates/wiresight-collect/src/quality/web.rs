//! Web response time: fetch a page and time each step, as browsers'
//! developer tools and Telegraf's `http_response` plugin do. The steps are
//! looking up the name, opening the connection, setting up encryption
//! (for `https://`), waiting for the first byte of the answer, and reading
//! the rest.
//!
//! The request is made by hand over a plain socket (with the system's TLS
//! for `https://`) so every step can be timed on its own. One `GET` per
//! address with `Connection: close`; redirects are not followed, so the
//! time is that of the address given. At most `max_bytes` of the answer
//! are read.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::history::WebResult;

/// Largest answer header read.
const MAX_HEAD: usize = 64 * 1024;

/// The parts of a web address a request needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// Path and query, starting with `/`.
    pub path: String,
}

/// Split an `http://` or `https://` address. `None` for anything else.
pub fn parse_url(url: &str) -> Option<Url> {
    let url = url.trim();
    let lower = url.to_ascii_lowercase();
    let (https, rest) = if lower.starts_with("https://") {
        (true, &url[8..])
    } else if lower.starts_with("http://") {
        (false, &url[7..])
    } else {
        return None;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let mut path = rest[end..].split('#').next().unwrap_or("").to_owned();
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    if authority.contains('@') || authority.is_empty() || authority.len() > 260 {
        return None;
    }
    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let close = v6.find(']')?;
        let host = &v6[..close];
        let port = match v6[close + 1..].strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if v6.len() == close + 1 => default_port,
            None => return None,
        };
        (host.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_owned(), p.parse().ok()?),
            None => (authority.to_owned(), default_port),
        }
    };
    let valid = !host.is_empty()
        && !path.chars().any(|c| c.is_whitespace() || c.is_control())
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'));
    valid.then(|| Url {
        https,
        host: host.to_ascii_lowercase(),
        port,
        path,
    })
}

fn millis(d: Duration) -> f32 {
    ((d.as_secs_f64() * 1000.0 * 100.0).round() / 100.0) as f32
}

/// Time left before `deadline`, or an error once it has passed.
fn left(deadline: Instant) -> std::io::Result<Duration> {
    let d = deadline.saturating_duration_since(Instant::now());
    if d < Duration::from_millis(5) {
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out",
        ))
    } else {
        Ok(d)
    }
}

/// Status code and body length from a complete answer header.
fn parse_head(head: &[u8]) -> Option<(u16, Option<u64>, bool)> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let status: u16 = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    let mut length = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            length = value.parse().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = value.to_ascii_lowercase().contains("chunked");
        }
    }
    // Answers that never have a body.
    if (100..200).contains(&status) || status == 204 || status == 304 {
        length = Some(0);
    }
    Some((status, length, chunked))
}

/// Send the request and read the answer, filling in `wait_ms`, `status`
/// and `bytes`.
fn exchange<S: Read + Write>(
    stream: &mut S,
    url: &Url,
    deadline: Instant,
    max_bytes: u64,
    cancel: &AtomicBool,
    result: &mut WebResult,
) -> std::io::Result<()> {
    let host = if url.host.contains(':') {
        format!("[{}]", url.host)
    } else {
        url.host.clone()
    };
    let host = if url.port == if url.https { 443 } else { 80 } {
        host
    } else {
        format!("{host}:{}", url.port)
    };
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Wiresight\r\nAccept: */*\r\n\
         Accept-Encoding: identity\r\nConnection: close\r\n\r\n",
        url.path
    );
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    let sent = Instant::now();
    let mut buf = vec![0u8; 16 * 1024];
    let mut head: Vec<u8> = Vec::new();
    // Body length and whether it is chunked, once the header is in.
    let mut framing: Option<(Option<u64>, bool)> = None;
    let mut body: u64 = 0;
    let mut tail: Vec<u8> = Vec::new();
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("stopped"));
        }
        left(deadline)?;
        let n = match stream.read(&mut buf) {
            Ok(n) => n,
            // Servers often close without a proper TLS goodbye once the
            // answer is complete.
            Err(_) if framing.is_some() => break,
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        if result.wait_ms.is_none() {
            result.wait_ms = Some(millis(sent.elapsed()));
        }
        result.bytes += n as u64;
        let mut chunk = &buf[..n];
        if framing.is_none() {
            head.extend_from_slice(chunk);
            let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") else {
                if head.len() > MAX_HEAD {
                    return Err(std::io::Error::other("answer header too long"));
                }
                continue;
            };
            let (status, length, chunked) = parse_head(&head[..end])
                .ok_or_else(|| std::io::Error::other("not an HTTP answer"))?;
            result.status = Some(status);
            framing = Some((length, chunked));
            let extra = head.len() - (end + 4);
            chunk = &buf[n - extra.min(n)..n];
        }
        body += chunk.len() as u64;
        tail.extend_from_slice(chunk);
        if tail.len() > 16 {
            tail.drain(..tail.len() - 16);
        }
        match framing {
            Some((Some(length), _)) if body >= length => break,
            Some((None, true)) if tail.ends_with(b"0\r\n\r\n") => break,
            _ => {}
        }
        if result.bytes >= max_bytes {
            break;
        }
    }
    if result.status.is_none() {
        return Err(std::io::Error::other("the server closed without answering"));
    }
    Ok(())
}

/// Plain words for what went wrong.
fn describe(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "timed out".into(),
        std::io::ErrorKind::ConnectionRefused => "connection refused".into(),
        std::io::ErrorKind::ConnectionReset => "connection reset".into(),
        _ => e.to_string(),
    }
}

/// Fetch `url` and time each step. Never takes much longer than `timeout`
/// in all. Errors are recorded in the result.
pub fn check(
    name: &str,
    url: &str,
    timeout: Duration,
    max_bytes: u64,
    cancel: &AtomicBool,
) -> WebResult {
    let mut result = WebResult {
        name: name.to_owned(),
        url: url.trim().to_owned(),
        ..Default::default()
    };
    let Some(parsed) = parse_url(url) else {
        result.error = Some("not an http:// or https:// address".into());
        return result;
    };
    let start = Instant::now();
    let deadline = start + timeout;
    let outcome = run(&parsed, deadline, max_bytes, cancel, &mut result);
    result.total_ms = Some(millis(start.elapsed()));
    if let Err(e) = outcome {
        result.error = Some(describe(&e));
    }
    result
}

fn run(
    url: &Url,
    deadline: Instant,
    max_bytes: u64,
    cancel: &AtomicBool,
    result: &mut WebResult,
) -> std::io::Result<()> {
    let t = Instant::now();
    let addrs: Vec<SocketAddr> = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|_| std::io::Error::other("name not found"))?
        .collect();
    result.dns_ms = Some(millis(t.elapsed()));
    if addrs.is_empty() {
        return Err(std::io::Error::other("name not found"));
    }
    let t = Instant::now();
    let mut stream = None;
    let mut last_error = std::io::Error::other("could not connect");
    // IPv4 first, as most tests here do; then the rest.
    let mut ordered: Vec<&SocketAddr> = addrs.iter().filter(|a| a.is_ipv4()).collect();
    ordered.extend(addrs.iter().filter(|a| a.is_ipv6()));
    for addr in ordered.into_iter().take(4) {
        if cancel.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("stopped"));
        }
        match TcpStream::connect_timeout(addr, left(deadline)?) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_error = e,
        }
    }
    let stream = stream.ok_or(last_error)?;
    result.connect_ms = Some(millis(t.elapsed()));
    let remaining = left(deadline)?;
    stream.set_read_timeout(Some(remaining))?;
    stream.set_write_timeout(Some(remaining))?;
    let _ = stream.set_nodelay(true);
    if url.https {
        let t = Instant::now();
        let connector = native_tls::TlsConnector::new().map_err(std::io::Error::other)?;
        let mut tls = connector.connect(&url.host, stream).map_err(|e| match e {
            native_tls::HandshakeError::Failure(e) => std::io::Error::other(e.to_string()),
            native_tls::HandshakeError::WouldBlock(_) => {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out")
            }
        })?;
        result.tls_ms = Some(millis(t.elapsed()));
        exchange(&mut tls, url, deadline, max_bytes, cancel, result)
    } else {
        let mut stream = stream;
        exchange(&mut stream, url, deadline, max_bytes, cancel, result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parses_addresses() {
        let u = parse_url("https://Example.com/a/b?c=1#frag").expect("url");
        assert_eq!(
            u,
            Url {
                https: true,
                host: "example.com".into(),
                port: 443,
                path: "/a/b?c=1".into()
            }
        );
        let u = parse_url("http://example.com:8080").expect("url");
        assert_eq!((u.port, u.path.as_str(), u.https), (8080, "/", false));
        let u = parse_url("http://[::1]:81/x").expect("url");
        assert_eq!((u.host.as_str(), u.port), ("::1", 81));
        assert_eq!(parse_url("https://[::1]/").map(|u| u.port), Some(443));
        assert_eq!(
            parse_url("https://x.com?q").map(|u| u.path),
            Some("/?q".into())
        );
        for bad in [
            "ftp://example.com",
            "example.com",
            "https://",
            "https://user@example.com/",
            "https://exa mple.com/",
            "https://example.com:port/",
            "https://example.com/a b",
        ] {
            assert_eq!(parse_url(bad), None, "{bad}");
        }
    }

    #[test]
    fn reads_answer_headers() {
        assert_eq!(
            parse_head(b"HTTP/1.1 200 OK\r\nContent-Length: 12"),
            Some((200, Some(12), false))
        );
        assert_eq!(
            parse_head(b"HTTP/1.1 204 No Content\r\nServer: x"),
            Some((204, Some(0), false))
        );
        assert_eq!(
            parse_head(b"HTTP/1.1 200 OK\r\ntransfer-encoding: Chunked"),
            Some((200, None, true))
        );
        assert_eq!(parse_head(b"SSH-2.0-OpenSSH"), None);
    }

    /// Serve one canned answer on loopback, leaving the connection open so
    /// the check must stop on the answer's own length.
    fn serve(answer: &'static [u8]) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                assert!(req.starts_with(b"GET /page?x=1 HTTP/1.1\r\n"));
                let _ = s.write_all(answer);
                std::thread::sleep(Duration::from_millis(1500));
            }
        });
        (format!("http://127.0.0.1:{port}/page?x=1"), handle)
    }

    #[test]
    fn times_a_local_page() {
        let stop = AtomicBool::new(false);
        let (url, server) = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        let r = check("local", &url, Duration::from_secs(5), 1 << 20, &stop);
        assert_eq!(r.error, None);
        assert_eq!(r.status, Some(200));
        assert!(r.ok());
        assert!(r.dns_ms.is_some() && r.connect_ms.is_some() && r.wait_ms.is_some());
        assert_eq!(r.tls_ms, None);
        // Stopped on the length, not when the server hung up.
        assert!(r.total_ms.unwrap_or(f32::MAX) < 1000.0, "{r:?}");
        assert!(r.transfer_ms().is_some());
        let _ = server.join();

        let (url, server) = serve(
            b"HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        );
        let r = check("local", &url, Duration::from_secs(5), 1 << 20, &stop);
        assert_eq!(r.status, Some(404));
        assert!(!r.ok());
        assert!(r.total_ms.unwrap_or(f32::MAX) < 1000.0, "{r:?}");
        let _ = server.join();
    }

    #[test]
    fn reports_failures() {
        let stop = AtomicBool::new(false);
        // A port nothing listens on: bind, note the port, close.
        let port = TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("port")
            .port();
        let r = check(
            "closed",
            &format!("http://127.0.0.1:{port}/"),
            Duration::from_secs(3),
            1024,
            &stop,
        );
        assert!(r.error.is_some());
        assert!(!r.ok());
        let r = check("bad", "gopher://x", Duration::from_secs(1), 1024, &stop);
        assert!(r.error.is_some() && r.total_ms.is_none());
    }

    #[test]
    #[ignore = "needs the internet"]
    fn times_a_real_page() {
        let stop = AtomicBool::new(false);
        let r = check(
            "Google",
            "https://www.google.com/generate_204",
            Duration::from_secs(10),
            1 << 20,
            &stop,
        );
        assert_eq!(r.status, Some(204), "{r:?}");
        assert!(r.tls_ms.is_some());
    }
}
