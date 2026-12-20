//! Encrypted DNS checks: DNS over TLS (port 853) and DNS over HTTPS.
//!
//! A real query is sent over each and the answer checked, so "works"
//! means a lookup succeeded with the server's certificate verified by
//! Windows, not only that a port is open. Where the TLS name of a server
//! is not known, only whether port 853 accepts connections is checked.

use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

use super::dns::{self, QueryOptions, TYPE_A, build_query_with, parse_response};

/// Name looked up to prove a channel works.
const PROBE_NAME: &str = "example.com";

/// How an encrypted DNS check went.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Encrypted {
    /// Not checked: no known address for it.
    NotChecked,
    /// A lookup over it worked.
    Works { ms: f32 },
    /// Port 853 accepts connections, but the server's TLS name is not
    /// known, so no lookup was tried.
    PortOpen,
    /// Port 853 is closed or silent.
    PortClosed,
    /// Tried and failed.
    Failed(String),
}

impl Encrypted {
    pub fn works(&self) -> bool {
        matches!(self, Encrypted::Works { .. })
    }
}

/// Bound an error text from a library before it is shown.
fn short(e: impl std::fmt::Display) -> String {
    let mut text = e.to_string();
    if text.len() > 160 {
        let mut end = 160;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push('…');
    }
    text
}

/// Whether a TCP connection to `ip:port` opens within `timeout`.
pub fn port_open(ip: IpAddr, port: u16, timeout: Duration) -> bool {
    TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout).is_ok()
}

/// Look up a name over DNS over TLS at `ip`, checking the certificate
/// against `tls_name`.
pub fn dot_query(ip: IpAddr, tls_name: &str, timeout: Duration) -> Encrypted {
    let started = Instant::now();
    let stream = match TcpStream::connect_timeout(&SocketAddr::new(ip, 853), timeout) {
        Ok(s) => s,
        Err(_) => return Encrypted::PortClosed,
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let connector = match native_tls::TlsConnector::new() {
        Ok(c) => c,
        Err(e) => return Encrypted::Failed(short(e)),
    };
    let mut tls = match connector.connect(tls_name, stream) {
        Ok(t) => t,
        Err(e) => return Encrypted::Failed(format!("TLS failed: {}", short(e))),
    };
    let id = super::random_u64() as u16;
    let Ok(packet) = build_query_with(id, PROBE_NAME, TYPE_A, QueryOptions::default()) else {
        return Encrypted::Failed("bad query".into());
    };
    let result = match dns::stream_exchange(&mut tls, &packet) {
        Ok(reply) => match parse_response(&reply, id, PROBE_NAME, TYPE_A) {
            Ok(r) if r.rcode == dns::RCODE_NOERROR && !r.addresses.is_empty() => Encrypted::Works {
                ms: (started.elapsed().as_secs_f64() * 1000.0) as f32,
            },
            Ok(r) => Encrypted::Failed(format!("answered with error code {}", r.rcode)),
            Err(e) => Encrypted::Failed(e.to_string()),
        },
        Err(e) if dns::is_timeout(&e) => Encrypted::Failed("no answer in time".into()),
        Err(e) => Encrypted::Failed(short(e)),
    };
    let _ = tls.shutdown();
    result
}

/// Look up a name over DNS over HTTPS (RFC 8484, POST).
pub fn doh_query(url: &str, timeout: Duration) -> Encrypted {
    if !url.starts_with("https://") {
        return Encrypted::Failed("not an https:// address".into());
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .user_agent("Wiresight")
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .into();
    // RFC 8484 asks for ID 0, which helps caches.
    let Ok(packet) = build_query_with(0, PROBE_NAME, TYPE_A, QueryOptions::default()) else {
        return Encrypted::Failed("bad query".into());
    };
    let started = Instant::now();
    let mut response = match agent
        .post(url)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .send(&packet[..])
    {
        Ok(r) => r,
        Err(e) => return Encrypted::Failed(short(e)),
    };
    let status = response.status().as_u16();
    if status != 200 {
        return Encrypted::Failed(format!("HTTP {status}"));
    }
    let body = match response
        .body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_to_vec()
    {
        Ok(b) => b,
        Err(e) => return Encrypted::Failed(short(e)),
    };
    match parse_response(&body, 0, PROBE_NAME, TYPE_A) {
        Ok(r) if r.rcode == dns::RCODE_NOERROR && !r.addresses.is_empty() => Encrypted::Works {
            ms: (started.elapsed().as_secs_f64() * 1000.0) as f32,
        },
        Ok(r) => Encrypted::Failed(format!("answered with error code {}", r.rcode)),
        Err(e) => Encrypted::Failed(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_are_bounded_and_closed_ports_fail() {
        let long = "x".repeat(1000);
        assert!(short(&long).len() < 200);
        assert_eq!(
            doh_query("http://example.com", Duration::from_secs(1)),
            Encrypted::Failed("not an https:// address".into())
        );
        // Nothing listens on 853 here.
        assert!(!port_open(
            IpAddr::from([127, 0, 0, 1]),
            853,
            Duration::from_millis(300)
        ));
        assert_eq!(
            dot_query(
                IpAddr::from([127, 0, 0, 1]),
                "localhost",
                Duration::from_millis(300)
            ),
            Encrypted::PortClosed
        );
    }

    /// Real lookups over TLS and HTTPS to Cloudflare. Run by hand:
    /// `cargo test -p wiresight-collect -- --ignored encrypted_dns`.
    #[test]
    #[ignore]
    fn encrypted_dns_live() {
        let ip = IpAddr::from([1, 1, 1, 1]);
        let dot = dot_query(ip, "one.one.one.one", Duration::from_secs(4));
        assert!(dot.works(), "{dot:?}");
        let doh = doh_query(
            "https://cloudflare-dns.com/dns-query",
            Duration::from_secs(6),
        );
        assert!(doh.works(), "{doh:?}");
        // The wrong name must fail the certificate check.
        let wrong = dot_query(ip, "example.org", Duration::from_secs(4));
        assert!(matches!(wrong, Encrypted::Failed(_)), "{wrong:?}");
    }
}
