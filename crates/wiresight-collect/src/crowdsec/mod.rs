//! CrowdSec (<https://www.crowdsec.net>), in four independent parts, each
//! off until the user turns it on:
//!
//! - [`lapi`]: a link to the CrowdSec Security Engine installed on this PC.
//!   Wiresight acts as a "bouncer" (remediation component): it polls the
//!   engine's local API for ban decisions and blocks them like a threat
//!   list.
//! - [`detect`]: CrowdSec's scenario idea built in, without installing
//!   anything: leaky-bucket counters over Wiresight's own record of
//!   incoming connections spot floods, port scans and repeated logins.
//! - [`cti`]: reputation lookups of a single address with the user's own
//!   CrowdSec CTI key, only when asked.
//! - Blocklists: a CrowdSec console "blocklist integration" URL, read as a
//!   threat list ([`BLOCKLIST`]); see `firewall::feeds`.
//!
//! Secrets (API keys, the blocklist login) are kept in the Windows
//! Credential Manager, never in the settings file.

pub mod cti;
pub mod detect;
pub mod lapi;

use serde::{Deserialize, Serialize};

use crate::firewall::feeds::{Feed, Format};

/// CrowdSec settings, saved with the firewall settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub lapi: lapi::Settings,
    pub detect: detect::Settings,
    pub cti: cti::Settings,
}

/// The local engine's decisions, shown among the threat lists.
pub static LAPI: Feed = Feed {
    id: "crowdsec-lapi",
    name: "CrowdSec (local engine)",
    provider: "the CrowdSec Security Engine on this PC",
    urls: &[],
    home: "https://www.crowdsec.net",
    licence: "Your own engine's decisions",
    terms_url: "https://www.crowdsec.net",
    attribution: "",
    contents: "Addresses your CrowdSec Security Engine decided to ban, with their expiry.",
    caveat: "",
    format: Format::Addresses,
    default_hours: 1,
    min_hours: 1,
    max_bytes: lapi::MAX_BODY_BYTES,
    max_entries: lapi::MAX_APPLIED,
    may_be_empty: true,
};

/// A CrowdSec console blocklist integration, downloaded like a threat list.
pub static BLOCKLIST: Feed = Feed {
    id: "crowdsec-blocklist",
    name: "CrowdSec blocklist",
    provider: "CrowdSec (your console's blocklist integration)",
    urls: &[],
    home: "https://app.crowdsec.net",
    licence: "CrowdSec's terms for your plan; the free Community plan allows 3 blocklists for \
              personal use",
    terms_url: "https://www.crowdsec.net/terms",
    attribution: "Blocklists by CrowdSec, https://www.crowdsec.net/",
    contents: "The blocklists you subscribed your integration to in the CrowdSec console, as \
               one list of addresses.",
    caveat: "",
    format: Format::Addresses,
    default_hours: 6,
    min_hours: 1,
    max_bytes: 16 * 1024 * 1024,
    max_entries: 200_000,
    may_be_empty: true,
};

/// Where the blocklist login is kept in the Credential Manager.
const BLOCKLIST_TARGET: &str = "Wiresight/crowdsec-blocklist-login";

/// Store the blocklist integration's username and password.
pub fn set_blocklist_login(user: &str, password: &str) -> Result<(), String> {
    let user = user.trim();
    if user.is_empty() || password.is_empty() {
        return Err("Give both the username and the password.".into());
    }
    if user.contains(':') || user.chars().any(char::is_control) {
        return Err("A username cannot contain \":\" or control characters.".into());
    }
    if password.chars().any(char::is_control) {
        return Err("The password contains control characters.".into());
    }
    wiresight_win::write_secret(BLOCKLIST_TARGET, &format!("{user}:{password}"))
        .map_err(|e| e.to_string())
}

pub fn clear_blocklist_login() -> Result<(), String> {
    wiresight_win::delete_secret(BLOCKLIST_TARGET).map_err(|e| e.to_string())
}

/// The stored username (never the password), if a login is saved.
pub fn blocklist_user() -> Option<String> {
    blocklist_login().map(|(user, _)| user)
}

pub(crate) fn blocklist_login() -> Option<(String, String)> {
    let text = wiresight_win::read_secret(BLOCKLIST_TARGET).ok()??;
    let (user, password) = text.split_once(':')?;
    Some((user.to_owned(), password.to_owned()))
}

/// The `Authorization` header value for HTTP basic authentication.
pub(crate) fn basic_auth(user: &str, password: &str) -> String {
    format!("Basic {}", base64(format!("{user}:{password}").as_bytes()))
}

/// Standard base64 with padding.
fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(TABLE[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Check a blocklist integration URL: HTTPS only, no login in the URL.
/// Returns the host the login will be sent to.
pub fn check_blocklist_url(url: &str) -> Result<String, String> {
    let url = url.trim();
    let rest = url
        .strip_prefix("https://")
        .ok_or("The address must start with https://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("The address has no host name.".into());
    }
    if authority.contains('@') {
        return Err("Leave the username and password out of the address; enter them below.".into());
    }
    if url.len() > 2048 || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("That does not look like a web address.".into());
    }
    let host = authority
        .rsplit_once(':')
        .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
        .map_or(authority, |(h, _)| h);
    Ok(host.to_ascii_lowercase())
}

/// Whether `host` belongs to CrowdSec.
pub fn is_crowdsec_host(host: &str) -> bool {
    host == "crowdsec.net" || host.ends_with(".crowdsec.net")
}

/// A secret typed by the user (API key): printable ASCII without spaces.
pub(crate) fn check_key(key: &str, what: &str) -> Result<(), String> {
    if key.len() < 8 || key.len() > 512 {
        return Err(format!(
            "That is not a {what}: it should be 8 to 512 characters."
        ));
    }
    if !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "A {what} is letters, digits and punctuation, without spaces."
        ));
    }
    Ok(())
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Shorten text from the network to at most `max` characters, without
/// control characters.
pub(crate) fn clip(text: &str, max: usize) -> String {
    text.chars().filter(|c| !c.is_control()).take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_known_values() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(
            basic_auth("Aladdin", "open sesame"),
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
    }

    #[test]
    fn blocklist_urls_are_checked() {
        assert_eq!(
            check_blocklist_url("https://admin.api.crowdsec.net/v1/integrations/abc/content"),
            Ok("admin.api.crowdsec.net".to_owned())
        );
        assert!(check_blocklist_url("http://admin.api.crowdsec.net/x").is_err());
        assert!(check_blocklist_url("https://user:pw@example.com/x").is_err());
        assert!(check_blocklist_url("https:///x").is_err());
        assert_eq!(
            check_blocklist_url("https://Example.com:8443/list"),
            Ok("example.com".to_owned())
        );
        assert!(is_crowdsec_host("admin.api.crowdsec.net"));
        assert!(!is_crowdsec_host("crowdsec.net.evil.example"));
        assert!(!is_crowdsec_host("notcrowdsec.net"));
    }

    #[test]
    fn keys_and_text_are_checked() {
        assert!(check_key("abcdefgh12345678", "key").is_ok());
        assert!(check_key("short", "key").is_err());
        assert!(check_key("has space inside", "key").is_err());
        assert_eq!(clip("a\u{7}b\ncd", 3), "abc");
    }
}
