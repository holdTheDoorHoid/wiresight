//! Reading downloaded lists. Every byte is treated as hostile: lines are
//! length-limited, entries are counted against a cap, anything that does
//! not parse cleanly is skipped, and addresses that must never be blocked
//! (this PC, the local network, reserved space) are dropped.

use std::collections::HashSet;
use std::net::IpAddr;

use crate::firewall::ranges::RangeSet;

/// Longest line considered; longer ones are skipped.
pub const MAX_LINE: usize = 1024;
/// IPv4 networks wider than this (a smaller prefix) are refused as a
/// likely mistake: one line could block a large part of the internet.
pub const MIN_V4_PREFIX: u8 = 8;
pub const MIN_V6_PREFIX: u8 = 16;

/// An address list, read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpList {
    pub set: RangeSet,
    /// Entries accepted.
    pub entries: usize,
    /// Lines that held something but could not be used.
    pub skipped: usize,
    /// Entries dropped because they name private or reserved addresses.
    pub private: usize,
    /// The list had more entries than the cap; the rest were ignored.
    pub truncated: bool,
}

/// A host-name list, read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainList {
    pub domains: HashSet<String>,
    pub skipped: usize,
    pub truncated: bool,
}

fn looks_like_html(text: &str) -> bool {
    let head: String = text
        .trim_start_matches('\u{feff}')
        .trim_start()
        .chars()
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase();
    head.starts_with("<!doctype") || head.starts_with("<html") || head.starts_with("<?xml")
}

/// Lines of `text`, without the byte-order mark, each trimmed; over-long
/// lines come back as `None`.
fn lines(text: &str) -> impl Iterator<Item = Option<&str>> {
    text.trim_start_matches('\u{feff}').lines().map(|line| {
        if line.len() > MAX_LINE {
            None
        } else {
            Some(line.trim())
        }
    })
}

fn is_comment(line: &str) -> bool {
    line.is_empty() || line.starts_with('#') || line.starts_with(';') || line.starts_with("//")
}

/// One address entry: `1.2.3.4`, `1.2.3.0/24` or `1.2.3.4-1.2.3.9`.
fn parse_entry(token: &str) -> Option<Entry> {
    let token = token.trim().trim_end_matches(',');
    if token.is_empty() || token.len() > 100 {
        return None;
    }
    if let Some((addr, prefix)) = token.split_once('/') {
        let addr: IpAddr = addr.trim().parse().ok()?;
        let prefix: u8 = prefix.trim().parse().ok()?;
        let (max, min) = if addr.is_ipv4() {
            (32, MIN_V4_PREFIX)
        } else {
            (128, MIN_V6_PREFIX)
        };
        if prefix > max || prefix < min {
            return None;
        }
        return Some(Entry::Cidr(addr, prefix));
    }
    if let Some((a, b)) = token.split_once('-') {
        let (a, b): (IpAddr, IpAddr) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
        if a.is_ipv4() != b.is_ipv4() {
            return None;
        }
        return Some(Entry::Range(a, b));
    }
    token.parse::<IpAddr>().ok().map(Entry::Addr)
}

#[derive(Debug, Clone, Copy)]
enum Entry {
    Addr(IpAddr),
    Cidr(IpAddr, u8),
    Range(IpAddr, IpAddr),
}

impl Entry {
    fn first(self) -> IpAddr {
        match self {
            Entry::Addr(a) | Entry::Cidr(a, _) | Entry::Range(a, _) => a,
        }
    }
}

/// The address in one JSON line, such as Spamhaus's
/// `{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}`. Metadata
/// lines and anything else give `None`.
fn json_entry(line: &str) -> Option<Entry> {
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    let object = value.as_object()?;
    ["cidr", "ip", "ip_address", "dst_ip"]
        .iter()
        .find_map(|key| object.get(*key).and_then(|v| v.as_str()))
        .and_then(parse_entry)
}

/// Read a list of addresses and networks. Understands one entry per line
/// with `#` or `;` comments (`1.2.3.4`, `1.2.3.0/24 ; SBL123`), ranges
/// (`1.2.3.4-1.2.3.9`) and JSON lines with a `cidr` or `ip` field.
/// `max_entries` caps how many are taken.
pub fn parse_ip_list(text: &str, max_entries: usize) -> Result<IpList, String> {
    if looks_like_html(text) {
        return Err("The download is a web page, not an address list.".into());
    }
    let never = RangeSet::never_listed();
    let mut out = IpList::default();
    let mut considered = 0usize;
    for line in lines(text) {
        let Some(line) = line else {
            out.skipped += 1;
            continue;
        };
        if is_comment(line) {
            continue;
        }
        considered += 1;
        let entry = if line.starts_with('{') {
            json_entry(line)
        } else {
            // Drop a trailing comment, then take the first word.
            let data = line.split(['#', ';']).next().unwrap_or("");
            data.split_whitespace().next().and_then(parse_entry)
        };
        let Some(entry) = entry else {
            // JSON metadata lines are not errors.
            if !line.contains("\"metadata\"") {
                out.skipped += 1;
            }
            continue;
        };
        if out.entries >= max_entries {
            out.truncated = true;
            break;
        }
        if never.contains(entry.first()) {
            out.private += 1;
            continue;
        }
        match entry {
            Entry::Addr(a) => out.set.push_addr(a),
            Entry::Cidr(a, p) => out.set.push_cidr(a, p),
            Entry::Range(a, b) => out.set.push_range(a, b),
        }
        out.entries += 1;
    }
    out.set.normalize();
    // A network that starts outside reserved space can still reach into it.
    out.set = out.set.without(&never);
    if considered >= 20 && out.entries + out.private < considered / 2 {
        return Err("The download does not look like an address list.".into());
    }
    Ok(out)
}

/// Host names that appear in every hosts file and mean this PC.
const LOCAL_NAMES: [&str; 8] = [
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "0.0.0.0",
    "localdomain",
];

/// A host name in canonical form, or `None` if it is not one.
pub fn clean_domain(text: &str) -> Option<String> {
    let name = text.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 || !name.contains('.') {
        return None;
    }
    if LOCAL_NAMES.contains(&name.as_str()) || name.parse::<IpAddr>().is_ok() {
        return None;
    }
    let labels_ok = name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    // The last label is a top-level domain, never all digits.
    let tld_ok = name
        .rsplit('.')
        .next()
        .is_some_and(|tld| !tld.bytes().all(|b| b.is_ascii_digit()));
    (labels_ok && tld_ok).then_some(name)
}

/// Read a hosts file (`0.0.0.0 ads.example.com`) or a plain list of host
/// names, one per line. Only the names are kept: Wiresight never writes
/// them to the system hosts file.
pub fn parse_hosts(text: &str, max_entries: usize) -> Result<DomainList, String> {
    if looks_like_html(text) {
        return Err("The download is a web page, not a hosts list.".into());
    }
    let mut out = DomainList::default();
    let mut considered = 0usize;
    let mut used = 0usize;
    for line in lines(text) {
        let Some(line) = line else {
            out.skipped += 1;
            continue;
        };
        let data = line.split('#').next().unwrap_or("").trim();
        if data.is_empty() {
            continue;
        }
        considered += 1;
        let mut words = data.split_whitespace();
        let first = words.next().unwrap_or("");
        let names: Vec<&str> = if first.parse::<IpAddr>().is_ok() {
            words.collect()
        } else {
            vec![first]
        };
        let mut any = false;
        for name in names {
            match clean_domain(name) {
                Some(domain) => {
                    if out.domains.len() >= max_entries {
                        out.truncated = true;
                        break;
                    }
                    any = true;
                    out.domains.insert(domain);
                }
                None if !LOCAL_NAMES.contains(&name.to_ascii_lowercase().as_str()) => {
                    out.skipped += 1;
                }
                None => any = true,
            }
        }
        if out.truncated {
            break;
        }
        used += usize::from(any);
    }
    if considered >= 20 && used < considered / 2 {
        return Err("The download does not look like a hosts list.".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    }

    /// The shape of Spamhaus DROP's JSON file (made-up entries).
    const SPAMHAUS_JSON: &str = r#"{"cidr":"1.10.16.0/20","sblid":"SBL000001","rir":"apnic"}
{"cidr":"5.134.128.0/19","sblid":"SBL000002","rir":"ripencc"}
{"cidr":"2a06:e480::/29","sblid":"SBL000003","rir":"ripencc"}
{"cidr":"10.0.0.0/8","sblid":"SBL000004","rir":"test"}
{"type":"metadata","timestamp":1797596804,"size":107548,"records":4,"copyright":"(c) 2026 The Spamhaus Project SLU","terms":"https://www.spamhaus.org/drop/terms/"}
"#;

    /// The older Spamhaus text format.
    const SPAMHAUS_TXT: &str = "; Spamhaus DROP List 2026/12/18 - (c) 2026 The Spamhaus Project SLU\n\
        ; Last-Modified: Thu, 18 Dec 2026 12:00:00 GMT\n\
        1.10.16.0/20 ; SBL000001\n\
        5.134.128.0/19 ; SBL000002\n";

    /// Feodo Tracker style: comments, one address per line.
    const FEODO: &str = "##########\n# abuse.ch Feodo Tracker\n# Last updated: 2026-03-04\n#\n# DstIP\n50.16.16.211\n198.51.100.7\n# END 2 entries\n";

    /// CINS Army and blocklist.de style: bare addresses, Windows line ends.
    const BARE: &str = "1.117.58.78\r\n1.14.3.170\r\n1.14.3.171\r\n\r\n";

    const HOSTS: &str = "# Title: test hosts\n\
        127.0.0.1 localhost\n\
        127.0.0.1 localhost.localdomain\n\
        255.255.255.255 broadcasthost\n\
        ::1 localhost ip6-localhost\n\
        0.0.0.0 0.0.0.0\n\
        0.0.0.0 ads.example.com\n\
        0.0.0.0 Tracker.Example.NET. # trailing comment\n\
        0.0.0.0 one.example two.example\n\
        malware.example.org\n\
        0.0.0.0 bad_label-.example\n\
        0.0.0.0 1.2.3.4\n";

    #[test]
    fn reads_spamhaus_json_lines() {
        let list = parse_ip_list(SPAMHAUS_JSON, 1000);
        let Ok(list) = list else {
            panic!("{list:?}");
        };
        assert_eq!(list.entries, 3);
        assert_eq!(list.private, 1);
        assert_eq!(list.skipped, 0);
        assert!(list.set.contains(ip("1.10.20.1")));
        assert!(list.set.contains(ip("5.134.159.255")));
        assert!(list.set.contains(ip("2a06:e480::1")));
        assert!(!list.set.contains(ip("10.1.1.1")));
    }

    #[test]
    fn reads_spamhaus_text() {
        let list = parse_ip_list(SPAMHAUS_TXT, 1000).unwrap_or_default();
        assert_eq!(list.entries, 2);
        assert!(list.set.contains(ip("1.10.16.1")));
    }

    #[test]
    fn reads_plain_lists() {
        let feodo = parse_ip_list(FEODO, 1000).unwrap_or_default();
        assert_eq!(feodo.entries, 2);
        assert!(feodo.set.contains(ip("50.16.16.211")));
        let bare = parse_ip_list(BARE, 1000).unwrap_or_default();
        assert_eq!(bare.entries, 3);
        // Neighbours merge into one range.
        assert_eq!(bare.set.len(), 2);
        assert!(bare.set.contains(ip("1.14.3.171")));
        // An empty list (Feodo when nothing is active) is fine.
        let empty = parse_ip_list("# nothing\n", 10).unwrap_or_else(|_| IpList {
            entries: 99,
            ..IpList::default()
        });
        assert_eq!(empty.entries, 0);
    }

    #[test]
    fn refuses_hostile_input() {
        assert!(parse_ip_list("<!DOCTYPE html><html>error</html>", 10).is_err());
        assert!(parse_hosts("<html><body>blocked</body></html>", 10).is_err());
        // Mostly garbage.
        let junk: String = (0..40).map(|i| format!("not-an-address-{i}\n")).collect();
        assert!(parse_ip_list(&junk, 1000).is_err());
        // Over-long lines are skipped, not parsed.
        let long = format!("{}\n8.8.8.8\n", "1".repeat(MAX_LINE + 1));
        let list = parse_ip_list(&long, 10).unwrap_or_default();
        assert_eq!((list.entries, list.skipped), (1, 1));
        // Too-wide networks and mixed ranges are refused.
        let wide =
            parse_ip_list("0.0.0.0/0\n8.0.0.0/7\n::/0\n1.2.3.4-::1\n", 10).unwrap_or_default();
        assert_eq!(wide.entries, 0);
        assert!(wide.set.is_empty());
        // The cap holds.
        let many: String = (0..50).map(|i| format!("8.8.{i}.1\n")).collect();
        let capped = parse_ip_list(&many, 10).unwrap_or_default();
        assert_eq!(capped.entries, 10);
        assert!(capped.truncated);
        // Bad JSON lines are skipped.
        let json =
            parse_ip_list("{\"cidr\": 5}\n{broken\n{\"ip\":\"9.9.9.9\"}\n", 10).unwrap_or_default();
        assert_eq!((json.entries, json.skipped), (1, 2));
    }

    #[test]
    fn networks_reaching_into_private_space_are_trimmed() {
        // 172.0.0.0/8 starts outside the private 172.16.0.0/12 but contains it.
        let list = parse_ip_list("172.0.0.0/8\n", 10).unwrap_or_default();
        assert!(list.set.contains(ip("172.15.255.255")));
        assert!(!list.set.contains(ip("172.16.0.1")));
        assert!(list.set.contains(ip("172.32.0.0")));
    }

    #[test]
    fn reads_hosts_files() {
        let hosts = parse_hosts(HOSTS, 1000).unwrap_or_default();
        let mut names: Vec<&str> = hosts.domains.iter().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            vec![
                "ads.example.com",
                "malware.example.org",
                "one.example",
                "tracker.example.net",
                "two.example"
            ]
        );
        assert_eq!(hosts.skipped, 2);
        let capped = parse_hosts(HOSTS, 2).unwrap_or_default();
        assert_eq!(capped.domains.len(), 2);
        assert!(capped.truncated);
    }

    #[test]
    fn cleans_domains() {
        assert_eq!(
            clean_domain("WWW.Example.COM.").as_deref(),
            Some("www.example.com")
        );
        assert_eq!(clean_domain("localhost"), None);
        assert_eq!(clean_domain("example"), None);
        assert_eq!(clean_domain("1.2.3.4"), None);
        assert_eq!(clean_domain("a..b"), None);
        assert_eq!(clean_domain("bad label.com"), None);
        assert_eq!(clean_domain("x.123"), None);
        assert_eq!(clean_domain(&format!("{}.com", "a".repeat(64))), None);
        assert_eq!(
            clean_domain("_dmarc.example.com").as_deref(),
            Some("_dmarc.example.com")
        );
    }
}
