//! Your own list: a text file on this PC, used like a threat list (mark,
//! alert, optionally block). Nothing is downloaded.
//!
//! One entry per line; `#` starts a comment. An entry is an address
//! (`1.2.3.4`), a network (`10.0.0.0/8`), a range (`1.2.3.4-1.2.3.9`), a
//! host name (`example.com`, or `.example.com` / `*.example.com` for the
//! name and everything under it), a country (`RU` or `country RU`), a
//! continent (`continent EU`) or a network owner (`AS13335`). Hosts-file
//! lines (`0.0.0.0 ads.example.com`) are read too. Countries, continents
//! and network owners need the address-lookup databases.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::parse::clean_domain;
use super::{Feed, FeedStatus, Format, ListData};
use crate::firewall::places::{self, Expansion, Sources};
use crate::firewall::ranges::RangeSet;
use crate::firewall::rule::Remote;

/// The list's place among the lists: its choices are kept under this ID.
pub static CUSTOM: Feed = Feed {
    id: "custom",
    name: "Your own list",
    provider: "you",
    urls: &[],
    home: "",
    licence: "Yours",
    terms_url: "",
    attribution: "",
    contents: "Addresses, networks, host names, countries and network owners you list in a \
               text file on this PC.",
    caveat: "",
    format: Format::Addresses,
    default_hours: 1,
    min_hours: 1,
    max_bytes: 16 * 1024 * 1024,
    max_entries: 200_000,
    may_be_empty: true,
};

/// Lines worth of problems kept to show.
const MAX_PROBLEMS: usize = 20;

/// Where the list is looked for unless the person chooses otherwise.
pub fn default_path() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .map(|home| PathBuf::from(home).join("Documents"))
        .unwrap_or_default()
        .join("wiresight-list.txt")
}

/// The file's entries, before countries and owners are turned into
/// addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parsed {
    pub ranges: RangeSet,
    /// Exact host names.
    pub domains: HashSet<String>,
    /// Names that also cover everything under them.
    pub suffixes: HashSet<String>,
    /// Countries, continents and network owners.
    pub places: Vec<Remote>,
    pub entries: usize,
    pub skipped: usize,
    /// The first lines that could not be read: line number and text.
    pub problems: Vec<(usize, String)>,
}

/// One line: the entry, or `Err` if it is not one; `Ok(None)` for blank
/// and comment lines.
fn entry(line: &str) -> Result<Option<Remote>, ()> {
    let line = line.split('#').next().unwrap_or("").trim();
    if line.is_empty() {
        return Ok(None);
    }
    // Hosts-file form: "0.0.0.0 name" or "127.0.0.1 name".
    let mut words = line.split_whitespace();
    if let (Some(first), Some(second), None) = (words.next(), words.next(), words.next())
        && matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1")
    {
        return clean_domain(second)
            .map(|d| Some(Remote::Domain(d)))
            .ok_or(());
    }
    // A bare country code.
    if line.len() == 2 && line.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Ok(Some(Remote::Country(line.to_ascii_uppercase())));
    }
    match Remote::parse(line) {
        Ok(
            r @ (Remote::Address(_)
            | Remote::Network { .. }
            | Remote::Range { .. }
            | Remote::Country(_)
            | Remote::Continent(_)
            | Remote::Asn(_)
            | Remote::Domain(_)),
        ) => Ok(Some(r)),
        _ => Err(()),
    }
}

/// Read the file's text. At most `max_entries` entries are kept.
pub fn parse(text: &str, max_entries: usize) -> Parsed {
    let mut out = Parsed::default();
    for (number, line) in text.lines().enumerate() {
        let remote = match entry(line) {
            Ok(Some(r)) => r,
            Ok(None) => continue,
            Err(()) => {
                out.skipped += 1;
                if out.problems.len() < MAX_PROBLEMS {
                    out.problems
                        .push((number + 1, line.trim().chars().take(80).collect()));
                }
                continue;
            }
        };
        if out.entries >= max_entries {
            out.skipped += 1;
            continue;
        }
        let ok = match remote {
            Remote::Address(a) => {
                out.ranges.push_addr(a);
                true
            }
            Remote::Network { addr, prefix } => {
                out.ranges.push_cidr(addr, prefix);
                true
            }
            Remote::Range { first, last } => {
                out.ranges.push_range(first, last);
                true
            }
            Remote::Domain(d) => {
                let suffix = d.strip_prefix("*.").or_else(|| d.strip_prefix('.'));
                match suffix {
                    Some(base) => clean_domain(base).map(|b| out.suffixes.insert(b)),
                    // Other patterns with '*' are not supported here.
                    None if d.contains('*') => None,
                    None => clean_domain(&d).map(|n| out.domains.insert(n)),
                }
                .is_some()
            }
            place => {
                if !out.places.contains(&place) {
                    out.places.push(place);
                }
                true
            }
        };
        if ok {
            out.entries += 1;
        } else {
            out.skipped += 1;
            if out.problems.len() < MAX_PROBLEMS {
                out.problems
                    .push((number + 1, line.trim().chars().take(80).collect()));
            }
        }
    }
    out.ranges.normalize();
    out
}

/// What decides whether the list must be read again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    path: PathBuf,
    modified: Option<SystemTime>,
    len: u64,
    sources: Sources,
}

impl Key {
    pub fn of(path: &Path, intel: Option<&Path>) -> Key {
        let meta = std::fs::metadata(path).ok();
        Key {
            path: path.to_path_buf(),
            modified: meta.as_ref().and_then(|m| m.modified().ok()),
            len: meta.map_or(0, |m| m.len()),
            sources: Sources::find(intel),
        }
    }
}

/// Read the list at `path`, turning countries, continents and network
/// owners into addresses with the databases in `intel`.
pub fn load(path: &Path, intel: Option<&Path>) -> Result<(ListData, FeedStatus), String> {
    if path.as_os_str().is_empty() {
        return Err("Choose the file to use.".into());
    }
    let meta = std::fs::metadata(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => format!("{} does not exist yet.", path.display()),
        _ => format!("Could not open {}: {e}", path.display()),
    })?;
    if meta.is_dir() {
        return Err("That is a folder; give the path of a text file.".into());
    }
    if meta.len() > CUSTOM.max_bytes {
        return Err("The file is larger than 16 MB; Wiresight does not read it.".into());
    }
    let bytes = std::fs::read(path).map_err(|e| format!("Could not read the file: {e}"))?;
    let text = String::from_utf8_lossy(&bytes);
    let parsed = parse(&text, CUSTOM.max_entries);
    let mut ranges = parsed.ranges;
    let mut notes = Vec::new();
    if !parsed.places.is_empty() {
        let sources = Sources::find(intel);
        let expanded = places::expand_geo(&parsed.places, &sources);
        for place in &parsed.places {
            match expanded.get(place) {
                Some(Expansion::Ready(set)) => ranges.extend(set),
                Some(Expansion::Unavailable(why)) => notes.push(format!("{}: {why}", place.text())),
                None => notes.push(format!("{}: not looked up.", place.text())),
            }
        }
    }
    let mut status = FeedStatus {
        entries: parsed.entries,
        addresses: ranges.v4_addresses(),
        bytes: bytes.len() as u64,
        skipped: parsed.skipped,
        loaded: true,
        ..FeedStatus::default()
    };
    if let Some((line, text)) = parsed.problems.first() {
        notes.push(format!(
            "{} line{} could not be read, such as line {line}: \"{text}\".",
            parsed.skipped,
            if parsed.skipped == 1 { "" } else { "s" }
        ));
    }
    if !notes.is_empty() {
        status.error = Some(notes.join(" "));
    }
    Ok((
        ListData {
            ranges,
            domains: parsed.domains,
            suffixes: parsed.suffixes,
        },
        status,
    ))
}

/// A starting file with examples, all commented out.
pub const EXAMPLE: &str = "\
# Your own list for Wiresight. One entry per line; lines starting with # are ignored.
# Wiresight marks connections to anything listed here, can alert you and, if
# you choose, blocks listed addresses. Remove the # in front of a line to use it.
#
# 203.0.113.7            an address
# 198.51.100.0/24        a network
# 192.0.2.10-192.0.2.20  a range
# tracker.example.com    a host name
# .example.net           a host name and everything under it
# RU                     a country (needs the address-lookup databases)
# continent AF           a continent (AF, AN, AS, EU, NA, OC, SA)
# AS64500                a network owner (needs the address-lookup databases)
";

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    }

    #[test]
    fn reads_every_kind_of_entry() {
        let text = "\
# comment
203.0.113.7
198.51.100.0/24   # trailing comment
192.0.2.10-192.0.2.20
2001:db8::/32
tracker.example.com
.example.net
*.example.org
ru
country DE
continent EU
AS64500
0.0.0.0 ads.example.com
not an entry at all
ads*.example.com
";
        let p = parse(text, 1000);
        assert!(p.ranges.contains(ip("203.0.113.7")));
        assert!(p.ranges.contains(ip("198.51.100.200")));
        assert!(p.ranges.contains(ip("192.0.2.15")));
        assert!(!p.ranges.contains(ip("192.0.2.21")));
        assert!(p.ranges.contains(ip("2001:db8::1")));
        assert!(p.domains.contains("tracker.example.com"));
        assert!(p.domains.contains("ads.example.com"));
        assert!(p.suffixes.contains("example.net"));
        assert!(p.suffixes.contains("example.org"));
        assert_eq!(
            p.places,
            vec![
                Remote::Country("RU".into()),
                Remote::Country("DE".into()),
                Remote::Continent("EU".into()),
                Remote::Asn(64500),
            ]
        );
        assert_eq!(p.entries, 12);
        assert_eq!(p.skipped, 2);
        assert_eq!(p.problems[0].0, 14);
    }

    #[test]
    fn the_example_file_has_no_entries() {
        let p = parse(EXAMPLE, 1000);
        assert_eq!((p.entries, p.skipped), (0, 0));
    }

    #[test]
    fn caps_entries() {
        let text = (1..=50)
            .map(|i| format!("203.0.113.{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let p = parse(&text, 10);
        assert_eq!(p.entries, 10);
        assert_eq!(p.skipped, 40);
    }

    #[test]
    fn loads_a_file_and_reports_problems() {
        let dir = std::env::temp_dir().join(format!("wiresight-custom-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("list.txt");
        assert!(load(&path, None).is_err());
        let _ = std::fs::write(&path, "203.0.113.7\nAS64500\nbad line\n");
        let loaded = load(&path, Some(&dir));
        let (data, status) = loaded.unwrap_or_default();
        assert!(data.ranges.contains(ip("203.0.113.7")));
        assert_eq!(status.entries, 2);
        assert_eq!(status.skipped, 1);
        let error = status.error.unwrap_or_default();
        // No databases in the folder: the owner cannot be looked up.
        assert!(error.contains("AS64500"), "{error}");
        assert!(error.contains("line 3"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
