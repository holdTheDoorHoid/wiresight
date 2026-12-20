//! Rules by country, continent, network owner (AS) or host name: turning
//! those into address ranges.
//!
//! Countries, continents and AS numbers come from the DB-IP databases the
//! user downloaded under Settings › Address lookup (nothing is downloaded
//! here). Host names come from Windows' DNS cache, so a domain rule only
//! covers addresses this PC has already looked up; it is refreshed every
//! minute. Everything here is local.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use super::feeds::MAX_BLOCK_RANGES;
use super::ranges::RangeSet;
use super::rule::{Remote, domain_matches};
use crate::intel::DbKind;
use crate::intel::mmdb::{Reader, Value};

/// Most search-tree nodes visited in one database walk.
const MAX_NODES: u64 = 40_000_000;
/// Most raw networks collected for one remote before merging.
const MAX_RAW: usize = 2_000_000;

/// What a remote became.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expansion {
    Ready(Arc<RangeSet>),
    /// Not usable now; the rule is kept but not in force. The text says
    /// why, in a sentence.
    Unavailable(String),
}

/// Remotes turned into address ranges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expansions {
    pub sets: HashMap<Remote, Expansion>,
    /// Names in the DNS cache at the last refresh.
    pub dns_names: usize,
}

impl Expansions {
    pub fn get(&self, remote: &Remote) -> Option<&Expansion> {
        self.sets.get(remote)
    }

    /// The ranges for `remote`, if it is ready.
    pub fn ranges(&self, remote: &Remote) -> Option<&RangeSet> {
        match self.sets.get(remote) {
            Some(Expansion::Ready(set)) => Some(set),
            _ => None,
        }
    }

    pub fn contains(&self, remote: &Remote, ip: IpAddr) -> bool {
        self.ranges(remote).is_some_and(|set| set.contains(ip))
    }

    /// Why `remote` is not in force, if it is not.
    pub fn problem(&self, remote: &Remote) -> Option<String> {
        if !remote.needs_expansion() {
            return None;
        }
        match self.sets.get(remote) {
            Some(Expansion::Ready(_)) => None,
            Some(Expansion::Unavailable(why)) => Some(why.clone()),
            None => Some("Still being worked out.".to_owned()),
        }
    }
}

/// Where the location databases are, and when they last changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sources {
    pub city: Option<(PathBuf, SystemTime)>,
    pub asn: Option<(PathBuf, SystemTime)>,
}

impl Sources {
    /// Look for the databases in `dir` (the address-lookup folder).
    pub fn find(dir: Option<&Path>) -> Sources {
        let probe = |kind: DbKind| {
            let path = dir?.join(kind.file_name());
            let modified = std::fs::metadata(&path).ok()?.modified().ok()?;
            Some((path, modified))
        };
        Sources {
            city: probe(DbKind::City),
            asn: probe(DbKind::Asn),
        }
    }
}

fn finish(set: RangeSet, what: &str) -> Expansion {
    let mut set = set;
    set.normalize();
    let count = set.v4_ranges().len() + set.v6_ranges().len();
    if count == 0 {
        Expansion::Unavailable(format!("The database lists no addresses for {what}."))
    } else if count > MAX_BLOCK_RANGES {
        Expansion::Unavailable(format!(
            "{what} covers {count} separate address ranges; at most {MAX_BLOCK_RANGES} can be \
             used in one rule."
        ))
    } else {
        Expansion::Ready(Arc::new(set))
    }
}

/// Expand geographic remotes (countries, continents, AS numbers) from the
/// databases in `sources`. Each database is walked once for all remotes.
pub fn expand_geo(remotes: &[Remote], sources: &Sources) -> HashMap<Remote, Expansion> {
    let mut out = HashMap::new();
    let city: Vec<&Remote> = remotes
        .iter()
        .filter(|r| matches!(r, Remote::Country(_) | Remote::Continent(_)))
        .collect();
    let asn: Vec<&Remote> = remotes
        .iter()
        .filter(|r| matches!(r, Remote::Asn(_)))
        .collect();
    for (wanted, source, missing) in [
        (
            city,
            &sources.city,
            "The location database (IP to City Lite) is not downloaded. Download it under \
             Settings › Address lookup; the rule is kept and starts working then.",
        ),
        (
            asn,
            &sources.asn,
            "The network owner database (IP to ASN Lite) is not downloaded. Download it under \
             Settings › Address lookup; the rule is kept and starts working then.",
        ),
    ] {
        if wanted.is_empty() {
            continue;
        }
        let Some((path, _)) = source else {
            for r in wanted {
                out.insert(r.clone(), Expansion::Unavailable(missing.to_owned()));
            }
            continue;
        };
        let result = Reader::open(path)
            .map_err(|e| e.to_string())
            .and_then(|mut db| walk(&mut db, &wanted).map_err(|e| e.to_string()));
        match result {
            Ok(sets) => {
                for (r, set) in wanted.iter().zip(sets) {
                    let expansion = match set {
                        Some(set) => finish(set, &r.phrase()),
                        None => Expansion::Unavailable(format!(
                            "{} covers too many addresses to list.",
                            r.phrase()
                        )),
                    };
                    out.insert((*r).clone(), expansion);
                }
            }
            Err(e) => {
                for r in wanted {
                    out.insert(
                        r.clone(),
                        Expansion::Unavailable(format!("The database could not be read: {e}")),
                    );
                }
            }
        }
    }
    out
}

/// One walk of `db` for up to 64 remotes. `None` for a remote that
/// collected more than [`MAX_RAW`] networks.
fn walk(db: &mut Reader, wanted: &[&Remote]) -> crate::intel::mmdb::Result<Vec<Option<RangeSet>>> {
    let wanted = &wanted[..wanted.len().min(64)];
    let mut sets: Vec<Option<RangeSet>> = wanted.iter().map(|_| Some(RangeSet::new())).collect();
    let mut counts = vec![0usize; wanted.len()];
    db.walk(
        |value| {
            let mut mask = 0u64;
            for (i, r) in wanted.iter().enumerate() {
                if record_is(value, r) {
                    mask |= 1 << i;
                }
            }
            mask
        },
        |mask, ip, prefix| {
            for (i, slot) in sets.iter_mut().enumerate() {
                if mask & (1 << i) == 0 {
                    continue;
                }
                counts[i] += 1;
                if counts[i] > MAX_RAW {
                    *slot = None;
                }
                if let Some(set) = slot {
                    set.push_cidr(ip, prefix);
                }
            }
        },
        MAX_NODES,
    )?;
    Ok(sets)
}

/// Whether a database record belongs to `remote`.
fn record_is(value: &Value, remote: &Remote) -> bool {
    match remote {
        Remote::Country(code) => value
            .path(&["country", "iso_code"])
            .and_then(Value::as_str)
            .is_some_and(|c| c.eq_ignore_ascii_case(code)),
        Remote::Continent(code) => value
            .path(&["continent", "code"])
            .and_then(Value::as_str)
            .is_some_and(|c| c.eq_ignore_ascii_case(code)),
        Remote::Asn(n) => value
            .get("autonomous_system_number")
            .and_then(Value::as_u64)
            .is_some_and(|a| a == u64::from(*n)),
        _ => false,
    }
}

/// Expand host-name remotes from `names` (address → name, from the DNS
/// cache).
pub fn expand_domains(
    remotes: &[Remote],
    names: &HashMap<IpAddr, String>,
) -> HashMap<Remote, Expansion> {
    let mut out = HashMap::new();
    for remote in remotes {
        let Remote::Domain(pattern) = remote else {
            continue;
        };
        let mut set = RangeSet::new();
        for (ip, name) in names {
            if domain_matches(pattern, name) {
                set.push_addr(*ip);
            }
        }
        set.normalize();
        let count = set.v4_ranges().len() + set.v6_ranges().len();
        let expansion = if count == 0 {
            Expansion::Unavailable(
                "No address for this name is in Windows' DNS cache yet. The rule starts \
                 working once a program on this PC looks the name up; until then the first \
                 connection may get through."
                    .to_owned(),
            )
        } else if count > MAX_BLOCK_RANGES {
            Expansion::Unavailable(format!(
                "The name matches {count} addresses; at most {MAX_BLOCK_RANGES} can be used."
            ))
        } else {
            Expansion::Ready(Arc::new(set))
        };
        out.insert(remote.clone(), expansion);
    }
    out
}

/// The remotes of `rules` that need expanding, each once.
pub fn wanted<'a>(rules: impl IntoIterator<Item = &'a super::rule::Rule>) -> Vec<Remote> {
    let mut seen = HashSet::new();
    rules
        .into_iter()
        .filter(|r| r.enabled)
        .filter_map(|r| r.remote.clone())
        .filter(|r| r.needs_expansion() && seen.insert(r.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intel::mmdb::writer::{build, map, text};

    fn record(country: &str, continent: &str) -> Value {
        map(&[
            ("country", map(&[("iso_code", text(country))])),
            ("continent", map(&[("code", text(continent))])),
        ])
    }

    #[test]
    fn countries_and_continents_come_from_one_walk() {
        let dir = std::env::temp_dir().join(format!("wiresight-places-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let city = dir.join(DbKind::City.file_name());
        let bytes = build(
            &[
                ("5.8.0.0/16", record("RU", "EU")),
                ("5.9.0.0/16", record("RU", "EU")),
                ("2.16.0.0/13", record("FR", "EU")),
                ("8.8.8.0/24", record("US", "NA")),
                ("2a02:6b8::/32", record("RU", "EU")),
            ],
            24,
            "DBIP-City-Lite",
        );
        assert!(std::fs::write(&city, bytes).is_ok());
        let sources = Sources::find(Some(&dir));
        assert!(sources.city.is_some() && sources.asn.is_none());
        let remotes = [
            Remote::Country("RU".into()),
            Remote::Continent("EU".into()),
            Remote::Country("JP".into()),
            Remote::Asn(13335),
        ];
        let out = expand_geo(&remotes, &sources);
        let ru = match out.get(&remotes[0]) {
            Some(Expansion::Ready(set)) => set.clone(),
            other => panic!("{other:?}"),
        };
        // Adjacent networks are merged.
        assert_eq!(ru.v4_ranges().len(), 1);
        assert_eq!(ru.v6_ranges().len(), 1);
        assert!(ru.contains("5.9.1.1".parse().unwrap_or(IpAddr::V4(0.into()))));
        assert!(!ru.contains("2.16.0.1".parse().unwrap_or(IpAddr::V4(0.into()))));
        let mut found = Expansions {
            sets: out,
            dns_names: 0,
        };
        assert!(found.contains(
            &remotes[1],
            "2.17.0.1".parse().unwrap_or(IpAddr::V4(0.into()))
        ));
        assert!(!found.contains(
            &remotes[1],
            "8.8.8.8".parse().unwrap_or(IpAddr::V4(0.into()))
        ));
        assert!(matches!(
            found.get(&remotes[2]),
            Some(Expansion::Unavailable(_))
        ));
        // Without the ASN database the rule waits, with a reason.
        let asn = found.problem(&remotes[3]).unwrap_or_default();
        assert!(asn.contains("not downloaded"), "{asn}");
        assert_eq!(found.problem(&Remote::Internet), None);
        found.sets.clear();
        assert!(found.problem(&remotes[0]).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn domains_come_from_the_dns_cache() {
        let names: HashMap<IpAddr, String> = [
            ("93.184.215.14", "example.com"),
            ("93.184.215.15", "www.example.com"),
            ("1.1.1.1", "one.one.one.one"),
            ("2606:2800::1", "cdn.example.com."),
        ]
        .into_iter()
        .filter_map(|(ip, n)| ip.parse().ok().map(|ip| (ip, n.to_owned())))
        .collect();
        let exact = Remote::Domain("example.com".into());
        let all = Remote::Domain(".example.com".into());
        let glob = Remote::Domain("*.one".into());
        let none = Remote::Domain("nothing.test".into());
        let out = expand_domains(
            &[exact.clone(), all.clone(), glob.clone(), none.clone()],
            &names,
        );
        let count = |r: &Remote| match out.get(r) {
            Some(Expansion::Ready(set)) => {
                set.v4_ranges()
                    .iter()
                    .map(|(a, b)| (b - a + 1) as usize)
                    .sum::<usize>()
                    + set.v6_ranges().len()
            }
            _ => 0,
        };
        assert_eq!(count(&exact), 1);
        assert_eq!(count(&all), 3);
        assert_eq!(count(&glob), 1);
        assert!(matches!(out.get(&none), Some(Expansion::Unavailable(_))));
    }

    #[test]
    fn domain_patterns() {
        assert!(domain_matches("example.com", "Example.COM."));
        assert!(!domain_matches("example.com", "www.example.com"));
        assert!(domain_matches(".example.com", "example.com"));
        assert!(domain_matches(".example.com", "a.b.example.com"));
        assert!(!domain_matches(".example.com", "badexample.com"));
        assert!(domain_matches("*.example.com", "a.example.com"));
        assert!(!domain_matches("*.example.com", "example.com"));
        assert!(domain_matches("ads*.example.net", "ads1.example.net"));
        assert!(!domain_matches("ads*.example.net", "xads1.example.net"));
        assert!(domain_matches("*tracker*", "my.tracker.io"));
        let parse = |t: &str| Remote::parse(t);
        assert_eq!(parse("country ru"), Ok(Remote::Country("RU".into())));
        assert_eq!(
            parse("continent Europe"),
            Ok(Remote::Continent("EU".into()))
        );
        assert_eq!(parse("AS13335"), Ok(Remote::Asn(13335)));
        assert_eq!(parse("as 64512"), Ok(Remote::Asn(64512)));
        assert_eq!(
            parse("*.example.com"),
            Ok(Remote::Domain("*.example.com".into()))
        );
        assert_eq!(
            parse(".Example.com"),
            Ok(Remote::Domain(".example.com".into()))
        );
        assert_eq!(
            parse("my-site.example"),
            Ok(Remote::Domain("my-site.example".into()))
        );
        assert_eq!(
            parse("domain localhost"),
            Ok(Remote::Domain("localhost".into()))
        );
        assert!(parse("country RUS").is_err());
        assert!(parse("continent XX").is_err());
        assert!(parse("*").is_err());
        assert!(parse("ex ample.com").is_err());
        for r in [
            Remote::Country("RU".into()),
            Remote::Continent("EU".into()),
            Remote::Asn(13335),
            Remote::Domain("example.com".into()),
            Remote::Domain(".example.com".into()),
            Remote::Domain("my-site.example".into()),
        ] {
            assert_eq!(parse(&r.text()), Ok(r.clone()), "{r:?}");
        }
    }
}
