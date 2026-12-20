//! Threat lists: published lists of addresses and host names known for
//! attacks, botnets, spam operations or malware, downloaded only when the
//! user turns a list on.
//!
//! - [`FEEDS`]: the lists Wiresight knows, with their provider, terms and
//!   attribution. No list data ships with Wiresight; each is downloaded
//!   from its provider over HTTPS.
//! - [`parse`]: reading downloads as hostile input.
//! - [`ThreatIndex`]: "is this address or name on a list, and which?".
//! - [`FeedService`]: the background thread that downloads on schedule,
//!   keeps copies under the data folder and builds the index.

pub mod custom;
pub mod parse;
mod service;

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::ranges::RangeSet;
use super::rule::Remote;

pub use service::FeedService;

/// What a list holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Addresses and networks (also JSON lines with a `cidr` field).
    Addresses,
    /// Host names, in hosts-file form.
    HostNames,
}

/// A list Wiresight can download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Feed {
    /// Stable identifier, used for settings and file names.
    pub id: &'static str,
    pub name: &'static str,
    pub provider: &'static str,
    /// Downloaded in turn and read as one list.
    pub urls: &'static [&'static str],
    /// The provider's page about the list.
    pub home: &'static str,
    /// Licence or terms of use, in a few words.
    pub licence: &'static str,
    /// Where the terms are published.
    pub terms_url: &'static str,
    /// Credit the provider asks for, shown wherever the list is used.
    pub attribution: &'static str,
    /// What is on the list, in plain words.
    pub contents: &'static str,
    /// Things to know before relying on it.
    pub caveat: &'static str,
    pub format: Format,
    /// Hours between updates unless the user picks otherwise.
    pub default_hours: u32,
    /// The provider asks for no more than one download per this many hours.
    pub min_hours: u32,
    /// Largest download accepted, in bytes, for all URLs together.
    pub max_bytes: u64,
    /// Largest number of entries kept.
    pub max_entries: usize,
    /// An empty list is a normal state (nothing currently active).
    pub may_be_empty: bool,
}

impl Feed {
    pub fn can_block(&self) -> bool {
        self.format == Format::Addresses
    }

    /// Host names contacted when downloading, for the settings text.
    pub fn hosts(&self) -> Vec<&'static str> {
        let mut hosts: Vec<&'static str> = self
            .urls
            .iter()
            .filter_map(|u| u.strip_prefix("https://"))
            .filter_map(|rest| rest.split('/').next())
            .collect();
        hosts.dedup();
        hosts
    }
}

/// Every list Wiresight offers, in the order they are applied (the first
/// lists keep their entries if the block limit is reached). All are off
/// until the user turns them on.
pub const FEEDS: [Feed; 5] = [
    Feed {
        id: "spamhaus-drop",
        name: "Spamhaus DROP",
        provider: "The Spamhaus Project",
        urls: &[
            "https://www.spamhaus.org/drop/drop_v4.json",
            "https://www.spamhaus.org/drop/drop_v6.json",
        ],
        home: "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
        licence: "Free to use, including in products, with credit to Spamhaus; the data stays \
                  Spamhaus's copyright and is not redistributed by Wiresight",
        terms_url: "https://www.spamhaus.org/drop/terms/",
        attribution: "Spamhaus DROP list, \u{a9} The Spamhaus Project SLU, \
                      https://www.spamhaus.org/drop/",
        contents: "Networks hijacked or run by spammers and cyber-criminals (\"Don't Route Or \
                   Peer\"). Nothing legitimate should be reached there. About 1,800 IPv4 and \
                   100 IPv6 networks.",
        caveat: "Very few false alarms; the safest list to block.",
        format: Format::Addresses,
        default_hours: 24,
        min_hours: 1,
        max_bytes: 2 * 1024 * 1024,
        max_entries: 50_000,
        may_be_empty: false,
    },
    Feed {
        id: "feodo",
        name: "Feodo Tracker botnet servers",
        provider: "abuse.ch",
        urls: &["https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"],
        home: "https://feodotracker.abuse.ch/blocklist/",
        licence: "CC0 (no restrictions), per the abuse.ch terms of use",
        terms_url: "https://abuse.ch/terms-of-use/",
        attribution: "Feodo Tracker by abuse.ch, https://feodotracker.abuse.ch/",
        contents: "Command servers of banking-trojan and loader botnets (Emotet, Dridex, \
                   QakBot and others) that are active now.",
        caveat: "Often almost empty since police take-downs; a match is serious.",
        format: Format::Addresses,
        default_hours: 6,
        min_hours: 1,
        max_bytes: 1024 * 1024,
        max_entries: 50_000,
        may_be_empty: true,
    },
    Feed {
        id: "cins-army",
        name: "CINS Army",
        provider: "Sentinel IPS (Collective Intelligence Network Security)",
        urls: &["https://cinsscore.com/list/ci-badguys.txt"],
        home: "https://cinsscore.com/",
        licence: "Free; the provider says it may be used in any way you see fit",
        terms_url: "https://cinsscore.com/",
        attribution: "CINS Army list by Sentinel IPS, https://cinsscore.com/",
        contents: "The 15,000 addresses with the worst recent record for attacks and scans \
                   seen by Sentinel IPS sensors.",
        caveat: "Mostly attackers knocking on the door, so it matters more for incoming \
                 connections. Addresses are sometimes shared or reassigned.",
        format: Format::Addresses,
        default_hours: 24,
        min_hours: 6,
        max_bytes: 4 * 1024 * 1024,
        max_entries: 50_000,
        may_be_empty: false,
    },
    Feed {
        id: "blocklist-de",
        name: "blocklist.de attackers",
        provider: "blocklist.de",
        urls: &["https://lists.blocklist.de/lists/all.txt"],
        home: "https://www.blocklist.de/en/export.html",
        licence: "Free to download; provided as is, at your own risk",
        terms_url: "https://www.blocklist.de/en/terms.html",
        attribution: "blocklist.de, https://www.blocklist.de/",
        contents: "Addresses that attacked blocklist.de's servers (SSH, mail, web, FTP \
                   logins and more) in the last 48 hours. About 25,000 addresses.",
        caveat: "Changes quickly and includes home connections whose addresses are later \
                 given to someone else; more false alarms than the others.",
        format: Format::Addresses,
        default_hours: 24,
        min_hours: 12,
        max_bytes: 8 * 1024 * 1024,
        max_entries: 100_000,
        may_be_empty: false,
    },
    Feed {
        id: "stevenblack-hosts",
        name: "StevenBlack unified hosts (names)",
        provider: "Steven Black and the sources it combines",
        urls: &["https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"],
        home: "https://github.com/StevenBlack/hosts",
        licence: "MIT for the combined file; parts come from sources with their own terms, \
                  some for non-commercial use only (such as Dan Pollock's and MVPS hosts \
                  files), which a personal download meets",
        terms_url: "https://github.com/StevenBlack/hosts#sources-of-hosts-data-unified-in-this-variant",
        attribution: "StevenBlack/hosts, https://github.com/StevenBlack/hosts, with data from \
                      AdAway, Dan Pollock (someonewhocares.org), MVPS, KADhosts, Tiuxo and \
                      others under their own licences",
        contents: "About 90,000 host names of advertising, tracking and malware sites. \
                   Matched against the names Wiresight shows for connections; used to mark \
                   and alert, never to edit the Windows hosts file.",
        caveat: "Mostly ads and trackers rather than threats, so alerts are off by default.",
        format: Format::HostNames,
        default_hours: 168,
        min_hours: 24,
        max_bytes: 12 * 1024 * 1024,
        max_entries: 400_000,
        may_be_empty: false,
    },
];

pub fn feed(id: &str) -> Option<&'static Feed> {
    if id == custom::CUSTOM.id {
        return Some(&custom::CUSTOM);
    }
    if id == crate::crowdsec::LAPI.id {
        return Some(&crate::crowdsec::LAPI);
    }
    if id == crate::crowdsec::BLOCKLIST.id {
        return Some(&crate::crowdsec::BLOCKLIST);
    }
    FEEDS.iter().find(|f| f.id == id)
}

/// Most address ranges turned into block filters, over all lists. Each
/// filter holds [`super::plan::THREAT_CHUNK`] ranges, so this is at most a
/// few hundred filters.
pub const MAX_BLOCK_RANGES: usize = 40_000;

/// What the user chose for one list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FeedChoice {
    /// Download and use the list.
    pub on: bool,
    /// Raise an alert when a program connects to a listed address or name.
    pub alert: bool,
    /// Block listed addresses with the firewall (address lists only).
    pub block: bool,
    /// Hours between updates; 0 means the list's default.
    pub every_hours: u32,
}

impl Default for FeedChoice {
    fn default() -> Self {
        FeedChoice {
            on: false,
            alert: true,
            block: false,
            every_hours: 0,
        }
    }
}

/// Threat-list settings, saved with the firewall settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Choices by list ID; lists not named here use [`Settings::choice`]'s
    /// defaults (off).
    pub lists: BTreeMap<String, FeedChoice>,
    /// Addresses or networks never blocked or alerted on, whatever the
    /// lists say (the [`Remote::parse`] forms).
    pub exceptions: Vec<String>,
    /// Your own list's file; its choices are under [`custom::CUSTOM`]'s ID.
    /// Empty means the default under Documents.
    pub custom_path: String,
    /// A CrowdSec console blocklist integration's address; its choices
    /// are under [`crate::crowdsec::BLOCKLIST`]'s ID and its login is in
    /// the Credential Manager.
    pub crowdsec_url: String,
}

impl Settings {
    pub fn choice(&self, feed: &Feed) -> FeedChoice {
        self.lists.get(feed.id).copied().unwrap_or(FeedChoice {
            // Name lists are mostly ads: mark only, unless asked.
            alert: feed.format == Format::Addresses,
            // The local engine link exists to block what the engine bans.
            block: feed.id == crate::crowdsec::LAPI.id,
            ..FeedChoice::default()
        })
    }

    pub fn set_choice(&mut self, feed: &Feed, choice: FeedChoice) {
        self.lists.insert(feed.id.to_owned(), choice);
    }

    /// Hours between updates for `feed`, within what the provider allows.
    pub fn interval_hours(&self, feed: &Feed) -> u32 {
        let chosen = self.choice(feed).every_hours;
        let hours = if chosen == 0 {
            feed.default_hours
        } else {
            chosen
        };
        hours.clamp(feed.min_hours.max(1), 24 * 30)
    }

    /// The exceptions that parse, as a set.
    pub fn exception_set(&self) -> RangeSet {
        let mut set = RangeSet::new();
        for text in &self.exceptions {
            match Remote::parse(text) {
                Ok(Remote::Address(a)) => set.push_addr(a),
                Ok(Remote::Network { addr, prefix }) => set.push_cidr(addr, prefix),
                Ok(Remote::Range { first, last }) => set.push_range(first, last),
                Ok(_) | Err(_) => {}
            }
        }
        set.normalize();
        set
    }

    /// Whether any downloaded list is on (your own list is not counted).
    pub fn any_on(&self) -> bool {
        FEEDS.iter().any(|f| self.choice(f).on)
    }

    /// Your own list's file.
    pub fn custom_file(&self) -> std::path::PathBuf {
        let typed = self.custom_path.trim().trim_matches('"');
        if typed.is_empty() {
            custom::default_path()
        } else {
            std::path::PathBuf::from(typed)
        }
    }
}

/// How a list is doing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FeedStatus {
    /// Unix time of the last download attempt.
    pub last_try: Option<u64>,
    /// Unix time of the last download that worked (or found no change).
    pub last_ok: Option<u64>,
    /// The provider's `Last-Modified` header, sent back to skip unchanged
    /// downloads.
    pub last_modified: Option<String>,
    /// Entries (addresses, networks or names) on the list.
    pub entries: usize,
    /// IPv4 addresses covered.
    pub addresses: u64,
    /// Size of the saved copy, in bytes.
    pub bytes: u64,
    /// Entries dropped because they named private or reserved addresses.
    pub private: usize,
    /// Lines that could not be read.
    pub skipped: usize,
    pub error: Option<String>,
    /// The provider refused the download (gone, forbidden, too many
    /// requests); automatic updates wait until the user asks again.
    pub paused: bool,
    /// A copy is saved and loaded.
    pub loaded: bool,
    /// A download is running now.
    #[serde(skip)]
    pub downloading: bool,
}

/// A list's entries, ready for lookups.
#[derive(Debug, Clone, Default)]
pub struct ListData {
    pub ranges: RangeSet,
    pub domains: HashSet<String>,
    /// Names that also cover everything under them (your own list only).
    pub suffixes: HashSet<String>,
}

impl ListData {
    /// Whether the clean host name `host` is on the list.
    fn names(&self, host: &str) -> bool {
        if self.domains.contains(host) {
            return true;
        }
        if self.suffixes.is_empty() {
            return false;
        }
        let mut rest = host;
        loop {
            if self.suffixes.contains(rest) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, parent)) => rest = parent,
                None => return false,
            }
        }
    }
}

/// One list in the index.
#[derive(Debug, Clone)]
struct Indexed {
    feed: &'static Feed,
    choice: FeedChoice,
    data: Arc<ListData>,
}

/// A list an address or name was found on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit {
    pub feed: &'static Feed,
    /// Found by host name rather than address.
    pub by_name: bool,
    /// The user wants an alert for this list.
    pub alert: bool,
    /// The user has this list blocked.
    pub block: bool,
}

/// Lookups over every list that is on and loaded.
#[derive(Debug, Clone, Default)]
pub struct ThreatIndex {
    lists: Vec<Indexed>,
    exceptions: RangeSet,
}

impl ThreatIndex {
    pub fn new(
        lists: impl IntoIterator<Item = (&'static Feed, FeedChoice, Arc<ListData>)>,
        exceptions: RangeSet,
    ) -> ThreatIndex {
        ThreatIndex {
            lists: lists
                .into_iter()
                .filter(|(_, choice, _)| choice.on)
                .map(|(feed, choice, data)| Indexed { feed, choice, data })
                .collect(),
            exceptions,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.lists.is_empty()
    }

    /// Lists that name `ip` or `host`. Exceptions are never reported.
    pub fn lookup(&self, ip: Option<IpAddr>, host: Option<&str>) -> Vec<Hit> {
        if ip.is_some_and(|ip| self.exceptions.contains(ip)) {
            return Vec::new();
        }
        let host = host.and_then(parse::clean_domain);
        self.lists
            .iter()
            .filter_map(|list| {
                let by_ip = ip.is_some_and(|ip| list.data.ranges.contains(ip));
                let by_name = !by_ip && host.as_deref().is_some_and(|h| list.data.names(h));
                (by_ip || by_name).then_some(Hit {
                    feed: list.feed,
                    by_name,
                    alert: list.choice.alert,
                    block: list.choice.block && list.feed.can_block(),
                })
            })
            .collect()
    }

    /// Names of the lists that name `ip` or `host`, joined for a table cell.
    pub fn names(&self, ip: Option<IpAddr>, host: Option<&str>) -> String {
        self.lookup(ip, host)
            .iter()
            .map(|h| h.feed.name)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Addresses to block, merged over every list set to block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockSet {
    pub ranges: RangeSet,
    /// Ranges left out because of [`MAX_BLOCK_RANGES`].
    pub dropped: usize,
    /// IDs of the lists that contributed.
    pub feeds: Vec<&'static str>,
}

/// The block set for these lists: merged in [`FEEDS`] order, private
/// space and the user's exceptions taken out, capped.
pub fn block_set<'a>(
    lists: impl IntoIterator<Item = (&'static Feed, &'a ListData)>,
    exceptions: &RangeSet,
) -> BlockSet {
    let never = RangeSet::never_listed();
    let mut out = BlockSet::default();
    for (feed, data) in lists {
        if !feed.can_block() || data.ranges.is_empty() {
            continue;
        }
        let mut merged = out.ranges.clone();
        merged.extend(&data.ranges);
        merged = merged.without(&never).without(exceptions);
        if merged.len() > MAX_BLOCK_RANGES {
            // Keep what earlier lists gave, then as much of this one as fits.
            let mut part = data.ranges.without(&never).without(exceptions);
            let room = MAX_BLOCK_RANGES.saturating_sub(out.ranges.len());
            out.dropped += part.truncate(room);
            out.ranges.extend(&part);
            out.dropped += out.ranges.truncate(MAX_BLOCK_RANGES);
        } else {
            out.ranges = merged;
        }
        out.feeds.push(feed.id);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    }

    fn data(addresses: &[&str], domains: &[&str]) -> Arc<ListData> {
        let mut ranges = RangeSet::new();
        for a in addresses {
            match a.split_once('/') {
                Some((x, p)) => ranges.push_cidr(ip(x), p.parse().unwrap_or(32)),
                None => ranges.push_addr(ip(a)),
            }
        }
        ranges.normalize();
        Arc::new(ListData {
            ranges,
            domains: domains.iter().map(|d| (*d).to_owned()).collect(),
            suffixes: HashSet::new(),
        })
    }

    #[test]
    fn catalogue_is_sound() {
        let mut ids = HashSet::new();
        for f in &FEEDS {
            assert!(ids.insert(f.id));
            assert!(!f.urls.is_empty());
            assert!(f.urls.iter().all(|u| u.starts_with("https://")), "{}", f.id);
            assert!(f.min_hours >= 1 && f.default_hours >= f.min_hours);
            assert!(!f.attribution.is_empty() && !f.licence.is_empty());
            assert!(f.max_bytes > 0 && f.max_entries > 0);
            assert!(
                f.id.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            );
        }
        assert_eq!(
            feed("spamhaus-drop").map(Feed::hosts),
            Some(vec!["www.spamhaus.org"])
        );
    }

    #[test]
    fn settings_default_off_and_clamp_intervals() {
        let mut s = Settings::default();
        let spamhaus = &FEEDS[0];
        let hosts = &FEEDS[4];
        assert!(!s.choice(spamhaus).on);
        assert!(s.choice(spamhaus).alert);
        assert!(!s.choice(hosts).alert);
        assert!(!s.any_on());
        assert_eq!(s.interval_hours(spamhaus), 24);
        s.set_choice(
            hosts,
            FeedChoice {
                on: true,
                every_hours: 1,
                ..FeedChoice::default()
            },
        );
        // StevenBlack asks for no more than daily.
        assert_eq!(s.interval_hours(hosts), 24);
        assert!(s.any_on());
        s.exceptions = vec!["1.2.3.4".into(), "5.6.0.0/16".into(), "junk".into()];
        let ex = s.exception_set();
        assert!(ex.contains(ip("1.2.3.4")) && ex.contains(ip("5.6.7.8")));
        let json = serde_json::to_string(&s).unwrap_or_default();
        let back: Settings = serde_json::from_str(&json).unwrap_or_default();
        assert_eq!(back, s);
    }

    #[test]
    fn index_finds_lists_by_address_and_name() {
        let on = FeedChoice {
            on: true,
            alert: true,
            block: true,
            every_hours: 0,
        };
        let mut exceptions = RangeSet::new();
        exceptions.push_addr(ip("6.6.6.7"));
        exceptions.normalize();
        let index = ThreatIndex::new(
            [
                (&FEEDS[0], on, data(&["6.6.6.0/24"], &[])),
                (&FEEDS[2], on, data(&["6.6.6.6"], &[])),
                (
                    &FEEDS[3],
                    FeedChoice { on: false, ..on },
                    data(&["6.6.6.6"], &[]),
                ),
                (&FEEDS[4], on, data(&[], &["ads.example.com"])),
            ],
            exceptions,
        );
        let hits = index.lookup(Some(ip("6.6.6.6")), None);
        assert_eq!(
            hits.iter().map(|h| h.feed.id).collect::<Vec<_>>(),
            vec!["spamhaus-drop", "cins-army"]
        );
        assert!(hits.iter().all(|h| h.block && !h.by_name));
        assert!(index.lookup(Some(ip("6.6.6.7")), None).is_empty());
        assert!(index.lookup(Some(ip("8.8.8.8")), None).is_empty());
        let by_name = index.lookup(Some(ip("8.8.8.8")), Some("ADS.example.com."));
        assert_eq!(by_name.len(), 1);
        assert!(by_name[0].by_name);
        // Name lists never block.
        assert!(!by_name[0].block);
        assert_eq!(
            index.names(Some(ip("6.6.6.6")), None),
            "Spamhaus DROP, CINS Army"
        );
    }

    #[test]
    fn block_set_merges_and_caps() {
        let a = data(&["6.6.6.0/24", "10.0.0.0/8"], &[]);
        let b = data(&["6.6.7.0/24", "7.7.7.7"], &[]);
        let names = data(&[], &["x.example"]);
        let mut exceptions = RangeSet::new();
        exceptions.push_addr(ip("7.7.7.7"));
        exceptions.normalize();
        let set = block_set(
            [(&FEEDS[0], &*a), (&FEEDS[2], &*b), (&FEEDS[4], &*names)],
            &exceptions,
        );
        assert_eq!(set.feeds, vec!["spamhaus-drop", "cins-army"]);
        // 6.6.6.0/24 and 6.6.7.0/24 touch and merge; 10/8 and 7.7.7.7 go.
        assert_eq!(set.ranges.len(), 1);
        assert!(set.ranges.contains(ip("6.6.7.255")));
        assert!(!set.ranges.contains(ip("10.1.1.1")));
        assert!(!set.ranges.contains(ip("7.7.7.7")));
        assert_eq!(set.dropped, 0);

        // Over the cap: the first list keeps everything, the second fills
        // the rest.
        let mut big = RangeSet::new();
        for i in 0..(MAX_BLOCK_RANGES as u32 + 10) {
            // Every other address, so nothing merges.
            big.push_addr(IpAddr::V4((0x0B00_0000 + i * 2).into()));
        }
        big.normalize();
        let big = ListData {
            ranges: big,
            domains: HashSet::new(),
            suffixes: HashSet::new(),
        };
        let capped = block_set([(&FEEDS[0], &*a), (&FEEDS[2], &big)], &RangeSet::new());
        assert_eq!(capped.ranges.len(), MAX_BLOCK_RANGES);
        assert_eq!(capped.dropped, 11);
        assert!(capped.ranges.contains(ip("6.6.6.1")));
    }
}
