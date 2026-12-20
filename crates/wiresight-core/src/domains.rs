//! Domain heuristics: names that look machine-generated.
//!
//! Some malware finds its control server by trying names generated from a
//! seed (a "domain generation algorithm"), and DNS tunnels carry data in
//! long, random-looking labels under one domain. Both leave a trail of odd
//! names. The checks here look at the host names one program connected to
//! and raise a warning sign when several of them look random.
//!
//! Content delivery networks also use random-looking labels
//! (`d1x2y3z4.cloudfront.net`), so names under well-known CDN and cloud
//! domains are left out, and one odd name is never enough.

use std::collections::{BTreeMap, BTreeSet};

use crate::rules::{Finding, RuleId, Severity};

/// Random-looking names, across several domains, needed for a warning.
pub const MIN_RANDOM_NAMES: usize = 6;
/// Different domains those names must spread over (generated names rarely
/// share a domain).
pub const MIN_RANDOM_DOMAINS: usize = 3;
/// Different names under one domain needed before a tunnel is suspected.
pub const MIN_TUNNEL_NAMES: usize = 15;
/// Labels at least this long count as "long" for tunnel detection.
const LONG_LABEL: usize = 24;

/// Domains whose subdomains are random by design: content delivery
/// networks, cloud hosting and push services.
const CDN_DOMAINS: &[&str] = &[
    "1e100.net",
    "aaplimg.com",
    "akadns.net",
    "akamai.net",
    "akamaiedge.net",
    "akamaihd.net",
    "akamaized.net",
    "amazonaws.com",
    "apple-dns.net",
    "azure.com",
    "azureedge.net",
    "azurefd.net",
    "b-cdn.net",
    "cdn77.org",
    "cdninstagram.com",
    "cloudapp.net",
    "cloudflare.net",
    "cloudfront.net",
    "doubleclick.net",
    "dropboxusercontent.com",
    "edgecastcdn.net",
    "edgekey.net",
    "edgesuite.net",
    "elasticbeanstalk.com",
    "fastly.net",
    "fastlylb.net",
    "fbcdn.net",
    "footprint.net",
    "googleapis.com",
    "googlesyndication.com",
    "googleusercontent.com",
    "googlevideo.com",
    "gstatic.com",
    "gvt1.com",
    "gvt2.com",
    "herokuapp.com",
    "icloud-content.com",
    "llnwd.net",
    "msedge.net",
    "office.net",
    "trafficmanager.net",
    "twimg.com",
    "windows.net",
    "windowsupdate.com",
    "ytimg.com",
];

/// Two-part public suffixes, so `example.co.uk` is one domain.
const SECOND_LEVEL: &[&str] = &[
    "ac.uk", "co.id", "co.il", "co.in", "co.jp", "co.kr", "co.nz", "co.uk", "co.za", "com.ar",
    "com.au", "com.br", "com.cn", "com.hk", "com.mx", "com.sg", "com.tr", "com.tw", "gov.uk",
    "ne.jp", "net.au", "or.jp", "org.au", "org.uk",
];

/// A host name in lower case, without a trailing dot, or `None` for
/// anything that is not a plausible DNS name (an address, a single label).
fn clean(name: &str) -> Option<String> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.len() > 253
        || !name.contains('.')
        || name.parse::<std::net::IpAddr>().is_ok()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
        || name.split('.').any(str::is_empty)
    {
        return None;
    }
    Some(name)
}

/// How many trailing labels make up the public suffix.
fn suffix_labels(labels: &[&str]) -> usize {
    if labels.len() >= 3 {
        let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
        if SECOND_LEVEL.contains(&last_two.as_str()) {
            return 2;
        }
    }
    1
}

/// The registrable domain, such as `example.com` for `a.b.example.com`.
pub fn registrable_domain(name: &str) -> String {
    let labels: Vec<&str> = name.split('.').collect();
    let keep = (suffix_labels(&labels) + 1).min(labels.len());
    labels[labels.len() - keep..].join(".")
}

fn under(name: &str, domain: &str) -> bool {
    name == domain
        || (name.len() > domain.len()
            && name.ends_with(domain)
            && name.as_bytes()[name.len() - domain.len() - 1] == b'.')
}

/// Under a well-known CDN or cloud domain.
pub fn is_cdn_name(name: &str) -> bool {
    CDN_DOMAINS.iter().any(|d| under(name, d))
}

/// Shannon entropy in bits per character.
fn entropy(text: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in text.bytes() {
        counts[usize::from(b)] += 1;
    }
    let len = text.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / len;
            -p * p.log2()
        })
        .sum()
}

fn is_vowel(b: u8) -> bool {
    matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y')
}

/// Longest run of consonant letters.
fn consonant_run(label: &str) -> usize {
    let mut best = 0;
    let mut run = 0;
    for b in label.bytes() {
        if b.is_ascii_alphabetic() && !is_vowel(b) {
            run += 1;
            best = best.max(run);
        } else {
            run = 0;
        }
    }
    best
}

/// Whether one DNS label looks machine-generated.
pub fn looks_random(label: &str) -> bool {
    let text: String = label.chars().filter(char::is_ascii_alphanumeric).collect();
    let len = text.len();
    if len < 8 {
        return false;
    }
    let letters = text.bytes().filter(u8::is_ascii_alphabetic).count();
    let digits = len - letters;
    let vowels = text.bytes().filter(|&b| is_vowel(b)).count();
    let switches = text
        .as_bytes()
        .windows(2)
        .filter(|w| w[0].is_ascii_digit() != w[1].is_ascii_digit())
        .count();
    // Hex strings (hashes, ids): random when long and mixing digits in.
    let hex = text.bytes().all(|b| b.is_ascii_hexdigit());
    if hex && digits > 0 && letters > 0 && len >= 16 {
        return true;
    }
    (len >= 12 && entropy(&text) >= 3.6 && digits > 0)
        || (len >= 14 && entropy(&text) >= 3.7)
        || consonant_run(&text) >= 6
        || (len >= 10 && switches >= 5)
        || (len >= 10 && letters >= 8 && (vowels as f64) < 0.12 * letters as f64)
}

/// The labels of `name` that are not the public suffix.
fn own_labels(name: &str) -> Vec<&str> {
    let labels: Vec<&str> = name.split('.').collect();
    let suffix = suffix_labels(&labels);
    labels[..labels.len().saturating_sub(suffix)].to_vec()
}

/// What the domain heuristics make of one program's names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NameReport {
    /// Names with a random-looking label, outside CDN domains.
    pub random: Vec<String>,
    /// Distinct registrable domains among `random`.
    pub random_domains: usize,
    /// A domain with many different names under it, most of them odd: the
    /// domain, the number of names, and some examples.
    pub tunnel: Option<(String, usize, Vec<String>)>,
}

/// Look at the host names one program used.
pub fn examine_names<'a>(names: impl IntoIterator<Item = &'a str>) -> NameReport {
    let names: BTreeSet<String> = names.into_iter().filter_map(clean).collect();
    let mut report = NameReport::default();
    let mut domains = BTreeSet::new();
    let mut by_domain: BTreeMap<String, Vec<&String>> = BTreeMap::new();
    for name in &names {
        if is_cdn_name(name) {
            continue;
        }
        let domain = registrable_domain(name);
        if own_labels(name).iter().any(|l| looks_random(l)) {
            report.random.push(name.clone());
            domains.insert(domain.clone());
        }
        if name != &domain {
            by_domain.entry(domain).or_default().push(name);
        }
    }
    report.random_domains = domains.len();
    report.tunnel = by_domain
        .into_iter()
        .filter(|(_, list)| list.len() >= MIN_TUNNEL_NAMES)
        .filter_map(|(domain, list)| {
            let odd: Vec<&String> = list
                .iter()
                .copied()
                .filter(|n| {
                    let first = n.split('.').next().unwrap_or_default();
                    first.len() >= LONG_LABEL || looks_random(first)
                })
                .collect();
            (odd.len() * 2 >= list.len()).then(|| {
                let examples = odd.iter().take(3).map(|s| (*s).clone()).collect();
                (domain, list.len(), examples)
            })
        })
        .max_by_key(|(_, count, _)| *count);
    report
}

/// The warning sign for one program's host names, if they call for one.
pub fn random_names_finding<'a>(names: impl IntoIterator<Item = &'a str>) -> Option<Finding> {
    let report = examine_names(names);
    if let Some((domain, count, examples)) = &report.tunnel {
        return Some(Finding {
            rule: RuleId::RandomLookingNames,
            severity: Severity::Warning,
            title: "Many odd names under one domain".into(),
            detail: format!(
                "This program looked up {count} different names under {domain}, most of them \
                 long or random-looking, such as {}. Data can be hidden inside DNS lookups \
                 this way (a DNS tunnel). Some security and telemetry tools do the same.",
                examples.join(", ")
            ),
        });
    }
    if report.random.len() >= MIN_RANDOM_NAMES && report.random_domains >= MIN_RANDOM_DOMAINS {
        let examples: Vec<&str> = report.random.iter().take(3).map(String::as_str).collect();
        return Some(Finding {
            rule: RuleId::RandomLookingNames,
            severity: Severity::Warning,
            title: "Looks up random-looking names".into(),
            detail: format!(
                "This program connected to {} names that look machine-generated, across {} \
                 domains, such as {}. Some malware finds its control server this way; some ad \
                 and tracking services also use generated names.",
                report.random.len(),
                report.random_domains,
                examples.join(", ")
            ),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Names a normal browsing session produces.
    const EVERYDAY: &[&str] = &[
        "www.google.com",
        "login.microsoftonline.com",
        "outlook.office365.com",
        "github.com",
        "avatars.githubusercontent.com",
        "news.bbc.co.uk",
        "static.xx.fbcdn.net",
        "d3c3cq33003psk.cloudfront.net",
        "e6858.dscx.akamaiedge.net",
        "a1b2c3d4e5f60718293a4b5c6d7e8f90.cloudfront.net",
        "rr3---sn-4g5e6nzz.googlevideo.com",
        "f9a8b7c6d5e4f3a2b1c0.akamaized.net",
        "settings-win.data.microsoft.com",
        "v10.events.data.microsoft.com",
        "update.googleapis.com",
        "safebrowsing.googleapis.com",
        "strengths.example.com",
        "ctldl.windowsupdate.com",
        "1drv.ms",
        "spclient.wg.spotify.com",
    ];

    /// Generated names, in the style of known DGA families.
    const GENERATED: &[&str] = &[
        "xkqjzpwlmnvb.com",
        "qwrtzpkdmnbv.net",
        "a8f3k2j9x7q1.org",
        "zxcvbnmlkjhg.info",
        "bfqkwxzrtyplm.biz",
        "pzkqxvbnmwrt.ru",
        "lkjhgfdsazxcvb.com",
    ];

    #[test]
    fn everyday_names_are_not_flagged() {
        assert!(random_names_finding(EVERYDAY.iter().copied()).is_none());
        let report = examine_names(EVERYDAY.iter().copied());
        assert!(report.random.len() < 2, "{:?}", report.random);
    }

    #[test]
    fn cdn_labels_are_ignored() {
        assert!(is_cdn_name("d3c3cq33003psk.cloudfront.net"));
        assert!(!is_cdn_name("cloudfront.net.evil.com"));
        let names: Vec<String> = (0..40)
            .map(|i| format!("{:032x}.cloudfront.net", i * 7_919_u64 + 0xdead_beef))
            .collect();
        assert!(random_names_finding(names.iter().map(String::as_str)).is_none());
    }

    #[test]
    fn generated_names_are_flagged() {
        for name in GENERATED {
            let label = name.split('.').next().unwrap_or_default();
            assert!(looks_random(label), "{label}");
        }
        let mixed = EVERYDAY.iter().chain(GENERATED).copied();
        let finding = random_names_finding(mixed).expect("finding");
        assert_eq!(finding.rule, RuleId::RandomLookingNames);
        assert!(finding.detail.contains("machine-generated"));
    }

    #[test]
    fn one_or_two_odd_names_are_not_enough() {
        let few = EVERYDAY.iter().chain(&GENERATED[..2]).copied();
        assert!(random_names_finding(few).is_none());
    }

    #[test]
    fn tunnels_are_flagged() {
        let names: Vec<String> = (0..30)
            .map(|i| {
                format!(
                    "{:x}a9q{:x}zk3v8w2t7.{i}.t.tunnel-example.com",
                    i * 104_729,
                    i
                )
            })
            .collect();
        let finding = random_names_finding(names.iter().map(String::as_str)).expect("finding");
        assert!(
            finding.detail.contains("tunnel-example.com"),
            "{}",
            finding.detail
        );

        // Many ordinary subdomains of one site are fine.
        let shop: Vec<String> = (0..30).map(|i| format!("store{i}.shop.example")).collect();
        assert!(random_names_finding(shop.iter().map(String::as_str)).is_none());
    }

    #[test]
    fn domains_and_suffixes() {
        assert_eq!(registrable_domain("a.b.example.com"), "example.com");
        assert_eq!(registrable_domain("news.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(registrable_domain("example.com"), "example.com");
        assert_eq!(clean("1.2.3.4"), None);
        assert_eq!(clean("localhost"), None);
        assert_eq!(clean("Example.COM."), Some("example.com".into()));
    }

    #[test]
    fn words_are_not_random() {
        for label in [
            "strengths",
            "login",
            "microsoftonline",
            "githubusercontent",
            "settings-win",
            "wordpress",
            "telemetry",
            "productivity",
        ] {
            assert!(!looks_random(label), "{label}");
        }
    }
}
