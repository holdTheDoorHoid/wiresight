//! A best guess at what kind of network an address belongs to, from its
//! AS number and the name of the organisation that runs it.

use serde::{Deserialize, Serialize};

/// What kind of network runs an address. A hint, not a fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NetworkKind {
    /// Rented servers: cloud platforms, hosting and data centres.
    Hosting,
    /// Content delivery networks that serve websites and downloads from
    /// nearby copies.
    Cdn,
    /// A large online service's own network (Google, Microsoft, Apple…).
    Service,
    /// An internet provider for homes, offices or phones.
    Isp,
    /// Universities and research networks.
    Education,
    Unknown,
}

impl NetworkKind {
    pub fn label(self) -> &'static str {
        match self {
            NetworkKind::Hosting => "Cloud / hosting",
            NetworkKind::Cdn => "Content delivery network",
            NetworkKind::Service => "Online service",
            NetworkKind::Isp => "Internet provider",
            NetworkKind::Education => "University / research",
            NetworkKind::Unknown => "Unknown",
        }
    }

    pub fn explain(self) -> &'static str {
        match self {
            NetworkKind::Hosting => {
                "Rented servers in a data centre. Anyone can run a service here, so the \
                 owner of the network is not the owner of the server."
            }
            NetworkKind::Cdn => {
                "Serves websites, updates and downloads from a copy near you on behalf of \
                 many companies. The network name says little about which site it is."
            }
            NetworkKind::Service => {
                "The network of a large online company, run for its own services."
            }
            NetworkKind::Isp => {
                "Gives homes, offices or phones their internet access. A connection here \
                 usually goes to someone's device rather than a server."
            }
            NetworkKind::Education => "A university or research network.",
            NetworkKind::Unknown => "Not enough information to tell.",
        }
    }
}

/// Well-known AS numbers.
const KNOWN: &[(u32, NetworkKind)] = &[
    // Cloud and hosting.
    (16509, NetworkKind::Hosting),  // Amazon (AWS)
    (14618, NetworkKind::Hosting),  // Amazon (AWS)
    (8987, NetworkKind::Hosting),   // Amazon
    (396982, NetworkKind::Hosting), // Google Cloud
    (14061, NetworkKind::Hosting),  // DigitalOcean
    (16276, NetworkKind::Hosting),  // OVH
    (24940, NetworkKind::Hosting),  // Hetzner
    (63949, NetworkKind::Hosting),  // Akamai Connected Cloud (Linode)
    (20473, NetworkKind::Hosting),  // Vultr (Choopa)
    (31898, NetworkKind::Hosting),  // Oracle Cloud
    (45102, NetworkKind::Hosting),  // Alibaba Cloud
    (132203, NetworkKind::Hosting), // Tencent Cloud
    (60781, NetworkKind::Hosting),  // Leaseweb
    (51167, NetworkKind::Hosting),  // Contabo
    (12876, NetworkKind::Hosting),  // Scaleway
    (36352, NetworkKind::Hosting),  // ColoCrossing
    // Content delivery.
    (13335, NetworkKind::Cdn), // Cloudflare
    (20940, NetworkKind::Cdn), // Akamai
    (16625, NetworkKind::Cdn), // Akamai
    (54113, NetworkKind::Cdn), // Fastly
    (15133, NetworkKind::Cdn), // Edgecast
    (22822, NetworkKind::Cdn), // Limelight / Edgio
    (2906, NetworkKind::Cdn),  // Netflix Open Connect
    (60068, NetworkKind::Cdn), // CDN77
    // Large services.
    (15169, NetworkKind::Service), // Google
    (8075, NetworkKind::Service),  // Microsoft
    (8068, NetworkKind::Service),  // Microsoft
    (714, NetworkKind::Service),   // Apple
    (6185, NetworkKind::Service),  // Apple
    (32934, NetworkKind::Service), // Meta
    (13414, NetworkKind::Service), // X (Twitter)
    (36459, NetworkKind::Service), // GitHub
    (46489, NetworkKind::Service), // Twitch
    (32590, NetworkKind::Service), // Valve
    (57976, NetworkKind::Service), // Blizzard
    (62041, NetworkKind::Service), // Telegram
    (14413, NetworkKind::Service), // LinkedIn
    // Internet providers.
    (7922, NetworkKind::Isp),  // Comcast
    (701, NetworkKind::Isp),   // Verizon
    (7018, NetworkKind::Isp),  // AT&T
    (3320, NetworkKind::Isp),  // Deutsche Telekom
    (2856, NetworkKind::Isp),  // BT
    (3215, NetworkKind::Isp),  // Orange
    (5089, NetworkKind::Isp),  // Virgin Media
    (20115, NetworkKind::Isp), // Charter
    (22773, NetworkKind::Isp), // Cox
    (812, NetworkKind::Isp),   // Rogers
    (6327, NetworkKind::Isp),  // Shaw
];

const HOSTING_WORDS: &[&str] = &[
    "hosting",
    "host ",
    "cloud",
    "datacenter",
    "data center",
    "data centre",
    "server",
    "vps",
    "colocation",
    "colo ",
    "dedicated",
    "amazon",
    "digitalocean",
    "linode",
    "hetzner",
    "ovh",
];

const CDN_WORDS: &[&str] = &[
    "cdn",
    "akamai",
    "fastly",
    "cloudflare",
    "edgecast",
    "content deliv",
];

const ISP_WORDS: &[&str] = &[
    "telecom",
    "telekom",
    "broadband",
    "cable",
    "communications",
    "mobile",
    "wireless",
    "telephone",
    "telefonica",
    "vodafone",
    "comcast",
    "verizon",
    "fibre",
    "fiber",
    "dsl",
    "internet service",
    " isp ",
    "networks ltd",
];

const EDUCATION_WORDS: &[&str] = &[
    "university",
    "universit",
    "college",
    "research",
    "school",
    "academ",
];

/// Guess from the AS number first, then words in the organisation name.
pub fn guess(asn: Option<u32>, organisation: &str) -> NetworkKind {
    if let Some(asn) = asn
        && let Some((_, kind)) = KNOWN.iter().find(|(n, _)| *n == asn)
    {
        return *kind;
    }
    let name = format!(" {} ", organisation.to_lowercase());
    let any = |words: &[&str]| words.iter().any(|w| name.contains(w));
    if any(CDN_WORDS) {
        NetworkKind::Cdn
    } else if any(HOSTING_WORDS) {
        NetworkKind::Hosting
    } else if any(EDUCATION_WORDS) {
        NetworkKind::Education
    } else if any(ISP_WORDS) {
        NetworkKind::Isp
    } else {
        NetworkKind::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guesses_from_number_and_name() {
        assert_eq!(guess(Some(16509), "whatever"), NetworkKind::Hosting);
        assert_eq!(guess(Some(13335), ""), NetworkKind::Cdn);
        assert_eq!(guess(Some(15169), "Google LLC"), NetworkKind::Service);
        assert_eq!(guess(None, "Example Hosting GmbH"), NetworkKind::Hosting);
        assert_eq!(guess(Some(1), "Some Telecom S.A."), NetworkKind::Isp);
        assert_eq!(
            guess(None, "Massachusetts Institute of Technology University"),
            NetworkKind::Education
        );
        assert_eq!(guess(None, "ACME"), NetworkKind::Unknown);
    }
}
