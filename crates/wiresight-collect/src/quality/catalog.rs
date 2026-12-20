//! Well-known public DNS services: the resolvers the benchmark compares
//! (the ones DNSPerf ranks, plus a few long-standing defaults) and the
//! authoritative DNS providers the provider speed test measures.
//!
//! Addresses are the ones each vendor publishes for use without an
//! account. Checked against the vendors' own pages in December 2026.

use std::net::IpAddr;

/// One public resolver address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicResolver {
    pub provider: &'static str,
    pub address: &'static str,
    /// Host name for DNS over TLS (port 853), checked against the
    /// server's certificate.
    pub dot: Option<&'static str>,
    /// DNS over HTTPS address (RFC 8484).
    pub doh: Option<&'static str>,
    /// Anything worth knowing before choosing it.
    pub note: &'static str,
}

const fn r(
    provider: &'static str,
    address: &'static str,
    dot: Option<&'static str>,
    doh: Option<&'static str>,
    note: &'static str,
) -> PublicResolver {
    PublicResolver {
        provider,
        address,
        dot,
        doh,
        note,
    }
}

const CF_DOT: Option<&str> = Some("one.one.one.one");
const CF_DOH: Option<&str> = Some("https://cloudflare-dns.com/dns-query");
const GOOGLE_DOT: Option<&str> = Some("dns.google");
const GOOGLE_DOH: Option<&str> = Some("https://dns.google/dns-query");
const QUAD9_DOT: Option<&str> = Some("dns.quad9.net");
const QUAD9_DOH: Option<&str> = Some("https://dns.quad9.net/dns-query");
const QUAD9_NOTE: &str = "Blocks known malware sites. Checks DNSSEC.";
const OPENDNS_DOH: Option<&str> = Some("https://doh.opendns.com/dns-query");
const OPENDNS_NOTE: &str = "Cisco Umbrella's free service. Blocks some phishing sites by default.";
const ADGUARD_DOT: Option<&str> = Some("dns.adguard-dns.com");
const ADGUARD_DOH: Option<&str> = Some("https://dns.adguard-dns.com/dns-query");
const ADGUARD_NOTE: &str = "Blocks ads and trackers.";
const CONTROLD_DOT: Option<&str> = Some("p0.freedns.controld.com");
const CONTROLD_DOH: Option<&str> = Some("https://freedns.controld.com/p0");
const CONTROLD_NOTE: &str = "The free, unfiltered Control D service.";
const GCORE_DOT: Option<&str> = Some("gcoredns.com");
const GCORE_DOH: Option<&str> = Some("https://gcoredns.com/dns-query");
const ULTRA_NOTE: &str = "UltraDNS Public (DigiCert, formerly Vercara/Neustar), unfiltered.";
const SAFEDNS_NOTE: &str = "Filtering needs a SafeDNS account; without one it answers normally.";
const NEXTDNS_DOT: Option<&str> = Some("dns.nextdns.io");
const NEXTDNS_DOH: Option<&str> = Some("https://dns.nextdns.io");
const NEXTDNS_NOTE: &str = "Without a NextDNS configuration it answers unfiltered. Your own \
                            configuration uses account-specific addresses.";
const DNS4EU_DOT: Option<&str> = Some("unfiltered.joindns4.eu");
const DNS4EU_DOH: Option<&str> = Some("https://unfiltered.joindns4.eu/dns-query");
const DNS4EU_NOTE: &str = "The EU's public resolver, unfiltered. Servers are in Europe and it \
                           is meant for people there.";

/// Every public resolver offered for the benchmark, in the order shown.
pub const PUBLIC_RESOLVERS: &[PublicResolver] = &[
    r("Cloudflare", "1.1.1.1", CF_DOT, CF_DOH, ""),
    r("Cloudflare", "1.0.0.1", CF_DOT, CF_DOH, ""),
    r("Cloudflare", "2606:4700:4700::1111", CF_DOT, CF_DOH, ""),
    r("Cloudflare", "2606:4700:4700::1001", CF_DOT, CF_DOH, ""),
    r("Google", "8.8.8.8", GOOGLE_DOT, GOOGLE_DOH, ""),
    r("Google", "8.8.4.4", GOOGLE_DOT, GOOGLE_DOH, ""),
    r("Google", "2001:4860:4860::8888", GOOGLE_DOT, GOOGLE_DOH, ""),
    r("Google", "2001:4860:4860::8844", GOOGLE_DOT, GOOGLE_DOH, ""),
    r("Quad9", "9.9.9.9", QUAD9_DOT, QUAD9_DOH, QUAD9_NOTE),
    r("Quad9", "149.112.112.112", QUAD9_DOT, QUAD9_DOH, QUAD9_NOTE),
    r("Quad9", "2620:fe::fe", QUAD9_DOT, QUAD9_DOH, QUAD9_NOTE),
    r("Quad9", "2620:fe::9", QUAD9_DOT, QUAD9_DOH, QUAD9_NOTE),
    r("OpenDNS", "208.67.222.222", None, OPENDNS_DOH, OPENDNS_NOTE),
    r("OpenDNS", "208.67.220.220", None, OPENDNS_DOH, OPENDNS_NOTE),
    r(
        "OpenDNS",
        "2620:119:35::35",
        None,
        OPENDNS_DOH,
        OPENDNS_NOTE,
    ),
    r(
        "OpenDNS",
        "2620:119:53::53",
        None,
        OPENDNS_DOH,
        OPENDNS_NOTE,
    ),
    r(
        "AdGuard",
        "94.140.14.14",
        ADGUARD_DOT,
        ADGUARD_DOH,
        ADGUARD_NOTE,
    ),
    r(
        "AdGuard",
        "94.140.15.15",
        ADGUARD_DOT,
        ADGUARD_DOH,
        ADGUARD_NOTE,
    ),
    r(
        "AdGuard",
        "2a10:50c0::ad1:ff",
        ADGUARD_DOT,
        ADGUARD_DOH,
        ADGUARD_NOTE,
    ),
    r(
        "AdGuard",
        "2a10:50c0::ad2:ff",
        ADGUARD_DOT,
        ADGUARD_DOH,
        ADGUARD_NOTE,
    ),
    r(
        "Control D",
        "76.76.2.0",
        CONTROLD_DOT,
        CONTROLD_DOH,
        CONTROLD_NOTE,
    ),
    r(
        "Control D",
        "76.76.10.0",
        CONTROLD_DOT,
        CONTROLD_DOH,
        CONTROLD_NOTE,
    ),
    r(
        "Control D",
        "2606:1a40::",
        CONTROLD_DOT,
        CONTROLD_DOH,
        CONTROLD_NOTE,
    ),
    r(
        "Control D",
        "2606:1a40:1::",
        CONTROLD_DOT,
        CONTROLD_DOH,
        CONTROLD_NOTE,
    ),
    r("Gcore", "95.85.95.85", GCORE_DOT, GCORE_DOH, ""),
    r("Gcore", "2.56.220.2", GCORE_DOT, GCORE_DOH, ""),
    r("Gcore", "2a03:90c0:999d::1", GCORE_DOT, GCORE_DOH, ""),
    r("Gcore", "2a03:90c0:9992::1", GCORE_DOT, GCORE_DOH, ""),
    r("UltraDNS", "64.6.64.6", None, None, ULTRA_NOTE),
    r("UltraDNS", "64.6.65.6", None, None, ULTRA_NOTE),
    r("UltraDNS", "2620:74:1b::1:1", None, None, ULTRA_NOTE),
    r("UltraDNS", "2620:74:1c::2:2", None, None, ULTRA_NOTE),
    r("SafeDNS", "195.46.39.39", None, None, SAFEDNS_NOTE),
    r("SafeDNS", "195.46.39.40", None, None, SAFEDNS_NOTE),
    r("SafeDNS", "2001:67c:2778::3939", None, None, SAFEDNS_NOTE),
    r("SafeDNS", "2001:67c:2778::3940", None, None, SAFEDNS_NOTE),
    r(
        "NextDNS",
        "45.90.28.0",
        NEXTDNS_DOT,
        NEXTDNS_DOH,
        NEXTDNS_NOTE,
    ),
    r(
        "NextDNS",
        "45.90.30.0",
        NEXTDNS_DOT,
        NEXTDNS_DOH,
        NEXTDNS_NOTE,
    ),
    r(
        "NextDNS",
        "2a07:a8c0::",
        NEXTDNS_DOT,
        NEXTDNS_DOH,
        NEXTDNS_NOTE,
    ),
    r(
        "NextDNS",
        "2a07:a8c1::",
        NEXTDNS_DOT,
        NEXTDNS_DOH,
        NEXTDNS_NOTE,
    ),
    r(
        "DNS4EU",
        "86.54.11.100",
        DNS4EU_DOT,
        DNS4EU_DOH,
        DNS4EU_NOTE,
    ),
    r(
        "DNS4EU",
        "86.54.11.200",
        DNS4EU_DOT,
        DNS4EU_DOH,
        DNS4EU_NOTE,
    ),
    r(
        "DNS4EU",
        "2a13:1001::86:54:11:100",
        DNS4EU_DOT,
        DNS4EU_DOH,
        DNS4EU_NOTE,
    ),
    r(
        "DNS4EU",
        "2a13:1001::86:54:11:200",
        DNS4EU_DOT,
        DNS4EU_DOH,
        DNS4EU_NOTE,
    ),
];

/// The catalog entry for an address, compared as addresses (so
/// "2606:1a40:0::" matches "2606:1a40::").
pub fn public_resolver(ip: IpAddr) -> Option<&'static PublicResolver> {
    PUBLIC_RESOLVERS
        .iter()
        .find(|r| r.address.parse::<IpAddr>().ok() == Some(ip))
}

/// An authoritative DNS provider for the provider speed test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthProvider {
    pub name: &'static str,
    /// Two of its nameservers, by host name; their addresses are looked
    /// up when the test runs.
    pub nameservers: [&'static str; 2],
    /// A zone those nameservers answer for with authority.
    pub zone: &'static str,
    pub note: &'static str,
}

const fn p(
    name: &'static str,
    nameservers: [&'static str; 2],
    zone: &'static str,
    note: &'static str,
) -> AuthProvider {
    AuthProvider {
        name,
        nameservers,
        zone,
        note,
    }
}

/// The providers DNSPerf ranks, each with nameservers and a zone checked
/// to answer authoritatively (December 2026).
pub const AUTH_PROVIDERS: &[AuthProvider] = &[
    p(
        "Advanced Hosting DNS",
        ["ns1.advancedhosters.com", "ns2.advancedhosters.com"],
        "advancedhosters.com",
        "",
    ),
    p(
        "Afraid.org",
        ["ns1.afraid.org", "ns2.afraid.org"],
        "afraid.org",
        "",
    ),
    p(
        "Akamai",
        ["a1-66.akam.net", "a3-66.akam.net"],
        "akamai.com",
        "",
    ),
    p(
        "Azure DNS",
        ["ns1-39.azure-dns.com", "ns2-39.azure-dns.net"],
        "microsoft.com",
        "",
    ),
    p(
        "Bunny DNS",
        ["kiki.bunny.net", "coco.bunny.net"],
        "bunny.net",
        "",
    ),
    p(
        "BytePlus DNS",
        ["ns1.byteplusdns.com", "ns2.byteplusdns.com"],
        "byteplusdns.com",
        "",
    ),
    p(
        "Cloudflare",
        ["ns3.cloudflare.com", "ns4.cloudflare.com"],
        "cloudflare.com",
        "",
    ),
    p(
        "CloudfloorDNS",
        ["ns1.g01.cfdns.net", "ns2.g01.cfdns.biz"],
        "cloudfloordns.com",
        "",
    ),
    p(
        "ClouDNS",
        ["pns1.cloudns.net", "ns2.cloudns.net"],
        "cloudns.net",
        "",
    ),
    p(
        "Constellix",
        ["ns11.constellix.com", "ns41.constellix.net"],
        "constellix.com",
        "",
    ),
    p(
        "DigitalOcean",
        ["ns1.digitalocean.com", "ns2.digitalocean.com"],
        "digitalocean.com",
        "Runs on Cloudflare's network.",
    ),
    p(
        "DNSimple",
        ["ns1.dnsimple-edge.com", "ns2.dnsimple-edge.net"],
        "dnsimple.com",
        "",
    ),
    p(
        "DNS Made Easy",
        ["ns0.dnsmadeeasy.com", "ns1.dnsmadeeasy.com"],
        "dnsmadeeasy.com",
        "",
    ),
    p(
        "EasyDNS",
        ["dns1.easydns.com", "dns4.easydns.info"],
        "easydns.com",
        "",
    ),
    p(
        "entryDNS",
        ["ns1.entrydns.net", "ns2.entrydns.net"],
        "entrydns.net",
        "",
    ),
    p(
        "Exoscale DNS",
        ["ns1.exoscale.ch", "ns1.exoscale.com"],
        "exoscale.com",
        "Runs on DNSimple's network.",
    ),
    p(
        "Gandi",
        ["dns0.gandi.net", "e.gandi-ns.fr"],
        "gandi.net",
        "",
    ),
    p(
        "Gcore",
        ["ns1.gcorelabs.net", "ns2.gcorelabs.net"],
        "gcorelabs.net",
        "",
    ),
    p(
        "GoDaddy",
        ["ns55.domaincontrol.com", "ns56.domaincontrol.com"],
        "ahosting.com",
        "Measured with a customer domain on GoDaddy's standard nameservers.",
    ),
    p(
        "Google Cloud DNS",
        [
            "ns-cloud-a1.googledomains.com",
            "ns-cloud-a2.googledomains.com",
        ],
        "spotify.com",
        "",
    ),
    p(
        "Gransy AnycastDNS",
        ["ns1.anycastdns.cz", "ns2.anycastdns.cz"],
        "gransy.com",
        "",
    ),
    p(
        "Hurricane Electric",
        ["ns1.he.net", "ns2.he.net"],
        "he.net",
        "",
    ),
    p(
        "ironDNS",
        ["anycast30.irondns.net", "anycast42.irondns.de"],
        "irondns.net",
        "",
    ),
    p("No-IP", ["ns1.no-ip.com", "ns2.no-ip.com"], "noip.com", ""),
    p(
        "NS1",
        ["dns1.p10.nsone.net", "dns2.p10.nsone.net"],
        "ns1.com",
        "",
    ),
    p("OVH", ["dns10.ovh.net", "ns10.ovh.net"], "ovh.net", ""),
    p(
        "Rackspace",
        ["dns1.stabletransit.com", "dns2.stabletransit.com"],
        "stabletransit.com",
        "Rackspace Cloud DNS.",
    ),
    p("Rage4", ["ns1.r4ns.com", "ns2.r4ns.net"], "rage4.com", ""),
    p(
        "RcodeZero",
        ["sec1.rcode0.net", "sec2.rcode0.net"],
        "rcode0.net",
        "",
    ),
    p(
        "RcodeZero TLD",
        ["r.ns.at", "d.ns.at"],
        "at",
        "The .at top-level domain, which RcodeZero serves.",
    ),
    p(
        "Route 53",
        ["ns-81.awsdns-10.com", "ns-659.awsdns-18.net"],
        "netflix.com",
        "",
    ),
    p(
        "Tencent Cloud EdgeOne",
        ["ns1.teodns.com", "ns2.teodns.com"],
        "dnse3.com",
        "EdgeOne's own servers; customer zones get their own names.",
    ),
    p(
        "UltraDNS",
        ["pdns196.ultradns.com", "pdns196.ultradns.net"],
        "ultradns.com",
        "",
    ),
    p(
        "VergeCloud DNS",
        ["sutra.ns.vergedns.com", "aravali.ns.vergedns.com"],
        "vergecloud.com",
        "",
    ),
    p("Vultr", ["ns1.vultr.com", "ns2.vultr.com"], "vultr.com", ""),
    p(
        "WordPress.com",
        ["ns1.wordpress.com", "ns2.wordpress.com"],
        "wordpress.com",
        "",
    ),
    p(
        "Zoneedit",
        ["t1.zoneedit.com", "t2.zoneedit.com"],
        "zoneedit.com",
        "",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_well_formed() {
        let mut seen = std::collections::HashSet::new();
        for r in PUBLIC_RESOLVERS {
            let ip: IpAddr = r.address.parse().expect("address");
            assert!(seen.insert(ip), "duplicate {ip}");
            assert_eq!(public_resolver(ip), Some(r));
            if let Some(url) = r.doh {
                assert!(url.starts_with("https://"));
            }
        }
        assert_eq!(AUTH_PROVIDERS.len(), 37);
        for p in AUTH_PROVIDERS {
            for ns in p.nameservers {
                assert!(super::super::dns::build_query(0, ns, 1).is_ok(), "{ns}");
            }
            assert!(super::super::dns::build_query(0, p.zone, 6).is_ok());
        }
    }
}
