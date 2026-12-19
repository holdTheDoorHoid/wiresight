//! Reserved and special-purpose address ranges, explained without any
//! lookup. Taken from the IANA special-purpose address registries
//! (RFC 6890 and later updates).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A special-purpose range an address falls in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecialRange {
    /// Short name, such as "Carrier-grade NAT".
    pub name: &'static str,
    /// The range, such as "100.64.0.0/10".
    pub cidr: &'static str,
    /// What it means, in plain words.
    pub explain: &'static str,
    /// Addresses in this range can be reached across the internet
    /// (true for some transition and anycast ranges).
    pub global: bool,
    /// Defining document.
    pub reference: &'static str,
}

struct V4 {
    net: [u8; 4],
    len: u8,
    range: SpecialRange,
}

struct V6 {
    net: [u16; 8],
    len: u8,
    range: SpecialRange,
}

const fn r(
    name: &'static str,
    cidr: &'static str,
    explain: &'static str,
    global: bool,
    reference: &'static str,
) -> SpecialRange {
    SpecialRange {
        name,
        cidr,
        explain,
        global,
        reference,
    }
}

/// Most specific entries first where ranges nest.
const V4_RANGES: &[V4] = &[
    V4 {
        net: [255, 255, 255, 255],
        len: 32,
        range: r(
            "Broadcast",
            "255.255.255.255/32",
            "Sent to every device on the local network at once. Never leaves it.",
            false,
            "RFC 919",
        ),
    },
    V4 {
        net: [0, 0, 0, 0],
        len: 8,
        range: r(
            "This network",
            "0.0.0.0/8",
            "Means \"no address yet\" or \"any address\". Not a real destination.",
            false,
            "RFC 791",
        ),
    },
    V4 {
        net: [10, 0, 0, 0],
        len: 8,
        range: r(
            "Private network",
            "10.0.0.0/8",
            "Used inside homes and companies. The same addresses exist on millions \
             of networks, so this is a device on your own network (or a VPN).",
            false,
            "RFC 1918",
        ),
    },
    V4 {
        net: [100, 64, 0, 0],
        len: 10,
        range: r(
            "Carrier-grade NAT",
            "100.64.0.0/10",
            "Shared address space your internet provider uses between its customers \
             and the internet. Also used by some VPNs, such as Tailscale.",
            false,
            "RFC 6598",
        ),
    },
    V4 {
        net: [127, 0, 0, 0],
        len: 8,
        range: r(
            "Loopback",
            "127.0.0.0/8",
            "This computer talking to itself. Nothing is sent on any network.",
            false,
            "RFC 1122",
        ),
    },
    V4 {
        net: [169, 254, 0, 0],
        len: 16,
        range: r(
            "Link-local",
            "169.254.0.0/16",
            "Picked by a device itself when no network gave it an address, or used \
             for cloud metadata services. Only reaches the same network segment.",
            false,
            "RFC 3927",
        ),
    },
    V4 {
        net: [172, 16, 0, 0],
        len: 12,
        range: r(
            "Private network",
            "172.16.0.0/12",
            "Used inside homes and companies (and by Docker and WSL). A device on \
             your own network.",
            false,
            "RFC 1918",
        ),
    },
    V4 {
        net: [192, 0, 0, 0],
        len: 24,
        range: r(
            "IETF protocol assignments",
            "192.0.0.0/24",
            "Reserved for special protocol uses, such as NAT64 discovery.",
            false,
            "RFC 6890",
        ),
    },
    V4 {
        net: [192, 0, 2, 0],
        len: 24,
        range: r(
            "Documentation (TEST-NET-1)",
            "192.0.2.0/24",
            "Reserved for examples in documentation. Real traffic should never use it.",
            false,
            "RFC 5737",
        ),
    },
    V4 {
        net: [192, 88, 99, 0],
        len: 24,
        range: r(
            "6to4 relay (retired)",
            "192.88.99.0/24",
            "Was used to carry IPv6 over IPv4. Deprecated.",
            true,
            "RFC 7526",
        ),
    },
    V4 {
        net: [192, 168, 0, 0],
        len: 16,
        range: r(
            "Private network",
            "192.168.0.0/16",
            "The usual home network range: your router, printer, phone and other \
             devices at home.",
            false,
            "RFC 1918",
        ),
    },
    V4 {
        net: [198, 18, 0, 0],
        len: 15,
        range: r(
            "Benchmarking",
            "198.18.0.0/15",
            "Reserved for network testing equipment. Some VPN and proxy programs \
             also use it for fake addresses.",
            false,
            "RFC 2544",
        ),
    },
    V4 {
        net: [198, 51, 100, 0],
        len: 24,
        range: r(
            "Documentation (TEST-NET-2)",
            "198.51.100.0/24",
            "Reserved for examples in documentation. Real traffic should never use it.",
            false,
            "RFC 5737",
        ),
    },
    V4 {
        net: [203, 0, 113, 0],
        len: 24,
        range: r(
            "Documentation (TEST-NET-3)",
            "203.0.113.0/24",
            "Reserved for examples in documentation. Real traffic should never use it.",
            false,
            "RFC 5737",
        ),
    },
    V4 {
        net: [224, 0, 0, 0],
        len: 24,
        range: r(
            "Local multicast",
            "224.0.0.0/24",
            "Messages to groups of devices on the local network, used for device \
             discovery (mDNS, LLMNR, routers). Never forwarded beyond it.",
            false,
            "RFC 5771",
        ),
    },
    V4 {
        net: [239, 0, 0, 0],
        len: 8,
        range: r(
            "Organisation multicast",
            "239.0.0.0/8",
            "Group messages kept inside one organisation or home, used by SSDP/UPnP \
             discovery (239.255.255.250) and similar.",
            false,
            "RFC 2365",
        ),
    },
    V4 {
        net: [224, 0, 0, 0],
        len: 4,
        range: r(
            "Multicast",
            "224.0.0.0/4",
            "Sent to a group of listeners rather than one device, such as streaming \
             or discovery traffic.",
            false,
            "RFC 5771",
        ),
    },
    V4 {
        net: [240, 0, 0, 0],
        len: 4,
        range: r(
            "Reserved",
            "240.0.0.0/4",
            "Set aside for future use. Normal traffic should not use it.",
            false,
            "RFC 1112",
        ),
    },
];

const V6_RANGES: &[V6] = &[
    V6 {
        net: [0, 0, 0, 0, 0, 0, 0, 0],
        len: 128,
        range: r(
            "Unspecified",
            "::/128",
            "Means \"any address\". Not a real destination.",
            false,
            "RFC 4291",
        ),
    },
    V6 {
        net: [0, 0, 0, 0, 0, 0, 0, 1],
        len: 128,
        range: r(
            "Loopback",
            "::1/128",
            "This computer talking to itself. Nothing is sent on any network.",
            false,
            "RFC 4291",
        ),
    },
    V6 {
        net: [0x64, 0xff9b, 0, 0, 0, 0, 0, 0],
        len: 96,
        range: r(
            "NAT64",
            "64:ff9b::/96",
            "An IPv4 address reached through your provider's IPv6-to-IPv4 \
             translator. The last 32 bits are the IPv4 address.",
            true,
            "RFC 6052",
        ),
    },
    V6 {
        net: [0x100, 0, 0, 0, 0, 0, 0, 0],
        len: 64,
        range: r(
            "Discard",
            "100::/64",
            "Traffic sent here is thrown away on purpose.",
            false,
            "RFC 6666",
        ),
    },
    V6 {
        net: [0x2001, 0x0db8, 0, 0, 0, 0, 0, 0],
        len: 32,
        range: r(
            "Documentation",
            "2001:db8::/32",
            "Reserved for examples in documentation. Real traffic should never use it.",
            false,
            "RFC 3849",
        ),
    },
    V6 {
        net: [0x3fff, 0, 0, 0, 0, 0, 0, 0],
        len: 20,
        range: r(
            "Documentation",
            "3fff::/20",
            "Reserved for examples in documentation. Real traffic should never use it.",
            false,
            "RFC 9637",
        ),
    },
    V6 {
        net: [0x2001, 0, 0, 0, 0, 0, 0, 0],
        len: 32,
        range: r(
            "Teredo tunnel",
            "2001::/32",
            "IPv6 carried inside IPv4 by Windows' Teredo service. Reaches the internet.",
            true,
            "RFC 4380",
        ),
    },
    V6 {
        net: [0x2002, 0, 0, 0, 0, 0, 0, 0],
        len: 16,
        range: r(
            "6to4 tunnel",
            "2002::/16",
            "IPv6 carried inside IPv4 (an older transition method). Reaches the internet.",
            true,
            "RFC 3056",
        ),
    },
    V6 {
        net: [0xfc00, 0, 0, 0, 0, 0, 0, 0],
        len: 7,
        range: r(
            "Unique local",
            "fc00::/7",
            "The IPv6 version of a private network range: a device on your own network.",
            false,
            "RFC 4193",
        ),
    },
    V6 {
        net: [0xfe80, 0, 0, 0, 0, 0, 0, 0],
        len: 10,
        range: r(
            "Link-local",
            "fe80::/10",
            "Every IPv6 device has one. It only reaches the same network segment.",
            false,
            "RFC 4291",
        ),
    },
    V6 {
        net: [0xff02, 0, 0, 0, 0, 0, 0, 0],
        len: 16,
        range: r(
            "Local multicast",
            "ff02::/16",
            "Messages to groups of devices on the local network, used for device \
             discovery. Never forwarded beyond it.",
            false,
            "RFC 4291",
        ),
    },
    V6 {
        net: [0xff00, 0, 0, 0, 0, 0, 0, 0],
        len: 8,
        range: r(
            "Multicast",
            "ff00::/8",
            "Sent to a group of listeners rather than one device.",
            false,
            "RFC 4291",
        ),
    },
];

fn v4_contains(net: [u8; 4], len: u8, ip: Ipv4Addr) -> bool {
    let mask = if len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(len))
    };
    u32::from(ip) & mask == u32::from(Ipv4Addr::from(net)) & mask
}

fn v6_contains(net: [u16; 8], len: u8, ip: Ipv6Addr) -> bool {
    let mask = if len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(len))
    };
    u128::from(ip) & mask == u128::from(Ipv6Addr::from(net)) & mask
}

/// The special-purpose range `ip` is in, if any. IPv4-mapped IPv6
/// addresses are judged by their IPv4 part.
pub fn classify(ip: IpAddr) -> Option<SpecialRange> {
    match ip {
        IpAddr::V4(v4) => V4_RANGES
            .iter()
            .find(|e| v4_contains(e.net, e.len, v4))
            .map(|e| e.range.clone()),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return classify(IpAddr::V4(v4));
            }
            V6_RANGES
                .iter()
                .find(|e| v6_contains(e.net, e.len, v6))
                .map(|e| e.range.clone())
        }
    }
}

/// True when `ip` is an ordinary internet address: not in any range above
/// except the global transition ranges.
pub fn is_internet(ip: IpAddr) -> bool {
    match classify(ip) {
        Some(range) => range.global,
        None => true,
    }
}

/// A few public services so widely used that naming them helps.
pub fn well_known(ip: IpAddr) -> Option<&'static str> {
    let text = ip.to_string();
    Some(match text.as_str() {
        "8.8.8.8" | "8.8.4.4" | "2001:4860:4860::8888" | "2001:4860:4860::8844" => {
            "Google Public DNS"
        }
        "1.1.1.1" | "1.0.0.1" | "2606:4700:4700::1111" | "2606:4700:4700::1001" => {
            "Cloudflare DNS (1.1.1.1)"
        }
        "9.9.9.9" | "149.112.112.112" | "2620:fe::fe" | "2620:fe::9" => "Quad9 DNS",
        "208.67.222.222" | "208.67.220.220" => "Cisco OpenDNS",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(ip: &str) -> Option<&'static str> {
        classify(ip.parse().expect("ip")).map(|r| r.name)
    }

    #[test]
    fn classifies_ipv4_ranges() {
        assert_eq!(name("100.64.1.2"), Some("Carrier-grade NAT"));
        assert_eq!(name("100.127.255.255"), Some("Carrier-grade NAT"));
        assert_eq!(name("100.128.0.1"), None);
        assert_eq!(name("192.168.1.1"), Some("Private network"));
        assert_eq!(name("172.31.0.1"), Some("Private network"));
        assert_eq!(name("172.32.0.1"), None);
        assert_eq!(name("169.254.169.254"), Some("Link-local"));
        assert_eq!(name("192.0.2.10"), Some("Documentation (TEST-NET-1)"));
        assert_eq!(name("203.0.113.5"), Some("Documentation (TEST-NET-3)"));
        assert_eq!(name("224.0.0.251"), Some("Local multicast"));
        assert_eq!(name("239.255.255.250"), Some("Organisation multicast"));
        assert_eq!(name("233.1.2.3"), Some("Multicast"));
        assert_eq!(name("255.255.255.255"), Some("Broadcast"));
        assert_eq!(name("250.1.1.1"), Some("Reserved"));
        assert_eq!(name("127.0.0.1"), Some("Loopback"));
        assert_eq!(name("0.0.0.0"), Some("This network"));
        assert_eq!(name("8.8.8.8"), None);
        assert!(is_internet("8.8.8.8".parse().expect("ip")));
        assert!(!is_internet("10.1.2.3".parse().expect("ip")));
    }

    #[test]
    fn classifies_ipv6_ranges() {
        assert_eq!(name("::1"), Some("Loopback"));
        assert_eq!(name("::"), Some("Unspecified"));
        assert_eq!(name("fe80::1"), Some("Link-local"));
        assert_eq!(name("fd12:3456::1"), Some("Unique local"));
        assert_eq!(name("ff02::fb"), Some("Local multicast"));
        assert_eq!(name("ff05::1:3"), Some("Multicast"));
        assert_eq!(name("2001:db8::1"), Some("Documentation"));
        assert_eq!(name("2001:0:4136::1"), Some("Teredo tunnel"));
        assert_eq!(name("64:ff9b::808:808"), Some("NAT64"));
        assert_eq!(name("::ffff:192.168.0.1"), Some("Private network"));
        assert_eq!(name("2a00:1450:4001::1"), None);
        assert!(is_internet("2001:0:4136::1".parse().expect("ip")));
        assert!(!is_internet("fe80::1".parse().expect("ip")));
    }

    #[test]
    fn names_well_known_services() {
        assert_eq!(
            well_known("1.1.1.1".parse().expect("ip")),
            Some("Cloudflare DNS (1.1.1.1)")
        );
        assert_eq!(well_known("1.2.3.4".parse().expect("ip")), None);
    }
}
