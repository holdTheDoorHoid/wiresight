//! The DNS servers and default gateways Windows is using, read from the
//! network adapters (the same source as `ipconfig /all`). Sends nothing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME,
    GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses,
    IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{AF_UNSPEC, SOCKET_ADDRESS};

use crate::Error;

/// Most adapters, and addresses per list, read; guards against a corrupt
/// or circular list.
const MAX_ADAPTERS: usize = 256;
const MAX_ADDRESSES: usize = 64;

/// Where this computer sends DNS queries and internet traffic.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InternetFacts {
    /// Default gateways of connected adapters, preferred adapter first.
    pub gateways: Vec<IpAddr>,
    /// DNS servers of connected adapters, preferred adapter first. Adapters
    /// with a gateway come before those without.
    pub dns_servers: Vec<IpAddr>,
}

/// Copy a socket address out of the structure Windows returns.
///
/// # Safety
///
/// `address.lpSockaddr` must be null or point at `iSockaddrLength`
/// readable bytes.
unsafe fn socket_ip(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let len = usize::try_from(address.iSockaddrLength).ok()?;
    if address.lpSockaddr.is_null() || len < 8 {
        return None;
    }
    let mut bytes = [0u8; 28];
    let len = len.min(bytes.len());
    // SAFETY: the caller guarantees `len` readable bytes; at most 28 are
    // copied into a local array of that size.
    unsafe {
        std::ptr::copy_nonoverlapping(address.lpSockaddr.cast::<u8>(), bytes.as_mut_ptr(), len)
    };
    parse_sockaddr(&bytes[..len])
}

/// A SOCKADDR_IN or SOCKADDR_IN6 laid out as bytes.
fn parse_sockaddr(bytes: &[u8]) -> Option<IpAddr> {
    let family = u16::from_le_bytes([*bytes.first()?, *bytes.get(1)?]);
    match family {
        2 => {
            let octets: [u8; 4] = bytes.get(4..8)?.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        23 => {
            let octets: [u8; 16] = bytes.get(8..24)?.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// Read the gateways and DNS servers of every connected adapter.
pub fn internet_facts() -> Result<InternetFacts, Error> {
    let flags = GAA_FLAG_INCLUDE_GATEWAYS
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_FRIENDLY_NAME;
    let mut size: u32 = 16 * 1024;
    let mut buffer: Vec<u64>;
    let mut attempts = 0;
    loop {
        // u64 elements keep the buffer aligned for the structures.
        buffer = vec![0u64; (size as usize).div_ceil(8)];
        let mut len = (buffer.len() * 8) as u32;
        // SAFETY: `buffer` is writable for `len` bytes and suitably aligned;
        // `len` is updated with the size needed when it is too small.
        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC.0),
                flags,
                None,
                Some(buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &mut len,
            )
        };
        if status == ERROR_SUCCESS.0 {
            break;
        }
        attempts += 1;
        if status == ERROR_BUFFER_OVERFLOW.0 && attempts < 4 && len <= 4 * 1024 * 1024 {
            size = len + 1024;
            continue;
        }
        return Err(Error::Os(format!(
            "could not read network adapters (error {status})"
        )));
    }

    // (metric, gateways, DNS servers) per adapter.
    let mut adapters: Vec<(u32, Vec<IpAddr>, Vec<IpAddr>)> = Vec::new();
    let mut next = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !next.is_null() && adapters.len() < MAX_ADAPTERS {
        // SAFETY: `next` is the start of the buffer or a `Next` link written
        // by GetAdaptersAddresses, pointing inside the buffer, which is still
        // alive and unchanged.
        let adapter = unsafe { &*next };
        next = adapter.Next;
        if adapter.OperStatus != IfOperStatusUp || adapter.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }
        let mut gateways = Vec::new();
        let mut link = adapter.FirstGatewayAddress;
        while !link.is_null() && gateways.len() < MAX_ADDRESSES {
            // SAFETY: a list node inside the same buffer.
            let node = unsafe { &*link };
            // SAFETY: Windows fills `Address` with a valid pointer and length.
            if let Some(ip) = unsafe { socket_ip(&node.Address) }
                && !ip.is_unspecified()
            {
                gateways.push(ip);
            }
            link = node.Next;
        }
        let mut dns = Vec::new();
        let mut link = adapter.FirstDnsServerAddress;
        while !link.is_null() && dns.len() < MAX_ADDRESSES {
            // SAFETY: a list node inside the same buffer.
            let node = unsafe { &*link };
            // SAFETY: Windows fills `Address` with a valid pointer and length.
            if let Some(ip) = unsafe { socket_ip(&node.Address) }
                && !ip.is_unspecified()
            {
                dns.push(ip);
            }
            link = node.Next;
        }
        adapters.push((adapter.Ipv4Metric, gateways, dns));
    }
    // Adapters with a gateway carry internet traffic; among those, the
    // lowest metric is preferred.
    adapters.sort_by_key(|(metric, gateways, _)| (gateways.is_empty(), *metric));
    let mut facts = InternetFacts::default();
    for (_, gateways, dns) in adapters {
        for ip in gateways {
            if !facts.gateways.contains(&ip) {
                facts.gateways.push(ip);
            }
        }
        for ip in dns {
            if !facts.dns_servers.contains(&ip) {
                facts.dns_servers.push(ip);
            }
        }
    }
    Ok(facts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_socket_addresses() {
        let mut v4 = [0u8; 16];
        v4[0] = 2;
        v4[4..8].copy_from_slice(&[192, 168, 1, 1]);
        assert_eq!(
            parse_sockaddr(&v4),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
        );
        let mut v6 = [0u8; 28];
        v6[0] = 23;
        v6[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        assert_eq!(parse_sockaddr(&v6), Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert_eq!(parse_sockaddr(&[2, 0, 0]), None);
        assert_eq!(parse_sockaddr(&[9, 0, 0, 0, 0, 0, 0, 0]), None);
    }

    #[test]
    fn reads_adapters() {
        // Whatever this machine has; it must not fail.
        let facts = internet_facts().expect("adapters");
        assert!(facts.dns_servers.iter().all(|ip| !ip.is_unspecified()));
    }
}
