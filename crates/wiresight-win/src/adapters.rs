//! Network adapters with their addresses, prefixes, gateways and DNS servers,
//! read from `GetAdaptersAddresses`. This reads local configuration only and
//! sends nothing on the network.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};
use windows::core::PWSTR;

use crate::Error;

/// One unicast address of an adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterAddress {
    pub ip: IpAddr,
    /// Length of the on-link prefix (the subnet), in bits.
    pub prefix_len: u8,
}

/// A network adapter as Windows reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterInfo {
    /// Interface index for IPv4 (zero when IPv4 is off on the adapter).
    pub index: u32,
    /// Interface index for IPv6, which is also the scope of its link-local
    /// addresses.
    pub ipv6_index: u32,
    /// Name shown in Windows, such as "Wi-Fi" or "Ethernet 2".
    pub name: String,
    /// Driver description, such as "Intel(R) Wi-Fi 6 AX201 160MHz".
    pub description: String,
    /// Hardware address, when the adapter has a 6-byte one.
    pub mac: Option<[u8; 6]>,
    pub up: bool,
    /// IANA interface type: 6 Ethernet, 71 Wi-Fi, 24 loopback, 131 tunnel,
    /// 23 PPP, 53 virtual.
    pub if_type: u32,
    pub mtu: u32,
    /// Receive link speed in bits per second, when known.
    pub speed_bps: u64,
    pub addresses: Vec<AdapterAddress>,
    pub gateways: Vec<IpAddr>,
    pub dns_servers: Vec<IpAddr>,
    pub dns_suffix: String,
    pub dhcp_server: Option<IpAddr>,
}

/// Limits on what is read from the list, as a guard against a corrupt one.
const MAX_ADAPTERS: usize = 256;
const MAX_ADDRESSES: usize = 64;
const MAX_TEXT: usize = 512;

/// Read a NUL-terminated wide string, at most `MAX_TEXT` characters.
///
/// # Safety
/// `text` must be null or point to a NUL-terminated UTF-16 string.
unsafe fn read_text(text: PWSTR) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut units = Vec::new();
    for i in 0..MAX_TEXT {
        // SAFETY: the caller guarantees a NUL-terminated string; reading
        // stops at the terminator, so every unit read is inside it.
        let unit = unsafe { *text.0.add(i) };
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    String::from_utf16_lossy(&units)
}

/// Convert a socket address from the adapter list.
///
/// # Safety
/// `address.lpSockaddr` must be null or point to at least
/// `address.iSockaddrLength` readable bytes.
unsafe fn read_address(address: &SOCKET_ADDRESS) -> Option<(IpAddr, u32)> {
    let pointer = address.lpSockaddr;
    let length = usize::try_from(address.iSockaddrLength).ok()?;
    if pointer.is_null() || length < size_of::<SOCKADDR>() {
        return None;
    }
    // SAFETY: at least a SOCKADDR's worth of bytes is readable (checked
    // above); read unaligned because nothing promises alignment.
    let family = unsafe { std::ptr::read_unaligned(pointer) }.sa_family;
    if family == AF_INET && length >= size_of::<SOCKADDR_IN>() {
        // SAFETY: the family says this is a SOCKADDR_IN and the length
        // covers it.
        let v4 = unsafe { std::ptr::read_unaligned(pointer.cast::<SOCKADDR_IN>()) };
        // SAFETY: every variant of the address union is plain bytes.
        let raw = unsafe { v4.sin_addr.S_un.S_addr };
        Some((IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())), 0))
    } else if family == AF_INET6 && length >= size_of::<SOCKADDR_IN6>() {
        // SAFETY: the family says this is a SOCKADDR_IN6 and the length
        // covers it.
        let v6 = unsafe { std::ptr::read_unaligned(pointer.cast::<SOCKADDR_IN6>()) };
        // SAFETY: every variant of these unions is plain integers.
        let (octets, scope) = unsafe { (v6.sin6_addr.u.Byte, v6.Anonymous.sin6_scope_id) };
        Some((IpAddr::V6(Ipv6Addr::from(octets)), scope))
    } else {
        None
    }
}

/// Every network adapter with its configuration.
pub fn list_adapters() -> Result<Vec<AdapterInfo>, Error> {
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 32 * 1024;
    let mut buffer: Vec<u64>;
    let mut attempts = 0;
    loop {
        // u64 elements keep the buffer aligned for the structures.
        buffer = vec![0u64; (size as usize).div_ceil(8)];
        let mut given = (buffer.len() * 8) as u32;
        // SAFETY: `buffer` is writable for `given` bytes and suitably
        // aligned; `given` is a valid out-pointer.
        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC.0),
                flags,
                None,
                Some(buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &mut given,
            )
        };
        match status {
            0 => break,
            s if s == ERROR_NO_DATA.0 => return Ok(Vec::new()),
            s if s == ERROR_BUFFER_OVERFLOW.0 && attempts < 4 => {
                attempts += 1;
                size = given.max(size.saturating_mul(2)).min(16 * 1024 * 1024);
            }
            s => return Err(Error::Os(format!("GetAdaptersAddresses failed ({s})"))),
        }
    }

    let mut adapters = Vec::new();
    let mut current = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !current.is_null() && adapters.len() < MAX_ADAPTERS {
        // SAFETY: the first entry sits at the start of the buffer and each
        // `Next` points to another entry inside it, written by the call
        // above; the buffer outlives this loop.
        let adapter = unsafe { &*current };
        // SAFETY: the union holds the index in both layouts.
        let index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
        let mac = (adapter.PhysicalAddressLength == 6).then(|| {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&adapter.PhysicalAddress[..6]);
            mac
        });
        let mut info = AdapterInfo {
            index,
            ipv6_index: adapter.Ipv6IfIndex,
            // SAFETY: these are NUL-terminated strings inside the buffer, or
            // null.
            name: unsafe { read_text(adapter.FriendlyName) },
            // SAFETY: as above.
            description: unsafe { read_text(adapter.Description) },
            mac,
            up: adapter.OperStatus == IfOperStatusUp,
            if_type: adapter.IfType,
            mtu: adapter.Mtu,
            speed_bps: if adapter.ReceiveLinkSpeed == u64::MAX {
                0
            } else {
                adapter.ReceiveLinkSpeed
            },
            addresses: Vec::new(),
            gateways: Vec::new(),
            dns_servers: Vec::new(),
            // SAFETY: as above.
            dns_suffix: unsafe { read_text(adapter.DnsSuffix) },
            // SAFETY: the address is null or points into the buffer.
            dhcp_server: unsafe { read_address(&adapter.Dhcpv4Server) }
                .map(|(ip, _)| ip)
                .filter(|ip| !ip.is_unspecified()),
        };

        let mut unicast = adapter.FirstUnicastAddress;
        while !unicast.is_null() && info.addresses.len() < MAX_ADDRESSES {
            // SAFETY: list entries live inside the buffer.
            let entry = unsafe { &*unicast };
            // SAFETY: the address points into the buffer.
            if let Some((ip, _)) = unsafe { read_address(&entry.Address) } {
                info.addresses.push(AdapterAddress {
                    ip,
                    prefix_len: entry.OnLinkPrefixLength,
                });
            }
            unicast = entry.Next;
        }
        let mut gateway = adapter.FirstGatewayAddress;
        while !gateway.is_null() && info.gateways.len() < MAX_ADDRESSES {
            // SAFETY: list entries live inside the buffer.
            let entry = unsafe { &*gateway };
            // SAFETY: the address points into the buffer.
            if let Some((ip, _)) = unsafe { read_address(&entry.Address) } {
                info.gateways.push(ip);
            }
            gateway = entry.Next;
        }
        let mut dns = adapter.FirstDnsServerAddress;
        while !dns.is_null() && info.dns_servers.len() < MAX_ADDRESSES {
            // SAFETY: list entries live inside the buffer.
            let entry = unsafe { &*dns };
            // SAFETY: the address points into the buffer.
            if let Some((ip, _)) = unsafe { read_address(&entry.Address) } {
                info.dns_servers.push(ip);
            }
            dns = entry.Next;
        }
        adapters.push(info);
        current = adapter.Next;
    }
    Ok(adapters)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_adapters() {
        // Passive: reads this PC's own configuration.
        let adapters = list_adapters().expect("adapter list");
        assert!(
            adapters.iter().all(|a| a.addresses.len() <= MAX_ADDRESSES),
            "{adapters:?}"
        );
    }
}
