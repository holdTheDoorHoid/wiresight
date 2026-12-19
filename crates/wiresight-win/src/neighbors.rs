//! The neighbour (ARP and IPv6 neighbour discovery) table, ARP requests,
//! and choosing the interface a multicast socket sends from.
//!
//! Reading the table is passive: it lists devices this PC has already
//! exchanged packets with. `arp_request` sends one ARP request on the local
//! link.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::os::windows::io::AsRawSocket;

use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIpNetTable2, MIB_IPNET_ROW2, MIB_IPNET_TABLE2, SendARP,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IP_MULTICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_MULTICAST_IF,
    NL_NEIGHBOR_STATE, NlnsDelay, NlnsIncomplete, NlnsPermanent, NlnsProbe, NlnsReachable,
    NlnsStale, NlnsUnreachable, SOCKET, setsockopt,
};

use crate::Error;

/// How sure Windows is that a neighbour is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeighborState {
    /// Did not answer the last attempt to reach it.
    Unreachable,
    /// Being resolved; no hardware address yet.
    Incomplete,
    Probe,
    Delay,
    /// Known, but not confirmed recently.
    Stale,
    /// Confirmed recently.
    Reachable,
    /// Configured by hand or by the system (broadcast and multicast).
    Permanent,
    Other(i32),
}

impl NeighborState {
    fn from_raw(state: NL_NEIGHBOR_STATE) -> Self {
        [
            (NlnsUnreachable, NeighborState::Unreachable),
            (NlnsIncomplete, NeighborState::Incomplete),
            (NlnsProbe, NeighborState::Probe),
            (NlnsDelay, NeighborState::Delay),
            (NlnsStale, NeighborState::Stale),
            (NlnsReachable, NeighborState::Reachable),
            (NlnsPermanent, NeighborState::Permanent),
        ]
        .into_iter()
        .find(|(raw, _)| *raw == state)
        .map_or(NeighborState::Other(state.0), |(_, known)| known)
    }
}

/// One row of the neighbour table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    pub ip: IpAddr,
    /// Hardware address, when it is 6 bytes long and not all zero.
    pub mac: Option<[u8; 6]>,
    pub if_index: u32,
    pub state: NeighborState,
    /// IPv6 only: the neighbour said it is a router.
    pub is_router: bool,
}

/// Rows read at most, as a guard against a corrupt count.
const MAX_ROWS: usize = 65_536;

fn row_address(row: &MIB_IPNET_ROW2) -> Option<IpAddr> {
    // SAFETY: the family field overlaps the start of both variants and is
    // always initialised.
    let family = unsafe { row.Address.si_family };
    if family == AF_INET {
        // SAFETY: the family says the IPv4 variant is the valid one.
        let raw = unsafe { row.Address.Ipv4.sin_addr.S_un.S_addr };
        Some(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())))
    } else if family == AF_INET6 {
        // SAFETY: the family says the IPv6 variant is the valid one.
        let octets = unsafe { row.Address.Ipv6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(octets)))
    } else {
        None
    }
}

/// Frees a table from `GetIpNetTable2` when dropped.
struct Table(*mut MIB_IPNET_TABLE2);

impl Drop for Table {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from GetIpNetTable2 and is freed once.
            unsafe { FreeMibTable(self.0.cast_const().cast()) };
        }
    }
}

/// The IPv4 and IPv6 neighbour table.
pub fn neighbor_table() -> Result<Vec<Neighbor>, Error> {
    let mut raw: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    // SAFETY: `raw` is a valid out-pointer; the table is freed by `Table`.
    let status = unsafe { GetIpNetTable2(AF_UNSPEC, &mut raw) };
    let table = Table(raw);
    if status.0 != 0 {
        return Err(Error::Os(format!("GetIpNetTable2 failed ({})", status.0)));
    }
    if table.0.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: on success the pointer is a valid table header.
    let count = (unsafe { (*table.0).NumEntries } as usize).min(MAX_ROWS);
    // SAFETY: the rows follow the header contiguously, `NumEntries` of them;
    // the table stays alive until `table` drops at the end of this function.
    let rows = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*table.0).Table).cast::<MIB_IPNET_ROW2>(),
            count,
        )
    };
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(ip) = row_address(row) else { continue };
        let length = (row.PhysicalAddressLength as usize).min(row.PhysicalAddress.len());
        let mac = (length == 6 && row.PhysicalAddress[..6].iter().any(|&b| b != 0)).then(|| {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&row.PhysicalAddress[..6]);
            mac
        });
        // SAFETY: the flags byte is plain data in both union variants.
        let flags = unsafe { row.Anonymous.Flags };
        out.push(Neighbor {
            ip,
            mac,
            if_index: row.InterfaceIndex,
            state: NeighborState::from_raw(row.State),
            is_router: flags & 0x01 != 0,
        });
    }
    Ok(out)
}

/// Ask `target` for its hardware address with an ARP request, from the
/// interface that owns `source` (or the best one when `None`). Blocks until
/// the answer or Windows' own timeout (a few seconds). On failure returns
/// the Windows status code.
pub fn arp_request(target: Ipv4Addr, source: Option<Ipv4Addr>) -> Result<[u8; 6], u32> {
    let mut buffer = [0u32; 2];
    let mut length: u32 = 6;
    let source = source.map_or(0, |s| u32::from_ne_bytes(s.octets()));
    // SAFETY: `buffer` holds 8 writable bytes, more than the 6 promised in
    // `length`, which is a valid in/out pointer.
    let status = unsafe {
        SendARP(
            u32::from_ne_bytes(target.octets()),
            source,
            buffer.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if status != 0 {
        return Err(status);
    }
    if length != 6 {
        return Err(u32::MAX);
    }
    let mut bytes = [0u8; 8];
    bytes[..4].copy_from_slice(&buffer[0].to_ne_bytes());
    bytes[4..].copy_from_slice(&buffer[1].to_ne_bytes());
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&bytes[..6]);
    if mac.iter().all(|&b| b == 0) {
        return Err(u32::MAX);
    }
    Ok(mac)
}

/// Send this socket's IPv4 multicast from the interface that owns `local`.
pub fn set_multicast_interface_v4(socket: &UdpSocket, local: Ipv4Addr) -> Result<(), Error> {
    // IP_MULTICAST_IF takes the interface address in network byte order.
    let value = local.octets();
    let handle = SOCKET(socket.as_raw_socket() as usize);
    // SAFETY: the handle belongs to a live socket borrowed for this call;
    // the option value is 4 readable bytes.
    let status = unsafe { setsockopt(handle, IPPROTO_IP.0, IP_MULTICAST_IF, Some(&value)) };
    if status == 0 {
        Ok(())
    } else {
        Err(Error::Os("could not choose the multicast interface".into()))
    }
}

/// Send this socket's IPv6 multicast from interface `index`.
pub fn set_multicast_interface_v6(socket: &UdpSocket, index: u32) -> Result<(), Error> {
    // IPV6_MULTICAST_IF takes the interface index in host byte order.
    let value = index.to_ne_bytes();
    let handle = SOCKET(socket.as_raw_socket() as usize);
    // SAFETY: as above; the option value is 4 readable bytes.
    let status = unsafe { setsockopt(handle, IPPROTO_IPV6.0, IPV6_MULTICAST_IF, Some(&value)) };
    if status == 0 {
        Ok(())
    } else {
        Err(Error::Os("could not choose the multicast interface".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_neighbor_table() {
        // Passive: lists what this PC already knows.
        let rows = neighbor_table().expect("neighbour table");
        assert!(rows.len() <= MAX_ROWS);
    }

    #[test]
    fn sets_multicast_interface_on_loopback() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        set_multicast_interface_v4(&socket, Ipv4Addr::LOCALHOST).expect("option");
    }
}
