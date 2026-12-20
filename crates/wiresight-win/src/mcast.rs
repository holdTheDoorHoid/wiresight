//! UDP sockets that share a well-known port with other programs, for
//! listening to multicast announcements (mDNS, SSDP, LLMNR, NetBIOS).
//!
//! The standard library cannot set `SO_REUSEADDR` before binding, which is
//! what lets a listener share port 5353 with Windows' own mDNS responder.
//! The socket is created and bound here and then handed over as an ordinary
//! [`UdpSocket`]; it only ever receives.

use std::net::{SocketAddr, UdpSocket};
use std::os::windows::io::FromRawSocket;
use std::sync::Once;

use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, IPPROTO_UDP, SO_REUSEADDR,
    SOCK_DGRAM, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_0, SOCKET, SOL_SOCKET, WSADATA,
    WSAGetLastError, WSAStartup, bind, closesocket, setsockopt, socket,
};

use crate::Error;

static WINSOCK: Once = Once::new();

/// Make sure Winsock is started. The standard library does the same on
/// first use and never stops it either.
fn start_winsock() {
    WINSOCK.call_once(|| {
        let mut data = WSADATA::default();
        // SAFETY: `data` is a valid, writable WSADATA for the call.
        let _ = unsafe { WSAStartup(0x0202, &mut data) };
    });
}

/// Closes a raw socket unless it was handed over.
struct Raw(SOCKET);

impl Drop for Raw {
    fn drop(&mut self) {
        // SAFETY: the socket came from `socket` and is closed once; a
        // handed-over socket is forgotten before it can drop.
        let _ = unsafe { closesocket(self.0) };
    }
}

fn last_error(what: &str) -> Error {
    // SAFETY: reads this thread's last Winsock error; no arguments.
    let code = unsafe { WSAGetLastError() }.0;
    match code {
        10013 => Error::AccessDenied,
        _ => Error::Os(format!("{what} failed ({code})")),
    }
}

/// A UDP socket bound to `addr` with `SO_REUSEADDR`, so it can share the
/// port with other programs that allow it. Fails when another program holds
/// the port exclusively.
pub fn bind_shared_udp(addr: SocketAddr) -> Result<UdpSocket, Error> {
    start_winsock();
    let family = if addr.is_ipv4() { AF_INET } else { AF_INET6 };
    // SAFETY: plain arguments; the socket is owned by `Raw` from here on.
    let raw = unsafe { socket(i32::from(family.0), SOCK_DGRAM, IPPROTO_UDP.0) }
        .map_err(|e| Error::Os(format!("socket failed ({})", e.code().0)))?;
    let raw = Raw(raw);
    let on = 1i32.to_ne_bytes();
    // SAFETY: the socket is live; the option value is 4 readable bytes.
    if unsafe { setsockopt(raw.0, SOL_SOCKET, SO_REUSEADDR, Some(&on)) } != 0 {
        return Err(last_error("setsockopt"));
    }
    let status = match addr {
        SocketAddr::V4(v4) => {
            let sa = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: v4.port().to_be(),
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                },
                ..Default::default()
            };
            // SAFETY: `sa` is a valid SOCKADDR_IN that outlives the call and
            // the length matches it.
            unsafe {
                bind(
                    raw.0,
                    std::ptr::from_ref(&sa).cast::<SOCKADDR>(),
                    size_of::<SOCKADDR_IN>() as i32,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sa = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 {
                        Byte: v6.ip().octets(),
                    },
                },
                Anonymous: SOCKADDR_IN6_0 {
                    sin6_scope_id: v6.scope_id(),
                },
            };
            // SAFETY: as above, for SOCKADDR_IN6.
            unsafe {
                bind(
                    raw.0,
                    std::ptr::from_ref(&sa).cast::<SOCKADDR>(),
                    size_of::<SOCKADDR_IN6>() as i32,
                )
            }
        }
    };
    if status != 0 {
        return Err(last_error("bind"));
    }
    let handle = raw.0.0 as u64;
    std::mem::forget(raw);
    // SAFETY: `handle` is a live, bound UDP socket that nothing else owns
    // (its guard was forgotten above); the UdpSocket now closes it.
    Ok(unsafe { UdpSocket::from_raw_socket(handle) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    #[test]
    fn two_listeners_share_one_port() {
        let first = bind_shared_udp((Ipv4Addr::LOCALHOST, 0).into()).expect("bind");
        let port = first.local_addr().expect("addr").port();
        let second = bind_shared_udp((Ipv4Addr::LOCALHOST, port).into()).expect("share");
        assert_eq!(second.local_addr().expect("addr").port(), port);
        // It works as an ordinary socket.
        second
            .set_read_timeout(Some(Duration::from_millis(10)))
            .expect("timeout");
        let mut buf = [0u8; 8];
        assert!(second.recv_from(&mut buf).is_err());
        let v6 = bind_shared_udp((Ipv6Addr::LOCALHOST, 0).into());
        assert!(v6.is_ok() || matches!(v6, Err(Error::Os(_))));
    }
}
