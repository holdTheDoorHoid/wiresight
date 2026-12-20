//! ICMP echo ("ping") through the IP Helper API, which needs no
//! administrator rights. Used for device discovery, latency and loss
//! measurement, and route tracing (by limiting the TTL).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use windows::Win32::Foundation::{GetLastError, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY_LH, IP_OPTION_INFORMATION, Icmp6CreateFile,
    Icmp6ParseReplies, Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
};
use windows::Win32::Networking::WinSock::{
    AF_INET6, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN6, SOCKADDR_IN6_0,
};

/// How a ping went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PingOutcome {
    /// The target answered.
    Reply {
        rtt: Duration,
        /// TTL (hop limit) of the reply, when reported (IPv4 only).
        ttl: Option<u8>,
        from: IpAddr,
    },
    /// A router on the way discarded the packet because its TTL ran out;
    /// `from` is that router. This is what route tracing looks for.
    TtlExpired { rtt: Duration, from: IpAddr },
    /// A router or the target said the destination cannot be reached.
    Unreachable { from: Option<IpAddr>, status: u32 },
    /// No answer before the timeout.
    TimedOut,
    /// The request could not be sent; the number is the Windows status.
    Failed(u32),
}

impl PingOutcome {
    /// Round-trip time of a reply from the target itself.
    pub fn rtt(&self) -> Option<Duration> {
        match self {
            PingOutcome::Reply { rtt, .. } => Some(*rtt),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PingOptions {
    pub timeout: Duration,
    /// Limit on hops; `None` uses the system default.
    pub ttl: Option<u8>,
    /// Bytes of payload, 0 to 1472.
    pub payload: u16,
}

impl Default for PingOptions {
    fn default() -> Self {
        PingOptions {
            timeout: Duration::from_secs(1),
            ttl: None,
            payload: 32,
        }
    }
}

const IP_SUCCESS: u32 = 0;
const IP_REQ_TIMED_OUT: u32 = 11010;
const IP_TTL_EXPIRED_TRANSIT: u32 = 11013;
const IP_TTL_EXPIRED_REASSEM: u32 = 11014;
const IP_DEST_NET_UNREACHABLE: u32 = 11002;
const IP_DEST_PORT_UNREACHABLE: u32 = 11005;
/// IPv6 "destination unreachable", and "time exceeded" (hop limit).
const IP_DEST_UNREACHABLE: u32 = 11040;
const IP_TIME_EXCEEDED: u32 = 11041;
const MAX_PAYLOAD: u16 = 1472;

/// Closes an ICMP handle when dropped.
struct IcmpHandle(HANDLE);

impl Drop for IcmpHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from Icmp(6)CreateFile and is closed once.
        let _ = unsafe { IcmpCloseHandle(self.0) };
    }
}

fn classify(status: u32, rtt: Duration, ttl: Option<u8>, from: IpAddr) -> PingOutcome {
    match status {
        IP_SUCCESS => PingOutcome::Reply { rtt, ttl, from },
        IP_TTL_EXPIRED_TRANSIT | IP_TTL_EXPIRED_REASSEM | IP_TIME_EXCEEDED => {
            PingOutcome::TtlExpired { rtt, from }
        }
        IP_DEST_NET_UNREACHABLE..=IP_DEST_PORT_UNREACHABLE | IP_DEST_UNREACHABLE => {
            PingOutcome::Unreachable {
                from: (!from.is_unspecified()).then_some(from),
                status,
            }
        }
        IP_REQ_TIMED_OUT => PingOutcome::TimedOut,
        other => PingOutcome::Failed(other),
    }
}

fn timeout_ms(timeout: Duration) -> u32 {
    timeout.as_millis().clamp(1, 60_000) as u32
}

/// Send one echo request and wait for the answer. Blocks for at most the
/// timeout. Safe to call from many threads at once.
pub fn ping(target: IpAddr, options: &PingOptions) -> PingOutcome {
    match target {
        IpAddr::V4(v4) => ping4(v4, options),
        IpAddr::V6(v6) => ping6(v6, 0, options),
    }
}

/// Ping an IPv6 address out of interface `scope_id`, as needed for
/// link-local and link-scope multicast addresses such as `ff02::1` (every
/// device on the link). Only the first answer is returned, but every device
/// that answers also ends up in Windows' neighbour table.
pub fn ping_v6_scoped(target: Ipv6Addr, scope_id: u32, options: &PingOptions) -> PingOutcome {
    ping6(target, scope_id, options)
}

fn payload(options: &PingOptions) -> Vec<u8> {
    // A recognisable pattern, as ping.exe uses.
    (0..options.payload.min(MAX_PAYLOAD))
        .map(|i| b'a' + (i % 23) as u8)
        .collect()
}

fn ping4(target: Ipv4Addr, options: &PingOptions) -> PingOutcome {
    // SAFETY: no arguments; the handle is closed by `IcmpHandle`.
    let handle = match unsafe { IcmpCreateFile() } {
        Ok(h) => IcmpHandle(h),
        Err(e) => return PingOutcome::Failed(e.code().0 as u32),
    };
    let data = payload(options);
    let ip_options = IP_OPTION_INFORMATION {
        Ttl: options.ttl.unwrap_or(128),
        ..Default::default()
    };
    // Room for the reply structure, the echoed data, and an ICMP error
    // message; u64 elements keep the buffer suitably aligned.
    let bytes = size_of::<ICMP_ECHO_REPLY>() + data.len() + 64;
    let mut buffer = vec![0u64; bytes.div_ceil(8)];
    let destination = u32::from_ne_bytes(target.octets());
    // SAFETY: the handle is open; `data` and `buffer` are valid for the
    // sizes given, and `ip_options` outlives the call.
    let count = unsafe {
        IcmpSendEcho(
            handle.0,
            destination,
            data.as_ptr().cast(),
            data.len() as u16,
            Some(&ip_options),
            buffer.as_mut_ptr().cast(),
            (buffer.len() * 8) as u32,
            timeout_ms(options.timeout),
        )
    };
    if count == 0 {
        // SAFETY: reads this thread's last error, set by the call above.
        let status = unsafe { GetLastError() }.0;
        return classify(
            status,
            Duration::ZERO,
            None,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        );
    }
    // SAFETY: on success the buffer starts with an ICMP_ECHO_REPLY; the
    // buffer is aligned for it and large enough.
    let reply = unsafe { &*buffer.as_ptr().cast::<ICMP_ECHO_REPLY>() };
    let from = IpAddr::V4(Ipv4Addr::from(reply.Address.to_ne_bytes()));
    classify(
        reply.Status,
        Duration::from_millis(u64::from(reply.RoundTripTime)),
        Some(reply.Options.Ttl),
        from,
    )
}

fn ping6(target: Ipv6Addr, scope_id: u32, options: &PingOptions) -> PingOutcome {
    // SAFETY: no arguments; the handle is closed by `IcmpHandle`.
    let handle = match unsafe { Icmp6CreateFile() } {
        Ok(h) => IcmpHandle(h),
        Err(e) => return PingOutcome::Failed(e.code().0 as u32),
    };
    let data = payload(options);
    let ip_options = IP_OPTION_INFORMATION {
        Ttl: options.ttl.unwrap_or(128),
        ..Default::default()
    };
    let source = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        ..Default::default()
    };
    let destination = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_addr: IN6_ADDR {
            u: IN6_ADDR_0 {
                Byte: target.octets(),
            },
        },
        Anonymous: SOCKADDR_IN6_0 {
            sin6_scope_id: scope_id,
        },
        ..Default::default()
    };
    let bytes = size_of::<ICMPV6_ECHO_REPLY_LH>() + data.len() + 64;
    let mut buffer = vec![0u64; bytes.div_ceil(8)];
    let size = (buffer.len() * 8) as u32;
    // SAFETY: the handle is open; the addresses, `data`, `ip_options` and
    // `buffer` are valid for the sizes given and outlive this synchronous
    // call (no event or APC is passed).
    let count = unsafe {
        Icmp6SendEcho2(
            handle.0,
            None,
            None,
            None,
            &source,
            &destination,
            data.as_ptr().cast(),
            data.len() as u16,
            Some(&ip_options),
            buffer.as_mut_ptr().cast(),
            size,
            timeout_ms(options.timeout),
        )
    };
    if count == 0 {
        // SAFETY: reads this thread's last error, set by the call above.
        let status = unsafe { GetLastError() }.0;
        return classify(
            status,
            Duration::ZERO,
            None,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        );
    }
    // SAFETY: the buffer holds the replies written by the call above.
    if unsafe { Icmp6ParseReplies(buffer.as_mut_ptr().cast(), size) } == 0 {
        return PingOutcome::TimedOut;
    }
    // SAFETY: the buffer starts with an ICMPV6_ECHO_REPLY; it is aligned
    // and large enough. Fields are copied out because the address type is
    // packed.
    let reply = unsafe { std::ptr::read_unaligned(buffer.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>()) };
    let words = reply.Address.sin6_addr;
    let mut octets = [0u8; 16];
    for (i, word) in words.iter().enumerate() {
        // Each word holds two address bytes in network order.
        octets[i * 2..i * 2 + 2].copy_from_slice(&word.to_ne_bytes());
    }
    classify(
        reply.Status,
        Duration::from_millis(u64::from(reply.RoundTripTime)),
        None,
        IpAddr::V6(Ipv6Addr::from(octets)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pings_loopback() {
        let outcome = ping(IpAddr::V4(Ipv4Addr::LOCALHOST), &PingOptions::default());
        assert!(
            matches!(outcome, PingOutcome::Reply { from, .. } if from == IpAddr::V4(Ipv4Addr::LOCALHOST)),
            "{outcome:?}"
        );
        let outcome = ping(IpAddr::V6(Ipv6Addr::LOCALHOST), &PingOptions::default());
        assert!(
            matches!(outcome, PingOutcome::Reply { from, .. } if from == IpAddr::V6(Ipv6Addr::LOCALHOST)),
            "{outcome:?}"
        );
    }

    #[test]
    fn classifies_statuses() {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert!(matches!(
            classify(IP_TTL_EXPIRED_TRANSIT, Duration::ZERO, None, ip),
            PingOutcome::TtlExpired { .. }
        ));
        assert_eq!(
            classify(IP_REQ_TIMED_OUT, Duration::ZERO, None, ip),
            PingOutcome::TimedOut
        );
        assert!(matches!(
            classify(11003, Duration::ZERO, None, ip),
            PingOutcome::Unreachable { .. }
        ));
    }
}
