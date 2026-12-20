//! ICMP echo ("ping") through the IP Helper API, which needs no
//! administrator rights. Used for device discovery, latency and loss
//! measurement, and route tracing (by limiting the TTL).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, GetLastError, HANDLE, WAIT_OBJECT_0,
};
use windows::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY_LH, IP_OPTION_INFORMATION, Icmp6CreateFile,
    Icmp6ParseReplies, Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile, IcmpParseReplies,
    IcmpSendEcho, IcmpSendEcho2Ex,
};
use windows::Win32::Networking::WinSock::{
    AF_INET6, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN6, SOCKADDR_IN6_0,
};
use windows::Win32::System::IO::IO_STATUS_BLOCK;
use windows::Win32::System::Threading::{
    CreateEventW, ResetEvent, WaitForMultipleObjects, WaitForSingleObject,
};
use windows::core::PCWSTR;

use crate::Error;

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

/// Most echo requests one [`PingBatch`] keeps in flight.
pub const MAX_PINGS_IN_FLIGHT: usize = 1024;

/// A request whose event has not fired this long after its timeout is
/// reported as timed out; its buffer stays reserved until the event fires.
const STUCK_GRACE: Duration = Duration::from_secs(5);

/// A manual-reset event, closed when dropped.
struct Event(HANDLE);

impl Event {
    fn new() -> Option<Self> {
        // SAFETY: no security attributes and no name; the handle is
        // closed by `Drop`.
        unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
            .ok()
            .map(Event)
    }

    /// Whether the event has fired, waiting at most `ms` milliseconds.
    fn wait(&self, ms: u32) -> bool {
        // SAFETY: the handle is a live event owned by `self`.
        let status = unsafe { WaitForSingleObject(self.0, ms) };
        status == WAIT_OBJECT_0
    }
}

impl Drop for Event {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateEventW and is closed once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// One request slot: an event and the reply buffer the system writes to.
struct Slot {
    event: Event,
    buffer: Box<[u64]>,
    /// Set while the system may still write to `buffer`.
    pending: Option<Pending>,
}

#[derive(Clone, Copy)]
struct Pending {
    tag: u64,
    deadline: Instant,
    /// Already reported as timed out (the event never fired).
    reported: bool,
}

/// Many IPv4 echo requests in flight from one thread, through
/// `IcmpSendEcho2Ex` with an event per request. No thread blocks per
/// request: [`PingBatch::send`] returns at once and [`PingBatch::poll`]
/// collects the answers.
///
/// A reply buffer is only reused after its event has fired, so the
/// system never writes to memory that has been handed back. Dropping the
/// batch waits for requests still in flight (each ends by its own
/// timeout); a request that never ends keeps its buffer for ever rather
/// than freeing memory the system might still write to.
pub struct PingBatch {
    handle: IcmpHandle,
    slots: Vec<Slot>,
    /// Request data and options, read by the system during each request.
    data: Box<[u8]>,
    options: Box<IP_OPTION_INFORMATION>,
}

impl std::fmt::Debug for PingBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PingBatch")
            .field("slots", &self.slots.len())
            .field("in_flight", &self.in_flight())
            .finish_non_exhaustive()
    }
}

impl PingBatch {
    /// A batch with room for `capacity` requests at once (1 to
    /// [`MAX_PINGS_IN_FLIGHT`]). `options.timeout` is not used here; each
    /// request gives its own.
    pub fn new(capacity: usize, options: &PingOptions) -> Result<Self, Error> {
        // SAFETY: no arguments; the handle is closed by `IcmpHandle`.
        let handle = unsafe { IcmpCreateFile() }
            .map(IcmpHandle)
            .map_err(|e| Error::Os(format!("IcmpCreateFile failed ({})", e.code().0)))?;
        let data: Box<[u8]> = payload(options).into_boxed_slice();
        // Reply structure, echoed data, an ICMP error message, and the
        // status block the system keeps at the end for asynchronous calls.
        let bytes = size_of::<ICMP_ECHO_REPLY>() + data.len() + 64 + size_of::<IO_STATUS_BLOCK>();
        let mut slots = Vec::new();
        for _ in 0..capacity.clamp(1, MAX_PINGS_IN_FLIGHT) {
            let Some(event) = Event::new() else { break };
            slots.push(Slot {
                event,
                buffer: vec![0u64; bytes.div_ceil(8)].into_boxed_slice(),
                pending: None,
            });
        }
        if slots.is_empty() {
            return Err(Error::Os("could not create events".into()));
        }
        Ok(PingBatch {
            handle,
            slots,
            data,
            options: Box::new(IP_OPTION_INFORMATION {
                Ttl: options.ttl.unwrap_or(128),
                ..Default::default()
            }),
        })
    }

    /// Requests that may be sent now.
    pub fn free(&self) -> usize {
        self.slots.iter().filter(|s| s.pending.is_none()).count()
    }

    /// Requests waiting for an answer (including stuck ones).
    pub fn in_flight(&self) -> usize {
        self.slots.len() - self.free()
    }

    /// Send one echo request to `target` from the interface that owns
    /// `source` (any when `None`). Returns at once. `Some` is an outcome
    /// known straight away (the request could not be sent, or finished
    /// already); otherwise the answer comes from [`PingBatch::poll`] with
    /// the same `tag`. With no free slot, returns `Some(Failed)`.
    pub fn send(
        &mut self,
        tag: u64,
        target: Ipv4Addr,
        source: Option<Ipv4Addr>,
        timeout: Duration,
    ) -> Option<PingOutcome> {
        let Some(index) = self.slots.iter().position(|s| s.pending.is_none()) else {
            return Some(PingOutcome::Failed(u32::MAX));
        };
        let slot = &mut self.slots[index];
        slot.buffer.fill(0);
        // SAFETY: the event is live and owned by the slot; no request is
        // using it (the slot is free).
        if unsafe { ResetEvent(slot.event.0) }.is_err() {
            return Some(PingOutcome::Failed(u32::MAX));
        }
        let size = (slot.buffer.len() * 8) as u32;
        // SAFETY: the handle and event are open. `data`, `options` and the
        // slot's buffer are heap allocations owned by `self` that are not
        // moved, written or freed while the request is pending: the slot
        // is marked pending below and only freed again after its event
        // fires, and `Drop` waits for (or leaks) pending buffers.
        let count = unsafe {
            IcmpSendEcho2Ex(
                self.handle.0,
                Some(slot.event.0),
                None,
                None,
                source.map_or(0, |s| u32::from_ne_bytes(s.octets())),
                u32::from_ne_bytes(target.octets()),
                self.data.as_ptr().cast(),
                self.data.len() as u16,
                Some(&*self.options),
                slot.buffer.as_mut_ptr().cast(),
                size,
                timeout_ms(timeout),
            )
        };
        if count != 0 {
            // Finished during the call.
            return Some(read_reply(&mut slot.buffer, size, count));
        }
        // SAFETY: reads this thread's last error, set by the call above.
        let status = unsafe { GetLastError() };
        if status != ERROR_IO_PENDING {
            return Some(classify(
                status.0,
                Duration::ZERO,
                None,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            ));
        }
        slot.pending = Some(Pending {
            tag,
            deadline: Instant::now() + timeout + STUCK_GRACE,
            reported: false,
        });
        None
    }

    /// Wait up to `wait` for answers and return those that came in, by
    /// tag. Returns at once when nothing is in flight.
    pub fn poll(&mut self, wait: Duration) -> Vec<(u64, PingOutcome)> {
        let handles: Vec<HANDLE> = self
            .slots
            .iter()
            .filter(|s| s.pending.is_some_and(|p| !p.reported))
            .take(64)
            .map(|s| s.event.0)
            .collect();
        if handles.is_empty() {
            return Vec::new();
        }
        // SAFETY: every handle is a live event owned by `self`, and there
        // are between 1 and 64 of them.
        let _ = unsafe { WaitForMultipleObjects(&handles, false, timeout_ms(wait)) };
        let now = Instant::now();
        let mut out = Vec::new();
        for slot in &mut self.slots {
            let Some(pending) = slot.pending else {
                continue;
            };
            if slot.event.wait(0) {
                slot.pending = None;
                if !pending.reported {
                    let size = (slot.buffer.len() * 8) as u32;
                    out.push((pending.tag, read_reply(&mut slot.buffer, size, 0)));
                }
            } else if !pending.reported && now >= pending.deadline {
                // The system never finished it: report it, but keep the
                // buffer reserved until the event fires.
                slot.pending = Some(Pending {
                    reported: true,
                    ..pending
                });
                out.push((pending.tag, PingOutcome::TimedOut));
            }
        }
        out
    }
}

/// Read the reply the system wrote into `buffer`. `count` is the number of
/// replies when known; zero asks `IcmpParseReplies`.
fn read_reply(buffer: &mut [u64], size: u32, count: u32) -> PingOutcome {
    let count = if count == 0 {
        // SAFETY: the buffer holds a finished reply of `size` bytes.
        unsafe { IcmpParseReplies(buffer.as_mut_ptr().cast(), size) }
    } else {
        count
    };
    // SAFETY: the buffer is larger than one ICMP_ECHO_REPLY and 8-byte
    // aligned; the system wrote the reply (or the status of a failure) at
    // its start. Read as a copy; the pointers inside are not followed.
    let reply = unsafe { std::ptr::read_unaligned(buffer.as_ptr().cast::<ICMP_ECHO_REPLY>()) };
    let status = if count == 0 && reply.Status == IP_SUCCESS {
        IP_REQ_TIMED_OUT
    } else {
        reply.Status
    };
    classify(
        status,
        Duration::from_millis(u64::from(reply.RoundTripTime)),
        Some(reply.Options.Ttl),
        IpAddr::V4(Ipv4Addr::from(reply.Address.to_ne_bytes())),
    )
}

impl Drop for PingBatch {
    fn drop(&mut self) {
        let mut leaked = false;
        for slot in std::mem::take(&mut self.slots) {
            match slot.pending {
                None => drop(slot),
                Some(pending) => {
                    let left = pending.deadline.saturating_duration_since(Instant::now());
                    if slot.event.wait(timeout_ms(left)) {
                        drop(slot);
                    } else {
                        // Still owned by the system: never free it.
                        std::mem::forget(slot);
                        leaked = true;
                    }
                }
            }
        }
        if leaked {
            // A request that never ended may still read these.
            std::mem::forget(std::mem::take(&mut self.data));
            std::mem::forget(std::mem::take(&mut self.options));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_pings_loopback_many_at_once() {
        let mut batch = PingBatch::new(8, &PingOptions::default()).expect("batch");
        let mut answers = Vec::new();
        for tag in 0..8u64 {
            if let Some(outcome) =
                batch.send(tag, Ipv4Addr::LOCALHOST, None, Duration::from_secs(1))
            {
                answers.push((tag, outcome));
            }
        }
        assert!(batch.free() + batch.in_flight() == 8);
        let deadline = Instant::now() + Duration::from_secs(5);
        while batch.in_flight() > 0 && Instant::now() < deadline {
            answers.extend(batch.poll(Duration::from_millis(100)));
        }
        assert_eq!(answers.len(), 8, "{answers:?}");
        for (_, outcome) in &answers {
            assert!(
                matches!(outcome, PingOutcome::Reply { from, .. } if *from == IpAddr::V4(Ipv4Addr::LOCALHOST)),
                "{outcome:?}"
            );
        }
        assert_eq!(batch.free(), 8);
        // Slots are reused.
        assert!(
            batch
                .send(99, Ipv4Addr::LOCALHOST, None, Duration::from_secs(1))
                .is_none()
                || batch.free() == 8
        );
    }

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
