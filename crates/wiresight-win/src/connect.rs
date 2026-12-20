//! Many TCP connection attempts in flight from one thread: non-blocking
//! sockets watched with `WSAPoll`. Used to probe for devices and to scan
//! ports without a thread per attempt. Nothing is sent or read once a
//! connection opens; it is closed at once.

use std::net::SocketAddr;
use std::sync::Once;
use std::time::{Duration, Instant};

use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, FIONBIO, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, IPPROTO_TCP, POLLERR,
    POLLHUP, POLLWRNORM, SO_ERROR, SOCK_STREAM, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_IN6_0, SOCKET, SOL_SOCKET, WSADATA, WSAECONNREFUSED, WSAEWOULDBLOCK, WSAGetLastError,
    WSAPOLLFD, WSAPoll, WSAStartup, closesocket, connect, getsockopt, ioctlsocket, socket,
};
use windows::core::PSTR;

/// Most connection attempts one [`ConnectBatch`] keeps open at once.
pub const MAX_CONNECTS_IN_FLIGHT: usize = 1024;

/// How one connection attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectOutcome {
    /// The connection opened (and was closed again).
    Open,
    /// The device answered that nothing listens there.
    Refused,
    /// No answer before the timeout.
    TimedOut,
    /// Another error; the number is the Winsock code.
    Failed(i32),
}

/// A socket closed when dropped.
struct Socket(SOCKET);

impl Drop for Socket {
    fn drop(&mut self) {
        // SAFETY: the socket came from `socket` and is closed once.
        let _ = unsafe { closesocket(self.0) };
    }
}

impl Socket {
    /// The pending error on the socket (`SO_ERROR`), zero when none.
    fn error(&self) -> i32 {
        let mut value = 0i32;
        let mut length = size_of::<i32>() as i32;
        // SAFETY: the socket is open; `value` is 4 writable bytes and
        // `length` says so.
        let status = unsafe {
            getsockopt(
                self.0,
                SOL_SOCKET,
                SO_ERROR,
                PSTR(std::ptr::addr_of_mut!(value).cast()),
                &mut length,
            )
        };
        if status != 0 { -1 } else { value }
    }
}

fn winsock() {
    static START: Once = Once::new();
    START.call_once(|| {
        let mut data = WSADATA::default();
        // SAFETY: `data` is a valid out-pointer. Winsock counts start-ups;
        // this one is never undone, as the standard library also keeps it.
        let _ = unsafe { WSAStartup(0x0202, &mut data) };
    });
}

fn outcome_of(code: i32) -> ConnectOutcome {
    match code {
        0 => ConnectOutcome::Open,
        c if c == WSAECONNREFUSED.0 => ConnectOutcome::Refused,
        c => ConnectOutcome::Failed(c),
    }
}

struct Attempt {
    socket: Socket,
    tag: u64,
    deadline: Instant,
}

/// Connection attempts in flight, polled together.
pub struct ConnectBatch {
    attempts: Vec<Attempt>,
    capacity: usize,
}

impl std::fmt::Debug for ConnectBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectBatch")
            .field("in_flight", &self.attempts.len())
            .field("capacity", &self.capacity)
            .finish()
    }
}

impl ConnectBatch {
    /// Room for `capacity` attempts at once (1 to
    /// [`MAX_CONNECTS_IN_FLIGHT`]).
    pub fn new(capacity: usize) -> Self {
        winsock();
        ConnectBatch {
            attempts: Vec::new(),
            capacity: capacity.clamp(1, MAX_CONNECTS_IN_FLIGHT),
        }
    }

    pub fn free(&self) -> usize {
        self.capacity.saturating_sub(self.attempts.len())
    }

    pub fn in_flight(&self) -> usize {
        self.attempts.len()
    }

    /// Start connecting to `addr`. Returns at once: `Some` when the result
    /// is already known (including no free room), otherwise the result
    /// comes from [`ConnectBatch::poll`] with the same `tag`.
    pub fn start(
        &mut self,
        tag: u64,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Option<ConnectOutcome> {
        if self.free() == 0 {
            return Some(ConnectOutcome::Failed(-1));
        }
        let family = if addr.is_ipv4() { AF_INET } else { AF_INET6 };
        // SAFETY: plain arguments; the socket is closed by `Socket`.
        let raw = match unsafe { socket(i32::from(family.0), SOCK_STREAM, IPPROTO_TCP.0) } {
            Ok(s) => s,
            Err(e) => return Some(ConnectOutcome::Failed(e.code().0)),
        };
        let sock = Socket(raw);
        let mut on: u32 = 1;
        // SAFETY: the socket is open; `on` is a valid in/out pointer.
        if unsafe { ioctlsocket(sock.0, FIONBIO, &mut on) } != 0 {
            // SAFETY: reads this thread's last Winsock error.
            return Some(ConnectOutcome::Failed(unsafe { WSAGetLastError() }.0));
        }
        let status = match addr {
            SocketAddr::V4(v4) => {
                let raw = SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_port: v4.port().to_be(),
                    sin_addr: IN_ADDR {
                        S_un: IN_ADDR_0 {
                            S_addr: u32::from_ne_bytes(v4.ip().octets()),
                        },
                    },
                    sin_zero: [0; 8],
                };
                // SAFETY: the socket is open; `raw` is a complete IPv4
                // address structure of the length given.
                unsafe {
                    connect(
                        sock.0,
                        std::ptr::addr_of!(raw).cast::<SOCKADDR>(),
                        size_of::<SOCKADDR_IN>() as i32,
                    )
                }
            }
            SocketAddr::V6(v6) => {
                let raw = SOCKADDR_IN6 {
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
                // SAFETY: as above, with an IPv6 address structure.
                unsafe {
                    connect(
                        sock.0,
                        std::ptr::addr_of!(raw).cast::<SOCKADDR>(),
                        size_of::<SOCKADDR_IN6>() as i32,
                    )
                }
            }
        };
        if status == 0 {
            return Some(ConnectOutcome::Open);
        }
        // SAFETY: reads this thread's last Winsock error, set by `connect`.
        let error = unsafe { WSAGetLastError() };
        if error != WSAEWOULDBLOCK {
            return Some(outcome_of(error.0));
        }
        self.attempts.push(Attempt {
            socket: sock,
            tag,
            deadline: Instant::now() + timeout,
        });
        None
    }

    /// Wait up to `wait` for attempts to finish and return those that did,
    /// by tag, including those past their timeout. Returns at once when
    /// nothing is in flight.
    pub fn poll(&mut self, wait: Duration) -> Vec<(u64, ConnectOutcome)> {
        if self.attempts.is_empty() {
            return Vec::new();
        }
        let mut fds: Vec<WSAPOLLFD> = self
            .attempts
            .iter()
            .map(|a| WSAPOLLFD {
                fd: a.socket.0,
                events: POLLWRNORM,
                revents: Default::default(),
            })
            .collect();
        let ms = wait.as_millis().min(60_000) as i32;
        // SAFETY: `fds` holds one valid entry per open socket and its
        // length is passed with it.
        let ready = unsafe { WSAPoll(fds.as_mut_ptr(), fds.len() as u32, ms) };
        let now = Instant::now();
        let mut out = Vec::new();
        let mut keep = Vec::with_capacity(self.attempts.len());
        for (attempt, fd) in std::mem::take(&mut self.attempts).into_iter().zip(&fds) {
            let events = if ready > 0 { fd.revents.0 } else { 0 };
            if events & (POLLERR.0 | POLLHUP.0) != 0 {
                let code = attempt.socket.error();
                out.push((
                    attempt.tag,
                    if code == 0 {
                        ConnectOutcome::Refused
                    } else {
                        outcome_of(code)
                    },
                ));
            } else if events & POLLWRNORM.0 != 0 {
                out.push((attempt.tag, outcome_of(attempt.socket.error())));
            } else if now >= attempt.deadline {
                // Some Windows versions do not report a refused connection
                // through WSAPoll; the socket's error still says so.
                let outcome = match attempt.socket.error() {
                    c if c == WSAECONNREFUSED.0 => ConnectOutcome::Refused,
                    _ => ConnectOutcome::TimedOut,
                };
                out.push((attempt.tag, outcome));
            } else {
                keep.push(attempt);
            }
        }
        self.attempts = keep;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};

    #[test]
    fn connects_to_loopback_without_blocking() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let open = listener.local_addr().expect("addr").port();
        let closed = {
            let spare = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
            spare.local_addr().expect("addr").port()
        };
        let mut batch = ConnectBatch::new(4);
        let mut results = Vec::new();
        for (tag, port) in [(1u64, open), (2, closed)] {
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            if let Some(o) = batch.start(tag, addr, Duration::from_secs(3)) {
                results.push((tag, o));
            }
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while batch.in_flight() > 0 && Instant::now() < deadline {
            results.extend(batch.poll(Duration::from_millis(100)));
        }
        results.sort_by_key(|r| r.0);
        assert_eq!(
            results,
            vec![(1, ConnectOutcome::Open), (2, ConnectOutcome::Refused)]
        );
        assert_eq!(batch.free(), 4);
        drop(listener);
    }

    #[test]
    fn full_batch_refuses_more() {
        let mut batch = ConnectBatch::new(1);
        assert_eq!(batch.free(), 1);
        // With no room left, nothing is started.
        batch.capacity = 0;
        assert_eq!(
            batch.start(
                1,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
                Duration::ZERO
            ),
            Some(ConnectOutcome::Failed(-1))
        );
    }
}
