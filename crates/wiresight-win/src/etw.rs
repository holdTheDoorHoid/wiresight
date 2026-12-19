//! Per-program network traffic from Event Tracing for Windows.
//!
//! The `Microsoft-Windows-Kernel-Network` provider reports every TCP and UDP
//! send and receive with the owning process, the byte count and both
//! endpoints. Starting a trace session for it needs administrator rights (or
//! membership of the Performance Log Users group); without them
//! [`NetTrace::start`] returns an error and the rest of the app carries on
//! without per-program numbers.
//!
//! Events arrive on a thread that Windows drives through `ProcessTrace`. The
//! callback only adds byte counts into a table; [`NetTrace::take`] swaps the
//! table out, so memory stays bounded by the number of distinct flows seen
//! between two reads.

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE, ProcessTrace, StartTraceW,
    WNODE_FLAG_TRACED_GUID,
};
use windows::core::{GUID, PCWSTR, PWSTR};

use crate::Error;

/// `Microsoft-Windows-Kernel-Network`.
const PROVIDER: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
/// `KERNEL_NETWORK_KEYWORD_IPV4 | KERNEL_NETWORK_KEYWORD_IPV6`.
const KEYWORDS: u64 = 0x10 | 0x20;
const LEVEL_INFORMATION: u8 = 4;
const SESSION_NAME: &str = "Wiresight Network Trace";
/// Value `OpenTraceW` returns on failure.
const INVALID_PROCESSTRACE_HANDLE: u64 = u64::MAX;

/// Transport protocol of a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowProtocol {
    Tcp,
    Udp,
}

/// One direction-independent conversation as the provider describes it.
///
/// The provider names its endpoints `saddr`/`sport` and `daddr`/`dport`.
/// For sends `saddr` is this machine; for receives Windows is not consistent
/// about it, so the caller should try both orientations when matching a flow
/// to the socket table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub pid: u32,
    pub protocol: FlowProtocol,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

/// Bytes moved on a flow since the previous [`NetTrace::take`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlowBytes {
    pub sent: u64,
    pub received: u64,
}

type Table = HashMap<FlowKey, FlowBytes>;

/// State shared with the event callback. Boxed and leaked for the life of the
/// trace so the callback can reach it through a raw pointer.
struct Shared {
    table: Mutex<Table>,
}

/// A running trace session. Dropping it stops the session.
pub struct NetTrace {
    shared: Arc<Shared>,
    /// Pointer handed to Windows as the callback context; reclaimed on drop.
    context: *const Shared,
    worker: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for NetTrace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetTrace").finish_non_exhaustive()
    }
}

// SAFETY: `context` points at the same `Shared` that `shared` keeps alive and
// is only dereferenced by the trace thread and in `drop`; `Shared` itself is
// `Sync` (a `Mutex`).
unsafe impl Send for NetTrace {}

/// `EVENT_TRACE_PROPERTIES` followed by room for the session name, which
/// Windows writes after the structure.
#[repr(C)]
struct Properties {
    header: EVENT_TRACE_PROPERTIES,
    name: [u16; 128],
}

impl Properties {
    fn new() -> Box<Self> {
        let mut props = Box::new(Properties {
            header: EVENT_TRACE_PROPERTIES::default(),
            name: [0; 128],
        });
        props.header.Wnode.BufferSize = size_of::<Properties>() as u32;
        props.header.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        // Query-performance-counter timestamps; cheap and precise.
        props.header.Wnode.ClientContext = 1;
        props.header.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props.header.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        props
    }
}

fn session_name() -> Vec<u16> {
    SESSION_NAME.encode_utf16().chain(Some(0)).collect()
}

fn check(code: WIN32_ERROR, what: &str) -> Result<(), Error> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else if code == ERROR_ACCESS_DENIED {
        Err(Error::AccessDenied)
    } else {
        Err(Error::Os(format!("{what} failed with error {}", code.0)))
    }
}

/// Stop a session left behind by an earlier run that did not exit cleanly.
fn stop_stale_session(name: &[u16]) {
    let mut props = Properties::new();
    // SAFETY: `name` is NUL-terminated and `props` is a correctly sized,
    // writable properties block. A missing session is reported as an error
    // code, which is ignored.
    let _ = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(name.as_ptr()),
            &mut props.header,
            EVENT_TRACE_CONTROL_STOP,
        )
    };
}

fn stop_session(name: &[u16]) {
    stop_stale_session(name);
}

impl NetTrace {
    /// Start tracing. Fails with [`Error::AccessDenied`] without
    /// administrator rights.
    pub fn start() -> Result<Self, Error> {
        let name = session_name();
        stop_stale_session(&name);

        let mut props = Properties::new();
        let mut control = CONTROLTRACE_HANDLE::default();
        // SAFETY: `control` is a valid out-pointer, `name` is NUL-terminated,
        // and `props` is writable and sized as declared in its header.
        let started =
            unsafe { StartTraceW(&mut control, PCWSTR(name.as_ptr()), &mut props.header) };
        check(started, "StartTraceW")?;

        // SAFETY: `control` is the live session just started; the GUID lives
        // in a constant.
        let enabled = unsafe {
            EnableTraceEx2(
                control,
                &PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                LEVEL_INFORMATION,
                KEYWORDS,
                0,
                0,
                None,
            )
        };
        if let Err(e) = check(enabled, "EnableTraceEx2") {
            stop_session(&name);
            return Err(e);
        }

        let shared = Arc::new(Shared {
            table: Mutex::new(HashMap::new()),
        });
        // One strong count is given to the callback and taken back in drop.
        let context = Arc::into_raw(shared.clone());

        let mut logger_name = name.clone();
        let mut logfile = EVENT_TRACE_LOGFILEW {
            LoggerName: PWSTR(logger_name.as_mut_ptr()),
            Context: context as *mut c_void,
            ..Default::default()
        };
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(on_event);

        // SAFETY: `logfile` is fully initialised; `logger_name` outlives the
        // call, and `context` stays valid until the trace is closed in drop.
        let handle = unsafe { OpenTraceW(&mut logfile) };
        if handle.Value == INVALID_PROCESSTRACE_HANDLE {
            stop_session(&name);
            // SAFETY: reclaims the strong count created above; the callback
            // never ran because the trace did not open.
            drop(unsafe { Arc::from_raw(context) });
            return Err(Error::Os("OpenTraceW failed".into()));
        }

        let worker = std::thread::Builder::new()
            .name("wiresight-etw".into())
            .spawn(move || {
                let handles = [PROCESSTRACE_HANDLE {
                    Value: handle.Value,
                }];
                // SAFETY: the handle came from OpenTraceW; the call blocks
                // until the session stops and then returns.
                let _ = unsafe { ProcessTrace(&handles, None, None) };
                // SAFETY: closing the handle this thread processed.
                let _ = unsafe { CloseTrace(handles[0]) };
            })
            .map_err(|e| {
                stop_session(&name);
                Error::Os(e.to_string())
            })?;

        Ok(NetTrace {
            shared,
            context,
            worker: Some(worker),
        })
    }

    /// Bytes per flow since the previous call.
    pub fn take(&self) -> HashMap<FlowKey, FlowBytes> {
        let mut table = self.shared.table.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *table)
    }
}

impl Drop for NetTrace {
    fn drop(&mut self) {
        stop_session(&session_name());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        // SAFETY: the trace thread has finished, so the callback can no
        // longer run; this reclaims the strong count leaked in `start`.
        drop(unsafe { Arc::from_raw(self.context) });
    }
}

/// Endpoints and size decoded from one event.
#[derive(Debug, PartialEq, Eq)]
struct Decoded {
    pid: u32,
    size: u32,
    protocol: FlowProtocol,
    sent: bool,
    source: SocketAddr,
    destination: SocketAddr,
}

/// Decode the fixed-layout start of a Kernel-Network send or receive event:
/// `PID`, `size`, `daddr`, `saddr`, `dport`, `sport`, then fields this code
/// does not need. Addresses and ports are in network byte order. Returns
/// `None` for other events and for truncated data.
fn decode(id: u16, data: &[u8]) -> Option<Decoded> {
    let (protocol, sent, v6) = match id {
        10 => (FlowProtocol::Tcp, true, false),
        11 => (FlowProtocol::Tcp, false, false),
        26 => (FlowProtocol::Tcp, true, true),
        27 => (FlowProtocol::Tcp, false, true),
        42 => (FlowProtocol::Udp, true, false),
        43 => (FlowProtocol::Udp, false, false),
        58 => (FlowProtocol::Udp, true, true),
        59 => (FlowProtocol::Udp, false, true),
        _ => return None,
    };
    let u32_at = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
    };
    let port_at = |at: usize| -> Option<u16> {
        Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?))
    };
    let pid = u32_at(0)?;
    let size = u32_at(4)?;
    let (daddr, saddr, ports_at): (IpAddr, IpAddr, usize) = if v6 {
        let d: [u8; 16] = data.get(8..24)?.try_into().ok()?;
        let s: [u8; 16] = data.get(24..40)?.try_into().ok()?;
        (Ipv6Addr::from(d).into(), Ipv6Addr::from(s).into(), 40)
    } else {
        let d: [u8; 4] = data.get(8..12)?.try_into().ok()?;
        let s: [u8; 4] = data.get(12..16)?.try_into().ok()?;
        (Ipv4Addr::from(d).into(), Ipv4Addr::from(s).into(), 16)
    };
    let dport = port_at(ports_at)?;
    let sport = port_at(ports_at + 2)?;
    Some(Decoded {
        pid,
        size,
        protocol,
        sent,
        source: SocketAddr::new(saddr, sport),
        destination: SocketAddr::new(daddr, dport),
    })
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    // SAFETY: Windows passes a valid record for the duration of the call.
    let Some(record) = (unsafe { record.as_ref() }) else {
        return;
    };
    if record.EventHeader.ProviderId != PROVIDER {
        return;
    }
    let len = usize::from(record.UserDataLength);
    if record.UserData.is_null() || len == 0 {
        return;
    }
    // SAFETY: Windows guarantees `UserData` points at `UserDataLength`
    // readable bytes for the duration of the callback.
    let data = unsafe { std::slice::from_raw_parts(record.UserData.cast::<u8>(), len) };
    let Some(event) = decode(record.EventHeader.EventDescriptor.Id, data) else {
        return;
    };
    // SAFETY: `UserContext` is the pointer given as `Context` in `start`,
    // which stays valid until the trace thread has finished.
    let Some(shared) = (unsafe { record.UserContext.cast::<Shared>().as_ref() }) else {
        return;
    };
    let key = FlowKey {
        pid: event.pid,
        protocol: event.protocol,
        source: event.source,
        destination: event.destination,
    };
    let mut table = shared.table.lock().unwrap_or_else(|e| e.into_inner());
    // Bound memory if nothing reads the table for a long time.
    if table.len() > 200_000 && !table.contains_key(&key) {
        return;
    }
    let entry = table.entry(key).or_default();
    if event.sent {
        entry.sent += u64::from(event.size);
    } else {
        entry.received += u64::from(event.size);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ipv4_tcp_send() {
        let mut data = Vec::new();
        data.extend_from_slice(&1234u32.to_le_bytes());
        data.extend_from_slice(&1500u32.to_le_bytes());
        data.extend_from_slice(&[93, 184, 216, 34]); // daddr
        data.extend_from_slice(&[192, 168, 1, 47]); // saddr
        data.extend_from_slice(&443u16.to_be_bytes());
        data.extend_from_slice(&51000u16.to_be_bytes());
        data.extend_from_slice(&[0; 16]);
        let event = decode(10, &data).expect("decodes");
        assert_eq!(event.pid, 1234);
        assert_eq!(event.size, 1500);
        assert!(event.sent);
        assert_eq!(event.protocol, FlowProtocol::Tcp);
        assert_eq!(
            event.destination,
            "93.184.216.34:443".parse().expect("addr")
        );
        assert_eq!(event.source, "192.168.1.47:51000".parse().expect("addr"));
    }

    #[test]
    fn decodes_ipv6_udp_receive() {
        let d: Ipv6Addr = "2606:4700::1111".parse().expect("addr");
        let s: Ipv6Addr = "fe80::1".parse().expect("addr");
        let mut data = Vec::new();
        data.extend_from_slice(&8u32.to_le_bytes());
        data.extend_from_slice(&64u32.to_le_bytes());
        data.extend_from_slice(&d.octets());
        data.extend_from_slice(&s.octets());
        data.extend_from_slice(&53u16.to_be_bytes());
        data.extend_from_slice(&50000u16.to_be_bytes());
        let event = decode(59, &data).expect("decodes");
        assert!(!event.sent);
        assert_eq!(event.protocol, FlowProtocol::Udp);
        assert_eq!(event.destination, SocketAddr::new(d.into(), 53));
        assert_eq!(event.source.port(), 50000);
    }

    #[test]
    fn rejects_truncated_and_unrelated_events() {
        assert_eq!(decode(10, &[0; 19]), None);
        assert_eq!(decode(26, &[0; 43]), None);
        assert_eq!(decode(12, &[0; 64]), None);
    }

    #[test]
    #[ignore = "needs administrator rights; run elevated with --ignored --nocapture"]
    fn traces_this_machine() {
        let trace = NetTrace::start().expect("trace starts");
        std::thread::sleep(std::time::Duration::from_secs(5));
        let flows = trace.take();
        let total: u64 = flows.values().map(|b| b.sent + b.received).sum();
        println!("{} flows, {total} bytes", flows.len());
    }
}
