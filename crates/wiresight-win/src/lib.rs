//! Thin wrappers over the Win32 APIs the rest of the workspace needs.
//!
//! This is the only crate in the workspace that may contain `unsafe`. Every
//! other crate carries `#![forbid(unsafe_code)]`, so an audit of memory safety
//! starts and ends here. Each wrapper owns its handles through a guard type
//! and exposes a safe function that takes and returns ordinary Rust values.

#[cfg(windows)]
mod adapters;
#[cfg(windows)]
mod connect;
#[cfg(windows)]
mod credentials;
#[cfg(windows)]
mod dns;
#[cfg(windows)]
mod elevation;
#[cfg(windows)]
mod etw;
#[cfg(windows)]
mod eventlog;
#[cfg(windows)]
mod icmp;
#[cfg(windows)]
mod icon;
mod icon_pixels;
#[cfg(windows)]
mod idle;
#[cfg(windows)]
mod localtime;
#[cfg(windows)]
mod mcast;
#[cfg(windows)]
mod neighbors;
#[cfg(windows)]
mod notify;
#[cfg(windows)]
mod pdh;
#[cfg(windows)]
mod process;
#[cfg(windows)]
mod proxy;
#[cfg(windows)]
mod registry;
#[cfg(windows)]
mod resolvers;
#[cfg(windows)]
mod services;
#[cfg(windows)]
mod signature;
#[cfg(windows)]
mod startup;
#[cfg(windows)]
mod task;
#[cfg(windows)]
mod tray;
#[cfg(windows)]
mod version;
pub mod wfp;
#[cfg(windows)]
mod wide;
#[cfg(windows)]
mod wlan;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("text contains an embedded NUL character")]
    EmbeddedNul,
    #[error("stored secret is not valid text")]
    BadSecret,
    #[error("secret is too long to store")]
    SecretTooLong,
    #[error("{0}")]
    Os(String),
    #[error("administrator rights are needed")]
    AccessDenied,
    #[error("not supported on this platform")]
    Unsupported,
}

#[cfg(windows)]
pub use adapters::{AdapterAddress, AdapterInfo, list_adapters};
#[cfg(windows)]
pub use connect::{ConnectBatch, ConnectOutcome, MAX_CONNECTS_IN_FLIGHT};
#[cfg(windows)]
pub use credentials::{delete_secret, read_secret, write_secret};
#[cfg(windows)]
pub use dns::{init_com_security, names_from_cache, reverse_lookup};
#[cfg(windows)]
pub use elevation::{is_elevated, run_elevated};
#[cfg(windows)]
pub use etw::{FlowBytes, FlowKey, FlowProtocol, NetTrace};
#[cfg(windows)]
pub use eventlog::{EventLevel, EventLog};
#[cfg(windows)]
pub use icmp::{MAX_PINGS_IN_FLIGHT, PingBatch, PingOptions, PingOutcome, ping, ping_v6_scoped};
#[cfg(windows)]
pub use icon::{program_icon, stock_icon};
pub use icon_pixels::{Icon, MAX_ICON_SIZE, StockIcon};
#[cfg(windows)]
pub use idle::{idle_seconds, session_locked};
#[cfg(windows)]
pub use localtime::utc_offset_minutes;
#[cfg(windows)]
pub use mcast::bind_shared_udp;
#[cfg(windows)]
pub use neighbors::{
    Neighbor, NeighborState, arp_request, neighbor_table, set_multicast_interface_v4,
    set_multicast_interface_v6,
};
#[cfg(windows)]
pub use notify::{Notifier, local_time, warning_sound, work_area};
#[cfg(windows)]
pub use pdh::{CounterId, MemoryInfo, PerfQuery, memory_info};
#[cfg(windows)]
pub use process::{ProcessRow, image_path, list_processes, process_user};
#[cfg(windows)]
pub use proxy::{WinHttpProxy, winhttp_proxy};
#[cfg(windows)]
pub use registry::{RegRoot, RegValue, read_reg_value};
#[cfg(windows)]
pub use resolvers::{InternetFacts, internet_facts};
#[cfg(windows)]
pub use services::{ServiceInfo, services_by_pid};
#[cfg(windows)]
pub use signature::verify_signature;
#[cfg(windows)]
pub use startup::{set_startup_command, startup_command};
#[cfg(windows)]
pub use task::{SignInTask, remove_sign_in_task, set_sign_in_task, sign_in_task};
#[cfg(windows)]
pub use tray::{Tray, TrayEvent, TrayState};
#[cfg(windows)]
pub use version::file_version;
#[cfg(windows)]
pub use wlan::{WifiConnection, WifiInterface, WifiNetwork, WifiSecurity, wifi_interfaces};

#[cfg(not(windows))]
mod fallback {
    use super::Error;
    use std::path::Path;
    use wiresight_core::SignatureStatus;

    pub fn verify_signature(_path: &Path) -> SignatureStatus {
        SignatureStatus::Unavailable {
            reason: "signature checks need Windows".into(),
        }
    }
    pub fn read_secret(_target: &str) -> Result<Option<String>, Error> {
        Err(Error::Unsupported)
    }
    pub fn write_secret(_target: &str, _secret: &str) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    pub fn delete_secret(_target: &str) -> Result<(), Error> {
        Err(Error::Unsupported)
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ProcessRow {
        pub pid: u32,
        pub parent_pid: u32,
        pub name: String,
        pub started: u64,
        pub cpu_100ns: u64,
        pub working_set: u64,
        pub private_bytes: u64,
        pub threads: u32,
        pub handles: u32,
        pub session_id: u32,
        pub read_bytes: u64,
        pub written_bytes: u64,
    }

    pub fn list_processes() -> Result<Vec<ProcessRow>, Error> {
        Err(Error::Unsupported)
    }
    pub fn image_path(_pid: u32) -> Option<std::path::PathBuf> {
        None
    }
    pub fn process_user(_pid: u32) -> Option<String> {
        None
    }

    pub fn init_com_security() -> bool {
        false
    }

    pub fn names_from_cache() -> std::collections::HashMap<std::net::IpAddr, String> {
        Default::default()
    }
    pub fn reverse_lookup(_ip: std::net::IpAddr) -> Option<String> {
        None
    }
    #[derive(Debug)]
    pub struct Notifier;
    impl Notifier {
        pub fn new() -> Option<Self> {
            None
        }
        pub fn show(&self, _title: &str, _body: &str, _warning: bool, _image: Option<super::Icon>) {
        }
    }
    pub fn warning_sound() {}
    pub fn program_icon(_path: &Path, _size: u32) -> Option<super::Icon> {
        None
    }
    pub fn stock_icon(_kind: super::StockIcon, _size: u32) -> Option<super::Icon> {
        None
    }
    pub fn work_area() -> Option<(i32, i32, i32, i32)> {
        None
    }
    pub fn startup_command(_name: &str) -> Option<String> {
        None
    }
    pub fn set_startup_command(_name: &str, _command: Option<&str>) -> Result<(), String> {
        Err("only on Windows".into())
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SignInTask {
        pub program: String,
        pub arguments: String,
        pub highest: bool,
    }
    pub fn sign_in_task(_name: &str) -> Result<Option<SignInTask>, String> {
        Ok(None)
    }
    pub fn set_sign_in_task(_name: &str, _program: &Path, _arguments: &str) -> Result<(), String> {
        Err("only on Windows".into())
    }
    pub fn remove_sign_in_task(_name: &str) -> Result<(), String> {
        Ok(())
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TrayEvent {
        Open,
        Snooze(u32),
        ToggleIncognito,
        ToggleMiniViewer,
        Quit,
    }
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct TrayState {
        pub incognito: bool,
        pub mini_viewer: bool,
        pub snoozed: Option<String>,
        pub tip: String,
    }
    #[derive(Debug)]
    pub struct Tray;
    impl Tray {
        pub fn new(
            _icon: Vec<u8>,
            _size: u32,
            _wake: Box<dyn Fn() + Send>,
        ) -> Option<(Self, std::sync::mpsc::Receiver<TrayEvent>)> {
            None
        }
        pub fn set_state(&self, _state: TrayState) {}
        pub fn notify(
            &self,
            _title: &str,
            _body: &str,
            _warning: bool,
            _image: Option<super::Icon>,
        ) {
        }
    }
    /// Day of week (0 = Sunday), hour and minute; UTC off Windows.
    pub fn local_time() -> (u8, u8, u8) {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        (
            ((secs / 86_400 + 4) % 7) as u8,
            ((secs / 3600) % 24) as u8,
            ((secs / 60) % 60) as u8,
        )
    }
    pub fn is_elevated() -> bool {
        false
    }
    pub fn run_elevated(_exe: &Path, _arguments: &str) -> Result<(), Error> {
        Err(Error::Unsupported)
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ServiceInfo {
        pub name: String,
        pub display_name: String,
    }
    pub fn services_by_pid() -> Result<std::collections::HashMap<u32, Vec<ServiceInfo>>, Error> {
        Err(Error::Unsupported)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum FlowProtocol {
        Tcp,
        Udp,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct FlowKey {
        pub pid: u32,
        pub protocol: FlowProtocol,
        pub source: std::net::SocketAddr,
        pub destination: std::net::SocketAddr,
    }
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct FlowBytes {
        pub sent: u64,
        pub received: u64,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AdapterAddress {
        pub ip: std::net::IpAddr,
        pub prefix_len: u8,
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AdapterInfo {
        pub index: u32,
        pub ipv6_index: u32,
        pub name: String,
        pub description: String,
        pub mac: Option<[u8; 6]>,
        pub up: bool,
        pub if_type: u32,
        pub mtu: u32,
        pub speed_bps: u64,
        pub addresses: Vec<AdapterAddress>,
        pub gateways: Vec<std::net::IpAddr>,
        pub dns_servers: Vec<std::net::IpAddr>,
        pub dns_suffix: String,
        pub dhcp_server: Option<std::net::IpAddr>,
    }
    pub fn list_adapters() -> Result<Vec<AdapterInfo>, Error> {
        Err(Error::Unsupported)
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum NeighborState {
        Unreachable,
        Incomplete,
        Probe,
        Delay,
        Stale,
        Reachable,
        Permanent,
        Other(i32),
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Neighbor {
        pub ip: std::net::IpAddr,
        pub mac: Option<[u8; 6]>,
        pub if_index: u32,
        pub state: NeighborState,
        pub is_router: bool,
    }
    pub fn neighbor_table() -> Result<Vec<Neighbor>, Error> {
        Err(Error::Unsupported)
    }
    pub fn arp_request(
        _target: std::net::Ipv4Addr,
        _source: Option<std::net::Ipv4Addr>,
    ) -> Result<[u8; 6], u32> {
        Err(u32::MAX)
    }
    pub fn set_multicast_interface_v4(
        _socket: &std::net::UdpSocket,
        _local: std::net::Ipv4Addr,
    ) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    pub fn set_multicast_interface_v6(
        _socket: &std::net::UdpSocket,
        _index: u32,
    ) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum PingOutcome {
        Reply {
            rtt: std::time::Duration,
            ttl: Option<u8>,
            from: std::net::IpAddr,
        },
        TtlExpired {
            rtt: std::time::Duration,
            from: std::net::IpAddr,
        },
        Unreachable {
            from: Option<std::net::IpAddr>,
            status: u32,
        },
        TimedOut,
        Failed(u32),
    }
    impl PingOutcome {
        pub fn rtt(&self) -> Option<std::time::Duration> {
            match self {
                PingOutcome::Reply { rtt, .. } => Some(*rtt),
                _ => None,
            }
        }
    }
    #[derive(Debug, Clone, Copy)]
    pub struct PingOptions {
        pub timeout: std::time::Duration,
        pub ttl: Option<u8>,
        pub payload: u16,
    }
    impl Default for PingOptions {
        fn default() -> Self {
            PingOptions {
                timeout: std::time::Duration::from_secs(1),
                ttl: None,
                payload: 32,
            }
        }
    }
    pub fn ping(_target: std::net::IpAddr, _options: &PingOptions) -> PingOutcome {
        PingOutcome::Failed(0)
    }

    pub const MAX_PINGS_IN_FLIGHT: usize = 1024;
    #[derive(Debug)]
    pub struct PingBatch;
    impl PingBatch {
        pub fn new(_capacity: usize, _options: &PingOptions) -> Result<Self, Error> {
            Err(Error::Unsupported)
        }
        pub fn free(&self) -> usize {
            0
        }
        pub fn in_flight(&self) -> usize {
            0
        }
        pub fn send(
            &mut self,
            _tag: u64,
            _target: std::net::Ipv4Addr,
            _source: Option<std::net::Ipv4Addr>,
            _timeout: std::time::Duration,
        ) -> Option<PingOutcome> {
            Some(PingOutcome::Failed(0))
        }
        pub fn poll(&mut self, _wait: std::time::Duration) -> Vec<(u64, PingOutcome)> {
            Vec::new()
        }
    }

    pub const MAX_CONNECTS_IN_FLIGHT: usize = 1024;
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ConnectOutcome {
        Open,
        Refused,
        TimedOut,
        Failed(i32),
    }
    #[derive(Debug)]
    pub struct ConnectBatch;
    impl ConnectBatch {
        pub fn new(_capacity: usize) -> Self {
            ConnectBatch
        }
        pub fn free(&self) -> usize {
            1
        }
        pub fn in_flight(&self) -> usize {
            0
        }
        pub fn start(
            &mut self,
            _tag: u64,
            _addr: std::net::SocketAddr,
            _timeout: std::time::Duration,
        ) -> Option<ConnectOutcome> {
            Some(ConnectOutcome::Failed(0))
        }
        pub fn poll(&mut self, _wait: std::time::Duration) -> Vec<(u64, ConnectOutcome)> {
            Vec::new()
        }
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct InternetFacts {
        pub gateways: Vec<std::net::IpAddr>,
        pub dns_servers: Vec<std::net::IpAddr>,
    }
    pub fn internet_facts() -> Result<InternetFacts, Error> {
        Err(Error::Unsupported)
    }
    pub fn utc_offset_minutes(_unix_secs: i64) -> Option<i32> {
        None
    }

    // Performance counters (pdh.rs).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CounterId(usize);
    #[derive(Debug)]
    pub struct PerfQuery;
    impl PerfQuery {
        pub fn open() -> Result<Self, Error> {
            Err(Error::Unsupported)
        }
        pub fn add(&mut self, _path: &str) -> Result<CounterId, Error> {
            Err(Error::Unsupported)
        }
        pub fn collect(&mut self) -> Result<(), Error> {
            Err(Error::Unsupported)
        }
        pub fn values(&self, _id: CounterId) -> Result<Vec<(String, f64)>, Error> {
            Err(Error::Unsupported)
        }
    }
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct MemoryInfo {
        pub commit_total: u64,
        pub commit_limit: u64,
        pub commit_peak: u64,
        pub physical_total: u64,
        pub physical_available: u64,
        pub system_cache: u64,
        pub paged_pool: u64,
        pub nonpaged_pool: u64,
    }
    pub fn memory_info() -> Result<MemoryInfo, Error> {
        Err(Error::Unsupported)
    }

    #[derive(Debug)]
    pub struct NetTrace;
    impl NetTrace {
        pub fn start() -> Result<Self, Error> {
            Err(Error::Unsupported)
        }
        pub fn take(&self) -> std::collections::HashMap<FlowKey, FlowBytes> {
            Default::default()
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RegRoot {
        CurrentUser,
        LocalMachine,
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum RegValue {
        Number(u64),
        Text(String),
        Bytes(Vec<u8>),
    }
    impl RegValue {
        pub fn number(&self) -> Option<u64> {
            match self {
                RegValue::Number(n) => Some(*n),
                _ => None,
            }
        }
        pub fn text(&self) -> Option<&str> {
            match self {
                RegValue::Text(t) => Some(t),
                _ => None,
            }
        }
    }
    pub fn read_reg_value(
        _root: RegRoot,
        _subkey: &str,
        _name: &str,
    ) -> Result<Option<RegValue>, Error> {
        Err(Error::Unsupported)
    }
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct WinHttpProxy {
        pub named: bool,
        pub automatic: bool,
        pub proxy: String,
        pub bypass: String,
    }
    pub fn winhttp_proxy() -> Result<WinHttpProxy, Error> {
        Err(Error::Unsupported)
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct WifiSecurity {
        pub security_enabled: bool,
        pub auth: i32,
        pub cipher: i32,
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct WifiNetwork {
        pub ssid: Vec<u8>,
        pub security: WifiSecurity,
        pub access_points: u32,
        pub signal: u32,
        pub connected: bool,
        pub remembered: bool,
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct WifiConnection {
        pub ssid: Vec<u8>,
        pub bssid: [u8; 6],
        pub profile: String,
        pub security: WifiSecurity,
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct WifiInterface {
        pub description: String,
        pub connection: Option<WifiConnection>,
        pub networks: Vec<WifiNetwork>,
        pub profiles: Vec<String>,
    }
    pub fn wifi_interfaces() -> Result<Vec<WifiInterface>, Error> {
        Err(Error::Unsupported)
    }
    pub fn file_version(_path: &Path) -> Option<String> {
        None
    }
    pub fn idle_seconds() -> Option<u64> {
        None
    }
    pub fn session_locked() -> bool {
        false
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum EventLevel {
        Information,
        Warning,
        Error,
    }
    #[derive(Debug)]
    pub struct EventLog;
    impl EventLog {
        pub fn open() -> Result<Self, Error> {
            Err(Error::Unsupported)
        }
        pub fn write(&self, _level: EventLevel, _id: u32, _text: &str) -> Result<(), Error> {
            Err(Error::Unsupported)
        }
    }
}
#[cfg(not(windows))]
pub use fallback::*;
