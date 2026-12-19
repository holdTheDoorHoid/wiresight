//! Thin wrappers over the Win32 APIs the rest of the workspace needs.
//!
//! This is the only crate in the workspace that may contain `unsafe`. Every
//! other crate carries `#![forbid(unsafe_code)]`, so an audit of memory safety
//! starts and ends here. Each wrapper owns its handles through a guard type
//! and exposes a safe function that takes and returns ordinary Rust values.

#[cfg(windows)]
mod credentials;
#[cfg(windows)]
mod dns;
#[cfg(windows)]
mod elevation;
#[cfg(windows)]
mod etw;
#[cfg(windows)]
mod icmp;
#[cfg(windows)]
mod notify;
#[cfg(windows)]
mod process;
#[cfg(windows)]
mod services;
#[cfg(windows)]
mod signature;
pub mod wfp;
#[cfg(windows)]
mod wide;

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
pub use credentials::{delete_secret, read_secret, write_secret};
#[cfg(windows)]
pub use dns::{init_com_security, names_from_cache, reverse_lookup};
#[cfg(windows)]
pub use elevation::{is_elevated, run_elevated};
#[cfg(windows)]
pub use etw::{FlowBytes, FlowKey, FlowProtocol, NetTrace};
#[cfg(windows)]
pub use icmp::{PingOptions, PingOutcome, ping};
#[cfg(windows)]
pub use notify::{Notifier, local_time, warning_sound};
#[cfg(windows)]
pub use process::{ProcessRow, image_path, list_processes, process_user};
#[cfg(windows)]
pub use services::{ServiceInfo, services_by_pid};
#[cfg(windows)]
pub use signature::verify_signature;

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
        pub fn show(&self, _title: &str, _body: &str, _warning: bool) {}
    }
    pub fn warning_sound() {}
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
}
#[cfg(not(windows))]
pub use fallback::*;
