//! Thin wrappers over the Win32 APIs the rest of the workspace needs.
//!
//! This is the only crate in the workspace that may contain `unsafe`. Every
//! other crate carries `#![forbid(unsafe_code)]`, so an audit of memory safety
//! starts and ends here. Each wrapper owns its handles through a guard type
//! and exposes a safe function that takes and returns ordinary Rust values.

#[cfg(windows)]
mod credentials;
#[cfg(windows)]
mod process;
#[cfg(windows)]
mod signature;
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
    #[error("not supported on this platform")]
    Unsupported,
}

#[cfg(windows)]
pub use credentials::{delete_secret, read_secret, write_secret};
#[cfg(windows)]
pub use process::{ProcessRow, image_path, list_processes, process_user};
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
}
#[cfg(not(windows))]
pub use fallback::*;
