//! Gathers processes, sockets and facts about executables into snapshots.
//!
//! Everything here is safe Rust. Calls into Windows go through `wiresight-win`.
#![forbid(unsafe_code)]

mod collector;
mod hash;
mod images;
pub mod virustotal;

pub use collector::{Handle, spawn};
pub use hash::sha256_file;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("could not read system information: {0}")]
    System(String),
    #[error("could not start a background thread: {0}")]
    Thread(#[from] std::io::Error),
}
