//! Platform-independent data model and detection rules.
//!
//! This crate performs no I/O and contains no `unsafe`. Everything here can be
//! unit-tested on any platform.
#![forbid(unsafe_code)]

pub mod domains;
pub mod model;
pub mod resources;
pub mod rules;
pub mod vt;

pub use model::*;
pub use resources::{
    CoreUse, CpuUse, DiskUse, EngineUse, GpuUse, MemoryUse, ProcessGpu, Reading, Resources,
};
pub use rules::{Environment, Finding, RuleId, Severity};
pub use vt::{VtLookup, VtState, VtVerdict};

/// Product name shown in the interface. Kept in one place so it can be changed.
pub const APP_NAME: &str = "Wiresight";
