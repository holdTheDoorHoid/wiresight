//! Internet connection quality: scheduled latency, loss, path, DNS and
//! speed tests, their history, and what they say about the connection.
//!
//! Nothing here sends a packet until the user turns scheduled tests on or
//! asks for a test. The pieces:
//!
//! - [`stats`]: summary statistics of a set of round-trip times.
//! - [`probe`]: ping series and route tracing (ICMP, no administrator
//!   rights needed).
//! - [`dns`]: DNS packets built and parsed here, and the resolver
//!   benchmark.
//! - [`catalog`]: well-known public resolvers and authoritative DNS
//!   providers.
//! - [`dnscheck`]: the on-demand DNS check (with dnscheck.tools' test
//!   server), [`encrypted`]: DNS over TLS and HTTPS checks, and
//!   [`authoritative`]: the provider speed test; both run as
//!   [`tools::Job`]s.
//! - [`speed`]: HTTPS download and upload test with latency under load.
//! - [`web`]: web response times split into lookup, connect, TLS, wait
//!   and transfer.
//! - [`dashboard`]: per-target series, percentiles and summaries for a
//!   chosen period, for the dashboard charts.
//! - [`history`]: results on disk, append-only with retention and a size
//!   cap.
//! - [`analysis`]: averages, plan share, congestion heatmaps and dips,
//!   outages, DNS ranking, plain-language summary.
//! - [`schedule`]: when to run what, as pure functions.
//! - [`service`]: the background thread that ties it together.

pub mod analysis;
pub mod authoritative;
pub mod catalog;
mod config;
pub mod dashboard;
pub mod dns;
pub mod dnscheck;
pub mod encrypted;
pub mod history;
pub mod probe;
#[cfg(test)]
mod sample;
pub mod schedule;
mod service;
pub mod speed;
pub mod stats;
pub mod time;
pub mod tools;
pub mod web;

pub use config::{
    ActiveHours, Config, DnsConfig, LatencyConfig, Level, MAX_RESOLVERS, PathConfig, Plan,
    RESOLVER_LIST_VERSION, Resolver, SpeedConfig, SpeedServer, Target, TargetKind, Thresholds,
    WebConfig, WebTarget,
};
pub use history::{
    DnsRecord, Hop, HopRole, LatencyRecord, PathRecord, Record, ResolverResult, Role, SpeedRecord,
    TargetResult, Test, WebResult,
};
pub use schedule::{SkipReason, TestKind};
pub use service::{EventEntry, Live, NextRun, Progress, QualityEvent, Service, Status, TestPlan};
pub use stats::Latency;

/// A random number from the operating system's random source (through
/// the standard library's hash seeds) mixed with a counter and the clock.
/// Good enough for DNS query IDs, made-up names and schedule jitter; not
/// for secrets.
pub(crate) fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    hasher.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    hasher.finish()
}
