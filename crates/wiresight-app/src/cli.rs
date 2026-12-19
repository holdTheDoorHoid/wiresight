//! Command-line output: the same data the window shows, as text or JSON.

use std::fmt::Write as _;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use wiresight_core::{SignatureStatus, Snapshot};

use crate::format::{bytes, rate};

/// Signature checks run in the background; give them this long to finish so
/// the printed snapshot is complete.
const SETTLE_TIMEOUT: Duration = Duration::from_secs(30);

fn settled_snapshot() -> Result<Arc<Snapshot>, String> {
    let handle = wiresight_collect::spawn(
        Duration::from_secs(1),
        // Nothing is sent or saved from the command line.
        wiresight_collect::Config {
            history_days: 0,
            ..wiresight_collect::Config::default()
        },
        false,
        || {},
    )
    .map_err(|e| e.to_string())?;
    let deadline = Instant::now() + SETTLE_TIMEOUT;
    loop {
        thread::sleep(Duration::from_millis(500));
        let snapshot = handle.snapshot();
        let pending = snapshot
            .processes
            .iter()
            .any(|p| p.info.exe.is_some() && p.image.signature == SignatureStatus::Pending);
        // The first snapshot has no traffic rate yet; wait for a second one.
        let has_rate = snapshot.net.received_per_sec > 0.0 || snapshot.net.sent_per_sec > 0.0;
        if (!pending && has_rate) || Instant::now() >= deadline {
            return Ok(snapshot);
        }
    }
}

pub fn json() -> Result<String, String> {
    serde_json::to_string_pretty(&*settled_snapshot()?).map_err(|e| e.to_string())
}

pub fn text() -> Result<String, String> {
    let snapshot = settled_snapshot()?;
    let mut out = String::new();
    let listeners = snapshot.sockets.iter().filter(|s| s.is_listener()).count();
    let _ = writeln!(
        out,
        "{} processes, {} sockets ({} listening), down {} up {}",
        snapshot.processes.len(),
        snapshot.sockets.len(),
        listeners,
        rate(snapshot.net.received_per_sec),
        rate(snapshot.net.sent_per_sec),
    );

    let _ = writeln!(out, "\nFindings");
    let mut flagged: Vec<_> = snapshot
        .processes
        .iter()
        .filter(|p| !p.findings.is_empty())
        .collect();
    flagged.sort_by_key(|p| std::cmp::Reverse(p.worst()));
    if flagged.is_empty() {
        let _ = writeln!(out, "  none");
    }
    for process in flagged {
        for finding in &process.findings {
            let _ = writeln!(
                out,
                "  [{:<7}] {} (pid {}): {}",
                finding.severity.label(),
                process.info.name,
                process.info.pid,
                finding.title
            );
        }
    }

    let _ = writeln!(out, "\nProcesses with network sockets");
    let _ = writeln!(
        out,
        "  {:<28} {:>7} {:>5} {:>9}  publisher",
        "name", "pid", "socks", "memory"
    );
    let mut networked: Vec<_> = snapshot
        .processes
        .iter()
        .filter(|p| !p.sockets.is_empty())
        .collect();
    networked.sort_by_key(|p| std::cmp::Reverse(p.sockets.len()));
    for process in networked {
        let _ = writeln!(
            out,
            "  {:<28} {:>7} {:>5} {:>9}  {}",
            truncate(&process.info.name, 28),
            process.info.pid,
            process.sockets.len(),
            bytes(process.info.memory_bytes),
            process.image.signature.short_label()
        );
    }
    Ok(out)
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let mut t: String = s.chars().take(max - 1).collect();
        t.push('…');
        t
    }
}
