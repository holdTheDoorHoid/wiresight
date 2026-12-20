//! Daily files of connection records: one JSON object per line, named by
//! the UTC day the connections were first seen
//! (`connections-20261219.jsonl`). Each file is rewritten whole through
//! [`crate::config::write_atomic`], so a crash never leaves half a file.

use std::collections::HashMap;
use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};

use super::Record;

const PREFIX: &str = "connections-";
const SUFFIX: &str = ".jsonl";
pub(super) const DAY: u64 = 86_400;

/// Days since 1970-01-01 of a calendar date (Howard Hinnant's
/// `days_from_civil`).
pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub(super) fn file_name(day: u64) -> String {
    let l = crate::quality::time::local(day * DAY, 0);
    format!("{PREFIX}{:04}{:02}{:02}{SUFFIX}", l.year, l.month, l.day)
}

/// The UTC day a file holds, from its name.
pub(super) fn day_of(name: &str) -> Option<u64> {
    let digits = name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?;
    if digits.len() != 8 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: i64 = digits[..4].parse().ok()?;
    let month: u32 = digits[4..6].parse().ok()?;
    let day: u32 = digits[6..].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    u64::try_from(days_from_civil(year, month, day)).ok()
}

/// Every history file in `dir`: (day, path, size), oldest first.
pub(super) fn list(dir: &Path) -> Vec<(u64, PathBuf, u64)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<(u64, PathBuf, u64)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name();
            let day = day_of(name.to_str()?)?;
            let len = e.metadata().ok().filter(|m| m.is_file())?.len();
            Some((day, e.path(), len))
        })
        .collect();
    files.sort_by_key(|f| f.0);
    files
}

/// Records in one file; unreadable lines are skipped. At most `max_bytes`
/// are read.
pub(super) fn read(path: &Path, max_bytes: u64) -> Vec<Record> {
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let reader = std::io::BufReader::new(file.take(max_bytes));
    reader
        .lines()
        .map_while(Result::ok)
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<Record>(&line).ok())
        .collect()
}

/// Merge `updates` into the file for `day`, replacing records with the same
/// id, and write it back. A file that would be larger than `cap` bytes
/// keeps its most recently active records.
pub(super) fn write_day<'a>(
    dir: &Path,
    day: u64,
    updates: impl IntoIterator<Item = &'a Record>,
    cap: u64,
) -> std::io::Result<()> {
    let path = dir.join(file_name(day));
    let mut by_id: HashMap<u64, Record> = read(&path, cap.saturating_mul(2))
        .into_iter()
        .map(|r| (r.id, r))
        .collect();
    for record in updates {
        by_id.insert(record.id, record.clone());
    }
    let mut records: Vec<Record> = by_id.into_values().collect();
    // Most recently active first, to keep those if the cap bites.
    records.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then(b.id.cmp(&a.id)));
    let mut lines: Vec<(u64, u64, String)> = Vec::with_capacity(records.len());
    let mut size = 0u64;
    for r in &records {
        let Ok(line) = serde_json::to_string(r) else {
            continue;
        };
        size += line.len() as u64 + 1;
        if size > cap && !lines.is_empty() {
            break;
        }
        lines.push((r.first_seen, r.id, line));
    }
    lines.sort_by_key(|l| (l.0, l.1));
    let mut out = String::with_capacity(size as usize);
    for (_, _, line) in lines {
        out.push_str(&line);
        out.push('\n');
    }
    crate::config::write_atomic(&path, out.as_bytes())
}

/// Delete files older than `keep_days` before `today`, then the oldest
/// files until all of them fit in `cap` bytes (the newest file stays).
pub(super) fn prune(dir: &Path, today: u64, keep_days: u32, cap: u64) {
    let mut files = list(dir);
    let oldest = today.saturating_sub(u64::from(keep_days));
    files.retain(|(day, path, _)| {
        if *day < oldest {
            let _ = std::fs::remove_file(path);
            false
        } else {
            true
        }
    });
    let mut total: u64 = files.iter().map(|f| f.2).sum();
    let mut i = 0;
    while total > cap && files.len() - i > 1 {
        let _ = std::fs::remove_file(&files[i].1);
        total -= files[i].2;
        i += 1;
    }
}

/// Delete every history file in `dir`; other files are left alone.
pub(super) fn remove_all(dir: &Path) {
    for (_, path, _) in list(dir) {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        let day = 20_441; // 2025-12-19
        assert_eq!(file_name(day), "connections-20251219.jsonl");
        assert_eq!(day_of("connections-20251219.jsonl"), Some(day));
        assert_eq!(day_of("connections-2025121.jsonl"), None);
        assert_eq!(day_of("connections-20251319.jsonl"), None);
        assert_eq!(day_of("usage.json"), None);
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
    }
}
