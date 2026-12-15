//! Human-readable numbers.

const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];

fn scaled(value: f64) -> (f64, &'static str) {
    let mut value = value.max(0.0);
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    (value, UNITS[unit])
}

/// A byte count such as `1.4 GB`.
pub fn bytes(count: u64) -> String {
    let (value, unit) = scaled(count as f64);
    if unit == "B" || value >= 100.0 {
        format!("{value:.0} {unit}")
    } else {
        format!("{value:.1} {unit}")
    }
}

/// A transfer rate such as `320 KB/s`.
pub fn rate(bytes_per_sec: f64) -> String {
    let (value, unit) = scaled(bytes_per_sec);
    if unit == "B" || value >= 100.0 {
        format!("{value:.0} {unit}/s")
    } else {
        format!("{value:.1} {unit}/s")
    }
}

/// How long ago something happened, such as `3 h 12 min`.
pub fn age(seconds: u64) -> String {
    match seconds {
        0..=59 => format!("{seconds} s"),
        60..=3599 => format!("{} min", seconds / 60),
        3600..=86_399 => format!("{} h {} min", seconds / 3600, (seconds % 3600) / 60),
        _ => format!("{} d {} h", seconds / 86_400, (seconds % 86_400) / 3600),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_sizes_and_rates() {
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(1023), "1023 B");
        assert_eq!(bytes(1536), "1.5 KB");
        assert_eq!(bytes(150 * 1024 * 1024), "150 MB");
        assert_eq!(bytes(3 * 1024 * 1024 * 1024), "3.0 GB");
        assert_eq!(rate(0.0), "0 B/s");
        assert_eq!(rate(2048.0), "2.0 KB/s");
        assert_eq!(rate(-5.0), "0 B/s");
    }

    #[test]
    fn formats_ages() {
        assert_eq!(age(42), "42 s");
        assert_eq!(age(125), "2 min");
        assert_eq!(age(3 * 3600 + 12 * 60), "3 h 12 min");
        assert_eq!(age(2 * 86_400 + 5 * 3600), "2 d 5 h");
    }
}
