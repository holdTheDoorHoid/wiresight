//! Calendar arithmetic for local time, without a date library. Every
//! result records the UTC offset it was taken at, so the weekday and hour
//! of old results stay right across daylight saving changes.

use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds since the Unix epoch.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// This computer's offset from UTC, in minutes, at `unix` seconds.
pub fn offset_at(unix: u64) -> i32 {
    i64::try_from(unix)
        .ok()
        .and_then(wiresight_win::utc_offset_minutes)
        .unwrap_or(0)
}

/// A moment in local time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Local {
    pub year: i32,
    /// 1 to 12.
    pub month: u32,
    /// 1 to 31.
    pub day: u32,
    /// 0 is Monday, 6 is Sunday.
    pub weekday: u8,
    pub hour: u8,
    pub minute: u8,
    /// Days since 1970-01-01 in local time; one number per calendar day.
    pub day_number: i64,
}

impl Local {
    pub fn is_weekend(&self) -> bool {
        self.weekday >= 5
    }

    /// A number unique to the calendar month.
    pub fn month_key(&self) -> u32 {
        (self.year.max(0) as u32) * 12 + self.month - 1
    }
}

/// Year, month and day of a day number (days since 1970-01-01). Howard
/// Hinnant's `civil_from_days`.
fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    ((if m <= 2 { y + 1 } else { y }) as i32, m, d)
}

/// Local time at `unix` seconds with the given UTC offset in minutes.
pub fn local(unix: u64, offset_minutes: i32) -> Local {
    let secs = unix as i64 + i64::from(offset_minutes) * 60;
    let day_number = secs.div_euclid(86_400);
    let of_day = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(day_number);
    Local {
        year,
        month,
        day,
        // 1970-01-01 was a Thursday.
        weekday: (day_number + 3).rem_euclid(7) as u8,
        hour: (of_day / 3600) as u8,
        minute: ((of_day % 3600) / 60) as u8,
        day_number,
    }
}

pub const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// An hour as people say it: "8 am", "noon", "11 pm", "midnight".
pub fn hour_label(hour: u8) -> String {
    match hour % 24 {
        0 => "midnight".into(),
        12 => "noon".into(),
        h @ 1..=11 => format!("{h} am"),
        h => format!("{} pm", h - 12),
    }
}

/// A span of hours, such as "8–11 pm" or "10 pm–2 am". `to` is the hour
/// the span ends (exclusive).
pub fn hours_label(from: u8, to: u8) -> String {
    let from = from % 24;
    let to = to % 24;
    let pm = |h: u8| h >= 12;
    if from != 0 && from != 12 && to != 0 && to != 12 && pm(from) == pm(to) {
        let f = if from > 12 { from - 12 } else { from };
        format!("{f}–{}", hour_label(to))
    } else {
        format!("{}–{}", hour_label(from), hour_label(to))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_dates() {
        // 2026-12-19 21:30 UTC was a Saturday.
        let t = 1_797_715_800;
        let utc = local(t, 0);
        assert_eq!((utc.year, utc.month, utc.day), (2026, 12, 19));
        assert_eq!((utc.hour, utc.minute, utc.weekday), (21, 30, 5));
        // Five hours behind: 16:30 the same day.
        let ny = local(t, -300);
        assert_eq!((ny.day, ny.hour), (19, 16));
        // Nine hours ahead: Sunday 06:30.
        let tokyo = local(t, 540);
        assert_eq!((tokyo.day, tokyo.hour, tokyo.weekday), (20, 6, 6));
        assert_eq!(local(0, 0).weekday, 3);
        let leap = local(951_782_400, 0); // 2000-02-29
        assert_eq!((leap.year, leap.month, leap.day), (2000, 2, 29));
    }

    #[test]
    fn labels_hours() {
        assert_eq!(hours_label(20, 23), "8–11 pm");
        assert_eq!(hours_label(22, 2), "10 pm–2 am");
        assert_eq!(hours_label(0, 6), "midnight–6 am");
        assert_eq!(hours_label(9, 12), "9 am–noon");
    }
}
