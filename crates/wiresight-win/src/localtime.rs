//! The local time zone's offset from UTC at a given moment, including
//! daylight saving time, from the Windows time zone settings.

use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows::Win32::System::Time::{
    FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTime,
};

/// Seconds between 1601-01-01 (the Windows epoch) and 1970-01-01.
const EPOCH_GAP: i64 = 11_644_473_600;
const TICKS_PER_SEC: i64 = 10_000_000;

fn to_filetime(unix_secs: i64) -> Option<FILETIME> {
    let ticks = unix_secs
        .checked_add(EPOCH_GAP)?
        .checked_mul(TICKS_PER_SEC)?;
    let ticks = u64::try_from(ticks).ok()?;
    Some(FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    })
}

fn ticks(time: &FILETIME) -> i64 {
    ((u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)) as i64
}

/// Minutes to add to UTC to get local time at `unix_secs`, or `None` if
/// Windows cannot say.
pub fn utc_offset_minutes(unix_secs: i64) -> Option<i32> {
    let utc_file = to_filetime(unix_secs)?;
    let mut utc = SYSTEMTIME::default();
    // SAFETY: both pointers refer to live local values.
    unsafe { FileTimeToSystemTime(&utc_file, &mut utc) }.ok()?;
    let mut local = SYSTEMTIME::default();
    // SAFETY: no time zone is passed, so the current one is used; the
    // pointers refer to live local values.
    unsafe { SystemTimeToTzSpecificLocalTime(None, &utc, &mut local) }.ok()?;
    let mut local_file = FILETIME::default();
    // SAFETY: both pointers refer to live local values.
    unsafe { SystemTimeToFileTime(&local, &mut local_file) }.ok()?;
    let diff = (ticks(&local_file) - ticks(&utc_file)) / TICKS_PER_SEC;
    i32::try_from(diff / 60).ok().filter(|m| m.abs() <= 18 * 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offset_is_plausible() {
        let offset = utc_offset_minutes(1_766_000_000).expect("offset");
        assert!(offset.abs() <= 14 * 60);
        assert!(utc_offset_minutes(-EPOCH_GAP - 10).is_none());
    }
}
