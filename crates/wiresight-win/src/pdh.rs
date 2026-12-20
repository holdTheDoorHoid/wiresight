//! Windows performance counters, read through the Performance Data Helper
//! (PDH) library, and the memory totals from `GetPerformanceInfo`.
//!
//! Counters are added by their English names, so they work on every display
//! language. Everything here reads local data only; no remote machine is
//! ever named in a counter path.

use std::ffi::OsStr;

use windows::Win32::System::Performance::{
    PDH_CSTATUS_BAD_COUNTERNAME, PDH_CSTATUS_INVALID_DATA, PDH_CSTATUS_NEW_DATA,
    PDH_CSTATUS_NO_COUNTER, PDH_CSTATUS_NO_INSTANCE, PDH_CSTATUS_NO_OBJECT, PDH_CSTATUS_VALID_DATA,
    PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_HCOUNTER, PDH_HQUERY, PDH_INVALID_DATA,
    PDH_MORE_DATA, PDH_NO_DATA, PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData,
    PdhGetFormattedCounterArrayW, PdhOpenQueryW,
};
use windows::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
use windows::core::PCWSTR;

use crate::Error;
use crate::wide::to_wide;

/// Plain words for a PDH status code.
fn pdh_error(status: u32) -> Error {
    match status {
        PDH_CSTATUS_NO_OBJECT | PDH_CSTATUS_NO_COUNTER | PDH_CSTATUS_BAD_COUNTERNAME => {
            Error::Os("this version of Windows does not provide this counter".into())
        }
        _ => Error::Os(format!("performance counter error 0x{status:08X}")),
    }
}

fn check(status: u32) -> Result<(), Error> {
    if status == PDH_CSTATUS_VALID_DATA {
        Ok(())
    } else {
        Err(pdh_error(status))
    }
}

/// A counter added to a [`PerfQuery`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterId(usize);

/// A set of performance counters sampled together. Rates (bytes per second,
/// percentages of time) need two collections before they have a value.
#[derive(Debug)]
pub struct PerfQuery {
    query: PDH_HQUERY,
    counters: Vec<PDH_HCOUNTER>,
}

impl Drop for PerfQuery {
    fn drop(&mut self) {
        // SAFETY: the handle came from PdhOpenQueryW and is closed once;
        // closing the query also frees its counters.
        let _ = unsafe { PdhCloseQuery(self.query) };
    }
}

/// Read a NUL-terminated UTF-16 string PDH placed inside `buf`. Refuses
/// pointers that fall outside the buffer.
fn string_in(buf: &[u64], ptr: *const u16) -> Option<String> {
    let start = buf.as_ptr() as usize;
    let end = start + size_of_val(buf);
    let mut at = ptr as usize;
    if at < start || at >= end || !(at - start).is_multiple_of(2) {
        return None;
    }
    let mut units = Vec::new();
    while at + 2 <= end {
        // SAFETY: `at` is inside `buf`, 2-byte aligned, and at least two
        // bytes remain before the end of the buffer.
        let unit = unsafe { *(at as *const u16) };
        if unit == 0 {
            return Some(String::from_utf16_lossy(&units));
        }
        units.push(unit);
        at += 2;
    }
    None
}

impl PerfQuery {
    /// Open a query on this computer's live counters.
    pub fn open() -> Result<Self, Error> {
        let mut query = PDH_HQUERY::default();
        // SAFETY: a null data source means live data from this computer; the
        // out-pointer refers to a local.
        let status = unsafe { PdhOpenQueryW(PCWSTR::null(), 0, &mut query) };
        check(status)?;
        Ok(PerfQuery {
            query,
            counters: Vec::new(),
        })
    }

    /// Add a counter by its English path, for example
    /// `\PhysicalDisk(*)\Disk Read Bytes/sec`. Fails when this Windows does
    /// not have the counter.
    pub fn add(&mut self, path: &str) -> Result<CounterId, Error> {
        let wide = to_wide(OsStr::new(path))?;
        let mut counter = PDH_HCOUNTER::default();
        // SAFETY: `wide` is NUL-terminated and outlives the call; the query
        // handle is open; the out-pointer refers to a local.
        let status =
            unsafe { PdhAddEnglishCounterW(self.query, PCWSTR(wide.as_ptr()), 0, &mut counter) };
        check(status)?;
        self.counters.push(counter);
        Ok(CounterId(self.counters.len() - 1))
    }

    /// Take a sample of every counter in the query.
    pub fn collect(&mut self) -> Result<(), Error> {
        // SAFETY: the query handle is open.
        let status = unsafe { PdhCollectQueryData(self.query) };
        // "No data" only means no counter had an instance this time.
        if status == PDH_NO_DATA {
            return Ok(());
        }
        check(status)
    }

    /// Every instance of a counter with its value from the last collection.
    /// Instances without a valid value yet (a rate after one sample, or an
    /// instance that just appeared) are left out, so the list may be empty.
    pub fn values(&self, id: CounterId) -> Result<Vec<(String, f64)>, Error> {
        let counter = *self
            .counters
            .get(id.0)
            .ok_or_else(|| Error::Os("unknown counter".into()))?;
        let mut size = 0u32;
        let mut count = 0u32;
        // SAFETY: with no buffer and a size of zero, PDH only reports the
        // size it needs; both out-pointers refer to locals.
        let mut status = unsafe {
            PdhGetFormattedCounterArrayW(counter, PDH_FMT_DOUBLE, &mut size, &mut count, None)
        };
        // Instances can appear between the two calls, so allow a few retries.
        for _ in 0..4 {
            match status {
                PDH_MORE_DATA => {}
                PDH_CSTATUS_VALID_DATA => return Ok(Vec::new()),
                PDH_INVALID_DATA
                | PDH_NO_DATA
                | PDH_CSTATUS_INVALID_DATA
                | PDH_CSTATUS_NO_INSTANCE => return Ok(Vec::new()),
                other => return Err(pdh_error(other)),
            }
            // `u64` storage keeps the returned structures aligned.
            let words = (size as usize).div_ceil(8).max(1);
            let mut buf: Vec<u64> = vec![0; words];
            let mut buf_size = u32::try_from(words * 8).unwrap_or(u32::MAX);
            count = 0;
            // SAFETY: `buf` is `buf_size` bytes long, aligned for the item
            // structure, and stays alive and unaliased for the call; the
            // out-pointers refer to locals.
            status = unsafe {
                PdhGetFormattedCounterArrayW(
                    counter,
                    PDH_FMT_DOUBLE,
                    &mut buf_size,
                    &mut count,
                    Some(buf.as_mut_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>()),
                )
            };
            if status == PDH_MORE_DATA {
                size = buf_size;
                continue;
            }
            if status != PDH_CSTATUS_VALID_DATA {
                continue;
            }
            let item_size = size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>();
            let items = (count as usize).min(size_of_val(&buf[..]) / item_size);
            let mut out = Vec::with_capacity(items);
            for i in 0..items {
                // SAFETY: `items` items fit inside `buf` (checked above), the
                // buffer is 8-byte aligned, and PDH filled them in.
                let item = unsafe {
                    buf.as_ptr()
                        .cast::<PDH_FMT_COUNTERVALUE_ITEM_W>()
                        .add(i)
                        .read()
                };
                let valid = item.FmtValue.CStatus == PDH_CSTATUS_VALID_DATA
                    || item.FmtValue.CStatus == PDH_CSTATUS_NEW_DATA;
                if !valid {
                    continue;
                }
                // SAFETY: PDH_FMT_DOUBLE was asked for, so the union holds
                // the double member.
                let value = unsafe { item.FmtValue.Anonymous.doubleValue };
                if !value.is_finite() {
                    continue;
                }
                let Some(name) = string_in(&buf, item.szName.0) else {
                    continue;
                };
                out.push((name, value));
            }
            return Ok(out);
        }
        Ok(Vec::new())
    }
}

/// Machine-wide memory figures, in bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryInfo {
    /// Memory promised to programs (the commit charge).
    pub commit_total: u64,
    /// Most that can be promised: physical memory plus page files.
    pub commit_limit: u64,
    pub commit_peak: u64,
    pub physical_total: u64,
    pub physical_available: u64,
    /// The system file cache.
    pub system_cache: u64,
    pub paged_pool: u64,
    pub nonpaged_pool: u64,
}

/// Commit charge, physical memory and kernel pools.
pub fn memory_info() -> Result<MemoryInfo, Error> {
    let mut info = PERFORMANCE_INFORMATION {
        cb: size_of::<PERFORMANCE_INFORMATION>() as u32,
        ..Default::default()
    };
    // SAFETY: the pointer refers to a local of the size passed.
    unsafe { GetPerformanceInfo(&mut info, size_of::<PERFORMANCE_INFORMATION>() as u32) }
        .map_err(|e| Error::Os(e.message()))?;
    let page = info.PageSize as u64;
    let bytes = |pages: usize| (pages as u64).saturating_mul(page);
    Ok(MemoryInfo {
        commit_total: bytes(info.CommitTotal),
        commit_limit: bytes(info.CommitLimit),
        commit_peak: bytes(info.CommitPeak),
        physical_total: bytes(info.PhysicalTotal),
        physical_available: bytes(info.PhysicalAvailable),
        system_cache: bytes(info.SystemCache),
        paged_pool: bytes(info.KernelPaged),
        nonpaged_pool: bytes(info.KernelNonpaged),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_memory() {
        let m = memory_info().expect("memory info");
        assert!(m.physical_total > 0);
        assert!(m.commit_limit >= m.commit_total);
    }

    #[test]
    fn reads_processor_counters() {
        let mut q = PerfQuery::open().expect("open");
        let id = q
            .add(r"\Processor(*)\% Processor Time")
            .expect("processor counter");
        q.collect().expect("first collect");
        std::thread::sleep(std::time::Duration::from_millis(250));
        q.collect().expect("second collect");
        let values = q.values(id).expect("values");
        assert!(values.iter().any(|(name, _)| name == "_Total"));
        assert!(values.iter().all(|(_, v)| (0.0..=100.0).contains(v)));
    }

    #[test]
    fn refuses_unknown_counters() {
        let mut q = PerfQuery::open().expect("open");
        assert!(q.add(r"\No Such Object(*)\Nothing").is_err());
    }
}
