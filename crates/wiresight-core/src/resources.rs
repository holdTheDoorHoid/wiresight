//! How busy the hardware is: processor cores, memory, disks and graphics
//! engines, with a short history of each for small charts.
//!
//! Histories hold one value per snapshot, oldest first, and cover the last
//! few minutes; [`Resources::sample_secs`] says how far apart they are.

use serde::{Deserialize, Serialize};

/// A measurement that may be missing.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub enum Reading<T> {
    /// Not measured yet. Rates need two samples.
    #[default]
    Waiting,
    Ready(T),
    /// This PC does not provide it; the text says why in plain words.
    Unavailable(String),
}

impl<T> Reading<T> {
    pub fn ready(&self) -> Option<&T> {
        match self {
            Reading::Ready(value) => Some(value),
            _ => None,
        }
    }
}

/// Hardware use across the whole machine.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Resources {
    pub cpu: Reading<CpuUse>,
    pub memory: Reading<MemoryUse>,
    /// One entry per physical disk.
    pub disks: Reading<Vec<DiskUse>>,
    pub gpu: Reading<GpuUse>,
    /// Average seconds between history values.
    pub sample_secs: f32,
}

impl Resources {
    /// Graphics use of one process, if it has any.
    pub fn gpu_of(&self, pid: u32) -> Option<&ProcessGpu> {
        let gpu = self.gpu.ready()?;
        gpu.processes
            .binary_search_by_key(&pid, |p| p.pid)
            .ok()
            .map(|i| &gpu.processes[i])
    }
}

/// Processor use per logical core.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CpuUse {
    /// In the order Windows numbers them.
    pub cores: Vec<CoreUse>,
    /// All cores together, 0–100.
    pub total: f32,
    pub total_history: Vec<f32>,
    /// The Windows counter the figures come from, for the curious.
    pub counter: String,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CoreUse {
    /// For example `CPU 3`.
    pub name: String,
    /// 0–100.
    pub percent: f32,
}

/// Memory, in bytes.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MemoryUse {
    pub physical_total: u64,
    pub physical_available: u64,
    /// Standby and modified pages: file data kept in memory in case it is
    /// needed again, given up when programs need the room.
    pub cached: u64,
    /// Memory promised to programs (the commit charge).
    pub commit_total: u64,
    /// Most that can be promised: physical memory plus page files.
    pub commit_limit: u64,
    pub commit_peak: u64,
    pub paged_pool: u64,
    pub nonpaged_pool: u64,
    /// Commit charge as a share of the limit, 0–100.
    pub commit_history: Vec<f32>,
    /// Physical memory in use, 0–100.
    pub in_use_history: Vec<f32>,
}

impl MemoryUse {
    pub fn physical_in_use(&self) -> u64 {
        self.physical_total.saturating_sub(self.physical_available)
    }
}

/// One physical disk.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DiskUse {
    /// For example `Disk 0 (C:)`.
    pub name: String,
    /// Requests waiting or in progress right now.
    pub queue: f64,
    pub read_per_sec: f64,
    pub write_per_sec: f64,
    /// Share of time the disk was busy, 0–100.
    pub active_percent: f32,
    pub read_history: Vec<f32>,
    pub write_history: Vec<f32>,
    pub queue_history: Vec<f32>,
}

/// Graphics processor use.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GpuUse {
    /// One entry per engine type (3D, Copy, Video Decode…), busiest engine
    /// of that type; on PCs with several graphics adapters the name starts
    /// with the adapter number.
    pub engines: Vec<EngineUse>,
    /// Processes using the graphics processor, sorted by process ID.
    pub processes: Vec<ProcessGpu>,
    /// Dedicated graphics memory in use on all adapters, when reported.
    pub dedicated_used: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineUse {
    pub name: String,
    /// 0–100.
    pub percent: f32,
    pub history: Vec<f32>,
}

/// One process's graphics use.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProcessGpu {
    pub pid: u32,
    /// Use of the engine this process keeps busiest, 0–100, the same figure
    /// Task Manager shows.
    pub percent: f32,
    /// That engine's type, for example `3D`.
    pub engine: String,
    /// Dedicated graphics memory the process holds, when reported.
    pub dedicated_bytes: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_process_gpu_by_pid() {
        let resources = Resources {
            gpu: Reading::Ready(GpuUse {
                processes: vec![
                    ProcessGpu {
                        pid: 4,
                        percent: 1.0,
                        ..ProcessGpu::default()
                    },
                    ProcessGpu {
                        pid: 900,
                        percent: 12.5,
                        ..ProcessGpu::default()
                    },
                ],
                ..GpuUse::default()
            }),
            ..Resources::default()
        };
        assert_eq!(resources.gpu_of(900).map(|p| p.percent), Some(12.5));
        assert!(resources.gpu_of(5).is_none());
        assert!(Resources::default().gpu_of(4).is_none());
    }

    #[test]
    fn old_snapshots_still_load() {
        let r: Resources = serde_json::from_str("{}").expect("empty object");
        assert_eq!(r.cpu, Reading::Waiting);
    }
}
