//! Processor, memory, disk and graphics use, sampled from Windows
//! performance counters on a thread of its own.
//!
//! The collector asks for a new sample each time it builds a snapshot and
//! takes the last finished one, so a slow counter (graphics engines can
//! take tens of milliseconds to read) never delays a snapshot or the
//! window. Everything is read from this PC; nothing is sent anywhere.
//!
//! Graphics use per process follows Task Manager: Windows reports each
//! process's use of each engine (3D, Copy, Video Decode…), and the figure
//! shown is the busiest of those engines, with its name. Adding the
//! engines up would count work that runs side by side twice and could pass
//! 100 %.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Instant;

use wiresight_core::{
    CoreUse, CpuUse, DiskUse, EngineUse, GpuUse, MemoryUse, ProcessGpu, Reading, Resources,
};
use wiresight_win::{CounterId, PerfQuery};

/// Values kept for the small charts: three minutes at the default
/// two-second refresh.
pub(crate) const HISTORY_LEN: usize = 90;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Owner's handle to the sampling thread. Dropping it ends the thread.
#[derive(Debug)]
pub(crate) struct ResourceSampler {
    latest: Arc<Mutex<Resources>>,
    wake: Sender<()>,
}

impl ResourceSampler {
    pub(crate) fn start() -> Self {
        let latest = Arc::new(Mutex::new(Resources::default()));
        let (wake, rx) = mpsc::channel();
        let shared = latest.clone();
        let started = thread::Builder::new()
            .name("wiresight-resources".into())
            .spawn(move || run(&shared, &rx));
        if let Err(e) = started {
            let reason = format!("Could not start measuring: {e}");
            *lock(&latest) = Resources {
                cpu: Reading::Unavailable(reason.clone()),
                memory: Reading::Unavailable(reason.clone()),
                disks: Reading::Unavailable(reason.clone()),
                gpu: Reading::Unavailable(reason),
                sample_secs: 0.0,
            };
        }
        ResourceSampler { latest, wake }
    }

    /// The last finished sample. Also asks for the next one.
    pub(crate) fn take(&self) -> Resources {
        let latest = lock(&self.latest).clone();
        let _ = self.wake.send(());
        latest
    }
}

fn run(shared: &Mutex<Resources>, wake: &Receiver<()>) {
    let mut sampler = Sampler::new();
    // A first collection now, so rates are ready by the first request.
    let _ = sampler.sample();
    while wake.recv().is_ok() {
        while wake.try_recv().is_ok() {}
        let resources = sampler.sample();
        *lock(shared) = resources;
    }
}

/// Plain words for a counter that could not be added.
fn reason(what: &str, e: &wiresight_win::Error) -> String {
    match e {
        wiresight_win::Error::Unsupported => format!("{what} needs Windows."),
        e => format!("{what}: {e}."),
    }
}

struct DiskCounters {
    queue: CounterId,
    read: CounterId,
    write: CounterId,
    idle: CounterId,
}

struct GpuCounters {
    engine: CounterId,
    process_memory: Option<CounterId>,
    adapter_memory: Option<CounterId>,
}

struct Sampler {
    query: Result<PerfQuery, String>,
    cpu: Result<(CounterId, &'static str), String>,
    disks: Result<DiskCounters, String>,
    gpu: Result<GpuCounters, String>,
    /// Standby and modified page lists, which make up "cached".
    cached: Vec<CounterId>,
    collections: u32,
    last: Option<Instant>,
    sample_secs: f32,
    history: Histories,
}

#[derive(Default)]
struct Histories {
    cpu: VecDeque<f32>,
    commit: VecDeque<f32>,
    in_use: VecDeque<f32>,
    /// Read, write and queue length per disk name.
    disks: HashMap<String, [VecDeque<f32>; 3]>,
    engines: HashMap<String, VecDeque<f32>>,
}

fn push(history: &mut VecDeque<f32>, value: f32) -> Vec<f32> {
    history.push_back(value);
    while history.len() > HISTORY_LEN {
        history.pop_front();
    }
    history.iter().copied().collect()
}

impl Sampler {
    fn new() -> Self {
        let mut query = PerfQuery::open().map_err(|e| reason("Performance counters", &e));
        let unopened = |q: &Result<PerfQuery, String>| match q {
            Ok(_) => String::new(),
            Err(e) => e.clone(),
        };
        let failed = unopened(&query);
        let (cpu, disks, gpu, cached) = match &mut query {
            Ok(q) => (
                add_cpu(q),
                add_disks(q),
                add_gpu(q),
                [
                    r"\Memory\Standby Cache Core Bytes",
                    r"\Memory\Standby Cache Normal Priority Bytes",
                    r"\Memory\Standby Cache Reserve Bytes",
                    r"\Memory\Modified Page List Bytes",
                ]
                .iter()
                .filter_map(|path| q.add(path).ok())
                .collect(),
            ),
            Err(_) => (
                Err(failed.clone()),
                Err(failed.clone()),
                Err(failed),
                Vec::new(),
            ),
        };
        Sampler {
            query,
            cpu,
            disks,
            gpu,
            cached,
            collections: 0,
            last: None,
            sample_secs: 0.0,
            history: Histories::default(),
        }
    }

    fn sample(&mut self) -> Resources {
        let now = Instant::now();
        if let Some(last) = self.last {
            let secs = now.duration_since(last).as_secs_f32();
            self.sample_secs = if self.sample_secs == 0.0 {
                secs
            } else {
                self.sample_secs * 0.8 + secs * 0.2
            };
        }
        self.last = Some(now);

        let collected = match &mut self.query {
            Ok(q) => q
                .collect()
                .map_err(|e| reason("Performance counters could not be read", &e)),
            Err(e) => Err(e.clone()),
        };
        if collected.is_ok() {
            self.collections += 1;
        }
        // Rates have a value from the second collection on.
        let ready = self.collections >= 2;
        let values = |id: CounterId| -> Vec<(String, f64)> {
            match &self.query {
                Ok(q) => q.values(id).unwrap_or_default(),
                Err(_) => Vec::new(),
            }
        };
        let total = |id: CounterId| -> Option<f64> {
            let v = values(id);
            (!v.is_empty()).then(|| v.iter().map(|(_, x)| x).sum())
        };

        let cpu = match (&self.cpu, &collected) {
            (Err(e), _) | (_, Err(e)) => Reading::Unavailable(e.clone()),
            (Ok((id, counter)), Ok(())) => {
                let items = values(*id);
                match cpu_use(&items) {
                    Some((cores, total)) if ready => Reading::Ready(CpuUse {
                        cores,
                        total,
                        total_history: push(&mut self.history.cpu, total),
                        counter: (*counter).to_owned(),
                    }),
                    _ => Reading::Waiting,
                }
            }
        };

        let cached = if self.cached.is_empty() {
            None
        } else {
            let ids = self.cached.clone();
            let parts: Vec<f64> = ids.into_iter().filter_map(total).collect();
            (!parts.is_empty()).then(|| parts.iter().sum::<f64>() as u64)
        };
        let memory = match wiresight_win::memory_info() {
            Ok(m) => {
                let share = |part: u64, whole: u64| {
                    if whole == 0 {
                        0.0
                    } else {
                        (part as f64 / whole as f64 * 100.0) as f32
                    }
                };
                let in_use = m.physical_total.saturating_sub(m.physical_available);
                Reading::Ready(MemoryUse {
                    physical_total: m.physical_total,
                    physical_available: m.physical_available,
                    cached: cached.unwrap_or(m.system_cache),
                    commit_total: m.commit_total,
                    commit_limit: m.commit_limit,
                    commit_peak: m.commit_peak,
                    paged_pool: m.paged_pool,
                    nonpaged_pool: m.nonpaged_pool,
                    commit_history: push(
                        &mut self.history.commit,
                        share(m.commit_total, m.commit_limit),
                    ),
                    in_use_history: push(&mut self.history.in_use, share(in_use, m.physical_total)),
                })
            }
            Err(e) => Reading::Unavailable(reason("Memory figures are not available", &e)),
        };

        let disks = match (&self.disks, &collected) {
            (Err(e), _) | (_, Err(e)) => Reading::Unavailable(e.clone()),
            (Ok(_), Ok(())) if !ready => Reading::Waiting,
            (Ok(c), Ok(())) => {
                let list = disk_use(
                    &values(c.queue),
                    &values(c.read),
                    &values(c.write),
                    &values(c.idle),
                );
                if list.is_empty() {
                    Reading::Unavailable(
                        "Windows reports no physical disks. Disk counters may be turned off."
                            .into(),
                    )
                } else {
                    let names: HashSet<String> = list.iter().map(|d| d.name.clone()).collect();
                    self.history.disks.retain(|name, _| names.contains(name));
                    Reading::Ready(
                        list.into_iter()
                            .map(|mut d| {
                                let h = self.history.disks.entry(d.name.clone()).or_default();
                                d.read_history = push(&mut h[0], d.read_per_sec as f32);
                                d.write_history = push(&mut h[1], d.write_per_sec as f32);
                                d.queue_history = push(&mut h[2], d.queue as f32);
                                d
                            })
                            .collect(),
                    )
                }
            }
        };

        let gpu = match (&self.gpu, &collected) {
            (Err(e), _) | (_, Err(e)) => Reading::Unavailable(e.clone()),
            (Ok(_), Ok(())) if !ready => Reading::Waiting,
            (Ok(c), Ok(())) => {
                let engines = values(c.engine);
                let memory = c.process_memory.map(values).unwrap_or_default();
                let adapter = c.adapter_memory.and_then(total);
                let totals = aggregate_gpu(&engines);
                if totals.engines.is_empty() {
                    Reading::Unavailable(
                        "No graphics engines are reported. This is normal in a virtual \
                         machine or with the basic display driver."
                            .into(),
                    )
                } else {
                    let names: HashSet<&str> =
                        totals.engines.iter().map(|(n, _)| n.as_str()).collect();
                    self.history
                        .engines
                        .retain(|name, _| names.contains(name.as_str()));
                    let engines = totals
                        .engines
                        .iter()
                        .map(|(name, percent)| EngineUse {
                            name: name.clone(),
                            percent: *percent,
                            history: push(
                                self.history.engines.entry(name.clone()).or_default(),
                                *percent,
                            ),
                        })
                        .collect();
                    Reading::Ready(GpuUse {
                        engines,
                        processes: process_gpu(totals.processes, &memory),
                        dedicated_used: adapter.map(|b| b as u64),
                    })
                }
            }
        };

        Resources {
            cpu,
            memory,
            disks,
            gpu,
            sample_secs: self.sample_secs,
        }
    }
}

fn add_cpu(q: &mut PerfQuery) -> Result<(CounterId, &'static str), String> {
    // Utility matches Task Manager on Windows 8 and later; the older
    // counters are kept as fallbacks.
    let mut last = None;
    for (path, label) in [
        (
            r"\Processor Information(*)\% Processor Utility",
            "% Processor Utility",
        ),
        (
            r"\Processor Information(*)\% Processor Time",
            "% Processor Time",
        ),
        (r"\Processor(*)\% Processor Time", "% Processor Time"),
    ] {
        match q.add(path) {
            Ok(id) => return Ok((id, label)),
            Err(e) => last = Some(e),
        }
    }
    Err(match last {
        Some(e) => reason("Processor counters are not available", &e),
        None => "Processor counters are not available.".into(),
    })
}

fn add_disks(q: &mut PerfQuery) -> Result<DiskCounters, String> {
    let mut add = |name: &str| {
        q.add(&format!(r"\PhysicalDisk(*)\{name}"))
            .map_err(|e| reason("Disk counters are not available", &e))
    };
    Ok(DiskCounters {
        queue: add("Current Disk Queue Length")?,
        read: add("Disk Read Bytes/sec")?,
        write: add("Disk Write Bytes/sec")?,
        idle: add("% Idle Time")?,
    })
}

fn add_gpu(q: &mut PerfQuery) -> Result<GpuCounters, String> {
    // The graphics counters arrived in Windows 10 version 1709.
    let engine = q
        .add(r"\GPU Engine(*)\Utilization Percentage")
        .map_err(|e| match e {
            wiresight_win::Error::Unsupported => "Graphics use needs Windows.".to_owned(),
            _ => "This version of Windows does not report graphics use \
                  (it needs Windows 10 version 1709 or later)."
                .to_owned(),
        })?;
    Ok(GpuCounters {
        engine,
        process_memory: q.add(r"\GPU Process Memory(*)\Dedicated Usage").ok(),
        adapter_memory: q.add(r"\GPU Adapter Memory(*)\Dedicated Usage").ok(),
    })
}

/// Logical core number from a processor instance name: `0,3` (group 0,
/// core 3) from "Processor Information", or `3` from "Processor". `None`
/// for totals.
fn core_index(instance: &str) -> Option<(u32, u32)> {
    if instance.contains("_Total") {
        return None;
    }
    match instance.split_once(',') {
        Some((group, core)) => Some((group.trim().parse().ok()?, core.trim().parse().ok()?)),
        None => Some((0, instance.trim().parse().ok()?)),
    }
}

/// Per-core use, in Windows' order, and the total. `None` when nothing was
/// reported.
fn cpu_use(items: &[(String, f64)]) -> Option<(Vec<CoreUse>, f32)> {
    let mut cores: Vec<((u32, u32), f32)> = items
        .iter()
        .filter_map(|(name, v)| Some((core_index(name)?, v.clamp(0.0, 100.0) as f32)))
        .collect();
    if cores.is_empty() {
        return None;
    }
    cores.sort_by_key(|(index, _)| *index);
    let total = items
        .iter()
        .find(|(name, _)| name == "_Total")
        .map(|(_, v)| v.clamp(0.0, 100.0) as f32)
        .unwrap_or_else(|| cores.iter().map(|(_, v)| v).sum::<f32>() / cores.len() as f32);
    let cores = cores
        .into_iter()
        .enumerate()
        .map(|(i, (_, percent))| CoreUse {
            name: format!("CPU {i}"),
            percent,
        })
        .collect();
    Some((cores, total))
}

/// `Disk 0 (C:)` from the instance name `0 C:`.
fn disk_label(instance: &str) -> String {
    let instance = instance.trim();
    match instance.split_once(' ') {
        Some((number, letters)) if !letters.trim().is_empty() => {
            format!("Disk {number} ({})", letters.trim())
        }
        _ => format!("Disk {instance}"),
    }
}

/// Disks in number order, from the four counters' instance values.
fn disk_use(
    queue: &[(String, f64)],
    read: &[(String, f64)],
    write: &[(String, f64)],
    idle: &[(String, f64)],
) -> Vec<DiskUse> {
    fn entry<'a>(
        disks: &'a mut BTreeMap<(u32, String), DiskUse>,
        instance: &str,
    ) -> Option<&'a mut DiskUse> {
        if instance == "_Total" {
            return None;
        }
        let number = instance
            .split_whitespace()
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or(u32::MAX);
        Some(
            disks
                .entry((number, instance.to_owned()))
                .or_insert_with(|| DiskUse {
                    name: disk_label(instance),
                    ..DiskUse::default()
                }),
        )
    }
    let mut disks: BTreeMap<(u32, String), DiskUse> = BTreeMap::new();
    for (name, v) in queue {
        if let Some(d) = entry(&mut disks, name) {
            d.queue = v.max(0.0);
        }
    }
    for (name, v) in read {
        if let Some(d) = entry(&mut disks, name) {
            d.read_per_sec = v.max(0.0);
        }
    }
    for (name, v) in write {
        if let Some(d) = entry(&mut disks, name) {
            d.write_per_sec = v.max(0.0);
        }
    }
    for (name, v) in idle {
        if let Some(d) = entry(&mut disks, name) {
            d.active_percent = (100.0 - v.clamp(0.0, 100.0)) as f32;
        }
    }
    disks.into_values().collect()
}

/// The parts of a "GPU Engine" instance name such as
/// `pid_1234_luid_0x00000000_0x0000C2E1_phys_0_eng_3_engtype_VideoDecode`.
#[derive(Debug, PartialEq, Eq)]
struct EngineInstance<'a> {
    pid: u32,
    /// Graphics adapter, for example `0x00000000_0x0000C2E1`.
    adapter: &'a str,
    /// Engine within the adapter, for example `0_eng_3`.
    engine: &'a str,
    /// For example `3D`, `Copy`, `VideoDecode`.
    engine_type: &'a str,
}

fn parse_engine_instance(name: &str) -> Option<EngineInstance<'_>> {
    let rest = name.strip_prefix("pid_")?;
    let (pid, rest) = rest.split_once('_')?;
    let pid = pid.parse().ok()?;
    let rest = rest.strip_prefix("luid_")?;
    let (adapter, rest) = rest.split_once("_phys_")?;
    let (engine, engine_type) = rest.split_once("_engtype_")?;
    if adapter.is_empty() || engine.is_empty() || engine_type.is_empty() {
        return None;
    }
    Some(EngineInstance {
        pid,
        adapter,
        engine,
        engine_type,
    })
}

/// Process ID from a "GPU Process Memory" instance name such as
/// `pid_1234_luid_0x00000000_0x0000C2E1_phys_0`.
fn parse_memory_instance(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("pid_")?;
    let (pid, rest) = rest.split_once('_')?;
    rest.starts_with("luid_").then_some(())?;
    pid.parse().ok()
}

/// `Video Decode` from `VideoDecode`, `Compute 0` from `Compute_0`.
fn engine_label(engine_type: &str) -> String {
    let mut out = String::with_capacity(engine_type.len() + 4);
    let mut previous: Option<char> = None;
    for c in engine_type.chars() {
        let c = if c == '_' { ' ' } else { c };
        if c.is_ascii_uppercase() && previous.is_some_and(|p| p.is_ascii_lowercase()) {
            out.push(' ');
        }
        out.push(c);
        previous = Some(c);
    }
    out
}

/// The four engines Task Manager shows first, then the rest by name.
fn engine_rank(engine_type: &str) -> u8 {
    match engine_type {
        "3D" => 0,
        "Copy" => 1,
        "VideoDecode" => 2,
        "VideoEncode" => 3,
        _ => 4,
    }
}

#[derive(Debug, Default, PartialEq)]
struct GpuTotals {
    /// Engine type label and its busiest engine's use, in display order.
    engines: Vec<(String, f32)>,
    /// Per process: use of its busiest engine and that engine's label.
    processes: HashMap<u32, (f32, String)>,
}

/// Combine "GPU Engine" instance values into use per engine type and per
/// process.
fn aggregate_gpu(items: &[(String, f64)]) -> GpuTotals {
    // Every process's share of each engine, summed into that engine.
    let mut per_engine: HashMap<(&str, &str), (&str, f64)> = HashMap::new();
    // Each process's use of each engine.
    let mut per_process: HashMap<(u32, &str, &str), (&str, f64)> = HashMap::new();
    for (name, value) in items {
        let Some(i) = parse_engine_instance(name) else {
            continue;
        };
        let value = value.max(0.0);
        per_engine
            .entry((i.adapter, i.engine))
            .or_insert((i.engine_type, 0.0))
            .1 += value;
        per_process
            .entry((i.pid, i.adapter, i.engine))
            .or_insert((i.engine_type, 0.0))
            .1 += value;
    }

    let adapters: Vec<&str> = {
        let set: std::collections::BTreeSet<&str> = per_engine.keys().map(|(a, _)| *a).collect();
        set.into_iter().collect()
    };
    let label = |adapter: &str, engine_type: &str| {
        let name = engine_label(engine_type);
        if adapters.len() > 1 {
            let index = adapters.iter().position(|a| *a == adapter).unwrap_or(0);
            format!("GPU {index} {name}")
        } else {
            name
        }
    };

    // Busiest engine of each type, per adapter.
    let mut by_type: BTreeMap<(usize, u8, String), f32> = BTreeMap::new();
    for ((adapter, _), (engine_type, value)) in &per_engine {
        let index = adapters.iter().position(|a| a == adapter).unwrap_or(0);
        let key = (index, engine_rank(engine_type), label(adapter, engine_type));
        let value = value.clamp(0.0, 100.0) as f32;
        let slot = by_type.entry(key).or_insert(0.0);
        *slot = slot.max(value);
    }

    let mut processes: HashMap<u32, (f32, String)> = HashMap::new();
    for ((pid, adapter, _), (engine_type, value)) in &per_process {
        let value = value.clamp(0.0, 100.0) as f32;
        let slot = processes.entry(*pid).or_insert((0.0, String::new()));
        if value > slot.0 || slot.1.is_empty() {
            *slot = (value, label(adapter, engine_type));
        }
    }

    GpuTotals {
        engines: by_type
            .into_iter()
            .map(|((_, _, name), v)| (name, v))
            .collect(),
        processes,
    }
}

/// Per-process graphics use and dedicated memory, sorted by process ID.
fn process_gpu(
    use_by_pid: HashMap<u32, (f32, String)>,
    memory: &[(String, f64)],
) -> Vec<ProcessGpu> {
    let mut dedicated: HashMap<u32, u64> = HashMap::new();
    for (name, value) in memory {
        if let Some(pid) = parse_memory_instance(name) {
            *dedicated.entry(pid).or_default() += value.max(0.0) as u64;
        }
    }
    let mut list: Vec<ProcessGpu> = use_by_pid
        .into_iter()
        .map(|(pid, (percent, engine))| ProcessGpu {
            pid,
            percent,
            engine,
            dedicated_bytes: dedicated.remove(&pid),
        })
        .collect();
    // Processes holding graphics memory without an engine instance.
    list.extend(dedicated.into_iter().map(|(pid, bytes)| ProcessGpu {
        pid,
        dedicated_bytes: Some(bytes),
        ..ProcessGpu::default()
    }));
    list.sort_by_key(|p| p.pid);
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    fn items(list: &[(&str, f64)]) -> Vec<(String, f64)> {
        list.iter().map(|(n, v)| ((*n).to_owned(), *v)).collect()
    }

    #[test]
    fn parses_engine_instances() {
        assert_eq!(
            parse_engine_instance("pid_1234_luid_0x00000000_0x0000C2E1_phys_0_eng_0_engtype_3D"),
            Some(EngineInstance {
                pid: 1234,
                adapter: "0x00000000_0x0000C2E1",
                engine: "0_eng_0",
                engine_type: "3D",
            })
        );
        let odd = parse_engine_instance(
            "pid_8_luid_0x00000000_0x0001A2B3_phys_0_eng_12_engtype_High Priority 3D",
        )
        .expect("engine type with spaces");
        assert_eq!(odd.engine_type, "High Priority 3D");
        assert_eq!(odd.engine, "0_eng_12");
        assert!(parse_engine_instance("_Total").is_none());
        assert!(parse_engine_instance("pid_x_luid_0_phys_0_eng_0_engtype_3D").is_none());
        assert!(parse_engine_instance("pid_12_luid_0x0_0x1_phys_0_eng_0").is_none());
        assert!(parse_engine_instance("pid_12_luid__phys_0_eng_0_engtype_3D").is_none());
    }

    #[test]
    fn parses_memory_instances() {
        assert_eq!(
            parse_memory_instance("pid_5524_luid_0x00000000_0x0000C2E1_phys_0"),
            Some(5524)
        );
        assert_eq!(
            parse_memory_instance("luid_0x00000000_0x0000C2E1_phys_0"),
            None
        );
        assert_eq!(parse_memory_instance("pid_55_other"), None);
    }

    #[test]
    fn labels_engines() {
        assert_eq!(engine_label("3D"), "3D");
        assert_eq!(engine_label("VideoDecode"), "Video Decode");
        assert_eq!(engine_label("Compute_0"), "Compute 0");
        assert_eq!(engine_label("High Priority 3D"), "High Priority 3D");
    }

    #[test]
    fn aggregates_engines_and_processes() {
        let a = "luid_0x00000000_0x0000C2E1";
        let list = items(&[
            (&format!("pid_100_{a}_phys_0_eng_0_engtype_3D"), 30.0),
            (&format!("pid_200_{a}_phys_0_eng_0_engtype_3D"), 25.0),
            (&format!("pid_100_{a}_phys_0_eng_1_engtype_Copy"), 5.0),
            (&format!("pid_200_{a}_phys_0_eng_2_engtype_Copy"), 8.0),
            (
                &format!("pid_300_{a}_phys_0_eng_3_engtype_VideoDecode"),
                60.0,
            ),
            (&format!("pid_300_{a}_phys_0_eng_0_engtype_3D"), 2.0),
            ("_Total", 99.0),
        ]);
        let totals = aggregate_gpu(&list);
        // 3D adds up across processes; the two Copy engines are separate,
        // so the busier one is shown.
        assert_eq!(
            totals.engines,
            vec![
                ("3D".to_owned(), 57.0),
                ("Copy".to_owned(), 8.0),
                ("Video Decode".to_owned(), 60.0),
            ]
        );
        // Each process shows its busiest engine, not the sum.
        assert_eq!(totals.processes[&100], (30.0, "3D".to_owned()));
        assert_eq!(totals.processes[&200], (25.0, "3D".to_owned()));
        assert_eq!(totals.processes[&300], (60.0, "Video Decode".to_owned()));
    }

    #[test]
    fn caps_engines_at_full_use() {
        let a = "luid_0x0_0x1";
        let list = items(&[
            (&format!("pid_1_{a}_phys_0_eng_0_engtype_3D"), 70.0),
            (&format!("pid_2_{a}_phys_0_eng_0_engtype_3D"), 70.0),
        ]);
        assert_eq!(aggregate_gpu(&list).engines, vec![("3D".to_owned(), 100.0)]);
    }

    #[test]
    fn names_adapters_when_there_are_several() {
        let list = items(&[
            ("pid_1_luid_0x0_0x1_phys_0_eng_0_engtype_3D", 10.0),
            ("pid_1_luid_0x0_0x2_phys_0_eng_0_engtype_3D", 40.0),
        ]);
        let totals = aggregate_gpu(&list);
        assert_eq!(
            totals.engines,
            vec![("GPU 0 3D".to_owned(), 10.0), ("GPU 1 3D".to_owned(), 40.0)]
        );
        assert_eq!(totals.processes[&1], (40.0, "GPU 1 3D".to_owned()));
    }

    #[test]
    fn adds_dedicated_memory_per_process() {
        let mut use_by_pid = HashMap::new();
        use_by_pid.insert(7, (12.0, "3D".to_owned()));
        let memory = items(&[
            ("pid_7_luid_0x0_0x1_phys_0", 1000.0),
            ("pid_7_luid_0x0_0x2_phys_0", 24.0),
            ("pid_3_luid_0x0_0x1_phys_0", 500.0),
        ]);
        let list = process_gpu(use_by_pid, &memory);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].pid, 3);
        assert_eq!(list[0].dedicated_bytes, Some(500));
        assert_eq!(list[0].percent, 0.0);
        assert_eq!(list[1].pid, 7);
        assert_eq!(list[1].dedicated_bytes, Some(1024));
        assert_eq!(list[1].engine, "3D");
    }

    #[test]
    fn reads_cores_in_order() {
        let list = items(&[
            ("0,_Total", 40.0),
            ("0,10", 5.0),
            ("0,2", 80.0),
            ("1,0", 20.0),
            ("_Total", 35.0),
            ("0,0", 120.0),
        ]);
        let (cores, total) = cpu_use(&list).expect("cores");
        let shown: Vec<(&str, f32)> = cores.iter().map(|c| (c.name.as_str(), c.percent)).collect();
        assert_eq!(
            shown,
            vec![
                ("CPU 0", 100.0),
                ("CPU 1", 80.0),
                ("CPU 2", 5.0),
                ("CPU 3", 20.0)
            ]
        );
        assert_eq!(total, 35.0);
        // The older "Processor" object names cores by number alone.
        let (cores, total) = cpu_use(&items(&[("1", 10.0), ("0", 30.0)])).expect("cores");
        assert_eq!(cores[0].percent, 30.0);
        assert_eq!(total, 20.0);
        assert!(cpu_use(&items(&[("_Total", 3.0)])).is_none());
    }

    #[test]
    fn reads_disks() {
        let disks = disk_use(
            &items(&[("1 D:", 0.0), ("0 C:", 2.0), ("_Total", 2.0)]),
            &items(&[("0 C:", 1024.0), ("1 D:", 5.0)]),
            &items(&[("0 C:", 2048.0)]),
            &items(&[("0 C:", 75.0), ("1 D:", 100.0)]),
        );
        assert_eq!(disks.len(), 2);
        assert_eq!(disks[0].name, "Disk 0 (C:)");
        assert_eq!(disks[0].queue, 2.0);
        assert_eq!(disks[0].read_per_sec, 1024.0);
        assert_eq!(disks[0].write_per_sec, 2048.0);
        assert_eq!(disks[0].active_percent, 25.0);
        assert_eq!(disks[1].name, "Disk 1 (D:)");
        assert_eq!(disks[1].active_percent, 0.0);
        assert_eq!(disk_label("2"), "Disk 2");
        assert_eq!(disk_label("0 C: E:"), "Disk 0 (C: E:)");
    }

    #[test]
    fn keeps_short_history() {
        let mut h = VecDeque::new();
        for i in 0..(HISTORY_LEN + 5) {
            push(&mut h, i as f32);
        }
        let out = push(&mut h, 1000.0);
        assert_eq!(out.len(), HISTORY_LEN);
        assert_eq!(out.last(), Some(&1000.0));
    }

    #[test]
    #[ignore = "prints this machine's figures; run by hand with --ignored --nocapture"]
    fn show_resources() {
        let mut sampler = Sampler::new();
        let _ = sampler.sample();
        std::thread::sleep(std::time::Duration::from_secs(1));
        println!("{:#?}", sampler.sample());
    }

    #[test]
    #[cfg(windows)]
    fn samples_this_machine() {
        let mut sampler = Sampler::new();
        let _ = sampler.sample();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let r = sampler.sample();
        let cpu = r.cpu.ready().expect("processor use");
        assert!(!cpu.cores.is_empty());
        let memory = r.memory.ready().expect("memory");
        assert!(memory.physical_total > 0 && memory.commit_limit > 0);
        // Disks and graphics may legitimately be missing, but must say why.
        assert!(!matches!(r.disks, Reading::Waiting));
        assert!(!matches!(r.gpu, Reading::Waiting));
    }
}
