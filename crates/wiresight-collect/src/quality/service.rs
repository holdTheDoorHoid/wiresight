//! The background thread that runs tests on schedule or on request, keeps
//! the results, and works out the report the interface shows.
//!
//! One thread, one test at a time. It sleeps until the next test is due
//! or a command arrives, so it costs nothing while idle.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::analysis::{self, OutageKind, Report};
use super::config::{Config, TargetKind};
use super::dns::{self, BenchParams};
use super::history::{
    DnsRecord, LatencyRecord, Record, ResolverResult, Role, Store, TargetResult, Test,
};
use super::probe::{self, TraceOptions};
use super::schedule::{self, Activity, Decision, SkipReason, TestKind};
use super::speed::{self, Phase, SpeedParams};
use super::stats::Latency;
use super::time;

/// How long a found provider router is trusted before tracing again.
const PROVIDER_FRESH: u64 = 6 * 3600;
/// Events kept for readers that look now and then.
const MAX_EVENTS: usize = 256;
/// Longest sleep between looks at the schedule.
const MAX_SLEEP: Duration = Duration::from_secs(30);

/// Which tests to run now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TestPlan {
    pub latency: bool,
    pub path: bool,
    pub dns: bool,
    pub speed: bool,
}

impl TestPlan {
    pub fn kinds(&self) -> Vec<TestKind> {
        [
            (self.latency, TestKind::Latency),
            (self.path, TestKind::Path),
            (self.dns, TestKind::Dns),
            (self.speed, TestKind::Speed),
        ]
        .into_iter()
        .filter_map(|(on, k)| on.then_some(k))
        .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.kinds().is_empty()
    }
}

/// Live numbers from a running speed test.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Live {
    pub down_mbps: Option<f32>,
    pub up_mbps: Option<f32>,
    pub latency_ms: Option<f32>,
    pub uploading: bool,
}

/// The test running now.
#[derive(Debug, Clone, PartialEq)]
pub struct Progress {
    pub kind: TestKind,
    pub manual: bool,
    pub step: String,
    /// 0 to 1.
    pub fraction: f32,
    pub live: Option<Live>,
    pub started: u64,
}

/// When a scheduled test runs next.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NextRun {
    pub due: u64,
    /// Why it is waiting, when it is due but held back.
    pub held: Option<SkipReason>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Status {
    pub running: Option<Progress>,
    /// Tests asked for and waiting their turn.
    pub queued: Vec<TestKind>,
    /// Per test kind (see [`TestKind::index`]); `None` when off.
    pub next: [Option<NextRun>; 4],
    /// Bytes speed tests used this calendar month.
    pub month_bytes: u64,
    pub file_bytes: u64,
    pub gateway: Option<IpAddr>,
    pub provider_hop: Option<IpAddr>,
    pub dns_servers: Vec<IpAddr>,
    /// History has been read from disk.
    pub loaded: bool,
}

/// Something worth telling the user about, for alerts.
#[derive(Debug, Clone, PartialEq)]
pub enum QualityEvent {
    /// Enough ping runs in a row failed.
    OutageStarted {
        kind: OutageKind,
        since: u64,
    },
    OutageEnded {
        kind: OutageKind,
        start: u64,
        end: u64,
    },
    /// A speed test came in under the plan (at its "meets at" level).
    SpeedBelowPlan {
        down_mbps: f32,
        up_mbps: Option<f32>,
        plan_down_mbps: f32,
    },
    /// Average loss over the last hour rose above the warning level.
    HighLoss {
        loss_pct: f32,
    },
    /// The median delay to the internet over the last hour rose above the
    /// warning level (critical: above the critical level too).
    HighLatency {
        ms: f32,
        jitter_ms: Option<f32>,
        critical: bool,
    },
    /// This PC's DNS servers failed most queries in a benchmark.
    DnsFailing {
        servers: Vec<String>,
    },
    TestFinished {
        kind: TestKind,
        manual: bool,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct EventEntry {
    /// Increases by one per event; read with [`Service::events_since`].
    pub seq: u64,
    pub at: u64,
    pub event: QualityEvent,
}

enum Command {
    Config(Box<Config>),
    Run(TestPlan),
    Cancel,
    Clear,
}

struct Shared {
    status: Mutex<Status>,
    report: Mutex<Arc<Report>>,
    events: Mutex<VecDeque<EventEntry>>,
    next_seq: AtomicU64,
    generation: AtomicU64,
    activity: Mutex<Option<(Instant, Activity)>>,
    cancel: AtomicBool,
    wake: Box<dyn Fn() + Send + Sync>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Shared {
    fn changed(&self) {
        self.generation.fetch_add(1, Ordering::Relaxed);
        (self.wake)();
    }

    fn update(&self, f: impl FnOnce(&mut Status)) {
        f(&mut lock(&self.status));
        self.changed();
    }

    fn emit(&self, at: u64, event: QualityEvent) {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let mut events = lock(&self.events);
        events.push_back(EventEntry { seq, at, event });
        while events.len() > MAX_EVENTS {
            events.pop_front();
        }
    }
}

/// Handle to the background tester. Dropping it stops the thread.
pub struct Service {
    shared: Arc<Shared>,
    commands: Sender<Command>,
}

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Service").finish_non_exhaustive()
    }
}

impl Service {
    /// Start the tester. Results are kept in `dir` (normally
    /// [`crate::data_dir`]); `None` keeps them in memory only. `wake` is
    /// called whenever something changed.
    pub fn spawn(
        config: Config,
        dir: Option<PathBuf>,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Result<Service, crate::Error> {
        let shared = Arc::new(Shared {
            status: Mutex::new(Status::default()),
            report: Mutex::new(Arc::new(Report::default())),
            events: Mutex::new(VecDeque::new()),
            next_seq: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            activity: Mutex::new(None),
            cancel: AtomicBool::new(false),
            wake: Box::new(wake),
        });
        let (commands, receiver) = channel();
        let thread_shared = shared.clone();
        std::thread::Builder::new()
            .name("internet-tests".into())
            .spawn(move || Worker::new(thread_shared, config, dir).run(receiver))?;
        Ok(Service { shared, commands })
    }

    pub fn set_config(&self, config: Config) {
        let _ = self.commands.send(Command::Config(Box::new(config)));
    }

    /// Run these tests now, after any running test.
    pub fn run_now(&self, plan: TestPlan) {
        let _ = self.commands.send(Command::Run(plan));
    }

    /// Stop the running test and drop queued ones.
    pub fn cancel(&self) {
        self.shared.cancel.store(true, Ordering::Relaxed);
        let _ = self.commands.send(Command::Cancel);
    }

    /// Delete every saved result.
    pub fn clear_history(&self) {
        let _ = self.commands.send(Command::Clear);
    }

    /// This PC's current network rates, bytes per second, so scheduled
    /// tests can wait while the network is busy.
    pub fn set_activity(&self, down: f64, up: f64) {
        *lock(&self.shared.activity) = Some((Instant::now(), Activity { down, up }));
    }

    pub fn status(&self) -> Status {
        lock(&self.shared.status).clone()
    }

    pub fn report(&self) -> Arc<Report> {
        lock(&self.shared.report).clone()
    }

    /// Changes whenever the status or report changes.
    pub fn generation(&self) -> u64 {
        self.shared.generation.load(Ordering::Relaxed)
    }

    /// Events after `seq`, oldest first. Start with 0; remember the last
    /// `seq` seen. Only the latest few hundred are kept.
    pub fn events_since(&self, seq: u64) -> Vec<EventEntry> {
        lock(&self.shared.events)
            .iter()
            .filter(|e| e.seq > seq)
            .cloned()
            .collect()
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        // The worker sees the channel close and the cancel flag, and ends
        // after the current step.
        self.shared.cancel.store(true, Ordering::Relaxed);
    }
}

/// What the network looks like now.
#[derive(Debug, Clone, Default)]
struct Facts {
    gateway: Option<IpAddr>,
    dns_servers: Vec<IpAddr>,
}

fn read_facts() -> Facts {
    let facts = wiresight_win::internet_facts().unwrap_or_default();
    Facts {
        gateway: facts
            .gateways
            .iter()
            .find(|g| g.is_ipv4())
            .or(facts.gateways.first())
            .copied(),
        dns_servers: facts.dns_servers,
    }
}

struct Worker {
    shared: Arc<Shared>,
    config: Config,
    store: Store,
    last_run: [Option<u64>; 4],
    due: [u64; 4],
    held: [Option<SkipReason>; 4],
    queue: VecDeque<TestKind>,
    /// Provider router, the gateway it was found behind, and when.
    provider: Option<(IpAddr, Option<IpAddr>, u64)>,
    ongoing: Option<(OutageKind, u64)>,
    high_loss: bool,
    high_latency: bool,
    /// When web response times were last checked.
    last_web: Option<u64>,
}

impl Worker {
    fn new(shared: Arc<Shared>, config: Config, dir: Option<PathBuf>) -> Worker {
        let config = config.sanitized();
        let max_bytes = u64::from(config.max_history_mb) * 1024 * 1024;
        let mut store = Store::open(dir, max_bytes);
        let now = time::now();
        store.compact(now, config.keep_days, max_bytes);
        let mut last_run = [None; 4];
        for r in store.records().iter().rev() {
            let i = match r.test {
                Test::Latency(_) => 0,
                Test::Path(_) => 1,
                Test::Dns(_) => 2,
                Test::Speed(_) => 3,
            };
            last_run[i].get_or_insert(r.at);
        }
        let last_web = store
            .records()
            .iter()
            .rev()
            .find(|r| r.latency().is_some_and(|l| !l.web.is_empty()))
            .map(|r| r.at);
        let mut worker = Worker {
            high_latency: false,
            last_web,
            shared,
            due: [0; 4],
            config,
            store,
            last_run,
            held: [None; 4],
            queue: VecDeque::new(),
            provider: None,
            ongoing: None,
            high_loss: false,
        };
        worker.reschedule(now);
        worker.ongoing = worker.current_outage();
        // The provider router found by the latest route trace.
        if let Some(path) = worker
            .store
            .records()
            .iter()
            .rev()
            .find_map(|r| r.path().map(|p| (r.at, p)))
            && let Some(hop) = probe::first_provider_hop(path.1)
        {
            worker.provider = Some((hop, read_facts().gateway, path.0));
        }
        worker
    }

    fn reschedule(&mut self, now: u64) {
        for kind in TestKind::ALL {
            let i = kind.index();
            self.due[i] = schedule::next_due(
                kind,
                &self.config,
                self.last_run[i],
                now,
                super::random_u64(),
            );
            self.held[i] = None;
        }
    }

    fn publish(&mut self) {
        let now = time::now();
        let report = analysis::build_report(self.store.records(), now, &self.config);
        *lock(&self.shared.report) = Arc::new(report);
        self.publish_status();
    }

    fn publish_status(&self) {
        let month = time::local(time::now(), time::offset_at(time::now())).month_key();
        let next: [Option<NextRun>; 4] = TestKind::ALL.map(|kind| {
            schedule::enabled(kind, &self.config).then(|| NextRun {
                due: self.due[kind.index()],
                held: self.held[kind.index()],
            })
        });
        let queued: Vec<TestKind> = self.queue.iter().copied().collect();
        let month_bytes = self.store.month_bytes(month);
        let file_bytes = self.store.file_bytes();
        let provider = self.provider.map(|p| p.0);
        self.shared.update(|s| {
            s.next = next;
            s.queued = queued;
            s.month_bytes = month_bytes;
            s.file_bytes = file_bytes;
            s.provider_hop = provider;
            s.loaded = true;
        });
    }

    fn activity(&self) -> Option<Activity> {
        lock(&self.shared.activity)
            .filter(|(at, _)| at.elapsed() < Duration::from_secs(30))
            .map(|(_, a)| a)
    }

    fn handle(&mut self, command: Command) {
        match command {
            Command::Config(config) => {
                let config = config.sanitized();
                if config != self.config {
                    self.config = config;
                    self.reschedule(time::now());
                    self.publish();
                }
            }
            Command::Run(plan) => {
                for kind in plan.kinds() {
                    if !self.queue.contains(&kind) {
                        self.queue.push_back(kind);
                    }
                }
                self.publish_status();
            }
            Command::Cancel => {
                self.queue.clear();
                self.publish_status();
            }
            Command::Clear => {
                self.store.clear();
                self.ongoing = None;
                self.publish();
            }
        }
    }

    fn run(mut self, commands: Receiver<Command>) {
        self.publish();
        loop {
            let now = time::now();
            let wait = if self.queue.is_empty() {
                let soonest = TestKind::ALL
                    .iter()
                    .filter(|k| schedule::enabled(**k, &self.config))
                    .map(|k| self.due[k.index()])
                    .min()
                    .unwrap_or(u64::MAX);
                Duration::from_secs(soonest.saturating_sub(now)).min(MAX_SLEEP)
            } else {
                Duration::ZERO
            };
            match commands.recv_timeout(wait) {
                Ok(command) => {
                    self.handle(command);
                    while let Ok(more) = commands.try_recv() {
                        self.handle(more);
                    }
                    continue;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            if let Some(kind) = self.queue.pop_front() {
                self.execute(kind, true);
                continue;
            }
            let now = time::now();
            let tz = time::offset_at(now);
            let month = time::local(now, tz).month_key();
            let activity = self.activity();
            let mut changed = false;
            for kind in TestKind::ALL {
                let i = kind.index();
                match schedule::decide(
                    kind,
                    now,
                    tz,
                    &self.config,
                    self.due[i],
                    activity,
                    self.store.month_bytes(month),
                ) {
                    Decision::Run => {
                        self.execute(kind, false);
                        changed = false;
                        break;
                    }
                    Decision::Hold { reason, retry_at } => {
                        self.held[i] = Some(reason);
                        self.due[i] = retry_at;
                        changed = true;
                    }
                    Decision::Off | Decision::NotYet { .. } => {}
                }
            }
            if changed {
                self.publish_status();
            }
        }
    }

    fn progress(&self, kind: TestKind, manual: bool, step: impl Into<String>, fraction: f32) {
        let step = step.into();
        self.shared.update(|s| {
            let started = s
                .running
                .as_ref()
                .filter(|p| p.kind == kind)
                .map_or_else(time::now, |p| p.started);
            let live = s.running.as_ref().and_then(|p| p.live);
            s.running = Some(Progress {
                kind,
                manual,
                step,
                fraction,
                live,
                started,
            });
        });
    }

    fn execute(&mut self, kind: TestKind, manual: bool) {
        self.shared.cancel.store(false, Ordering::Relaxed);
        let started = time::now();
        self.shared.update(|s| {
            s.running = Some(Progress {
                kind,
                manual,
                step: "Starting".into(),
                fraction: 0.0,
                live: None,
                started,
            });
            s.queued.retain(|k| *k != kind);
        });
        let facts = read_facts();
        self.shared.update(|s| {
            s.gateway = facts.gateway;
            s.dns_servers = facts.dns_servers.clone();
        });
        let test = match kind {
            TestKind::Latency => Test::Latency(self.latency_test(&facts, manual)),
            TestKind::Path => Test::Path(self.path_test(&facts, manual)),
            TestKind::Dns => Test::Dns(self.dns_test(&facts, manual)),
            TestKind::Speed => Test::Speed(self.speed_test(manual)),
        };
        let cancelled = self.shared.cancel.load(Ordering::Relaxed);
        let i = kind.index();
        self.last_run[i] = Some(started);
        self.held[i] = None;
        let now = time::now();
        self.due[i] =
            schedule::next_due(kind, &self.config, Some(started), now, super::random_u64());
        if cancelled {
            self.queue.clear();
        }
        // A cancelled run says little; keep speed tests (data was used)
        // but drop other partial runs.
        if !cancelled || kind == TestKind::Speed {
            let record = Record {
                at: started,
                tz: time::offset_at(started),
                manual,
                test,
            };
            let max_bytes = u64::from(self.config.max_history_mb) * 1024 * 1024;
            if let Some(s) = record.speed() {
                let month = time::local(started, record.tz).month_key();
                self.store.add_month_bytes(month, s.bytes);
            }
            self.store
                .push(record.clone(), now, self.config.keep_days, max_bytes);
            self.raise_events(&record, now);
        }
        lock(&self.shared.status).running = None;
        self.publish();
        if !cancelled || kind == TestKind::Speed {
            self.shared
                .emit(now, QualityEvent::TestFinished { kind, manual });
            self.shared.changed();
        }
    }

    fn current_outage(&self) -> Option<(OutageKind, u64)> {
        let since = time::now().saturating_sub(3 * 86_400);
        let recent: Vec<Record> = self
            .store
            .records()
            .iter()
            .filter(|r| r.at >= since)
            .cloned()
            .collect();
        let max_gap = (u64::from(self.config.latency.interval_minutes) * 60 * 3).max(1800);
        analysis::outages(&recent, self.config.outage_after, max_gap)
            .last()
            .filter(|o| o.end.is_none())
            .map(|o| (o.kind, o.start))
    }

    fn raise_events(&mut self, record: &Record, now: u64) {
        match &record.test {
            Test::Latency(_) => {
                let current = self.current_outage();
                match (self.ongoing, current) {
                    (None, Some((kind, since))) => self
                        .shared
                        .emit(now, QualityEvent::OutageStarted { kind, since }),
                    (Some((kind, start)), None) => self.shared.emit(
                        now,
                        QualityEvent::OutageEnded {
                            kind,
                            start,
                            end: record.at,
                        },
                    ),
                    _ => {}
                }
                self.ongoing = current;
                let hour =
                    analysis::latency_summary(self.store.records(), now.saturating_sub(3600));
                if hour.runs >= 3
                    && let Some(loss) = hour.loss
                {
                    let pct = loss * 100.0;
                    // Total loss is an outage, reported as such.
                    if !self.high_loss && pct >= self.config.loss_warn_pct && pct < 95.0 {
                        self.high_loss = true;
                        self.shared
                            .emit(now, QualityEvent::HighLoss { loss_pct: pct });
                    } else if self.high_loss && pct < self.config.loss_warn_pct / 2.0 {
                        self.high_loss = false;
                    }
                }
                let t = &self.config.thresholds;
                if hour.runs >= 3
                    && let Some(ms) = hour.internet_ms
                {
                    if !self.high_latency && ms >= t.latency_warn_ms {
                        self.high_latency = true;
                        self.shared.emit(
                            now,
                            QualityEvent::HighLatency {
                                ms,
                                jitter_ms: hour.jitter_ms,
                                critical: ms >= t.latency_critical_ms,
                            },
                        );
                    } else if self.high_latency && ms < t.latency_warn_ms * 0.8 {
                        self.high_latency = false;
                    }
                }
            }
            Test::Speed(s) => {
                let plan = &self.config.plan;
                let level = plan.meets_at_pct / 100.0;
                if let Some(down) = s.down_mbps
                    && plan.down_mbps > 0.0
                    && (down < plan.down_mbps * level
                        || (plan.up_mbps > 0.0
                            && s.up_mbps.is_some_and(|u| u < plan.up_mbps * level)))
                {
                    self.shared.emit(
                        now,
                        QualityEvent::SpeedBelowPlan {
                            down_mbps: down,
                            up_mbps: s.up_mbps,
                            plan_down_mbps: plan.down_mbps,
                        },
                    );
                }
            }
            Test::Dns(d) => {
                let failing: Vec<String> = d
                    .resolvers
                    .iter()
                    .filter(|r| r.system && !r.unreachable && r.sent > 0 && r.reliability() < 0.5)
                    .map(|r| r.address.clone())
                    .collect();
                if !failing.is_empty() {
                    self.shared
                        .emit(now, QualityEvent::DnsFailing { servers: failing });
                }
            }
            Test::Path(_) => {}
        }
    }

    /// The provider's first router, traced again when stale or when the
    /// gateway changed.
    fn provider_hop(&mut self, gateway: Option<IpAddr>, manual: bool) -> Option<IpAddr> {
        let now = time::now();
        if let Some((hop, gw, at)) = self.provider
            && gw == gateway
            && now.saturating_sub(at) < PROVIDER_FRESH
        {
            return Some(hop);
        }
        gateway?;
        self.progress(
            TestKind::Latency,
            manual,
            "Finding your provider's first router",
            0.02,
        );
        let hop = probe::find_provider_hop(gateway, &self.shared.cancel)?;
        self.provider = Some((hop, gateway, now));
        Some(hop)
    }

    fn latency_test(&mut self, facts: &Facts, manual: bool) -> LatencyRecord {
        let c = self.config.latency.clone();
        let mut plan: Vec<(String, Role, Option<IpAddr>)> = Vec::new();
        for target in c.targets.iter().filter(|t| t.enabled) {
            let (role, ip) = match &target.kind {
                TargetKind::Gateway => (Role::Gateway, facts.gateway),
                TargetKind::ProviderHop => {
                    (Role::Provider, self.provider_hop(facts.gateway, manual))
                }
                TargetKind::Host(host) => (Role::Internet, probe::resolve(host)),
            };
            plan.push((target.name.clone(), role, ip));
        }
        self.progress(TestKind::Latency, manual, "Pinging", 0.05);
        let spacing = Duration::from_millis(u64::from(c.spacing_ms));
        let timeout = Duration::from_millis(u64::from(c.timeout_ms));
        let cancel = &self.shared.cancel;
        let results: Vec<Latency> = std::thread::scope(|scope| {
            let handles: Vec<_> = plan
                .iter()
                .map(|(_, _, ip)| {
                    let ip = *ip;
                    scope.spawn(move || match ip {
                        Some(ip) => probe::ping_series(ip, c.count, spacing, timeout, cancel),
                        None => Latency::default(),
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_default())
                .collect()
        });
        let mut record = LatencyRecord {
            targets: plan
                .into_iter()
                .zip(results)
                .map(|((name, role, ip), latency)| TargetResult {
                    name,
                    role,
                    address: ip.map(|i| i.to_string()),
                    latency,
                })
                .collect(),
            dns_ok: None,
            dns_ms: None,
            web: Vec::new(),
        };
        if c.check_dns && !facts.dns_servers.is_empty() && !cancel.load(Ordering::Relaxed) {
            self.progress(TestKind::Latency, manual, "Checking DNS", 0.95);
            let name = self
                .config
                .dns
                .names
                .first()
                .cloned()
                .unwrap_or_else(|| "example.com".into());
            let ms = dns::quick_check(&facts.dns_servers, &name, Duration::from_secs(2));
            record.dns_ok = Some(ms.is_some());
            record.dns_ms = ms.map(|m| m as f32);
        }
        let web = &self.config.web;
        let now = time::now();
        let web_due = web.enabled
            && web.targets.iter().any(|t| t.enabled)
            && (manual
                || self.last_web.is_none_or(|at| {
                    now.saturating_sub(at) + 30 >= u64::from(web.interval_minutes) * 60
                }));
        if web_due && !cancel.load(Ordering::Relaxed) {
            self.progress(TestKind::Latency, manual, "Timing web pages", 0.97);
            let timeout = Duration::from_millis(u64::from(web.timeout_ms));
            let max_bytes = u64::from(web.max_kb) * 1024;
            let targets: Vec<_> = web.targets.iter().filter(|t| t.enabled).cloned().collect();
            record.web = std::thread::scope(|scope| {
                let handles: Vec<_> = targets
                    .iter()
                    .map(|t| {
                        scope.spawn(move || {
                            super::web::check(&t.name, &t.url, timeout, max_bytes, cancel)
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .zip(&targets)
                    .map(|(h, t)| {
                        h.join().unwrap_or_else(|_| super::history::WebResult {
                            name: t.name.clone(),
                            url: t.url.clone(),
                            error: Some("check failed".into()),
                            ..Default::default()
                        })
                    })
                    .collect()
            });
            self.last_web = Some(now);
        }
        record
    }

    fn path_test(&mut self, facts: &Facts, manual: bool) -> super::history::PathRecord {
        let c = self.config.path.clone();
        self.progress(
            TestKind::Path,
            manual,
            format!("Tracing the route to {}", c.target),
            0.1,
        );
        let Some(target) = probe::resolve(&c.target) else {
            return super::history::PathRecord {
                target: c.target,
                ..Default::default()
            };
        };
        let mut path = probe::trace(
            target,
            TraceOptions {
                max_hops: c.max_hops as u8,
                probes: c.probes,
                timeout: Duration::from_millis(u64::from(c.timeout_ms)),
            },
            facts.gateway,
            &self.shared.cancel,
        );
        if c.target != target.to_string() {
            path.target = c.target;
        }
        if let Some(hop) = probe::first_provider_hop(&path) {
            self.provider = Some((hop, facts.gateway, time::now()));
        }
        path
    }

    fn dns_test(&mut self, facts: &Facts, manual: bool) -> DnsRecord {
        let c = self.config.dns.clone();
        let mut servers: Vec<(String, IpAddr, bool)> = Vec::new();
        if c.include_system {
            for ip in &facts.dns_servers {
                let name = if probe::is_local(*ip) {
                    "This PC's DNS (router)"
                } else {
                    "This PC's DNS"
                };
                servers.push((name.into(), *ip, true));
            }
        }
        for r in c.resolvers.iter().filter(|r| r.enabled) {
            let Ok(ip) = r.address.trim().parse::<IpAddr>() else {
                continue;
            };
            if ip.is_ipv6() && !c.ipv6 {
                continue;
            }
            match servers.iter_mut().find(|s| s.1 == ip) {
                // A public server this PC already uses keeps its name.
                Some(existing) => existing.0 = r.name.clone(),
                None => servers.push((r.name.clone(), ip, false)),
            }
        }
        let params = BenchParams {
            names: c.names.clone(),
            uncached_domain: c.uncached_domain.clone(),
            uncached_queries: c.uncached_queries,
            timeout: Duration::from_millis(u64::from(c.timeout_ms)),
        };
        let total = servers.len().max(1) as f32;
        let mut resolvers: Vec<ResolverResult> = Vec::new();
        for (i, (name, ip, system)) in servers.iter().enumerate() {
            if self.shared.cancel.load(Ordering::Relaxed) {
                break;
            }
            self.progress(
                TestKind::Dns,
                manual,
                format!("Testing {name} ({ip})"),
                i as f32 / total,
            );
            resolvers.push(dns::benchmark(
                name,
                *ip,
                *system,
                &params,
                &self.shared.cancel,
            ));
        }
        DnsRecord { resolvers }
    }

    fn speed_test(&mut self, manual: bool) -> super::history::SpeedRecord {
        let c = self.config.speed.clone();
        let (down_url, up_url) = c.urls();
        let params = SpeedParams {
            down_url,
            up_url,
            streams: c.streams,
            seconds: c.seconds,
            max_bytes: u64::from(c.max_mb) * 1024 * 1024,
            upload: c.upload,
            latency_target: probe::resolve(&c.latency_target),
        };
        let shared = self.shared.clone();
        let live = Mutex::new(Live::default());
        speed::run(&params, &shared.cancel, &|p| {
            let (step, value) = match p.phase {
                Phase::Idle => ("Measuring delay with the line idle", None),
                Phase::Download => ("Downloading", p.mbps),
                Phase::Upload => ("Uploading", p.mbps),
            };
            let current = {
                let mut l = lock(&live);
                match p.phase {
                    Phase::Download => l.down_mbps = value.or(l.down_mbps),
                    Phase::Upload => {
                        l.up_mbps = value.or(l.up_mbps);
                        l.uploading = true;
                    }
                    Phase::Idle => {}
                }
                if p.latency_ms.is_some() {
                    l.latency_ms = p.latency_ms;
                }
                *l
            };
            shared.update(|s| {
                if let Some(running) = s.running.as_mut() {
                    running.step = step.into();
                    running.fraction = p.fraction;
                    running.live = Some(current);
                    running.manual = manual;
                }
            });
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_list_their_tests() {
        let plan = TestPlan {
            latency: true,
            dns: true,
            ..Default::default()
        };
        assert_eq!(plan.kinds(), vec![TestKind::Latency, TestKind::Dns]);
        assert!(TestPlan::default().is_empty());
    }

    /// Runs a ping test against this PC only: the gateway and provider
    /// targets are left out and the one internet target is loopback.
    #[test]
    fn runs_a_manual_ping_test_offline() {
        let mut config = Config::default();
        config.latency.targets = vec![super::super::config::Target {
            name: "Loopback".into(),
            kind: TargetKind::Host("127.0.0.1".into()),
            enabled: true,
        }];
        config.latency.count = 2;
        config.latency.spacing_ms = 50;
        config.latency.check_dns = false;
        let (tx, rx) = channel();
        let tx = Mutex::new(tx);
        let service = Service::spawn(config, None, move || {
            let _ = lock(&tx).send(());
        })
        .expect("spawn");
        service.run_now(TestPlan {
            latency: true,
            ..Default::default()
        });
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut finished = false;
        while Instant::now() < deadline && !finished {
            let _ = rx.recv_timeout(Duration::from_millis(200));
            finished = service.events_since(0).iter().any(|e| {
                e.event
                    == QualityEvent::TestFinished {
                        kind: TestKind::Latency,
                        manual: true,
                    }
            });
        }
        assert!(finished, "test did not finish");
        let report = service.report();
        let latest = report.latest[0].as_ref().expect("ping result");
        let ping = latest.latency().expect("latency");
        assert_eq!(ping.targets[0].latency.received, 2);
        assert!(latest.manual);
        assert!(service.status().running.is_none());
        // Nothing is scheduled while the master switch is off.
        assert!(service.status().next.iter().all(Option::is_none));
    }
}
