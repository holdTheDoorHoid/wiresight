//! Program icons, read from each program's own file on a worker thread.
//!
//! [`IconCache::get`] never blocks: the first call for a path queues it and
//! answers [`Lookup::Pending`]; the worker reads the icon, stores it and
//! calls the wake-up function so the window can redraw. Paths are compared
//! without regard to case, as Windows does. The cache keeps at most a fixed
//! number of programs and forgets the least recently used.
//!
//! Programs without an icon of their own get Windows' generic program icon;
//! the service host (svchost.exe) gets the Services gears.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard};

pub use wiresight_win::Icon;
use wiresight_win::StockIcon;

/// Side of the small icon, for 100 % display scaling.
pub const SMALL: u32 = 16;
/// Side of the large icon, for higher scaling and notifications.
pub const LARGE: u32 = 32;
/// Programs remembered at most.
pub const DEFAULT_CAPACITY: usize = 512;
/// Paths waiting for the worker at most; more are retried later.
const QUEUE: usize = 64;

/// One program's icon at two sizes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramIcon {
    /// [`SMALL`] pixels square.
    pub small: Icon,
    /// [`LARGE`] pixels square.
    pub large: Icon,
}

/// The answer to [`IconCache::get`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// The icon is known.
    Ready(Arc<ProgramIcon>),
    /// Being read; ask again after the next wake-up.
    Pending,
    /// The program has no icon that could be read.
    Missing,
}

#[derive(Debug)]
enum Entry {
    Pending,
    Done(Option<Arc<ProgramIcon>>),
}

#[derive(Debug)]
struct Slot {
    entry: Entry,
    /// Use counter value when last asked for, for forgetting the oldest.
    used: u64,
}

type Wake = Box<dyn Fn() + Send + Sync>;

struct Shared {
    slots: Mutex<Slots>,
    wake: Mutex<Option<Wake>>,
}

#[derive(Debug, Default)]
struct Slots {
    map: HashMap<String, Slot>,
    clock: u64,
    capacity: usize,
}

impl Slots {
    /// Forget the least recently used finished entries until there is room.
    fn trim(&mut self) {
        while self.map.len() > self.capacity {
            let oldest = self
                .map
                .iter()
                .filter(|(_, s)| matches!(s.entry, Entry::Done(_)))
                .min_by_key(|(_, s)| s.used)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(key) => {
                    self.map.remove(&key);
                }
                // Only pending entries left; they finish soon.
                None => break,
            }
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The key for a path: lower case, as Windows compares paths.
pub fn key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

/// Cache of program icons, shared between the window and a worker thread.
/// Cloning shares the same cache.
#[derive(Clone)]
pub struct IconCache {
    shared: Arc<Shared>,
    jobs: SyncSender<(String, PathBuf)>,
}

impl std::fmt::Debug for IconCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IconCache")
            .field("programs", &lock(&self.shared.slots).map.len())
            .finish_non_exhaustive()
    }
}

impl Default for IconCache {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}

impl IconCache {
    /// Start the cache and its worker thread, reading icons from disk.
    pub fn new(capacity: usize) -> Self {
        Self::with_reader(capacity, QUEUE, read_icon)
    }

    /// Start the cache with `read` in place of reading files (for tests).
    fn with_reader(
        capacity: usize,
        queue: usize,
        read: impl Fn(&Path) -> Option<ProgramIcon> + Send + 'static,
    ) -> Self {
        let shared = Arc::new(Shared {
            slots: Mutex::new(Slots {
                capacity: capacity.max(1),
                ..Slots::default()
            }),
            wake: Mutex::new(None),
        });
        let (jobs, rx) = sync_channel(queue);
        let worker = Arc::clone(&shared);
        // If the thread cannot start, every lookup simply stays pending and
        // the window shows placeholders.
        let _ = std::thread::Builder::new()
            .name("program icons".into())
            .spawn(move || work(&rx, &worker, read));
        IconCache { shared, jobs }
    }

    /// Call `wake` each time an icon has been read, such as to redraw.
    pub fn set_wake(&self, wake: impl Fn() + Send + Sync + 'static) {
        *lock(&self.shared.wake) = Some(Box::new(wake));
    }

    /// The icon for the program at `path`, without waiting.
    pub fn get(&self, path: &Path) -> Lookup {
        let key = key(path);
        let mut slots = lock(&self.shared.slots);
        slots.clock += 1;
        let now = slots.clock;
        if let Some(slot) = slots.map.get_mut(&key) {
            slot.used = now;
            return match &slot.entry {
                Entry::Pending => Lookup::Pending,
                Entry::Done(Some(icon)) => Lookup::Ready(Arc::clone(icon)),
                Entry::Done(None) => Lookup::Missing,
            };
        }
        match self.jobs.try_send((key.clone(), path.to_path_buf())) {
            Ok(()) => {
                slots.map.insert(
                    key,
                    Slot {
                        entry: Entry::Pending,
                        used: now,
                    },
                );
                slots.trim();
                Lookup::Pending
            }
            // Queue full: not remembered, so the next call tries again.
            Err(TrySendError::Full(_)) => Lookup::Pending,
            Err(TrySendError::Disconnected(_)) => Lookup::Missing,
        }
    }

    /// The icon if it is already known; never queues anything.
    pub fn peek(&self, path: &Path) -> Option<Arc<ProgramIcon>> {
        match &lock(&self.shared.slots).map.get(&key(path))?.entry {
            Entry::Done(icon) => icon.clone(),
            Entry::Pending => None,
        }
    }

    /// Programs remembered, finished or not.
    pub fn len(&self) -> usize {
        lock(&self.shared.slots).map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn work(
    jobs: &Receiver<(String, PathBuf)>,
    shared: &Shared,
    read: impl Fn(&Path) -> Option<ProgramIcon>,
) {
    while let Ok((key, path)) = jobs.recv() {
        let icon = read(&path).map(Arc::new);
        {
            let mut slots = lock(&shared.slots);
            if let Some(slot) = slots.map.get_mut(&key) {
                slot.entry = Entry::Done(icon);
            }
            slots.trim();
        }
        if let Some(wake) = lock(&shared.wake).as_ref() {
            wake();
        }
    }
}

/// What to show for a path that has no icon of its own.
fn stand_in(path: &Path) -> Option<StockIcon> {
    let name = path.file_name()?.to_string_lossy().to_lowercase();
    if name == "svchost.exe" {
        return Some(StockIcon::Service);
    }
    let program = Path::new(&name)
        .extension()
        .is_some_and(|e| e == "exe" || e == "com" || e == "scr");
    program.then_some(StockIcon::Program)
}

/// Read a program's icon at both sizes, falling back to a stock icon.
fn read_icon(path: &Path) -> Option<ProgramIcon> {
    // The service host has no icon of its own.
    let own = if stand_in(path) == Some(StockIcon::Service) {
        None
    } else {
        wiresight_win::program_icon(path, SMALL).zip(wiresight_win::program_icon(path, LARGE))
    };
    let (small, large) = match own {
        Some(pair) => pair,
        None => {
            let kind = stand_in(path)?;
            wiresight_win::stock_icon(kind, SMALL).zip(wiresight_win::stock_icon(kind, LARGE))?
        }
    };
    Some(ProgramIcon { small, large })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    fn solid(side: u32, value: u8) -> Icon {
        Icon {
            width: side,
            height: side,
            rgba: vec![value; (side * side * 4) as usize],
        }
    }

    fn fake(path: &Path) -> Option<ProgramIcon> {
        let name = path.to_string_lossy().to_lowercase();
        (!name.contains("missing")).then(|| ProgramIcon {
            small: solid(SMALL, name.len() as u8),
            large: solid(LARGE, name.len() as u8),
        })
    }

    fn wait_for(cache: &IconCache, path: &Path) -> Lookup {
        let start = Instant::now();
        loop {
            let answer = cache.get(path);
            if answer != Lookup::Pending || start.elapsed() > Duration::from_secs(5) {
                return answer;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn first_lookup_is_pending_then_ready() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let cache = IconCache::with_reader(8, 8, move |p| {
            counted.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(20));
            fake(p)
        });
        let woken = Arc::new(AtomicUsize::new(0));
        let w = Arc::clone(&woken);
        cache.set_wake(move || {
            w.fetch_add(1, Ordering::SeqCst);
        });
        let path = Path::new(r"C:\Apps\Chrome.exe");
        assert_eq!(cache.get(path), Lookup::Pending);
        assert!(cache.peek(path).is_none());
        let Lookup::Ready(icon) = wait_for(&cache, path) else {
            panic!("icon never arrived");
        };
        assert_eq!(icon.small.width, SMALL);
        assert_eq!(icon.large.width, LARGE);
        // Different case, same program: no second read.
        assert!(matches!(
            cache.get(Path::new(r"c:\apps\CHROME.EXE")),
            Lookup::Ready(_)
        ));
        assert!(cache.peek(path).is_some());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // The wake-up follows the answer being stored.
        let start = Instant::now();
        while woken.load(Ordering::SeqCst) == 0 && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(woken.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn unreadable_programs_are_missing_and_not_retried() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let cache = IconCache::with_reader(8, 8, move |p| {
            counted.fetch_add(1, Ordering::SeqCst);
            fake(p)
        });
        let path = Path::new(r"C:\missing.exe");
        assert_eq!(wait_for(&cache, path), Lookup::Missing);
        assert_eq!(cache.get(path), Lookup::Missing);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_least_recently_used_program_is_forgotten() {
        let cache = IconCache::with_reader(2, 8, fake);
        let (a, b, c) = (Path::new("a.exe"), Path::new("b.exe"), Path::new("c.exe"));
        wait_for(&cache, a);
        wait_for(&cache, b);
        // Touch `a` so `b` is the oldest.
        assert!(matches!(cache.get(a), Lookup::Ready(_)));
        wait_for(&cache, c);
        assert_eq!(cache.len(), 2);
        assert!(cache.peek(a).is_some());
        assert!(cache.peek(b).is_none());
        assert!(cache.peek(c).is_some());
    }

    #[test]
    fn a_full_queue_does_not_block_and_is_retried() {
        let (release, gate) = std::sync::mpsc::channel::<()>();
        let gate = Mutex::new(gate);
        let cache = IconCache::with_reader(16, 1, move |p| {
            // Hold the worker until the test lets it go.
            let _ = lock(&gate).recv_timeout(Duration::from_secs(5));
            fake(p)
        });
        let paths: Vec<PathBuf> = (0..5).map(|i| PathBuf::from(format!("p{i}.exe"))).collect();
        let start = Instant::now();
        for p in &paths {
            assert_eq!(cache.get(p), Lookup::Pending);
        }
        assert!(start.elapsed() < Duration::from_secs(1), "get blocked");
        // Some paths did not fit and were not remembered.
        assert!(cache.len() < paths.len());
        for _ in 0..paths.len() * 2 {
            let _ = release.send(());
        }
        for p in &paths {
            // Asking again queues the ones that were dropped.
            let start = Instant::now();
            while !matches!(cache.get(p), Lookup::Ready(_)) {
                let _ = release.send(());
                assert!(start.elapsed() < Duration::from_secs(5), "{p:?} never read");
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }

    #[test]
    fn stand_ins_depend_on_the_file() {
        assert_eq!(
            stand_in(Path::new(r"C:\Windows\System32\SVCHOST.EXE")),
            Some(StockIcon::Service)
        );
        assert_eq!(
            stand_in(Path::new(r"C:\Program Files\WindowsApps\x\App.exe")),
            Some(StockIcon::Program)
        );
        assert_eq!(stand_in(Path::new(r"C:\Windows\notes.txt")), None);
        assert_eq!(stand_in(Path::new("")), None);
    }

    #[cfg(windows)]
    #[test]
    fn reads_real_icons_and_stand_ins() {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot");
        let system32 = Path::new(&root).join("System32");
        for file in ["notepad.exe", "svchost.exe", "lsass.exe"] {
            let icon = read_icon(&system32.join(file)).expect(file);
            assert_eq!(icon.small.width, SMALL);
            assert!(!icon.small.is_blank() && !icon.large.is_blank());
        }
        let cache = IconCache::new(4);
        let notepad = system32.join("notepad.exe");
        assert!(matches!(wait_for(&cache, &notepad), Lookup::Ready(_)));
    }
}
