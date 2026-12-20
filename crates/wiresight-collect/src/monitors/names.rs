//! Collects, per program, the host names of its connections over the last
//! while (names Wiresight already knows from the DNS cache), and runs the
//! domain heuristics in `wiresight_core::domains` on them.

use std::collections::HashMap;

use wiresight_core::{Finding, Snapshot};

/// How long a name counts towards a program's list.
const WINDOW_SECS: u64 = 2 * 3600;
/// Most names kept per program, and programs followed.
const NAMES_PER_PROGRAM: usize = 3_000;
const PROGRAMS: usize = 1_000;

/// Program key (lower-case path) → name → last seen.
#[derive(Debug, Default)]
pub struct NameWatch {
    programs: HashMap<String, HashMap<String, u64>>,
    /// Programs whose list changed since the last evaluation.
    changed: Vec<String>,
    findings: HashMap<String, Finding>,
}

/// The key the findings are stored under for a program file.
pub fn program_key(exe: &std::path::Path) -> String {
    exe.to_string_lossy().to_lowercase()
}

impl NameWatch {
    /// Add the names in a snapshot.
    pub fn observe(&mut self, snapshot: &Snapshot, now: u64) {
        for process in &snapshot.processes {
            let Some(exe) = &process.info.exe else {
                continue;
            };
            for &i in &process.sockets {
                let Some(name) = snapshot.socket_info(i).and_then(|s| s.host.as_deref()) else {
                    continue;
                };
                let key = program_key(exe);
                if !self.programs.contains_key(&key) && self.programs.len() >= PROGRAMS {
                    continue;
                }
                let names = self.programs.entry(key.clone()).or_default();
                if names.len() >= NAMES_PER_PROGRAM && !names.contains_key(name) {
                    continue;
                }
                if names.insert(name.to_owned(), now).is_none() && !self.changed.contains(&key) {
                    self.changed.push(key);
                }
            }
        }
    }

    /// Drop old names and re-run the heuristics for programs whose names
    /// changed. Returns whether any finding appeared or went away.
    pub fn evaluate(&mut self, now: u64) -> bool {
        let mut any = false;
        for (key, names) in &mut self.programs {
            let before = names.len();
            names.retain(|_, seen| now.saturating_sub(*seen) <= WINDOW_SECS);
            if names.len() != before && !self.changed.contains(key) {
                self.changed.push(key.clone());
            }
        }
        self.programs.retain(|_, names| !names.is_empty());
        for key in std::mem::take(&mut self.changed) {
            let finding = self.programs.get(&key).and_then(|names| {
                wiresight_core::domains::random_names_finding(names.keys().map(String::as_str))
            });
            if finding.as_ref() == self.findings.get(&key) {
                continue;
            }
            any = true;
            match finding {
                Some(f) => {
                    self.findings.insert(key, f);
                }
                None => {
                    self.findings.remove(&key);
                }
            }
        }
        any
    }

    /// Program key → its warning sign.
    pub fn findings(&self) -> &HashMap<String, Finding> {
        &self.findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use wiresight_core::{
        ImageFacts, ProcessEntry, ProcessInfo, Protocol, Socket, SocketInfo, TcpState, VtState,
    };

    fn snapshot(names: &[&str]) -> Snapshot {
        let sockets: Vec<Socket> = names
            .iter()
            .enumerate()
            .map(|(i, _)| Socket {
                protocol: Protocol::Tcp,
                local: "192.168.1.5:50000".parse().expect("addr"),
                remote: Some(format!("203.0.113.{}:443", i + 1).parse().expect("addr")),
                state: Some(TcpState::Established),
                pid: 10,
            })
            .collect();
        let socket_info = names
            .iter()
            .map(|n| SocketInfo {
                host: Some((*n).to_owned()),
                ..SocketInfo::default()
            })
            .collect();
        Snapshot {
            processes: vec![ProcessEntry {
                info: ProcessInfo {
                    pid: 10,
                    parent_pid: None,
                    name: "bot.exe".into(),
                    exe: Some(PathBuf::from(r"C:\Users\me\bot.exe")),
                    user: None,
                    start_time: 0,
                    cpu_percent: 0.0,
                    memory_bytes: 0,
                    private_bytes: 0,
                    threads: 1,
                    handles: 1,
                    session_id: 1,
                    io_read_per_sec: 0.0,
                    io_write_per_sec: 0.0,
                    services: Vec::new(),
                },
                image: ImageFacts::default(),
                virustotal: VtState::NotChecked,
                findings: Vec::new(),
                sockets: (0..names.len()).collect(),
                traffic: None,
            }],
            sockets,
            socket_info,
            ..Snapshot::default()
        }
    }

    #[test]
    fn names_add_up_across_snapshots_and_expire() {
        let mut watch = NameWatch::default();
        let batches = [
            ["xkqjzpwlmnvb.com", "qwrtzpkdmnbv.net", "www.example.com"],
            ["a8f3k2j9x7q1.org", "zxcvbnmlkjhg.info", "bfqkwxzrtyplm.biz"],
            ["pzkqxvbnmwrt.ru", "lkjhgfdsazxcvb.com", "github.com"],
        ];
        for (t, batch) in batches.iter().enumerate() {
            watch.observe(&snapshot(batch), t as u64 * 60);
        }
        assert!(watch.evaluate(200));
        let key = program_key(std::path::Path::new(r"C:\Users\me\bot.exe"));
        assert!(watch.findings().contains_key(&key));
        // Unchanged: nothing new to report.
        assert!(!watch.evaluate(300));
        // Hours later the names have aged out.
        assert!(watch.evaluate(10 * 3600));
        assert!(watch.findings().is_empty());
    }
}
