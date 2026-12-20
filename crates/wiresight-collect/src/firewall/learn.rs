//! Learning mode's decisions: which programs seen online deserve an Allow
//! rule so they keep working once lockdown is on. Pure: the interface
//! passes each new snapshot and adds what comes back.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use wiresight_core::{AddrScope, Protocol as SocketProtocol, Snapshot, TcpState};

use super::plan::{self, Builtins, Inputs, Mode};
use super::profiles::{Trust, match_program};
use super::rule::{Action, Attempt, Direction, Origin, Rule, SYSTEM_PROGRAM, same_program};

/// Most rules added from one snapshot, so a burst of new programs cannot
/// flood the rules list.
pub const MAX_PER_PASS: usize = 25;
/// Most rules learning adds in one session.
pub const MAX_PER_SESSION: usize = 500;

/// What learning needs to know besides the snapshot.
#[derive(Debug, Clone)]
pub struct Context<'a> {
    pub rules: &'a [Rule],
    pub builtins: &'a Builtins,
    pub self_exe: Option<&'a Path>,
    pub windows_dir: &'a Path,
    pub now: u64,
    pub boot: Option<u64>,
}

/// Programs learning never makes rules for: the Windows service host
/// (shared by dozens of services; the built-in exceptions cover what
/// Windows needs) and the kernel.
fn never_learned(program: &Path, windows_dir: &Path) -> bool {
    program.as_os_str() == SYSTEM_PROGRAM
        || same_program(program, &windows_dir.join("System32").join("svchost.exe"))
}

/// Allow rules for programs in `snapshot` that connect out and that
/// lockdown would block. Programs matching a profile (with the right
/// signer) get the profile's rules; others get "Allow program to reach
/// the network". At most [`MAX_PER_PASS`] programs per call.
pub fn learn(snapshot: &Snapshot, cx: &Context) -> Vec<Rule> {
    let lockdown = Inputs {
        rules: cx.rules,
        mode: Mode::Lockdown,
        block_all: false,
        builtins: cx.builtins,
        self_exe: cx.self_exe,
        windows_dir: cx.windows_dir,
        now: cx.now,
        boot: cx.boot,
        threats: None,
        malware_ports: false,
        profile: None,
        expanded: None,
        paused: false,
    };
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    let mut programs = 0;
    for socket in &snapshot.sockets {
        if programs >= MAX_PER_PASS {
            break;
        }
        // Outgoing TCP connections are what lockdown stops; listeners are
        // incoming and UDP sockets show no remote end.
        let Some(remote) = socket.remote else {
            continue;
        };
        if socket.protocol != SocketProtocol::Tcp
            || socket.state == Some(TcpState::Listen)
            || !matches!(
                AddrScope::of(remote.ip()),
                AddrScope::Public | AddrScope::Local
            )
        {
            continue;
        }
        let Some(process) = snapshot.process(socket.pid) else {
            continue;
        };
        let Some(exe) = process.info.exe.as_deref() else {
            continue;
        };
        if never_learned(exe, cx.windows_dir)
            || cx.self_exe.is_some_and(|me| same_program(me, exe))
            || !seen.insert(exe.to_string_lossy().to_lowercase())
        {
            continue;
        }
        let attempt = Attempt {
            program: Some(exe),
            remote: Some(remote.ip()),
            remote_port: remote.port(),
            local_port: socket.local.port(),
            protocol: 6,
            outbound: true,
        };
        if plan::decide(&lockdown, &attempt, false).0 == Action::Allow {
            continue;
        }
        programs += 1;
        out.extend(rules_for(
            exe,
            process.image.signature.signer(),
            cx.windows_dir,
        ));
    }
    out
}

/// The rules learning adds for one program.
pub fn rules_for(exe: &Path, signer: Option<&str>, windows_dir: &Path) -> Vec<Rule> {
    let mut rules = match match_program(exe, signer) {
        Some((profile, Trust::Verified)) => profile.rules(Some(exe), windows_dir),
        _ => vec![Rule {
            action: Action::Allow,
            program: Some(PathBuf::from(exe)),
            direction: Direction::Outbound,
            ..Rule::default()
        }],
    };
    for rule in &mut rules {
        rule.origin = Origin::Learned;
        rule.note = if rule.note.is_empty() {
            "Learned while learning mode was on".to_owned()
        } else {
            format!("Learned while learning mode was on ({})", rule.note)
        };
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use wiresight_core::{ImageFacts, ProcessEntry, ProcessInfo, SignatureStatus, Socket};

    fn process(pid: u32, exe: &str, signer: Option<&str>) -> ProcessEntry {
        ProcessEntry {
            info: ProcessInfo {
                pid,
                parent_pid: None,
                name: Path::new(exe)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                exe: Some(PathBuf::from(exe)),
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
            image: ImageFacts {
                signature: match signer {
                    Some(s) => SignatureStatus::Signed {
                        subject: s.into(),
                        via_catalog: false,
                    },
                    None => SignatureStatus::Unsigned,
                },
                ..ImageFacts::default()
            },
            virustotal: Default::default(),
            findings: Vec::new(),
            sockets: Vec::new(),
            traffic: None,
        }
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap_or(SocketAddr::from(([0, 0, 0, 0], 0)))
    }

    fn tcp(pid: u32, remote: &str, state: TcpState) -> Socket {
        Socket {
            protocol: SocketProtocol::Tcp,
            local: addr("192.168.1.2:50000"),
            remote: Some(addr(remote)),
            state: Some(state),
            pid,
        }
    }

    fn snapshot() -> Snapshot {
        Snapshot {
            processes: vec![
                process(10, r"C:\Apps\tool.exe", None),
                process(
                    11,
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    Some("Google LLC"),
                ),
                process(
                    12,
                    r"C:\Windows\System32\svchost.exe",
                    Some("Microsoft Windows"),
                ),
                process(13, r"C:\Apps\allowed.exe", None),
                process(14, r"C:\Apps\local.exe", None),
                process(15, r"C:\Tools\wiresight.exe", None),
                process(16, r"C:\Apps\listener.exe", None),
            ],
            sockets: vec![
                tcp(10, "8.8.8.8:443", TcpState::Established),
                tcp(10, "1.1.1.1:443", TcpState::Established),
                tcp(11, "142.250.1.1:443", TcpState::Established),
                tcp(12, "20.1.1.1:443", TcpState::Established),
                tcp(13, "8.8.4.4:443", TcpState::Established),
                tcp(14, "127.0.0.1:8080", TcpState::Established),
                tcp(15, "9.9.9.9:443", TcpState::Established),
                Socket {
                    remote: None,
                    ..tcp(16, "0.0.0.0:0", TcpState::Listen)
                },
            ],
            ..Snapshot::default()
        }
    }

    #[test]
    fn learns_programs_that_lockdown_would_block() {
        let rules = [Rule {
            id: 1,
            action: Action::Allow,
            program: Some(PathBuf::from(r"C:\Apps\allowed.exe")),
            ..Rule::default()
        }];
        let builtins = Builtins::default();
        let cx = Context {
            rules: &rules,
            builtins: &builtins,
            self_exe: Some(Path::new(r"C:\Tools\wiresight.exe")),
            windows_dir: Path::new(r"C:\Windows"),
            now: 1000,
            boot: None,
        };
        let learned = learn(&snapshot(), &cx);
        let programs: Vec<String> = learned.iter().filter_map(Rule::program_name).collect();
        // tool.exe once (two connections), Chrome by its profile; not
        // svchost, the already-allowed program, loopback-only traffic,
        // Wiresight itself or a listener.
        assert_eq!(programs, vec!["tool.exe", "chrome.exe"]);
        assert!(learned.iter().all(|r| r.origin == Origin::Learned));
        assert!(learned.iter().all(|r| r.action == Action::Allow));
        assert!(learned[1].note.contains("Google Chrome"));
        // Learned rules make the next pass quiet.
        let mut all = rules.to_vec();
        all.extend(learned);
        let cx = Context { rules: &all, ..cx };
        assert!(learn(&snapshot(), &cx).is_empty());
    }

    #[test]
    fn fakes_do_not_get_a_profile() {
        let fake = rules_for(
            Path::new(r"C:\Temp\chrome.exe"),
            Some("Someone Else"),
            Path::new(r"C:\Windows"),
        );
        assert_eq!(fake.len(), 1);
        assert_eq!(fake[0].summary(), "Allow chrome.exe to reach the network");
        assert!(!fake[0].note.contains("profile"));
    }

    #[test]
    fn passes_are_capped() {
        let mut snap = Snapshot::default();
        for pid in 0..(MAX_PER_PASS as u32 + 10) {
            snap.processes
                .push(process(pid + 100, &format!(r"C:\Apps\app{pid}.exe"), None));
            snap.sockets
                .push(tcp(pid + 100, "8.8.8.8:443", TcpState::Established));
        }
        let builtins = Builtins::default();
        let cx = Context {
            rules: &[],
            builtins: &builtins,
            self_exe: None,
            windows_dir: Path::new(r"C:\Windows"),
            now: 1,
            boot: None,
        };
        assert_eq!(learn(&snap, &cx).len(), MAX_PER_PASS);
    }
}
