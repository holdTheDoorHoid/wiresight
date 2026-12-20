//! Heuristics that flag processes worth a second look.
//!
//! Every rule is a hint, not a verdict. The rules are deliberately simple and
//! explainable: each finding says what was observed and why it matters, so the
//! person reading it can judge for themselves.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::model::{AddrScope, ImageFacts, ProcessInfo, Protocol, SignatureStatus, Socket};
use crate::vt::VtLookup;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    /// Worth knowing, nothing to do.
    Notice,
    /// Unusual; worth checking.
    Warning,
    /// Strong sign that something is wrong.
    Alert,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Notice => "Notice",
            Severity::Warning => "Warning",
            Severity::Alert => "Alert",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleId {
    InvalidSignature,
    SystemNameOutsideWindows,
    VirusTotalDetections,
    UnsignedWithNetwork,
    RunsFromRiskyFolder,
    ScriptHostOnInternet,
    ListensOnAllInterfaces,
    InboundRemoteDesktop,
    ImageMissing,
    /// Host names that look machine-generated; see [`crate::domains`].
    RandomLookingNames,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule: RuleId,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

/// Machine-specific locations the rules need. Supplied by the collector so
/// this crate stays free of I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Environment {
    /// Usually `C:\Windows`.
    pub system_root: PathBuf,
    /// Folders any program can write to without elevation and where software
    /// is not normally installed: temp and download folders.
    pub risky_dirs: Vec<PathBuf>,
    /// Engines that must flag a file (malicious or suspicious) before a
    /// warning is raised.
    pub vt_warn_at: u32,
    /// Engines that must call a file malicious before an alert is raised.
    pub vt_alert_at: u32,
}

impl Default for Environment {
    fn default() -> Self {
        Environment {
            system_root: PathBuf::new(),
            risky_dirs: Vec::new(),
            vt_warn_at: 1,
            vt_alert_at: VT_ALERT_THRESHOLD,
        }
    }
}

/// Names of programs that ship with Windows and that malware commonly
/// imitates by using the same file name from another folder.
const SYSTEM_NAMES: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "services.exe",
    "winlogon.exe",
    "wininit.exe",
    "smss.exe",
    "explorer.exe",
    "spoolsv.exe",
    "taskhostw.exe",
    "dwm.exe",
    "conhost.exe",
    "dllhost.exe",
    "rundll32.exe",
    "runtimebroker.exe",
    "sihost.exe",
    "fontdrvhost.exe",
    "ctfmon.exe",
    "searchindexer.exe",
    "wmiprvse.exe",
];

/// Built-in tools that can download or run code and that have little reason
/// to talk to the internet on a typical desktop.
const RARELY_ONLINE_TOOLS: &[&str] = &[
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "installutil.exe",
    "regasm.exe",
    "regsvcs.exe",
    "msbuild.exe",
];

/// Shells and installers that go online legitimately but are also a common
/// vehicle for downloads started by something else.
const SOMETIMES_ONLINE_TOOLS: &[&str] = &["powershell.exe", "pwsh.exe", "cmd.exe", "msiexec.exe"];

/// Port of the Remote Desktop service.
const RDP_PORT: u16 = 3389;

/// How many engines must flag a file before it is treated as an alert rather
/// than a warning; one or two detections are frequently false positives.
const VT_ALERT_THRESHOLD: u32 = 3;

fn normalise(path: &Path) -> String {
    let mut s = path.to_string_lossy().replace('/', "\\").to_lowercase();
    // Strip the extended-length prefix so `\\?\C:\x` compares equal to `C:\x`.
    if let Some(rest) = s.strip_prefix("\\\\?\\") {
        s = rest.to_owned();
    }
    while s.ends_with('\\') {
        s.pop();
    }
    s
}

/// Case-insensitive "is `path` inside `dir`", respecting component boundaries
/// so `C:\WindowsApps` is not inside `C:\Windows`.
fn is_under(path: &Path, dir: &Path) -> bool {
    let dir = normalise(dir);
    if dir.is_empty() {
        return false;
    }
    let path = normalise(path);
    path.len() > dir.len() && path.starts_with(&dir) && path.as_bytes()[dir.len()] == b'\\'
}

fn name_in(name: &str, list: &[&str]) -> bool {
    list.iter().any(|n| name.eq_ignore_ascii_case(n))
}

/// Evaluate every rule against one process.
pub fn evaluate(
    process: &ProcessInfo,
    image: &ImageFacts,
    sockets: &[&Socket],
    virustotal: Option<&VtLookup>,
    env: &Environment,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let on_network = sockets.iter().any(|s| s.leaves_machine());
    let talks_to_internet = sockets
        .iter()
        .any(|s| s.remote_scope() == Some(AddrScope::Public));
    let in_windows = process
        .exe
        .as_deref()
        .is_some_and(|exe| is_under(exe, &env.system_root));

    if let SignatureStatus::Invalid { reason } = &image.signature {
        out.push(Finding {
            rule: RuleId::InvalidSignature,
            severity: Severity::Alert,
            title: "Signature does not verify".into(),
            detail: format!(
                "The file carries a digital signature that fails verification ({reason}). \
                 The file may have been modified after it was signed."
            ),
        });
    }

    if let Some(exe) = &process.exe
        && name_in(&process.name, SYSTEM_NAMES)
        && !in_windows
    {
        out.push(Finding {
            rule: RuleId::SystemNameOutsideWindows,
            severity: Severity::Alert,
            title: "Windows system name, wrong folder".into(),
            detail: format!(
                "{} is the name of a Windows component, but this copy runs from {}. \
                 Malware often borrows system names to blend in.",
                process.name,
                exe.display()
            ),
        });
    }

    if let Some(VtLookup::Found(verdict)) = virustotal {
        let flagged = verdict.malicious + verdict.suspicious;
        let alert = verdict.malicious >= env.vt_alert_at.max(1);
        if alert || flagged >= env.vt_warn_at.max(1) {
            out.push(Finding {
                rule: RuleId::VirusTotalDetections,
                severity: if alert {
                    Severity::Alert
                } else {
                    Severity::Warning
                },
                title: format!("Flagged by {flagged} VirusTotal engines"),
                detail: format!(
                    "{} of {} antivirus engines on VirusTotal report this file as malicious \
                     and {} as suspicious. One or two detections are often false positives.",
                    verdict.malicious,
                    verdict.engines(),
                    verdict.suspicious
                ),
            });
        }
    }

    if image.signature == SignatureStatus::Unsigned && on_network {
        out.push(Finding {
            rule: RuleId::UnsignedWithNetwork,
            severity: Severity::Warning,
            title: "Unsigned program using the network".into(),
            detail: "This executable has no digital signature, so its publisher cannot be \
                     confirmed, and it has network connections beyond this machine."
                .into(),
        });
    }

    if let Some(exe) = &process.exe
        && let Some(dir) = env.risky_dirs.iter().find(|d| is_under(exe, d))
    {
        out.push(Finding {
            rule: RuleId::RunsFromRiskyFolder,
            severity: if on_network {
                Severity::Warning
            } else {
                Severity::Notice
            },
            title: "Runs from a temporary or download folder".into(),
            detail: format!(
                "The program runs from {}, where installed software does not normally live.{}",
                dir.display(),
                if on_network {
                    " It also has network connections beyond this machine."
                } else {
                    ""
                }
            ),
        });
    }

    if talks_to_internet {
        let rarely = name_in(&process.name, RARELY_ONLINE_TOOLS);
        if rarely || name_in(&process.name, SOMETIMES_ONLINE_TOOLS) {
            out.push(Finding {
                rule: RuleId::ScriptHostOnInternet,
                severity: if rarely {
                    Severity::Warning
                } else {
                    Severity::Notice
                },
                title: "Built-in tool connected to the internet".into(),
                detail: format!(
                    "{} can download and run code, and it currently has a connection to a \
                     public address. This is normal for some scripts and installers, and is \
                     also a common way for other programs to fetch things unnoticed.",
                    process.name
                ),
            });
        }
    }

    // Without a path there is no telling whether this is a Windows component.
    if process.exe.is_some() && !in_windows {
        let mut ports: Vec<u16> = sockets
            .iter()
            .filter(|s| {
                s.protocol == Protocol::Tcp
                    && s.is_listener()
                    && s.local_scope() == AddrScope::Unspecified
            })
            .map(|s| s.local.port())
            .collect();
        ports.sort_unstable();
        ports.dedup();
        if !ports.is_empty() {
            let list = ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            out.push(Finding {
                rule: RuleId::ListensOnAllInterfaces,
                severity: Severity::Notice,
                title: "Accepts connections from other devices".into(),
                detail: format!(
                    "Listening on every network interface (TCP port {list}). Other devices on \
                     the network can reach it unless a firewall blocks them."
                ),
            });
        }
    }

    if let Some(peer) = sockets.iter().find_map(|s| {
        (s.protocol == Protocol::Tcp
            && s.local.port() == RDP_PORT
            && !s.is_listener()
            && s.leaves_machine())
        .then_some(s.remote)
        .flatten()
    }) {
        out.push(Finding {
            rule: RuleId::InboundRemoteDesktop,
            severity: Severity::Notice,
            title: "Remote Desktop session".into(),
            detail: format!(
                "{} is connected to this computer over Remote Desktop.",
                peer.ip()
            ),
        });
    }

    if image.missing {
        out.push(Finding {
            rule: RuleId::ImageMissing,
            severity: Severity::Warning,
            title: "Program file no longer on disk".into(),
            detail: "The process is running but its executable has been deleted or moved. \
                     Updaters do this legitimately; so does malware covering its tracks."
                .into(),
        });
    }

    out.sort_by_key(|f| std::cmp::Reverse(f.severity));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TcpState;
    use crate::vt::VtVerdict;

    fn env() -> Environment {
        Environment {
            system_root: PathBuf::from(r"C:\Windows"),
            risky_dirs: vec![
                PathBuf::from(r"C:\Users\me\AppData\Local\Temp"),
                PathBuf::from(r"C:\Users\me\Downloads"),
            ],
            ..Environment::default()
        }
    }

    fn process(name: &str, exe: &str) -> ProcessInfo {
        ProcessInfo {
            pid: 100,
            parent_pid: Some(4),
            name: name.into(),
            exe: Some(PathBuf::from(exe)),
            user: None,
            start_time: 0,
            cpu_percent: 0.0,
            memory_bytes: 0,
            private_bytes: 0,
            threads: 1,
            handles: 0,
            session_id: 1,
            io_read_per_sec: 0.0,
            io_write_per_sec: 0.0,
            services: Vec::new(),
        }
    }

    fn signed(subject: &str) -> ImageFacts {
        ImageFacts {
            signature: SignatureStatus::Signed {
                subject: subject.into(),
                via_catalog: false,
            },
            ..ImageFacts::default()
        }
    }

    fn unsigned() -> ImageFacts {
        ImageFacts {
            signature: SignatureStatus::Unsigned,
            ..ImageFacts::default()
        }
    }

    fn outbound(remote: &str) -> Socket {
        Socket {
            protocol: Protocol::Tcp,
            local: "192.168.1.5:50000".parse().expect("addr"),
            remote: Some(remote.parse().expect("addr")),
            state: Some(TcpState::Established),
            pid: 100,
        }
    }

    fn listener(local: &str) -> Socket {
        Socket {
            protocol: Protocol::Tcp,
            local: local.parse().expect("addr"),
            remote: None,
            state: Some(TcpState::Listen),
            pid: 100,
        }
    }

    fn rules(findings: &[Finding]) -> Vec<RuleId> {
        findings.iter().map(|f| f.rule).collect()
    }

    #[test]
    fn signed_program_in_program_files_is_clean() {
        let p = process("app.exe", r"C:\Program Files\App\app.exe");
        let s = outbound("93.184.216.34:443");
        assert!(evaluate(&p, &signed("Example Ltd"), &[&s], None, &env()).is_empty());
    }

    #[test]
    fn unsigned_only_matters_with_network() {
        let p = process("tool.exe", r"C:\Tools\tool.exe");
        assert!(evaluate(&p, &unsigned(), &[], None, &env()).is_empty());

        let loopback = outbound("127.0.0.1:8080");
        assert!(evaluate(&p, &unsigned(), &[&loopback], None, &env()).is_empty());

        let s = outbound("93.184.216.34:443");
        let f = evaluate(&p, &unsigned(), &[&s], None, &env());
        assert_eq!(rules(&f), vec![RuleId::UnsignedWithNetwork]);
        assert_eq!(f[0].severity, Severity::Warning);
    }

    #[test]
    fn system_name_outside_windows_is_an_alert() {
        let p = process("svchost.exe", r"C:\Users\me\AppData\Roaming\svchost.exe");
        let f = evaluate(&p, &signed("Whoever"), &[], None, &env());
        assert_eq!(rules(&f), vec![RuleId::SystemNameOutsideWindows]);
        assert_eq!(f[0].severity, Severity::Alert);

        let real = process("svchost.exe", r"C:\WINDOWS\System32\svchost.exe");
        assert!(evaluate(&real, &signed("Microsoft Windows"), &[], None, &env()).is_empty());
    }

    #[test]
    fn folder_match_respects_component_boundaries() {
        // C:\WindowsApps is not inside C:\Windows.
        let p = process("explorer.exe", r"C:\WindowsApps\explorer.exe");
        let f = evaluate(&p, &signed("X"), &[], None, &env());
        assert_eq!(rules(&f), vec![RuleId::SystemNameOutsideWindows]);
    }

    #[test]
    fn risky_folder_escalates_with_network() {
        let p = process("setup.exe", r"c:\users\ME\downloads\setup.exe");
        let quiet = evaluate(&p, &signed("X"), &[], None, &env());
        assert_eq!(rules(&quiet), vec![RuleId::RunsFromRiskyFolder]);
        assert_eq!(quiet[0].severity, Severity::Notice);

        let s = outbound("93.184.216.34:443");
        let loud = evaluate(&p, &signed("X"), &[&s], None, &env());
        assert_eq!(loud[0].severity, Severity::Warning);
    }

    #[test]
    fn script_hosts_on_the_internet() {
        let s = outbound("93.184.216.34:443");
        let lan = outbound("192.168.1.9:445");

        let mshta = process("mshta.exe", r"C:\Windows\System32\mshta.exe");
        let f = evaluate(&mshta, &signed("Microsoft Windows"), &[&s], None, &env());
        assert_eq!(rules(&f), vec![RuleId::ScriptHostOnInternet]);
        assert_eq!(f[0].severity, Severity::Warning);

        let ps = process("PowerShell.exe", r"C:\Windows\System32\powershell.exe");
        let f = evaluate(&ps, &signed("Microsoft Windows"), &[&s], None, &env());
        assert_eq!(f[0].severity, Severity::Notice);

        // LAN-only traffic does not trigger it.
        assert!(evaluate(&ps, &signed("Microsoft Windows"), &[&lan], None, &env()).is_empty());
    }

    #[test]
    fn wildcard_listener_flagged_outside_windows_only() {
        let l = listener("0.0.0.0:8080");
        let l6 = listener("[::]:8080");
        let local = listener("127.0.0.1:9000");

        let app = process("server.exe", r"C:\Program Files\Srv\server.exe");
        let f = evaluate(&app, &signed("X"), &[&l, &l6, &local], None, &env());
        assert_eq!(rules(&f), vec![RuleId::ListensOnAllInterfaces]);
        assert!(f[0].detail.contains("port 8080)"), "{}", f[0].detail);

        let sys = process("svchost.exe", r"C:\Windows\System32\svchost.exe");
        assert!(evaluate(&sys, &signed("Microsoft Windows"), &[&l], None, &env()).is_empty());

        assert!(evaluate(&app, &signed("X"), &[&local], None, &env()).is_empty());

        // The kernel's own listeners have no executable path.
        let mut kernel = process("System", "");
        kernel.exe = None;
        assert!(evaluate(&kernel, &ImageFacts::default(), &[&l], None, &env()).is_empty());
    }

    #[test]
    fn remote_desktop_session_is_noticed() {
        let rdp = Socket {
            protocol: Protocol::Tcp,
            local: "192.168.1.5:3389".parse().expect("addr"),
            remote: Some("192.168.1.77:51000".parse().expect("addr")),
            state: Some(TcpState::Established),
            pid: 100,
        };
        let p = process("svchost.exe", r"C:\Windows\System32\svchost.exe");
        let f = evaluate(&p, &signed("Microsoft Windows"), &[&rdp], None, &env());
        assert_eq!(rules(&f), vec![RuleId::InboundRemoteDesktop]);
        assert!(f[0].detail.contains("192.168.1.77"));
    }

    #[test]
    fn virustotal_thresholds() {
        let p = process("app.exe", r"C:\Program Files\App\app.exe");
        let verdict = |malicious, suspicious| {
            VtLookup::Found(VtVerdict {
                malicious,
                suspicious,
                harmless: 0,
                undetected: 60,
                ..VtVerdict::default()
            })
        };
        let none = verdict(0, 0);
        assert!(evaluate(&p, &signed("X"), &[], Some(&none), &env()).is_empty());

        let few = verdict(1, 0);
        let f = evaluate(&p, &signed("X"), &[], Some(&few), &env());
        assert_eq!(f[0].severity, Severity::Warning);

        let many = verdict(12, 2);
        let f = evaluate(&p, &signed("X"), &[], Some(&many), &env());
        assert_eq!(f[0].severity, Severity::Alert);
        assert!(f[0].title.contains("14"));

        assert!(evaluate(&p, &signed("X"), &[], Some(&VtLookup::NotFound), &env()).is_empty());

        // Thresholds come from the user's settings.
        let strict = Environment {
            vt_warn_at: 3,
            vt_alert_at: 10,
            ..env()
        };
        assert!(evaluate(&p, &signed("X"), &[], Some(&verdict(2, 0)), &strict).is_empty());
        let f = evaluate(&p, &signed("X"), &[], Some(&verdict(4, 0)), &strict);
        assert_eq!(f[0].severity, Severity::Warning);
        let f = evaluate(&p, &signed("X"), &[], Some(&verdict(10, 0)), &strict);
        assert_eq!(f[0].severity, Severity::Alert);
    }

    #[test]
    fn findings_are_sorted_worst_first() {
        let p = process("svchost.exe", r"C:\Users\me\Downloads\svchost.exe");
        let s = outbound("93.184.216.34:443");
        let f = evaluate(&p, &unsigned(), &[&s], None, &env());
        assert_eq!(f[0].severity, Severity::Alert);
        assert!(f.windows(2).all(|w| w[0].severity >= w[1].severity));
        assert_eq!(f.len(), 3);
    }
}
