//! Ask to connect: when a program no rule covers tries to go out, it is
//! blocked and the user is asked. This module holds the pure parts: which
//! connections need a question, the queue of questions with their time
//! limits, and the rules each answer becomes. The interface draws the
//! questions and passes the answers back.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use wiresight_core::{AddrScope, Protocol as SocketProtocol, Snapshot, TcpState};

use super::plan::{self, Cause, Inputs};
use super::rule::{Action, Attempt, Direction, Origin, ProgramSetting, Remote, Rule, same_program};
use super::rule::{SYSTEM_PROGRAM, program_name};

/// Most questions kept waiting; older parked ones go first beyond this.
pub const MAX_QUEUE: usize = 200;
/// Most questions shown as cards on screen at once.
pub const MAX_CARDS: usize = 3;
/// Shortest and longest time a question waits for an answer, in seconds.
pub const MIN_TIMEOUT: u32 = 10;
pub const MAX_TIMEOUT: u32 = 3600;

/// A program that tried to connect and is waiting for an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub program: PathBuf,
    /// Where it tried to connect first.
    pub remote: Option<IpAddr>,
    pub host: Option<String>,
    pub port: u16,
    /// IP protocol number, 0 when unknown.
    pub protocol: u8,
    /// Unix time it was first asked about.
    pub asked: u64,
    /// Unix time the question times out (the mode's default then holds).
    pub deadline: u64,
    /// Further attempts seen while waiting.
    pub attempts: u32,
    /// Put aside: no card, kept in the list on the Firewall page.
    pub parked: Option<Parked>,
}

/// Why a question is no longer on screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parked {
    /// The user chose "Decide later".
    Later,
    /// Nobody answered in time; the program stays blocked.
    TimedOut,
}

impl Question {
    pub fn name(&self) -> String {
        program_name(&self.program)
    }

    /// Where it tried to connect, in a few words: "example.com
    /// (93.184.216.34), port 443".
    pub fn place(&self) -> String {
        let address = match (&self.host, self.remote) {
            (Some(host), Some(ip)) => format!("{host} ({ip})"),
            (None, Some(ip)) => ip.to_string(),
            (Some(host), None) => host.clone(),
            (None, None) => "an unknown address".to_owned(),
        };
        let proto = match self.protocol {
            6 => " TCP",
            17 => " UDP",
            _ => "",
        };
        if self.port == 0 {
            address
        } else {
            format!("{address}, port {}{proto}", self.port)
        }
    }

    /// Seconds left to answer, 0 once timed out or parked.
    pub fn left(&self, now: u64) -> u64 {
        if self.parked.is_some() {
            0
        } else {
            self.deadline.saturating_sub(now)
        }
    }
}

/// A connection attempt that needs a question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub program: PathBuf,
    pub remote: Option<IpAddr>,
    pub host: Option<String>,
    pub port: u16,
    pub protocol: u8,
}

/// The user's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Allow,
    Block,
    LocalOnly,
    Later,
}

impl Answer {
    pub fn label(self) -> &'static str {
        match self {
            Answer::Allow => "Allow",
            Answer::Block => "Block",
            Answer::LocalOnly => "Local network only",
            Answer::Later => "Decide later",
        }
    }
}

/// Questions waiting for an answer, newest last.
#[derive(Debug, Clone, Default)]
pub struct Queue {
    questions: Vec<Question>,
}

impl Queue {
    pub fn questions(&self) -> &[Question] {
        &self.questions
    }

    pub fn is_empty(&self) -> bool {
        self.questions.is_empty()
    }

    /// Questions to show as cards: those not parked, oldest first, at most
    /// [`MAX_CARDS`].
    pub fn cards(&self) -> impl Iterator<Item = &Question> {
        self.questions
            .iter()
            .filter(|q| q.parked.is_none())
            .take(MAX_CARDS)
    }

    /// Questions waiting on screen, not parked.
    pub fn open(&self) -> usize {
        self.questions.iter().filter(|q| q.parked.is_none()).count()
    }

    /// Ask about `request` unless its program is already in the queue
    /// (then only its attempt count goes up). Returns true for a new
    /// question. `timeout` is in seconds.
    pub fn offer(&mut self, request: Request, now: u64, timeout: u32) -> bool {
        if let Some(q) = self
            .questions
            .iter_mut()
            .find(|q| same_program(&q.program, &request.program))
        {
            q.attempts = q.attempts.saturating_add(1);
            if q.host.is_none() && q.remote == request.remote {
                q.host = request.host;
            }
            return false;
        }
        let timeout = u64::from(timeout.clamp(MIN_TIMEOUT, MAX_TIMEOUT));
        self.questions.push(Question {
            program: request.program,
            remote: request.remote,
            host: request.host,
            port: request.port,
            protocol: request.protocol,
            asked: now,
            deadline: now.saturating_add(timeout),
            attempts: 1,
            parked: None,
        });
        if self.questions.len() > MAX_QUEUE {
            // Drop the oldest parked question, or else the oldest.
            let at = self
                .questions
                .iter()
                .position(|q| q.parked.is_some())
                .unwrap_or(0);
            self.questions.remove(at);
        }
        true
    }

    /// Park every question whose time is up. The program stays blocked by
    /// the mode, no rule is made, and no card shows it again until it is
    /// answered on the Firewall page. Returns the programs that timed out.
    pub fn expire(&mut self, now: u64) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for q in &mut self.questions {
            if q.parked.is_none() && now >= q.deadline {
                q.parked = Some(Parked::TimedOut);
                out.push(q.program.clone());
            }
        }
        out
    }

    /// Take the question about `program` out of the queue for an answer.
    /// "Decide later" parks it instead and returns `None`.
    pub fn answer(&mut self, program: &Path, answer: Answer) -> Option<Question> {
        let at = self
            .questions
            .iter()
            .position(|q| same_program(&q.program, program))?;
        if answer == Answer::Later {
            self.questions[at].parked = Some(Parked::Later);
            return None;
        }
        Some(self.questions.remove(at))
    }

    /// Drop questions about programs that a rule now decides (answered
    /// elsewhere, or a rule was added by hand).
    pub fn retain(&mut self, mut still_asks: impl FnMut(&Question) -> bool) {
        self.questions.retain(|q| still_asks(q));
    }

    /// Forget every question.
    pub fn clear(&mut self) {
        self.questions.clear();
    }
}

/// Whether Wiresight would hold `attempt` back to ask about it: blocked
/// only because the mode is Ask, or by a program's "ask" setting.
pub fn asks(inputs: &Inputs, attempt: &Attempt) -> bool {
    match plan::decide(inputs, attempt, false) {
        (Action::Block, Some(Cause::Ask)) => true,
        (Action::Block, Some(Cause::Rule(id))) => inputs
            .rules
            .iter()
            .any(|r| r.id == id && r.origin == Origin::ProgramSetting(ProgramSetting::DefaultAsk)),
        _ => false,
    }
}

/// Whether anything can lead to a question: the mode is Ask or a program
/// is set to ask.
pub fn may_ask(inputs: &Inputs) -> bool {
    !inputs.paused
        && (inputs.mode == plan::Mode::Ask
            || inputs.rules.iter().any(|r| {
                inputs.in_force(r) && r.origin == Origin::ProgramSetting(ProgramSetting::DefaultAsk)
            }))
}

/// Programs never asked about: the Windows service host (shared by many
/// services; the built-in exceptions cover what Windows needs), the kernel
/// and Wiresight itself.
pub fn never_asked(program: &Path, windows_dir: &Path, self_exe: Option<&Path>) -> bool {
    program.as_os_str() == SYSTEM_PROGRAM
        || same_program(program, &windows_dir.join("System32").join("svchost.exe"))
        || self_exe.is_some_and(|me| same_program(me, program))
}

/// Connections in `snapshot` that Wiresight would hold back to ask about,
/// one per program. Covers the case where Windows' own record of blocked
/// connections is not available (not running as administrator).
pub fn from_snapshot(snapshot: &Snapshot, inputs: &Inputs) -> Vec<Request> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for (i, socket) in snapshot.sockets.iter().enumerate() {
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
        let Some(exe) = snapshot
            .process(socket.pid)
            .and_then(|p| p.info.exe.as_deref())
        else {
            continue;
        };
        if never_asked(exe, inputs.windows_dir, inputs.self_exe)
            || seen.contains(&exe.to_string_lossy().to_lowercase())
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
        if !asks(inputs, &attempt) {
            continue;
        }
        seen.insert(exe.to_string_lossy().to_lowercase());
        out.push(Request {
            program: exe.to_path_buf(),
            remote: Some(remote.ip()),
            host: snapshot.socket_info(i).and_then(|s| s.host.clone()),
            port: remote.port(),
            protocol: 6,
        });
    }
    out
}

/// The rules an answer becomes. They last until removed.
pub fn rules_for(program: &Path, answer: Answer) -> Vec<Rule> {
    let rule = |action, remote: Option<Remote>, note: &str| Rule {
        action,
        program: Some(program.to_path_buf()),
        direction: if action == Action::Allow && remote.is_none() {
            Direction::Outbound
        } else {
            Direction::Both
        },
        remote,
        note: note.to_owned(),
        ..Rule::default()
    };
    match answer {
        Answer::Allow => vec![rule(Action::Allow, None, "Allowed when asked")],
        Answer::Block => vec![rule(Action::Block, None, "Blocked when asked")],
        Answer::LocalOnly => vec![
            rule(
                Action::Allow,
                Some(Remote::LocalNetwork),
                "Local network only, chosen when asked",
            ),
            rule(Action::Block, None, "Local network only, chosen when asked"),
        ],
        Answer::Later => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::plan::{Builtins, Mode};

    fn request(program: &str) -> Request {
        Request {
            program: PathBuf::from(program),
            remote: "93.184.216.34".parse().ok(),
            host: Some("example.com".into()),
            port: 443,
            protocol: 6,
        }
    }

    #[test]
    fn queue_dedupes_and_times_out() {
        let mut queue = Queue::default();
        assert!(queue.offer(request(r"C:\Apps\a.exe"), 1000, 60));
        assert!(!queue.offer(request(r"c:\apps\A.EXE"), 1001, 60));
        assert_eq!(queue.questions()[0].attempts, 2);
        assert!(queue.offer(request(r"C:\Apps\b.exe"), 1010, 5));
        // The timeout is never below the minimum.
        assert_eq!(queue.questions()[1].deadline, 1010 + u64::from(MIN_TIMEOUT));
        assert_eq!(queue.questions()[0].left(1030), 30);
        assert_eq!(queue.expire(1019), Vec::<PathBuf>::new());
        assert_eq!(queue.expire(1020), vec![PathBuf::from(r"C:\Apps\b.exe")]);
        assert_eq!(queue.questions()[1].parked, Some(Parked::TimedOut));
        assert_eq!(queue.questions()[1].left(1020), 0);
        // A timed-out program gets no new card when it tries again.
        assert!(!queue.offer(request(r"C:\Apps\b.exe"), 1030, 60));
        assert_eq!(queue.cards().count(), 1);
        assert_eq!(queue.expire(1060), vec![PathBuf::from(r"C:\Apps\a.exe")]);
        assert_eq!(queue.open(), 0);
    }

    #[test]
    fn at_most_three_cards() {
        let mut queue = Queue::default();
        for i in 0..5 {
            queue.offer(request(&format!(r"C:\Apps\{i}.exe")), 100, 60);
        }
        let cards: Vec<String> = queue.cards().map(Question::name).collect();
        assert_eq!(cards, vec!["0.exe", "1.exe", "2.exe"]);
        // Answering one brings the next one up.
        let answered = queue.answer(Path::new(r"C:\Apps\1.exe"), Answer::Allow);
        assert!(answered.is_some());
        assert_eq!(
            queue.answer(Path::new(r"C:\Apps\0.exe"), Answer::Later),
            None
        );
        let cards: Vec<String> = queue.cards().map(Question::name).collect();
        assert_eq!(cards, vec!["2.exe", "3.exe", "4.exe"]);
        assert_eq!(queue.questions().len(), 4);
        // The parked one can still be answered from the page.
        assert!(
            queue
                .answer(Path::new(r"C:\Apps\0.exe"), Answer::Block)
                .is_some()
        );
    }

    #[test]
    fn queue_is_bounded() {
        let mut queue = Queue::default();
        for i in 0..(MAX_QUEUE + 5) {
            queue.offer(request(&format!(r"C:\Apps\{i}.exe")), 100, 60);
        }
        assert_eq!(queue.questions().len(), MAX_QUEUE);
        assert_eq!(queue.questions()[0].name(), "5.exe");
    }

    fn inputs<'a>(rules: &'a [Rule], mode: Mode, builtins: &'a Builtins) -> Inputs<'a> {
        Inputs {
            mode,
            ..Inputs::new(rules, builtins, Path::new(r"C:\Windows"))
        }
    }

    #[test]
    fn asks_only_what_the_mode_or_a_setting_holds_back() {
        let builtins = Builtins::default();
        let app = PathBuf::from(r"C:\Apps\new.exe");
        let attempt = Attempt {
            program: Some(&app),
            remote: "8.8.8.8".parse().ok(),
            remote_port: 443,
            local_port: 50_000,
            protocol: 6,
            outbound: true,
        };
        assert!(asks(&inputs(&[], Mode::Ask, &builtins), &attempt));
        assert!(!asks(&inputs(&[], Mode::Lockdown, &builtins), &attempt));
        assert!(!asks(&inputs(&[], Mode::Normal, &builtins), &attempt));
        assert!(!may_ask(&inputs(&[], Mode::Normal, &builtins)));
        // An Allow rule answers the question.
        let allowed = rules_for(&app, Answer::Allow);
        let mut with_ids = allowed.clone();
        with_ids[0].id = 1;
        assert!(!asks(&inputs(&with_ids, Mode::Ask, &builtins), &attempt));
        // "Local network only" lets the LAN through and still blocks the
        // internet, without asking again.
        let mut lan = rules_for(&app, Answer::LocalOnly);
        for (i, r) in lan.iter_mut().enumerate() {
            r.id = i as u64 + 1;
        }
        let ask = inputs(&lan, Mode::Ask, &builtins);
        assert!(!asks(&ask, &attempt));
        assert_eq!(plan::decide(&ask, &attempt, false).0, Action::Block);
        let mut local = attempt.clone();
        local.remote = "192.168.1.9".parse().ok();
        assert_eq!(plan::decide(&ask, &local, false).0, Action::Allow);
        // Incoming connections are never asked about.
        let mut inbound = attempt.clone();
        inbound.outbound = false;
        assert!(!asks(&inputs(&[], Mode::Ask, &builtins), &inbound));
        // A program set to ask, in normal mode.
        let setting = [Rule {
            id: 7,
            program: Some(app.clone()),
            origin: Origin::ProgramSetting(ProgramSetting::DefaultAsk),
            ..Rule::default()
        }];
        let normal = inputs(&setting, Mode::Normal, &builtins);
        assert!(may_ask(&normal));
        assert!(asks(&normal, &attempt));
        assert!(rules_for(&app, Answer::Later).is_empty());
    }

    #[test]
    fn windows_essentials_are_not_asked_about() {
        let builtins = Builtins::default();
        let svchost = PathBuf::from(r"C:\Windows\System32\svchost.exe");
        let dns = Attempt {
            program: Some(&svchost),
            remote: "192.168.1.1".parse().ok(),
            remote_port: 53,
            local_port: 50_000,
            protocol: 17,
            outbound: true,
        };
        assert!(!asks(&inputs(&[], Mode::Ask, &builtins), &dns));
        assert!(never_asked(&svchost, Path::new(r"C:\Windows"), None));
        assert!(never_asked(
            Path::new(SYSTEM_PROGRAM),
            Path::new(r"C:\Windows"),
            None
        ));
        let q = Question {
            program: PathBuf::from(r"C:\A\x.exe"),
            remote: "1.2.3.4".parse().ok(),
            host: None,
            port: 0,
            protocol: 0,
            asked: 0,
            deadline: 0,
            attempts: 1,
            parked: None,
        };
        assert_eq!(q.place(), "1.2.3.4");
    }
}
