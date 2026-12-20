//! Firewall: block and allow programs and connections, with rules that are
//! simple to read and as detailed as needed.
//!
//! Learning mode and application profiles live in `firewall/learning.rs`,
//! threat lists in `firewall/threats.rs`, CrowdSec (engine link,
//! auto-block decisions, reputation, blocklists) in `firewall/crowdsec.rs`.

pub(crate) mod access;
mod ask;
mod bulk;
mod cleanup;
mod crowdsec;
mod learning;
mod networks;
mod program;
mod threats;
mod transfer;

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, RichText, Sense, Stroke, Ui,
};
use egui_extras::{Column, TableBuilder};
use wiresight_collect::firewall::feeds::{BlockSet, FeedStatus, ThreatIndex};
use wiresight_collect::firewall::rule::{
    PRECEDENCE_TEXT, is_system_program, parse_ports, ports_text, precedence, program_name,
    same_program,
};
use wiresight_collect::firewall::{
    Action, Attempt, Blocked, Builtin, Cause, Config, Direction, EngineState, Event, FeedService,
    Firewall, Lifetime, Mode, Origin, ProgramSetting, Protocol, Remote, Rule, RuleFile,
    SYSTEM_PROGRAM, StartMode, Status,
};
use wiresight_core::{AddrScope, ProcessEntry, Protocol as SocketProtocol, Snapshot, Socket};

use crate::app::{App, View};
use crate::columns::TableColumn;
use crate::format;
use crate::theme;
use crate::views::processes::RowAction;
use crate::views::table::{ROW_HEIGHT, directed, text_cmp};
use crate::widgets::{self, card};
use wiresight_collect::alerting::{External, ExternalKind};

fn block() -> Color32 {
    theme::alert()
}
fn allow() -> Color32 {
    theme::ok()
}

/// Lengths offered for a new rule, and in the right-click menus.
const LENGTHS: [(Length, &str); 7] = [
    (Length::Always, "Always"),
    (Length::Minutes(15), "15 minutes"),
    (Length::Minutes(60), "1 hour"),
    (Length::Minutes(8 * 60), "8 hours"),
    (Length::Minutes(24 * 60), "24 hours"),
    (Length::UntilReboot, "Until Windows restarts"),
    (Length::WhileOpen, "Until Wiresight closes"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Length {
    Always,
    Minutes(u64),
    UntilReboot,
    WhileOpen,
    /// Editing: keep the rule's current lifetime.
    Unchanged,
}

impl Length {
    fn lifetime(self, now: u64, boot: Option<u64>, old: Lifetime) -> Lifetime {
        match self {
            Length::Always => Lifetime::Always,
            Length::Minutes(m) => Lifetime::Until(now + m * 60),
            Length::UntilReboot => Lifetime::UntilReboot {
                boot: boot.unwrap_or(0),
            },
            Length::WhileOpen => Lifetime::WhileOpen,
            Length::Unchanged => old,
        }
    }
}

/// How long a rule lasts, in a few words.
fn lasts(lifetime: Lifetime, now: u64) -> String {
    match lifetime {
        Lifetime::Always => "Always".to_owned(),
        Lifetime::Until(end) if end <= now => "Ending".to_owned(),
        Lifetime::Until(end) => format!("Ends in {}", countdown(end - now)),
        Lifetime::UntilReboot { .. } => "Until restart".to_owned(),
        Lifetime::WhileOpen => "While Wiresight is open".to_owned(),
    }
}

fn countdown(seconds: u64) -> String {
    match seconds {
        0..=59 => format!("{seconds} s"),
        60..=3599 => format!("{} min {:02} s", seconds / 60, seconds % 60),
        _ => format::age(seconds),
    }
}

/// What a new rule is about; picks the fields the form shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    Program,
    ProgramAndAddress,
    Address,
    Port,
}

impl What {
    const ALL: [What; 4] = [
        What::Program,
        What::ProgramAndAddress,
        What::Address,
        What::Port,
    ];

    fn label(self) -> &'static str {
        match self {
            What::Program => "A program",
            What::ProgramAndAddress => "A program and an address",
            What::Address => "An address or network",
            What::Port => "A port",
        }
    }

    fn has_program(self) -> bool {
        matches!(self, What::Program | What::ProgramAndAddress)
    }

    fn has_address(self) -> bool {
        matches!(self, What::ProgramAndAddress | What::Address)
    }
}

/// The add/edit form. Text fields are parsed when saving.
#[derive(Debug, Clone)]
struct Form {
    id: u64,
    created: u64,
    action: Action,
    what: What,
    program: String,
    address: String,
    port: String,
    remote_ports: String,
    local_ports: String,
    protocol: Protocol,
    direction: Direction,
    length: Length,
    old_lifetime: Lifetime,
    enabled: bool,
    note: String,
    origin: Origin,
    /// Firewall profiles; empty means every profile.
    profiles: Vec<u32>,
    error: Option<String>,
}

impl Form {
    fn new() -> Form {
        Form {
            what: What::Program,
            ..Form::from_rule(&Rule::default(), false)
        }
    }

    fn from_rule(rule: &Rule, editing: bool) -> Form {
        let what = match (&rule.program, &rule.remote) {
            (Some(_), Some(_)) => What::ProgramAndAddress,
            (Some(_), None) => What::Program,
            (None, Some(_)) => What::Address,
            (None, None) => What::Port,
        };
        let port = if what == What::Port {
            if rule.direction == Direction::Inbound {
                ports_text(&rule.local_ports)
            } else {
                ports_text(&rule.remote_ports)
            }
        } else {
            String::new()
        };
        Form {
            id: rule.id,
            created: rule.created,
            action: rule.action,
            what,
            program: rule
                .program
                .as_ref()
                .map_or(String::new(), |p| p.display().to_string()),
            address: rule.remote.as_ref().map_or(String::new(), |r| r.text()),
            port,
            remote_ports: ports_text(&rule.remote_ports),
            local_ports: ports_text(&rule.local_ports),
            protocol: rule.protocol,
            direction: rule.direction,
            length: if editing {
                Length::Unchanged
            } else {
                match rule.lifetime {
                    Lifetime::Always => Length::Always,
                    Lifetime::Until(_) => Length::Minutes(60),
                    Lifetime::UntilReboot { .. } => Length::UntilReboot,
                    Lifetime::WhileOpen => Length::WhileOpen,
                }
            },
            old_lifetime: rule.lifetime,
            enabled: rule.enabled,
            note: rule.note.clone(),
            origin: rule.origin.clone(),
            profiles: rule.profiles.ids(),
            error: None,
        }
    }

    fn build(&self, now: u64, boot: Option<u64>) -> Result<Rule, String> {
        let program = if self.what.has_program() {
            let text = self.program.trim().trim_matches('"').trim();
            if text.is_empty() {
                return Err("Choose a program".into());
            }
            Some(if text.eq_ignore_ascii_case(SYSTEM_PROGRAM) {
                PathBuf::from(SYSTEM_PROGRAM)
            } else {
                PathBuf::from(text)
            })
        } else {
            None
        };
        let remote = if self.what.has_address() {
            Some(Remote::parse(&self.address)?)
        } else {
            None
        };
        let (remote_ports, local_ports) = if self.what == What::Port {
            let ports = parse_ports(&self.port)?;
            if ports.is_empty() {
                return Err("Enter a port, such as 445 or 8000-8100".into());
            }
            if self.direction == Direction::Inbound {
                (parse_ports(&self.remote_ports)?, ports)
            } else {
                (ports, parse_ports(&self.local_ports)?)
            }
        } else {
            (
                parse_ports(&self.remote_ports)?,
                parse_ports(&self.local_ports)?,
            )
        };
        let rule = Rule {
            id: self.id,
            action: self.action,
            program,
            remote,
            remote_ports,
            local_ports,
            protocol: self.protocol,
            direction: self.direction,
            enabled: self.enabled,
            lifetime: self.length.lifetime(now, boot, self.old_lifetime),
            note: self.note.trim().to_owned(),
            created: self.created,
            origin: self.origin.clone(),
            profiles: self.profiles.iter().copied().collect(),
        };
        rule.validate()?;
        Ok(rule)
    }
}

/// A question waiting for the user.
#[derive(Debug, Clone)]
enum Confirm {
    /// Blocking a program that ships with Windows.
    BlockSystem(Rule),
    Delete(u64, String),
    DeleteMany(Vec<u64>),
    ImportReplace,
    Emergency,
    Lockdown,
    Ask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Rules,
    /// Blocked connections, temporary rules and learned rules.
    Blocked,
    /// Threat lists and auto-block decisions.
    ThreatLists,
    Ranking,
}

/// The small switch inside the Blocked tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockedPart {
    Now,
    Temporary,
    Learned,
}

/// The small switch inside the Threat lists tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThreatPart {
    Lists,
    Decisions,
}

/// "Which rule decides?" tool.
#[derive(Debug, Clone)]
struct Tester {
    program: String,
    address: String,
    port: String,
    protocol: Protocol,
    outbound: bool,
}

impl Default for Tester {
    fn default() -> Self {
        Tester {
            program: String::new(),
            address: String::new(),
            port: "443".into(),
            protocol: Protocol::Tcp,
            outbound: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleCol {
    On,
    Action,
    Rule,
    Program,
    Lasts,
    Rank,
    Added,
}

impl TableColumn for RuleCol {
    const ALL: &'static [RuleCol] = &[
        RuleCol::On,
        RuleCol::Action,
        RuleCol::Rule,
        RuleCol::Program,
        RuleCol::Lasts,
        RuleCol::Rank,
        RuleCol::Added,
    ];

    fn label(self) -> &'static str {
        match self {
            RuleCol::On => "On",
            RuleCol::Action => "Action",
            RuleCol::Rule => "Rule",
            RuleCol::Program => "Program",
            RuleCol::Lasts => "Lasts",
            RuleCol::Rank => "Order",
            RuleCol::Added => "Added",
        }
    }

    fn describe(self) -> &'static str {
        match self {
            RuleCol::On => "Rules that are off are kept but do nothing.",
            RuleCol::Action => "Block or allow.",
            RuleCol::Rule => "What the rule does, in words.",
            RuleCol::Program => "The program it applies to; empty means every program.",
            RuleCol::Lasts => "How long the rule stays in force.",
            RuleCol::Rank => {
                "The order rules are looked at: the first one that matches decides. See \"How rules are ranked\"."
            }
            RuleCol::Added => "When the rule was made.",
        }
    }

    fn width(self) -> f32 {
        match self {
            RuleCol::On => 44.0,
            RuleCol::Action => 76.0,
            RuleCol::Rule => 420.0,
            RuleCol::Program => 150.0,
            RuleCol::Lasts => 150.0,
            RuleCol::Rank => 64.0,
            RuleCol::Added => 90.0,
        }
    }

    fn numeric(self) -> bool {
        matches!(self, RuleCol::Rank | RuleCol::Added)
    }
}

/// State of this feature kept by the app: background services, results
/// and anything the page needs between frames.
#[derive(Debug)]
pub(crate) struct Page {
    firewall: Option<Firewall>,
    start_error: Option<String>,
    sent_config: Option<Config>,
    tab: Tab,
    blocked_part: BlockedPart,
    threat_part: ThreatPart,
    search: String,
    sort: (RuleCol, bool),
    form: Option<Form>,
    confirm: Option<Confirm>,
    tester: Tester,
    // What the background thread last reported, refreshed when it changes
    // and at least once a second.
    revision: u64,
    loaded: Option<Instant>,
    pub(crate) file: RuleFile,
    status: Status,
    blocked: Vec<Blocked>,
    last_hour: u64,
    /// Threat lists: the download thread and what it last reported.
    feeds: Option<FeedService>,
    feeds_revision: u64,
    feed_status: BTreeMap<&'static str, FeedStatus>,
    threat_index: Arc<ThreatIndex>,
    /// The block set last handed to the firewall.
    sent_blocks: Option<Arc<BlockSet>>,
    /// Text being typed as a new threat-list exception.
    exception_text: String,
    /// When each address last raised a threat-list alert.
    threat_alerted: HashMap<IpAddr, u64>,
    /// `taken_at` of the snapshot last looked at for learning and alerts.
    seen_snapshot: u64,
    /// Learning ended at this time; its rules are offered for review.
    review_since: Option<u64>,
    /// Ask to connect: questions waiting for an answer.
    ask: wiresight_collect::firewall::ask::Queue,
    /// `taken_at` of the snapshot last looked at for questions.
    ask_seen_snapshot: u64,
    /// Rules revision questions were last checked against.
    ask_revision: u64,
    /// Publishers of programs asked about, by lower-case path, kept for
    /// programs that have since closed.
    ask_publishers: HashMap<String, wiresight_core::SignatureStatus>,
    /// Name typed for a new network profile.
    new_profile: String,
    /// The per-program settings panel, while open.
    program_panel: Option<program::Panel>,
    /// Rules ticked for a bulk action.
    selected_rules: std::collections::BTreeSet<u64>,
    /// Lines of the blocked list ticked for a bulk action.
    selected_blocked: Vec<Blocked>,
    /// How long rules made or changed by a bulk action last.
    bulk_length: Length,
    /// Export and import.
    transfer: transfer::State,
    /// CrowdSec: engine link, auto-block and reputation lookups.
    pub(crate) crowdsec: crowdsec::State,
}

impl Page {
    /// Groups of blocked attempts whose latest attempt falls in a time
    /// span, or `None` when Windows has logged no blocks at all (so
    /// nothing can be said either way).
    pub(crate) fn blocked_between(&self, from: u64, to: u64) -> Option<u64> {
        if self.blocked.is_empty() {
            return None;
        }
        let n = self
            .blocked
            .iter()
            .filter(|b| b.last >= from && b.last <= to)
            .count();
        Some(n as u64)
    }

    pub(crate) fn new(ctx: &egui::Context, prefs: &crate::prefs::Prefs) -> Self {
        let repaint = ctx.clone();
        let (firewall, start_error) =
            match Firewall::start(prefs.firewall.clone(), move || repaint.request_repaint()) {
                Ok(fw) => (Some(fw), None),
                Err(e) => (None, Some(e.to_string())),
            };
        let repaint = ctx.clone();
        let feeds = FeedService::start(prefs.firewall.threat_lists.clone(), move || {
            repaint.request_repaint()
        })
        .ok();
        let mut page = Page {
            firewall,
            start_error,
            sent_config: Some(prefs.firewall.clone()),
            tab: Tab::Rules,
            blocked_part: BlockedPart::Now,
            threat_part: ThreatPart::Lists,
            search: String::new(),
            sort: (RuleCol::Rank, false),
            form: None,
            confirm: None,
            tester: Tester::default(),
            revision: 0,
            loaded: None,
            file: RuleFile::default(),
            status: Status::default(),
            blocked: Vec::new(),
            last_hour: 0,
            feeds,
            feeds_revision: 0,
            feed_status: BTreeMap::new(),
            threat_index: Arc::new(ThreatIndex::default()),
            sent_blocks: None,
            exception_text: String::new(),
            threat_alerted: HashMap::new(),
            seen_snapshot: 0,
            review_since: None,
            ask: Default::default(),
            ask_seen_snapshot: 0,
            ask_revision: 0,
            ask_publishers: HashMap::new(),
            new_profile: String::new(),
            program_panel: None,
            selected_rules: Default::default(),
            selected_blocked: Vec::new(),
            bulk_length: Length::Always,
            transfer: Default::default(),
            crowdsec: crowdsec::State::new(ctx, &prefs.firewall.crowdsec),
        };
        page.refresh();
        page
    }

    /// The screenshot tour: show the tab a step is named after.
    pub(crate) fn tour_step(&mut self, name: &str) {
        self.tab = match name {
            "firewall-threats" => {
                self.threat_part = ThreatPart::Lists;
                Tab::ThreatLists
            }
            "firewall-decisions" => {
                self.threat_part = ThreatPart::Decisions;
                Tab::ThreatLists
            }
            _ => Tab::Rules,
        };
    }

    /// Lookups over the threat lists that are on, for other pages.
    pub(crate) fn threat_index(&self) -> Arc<ThreatIndex> {
        self.threat_index.clone()
    }

    /// Pick up new threat-list state; hand a changed block set to the
    /// firewall.
    fn refresh_feeds(&mut self) {
        let Some(feeds) = &self.feeds else { return };
        let revision = feeds.revision();
        if revision == self.feeds_revision {
            return;
        }
        self.feeds_revision = revision;
        self.feed_status = feeds.status();
        self.threat_index = feeds.index();
        let blocks = feeds.blocks();
        let same = match (&blocks, &self.sent_blocks) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        if !same {
            if let Some(fw) = &self.firewall {
                fw.set_threats(blocks.as_ref().map(|b| Arc::new(b.ranges.clone())));
            }
            self.sent_blocks = blocks;
        }
    }

    fn refresh(&mut self) {
        let Some(fw) = &self.firewall else { return };
        let revision = fw.revision();
        if revision == self.revision
            && self
                .loaded
                .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
        {
            return;
        }
        self.revision = revision;
        self.loaded = Some(Instant::now());
        self.file = fw.rules();
        self.status = fw.status();
        self.blocked = fw.blocked();
        self.last_hour = fw.blocked_last_hour();
    }

    fn boot(&self) -> Option<u64> {
        self.firewall.as_ref().and_then(Firewall::boot_time)
    }
}

/// Something to block or allow, chosen from a right-click menu elsewhere.
#[derive(Debug, Clone)]
pub(crate) enum Request {
    /// Add this rule (after asking, for programs that ship with Windows).
    Add(Rule),
    /// Add these rules together, such as a profile's.
    AddMany(Vec<Rule>),
    /// Open the form with this rule filled in.
    Customize(Rule),
    /// Open the settings panel for this program.
    ProgramSettings(PathBuf),
}

/// "Allow on the local network, block the internet" for one program: a
/// narrow Allow that wins over a broad Block.
pub(crate) fn lan_only_rules(program: &Path) -> Vec<Rule> {
    vec![
        Rule {
            action: Action::Allow,
            program: Some(program.to_path_buf()),
            remote: Some(Remote::LocalNetwork),
            direction: Direction::Both,
            note: "Local network only".into(),
            ..Rule::default()
        },
        Rule {
            program: Some(program.to_path_buf()),
            direction: Direction::Both,
            note: "Local network only".into(),
            ..Rule::default()
        },
    ]
}

/// The program path rules use for a process: its executable, or the
/// kernel for process 4.
fn program_of(process: &ProcessEntry) -> Option<PathBuf> {
    if process.info.pid == 4 {
        return Some(PathBuf::from(SYSTEM_PROGRAM));
    }
    process.info.exe.clone()
}

fn lifetime_for(length: Length) -> Lifetime {
    length.lifetime(App::wall_clock(), None, Lifetime::Always)
}

/// Firewall entries for a process's right-click menu.
pub(crate) fn process_menu(ui: &mut Ui, process: &ProcessEntry, action: &mut Option<RowAction>) {
    let Some(program) = program_of(process) else {
        return;
    };
    let name = program_name(&program);
    let block = |lifetime| Rule {
        program: Some(program.clone()),
        direction: Direction::Both,
        lifetime,
        ..Rule::default()
    };
    ui.separator();
    if ui
        .button(format!("Block {name}"))
        .on_hover_text(
            "Stop this program using the network, in and out, until you remove the rule.",
        )
        .clicked()
    {
        *action = Some(RowAction::Firewall(Request::Add(block(Lifetime::Always))));
        ui.close();
    }
    if ui.button("Block for 1 hour").clicked() {
        *action = Some(RowAction::Firewall(Request::Add(block(lifetime_for(
            Length::Minutes(60),
        )))));
        ui.close();
    }
    ui.menu_button("Block for…", |ui| {
        for (length, label) in LENGTHS.iter().skip(1) {
            if ui.button(*label).clicked() {
                *action = Some(RowAction::Firewall(Request::Add(block(lifetime_for(
                    *length,
                )))));
                ui.close();
            }
        }
    });
    if ui
        .button(format!("Allow {name} in lockdown"))
        .on_hover_text(
            "In lockdown, programs need an Allow rule to go online. This adds one. In normal \
             mode it also overrides broader Block rules.",
        )
        .clicked()
    {
        *action = Some(RowAction::Firewall(Request::Add(Rule {
            action: Action::Allow,
            program: Some(program.clone()),
            ..Rule::default()
        })));
        ui.close();
    }
    if program.as_os_str() != SYSTEM_PROGRAM
        && ui
            .button("Allow only on the local network")
            .on_hover_text(
                "Two rules: allow it to and from your local network (printers, NAS, other \
                 PCs), block it from the internet.",
            )
            .clicked()
    {
        *action = Some(RowAction::Firewall(Request::AddMany(lan_only_rules(
            &program,
        ))));
        ui.close();
    }
    if let Some((profile, wiresight_collect::firewall::profiles::Trust::Verified)) =
        wiresight_collect::firewall::profiles::match_program(
            &program,
            process.image.signature.signer(),
        )
        && ui
            .button(format!("Allow as {}", profile.name))
            .on_hover_text(format!(
                "Known program, signed by its publisher. {}",
                profile.explain
            ))
            .clicked()
    {
        let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        *action = Some(RowAction::Firewall(Request::AddMany(
            profile.rules(Some(&program), Path::new(&windows)),
        )));
        ui.close();
    }
    if ui.button("New firewall rule…").clicked() {
        *action = Some(RowAction::Firewall(Request::Customize(block(
            Lifetime::Always,
        ))));
        ui.close();
    }
    if program.as_os_str() != SYSTEM_PROGRAM
        && ui
            .button("Firewall settings for this program…")
            .on_hover_text(
                "Default action, and whether it may reach the internet, the local network, \
                 other programs on this PC, or be reached from outside.",
            )
            .clicked()
    {
        *action = Some(RowAction::Firewall(Request::ProgramSettings(program)));
        ui.close();
    }
}

/// The port a "Block this port" entry should use, and whether it is a port
/// on this PC that others connect in to.
fn port_guess(socket: &Socket) -> Option<(u16, bool)> {
    match socket.remote {
        None => {
            let port = socket.local.port();
            // Short-lived client ports are not worth a rule.
            (port != 0 && port < 49152 && socket.leaves_machine()).then_some((port, true))
        }
        Some(remote) => {
            let (local, far) = (socket.local.port(), remote.port());
            if local < 49152 && far >= 49152 {
                Some((local, true))
            } else {
                (far != 0).then_some((far, false))
            }
        }
    }
}

fn rule_protocol(protocol: SocketProtocol) -> Protocol {
    match protocol {
        SocketProtocol::Tcp => Protocol::Tcp,
        SocketProtocol::Udp => Protocol::Udp,
    }
}

/// Firewall entries for a connection's right-click menu.
pub(crate) fn connection_menu(
    ui: &mut Ui,
    socket: &Socket,
    process: Option<&ProcessEntry>,
    action: &mut Option<RowAction>,
) {
    let remote = socket
        .remote
        .map(|r| r.ip())
        .filter(|ip| matches!(AddrScope::of(*ip), AddrScope::Local | AddrScope::Public));
    let program = process.and_then(program_of);
    ui.separator();
    if let Some(ip) = remote {
        if ui
            .button(format!("Block {ip} for every program"))
            .on_hover_text("No program on this PC can connect to or from this address.")
            .clicked()
        {
            *action = Some(RowAction::Firewall(Request::Add(Rule {
                remote: Some(Remote::Address(ip)),
                direction: Direction::Both,
                ..Rule::default()
            })));
            ui.close();
        }
        if let Some(program) = &program
            && ui
                .button(format!("Block {} from {ip}", program_name(program)))
                .clicked()
        {
            *action = Some(RowAction::Firewall(Request::Add(Rule {
                program: Some(program.clone()),
                remote: Some(Remote::Address(ip)),
                direction: Direction::Both,
                ..Rule::default()
            })));
            ui.close();
        }
    }
    if let Some((port, inbound)) = port_guess(socket) {
        let protocol = rule_protocol(socket.protocol);
        let (label, rule) = if inbound {
            (
                format!("Block incoming connections on port {port}"),
                Rule {
                    local_ports: vec![wiresight_collect::firewall::PortRange::one(port)],
                    direction: Direction::Inbound,
                    protocol,
                    ..Rule::default()
                },
            )
        } else {
            (
                format!("Block connections to port {port} for every program"),
                Rule {
                    remote_ports: vec![wiresight_collect::firewall::PortRange::one(port)],
                    protocol,
                    ..Rule::default()
                },
            )
        };
        if ui.button(label).clicked() {
            *action = Some(RowAction::Firewall(Request::Add(rule)));
            ui.close();
        }
    }
    if ui
        .button("New firewall rule for this connection…")
        .clicked()
    {
        *action = Some(RowAction::Firewall(Request::Customize(Rule {
            program: program.clone(),
            remote: remote.map(Remote::Address),
            direction: Direction::Both,
            ..Rule::default()
        })));
        ui.close();
    }
    if let Some(program) = program
        && program.as_os_str() != SYSTEM_PROGRAM
        && ui
            .button(format!("Firewall settings for {}…", program_name(&program)))
            .clicked()
    {
        *action = Some(RowAction::Firewall(Request::ProgramSettings(program)));
        ui.close();
    }
}

/// A coloured frame for a notice.
fn notice(ui: &mut Ui, color: Color32, add: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(color.gamma_multiply(0.08))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.4)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add(ui);
        });
}

fn action_badge(ui: &mut Ui, action: Action) {
    widgets::badge(
        ui,
        action.label(),
        if action == Action::Block {
            block()
        } else {
            allow()
        },
    );
}

fn wrap(ui: &mut Ui, text: impl Into<egui::WidgetText>) {
    ui.add(egui::Label::new(text).wrap());
}

fn section(ui: &mut Ui, title: &str, explain: &str) {
    ui.label(widgets::strong(title).size(16.0));
    if !explain.is_empty() {
        wrap(ui, widgets::muted(explain));
    }
    ui.add_space(4.0);
}

/// Running programs for the program picker, by name, plus the kernel.
fn running_programs(snapshot: &Snapshot) -> Vec<(String, PathBuf)> {
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<(String, PathBuf)> = snapshot
        .processes
        .iter()
        .filter_map(|p| p.info.exe.clone())
        .filter(|exe| seen.insert(exe.to_string_lossy().to_lowercase()))
        .map(|exe| (program_name(&exe), exe))
        .collect();
    out.sort_by(|a, b| text_cmp(&a.0, &b.0));
    out.insert(
        0,
        (
            program_name(Path::new(SYSTEM_PROGRAM)),
            PathBuf::from(SYSTEM_PROGRAM),
        ),
    );
    out
}

/// Order in which enabled rules are looked at, 1 first.
fn ranks(rules: &[Rule]) -> HashMap<u64, usize> {
    let mut on: Vec<&Rule> = rules.iter().filter(|r| r.enabled).collect();
    on.sort_by(|a, b| precedence(a, b));
    on.iter().enumerate().map(|(i, r)| (r.id, i + 1)).collect()
}

fn cause_text(cause: Cause, file: &RuleFile) -> String {
    match cause {
        Cause::Rule(id) => file
            .rule(id)
            .map_or_else(|| format!("Rule {id} (removed)"), Rule::summary),
        Cause::Builtin(b) => format!("Built-in: {}", b.label()),
        Cause::Lockdown => "Lockdown: no rule allows it".to_owned(),
        Cause::Ask => "Ask to connect: held back until you decide".to_owned(),
        Cause::BlockAll => "Block all".to_owned(),
        Cause::Loopback => "Traffic on this PC".to_owned(),
        Cause::ThreatList => "On a threat list you block".to_owned(),
        Cause::MalwarePorts => "Malware port list".to_owned(),
    }
}

fn event_text(event: &Event) -> String {
    match event {
        Event::NewProgram(b) => format!(
            "{} wants to go online and is blocked by lockdown. Open Firewall to allow it.",
            b.name()
        ),
        Event::Ask(b) => format!(
            "{} wants to go online and is held back until you decide.",
            b.name()
        ),
        Event::Blocked(b) => match b.remote {
            Some(ip) => format!("Firewall blocked {} ({ip}, port {})", b.name(), b.port),
            None => format!("Firewall blocked {}", b.name()),
        },
        Event::ChangedOutside { .. } => {
            "Another program changed Wiresight's firewall rules in Windows. They have been put back."
                .to_owned()
        }
        Event::Failed(e) => format!("Firewall rules could not be applied: {e}"),
        Event::Expired(1) => "A temporary firewall rule ended".to_owned(),
        Event::Expired(n) => format!("{n} temporary firewall rules ended"),
        Event::LearningEnded { lockdown: true, .. } => {
            "Learning mode ended and lockdown is on. Review what was learned under Firewall › \
             Learned."
                .to_owned()
        }
        Event::LearningEnded { .. } => {
            "Learning mode ended. Review what was learned under Firewall › Learned.".to_owned()
        }
        Event::HostsChanged(change) => {
            let mut text = if change.redirects {
                "The Windows hosts file changed and now sends a name to another address. If you \
                 did not do this, it may be malware:"
                    .to_owned()
            } else {
                "The Windows hosts file changed:".to_owned()
            };
            for line in change.added.iter().take(3) {
                text.push_str(&format!(" +\u{201c}{line}\u{201d}"));
            }
            for line in change.removed.iter().take(3) {
                text.push_str(&format!(" \u{2212}\u{201c}{line}\u{201d}"));
            }
            text
        }
        Event::RulesFileChanged { restored: true } => {
            "Another program changed Wiresight's rules file. Wiresight's own rules were written \
             back."
                .to_owned()
        }
        Event::RulesFileChanged { restored: false } => {
            "Another program changed Wiresight's rules file. Wiresight keeps the rules it has; \
             the file's version is read at the next start, unless you change a rule first."
                .to_owned()
        }
        Event::ProfileSwitched {
            name,
            network: Some(network),
        } => format!("Firewall profile {name} is now in force, for {network}"),
        Event::ProfileSwitched {
            name,
            network: None,
        } => format!("Unknown network: firewall profile {name} is now in force"),
        Event::CleanedUp(1) => {
            "Cleanup removed a firewall rule for a program that is gone or unused. See \
             Settings › \
             Firewall."
                .to_owned()
        }
        Event::CleanedUp(n) => format!(
            "Cleanup removed {n} firewall rules for programs that are gone or unused. See \
             Settings › \
             Firewall."
        ),
    }
}

/// An Allow rule that lets `entry` through, and whether it would beat
/// what blocked it.
fn allow_rule_for(entry: &Blocked, file: &RuleFile) -> Option<Rule> {
    let program = entry.program.clone()?;
    match entry.cause {
        Cause::Lockdown => Some(Rule {
            action: Action::Allow,
            program: Some(program),
            ..Rule::default()
        }),
        Cause::Rule(id) => {
            let protocol = match entry.protocol {
                6 => Protocol::Tcp,
                17 => Protocol::Udp,
                _ => Protocol::Any,
            };
            let port = if entry.port == 0 {
                Vec::new()
            } else {
                vec![wiresight_collect::firewall::PortRange::one(entry.port)]
            };
            let (remote_ports, local_ports) = if entry.outbound {
                (port, Vec::new())
            } else {
                (Vec::new(), port)
            };
            let rule = Rule {
                action: Action::Allow,
                program: Some(program),
                remote: entry.remote.map(Remote::Address),
                remote_ports,
                local_ports,
                protocol,
                direction: if entry.outbound {
                    Direction::Outbound
                } else {
                    Direction::Inbound
                },
                ..Rule::default()
            };
            // Block wins a tie, so the exception must name more things.
            let beats = file
                .rule(id)
                .is_none_or(|blocking| rule.specificity() > blocking.specificity());
            beats.then_some(rule)
        }
        _ => None,
    }
}

impl App {
    fn firewall_handle(&self) -> Option<&Firewall> {
        self.firewall_page.firewall.as_ref()
    }

    /// Add a rule now, or ask first if it blocks part of Windows.
    fn firewall_add(&mut self, mut rule: Rule, ask: bool) {
        let Some(fw) = self.firewall_handle() else {
            self.notify("The firewall is not available");
            return;
        };
        if let Lifetime::UntilReboot { boot: 0 } = rule.lifetime {
            rule.lifetime = Lifetime::UntilReboot {
                boot: fw.boot_time().unwrap_or(0),
            };
        }
        if ask
            && self.prefs.firewall.confirm_system
            && rule.action == Action::Block
            && rule.program.as_deref().is_some_and(is_system_program)
        {
            self.firewall_page.confirm = Some(Confirm::BlockSystem(rule));
            return;
        }
        let summary = rule.summary();
        let program = (rule.action == Action::Allow)
            .then(|| rule.program.clone())
            .flatten();
        let id = fw.save_rule(rule);
        if let Some(program) = program {
            fw.forget_blocked(&program);
        }
        self.firewall_page.loaded = None;
        let suffix = if self.snapshot.elevated {
            String::new()
        } else {
            " (applies once Wiresight runs as administrator)".to_owned()
        };
        self.notify(format!("Rule {id}: {summary}{suffix}"));
    }

    /// Add several rules at once (a profile, or "local network only").
    /// Rules that are already there, apart from their ID and date, are
    /// skipped.
    fn firewall_add_many(&mut self, rules: Vec<Rule>) {
        let Some(fw) = self.firewall_handle() else {
            self.notify("The firewall is not available");
            return;
        };
        let file = fw.rules();
        let same = |a: &Rule, b: &Rule| {
            a.action == b.action
                && a.remote == b.remote
                && a.remote_ports == b.remote_ports
                && a.local_ports == b.local_ports
                && a.protocol == b.protocol
                && a.direction == b.direction
                && match (&a.program, &b.program) {
                    (Some(x), Some(y)) => same_program(x, y),
                    (None, None) => true,
                    _ => false,
                }
        };
        let new: Vec<Rule> = rules
            .into_iter()
            .filter(|r| r.validate().is_ok() && !file.rules.iter().any(|old| same(old, r)))
            .collect();
        if new.is_empty() {
            self.notify("Those rules are already in place");
            return;
        }
        let allowed: Vec<PathBuf> = new
            .iter()
            .filter(|r| r.action == Action::Allow)
            .filter_map(|r| r.program.clone())
            .collect();
        let summary = match new.as_slice() {
            [one] => one.summary(),
            [first, ..] => format!("{} (and {} more)", first.summary(), new.len() - 1),
            [] => String::new(),
        };
        let ids = fw.add_rules(new);
        for program in allowed {
            fw.forget_blocked(&program);
        }
        self.firewall_page.loaded = None;
        let suffix = if self.snapshot.elevated {
            ""
        } else {
            " (applies once Wiresight runs as administrator)"
        };
        self.notify(format!(
            "{} rule{} added: {summary}{suffix}",
            ids.len(),
            if ids.len() == 1 { "" } else { "s" }
        ));
    }

    /// Act on a firewall request from a right-click menu.
    pub(crate) fn firewall_request(&mut self, request: Request) {
        match request {
            Request::Add(rule) => self.firewall_add(rule, true),
            Request::AddMany(rules) => self.firewall_add_many(rules),
            Request::ProgramSettings(program) => {
                self.firewall_program_open(&program);
                self.view = View::Firewall;
            }
            Request::Customize(rule) => {
                self.firewall_page.form = Some(Form::from_rule(&rule, false));
                self.firewall_page.tab = Tab::Rules;
                self.view = View::Firewall;
            }
        }
    }

    /// Runs every frame, whichever page is shown: collect background
    /// results, apply changed preferences, raise alerts.
    pub(crate) fn firewall_tick(&mut self, ctx: &egui::Context) {
        let page = &mut self.firewall_page;
        let Some(fw) = &page.firewall else { return };
        if page.sent_config.as_ref() != Some(&self.prefs.firewall) {
            fw.set_config(self.prefs.firewall.clone());
            let lists_changed = page
                .sent_config
                .as_ref()
                .is_none_or(|old| old.threat_lists != self.prefs.firewall.threat_lists);
            if lists_changed && let Some(feeds) = &page.feeds {
                feeds.set_settings(self.prefs.firewall.threat_lists.clone());
            }
            page.sent_config = Some(self.prefs.firewall.clone());
        }
        let events = fw.take_events();
        page.refresh();
        page.refresh_feeds();
        let fresh = self.snapshot.taken_at != self.firewall_page.seen_snapshot && !self.touring();
        self.crowdsec_tick(fresh);
        self.firewall_ask_tick(ctx, &events);
        let page = &mut self.firewall_page;
        if let Some(Event::LearningEnded { since, .. }) = events
            .iter()
            .find(|e| matches!(e, Event::LearningEnded { .. }))
        {
            page.review_since = Some(*since);
        }
        // Learning and threat-list alerts look at each new snapshot once.
        if self.snapshot.taken_at != self.firewall_page.seen_snapshot && !self.touring() {
            self.firewall_page.seen_snapshot = self.snapshot.taken_at;
            if let Some(fw) = &self.firewall_page.firewall {
                fw.note_seen(
                    self.snapshot
                        .processes
                        .iter()
                        .filter(|p| !p.sockets.is_empty())
                        .filter_map(|p| p.info.exe.as_deref()),
                );
            }
            self.firewall_learn();
            self.threat_alerts();
        }
        // Blocked connections go to the alert rules, which decide how to
        // tell the user; the firewall's own state changes are shown here.
        let mut notices = Vec::new();
        for event in &events {
            let (kind, b) = match event {
                // Questions have their own cards.
                Event::Ask(_) => continue,
                Event::Blocked(b) => (ExternalKind::FirewallBlocked, b),
                Event::NewProgram(b) => (ExternalKind::FirewallNewProgram, b),
                other => {
                    notices.push(event_text(other));
                    continue;
                }
            };
            let pid = b.program.as_deref().and_then(|exe| {
                self.snapshot
                    .processes
                    .iter()
                    .find(|p| p.info.exe.as_deref() == Some(exe))
                    .map(|p| p.info.pid)
            });
            let subject = match b.remote {
                Some(ip) => format!("{} → {ip}", b.name()),
                None => b.name(),
            };
            self.raise_alert(External {
                kind,
                subject,
                message: event_text(event),
                pid,
                exe: b.program.clone(),
            });
        }
        if let Some(first) = notices.first() {
            let text = match notices.len() {
                1 => first.clone(),
                n => format!("{first} (and {} more firewall notices)", n - 1),
            };
            self.notify(text);
        }
        // Count down temporary rules while they are on screen.
        if self.view == View::Firewall
            && self
                .firewall_page
                .file
                .rules
                .iter()
                .any(|r| matches!(r.lifetime, Lifetime::Until(_)))
        {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
        self.firewall_form(ctx);
        self.firewall_program_panel(ctx);
        self.firewall_confirm(ctx);
    }

    fn firewall_form(&mut self, ctx: &egui::Context) {
        if self.firewall_page.form.is_none() {
            return;
        }
        let snapshot = self.snapshot.clone();
        let now = App::wall_clock();
        let boot = self.firewall_page.boot();
        let elevated = snapshot.elevated;
        let profiles = self.firewall_page.file.profiles.clone();
        let mut save = None;
        let mut cancel = false;
        let Some(form) = self.firewall_page.form.as_mut() else {
            return;
        };
        egui::Modal::new(egui::Id::unique("firewall-form")).show(ctx, |ui| {
            ui.set_width(560.0);
            ui.label(
                widgets::strong(if form.id == 0 {
                    "New rule"
                } else {
                    "Edit rule"
                })
                .size(18.0),
            );
            ui.add_space(6.0);
            form_fields(ui, form, &snapshot, now);
            networks::profile_picker(ui, &profiles, &mut form.profiles);
            ui.add_space(8.0);
            match form.build(now, boot) {
                Ok(rule) => {
                    notice(
                        ui,
                        if rule.action == Action::Block {
                            block()
                        } else {
                            allow()
                        },
                        |ui| {
                            wrap(ui, widgets::strong(rule.summary()));
                            ui.label(widgets::small(format!(
                                "{} · {}",
                                lasts(rule.lifetime, now),
                                if rule.lifetime == Lifetime::Always {
                                    "kept by Windows, also when Wiresight is closed"
                                } else {
                                    "temporary"
                                }
                            )));
                        },
                    );
                }
                Err(e) => {
                    ui.label(widgets::small(e).color(theme::faint()));
                }
            }
            if let Some(e) = &form.error {
                ui.label(RichText::new(e).color(theme::warning()));
            }
            if !elevated {
                ui.label(widgets::small(
                    "Not running as administrator: the rule is saved now and applied once \
                     Wiresight runs as administrator.",
                ));
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button(widgets::strong("Save rule")).clicked() {
                    match form.build(now, boot) {
                        Ok(rule) => save = Some(rule),
                        Err(e) => form.error = Some(e),
                    }
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        if cancel {
            self.firewall_page.form = None;
        }
        if let Some(rule) = save {
            self.firewall_page.form = None;
            self.firewall_add(rule, true);
        }
    }

    fn firewall_confirm(&mut self, ctx: &egui::Context) {
        let Some(confirm) = self.firewall_page.confirm.clone() else {
            return;
        };
        let (title, body, yes) = match &confirm {
            Confirm::BlockSystem(rule) => (
                "Block a part of Windows?".to_owned(),
                format!(
                    "{}\n\nThis program ships with Windows. Blocking it can stop name lookups, \
                     updates, sign-in or the network as a whole. You can undo it here, or with \
                     \"Remove all Wiresight rules\".",
                    rule.summary()
                ),
                "Block it",
            ),
            Confirm::Delete(_, summary) => {
                ("Delete this rule?".to_owned(), summary.clone(), "Delete")
            }
            Confirm::ImportReplace => (
                "Replace your rules?".to_owned(),
                self.firewall_import_question(),
                "Replace",
            ),
            Confirm::DeleteMany(ids) => (
                format!("Delete {} rules?", ids.len()),
                "The selected rules are removed for good, from the list and from Windows. To \
                 stop them for a while instead, turn them off."
                    .to_owned(),
                "Delete",
            ),
            Confirm::Emergency => (
                "Remove all Wiresight rules from Windows?".to_owned(),
                "Every Wiresight filter is removed from Windows, the mode goes back to Normal \
                 and every rule is turned off. The rules stay in the list so you can turn them \
                 on again. Windows Defender Firewall is not touched."
                    .to_owned(),
                "Remove all",
            ),
            Confirm::Lockdown => (
                "Switch to lockdown?".to_owned(),
                "Programs without an Allow rule can no longer connect out. Windows' own \
                 essentials (name lookups, getting an address, clock, file sharing) stay \
                 allowed, and so does Wiresight. Blocked programs appear under \"Blocked\" \
                 with an Allow button. Lockdown stays on after Wiresight closes and after a \
                 restart, until you switch back."
                    .to_owned(),
                "Switch to lockdown",
            ),
            Confirm::Ask => (
                "Switch to Ask to connect?".to_owned(),
                format!(
                    "Programs without an Allow rule can no longer connect out until you answer. \
                     When one tries, a small card appears in the {} corner of the screen, also \
                     while Wiresight is minimised: Allow, Block, Local network only or Decide \
                     later. Each answer except \"Decide later\" becomes a rule. Without an \
                     answer within {} seconds the program stays blocked. Windows' own \
                     essentials stay allowed, as in lockdown. While Wiresight is closed, \
                     nobody is asked and new programs simply stay blocked.",
                    self.prefs.firewall.ask_corner.label().to_lowercase(),
                    self.prefs.firewall.ask_timeout_secs
                ),
                "Switch to Ask to connect",
            ),
        };
        let mut answer = None;
        let response = egui::Modal::new(egui::Id::unique("firewall-confirm")).show(ctx, |ui| {
            ui.set_width(460.0);
            ui.label(widgets::strong(&title).size(17.0));
            ui.add_space(6.0);
            wrap(ui, body.as_str());
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let danger = !matches!(confirm, Confirm::Lockdown | Confirm::Ask);
                let button = egui::Button::new(RichText::new(yes).color(if danger {
                    block()
                } else {
                    theme::text()
                }));
                if ui.add(button).clicked() {
                    answer = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    answer = Some(false);
                }
            });
        });
        if answer.is_none() && response.should_close() {
            answer = Some(false);
        }
        let Some(yes) = answer else { return };
        self.firewall_page.confirm = None;
        if !yes {
            return;
        }
        match confirm {
            Confirm::BlockSystem(rule) => self.firewall_add(rule, false),
            Confirm::Delete(id, _) => {
                if let Some(fw) = self.firewall_handle() {
                    fw.remove_rule(id);
                }
                self.notify("Rule deleted");
            }
            Confirm::ImportReplace => self.firewall_import(true),
            Confirm::DeleteMany(ids) => {
                if let Some(fw) = self.firewall_handle() {
                    fw.remove_rules(&ids);
                }
                self.firewall_page.selected_rules.clear();
                self.notify(format!("{} rules deleted", ids.len()));
            }
            Confirm::Emergency => {
                if let Some(fw) = self.firewall_handle() {
                    fw.emergency_off();
                }
                self.notify(if self.snapshot.elevated {
                    "All Wiresight rules removed from Windows"
                } else {
                    "Rules switched off. Restart as administrator to remove filters already in Windows."
                });
            }
            Confirm::Lockdown => {
                if let Some(fw) = self.firewall_handle() {
                    fw.set_mode(Mode::Lockdown);
                }
                self.notify("Lockdown is on");
            }
            Confirm::Ask => {
                if let Some(fw) = self.firewall_handle() {
                    fw.set_block_all(false);
                    fw.set_mode(Mode::Ask);
                }
                self.notify("Ask to connect is on");
            }
        }
        self.firewall_page.loaded = None;
    }

    pub(crate) fn firewall(&mut self, ui: &mut Ui) {
        self.header(
            ui,
            "Firewall",
            "Block and allow programs and connections",
            false,
        );
        if self.firewall_page.firewall.is_none() {
            let reason = self
                .firewall_page
                .start_error
                .clone()
                .unwrap_or_else(|| "unknown error".into());
            notice(ui, theme::alert(), |ui| {
                ui.label(format!("The firewall could not start: {reason}"));
            });
            return;
        }
        egui::ScrollArea::vertical()
            .id_salt("firewall-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width(ui.available_width() - 12.0);
                self.firewall_banner(ui);
                self.firewall_stats(ui);
                ui.add_space(8.0);
                self.firewall_modes(ui);
                ui.add_space(8.0);
                self.firewall_questions(ui);
                self.firewall_networks(ui);
                self.firewall_learning_card(ui);
                ui.add_space(12.0);
                let tour_tab = matches!(
                    self.tour_name(),
                    Some("firewall-threats" | "firewall-decisions")
                );
                let lists_on = threats::lists_on(&self.prefs.firewall.threat_lists)
                    + usize::from(self.prefs.firewall.crowdsec.lapi.on);
                let page = &mut self.firewall_page;
                let temporary = page
                    .file
                    .rules
                    .iter()
                    .filter(|r| r.lifetime.temporary())
                    .count();
                let learned = page
                    .file
                    .rules
                    .iter()
                    .filter(|r| r.origin != Origin::User)
                    .count();
                let decisions = page.crowdsec.active_decisions(App::wall_clock());
                if tour_tab {
                    ui.scroll_to_cursor(Some(Align::TOP));
                }
                ui.horizontal(|ui| {
                    ui.selectable_value(
                        &mut page.tab,
                        Tab::Rules,
                        format!("Rules ({})", page.file.rules.len()),
                    );
                    ui.selectable_value(
                        &mut page.tab,
                        Tab::Blocked,
                        format!("Blocked ({})", page.blocked.len()),
                    );
                    // Active decisions are worth seeing from the tab bar.
                    let threats = if decisions > 0 {
                        format!("Threat lists ({lists_on} on, {decisions} decisions)")
                    } else {
                        format!("Threat lists ({lists_on} on)")
                    };
                    ui.selectable_value(&mut page.tab, Tab::ThreatLists, threats)
                        .on_hover_text("Threat lists, auto-block and the CrowdSec engine link");
                    ui.selectable_value(&mut page.tab, Tab::Ranking, "How rules are ranked");
                });
                ui.add_space(8.0);
                // A small switch inside the merged tabs; each part is a long
                // list of its own, so they are shown one at a time.
                match page.tab {
                    Tab::Blocked => {
                        ui.horizontal(|ui| {
                            ui.selectable_value(
                                &mut page.blocked_part,
                                BlockedPart::Now,
                                format!("Blocked now ({})", page.blocked.len()),
                            )
                            .on_hover_text("Connections the firewall stopped");
                            ui.label(widgets::muted("·"));
                            ui.selectable_value(
                                &mut page.blocked_part,
                                BlockedPart::Temporary,
                                format!("Temporary ({temporary})"),
                            )
                            .on_hover_text("Rules that end by themselves");
                            ui.label(widgets::muted("·"));
                            ui.selectable_value(
                                &mut page.blocked_part,
                                BlockedPart::Learned,
                                format!("Learned & profiles ({learned})"),
                            )
                            .on_hover_text(
                                "Rules from learning mode and profiles, and profiles to add",
                            );
                        });
                        ui.add_space(8.0);
                    }
                    Tab::ThreatLists => {
                        ui.horizontal(|ui| {
                            ui.selectable_value(
                                &mut page.threat_part,
                                ThreatPart::Lists,
                                format!("Lists ({lists_on} on)"),
                            )
                            .on_hover_text("Lists of known bad addresses");
                            ui.label(widgets::muted("·"));
                            ui.selectable_value(
                                &mut page.threat_part,
                                ThreatPart::Decisions,
                                format!("Auto-block decisions ({decisions})"),
                            )
                            .on_hover_text("Auto-block and the CrowdSec engine link");
                        });
                        ui.add_space(8.0);
                    }
                    Tab::Rules | Tab::Ranking => {}
                }
                let page = &self.firewall_page;
                match (page.tab, page.blocked_part, page.threat_part) {
                    (Tab::Rules, _, _) => self.firewall_rules(ui),
                    (Tab::Blocked, BlockedPart::Now, _) => self.firewall_blocked(ui),
                    (Tab::Blocked, BlockedPart::Temporary, _) => self.firewall_temporary(ui),
                    (Tab::Blocked, BlockedPart::Learned, _) => self.firewall_learned(ui),
                    (Tab::ThreatLists, _, ThreatPart::Lists) => self.firewall_threats(ui),
                    (Tab::ThreatLists, _, ThreatPart::Decisions) => self.firewall_decisions(ui),
                    (Tab::Ranking, _, _) => self.firewall_ranking(ui),
                }
            });
    }

    fn firewall_banner(&mut self, ui: &mut Ui) {
        let status = self.firewall_page.status.clone();
        let mut restart = false;
        match &status.engine {
            EngineState::NotElevated => {
                notice(ui, theme::warning(), |ui| {
                    ui.label(
                        widgets::strong("Rules are saved, but not applied yet")
                            .color(theme::warning()),
                    );
                    wrap(
                        ui,
                        widgets::muted(
                            "Only programs running as administrator may change Windows' \
                             firewall. You can make and change rules here; they take effect \
                             when Wiresight runs as administrator. Rules applied earlier are \
                             still in force: Windows keeps them even while Wiresight is closed.",
                        ),
                    );
                    ui.add_space(4.0);
                    if ui.button("Restart as administrator").clicked() {
                        restart = true;
                    }
                });
                ui.add_space(8.0);
            }
            EngineState::Failed(e) => {
                notice(ui, theme::alert(), |ui| {
                    ui.label(format!(
                        "Windows' filtering engine could not be opened: {e}"
                    ));
                });
                ui.add_space(8.0);
            }
            EngineState::Unsupported => {
                notice(ui, theme::alert(), |ui| {
                    ui.label("The firewall needs Windows.");
                });
                ui.add_space(8.0);
            }
            EngineState::Starting | EngineState::Ready => {}
        }
        if restart {
            self.restart_as_admin(&ui.ctx().clone());
        }
        if let Some(e) = &self.restart_error {
            ui.label(RichText::new(format!("Could not restart: {e}")).color(theme::warning()));
        }
        for problem in [&status.file_error, &status.error].into_iter().flatten() {
            notice(ui, theme::alert(), |ui| wrap(ui, problem.as_str()));
            ui.add_space(8.0);
        }
        if !status.rule_errors.is_empty() {
            notice(ui, theme::warning(), |ui| {
                ui.label(widgets::strong("Some rules could not be applied"));
                for (id, e) in &status.rule_errors {
                    wrap(ui, widgets::small(format!("Rule {id}: {e}")));
                }
            });
            ui.add_space(8.0);
        }
    }

    fn firewall_stats(&mut self, ui: &mut Ui) {
        let page = &self.firewall_page;
        let file = &page.file;
        let status = &page.status;
        let now = App::wall_clock();
        let (mode, mode_detail, mode_color) = if file.paused.is_some() {
            (
                "Paused",
                "No Wiresight filters in Windows".to_owned(),
                theme::warning(),
            )
        } else if file.block_all.is_some() {
            ("Block all", "Everything is cut off".to_owned(), block())
        } else if file.mode == Mode::Lockdown {
            (
                "Lockdown",
                "Only allowed programs go out".to_owned(),
                theme::warning(),
            )
        } else if file.mode == Mode::Ask {
            (
                "Ask",
                match page.ask.open() {
                    0 => "New programs are asked about".to_owned(),
                    n => format!("{n} waiting for your answer"),
                },
                theme::warning(),
            )
        } else {
            (
                "Normal",
                "Allowed unless a rule blocks".to_owned(),
                theme::ok(),
            )
        };
        let on = file.rules.iter().filter(|r| r.enabled).count();
        let blocks = file
            .rules
            .iter()
            .filter(|r| r.enabled && r.action == Action::Block)
            .count();
        let applied = match &status.engine {
            EngineState::Ready => match status.last_sync {
                Some(at) => (
                    status.filters.to_string(),
                    format!(
                        "in Windows, checked {} ago",
                        format::age(now.saturating_sub(at))
                    ),
                    theme::text(),
                ),
                None => (
                    "…".to_owned(),
                    "checking Windows".to_owned(),
                    theme::muted(),
                ),
            },
            EngineState::NotElevated => (
                "–".to_owned(),
                "needs administrator rights".to_owned(),
                theme::warning(),
            ),
            _ => ("–".to_owned(), "not available".to_owned(), theme::muted()),
        };
        let logging = if !self.prefs.firewall.log_blocked {
            "the list is turned off in Settings".to_owned()
        } else if status.logging {
            format!("{} different kinds listed", page.blocked.len())
        } else if let Some(e) = &status.logging_error {
            format!("not recorded: {e}")
        } else {
            "recorded when running as administrator".to_owned()
        };
        ui.columns(4, |columns| {
            let mode_detail = format!(
                "{mode_detail} · {} profile",
                file.profiles.name(file.profiles.active)
            );
            widgets::stat(&mut columns[0], "Mode", mode, &mode_detail, mode_color);
            widgets::stat(
                &mut columns[1],
                "Rules",
                &on.to_string(),
                &format!(
                    "{blocks} block, {} allow{}",
                    on - blocks,
                    match file.rules.len() - on {
                        0 => String::new(),
                        off => format!(", {off} off"),
                    }
                ),
                theme::text(),
            );
            widgets::stat(
                &mut columns[2],
                "Blocked in the last hour",
                &page.last_hour.to_string(),
                &logging,
                if page.last_hour > 0 {
                    block()
                } else {
                    theme::text()
                },
            );
            widgets::stat(
                &mut columns[3],
                "Filters",
                &applied.0,
                &applied.1,
                applied.2,
            );
        });
    }

    fn firewall_modes(&mut self, ui: &mut Ui) {
        let mode = self.firewall_page.file.mode;
        let block_all = self.firewall_page.file.block_all;
        let now = App::wall_clock();
        let mut choose = None;
        let mut toggle_block_all = None;
        let mut emergency = false;
        let paused = self.firewall_page.file.paused.is_some();
        let mut toggle_pause = None;
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(widgets::strong("Mode").size(16.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .button(RichText::new("Remove all Wiresight rules").color(block()))
                        .on_hover_text(
                            "Emergency stop: remove every Wiresight filter from Windows and \
                             turn every rule off.",
                        )
                        .clicked()
                    {
                        emergency = true;
                    }
                    let (label, tip) = if paused {
                        (
                            RichText::new("Resume firewall").color(allow()),
                            "Put Wiresight's filters back in Windows, as your rules and mode \
                             say.",
                        )
                    } else {
                        (
                            RichText::new("Pause firewall"),
                            "Take every Wiresight filter out of Windows for now and keep the \
                             rules, the mode and every setting. Resume brings them back.",
                        )
                    };
                    if ui.button(label).on_hover_text(tip).clicked() {
                        toggle_pause = Some(!paused);
                    }
                });
            });
            if paused {
                ui.add_space(4.0);
                notice(ui, theme::warning(), |ui| {
                    ui.label(widgets::strong("The firewall is paused"));
                    wrap(
                        ui,
                        widgets::small(
                            "Wiresight's filters are out of Windows: nothing is blocked by \
                             Wiresight, nobody is asked, and threat lists do not block. Your \
                             rules and settings are kept. Windows Defender Firewall still \
                             works as usual.",
                        ),
                    );
                });
            }
            ui.add_space(6.0);
            ui.columns(4, |columns| {
                let tile =
                    |ui: &mut Ui, selected: bool, color: Color32, title: &str, text: &str| {
                        let frame = Frame::new()
                            .fill(if selected {
                                color.gamma_multiply(0.12)
                            } else {
                                theme::surface()
                            })
                            .stroke(Stroke::new(
                                1.0,
                                if selected {
                                    color.gamma_multiply(0.7)
                                } else {
                                    theme::border()
                                },
                            ))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::same(12));
                        let response = frame
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.set_min_height(64.0);
                                ui.horizontal(|ui| {
                                    if selected {
                                        widgets::dot(ui, color);
                                    }
                                    ui.label(widgets::strong(title));
                                });
                                wrap(ui, widgets::small(text));
                            })
                            .response
                            .interact(Sense::click())
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        response.clicked()
                    };
                if tile(
                    &mut columns[0],
                    mode == Mode::Normal && block_all.is_none(),
                    theme::ok(),
                    "Normal",
                    "Everything may connect, except what your rules block.",
                ) {
                    choose = Some(Mode::Normal);
                }
                if tile(
                    &mut columns[1],
                    mode == Mode::Ask && block_all.is_none(),
                    theme::accent(),
                    "Ask to connect",
                    "Like lockdown, and a new program that tries to go out brings up a \
                     question: allow, block or local network only.",
                ) {
                    choose = Some(Mode::Ask);
                }
                if tile(
                    &mut columns[2],
                    mode == Mode::Lockdown && block_all.is_none(),
                    theme::warning(),
                    "Lockdown",
                    "Programs may only go out if a rule allows them. New programs are \
                     blocked and listed for you to allow.",
                ) {
                    choose = Some(Mode::Lockdown);
                }
                let all_text = match block_all {
                    Some(b) => format!(
                        "On for {}. Click to undo and reconnect.",
                        format::age(now.saturating_sub(b.since))
                    ),
                    None => "Disconnect this PC from every network at once. One click to undo; \
                             also ends when Windows restarts."
                        .to_owned(),
                };
                if tile(
                    &mut columns[3],
                    block_all.is_some(),
                    block(),
                    if block_all.is_some() {
                        "Block all (on)"
                    } else {
                        "Block all"
                    },
                    &all_text,
                ) {
                    toggle_block_all = Some(block_all.is_none());
                }
            });
            ui.add_space(6.0);
            wrap(
                ui,
                widgets::small(
                    "Rules marked \"Always\" are kept by Windows itself: they keep working after \
                     Wiresight closes and after a restart. Lockdown does too. Temporary rules end \
                     on time, or when Windows restarts.",
                ),
            );
        });
        let fw_ready = self.firewall_handle().is_some();
        if !fw_ready {
            return;
        }
        if emergency {
            self.firewall_page.confirm = Some(Confirm::Emergency);
        }
        if let Some(on) = toggle_pause {
            if let Some(fw) = self.firewall_handle() {
                fw.set_paused(on);
            }
            self.firewall_page.loaded = None;
            self.notify(if on {
                "Firewall paused: Wiresight's filters are out of Windows"
            } else {
                "Firewall resumed"
            });
        }
        if let Some(on) = toggle_block_all {
            if let Some(fw) = self.firewall_handle() {
                fw.set_block_all(on);
            }
            self.notify(if on {
                "Block all is on: this PC is cut off from the network"
            } else {
                "Block all is off: connections are back"
            });
            self.firewall_page.loaded = None;
        }
        if let Some(new) = choose {
            if new == Mode::Lockdown && mode != Mode::Lockdown {
                self.firewall_page.confirm = Some(Confirm::Lockdown);
            } else if new == Mode::Ask && mode != Mode::Ask {
                self.firewall_page.confirm = Some(Confirm::Ask);
            } else if let Some(fw) = self.firewall_handle() {
                if block_all.is_some() {
                    fw.set_block_all(false);
                }
                if new != mode {
                    fw.set_mode(new);
                    self.notify(format!("{} mode", new.label()));
                }
                self.firewall_page.loaded = None;
            }
        }
    }

    fn firewall_rules(&mut self, ui: &mut Ui) {
        let now = App::wall_clock();
        let has_icons = self.has_icons;
        let page = &mut self.firewall_page;
        let mut add = false;
        let mut program_settings = false;
        ui.horizontal(|ui| {
            if ui.button(widgets::strong("Add rule")).clicked() {
                add = true;
            }
            if ui
                .button("Program settings…")
                .on_hover_text(
                    "Choose a program's default action and whether it may reach the internet, \
                     the local network or other programs on this PC.",
                )
                .clicked()
            {
                program_settings = true;
            }
            ui.add(
                egui::TextEdit::singleline(&mut page.search)
                    .hint_text("Search rules")
                    .desired_width(240.0)
                    .margin(Margin::symmetric(10, 7)),
            );
        });
        if add {
            page.form = Some(Form::new());
        }
        if program_settings {
            self.firewall_program_open(Path::new(""));
        }
        ui.add_space(6.0);
        self.firewall_rules_bulk_bar(ui);
        let page = &mut self.firewall_page;
        ui.add_space(6.0);

        let needle = page.search.trim().to_lowercase();
        let ranks = ranks(&page.file.rules);
        let mut rows: Vec<&Rule> = page
            .file
            .rules
            .iter()
            .filter(|r| {
                needle.is_empty()
                    || r.summary().to_lowercase().contains(&needle)
                    || r.note.to_lowercase().contains(&needle)
                    || r.program
                        .as_ref()
                        .is_some_and(|p| p.to_string_lossy().to_lowercase().contains(&needle))
            })
            .collect();
        if rows.is_empty() {
            card(ui, |ui| {
                ui.set_min_width(ui.available_width());
                if page.file.rules.is_empty() {
                    ui.label(widgets::strong("No rules yet"));
                    wrap(
                        ui,
                        widgets::muted(
                            "Add one here, or right-click a program in Processes or a connection \
                             in Connections and choose Block.",
                        ),
                    );
                } else {
                    ui.label(widgets::muted("No rule matches the search."));
                }
            });
            return;
        }
        let (by, descending) = page.sort;
        let rank = |r: &Rule| ranks.get(&r.id).copied().unwrap_or(usize::MAX);
        rows.sort_by(|a, b| {
            let order = match by {
                RuleCol::On => a.enabled.cmp(&b.enabled),
                RuleCol::Action => (a.action == Action::Allow).cmp(&(b.action == Action::Allow)),
                RuleCol::Rule => text_cmp(&a.summary(), &b.summary()),
                RuleCol::Program => text_cmp(
                    &a.program_name().unwrap_or_default(),
                    &b.program_name().unwrap_or_default(),
                ),
                RuleCol::Lasts => lifetime_order(a.lifetime).cmp(&lifetime_order(b.lifetime)),
                RuleCol::Rank => rank(a).cmp(&rank(b)),
                RuleCol::Added => a.created.cmp(&b.created),
            };
            directed(order, descending).then(a.id.cmp(&b.id))
        });

        let mut sort = page.sort;
        let mut toggled = None;
        let mut edit = None;
        let mut delete = None;
        let table = TableBuilder::new(ui)
            .id_salt("firewall-rules")
            .vscroll(false)
            .cell_layout(Layout::left_to_right(Align::Center));
        let mut selected = page.selected_rules.clone();
        let shown: Vec<u64> = rows.iter().map(|r| r.id).collect();
        let all = shown.iter().all(|id| selected.contains(id));
        let any = shown.iter().any(|id| selected.contains(id));
        let mut table = table.column(Column::exact(26.0));
        for col in RuleCol::ALL {
            table = table.column(if *col == RuleCol::Rule {
                Column::remainder().at_least(220.0).clip(true)
            } else {
                Column::exact(col.width())
            });
        }
        table
            .column(Column::exact(140.0))
            .header(30.0, |mut header| {
                header.col(|ui| match bulk::select_all(ui, all, any) {
                    Some(true) => selected.extend(shown.iter().copied()),
                    Some(false) => selected.retain(|id| !shown.contains(id)),
                    None => {}
                });
                for &col in RuleCol::ALL {
                    header.col(|ui| widgets::sort_header(ui, col, &mut sort, has_icons));
                }
                header.col(|_| {});
            })
            .body(|body| {
                body.rows(ROW_HEIGHT + 6.0, rows.len(), |mut row| {
                    let rule = rows[row.index()];
                    row.col(|ui| {
                        let mut on = selected.contains(&rule.id);
                        if ui
                            .checkbox(&mut on, "")
                            .on_hover_text("Select for a bulk action")
                            .changed()
                        {
                            if on {
                                selected.insert(rule.id);
                            } else {
                                selected.remove(&rule.id);
                            }
                        }
                    });
                    let elsewhere = !rule.in_profile(Some(page.file.profiles.active));
                    let waiting = rule
                        .remote
                        .as_ref()
                        .and_then(|r| page.firewall.as_ref()?.place_problem(r));
                    let faded = !rule.enabled || elsewhere || waiting.is_some();
                    let tint = |t: RichText| if faded { t.color(theme::faint()) } else { t };
                    row.col(|ui| {
                        let mut on = rule.enabled;
                        if ui
                            .checkbox(&mut on, "")
                            .on_hover_text(if on {
                                "On: click to turn off"
                            } else {
                                "Off: click to turn on"
                            })
                            .changed()
                        {
                            toggled = Some((rule.id, on));
                        }
                    });
                    row.col(|ui| action_badge(ui, rule.action));
                    row.col(|ui| {
                        let mut tip = format!("Rule {}", rule.id);
                        if !rule.note.is_empty() {
                            tip.push_str(&format!("\nNote: {}", rule.note));
                        }
                        let mut text = rule.summary();
                        if let Some(why) = &waiting {
                            text.push_str(" · not in force yet");
                            tip.push_str(&format!("\nNot in force: {why}"));
                        }
                        if matches!(rule.origin, Origin::ProgramSetting(_)) {
                            text.push_str(" · program setting");
                        }
                        if !rule.profiles.is_empty() {
                            let names = networks::profile_names(&page.file.profiles, rule);
                            text.push_str(&format!(" · {names} only"));
                            if elsewhere {
                                tip.push_str(&format!(
                                    "\nNot in force: it belongs to {names}, and {} is the \
                                     profile in force.",
                                    page.file.profiles.name(page.file.profiles.active)
                                ));
                            }
                        }
                        ui.add(
                            egui::Label::new(tint(RichText::new(text)))
                                .selectable(false)
                                .truncate(),
                        )
                        .on_hover_text(tip);
                    });
                    row.col(|ui| {
                        if let Some(p) = &rule.program {
                            widgets::program_icon(ui, p.as_path());
                        }
                        let text = rule
                            .program_name()
                            .unwrap_or_else(|| "Every program".into());
                        let label = ui.add(
                            egui::Label::new(tint(RichText::new(text).color(theme::muted())))
                                .selectable(false)
                                .truncate(),
                        );
                        if let Some(p) = &rule.program {
                            label.on_hover_text(p.display().to_string());
                        }
                    });
                    row.col(|ui| {
                        let text = RichText::new(lasts(rule.lifetime, now));
                        ui.label(tint(if rule.lifetime.temporary() {
                            text.color(theme::accent())
                        } else {
                            text.color(theme::muted())
                        }));
                    });
                    row.col(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(match ranks.get(&rule.id) {
                                Some(n) => RichText::new(n.to_string()).color(theme::muted()),
                                None => RichText::new("–").color(theme::faint()),
                            });
                        });
                    });
                    row.col(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(format::age(now.saturating_sub(rule.created)))
                                    .color(theme::muted()),
                            )
                            .on_hover_text("ago");
                        });
                    });
                    row.col(|ui| {
                        if ui.small_button("Edit").clicked() {
                            edit = Some(rule.clone());
                        }
                        if ui.small_button("Delete").clicked() {
                            delete = Some((rule.id, rule.summary()));
                        }
                    });
                });
            });
        let page = &mut self.firewall_page;
        page.sort = sort;
        page.selected_rules = selected;
        if let Some(rule) = edit {
            page.form = Some(Form::from_rule(&rule, true));
        }
        if let Some((id, summary)) = delete {
            page.confirm = Some(Confirm::Delete(id, summary));
        }
        if let Some((id, on)) = toggled
            && let Some(fw) = &page.firewall
        {
            fw.set_enabled(id, on);
            page.loaded = None;
        }
    }

    fn firewall_blocked(&mut self, ui: &mut Ui) {
        let now = App::wall_clock();
        self.firewall_blocked_bulk_bar(ui);
        let page = &self.firewall_page;
        let file = page.file.clone();
        let mut selected = page.selected_blocked.clone();
        let mut blocked = page.blocked.clone();
        blocked.sort_by_key(|b| std::cmp::Reverse(b.last));
        let mut add: Option<Rule> = None;
        let mut forget: Option<PathBuf> = None;
        let mut turn_off: Option<u64> = None;
        let mut undo_block_all = false;
        let mut clear = false;

        if !self.prefs.firewall.log_blocked {
            notice(ui, theme::notice(), |ui| {
                ui.label("Blocked connections are not being listed. Turn the list on in Settings › Firewall.");
            });
            ui.add_space(8.0);
        }

        // In lockdown, programs waiting for a decision come first.
        let mut waiting: Vec<(PathBuf, u64, u64, usize)> = Vec::new();
        for entry in blocked.iter().filter(|b| b.cause == Cause::Lockdown) {
            let Some(program) = &entry.program else {
                continue;
            };
            match waiting.iter_mut().find(|w| same_program(&w.0, program)) {
                Some(w) => {
                    w.1 += entry.count;
                    w.2 = w.2.max(entry.last);
                    w.3 += 1;
                }
                None => waiting.push((program.clone(), entry.count, entry.last, 1)),
            }
        }
        if !waiting.is_empty() {
            card(ui, |ui| {
                ui.set_min_width(ui.available_width());
                section(
                    ui,
                    "Programs that want to go online",
                    "Lockdown blocked these because no rule allows them. Allow the ones you \
                     trust; the rest stay blocked.",
                );
                egui::Grid::new("fw-waiting")
                    .num_columns(4)
                    .spacing([18.0, 8.0])
                    .show(ui, |ui| {
                        for (program, count, last, places) in &waiting {
                            ui.horizontal(|ui| {
                                widgets::program_icon(ui, program.as_path());
                                ui.label(widgets::strong(program_name(program)))
                                    .on_hover_text(program.display().to_string());
                            });
                            ui.label(widgets::small(format!(
                                "{count} attempts to {places} place{}",
                                if *places == 1 { "" } else { "s" }
                            )));
                            ui.label(widgets::small(format!(
                                "{} ago",
                                format::age(now.saturating_sub(*last))
                            )));
                            ui.horizontal(|ui| {
                                if ui.button(RichText::new("Allow").color(allow())).clicked() {
                                    add = Some(Rule {
                                        action: Action::Allow,
                                        program: Some(program.clone()),
                                        ..Rule::default()
                                    });
                                }
                                if ui.button("Allow for 1 hour").clicked() {
                                    add = Some(Rule {
                                        action: Action::Allow,
                                        program: Some(program.clone()),
                                        lifetime: lifetime_for(Length::Minutes(60)),
                                        ..Rule::default()
                                    });
                                }
                                if ui
                                    .button("Dismiss")
                                    .on_hover_text("Keep it blocked and take it off this list")
                                    .clicked()
                                {
                                    forget = Some(program.clone());
                                }
                            });
                            ui.end_row();
                        }
                    });
            });
            ui.add_space(8.0);
        }

        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(widgets::strong("Blocked connections").size(16.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Clear list").clicked() {
                        clear = true;
                    }
                });
            });
            wrap(
                ui,
                widgets::small(format!(
                    "Connections Wiresight's rules stopped, newest first. Repeats are counted \
                     on one line. Kept for {} hours (Settings › Firewall). Blocks by Windows \
                     Defender Firewall are not listed.",
                    self.prefs.firewall.log_hours
                )),
            );
            ui.add_space(6.0);
            if blocked.is_empty() {
                ui.label(widgets::muted("Nothing blocked yet."));
                return;
            }
            let all = blocked
                .iter()
                .all(|b| selected.iter().any(|s| s.same_group(b)));
            let any = !selected.is_empty();
            TableBuilder::new(ui)
                .id_salt("firewall-blocked")
                .vscroll(false)
                .cell_layout(Layout::left_to_right(Align::Center))
                .column(Column::exact(26.0))
                .column(
                    Column::initial(170.0)
                        .at_least(90.0)
                        .clip(true)
                        .resizable(true),
                )
                .column(
                    Column::initial(200.0)
                        .at_least(90.0)
                        .clip(true)
                        .resizable(true),
                )
                .column(Column::exact(90.0))
                .column(Column::exact(80.0))
                .column(Column::exact(80.0))
                .column(Column::remainder().at_least(160.0).clip(true))
                .column(Column::exact(150.0))
                .header(28.0, |mut header| {
                    header.col(|ui| match bulk::select_all(ui, all, any) {
                        Some(true) => selected = blocked.clone(),
                        Some(false) => selected.clear(),
                        None => {}
                    });
                    for heading in [
                        "Program",
                        "Address",
                        "Port",
                        "Attempts",
                        "Last",
                        "Blocked by",
                        "",
                    ] {
                        header.col(|ui| {
                            ui.label(widgets::small(heading));
                        });
                    }
                })
                .body(|body| {
                    body.rows(ROW_HEIGHT, blocked.len(), |mut row| {
                        let entry = &blocked[row.index()];
                        row.col(|ui| {
                            let was = selected.iter().any(|s| s.same_group(entry));
                            let mut on = was;
                            if ui
                                .checkbox(&mut on, "")
                                .on_hover_text("Select for a bulk action")
                                .changed()
                            {
                                if on {
                                    selected.push(entry.clone());
                                } else {
                                    selected.retain(|s| !s.same_group(entry));
                                }
                            }
                        });
                        row.col(|ui| {
                            match &entry.program {
                                Some(p) => widgets::program_icon(ui, p.as_path()),
                                None => widgets::program_icon(ui, entry.name().as_str()),
                            }
                            let label =
                                ui.add(egui::Label::new(entry.name()).selectable(false).truncate());
                            if let Some(p) = &entry.program {
                                label.on_hover_text(p.display().to_string());
                            }
                        });
                        row.col(|ui| {
                            let way = if entry.outbound { "to" } else { "from" };
                            let text = entry
                                .remote
                                .map_or_else(|| "–".to_owned(), |ip| format!("{way} {ip}"));
                            ui.add(
                                egui::Label::new(RichText::new(text).monospace().size(12.5))
                                    .selectable(true)
                                    .truncate(),
                            );
                        });
                        row.col(|ui| {
                            let proto = entry.protocol_label();
                            let text = match (entry.port, proto.is_empty()) {
                                (0, _) => proto.to_owned(),
                                (p, true) => p.to_string(),
                                (p, false) => format!("{p} {proto}"),
                            };
                            ui.label(RichText::new(text).color(theme::muted()))
                                .on_hover_text(if entry.outbound {
                                    "Port on the other computer"
                                } else {
                                    "Port on this PC"
                                });
                        });
                        row.col(|ui| {
                            ui.label(entry.count.to_string());
                        });
                        row.col(|ui| {
                            ui.label(
                                RichText::new(format::age(now.saturating_sub(entry.last)))
                                    .color(theme::muted()),
                            );
                        });
                        row.col(|ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(cause_text(entry.cause, &file))
                                        .color(theme::muted()),
                                )
                                .selectable(false)
                                .truncate(),
                            );
                        });
                        row.col(|ui| match (entry.cause, allow_rule_for(entry, &file)) {
                            (Cause::BlockAll, _) => {
                                if ui.small_button("Undo block all").clicked() {
                                    undo_block_all = true;
                                }
                            }
                            (_, Some(rule)) => {
                                if ui
                                    .small_button(RichText::new("Allow this").color(allow()))
                                    .on_hover_text(rule.summary())
                                    .clicked()
                                {
                                    add = Some(rule);
                                }
                            }
                            (Cause::Rule(id), None)
                                if file.rule(id).is_some_and(|r| r.enabled)
                                    && ui
                                        .small_button("Turn rule off")
                                        .on_hover_text(
                                            "An exception would not win over this rule, so turn \
                                             the rule itself off.",
                                        )
                                        .clicked() =>
                            {
                                turn_off = Some(id);
                            }
                            _ => {}
                        });
                    });
                });
        });

        self.firewall_page.selected_blocked = selected;
        if let Some(rule) = add {
            self.firewall_add(rule, true);
        }
        let Some(fw) = self.firewall_handle() else {
            return;
        };
        if let Some(program) = forget {
            fw.forget_blocked(&program);
        }
        if let Some(id) = turn_off {
            fw.set_enabled(id, false);
        }
        if undo_block_all {
            fw.set_block_all(false);
        }
        if clear {
            fw.clear_log();
        }
        self.firewall_page.loaded = None;
    }

    fn firewall_temporary(&mut self, ui: &mut Ui) {
        let now = App::wall_clock();
        let rules: Vec<Rule> = self
            .firewall_page
            .file
            .rules
            .iter()
            .filter(|r| r.lifetime.temporary())
            .cloned()
            .collect();
        let mut end = None;
        let mut keep = None;
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section(
                ui,
                "Temporary rules",
                "Rules that end by themselves. Timed rules end on the minute while Wiresight \
                 runs; if it is closed then, they end when it next starts. All of them end \
                 when Windows restarts, except \"Until Wiresight closes\", which ends sooner.",
            );
            if rules.is_empty() {
                ui.label(widgets::muted(
                    "None. Right-click a program in Processes and choose \"Block for 1 hour\".",
                ));
                return;
            }
            egui::Grid::new("fw-temporary")
                .num_columns(4)
                .spacing([18.0, 10.0])
                .show(ui, |ui| {
                    for rule in &rules {
                        action_badge(ui, rule.action);
                        ui.horizontal(|ui| {
                            if let Some(p) = &rule.program {
                                widgets::program_icon(ui, p.as_path());
                            }
                            ui.label(rule.summary());
                        });
                        let text = RichText::new(lasts(rule.lifetime, now));
                        ui.label(if rule.enabled {
                            text.color(theme::accent())
                        } else {
                            text.color(theme::faint())
                        });
                        ui.horizontal(|ui| {
                            if ui.small_button("End now").clicked() {
                                end = Some(rule.id);
                            }
                            if ui
                                .small_button("Keep for good")
                                .on_hover_text("Make it a normal rule that lasts until removed")
                                .clicked()
                            {
                                keep = Some(rule.id);
                            }
                        });
                        ui.end_row();
                    }
                });
        });
        let Some(fw) = self.firewall_handle() else {
            return;
        };
        if let Some(id) = end {
            fw.remove_rule(id);
        }
        if let Some(id) = keep {
            fw.update(|file| {
                if let Some(rule) = file.rule_mut(id) {
                    rule.lifetime = Lifetime::Always;
                }
            });
        }
        if end.is_some() || keep.is_some() {
            self.firewall_page.loaded = None;
        }
    }

    fn firewall_ranking(&mut self, ui: &mut Ui) {
        let builtins = self
            .firewall_handle()
            .map(Firewall::builtin_rules)
            .unwrap_or_default();
        let lockdown = self.firewall_page.file.mode == Mode::Lockdown;
        ui.columns(2, |columns| {
            card(&mut columns[0], |ui| {
                ui.set_min_width(ui.available_width());
                section(
                    ui,
                    "How rules are ranked",
                    "When several rules match a connection, the first one in this order decides:",
                );
                for (i, text) in PRECEDENCE_TEXT.iter().enumerate() {
                    ui.horizontal_top(|ui| {
                        ui.label(widgets::strong(format!("{}.", i + 1)));
                        wrap(ui, *text);
                    });
                }
                ui.add_space(6.0);
                wrap(
                    ui,
                    widgets::small(
                        "The Order column of the rules list shows the result. Under the hood \
                         each rule becomes Windows Filtering Platform filters in Wiresight's \
                         own sublayer, weighted in this order.",
                    ),
                );
            });
            card(&mut columns[1], |ui| {
                ui.set_min_width(ui.available_width());
                section(
                    ui,
                    "Always allowed in lockdown",
                    if lockdown {
                        "So Windows keeps working. Change these in Settings › Firewall."
                    } else {
                        "Used when lockdown is on. Change these in Settings › Firewall."
                    },
                );
                let mut shown: Vec<Builtin> = Vec::new();
                for (builtin, _) in &builtins {
                    if shown.contains(builtin) {
                        continue;
                    }
                    shown.push(*builtin);
                    ui.horizontal(|ui| {
                        widgets::dot(ui, allow());
                        ui.label(builtin.label()).on_hover_text(builtin.explain());
                    });
                }
                for builtin in Builtin::ALL.iter().filter(|b| !shown.contains(b)) {
                    ui.horizontal(|ui| {
                        widgets::dot(ui, theme::faint());
                        ui.label(RichText::new(builtin.label()).color(theme::faint()))
                            .on_hover_text(format!("Off. {}", builtin.explain()));
                    });
                }
                ui.horizontal(|ui| {
                    widgets::dot(ui, allow());
                    ui.label("Traffic that stays on this PC");
                });
            });
        });
        ui.add_space(8.0);
        self.firewall_tester(ui);
    }

    fn firewall_tester(&mut self, ui: &mut Ui) {
        let snapshot = self.snapshot.clone();
        let programs = running_programs(&snapshot);
        let page = &mut self.firewall_page;
        let file = page.file.clone();
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section(
                ui,
                "Check a connection",
                "See which rule would decide, without sending anything.",
            );
            let t = &mut page.tester;
            egui::Grid::new("fw-tester")
                .num_columns(2)
                .spacing([14.0, 8.0])
                .show(ui, |ui| {
                    ui.label(widgets::muted("Program"));
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut t.program)
                                .hint_text("Full path, or pick one")
                                .desired_width(360.0),
                        );
                        program_picker(ui, "fw-tester-pick", &programs, &mut t.program);
                    });
                    ui.end_row();
                    ui.label(widgets::muted("Address"));
                    ui.add(
                        egui::TextEdit::singleline(&mut t.address)
                            .hint_text("1.2.3.4")
                            .desired_width(200.0),
                    );
                    ui.end_row();
                    ui.label(widgets::muted("Port"));
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut t.port).desired_width(70.0));
                        for p in [Protocol::Tcp, Protocol::Udp] {
                            ui.selectable_value(&mut t.protocol, p, p.label());
                        }
                        ui.add_space(10.0);
                        ui.selectable_value(&mut t.outbound, true, "Going out");
                        ui.selectable_value(&mut t.outbound, false, "Coming in");
                    });
                    ui.end_row();
                });
            let program = t.program.trim().trim_matches('"');
            let program = (!program.is_empty()).then(|| PathBuf::from(program));
            let remote = t.address.trim().parse::<IpAddr>().ok();
            let port = t.port.trim().parse::<u16>().unwrap_or(0);
            if remote.is_none() && !t.address.trim().is_empty() {
                ui.label(widgets::small("That is not an IP address.").color(theme::warning()));
                return;
            }
            let attempt = Attempt {
                program: program.as_deref(),
                remote,
                remote_port: if t.outbound { port } else { 0 },
                local_port: if t.outbound { 0 } else { port },
                protocol: t.protocol.number().unwrap_or(0),
                outbound: t.outbound,
            };
            let loopback = remote.is_some_and(|ip| ip.is_loopback());
            let Some(fw) = &page.firewall else { return };
            let (action, cause) = fw.decide(&attempt, loopback);
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                action_badge(ui, action);
                ui.label(match cause {
                    None if loopback => {
                        "Traffic on this PC is never blocked by Wiresight.".to_owned()
                    }
                    None => "No Wiresight rule matches, so Wiresight lets it through.".to_owned(),
                    Some(cause) => cause_text(cause, &file),
                });
            });
        });
    }

    /// This feature's section of Settings.
    pub(crate) fn firewall_settings(&mut self, ui: &mut Ui) {
        section(
            ui,
            "Firewall",
            "Wiresight's firewall works through the Windows Filtering Platform, alongside \
             Windows Defender Firewall. Changing it needs administrator rights.",
        );
        let mut emergency = false;
        let config = &mut self.prefs.firewall;
        ui.add_space(4.0);
        ui.label(widgets::strong("Mode when Wiresight starts"));
        for mode in StartMode::ALL {
            ui.radio_value(&mut config.start_mode, mode, mode.label());
        }

        ui.add_space(10.0);
        ui.label(widgets::strong("Always allowed in lockdown"));
        wrap(
            ui,
            widgets::small(
                "Exceptions that keep Windows working when everything else must ask first. \
                 Turning them off is stricter and can break things.",
            ),
        );
        let allow = &mut config.lockdown_allow;
        let mut wiresight = true;
        ui.add_enabled(
            false,
            egui::Checkbox::new(&mut wiresight, Builtin::Wiresight.label()),
        )
        .on_disabled_hover_text(Builtin::Wiresight.explain());
        for (flag, builtin) in [
            (&mut allow.dns, Builtin::Dns),
            (&mut allow.dhcp, Builtin::Dhcp),
            (&mut allow.time, Builtin::Time),
            (&mut allow.network_check, Builtin::NetworkCheck),
            (&mut allow.file_sharing, Builtin::FileSharing),
            (&mut allow.windows_services, Builtin::WindowsServices),
        ] {
            ui.checkbox(flag, builtin.label())
                .on_hover_text(builtin.explain());
        }

        ui.add_space(10.0);
        ui.label(widgets::strong("Blocked connections"));
        ui.checkbox(
            &mut config.log_blocked,
            "Keep a list of connections Wiresight blocks",
        )
        .on_hover_text(
            "Uses Windows' own record of blocked connections. Needs administrator rights.",
        );
        ui.add_enabled_ui(config.log_blocked, |ui| {
            ui.horizontal(|ui| {
                ui.label(widgets::muted("Keep each entry for"));
                ui.add(
                    egui::DragValue::new(&mut config.log_hours)
                        .range(1..=Config::MAX_LOG_HOURS)
                        .suffix(" hours"),
                );
            });
            ui.checkbox(
                &mut config.notify_new_program,
                "In lockdown, tell me when a new program wants to go online",
            );
            ui.checkbox(
                &mut config.notify_blocked,
                "Tell me about every new kind of blocked connection",
            );
        });

        ui.add_space(10.0);
        ui.label(widgets::strong("Learning mode"));
        wrap(
            ui,
            widgets::small(
                "Learning mode adds an Allow rule for each program that goes online while it \
                 runs, then can switch to lockdown. Start it on the Firewall page.",
            ),
        );
        ui.horizontal(|ui| {
            ui.label(widgets::muted("Learn for"));
            ui.add(
                egui::DragValue::new(&mut config.learn_minutes)
                    .range(5..=wiresight_collect::firewall::store::MAX_LEARN_MINUTES)
                    .suffix(" minutes"),
            );
        });
        ui.checkbox(
            &mut config.learn_then_lockdown,
            "Switch to lockdown when learning ends",
        );

        ui.add_space(10.0);
        ui.label(widgets::strong("Extra blocking"));
        ui.checkbox(
            &mut config.block_malware_ports,
            "Block ports known to be used by old malware",
        )
        .on_hover_text(
            "About 300 TCP and UDP ports that trojans and backdoors were known to use, in and \
             out, from TinyWall's list. Ports that common programs also use were left out. \
             Mostly of historical interest: modern malware uses ordinary web ports. A narrower \
             Allow rule for a program still wins.",
        );
        wrap(
            ui,
            widgets::small(
                "Threat lists (downloaded lists of dangerous addresses) are set up on the \
                 Firewall page under Threat lists. They are off until you turn one on.",
            ),
        );

        ui.add_space(10.0);
        ui.label(widgets::strong("Safety"));
        ui.checkbox(
            &mut config.confirm_system,
            "Ask before blocking a program that ships with Windows",
        );
        ui.checkbox(
            &mut config.guard_rules_file,
            "Put Wiresight's rules back if another program changes the rules file",
        )
        .on_hover_text(
            "Checked every minute. You are told either way. Turn this off if you edit the file \
             by hand.",
        );
        ui.checkbox(
            &mut config.watch_hosts,
            "Tell me when the Windows hosts file changes",
        )
        .on_hover_text(
            "The hosts file can send a website's name to a different address. Malware sometimes \
             changes it. Wiresight only reads it, once a minute; it never changes it.",
        );
        self.firewall_ask_settings(ui);
        self.firewall_cleanup_settings(ui);
        self.firewall_transfer_settings(ui);
        self.crowdsec_settings(ui);
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(6.0);
        ui.label(widgets::strong("Emergency stop"));
        if ui
            .button(RichText::new("Remove all Wiresight rules from Windows").color(block()))
            .clicked()
        {
            emergency = true;
        }
        wrap(
            ui,
            widgets::small(
                "Emergency stop. Also available without the window: run \
                 \"wiresight --firewall-off\" as administrator.",
            ),
        );
        if let Some(dir) = wiresight_collect::data_dir() {
            ui.add_space(4.0);
            wrap(
                ui,
                widgets::small(format!(
                    "Rules are kept in {}. Rules marked \"Always\" and lockdown are also kept by \
                     Windows, so they stay in force while Wiresight is closed and after a restart.",
                    dir.join("firewall-rules.json").display()
                )),
            );
        }
        if emergency {
            self.firewall_page.confirm = Some(Confirm::Emergency);
        }
    }
}

fn lifetime_order(lifetime: Lifetime) -> (u8, u64) {
    match lifetime {
        Lifetime::Until(end) => (0, end),
        Lifetime::WhileOpen => (1, 0),
        Lifetime::UntilReboot { .. } => (2, 0),
        Lifetime::Always => (3, 0),
    }
}

/// A menu of running programs that fills `target` with the chosen path.
fn program_picker(ui: &mut Ui, id: &str, programs: &[(String, PathBuf)], target: &mut String) {
    egui::ComboBox::from_id_salt(id)
        .selected_text("Running programs")
        .width(170.0)
        .height(360.0)
        .show_ui(ui, |ui| {
            for (name, path) in programs {
                let text = path.display().to_string();
                let picked = ui
                    .horizontal(|ui| {
                        widgets::program_icon(ui, path.as_path());
                        ui.selectable_label(target.eq_ignore_ascii_case(&text), name.as_str())
                    })
                    .inner;
                if picked.on_hover_text(&text).clicked() {
                    *target = text;
                }
            }
        });
}

/// The fields of the add/edit form: simple ones first, details folded
/// away under "Advanced".
fn form_fields(ui: &mut Ui, form: &mut Form, snapshot: &Snapshot, now: u64) {
    let programs = running_programs(snapshot);
    egui::Grid::new("fw-form")
        .num_columns(2)
        .spacing([14.0, 10.0])
        .show(ui, |ui| {
            ui.label(widgets::muted("Action"));
            ui.horizontal(|ui| {
                ui.selectable_value(
                    &mut form.action,
                    Action::Block,
                    RichText::new("Block").color(block()),
                );
                ui.selectable_value(
                    &mut form.action,
                    Action::Allow,
                    RichText::new("Allow").color(allow()),
                );
            });
            ui.end_row();

            ui.label(widgets::muted("Applies to"));
            egui::ComboBox::from_id_salt("fw-form-what")
                .selected_text(form.what.label())
                .width(240.0)
                .show_ui(ui, |ui| {
                    for what in What::ALL {
                        ui.selectable_value(&mut form.what, what, what.label());
                    }
                });
            ui.end_row();

            if form.what.has_program() {
                ui.label(widgets::muted("Program"));
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut form.program)
                            .hint_text(r"C:\Program Files\App\app.exe")
                            .desired_width(300.0),
                    );
                    program_picker(ui, "fw-form-pick", &programs, &mut form.program);
                });
                ui.end_row();
            }
            if form.what.has_address() {
                ui.label(widgets::muted("Address"));
                ui.add(
                    egui::TextEdit::singleline(&mut form.address)
                        .hint_text("1.2.3.4, 10.0.0.0/8, local network, country RU, AS13335…")
                        .desired_width(300.0),
                )
                .on_hover_text(
                    "An address (1.2.3.4), a network (10.0.0.0/8) or a range \
                     (1.2.3.4-1.2.3.50).\n\
                     \"local network\": your router, printers, NAS and other PCs at home or \
                     work. \"internet\": everything else. \"this PC\": connections that never \
                     leave this PC.\n\
                     \"country RU\", \"continent EU\" or \"AS13335\" (a network owner): from the \
                     address databases under Settings › Address lookup.\n\
                     A host name: example.com, .example.com (with its subdomains) or \
                     *.example.com.",
                );
                ui.end_row();
                if let Ok(remote) = Remote::parse(&form.address)
                    && remote.needs_expansion()
                {
                    ui.label("");
                    ui.add(
                        egui::Label::new(widgets::small(match remote {
                            Remote::Domain(_) => {
                                "Host names are matched through Windows' DNS cache, refreshed \
                                 every minute: the rule covers the addresses this PC has looked \
                                 the name up to. The first connection after a new lookup may get \
                                 through, and a program that finds addresses another way is not \
                                 covered."
                            }
                            Remote::Asn(_) => {
                                "Uses the network owner database (Settings › Address lookup). \
                                 Without it the rule is saved but not in force."
                            }
                            _ => {
                                "Uses the location database (Settings › Address lookup). \
                                 Without it the rule is saved but not in force. Locations of \
                                 addresses are estimates."
                            }
                        }))
                        .wrap(),
                    );
                    ui.end_row();
                }
            }
            if form.what == What::Port {
                ui.label(widgets::muted("Port"));
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut form.port)
                            .hint_text("445, or 8000-8100")
                            .desired_width(140.0),
                    );
                    ui.selectable_value(&mut form.direction, Direction::Outbound, "Going out")
                        .on_hover_text("A port on the other computer, such as 443 for websites");
                    ui.selectable_value(&mut form.direction, Direction::Inbound, "Coming in")
                        .on_hover_text("A port on this PC that others connect to");
                });
                ui.end_row();
            }

            ui.label(widgets::muted("How long"));
            let current = match form.length {
                Length::Unchanged => format!("Keep: {}", lasts(form.old_lifetime, now)),
                other => LENGTHS
                    .iter()
                    .find(|(l, _)| *l == other)
                    .map_or_else(String::new, |(_, label)| (*label).to_owned()),
            };
            egui::ComboBox::from_id_salt("fw-form-length")
                .selected_text(current)
                .width(240.0)
                .show_ui(ui, |ui| {
                    if form.id != 0 {
                        ui.selectable_value(
                            &mut form.length,
                            Length::Unchanged,
                            format!("Keep: {}", lasts(form.old_lifetime, now)),
                        );
                    }
                    for (length, label) in LENGTHS {
                        ui.selectable_value(&mut form.length, length, label);
                    }
                });
            ui.end_row();

            ui.label(widgets::muted("Note"));
            ui.add(
                egui::TextEdit::singleline(&mut form.note)
                    .hint_text("Optional: why this rule exists")
                    .desired_width(300.0),
            );
            ui.end_row();
        });

    egui::CollapsingHeader::new("Advanced")
        .id_salt("fw-form-advanced")
        .default_open(
            form.what == What::Port
                || form.protocol != Protocol::Any
                || form.direction != Direction::Outbound
                || !form.remote_ports.is_empty()
                || !form.local_ports.is_empty(),
        )
        .show(ui, |ui| {
            egui::Grid::new("fw-form-advanced-grid")
                .num_columns(2)
                .spacing([14.0, 10.0])
                .show(ui, |ui| {
                    ui.label(widgets::muted("Direction"));
                    ui.horizontal(|ui| {
                        for d in Direction::ALL {
                            ui.selectable_value(&mut form.direction, d, d.label());
                        }
                    });
                    ui.end_row();
                    ui.label(widgets::muted("Protocol"));
                    ui.horizontal(|ui| {
                        for p in Protocol::ALL {
                            ui.selectable_value(&mut form.protocol, p, p.label());
                        }
                    });
                    ui.end_row();
                    let show_remote =
                        form.what != What::Port || form.direction == Direction::Inbound;
                    let show_local =
                        form.what != What::Port || form.direction != Direction::Inbound;
                    if show_remote {
                        ui.label(widgets::muted("Remote ports"))
                            .on_hover_text("Ports on the other computer. Empty means any.");
                        ui.add(
                            egui::TextEdit::singleline(&mut form.remote_ports)
                                .hint_text("Any")
                                .desired_width(200.0),
                        );
                        ui.end_row();
                    }
                    if show_local {
                        ui.label(widgets::muted("Local ports"))
                            .on_hover_text("Ports on this PC. Empty means any.");
                        ui.add(
                            egui::TextEdit::singleline(&mut form.local_ports)
                                .hint_text("Any")
                                .desired_width(200.0),
                        );
                        ui.end_row();
                    }
                    ui.label(widgets::muted("On"));
                    ui.checkbox(&mut form.enabled, "Rule is on");
                    ui.end_row();
                });
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_network_only_allows_the_lan_and_blocks_the_internet() {
        let program = PathBuf::from(r"C:\Apps\nas-sync.exe");
        let mut rules = lan_only_rules(&program);
        for (i, rule) in rules.iter_mut().enumerate() {
            rule.id = i as u64 + 1;
            assert!(rule.validate().is_ok());
        }
        let builtins = wiresight_collect::firewall::Builtins::default();
        let inputs = wiresight_collect::firewall::plan::Inputs {
            rules: &rules,
            mode: Mode::Normal,
            block_all: false,
            builtins: &builtins,
            self_exe: None,
            windows_dir: Path::new(r"C:\Windows"),
            now: 1,
            boot: None,
            threats: None,
            malware_ports: false,
            profile: None,
            expanded: None,
            paused: false,
        };
        let attempt = |ip: &str| Attempt {
            program: Some(program.as_path()),
            remote: ip.parse().ok(),
            remote_port: 445,
            local_port: 0,
            protocol: 6,
            outbound: true,
        };
        let decide = |ip| wiresight_collect::firewall::plan::decide(&inputs, &attempt(ip), false).0;
        assert_eq!(decide("192.168.1.20"), Action::Allow);
        assert_eq!(decide("fe80::1"), Action::Allow);
        assert_eq!(decide("8.8.8.8"), Action::Block);
        // The form shows the scope as text it can parse back.
        let form = Form::from_rule(&rules[0], true);
        assert_eq!(form.address, "local network");
        assert_eq!(
            form.build(1, None).map(|r| r.remote),
            Ok(Some(Remote::LocalNetwork))
        );
    }

    #[test]
    fn form_round_trips_rules() {
        let rule = Rule {
            id: 5,
            program: Some(PathBuf::from(r"C:\Apps\app.exe")),
            remote: Remote::parse("10.0.0.0/8").ok(),
            remote_ports: parse_ports("443").unwrap_or_default(),
            protocol: Protocol::Tcp,
            direction: Direction::Both,
            note: "x".into(),
            created: 9,
            ..Rule::default()
        };
        let form = Form::from_rule(&rule, true);
        assert_eq!(form.what, What::ProgramAndAddress);
        assert_eq!(form.build(100, None), Ok(rule));
    }

    #[test]
    fn port_form_maps_direction_to_the_right_side() {
        let mut form = Form::new();
        form.what = What::Port;
        form.port = "445".into();
        form.direction = Direction::Inbound;
        let rule = form.build(0, None);
        assert!(
            rule.as_ref()
                .is_ok_and(|r| r.local_ports.len() == 1 && r.remote_ports.is_empty())
        );
        form.direction = Direction::Outbound;
        let rule = form.build(0, None);
        assert!(
            rule.as_ref()
                .is_ok_and(|r| r.remote_ports.len() == 1 && r.local_ports.is_empty())
        );
        form.port.clear();
        assert!(form.build(0, None).is_err());
    }

    #[test]
    fn form_reports_bad_input() {
        let mut form = Form::new();
        assert!(form.build(0, None).is_err());
        form.program = "System".into();
        assert!(
            form.build(0, None)
                .is_ok_and(|r| r.program == Some(PathBuf::from(SYSTEM_PROGRAM)))
        );
        form.what = What::Address;
        form.address = "not an address".into();
        assert!(form.build(0, None).is_err());
        form.length = Length::Minutes(60);
        form.address = "8.8.8.8".into();
        assert!(
            form.build(1000, None)
                .is_ok_and(|r| r.lifetime == Lifetime::Until(4600))
        );
    }

    #[test]
    fn guesses_ports_for_menus() {
        let socket = |local: &str, remote: Option<&str>| Socket {
            protocol: SocketProtocol::Tcp,
            local: local.parse().unwrap_or_else(|_| ([0, 0, 0, 0], 0).into()),
            remote: remote.and_then(|r| r.parse().ok()),
            state: None,
            pid: 1,
        };
        assert_eq!(port_guess(&socket("0.0.0.0:445", None)), Some((445, true)));
        assert_eq!(port_guess(&socket("127.0.0.1:445", None)), None);
        assert_eq!(
            port_guess(&socket("192.168.1.2:51000", Some("1.1.1.1:443"))),
            Some((443, false))
        );
        assert_eq!(
            port_guess(&socket("192.168.1.2:3389", Some("1.1.1.1:52000"))),
            Some((3389, true))
        );
    }

    #[test]
    fn allow_this_only_offers_winning_exceptions() {
        let mut file = RuleFile::default();
        let broad = file.add(
            Rule {
                program: Some(PathBuf::from(r"C:\a.exe")),
                ..Rule::default()
            },
            1,
        );
        let narrow = file.add(
            Rule {
                program: Some(PathBuf::from(r"C:\a.exe")),
                remote: Remote::parse("1.1.1.1").ok(),
                remote_ports: parse_ports("443").unwrap_or_default(),
                protocol: Protocol::Tcp,
                ..Rule::default()
            },
            1,
        );
        let entry = |cause| Blocked {
            program: Some(PathBuf::from(r"C:\a.exe")),
            remote: "1.1.1.1".parse().ok(),
            port: 443,
            protocol: 6,
            outbound: true,
            first: 1,
            last: 1,
            count: 1,
            cause,
        };
        let exception = allow_rule_for(&entry(Cause::Rule(broad)), &file);
        assert!(exception.is_some_and(|r| r.specificity() == 4));
        assert!(allow_rule_for(&entry(Cause::Rule(narrow)), &file).is_none());
        assert!(
            allow_rule_for(&entry(Cause::Lockdown), &file)
                .is_some_and(|r| r.action == Action::Allow && r.remote.is_none())
        );
        assert!(allow_rule_for(&entry(Cause::BlockAll), &file).is_none());
    }
}
