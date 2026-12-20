//! Per-program settings: a program's default action and what it may
//! reach, turned into ordinary rules marked as program settings. They show
//! in the rule list and the tester like any other rule; changing the
//! settings replaces them.

use std::path::Path;

use super::rule::{
    Action, Direction, Lifetime, Origin, ProgramSetting, Remote, Rule, same_program,
};
use super::store::RuleFile;

/// What a program does when no narrower rule decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DefaultAction {
    /// Whatever the firewall mode says.
    #[default]
    Mode,
    Allow,
    Block,
    /// Hold it back and ask (see Ask to connect).
    Ask,
}

impl DefaultAction {
    pub const ALL: [DefaultAction; 4] = [
        DefaultAction::Mode,
        DefaultAction::Allow,
        DefaultAction::Block,
        DefaultAction::Ask,
    ];

    pub fn label(self) -> &'static str {
        match self {
            DefaultAction::Mode => "Follow the firewall mode",
            DefaultAction::Allow => "Allow",
            DefaultAction::Block => "Block",
            DefaultAction::Ask => "Ask me",
        }
    }
}

/// One program's settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Settings {
    pub default: DefaultAction,
    pub block_internet: bool,
    pub block_local: bool,
    /// Connections that stay on this PC (loopback).
    pub block_this_pc: bool,
    pub block_incoming: bool,
}

impl Settings {
    /// Nothing set: no rules.
    pub fn is_empty(&self) -> bool {
        *self == Settings::default()
    }
}

fn is_setting_for(rule: &Rule, program: &Path) -> bool {
    matches!(rule.origin, Origin::ProgramSetting(_))
        && rule
            .program
            .as_deref()
            .is_some_and(|p| same_program(p, program))
}

/// The settings `program` has now, read back from its marked rules.
pub fn settings_of(rules: &[Rule], program: &Path) -> Settings {
    let mut out = Settings::default();
    for rule in rules.iter().filter(|r| is_setting_for(r, program)) {
        let Origin::ProgramSetting(kind) = rule.origin else {
            continue;
        };
        match kind {
            ProgramSetting::DefaultAllow => out.default = DefaultAction::Allow,
            ProgramSetting::DefaultBlock => out.default = DefaultAction::Block,
            ProgramSetting::DefaultAsk => out.default = DefaultAction::Ask,
            ProgramSetting::BlockInternet => out.block_internet = true,
            ProgramSetting::BlockLocal => out.block_local = true,
            ProgramSetting::BlockThisPc => out.block_this_pc = true,
            ProgramSetting::BlockIncoming => out.block_incoming = true,
        }
    }
    out
}

/// The rules that carry `settings` for `program`.
///
/// The default is a rule about the program alone; the "block" settings
/// name a place or a direction as well, so they are more specific and win
/// over an Allow default.
pub fn rules_for(program: &Path, settings: &Settings) -> Vec<Rule> {
    let rule = |kind, action, remote, direction, note: &str| Rule {
        action,
        program: Some(program.to_path_buf()),
        remote,
        direction,
        lifetime: Lifetime::Always,
        note: note.to_owned(),
        origin: Origin::ProgramSetting(kind),
        ..Rule::default()
    };
    let mut out = Vec::new();
    match settings.default {
        DefaultAction::Mode => {}
        DefaultAction::Allow => out.push(rule(
            ProgramSetting::DefaultAllow,
            Action::Allow,
            None,
            Direction::Outbound,
            "Program setting: allowed by default",
        )),
        DefaultAction::Block => out.push(rule(
            ProgramSetting::DefaultBlock,
            Action::Block,
            None,
            Direction::Both,
            "Program setting: blocked by default",
        )),
        DefaultAction::Ask => out.push(rule(
            ProgramSetting::DefaultAsk,
            Action::Block,
            None,
            Direction::Outbound,
            "Program setting: ask before it connects",
        )),
    }
    if settings.block_internet {
        out.push(rule(
            ProgramSetting::BlockInternet,
            Action::Block,
            Some(Remote::Internet),
            Direction::Both,
            "Program setting: no internet",
        ));
    }
    if settings.block_local {
        out.push(rule(
            ProgramSetting::BlockLocal,
            Action::Block,
            Some(Remote::LocalNetwork),
            Direction::Both,
            "Program setting: no local network",
        ));
    }
    if settings.block_this_pc {
        out.push(rule(
            ProgramSetting::BlockThisPc,
            Action::Block,
            Some(Remote::ThisPc),
            Direction::Both,
            "Program setting: no connections within this PC",
        ));
    }
    if settings.block_incoming {
        out.push(rule(
            ProgramSetting::BlockIncoming,
            Action::Block,
            None,
            Direction::Inbound,
            "Program setting: no incoming connections",
        ));
    }
    out
}

/// Replace `program`'s setting rules with those for `settings`. Returns
/// the IDs of the rules removed and added.
pub fn apply(
    file: &mut RuleFile,
    program: &Path,
    settings: &Settings,
    now: u64,
) -> (Vec<u64>, Vec<u64>) {
    let removed: Vec<u64> = file
        .rules
        .iter()
        .filter(|r| is_setting_for(r, program))
        .map(|r| r.id)
        .collect();
    file.rules.retain(|r| !is_setting_for(r, program));
    let added = file.add_all(rules_for(program, settings), now);
    (removed, added)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::plan::{Builtins, Cause, Inputs, decide};
    use crate::firewall::rule::Attempt;
    use std::path::PathBuf;

    fn attempt<'a>(program: &'a Path, ip: &str, outbound: bool) -> Attempt<'a> {
        Attempt {
            program: Some(program),
            remote: ip.parse().ok(),
            remote_port: 443,
            local_port: 50_000,
            protocol: 6,
            outbound,
        }
    }

    #[test]
    fn settings_round_trip_through_rules() {
        let app = PathBuf::from(r"C:\Apps\game.exe");
        let mut file = RuleFile::default();
        let other = file.add(
            Rule {
                program: Some(app.clone()),
                ..Rule::default()
            },
            0,
        );
        let settings = Settings {
            default: DefaultAction::Allow,
            block_internet: false,
            block_local: true,
            block_this_pc: true,
            block_incoming: true,
        };
        let (removed, added) = apply(&mut file, &app, &settings, 5);
        assert!(removed.is_empty());
        assert_eq!(added.len(), 4);
        assert_eq!(settings_of(&file.rules, &app), settings);
        assert!(
            file.rules
                .iter()
                .all(|r| r.validate().is_ok() && r.lifetime == Lifetime::Always)
        );
        // Same program, other spelling of the path.
        let upper = PathBuf::from(r"C:\APPS\GAME.EXE");
        assert_eq!(settings_of(&file.rules, &upper), settings);

        // Changing the settings replaces only the marked rules.
        let (removed, added) = apply(&mut file, &app, &Settings::default(), 6);
        assert_eq!((removed.len(), added.len()), (4, 0));
        assert_eq!(file.rules.len(), 1);
        assert_eq!(file.rules[0].id, other);
        assert!(Settings::default().is_empty());
    }

    #[test]
    fn block_settings_win_over_an_allow_default() {
        let app = PathBuf::from(r"C:\Apps\game.exe");
        let rules: Vec<Rule> = rules_for(
            &app,
            &Settings {
                default: DefaultAction::Allow,
                block_internet: true,
                ..Settings::default()
            },
        )
        .into_iter()
        .enumerate()
        .map(|(i, r)| Rule {
            id: i as u64 + 1,
            ..r
        })
        .collect();
        let builtins = Builtins::default();
        let dir = PathBuf::from(r"C:\Windows");
        let inputs = Inputs {
            mode: crate::firewall::plan::Mode::Lockdown,
            ..Inputs::new(&rules, &builtins, &dir)
        };
        assert_eq!(
            decide(&inputs, &attempt(&app, "192.168.1.20", true), false),
            (Action::Allow, Some(Cause::Rule(1)))
        );
        assert_eq!(
            decide(&inputs, &attempt(&app, "8.8.8.8", true), false),
            (Action::Block, Some(Cause::Rule(2)))
        );
        let incoming = rules_for(
            &app,
            &Settings {
                block_incoming: true,
                ..Settings::default()
            },
        );
        assert_eq!(incoming.len(), 1);
        assert_eq!(incoming[0].direction, Direction::Inbound);
    }
}
