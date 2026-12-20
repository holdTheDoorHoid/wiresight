//! A program's firewall status in a word, and quick changes to it, for
//! lists outside the Firewall page such as Usage.

use super::*;
use wiresight_collect::firewall::program::{DefaultAction, settings_of};

/// Where a program stands with the firewall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Access {
    /// What the rules do with it going out to the internet.
    pub action: Action,
    /// Its own setting, if any.
    pub default: DefaultAction,
}

impl Access {
    pub fn label(self) -> &'static str {
        match (self.default, self.action) {
            (DefaultAction::Ask, _) => "Ask",
            (_, Action::Allow) => "Allowed",
            (_, Action::Block) => "Blocked",
        }
    }
}

/// An internet address used to ask the rules about "going online".
const SAMPLE_REMOTE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));

impl App {
    /// Whether `program` may go online, or `None` when the firewall is not
    /// running (it needs administrator rights).
    pub(crate) fn program_access(&self, program: &Path) -> Option<Access> {
        let fw = self.firewall_page.firewall.as_ref()?;
        let default = settings_of(&self.firewall_page.file.rules, program).default;
        let attempt = Attempt {
            program: Some(program),
            remote: Some(SAMPLE_REMOTE),
            remote_port: 443,
            local_port: 0,
            protocol: 6,
            outbound: true,
        };
        let (action, _) = fw.decide(&attempt, false);
        Some(Access { action, default })
    }

    /// Give `program` its own default: allow, block, ask, or follow the
    /// mode. Other rules for it stay.
    pub(crate) fn set_program_default(&mut self, program: &Path, default: DefaultAction) {
        let page = &mut self.firewall_page;
        let Some(fw) = &page.firewall else {
            self.notify("The firewall needs administrator rights");
            return;
        };
        let mut settings = settings_of(&page.file.rules, program);
        settings.default = default;
        fw.set_program_settings(program, settings);
        if default == DefaultAction::Allow {
            fw.forget_blocked(program);
        }
        page.loaded = None;
        let name = program_name(program);
        self.notify(match default {
            DefaultAction::Allow => format!("{name} is allowed"),
            DefaultAction::Block => format!("{name} is blocked"),
            DefaultAction::Ask => format!("You will be asked about {name}"),
            DefaultAction::Mode => format!("{name} follows the firewall mode"),
        });
    }
}
