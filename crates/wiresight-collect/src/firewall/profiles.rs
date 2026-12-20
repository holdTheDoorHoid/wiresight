//! Application profiles: the network access well-known programs and parts
//! of Windows need, offered as ready-made Allow rules, plus the "malware
//! ports" list.
//!
//! Much of this data is adapted from TinyWall's application database and
//! port blocklist (<https://github.com/pylorak/TinyWall>, files under
//! `TinyWall/Database/`), © Károly Pados, licensed GPL-3.0, which is
//! compatible with Wiresight's GPL-3.0-or-later. TinyWall's profiles were
//! rewritten here as plain data; programs it has no profile for (marked
//! [`Source::Wiresight`]) were added by Wiresight. See README.md.

use std::path::{Path, PathBuf};

use super::rule::{
    Action, Direction, MAX_PORT_RANGES, Origin, PortRange, Protocol, Remote, Rule, SYSTEM_PROGRAM,
};

/// Where a profile's data comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Adapted from TinyWall's database.
    TinyWall,
    /// Added by Wiresight.
    Wiresight,
}

/// Which program a grant is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    /// The program the profile was matched to.
    Matched,
    /// The Windows service host, `System32\svchost.exe`.
    Svchost,
    /// The Windows kernel.
    System,
    /// A program inside the Windows folder, such as `System32\mstsc.exe`.
    InWindows(&'static str),
}

/// One permission in a profile; becomes one Allow rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub who: Who,
    pub protocol: Protocol,
    pub direction: Direction,
    /// Inclusive ranges; empty means any port.
    pub remote_ports: &'static [(u16, u16)],
    pub local_ports: &'static [(u16, u16)],
    /// Only to and from the local network.
    pub lan_only: bool,
}

const fn out(who: Who, protocol: Protocol, remote_ports: &'static [(u16, u16)]) -> Grant {
    Grant {
        who,
        protocol,
        direction: Direction::Outbound,
        remote_ports,
        local_ports: &[],
        lan_only: false,
    }
}

const fn lan(
    who: Who,
    protocol: Protocol,
    direction: Direction,
    local_ports: &'static [(u16, u16)],
    remote_ports: &'static [(u16, u16)],
) -> Grant {
    Grant {
        who,
        protocol,
        direction,
        remote_ports,
        local_ports,
        lan_only: true,
    }
}

/// A known program or part of Windows and what it needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    pub id: &'static str,
    pub name: &'static str,
    /// What it allows, in plain words.
    pub explain: &'static str,
    /// Executable file names (lower case) that this profile is for. Empty
    /// for Windows exceptions, which name their programs in the grants.
    pub programs: &'static [&'static str],
    /// Part of the signer's name that real copies are signed by; a program
    /// with a matching file name but another signer is only a name match.
    pub publishers: &'static [&'static str],
    pub grants: &'static [Grant],
    /// Suggested for most PCs when lockdown is on.
    pub recommended: bool,
    pub source: Source,
}

const ANY: &[(u16, u16)] = &[];
const WEB: &[(u16, u16)] = &[(80, 80), (443, 443)];

/// Programs, matched by file name (and checked by signer).
pub const APP_PROFILES: [Profile; 17] = [
    Profile {
        id: "firefox",
        name: "Mozilla Firefox",
        explain: "Web browser: connects out on any port (TCP and UDP, for HTTP/3).",
        programs: &["firefox.exe", "plugin-container.exe"],
        publishers: &["Mozilla"],
        grants: &[out(Who::Matched, Protocol::Any, ANY)],
        recommended: false,
        source: Source::TinyWall,
    },
    Profile {
        id: "chrome",
        name: "Google Chrome",
        explain: "Web browser: connects out on any port (TCP and UDP, for HTTP/3).",
        programs: &["chrome.exe"],
        publishers: &["Google"],
        grants: &[out(Who::Matched, Protocol::Any, ANY)],
        recommended: false,
        source: Source::TinyWall,
    },
    Profile {
        id: "edge",
        name: "Microsoft Edge",
        explain: "Web browser and its updater: connect out on any port.",
        programs: &[
            "msedge.exe",
            "microsoftedgeupdate.exe",
            "msedgewebview2.exe",
        ],
        publishers: &["Microsoft"],
        grants: &[out(Who::Matched, Protocol::Any, ANY)],
        recommended: false,
        source: Source::TinyWall,
    },
    Profile {
        id: "brave",
        name: "Brave",
        explain: "Web browser: connects out on any port.",
        programs: &["brave.exe"],
        publishers: &["Brave Software"],
        grants: &[out(Who::Matched, Protocol::Any, ANY)],
        recommended: false,
        source: Source::Wiresight,
    },
    Profile {
        id: "opera",
        name: "Opera",
        explain: "Web browser: connects out on any port.",
        programs: &["opera.exe"],
        publishers: &["Opera"],
        grants: &[out(Who::Matched, Protocol::Any, ANY)],
        recommended: false,
        source: Source::Wiresight,
    },
    Profile {
        id: "thunderbird",
        name: "Mozilla Thunderbird",
        explain: "Mail: connects out on any port (mail servers use many).",
        programs: &["thunderbird.exe"],
        publishers: &["Mozilla"],
        grants: &[out(Who::Matched, Protocol::Any, ANY)],
        recommended: false,
        source: Source::TinyWall,
    },
    Profile {
        id: "outlook",
        name: "Microsoft Outlook",
        explain: "Mail and calendar: connects out on any TCP port.",
        programs: &["outlook.exe", "olk.exe"],
        publishers: &["Microsoft"],
        grants: &[out(Who::Matched, Protocol::Tcp, ANY)],
        recommended: false,
        source: Source::Wiresight,
    },
    Profile {
        id: "steam",
        name: "Steam",
        explain: "Games store and client: connects out on any port, and accepts \
                  connections from the local network for downloads and streaming \
                  between your PCs.",
        programs: &["steam.exe", "steamwebhelper.exe", "gameoverlayui.exe"],
        publishers: &["Valve"],
        grants: &[
            out(Who::Matched, Protocol::Any, ANY),
            lan(Who::Matched, Protocol::Any, Direction::Inbound, ANY, ANY),
        ],
        recommended: false,
        source: Source::TinyWall,
    },
    Profile {
        id: "skype",
        name: "Skype",
        explain: "Calls and chat: connects out on any port.",
        programs: &["skype.exe"],
        publishers: &["Skype", "Microsoft"],
        grants: &[out(Who::Matched, Protocol::Any, ANY)],
        recommended: false,
        source: Source::TinyWall,
    },
    Profile {
        id: "teams",
        name: "Microsoft Teams",
        explain: "Calls and chat: connects out on any port (calls use UDP).",
        programs: &["ms-teams.exe", "teams.exe"],
        publishers: &["Microsoft"],
        grants: &[out(Who::Matched, Protocol::Any, ANY)],
        recommended: false,
        source: Source::Wiresight,
    },
    Profile {
        id: "google-drive",
        name: "Google Drive",
        explain: "File sync: connects out over TCP.",
        programs: &["googledrivesync.exe", "googledrivefs.exe"],
        publishers: &["Google"],
        grants: &[out(Who::Matched, Protocol::Tcp, ANY)],
        recommended: false,
        source: Source::TinyWall,
    },
    Profile {
        id: "dropbox",
        name: "Dropbox",
        explain: "File sync: connects out over TCP, and finds your other computers \
                  on the local network (LAN sync, port 17500).",
        programs: &["dropbox.exe"],
        publishers: &["Dropbox"],
        grants: &[
            out(Who::Matched, Protocol::Tcp, ANY),
            lan(
                Who::Matched,
                Protocol::Any,
                Direction::Both,
                &[(17500, 17500)],
                ANY,
            ),
        ],
        recommended: false,
        source: Source::Wiresight,
    },
    Profile {
        id: "nextcloud",
        name: "Nextcloud",
        explain: "File sync: connects out over TCP.",
        programs: &["nextcloud.exe"],
        publishers: &["Nextcloud"],
        grants: &[out(Who::Matched, Protocol::Tcp, ANY)],
        recommended: false,
        source: Source::TinyWall,
    },
    Profile {
        id: "winscp",
        name: "WinSCP",
        explain: "File transfer: connects out over TCP.",
        programs: &["winscp.exe"],
        publishers: &["Martin Prikryl"],
        grants: &[out(Who::Matched, Protocol::Tcp, ANY)],
        recommended: false,
        source: Source::TinyWall,
    },
    Profile {
        id: "putty",
        name: "PuTTY",
        explain: "Remote terminal: connects out over TCP.",
        programs: &["putty.exe"],
        publishers: &["Simon Tatham"],
        grants: &[out(Who::Matched, Protocol::Tcp, ANY)],
        recommended: false,
        source: Source::TinyWall,
    },
    Profile {
        id: "defender",
        name: "Microsoft Defender Antivirus",
        explain: "Virus definition updates and cloud protection: connects out over TCP.",
        programs: &[
            "msmpeng.exe",
            "nissrv.exe",
            "mpcmdrun.exe",
            "mpdefendercoreservice.exe",
        ],
        publishers: &["Microsoft"],
        grants: &[out(Who::Matched, Protocol::Tcp, ANY)],
        recommended: false,
        source: Source::TinyWall,
    },
    Profile {
        id: "smartscreen",
        name: "Windows SmartScreen",
        explain: "Checks downloads and apps against Microsoft's reputation service: \
                  connects out over HTTPS.",
        programs: &["smartscreen.exe"],
        publishers: &["Microsoft"],
        grants: &[out(Who::Matched, Protocol::Tcp, WEB)],
        recommended: false,
        source: Source::TinyWall,
    },
];

/// Parts of Windows, offered as a list to add. Name lookups, getting an
/// address, the clock and file sharing are the built-in lockdown
/// exceptions instead (see `plan::Builtin`).
pub const WINDOWS_PROFILES: [Profile; 4] = [
    Profile {
        id: "network-discovery",
        name: "Network discovery",
        explain: "Lets this PC find and be found by printers, TVs, casting devices and \
                  other PCs: SSDP (UDP 1900), WS-Discovery (UDP 3702), multicast name \
                  lookups (UDP 5353 and 5355) and UPnP device hosting (TCP 2869, \
                  5357, 5358). Local network only.",
        programs: &[],
        publishers: &[],
        grants: &[
            lan(
                Who::Svchost,
                Protocol::Udp,
                Direction::Both,
                ANY,
                &[(1900, 1900), (3702, 3702), (5353, 5353), (5355, 5355)],
            ),
            lan(
                Who::Svchost,
                Protocol::Udp,
                Direction::Inbound,
                &[(1900, 1900), (3702, 3702), (5353, 5353), (5355, 5355)],
                ANY,
            ),
            lan(
                Who::System,
                Protocol::Tcp,
                Direction::Both,
                &[(2869, 2869), (5357, 5358)],
                ANY,
            ),
        ],
        recommended: true,
        source: Source::TinyWall,
    },
    Profile {
        id: "remote-desktop-client",
        name: "Remote Desktop (connecting to other PCs)",
        explain: "The Remote Desktop app (mstsc.exe) connects out on port 3389, TCP and UDP.",
        programs: &[],
        publishers: &[],
        grants: &[out(
            Who::InWindows(r"System32\mstsc.exe"),
            Protocol::Any,
            &[(3389, 3389)],
        )],
        recommended: false,
        source: Source::TinyWall,
    },
    Profile {
        id: "remote-desktop-host",
        name: "Remote Desktop (others connecting to this PC)",
        explain: "Accepts Remote Desktop connections on port 3389 from the local \
                  network only. Only useful on Windows editions that host Remote \
                  Desktop and when it is switched on in Settings.",
        programs: &[],
        publishers: &[],
        grants: &[lan(
            Who::Svchost,
            Protocol::Any,
            Direction::Inbound,
            &[(3389, 3389)],
            ANY,
        )],
        recommended: false,
        source: Source::TinyWall,
    },
    Profile {
        id: "vpn-builtin",
        name: "Windows built-in VPN (IKEv2, L2TP/IPsec)",
        explain: "Lets the VPN client built into Windows connect out: UDP 500, 1701 \
                  and 4500.",
        programs: &[],
        publishers: &[],
        grants: &[out(
            Who::System,
            Protocol::Udp,
            &[(500, 500), (1701, 1701), (4500, 4500)],
        )],
        recommended: false,
        source: Source::TinyWall,
    },
];

/// How sure a profile match is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// The file name matches and so does the signer.
    Verified,
    /// Only the file name matches: the signer is unknown, missing or
    /// different. Could be a fake.
    NameOnly,
}

/// The profile for a program, by file name, and how sure the match is.
/// `signer` is the subject of the program's valid signature, if any.
pub fn match_program(path: &Path, signer: Option<&str>) -> Option<(&'static Profile, Trust)> {
    let name = path.file_name()?.to_string_lossy().to_lowercase();
    let profile = APP_PROFILES
        .iter()
        .find(|p| p.programs.contains(&name.as_str()))?;
    let verified = signer.is_some_and(|s| {
        let s = s.to_lowercase();
        profile
            .publishers
            .iter()
            .any(|p| s.contains(&p.to_lowercase()))
    });
    Some((
        profile,
        if verified {
            Trust::Verified
        } else {
            Trust::NameOnly
        },
    ))
}

/// Look a profile up by its ID.
pub fn by_id(id: &str) -> Option<&'static Profile> {
    APP_PROFILES
        .iter()
        .chain(WINDOWS_PROFILES.iter())
        .find(|p| p.id == id)
}

fn ranges(list: &[(u16, u16)]) -> Vec<PortRange> {
    list.iter()
        .map(|&(a, b)| PortRange {
            first: a.min(b),
            last: a.max(b),
        })
        .collect()
}

impl Profile {
    /// The profile as Allow rules. `program` is the matched program, needed
    /// by grants for [`Who::Matched`] (those are left out without it).
    pub fn rules(&self, program: Option<&Path>, windows_dir: &Path) -> Vec<Rule> {
        self.grants
            .iter()
            .filter_map(|grant| {
                let who = match grant.who {
                    Who::Matched => program?.to_path_buf(),
                    Who::Svchost => windows_dir.join("System32").join("svchost.exe"),
                    Who::System => PathBuf::from(SYSTEM_PROGRAM),
                    Who::InWindows(rest) => windows_dir.join(rest),
                };
                Some(Rule {
                    action: Action::Allow,
                    program: Some(who),
                    remote: grant.lan_only.then_some(Remote::LocalNetwork),
                    remote_ports: ranges(grant.remote_ports),
                    local_ports: ranges(grant.local_ports),
                    protocol: grant.protocol,
                    direction: grant.direction,
                    note: format!("From the \u{201c}{}\u{201d} profile", self.name),
                    origin: Origin::Profile(self.id.to_owned()),
                    ..Rule::default()
                })
            })
            .collect()
    }
}

/// Ports often used by remote-control malware and old trojans, blocked in
/// both directions when the option is on.
///
/// Adapted from TinyWall's `PortBlocklist.json` (GPL-3.0, © Károly Pados).
/// Ports that ordinary software commonly uses were taken out so the switch
/// does not break it: 1098–1099 (Java RMI), 1234 (VLC streaming), 2000
/// (Cisco SCCP phones), 3000 (web development servers), 3128–3129 (web
/// proxies), 4567 (development servers), 5555 (Android debugging), 6000
/// (X11), 7000–7001 (application servers), 8787 (RStudio), 8989, 9000,
/// 9999 (local web tools), 30303 (Ethereum) and 60000 (Mosh).
pub const MALWARE_PORTS: [u16; 311] = [
    2, 31, 41, 48, 58, 59, 99, 121, 133, 146, 170, 315, 421, 456, 531, 555, 606, 667, 669, 692,
    777, 808, 815, 911, 999, 1000, 1001, 1003, 1010, 1011, 1012, 1015, 1016, 1020, 1033, 1034,
    1042, 1045, 1047, 1050, 1081, 1082, 1083, 1090, 1095, 1097, 1137, 1170, 1200, 1201, 1207, 1208,
    1212, 1225, 1243, 1245, 1255, 1256, 1269, 1313, 1338, 1349, 1441, 1492, 1509, 1524, 1600, 1700,
    1777, 1784, 1807, 1966, 1969, 1981, 2001, 2002, 2003, 2004, 2005, 2023, 2115, 2140, 2208, 2283,
    2565, 2583, 2600, 2718, 2773, 2801, 2989, 3024, 3150, 3456, 3459, 3586, 3700, 3791, 3801, 4092,
    4242, 4245, 4321, 4444, 4590, 4711, 4950, 5011, 5031, 5032, 5321, 5333, 5343, 5400, 5401, 5402,
    5512, 5521, 5550, 5556, 5557, 5569, 5598, 5637, 5638, 5698, 5714, 5741, 5742, 5881, 5882, 5889,
    6006, 6272, 6400, 6500, 6666, 6669, 6670, 6711, 6712, 6713, 6723, 6767, 6771, 6776, 6789, 6838,
    6883, 6912, 6939, 6969, 7201, 7215, 7300, 7301, 7306, 7307, 7308, 7424, 7597, 7609, 7789, 7983,
    8897, 9325, 9400, 9872, 9873, 9874, 9875, 9876, 9878, 9989, 10067, 10085, 10086, 10101, 10167,
    10520, 10528, 10607, 10666, 11000, 11050, 11051, 11223, 12076, 12223, 12345, 12346, 12349,
    12361, 12362, 12623, 12624, 12631, 12701, 12754, 13000, 13010, 13700, 14456, 14500, 14501,
    14502, 14503, 15000, 15092, 15104, 16484, 16660, 16772, 16969, 17166, 17300, 17490, 17500,
    17569, 17777, 18753, 19864, 20001, 20002, 20034, 20203, 20331, 20432, 21544, 21554, 22222,
    23005, 23023, 23432, 23456, 23476, 23477, 26274, 26681, 27374, 27444, 27665, 28431, 28432,
    29104, 29891, 30001, 30029, 30100, 30101, 30102, 30103, 30133, 30947, 30999, 31335, 31336,
    31337, 31338, 31339, 31554, 31666, 31778, 31785, 31787, 31788, 31789, 31790, 31791, 31792,
    32100, 32418, 33333, 33577, 33777, 33911, 34324, 34555, 35555, 37651, 40412, 40421, 40422,
    40423, 40425, 40426, 41666, 43210, 44444, 47262, 49301, 50505, 50766, 51996, 53001, 53217,
    54283, 54320, 54321, 57341, 58339, 60068, 60411, 61348, 61466, 61603, 63485, 65000, 65432,
    65506, 65535,
];

/// The malware port list as ranges: neighbouring ports merged.
pub fn malware_port_ranges() -> Vec<PortRange> {
    let mut ports = MALWARE_PORTS.to_vec();
    ports.sort_unstable();
    ports.dedup();
    let mut out: Vec<PortRange> = Vec::new();
    for port in ports {
        match out.last_mut() {
            Some(last) if last.last.checked_add(1) == Some(port) => last.last = port,
            _ => out.push(PortRange::one(port)),
        }
    }
    out
}

/// Block rules for the malware port list: outgoing connections to these
/// ports and incoming connections on them, split so each rule stays within
/// the port limit of one rule.
pub fn malware_port_rules() -> Vec<Rule> {
    let ranges = malware_port_ranges();
    let mut out = Vec::new();
    for chunk in ranges.chunks(MAX_PORT_RANGES) {
        out.push(Rule {
            action: Action::Block,
            remote_ports: chunk.to_vec(),
            direction: Direction::Outbound,
            note: "Malware ports".into(),
            ..Rule::default()
        });
        out.push(Rule {
            action: Action::Block,
            local_ports: chunk.to_vec(),
            direction: Direction::Inbound,
            note: "Malware ports".into(),
            ..Rule::default()
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::rule::Attempt;

    #[test]
    fn matches_programs_by_name_and_signer() {
        let chrome = Path::new(r"C:\Program Files\Google\Chrome\Application\CHROME.EXE");
        let (profile, trust) = match_program(chrome, Some("Google LLC"))
            .unwrap_or((&APP_PROFILES[0], Trust::NameOnly));
        assert_eq!(profile.id, "chrome");
        assert_eq!(trust, Trust::Verified);
        assert_eq!(
            match_program(chrome, Some("Evil Corp")).map(|(p, t)| (p.id, t)),
            Some(("chrome", Trust::NameOnly))
        );
        assert_eq!(
            match_program(chrome, None).map(|(_, t)| t),
            Some(Trust::NameOnly)
        );
        assert!(match_program(Path::new(r"C:\x\notepad.exe"), Some("Microsoft")).is_none());
        assert!(match_program(Path::new(""), None).is_none());
    }

    #[test]
    fn profiles_are_consistent() {
        let mut ids = std::collections::HashSet::new();
        for p in APP_PROFILES.iter().chain(WINDOWS_PROFILES.iter()) {
            assert!(ids.insert(p.id), "duplicate id {}", p.id);
            assert!(!p.grants.is_empty());
            for name in p.programs {
                assert_eq!(*name, name.to_lowercase(), "{}", p.id);
            }
            let rules = p.rules(
                Some(Path::new(r"C:\Apps\app.exe")),
                Path::new(r"C:\Windows"),
            );
            assert_eq!(rules.len(), p.grants.len());
            for rule in &rules {
                assert!(rule.validate().is_ok(), "{}: {:?}", p.id, rule);
                assert_eq!(rule.action, Action::Allow);
                assert_eq!(rule.origin, Origin::Profile(p.id.to_owned()));
            }
        }
        assert_eq!(by_id("steam").map(|p| p.name), Some("Steam"));
        assert!(by_id("nope").is_none());
    }

    #[test]
    fn profile_rules_follow_grants() {
        let steam = Path::new(r"D:\Steam\steam.exe");
        let rules = by_id("steam")
            .map(|p| p.rules(Some(steam), Path::new(r"C:\Windows")))
            .unwrap_or_default();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].summary(), "Allow steam.exe to reach the network");
        assert_eq!(rules[1].remote, Some(Remote::LocalNetwork));
        assert_eq!(rules[1].direction, Direction::Inbound);
        // Without a program, "the matched program" grants are skipped.
        assert!(
            by_id("steam")
                .map(|p| p.rules(None, Path::new(r"C:\Windows")))
                .unwrap_or_default()
                .is_empty()
        );
        let discovery = by_id("network-discovery")
            .map(|p| p.rules(None, Path::new(r"C:\Windows")))
            .unwrap_or_default();
        assert_eq!(discovery.len(), 3);
        assert_eq!(
            discovery[0].program.as_deref(),
            Some(Path::new(r"C:\Windows\System32\svchost.exe"))
        );
        let ssdp = Attempt {
            program: discovery[0].program.as_deref(),
            remote: "239.255.255.250".parse().ok(),
            remote_port: 1900,
            local_port: 50000,
            protocol: 17,
            outbound: true,
        };
        assert!(discovery[0].matches(&ssdp));
        let internet = Attempt {
            remote: "8.8.8.8".parse().ok(),
            ..ssdp
        };
        assert!(!discovery[0].matches(&internet));
    }

    #[test]
    fn malware_ports_skip_common_software() {
        for legit in [
            80, 443, 1099, 1234, 3000, 3128, 5555, 8080, 9000, 9999, 60000,
        ] {
            assert!(!MALWARE_PORTS.contains(&legit), "{legit}");
        }
        for known in [31337, 12345, 27374, 4444] {
            assert!(MALWARE_PORTS.contains(&known));
        }
        let ranges = malware_port_ranges();
        // Neighbours are merged: 31335..=31339 is one range.
        assert!(ranges.contains(&PortRange {
            first: 31335,
            last: 31339
        }));
        let covered: usize = ranges
            .iter()
            .map(|r| usize::from(r.last - r.first) + 1)
            .sum();
        assert_eq!(covered, MALWARE_PORTS.len());
        let rules = malware_port_rules();
        assert!(rules.iter().all(|r| r.validate().is_ok()));
        assert!(rules.iter().all(|r| r.action == Action::Block));
        let blocked_out = |port| {
            rules.iter().any(|r| {
                r.matches(&Attempt {
                    program: None,
                    remote: "1.2.3.4".parse().ok(),
                    remote_port: port,
                    local_port: 50000,
                    protocol: 6,
                    outbound: true,
                })
            })
        };
        assert!(blocked_out(31337));
        assert!(!blocked_out(443));
    }
}
