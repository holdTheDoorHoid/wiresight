//! A coarse guess at a device's operating system, with its reasons.
//!
//! The starting TTL of a device's replies differs by system: Windows
//! starts at 128; Linux, Android, Apple systems and most embedded devices
//! at 64; much network equipment at 255. On the local network a reply
//! arrives with its starting TTL, or one or two less through a router.
//!
//! Tools such as nmap also read the details of a TCP SYN-ACK (window size,
//! option order). That needs raw sockets, which Windows only gives to
//! programs running as administrator, and Wiresight never asks for that,
//! so only the TTL that Windows' ping reports (IcmpSendEcho) is used here.
//!
//! The TTL is a weak clue on its own; what devices say about themselves
//! over SMB, SSH, Remote Desktop and SNMP weighs much more.

use serde::{Deserialize, Serialize};

use super::announce;
use super::classify::{Confidence, DeviceKind};
use super::store::Device;

/// Operating system families that can be told apart from outside.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OsFamily {
    Windows,
    /// Linux, Android, BSD and embedded systems.
    Linux,
    /// macOS, iOS, iPadOS, tvOS.
    Apple,
    /// Routers, switches and access points with their own systems.
    NetworkGear,
    Unknown,
}

impl OsFamily {
    pub fn label(self) -> &'static str {
        match self {
            OsFamily::Windows => "Windows",
            OsFamily::Linux => "Linux, Android or an embedded system",
            OsFamily::Apple => "Apple (macOS or iOS)",
            OsFamily::NetworkGear => "Network equipment's own system",
            OsFamily::Unknown => "Unknown",
        }
    }
}

/// The guess and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsGuess {
    pub family: OsFamily,
    /// More precise, when known: "Windows 11 23H2", "Ubuntu 24.04".
    pub detail: Option<String>,
    pub confidence: Confidence,
    pub reasons: Vec<String>,
}

impl OsGuess {
    /// "Windows 11 23H2", "Probably Linux, Android or an embedded system".
    pub fn describe(&self) -> String {
        let what = self
            .detail
            .clone()
            .unwrap_or_else(|| self.family.label().to_owned());
        match self.confidence {
            Confidence::Sure => what,
            Confidence::Likely => format!("Probably {what}"),
            Confidence::Possible => format!("Possibly {what}"),
        }
    }
}

/// The family a reply TTL points to, and why.
pub fn ttl_family(ttl: u8) -> Option<(&'static [OsFamily], String)> {
    match ttl {
        33..=64 => Some((
            &[OsFamily::Linux, OsFamily::Apple],
            format!(
                "Ping replies arrive with TTL {ttl}: systems starting at 64 are Linux, \
                 Android, Apple and most embedded devices"
            ),
        )),
        65..=128 => Some((
            &[OsFamily::Windows],
            format!("Ping replies arrive with TTL {ttl}: Windows starts at 128"),
        )),
        129..=255 => Some((
            &[OsFamily::NetworkGear],
            format!("Ping replies arrive with TTL {ttl}: much network equipment starts at 255"),
        )),
        _ => None,
    }
}

struct Clue {
    family: OsFamily,
    weight: u32,
    reason: String,
    detail: Option<String>,
}

fn snmp_family(descr: &str) -> Option<(OsFamily, u32, Option<String>)> {
    let d = descr.to_lowercase();
    let has = |w: &[&str]| w.iter().any(|x| d.contains(x));
    if has(&["windows"]) {
        Some((OsFamily::Windows, 5, None))
    } else if has(&["darwin", "macos", "mac os"]) {
        Some((OsFamily::Apple, 5, None))
    } else if has(&[
        "cisco ios",
        "cisco nx-os",
        "routeros",
        "junos",
        "procurve",
        "aruba",
        "edgeos",
        "edgeswitch",
        "fortigate",
        "fortios",
        "comware",
        "vrp",
        "unifi",
        "switch",
        "router",
    ]) {
        Some((OsFamily::NetworkGear, 5, None))
    } else if d.starts_with("linux") || has(&[" linux "]) {
        // "Linux nas 5.10.55 #1 SMP x86_64": the kernel version is third.
        let kernel = descr
            .split_whitespace()
            .nth(2)
            .filter(|v| v.chars().next().is_some_and(|c| c.is_ascii_digit()))
            .map(|v| format!("Linux {}", v.chars().take(24).collect::<String>()));
        Some((OsFamily::Linux, 4, kernel))
    } else if has(&["freebsd", "openbsd", "netbsd"]) {
        Some((OsFamily::Linux, 3, None))
    } else {
        None
    }
}

fn clues(device: &Device) -> Vec<Clue> {
    let mut out = Vec::new();
    let mut add = |family, weight, reason: String, detail: Option<String>| {
        out.push(Clue {
            family,
            weight,
            reason,
            detail,
        });
    };
    if let Some((families, reason)) = device.ttl.and_then(ttl_family) {
        let weight = if families.len() > 1 { 1 } else { 2 };
        for &family in families {
            add(family, weight, reason.clone(), None);
        }
    }
    let c = &device.computer;
    if let Some(smb) = &c.smb
        && let Some(challenge) = &smb.challenge
    {
        if let Some(release) = challenge.windows() {
            let version = challenge.version_text().unwrap_or_default();
            add(
                OsFamily::Windows,
                6,
                format!("Its file sharing reports Windows version {version}"),
                Some(release),
            );
        } else if challenge.non_windows_version() || challenge.version.is_none() {
            add(
                OsFamily::Linux,
                2,
                "Its file sharing answers like Samba, used on Linux and NAS boxes".into(),
                None,
            );
        }
    }
    if let Some(ssh) = &c.ssh
        && let Some(family) = ssh.family
    {
        add(
            family,
            4,
            format!("Its remote login (SSH) says \"{}\"", ssh.banner),
            ssh.os.clone(),
        );
    }
    if let Some(rdp) = &c.rdp {
        match rdp.challenge.as_ref().and_then(|ch| {
            ch.windows()
                .map(|r| (r, ch.version_text().unwrap_or_default()))
        }) {
            Some((release, version)) => add(
                OsFamily::Windows,
                6,
                format!("Remote Desktop reports Windows version {version}"),
                Some(release),
            ),
            None if rdp.security.is_some() || rdp.refused.is_some() => add(
                OsFamily::Windows,
                3,
                "Answers Remote Desktop, which is mostly found on Windows".into(),
                None,
            ),
            None => {}
        }
    }
    if let Some(snmp) = &c.snmp
        && let Some(descr) = &snmp.descr
        && let Some((family, weight, detail)) = snmp_family(descr)
    {
        let mut short: String = descr.chars().take(60).collect();
        if descr.chars().count() > 60 {
            short.push('…');
        }
        add(
            family,
            weight,
            format!("Describes itself over SNMP as \"{short}\""),
            detail,
        );
    }
    if let Some(code) = announce::apple_code(device)
        && let Some((name, _)) = announce::apple_model(code)
    {
        add(
            OsFamily::Apple,
            5,
            format!("Reports an Apple model: {name}"),
            None,
        );
    }
    out
}

/// Guess the operating system from what is known about `device`. `None`
/// when there is no clue at all.
pub fn guess(device: &Device) -> Option<OsGuess> {
    let clues = clues(device);
    let mut totals: Vec<(OsFamily, u32)> = Vec::new();
    for clue in &clues {
        match totals.iter_mut().find(|(f, _)| *f == clue.family) {
            Some((_, total)) => *total += clue.weight,
            None => totals.push((clue.family, clue.weight)),
        }
    }
    let &(family, score) = totals
        .iter()
        .max_by_key(|(f, w)| (*w, std::cmp::Reverse(*f)))?;
    // Strong clues for another family make the guess less certain.
    let against: u32 = totals
        .iter()
        .filter(|(f, _)| *f != family)
        .map(|(_, w)| *w)
        .max()
        .unwrap_or(0);
    let margin = score.saturating_sub(against / 2);
    let confidence = match margin {
        0..=2 => Confidence::Possible,
        3..=5 => Confidence::Likely,
        _ => Confidence::Sure,
    };
    let mut ours: Vec<&Clue> = clues.iter().filter(|c| c.family == family).collect();
    ours.sort_by_key(|c| std::cmp::Reverse(c.weight));
    let detail = ours.iter().find_map(|c| c.detail.clone()).or_else(|| {
        // The TTL alone cannot tell Linux from Apple.
        (family == OsFamily::Linux && totals.contains(&(OsFamily::Apple, score)))
            .then(|| "Linux, Android, Apple or an embedded system".to_owned())
    });
    Some(OsGuess {
        family,
        detail,
        confidence,
        reasons: ours.iter().map(|c| c.reason.clone()).collect(),
    })
}

/// Clues for the device-kind guess from the operating system and from
/// what SNMP and SMB said.
pub(crate) fn kind_clues(device: &Device) -> Vec<(DeviceKind, u32, String)> {
    let mut out = Vec::new();
    let c = &device.computer;
    if let Some(os) = &c.os
        && os.confidence >= Confidence::Likely
    {
        let weight = if os.confidence == Confidence::Sure {
            3
        } else {
            2
        };
        let say = format!("Its operating system looks like {}", os.describe_plain());
        match os.family {
            OsFamily::Windows => out.push((DeviceKind::WindowsPc, weight, say)),
            OsFamily::Apple => out.push((DeviceKind::AppleDevice, weight, say)),
            OsFamily::Linux => out.push((DeviceKind::LinuxPc, 1, say)),
            OsFamily::NetworkGear => out.push((DeviceKind::NetworkGear, weight, say)),
            OsFamily::Unknown => {}
        }
    }
    if let Some(snmp) = &c.snmp {
        if let Some(model) = &snmp.printer {
            out.push((
                DeviceKind::Printer,
                5,
                format!("Reports a printer model over SNMP: \"{model}\""),
            ));
        }
        if let Some(maker) = snmp.maker() {
            let kind = match maker {
                "Synology" | "QNAP" => Some(DeviceKind::Nas),
                "Brother" | "Canon" | "Epson" | "Xerox" | "Lexmark" | "Ricoh" | "Kyocera" => {
                    Some(DeviceKind::Printer)
                }
                "Cisco" | "Juniper" | "MikroTik" | "Ubiquiti" | "Aruba" | "Fortinet"
                | "Netgear" | "TP-Link" | "Zyxel" | "D-Link" | "Linksys" | "Arista" | "H3C"
                | "Huawei" => Some(DeviceKind::NetworkGear),
                _ => None,
            };
            if let Some(kind) = kind {
                out.push((kind, 4, format!("Its SNMP identity names {maker}")));
            }
        }
    }
    if let Some(smb) = &c.smb
        && smb
            .challenge
            .as_ref()
            .is_some_and(|ch| ch.non_windows_version())
    {
        out.push((
            DeviceKind::Nas,
            2,
            "Shares files with Samba, as NAS boxes do".into(),
        ));
    }
    out
}

impl OsGuess {
    /// The detail or family, without the confidence words.
    pub fn describe_plain(&self) -> String {
        self.detail
            .clone()
            .unwrap_or_else(|| self.family.label().to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::protocols::ntlm::NtlmInfo;
    use crate::discovery::protocols::smb::SmbInfo;
    use crate::discovery::protocols::ssh;
    use crate::discovery::snmp::SnmpInfo;

    #[test]
    fn ttl_mapping() {
        let family = |ttl| ttl_family(ttl).map(|(f, _)| f.to_vec());
        assert_eq!(family(128), Some(vec![OsFamily::Windows]));
        assert_eq!(family(127), Some(vec![OsFamily::Windows]));
        assert_eq!(family(64), Some(vec![OsFamily::Linux, OsFamily::Apple]));
        assert_eq!(family(63), Some(vec![OsFamily::Linux, OsFamily::Apple]));
        assert_eq!(family(255), Some(vec![OsFamily::NetworkGear]));
        assert_eq!(family(254), Some(vec![OsFamily::NetworkGear]));
        assert_eq!(family(32), None);
        assert_eq!(family(0), None);
    }

    #[test]
    fn ttl_alone_is_only_possible() {
        let windows = Device {
            ttl: Some(128),
            ..Default::default()
        };
        let g = guess(&windows).expect("guess");
        assert_eq!(g.family, OsFamily::Windows);
        assert_eq!(g.confidence, Confidence::Possible);
        assert_eq!(g.describe(), "Possibly Windows");
        let unix = Device {
            ttl: Some(64),
            ..Default::default()
        };
        let g = guess(&unix).expect("guess");
        assert_eq!(g.family, OsFamily::Linux);
        assert_eq!(
            g.detail.as_deref(),
            Some("Linux, Android, Apple or an embedded system")
        );
        assert_eq!(guess(&Device::default()), None);
        // Not enough for the device kind.
        let mut with_os = windows.clone();
        with_os.computer.os = guess(&windows);
        assert!(kind_clues(&with_os).is_empty());
    }

    #[test]
    fn combines_with_what_services_say() {
        let mut pc = Device {
            ttl: Some(128),
            ..Default::default()
        };
        pc.computer.smb = Some(SmbInfo {
            challenge: Some(NtlmInfo {
                version: Some((10, 0, 22631)),
                ..Default::default()
            }),
            ..Default::default()
        });
        let g = guess(&pc).expect("guess");
        assert_eq!(g.family, OsFamily::Windows);
        assert_eq!(g.confidence, Confidence::Sure);
        assert_eq!(g.describe(), "Windows 11 23H2");
        assert_eq!(g.reasons.len(), 2);
        pc.computer.os = Some(g);
        assert!(
            kind_clues(&pc)
                .iter()
                .any(|(k, w, _)| *k == DeviceKind::WindowsPc && *w == 3)
        );

        // SSH outweighs a TTL that cannot tell Linux from Apple.
        let mut server = Device {
            ttl: Some(64),
            ..Default::default()
        };
        server.computer.ssh = ssh::parse_banner("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", 0);
        let g = guess(&server).expect("guess");
        assert_eq!(g.family, OsFamily::Linux);
        assert_eq!(g.detail.as_deref(), Some("Ubuntu 24.04"));
        assert_eq!(g.confidence, Confidence::Likely);

        // A switch over SNMP, with a TTL of 255.
        let mut switch = Device {
            ttl: Some(255),
            ..Default::default()
        };
        switch.computer.snmp = Some(SnmpInfo {
            descr: Some("Cisco IOS Software, C2960 Software".into()),
            object_id: Some("1.3.6.1.4.1.9.1.1208".into()),
            ..Default::default()
        });
        let g = guess(&switch).expect("guess");
        assert_eq!(g.family, OsFamily::NetworkGear);
        assert_eq!(g.confidence, Confidence::Sure);
        switch.computer.os = Some(g);
        assert!(
            kind_clues(&switch)
                .iter()
                .any(|(k, _, _)| *k == DeviceKind::NetworkGear)
        );

        // Conflicting clues lower the confidence.
        let mut odd = Device {
            ttl: Some(255),
            ..Default::default()
        };
        odd.computer.ssh = ssh::parse_banner("SSH-2.0-OpenSSH_for_Windows_8.1", 0);
        let g = guess(&odd).expect("guess");
        assert_eq!(g.family, OsFamily::Windows);
        assert_eq!(g.confidence, Confidence::Likely);

        // A Linux kernel version from SNMP.
        let mut nas = Device::default();
        nas.computer.snmp = Some(SnmpInfo {
            descr: Some("Linux nas 5.10.55 #1 SMP x86_64".into()),
            object_id: Some("1.3.6.1.4.1.6574.1".into()),
            ..Default::default()
        });
        let g = guess(&nas).expect("guess");
        assert_eq!(g.detail.as_deref(), Some("Linux 5.10.55"));
        assert!(
            kind_clues(&nas)
                .iter()
                .any(|(k, _, _)| *k == DeviceKind::Nas)
        );
    }
}
