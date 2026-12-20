//! Remote login (SSH, TCP 22): the version line every SSH server sends
//! first, such as `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13`. It names the
//! server software and often the operating system. Nothing is sent.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::{clean_text, connect, read_frame};
use crate::discovery::osguess::OsFamily;

/// The SSH standard limits the version line to 255 bytes; servers may
/// send other lines before it.
const MAX_GREETING: usize = 1024;

/// What an SSH server's version line says.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SshInfo {
    /// Unix seconds.
    pub at: u64,
    /// The line, cleaned.
    pub banner: String,
    /// "2.0".
    pub protocol: String,
    /// "OpenSSH", "dropbear".
    pub software: String,
    pub version: Option<String>,
    /// What follows the software, such as "Ubuntu-3ubuntu13".
    pub comment: Option<String>,
    /// The operating system it points to, in words.
    pub os: Option<String>,
    pub family: Option<OsFamily>,
}

/// Ubuntu and Debian releases by their OpenSSH version.
fn distro_release(distro: &str, version: &str) -> Option<&'static str> {
    let v = version.split('p').next().unwrap_or(version);
    Some(match (distro, v) {
        ("Ubuntu", "7.6") => "Ubuntu 18.04",
        ("Ubuntu", "8.2") => "Ubuntu 20.04",
        ("Ubuntu", "8.9") => "Ubuntu 22.04",
        ("Ubuntu", "9.3") => "Ubuntu 23.10",
        ("Ubuntu", "9.6") => "Ubuntu 24.04",
        ("Ubuntu", "9.7") => "Ubuntu 24.10",
        ("Ubuntu", "9.9") => "Ubuntu 25.04",
        ("Debian", "7.4") => "Debian 9",
        ("Debian", "7.9") => "Debian 10",
        ("Debian", "8.4") => "Debian 11",
        ("Debian", "9.2") => "Debian 12",
        ("Debian", "10.0") => "Debian 13",
        _ => return None,
    })
}

/// Read a version line.
pub fn parse_banner(line: &str, at: u64) -> Option<SshInfo> {
    let line = clean_text(line, 255);
    let rest = line.strip_prefix("SSH-")?;
    let (protocol, rest) = rest.split_once('-')?;
    let (software_full, comment) = match rest.split_once(' ') {
        Some((s, c)) => (s, Some(c.trim().to_owned()).filter(|c| !c.is_empty())),
        None => (rest, None),
    };
    let (software, version) = match software_full.split_once(['_', '-']) {
        // "OpenSSH_for_Windows_9.5".
        Some(("OpenSSH", v)) if v.starts_with("for_Windows") => (
            "OpenSSH for Windows",
            v.strip_prefix("for_Windows_").map(str::to_owned),
        ),
        Some((s, v)) => (s, Some(v.to_owned())),
        None => (software_full, None),
    };
    let lower = line.to_lowercase();
    let comment_lower = comment.as_deref().unwrap_or("").to_lowercase();
    let has = |w: &str| comment_lower.contains(w);
    let version_text = version.as_deref().unwrap_or("");
    let (os, family): (Option<String>, Option<OsFamily>) = if software.starts_with("OpenSSH") {
        if lower.contains("openssh_for_windows") {
            (Some("Windows".into()), Some(OsFamily::Windows))
        } else if has("ubuntu") {
            let release = distro_release("Ubuntu", version_text).unwrap_or("Ubuntu Linux");
            (Some(release.into()), Some(OsFamily::Linux))
        } else if has("raspbian") {
            (Some("Raspberry Pi OS".into()), Some(OsFamily::Linux))
        } else if has("debian") {
            let release = distro_release("Debian", version_text).unwrap_or("Debian Linux");
            (Some(release.into()), Some(OsFamily::Linux))
        } else if has("freebsd") {
            (Some("FreeBSD".into()), Some(OsFamily::Linux))
        } else if has("netbsd") || has("openbsd") {
            (Some("BSD".into()), Some(OsFamily::Linux))
        } else {
            // Plain OpenSSH: Linux, BSD, macOS or a NAS.
            (None, None)
        }
    } else {
        let s = software.to_lowercase();
        if s.starts_with("dropbear") {
            (
                Some("Embedded Linux (router, NAS or smart device)".into()),
                Some(OsFamily::Linux),
            )
        } else if s.starts_with("rosssh") {
            (
                Some("MikroTik RouterOS".into()),
                Some(OsFamily::NetworkGear),
            )
        } else if s.starts_with("cisco") {
            (
                Some("Cisco network equipment".into()),
                Some(OsFamily::NetworkGear),
            )
        } else if s.starts_with("huawei") || s.starts_with("comware") || s.starts_with("hpe") {
            (
                Some("Network equipment".into()),
                Some(OsFamily::NetworkGear),
            )
        } else if s.starts_with("romsshell") || s.starts_with("allegrosoft") {
            (Some("Embedded device".into()), Some(OsFamily::NetworkGear))
        } else if s.starts_with("mocana") || s.starts_with("lancom") || s.starts_with("zyxel") {
            (
                Some("Network equipment".into()),
                Some(OsFamily::NetworkGear),
            )
        } else if s.contains("windows") || s.starts_with("bitvise") {
            (Some("Windows".into()), Some(OsFamily::Windows))
        } else if s.starts_with("sun_ssh") {
            (Some("Solaris".into()), Some(OsFamily::Linux))
        } else {
            (None, None)
        }
    };
    Some(SshInfo {
        at,
        banner: line.clone(),
        protocol: protocol.chars().take(8).collect(),
        software: software.chars().take(40).collect(),
        version: version.map(|v| v.chars().take(40).collect()),
        comment: comment.map(|c| c.chars().take(80).collect()),
        os,
        family,
    })
}

/// The first line of `bytes` that starts with "SSH-".
pub fn version_line(bytes: &[u8]) -> Option<String> {
    String::from_utf8_lossy(bytes)
        .split('\n')
        .take(16)
        .map(|l| l.trim_end_matches('\r'))
        .find(|l| l.starts_with("SSH-"))
        .map(|l| l.chars().take(255).collect())
}

/// Read the version line from `addr` (already checked to be local).
pub fn read_banner(addr: SocketAddr, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout * 2;
    let mut stream = connect(addr, timeout)?;
    // A "frame" ends at the version line's newline.
    let bytes = read_frame(&mut stream, MAX_GREETING, deadline, |b| {
        let mut start = 0;
        while let Some(i) = b[start..].iter().position(|&c| c == b'\n') {
            if b[start..].starts_with(b"SSH-") {
                return Some(start + i + 1);
            }
            start += i + 1;
        }
        None
    })?;
    version_line(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_version_lines() {
        let u = parse_banner("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", 1).expect("ssh");
        assert_eq!(u.protocol, "2.0");
        assert_eq!(u.software, "OpenSSH");
        assert_eq!(u.version.as_deref(), Some("9.6p1"));
        assert_eq!(u.comment.as_deref(), Some("Ubuntu-3ubuntu13.5"));
        assert_eq!(u.os.as_deref(), Some("Ubuntu 24.04"));
        assert_eq!(u.family, Some(OsFamily::Linux));

        let d = parse_banner("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", 1).expect("ssh");
        assert_eq!(d.os.as_deref(), Some("Debian 12"));

        let db = parse_banner("SSH-2.0-dropbear_2022.83", 1).expect("ssh");
        assert_eq!(db.software, "dropbear");
        assert_eq!(db.version.as_deref(), Some("2022.83"));
        assert_eq!(db.family, Some(OsFamily::Linux));

        let w = parse_banner("SSH-2.0-OpenSSH_for_Windows_8.1", 1).expect("ssh");
        assert_eq!(w.family, Some(OsFamily::Windows));
        assert_eq!(w.software, "OpenSSH for Windows");
        assert_eq!(w.version.as_deref(), Some("8.1"));

        let m = parse_banner("SSH-2.0-ROSSSH", 1).expect("ssh");
        assert_eq!(m.family, Some(OsFamily::NetworkGear));
        assert_eq!(m.version, None);

        let plain = parse_banner("SSH-2.0-OpenSSH_9.8", 1).expect("ssh");
        assert_eq!(plain.family, None);

        assert_eq!(parse_banner("HTTP/1.1 400", 1), None);
        assert_eq!(parse_banner("SSH-", 1), None);
        // Hostile bytes are cleaned and cut short.
        let long = format!("SSH-2.0-{}\u{7}\u{1b}[2J", "x".repeat(5000));
        let h = parse_banner(&long, 1).expect("ssh");
        assert!(h.banner.chars().count() <= 255);
        assert!(h.software.chars().count() <= 40);
        assert!(!h.banner.chars().any(char::is_control));
    }

    #[test]
    fn finds_the_version_line() {
        assert_eq!(
            version_line(b"hello\r\nSSH-2.0-dropbear\r\n").as_deref(),
            Some("SSH-2.0-dropbear")
        );
        assert_eq!(version_line(b"no ssh here"), None);
    }
}
