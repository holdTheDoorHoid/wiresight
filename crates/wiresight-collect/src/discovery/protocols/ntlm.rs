//! The first two NTLM messages, and nothing more.
//!
//! A client opens NTLM with a NEGOTIATE message (no user name, no
//! password, no hash). The server answers with a CHALLENGE that lists its
//! computer and domain names and, on Windows, its version. That is all
//! Wiresight reads: it never sends the third message (AUTHENTICATE), so it
//! never logs in or tries a password.

use serde::{Deserialize, Serialize};

use super::{der, le16, le32, le64, utf16le};

const SIGNATURE: &[u8; 8] = b"NTLMSSP\0";
/// Object identifier of NTLM in SPNEGO: 1.3.6.1.4.1.311.2.2.10.
pub(crate) const NTLM_OID: [u8; 12] = [
    0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A,
];
/// SPNEGO: 1.3.6.1.5.5.2.
const SPNEGO_OID: [u8; 8] = [0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02];
/// Kerberos (MS and standard).
const KRB_OIDS: [[u8; 11]; 2] = [
    [
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x82, 0xF7, 0x12, 0x01, 0x02, 0x02,
    ],
    [
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02,
    ],
];
/// Target-info entries read at most.
const MAX_PAIRS: usize = 32;

/// What a server's NTLM challenge says about it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NtlmInfo {
    /// NetBIOS computer and domain (or workgroup) names.
    pub computer: Option<String>,
    pub domain: Option<String>,
    /// DNS computer, domain and forest names.
    pub dns_computer: Option<String>,
    pub dns_domain: Option<String>,
    pub dns_forest: Option<String>,
    /// Windows version: major, minor, build. Samba and others send a fixed
    /// or empty one.
    pub version: Option<(u8, u8, u16)>,
    /// The server's clock, Unix seconds.
    pub server_time: Option<u64>,
}

impl NtlmInfo {
    /// The Windows release for the version, when it is a real Windows
    /// build.
    pub fn windows(&self) -> Option<String> {
        let (major, minor, build) = self.version?;
        windows_release(major, minor, build).map(str::to_owned)
    }

    /// "10.0.22631".
    pub fn version_text(&self) -> Option<String> {
        self.version.map(|(a, b, build)| format!("{a}.{b}.{build}"))
    }

    /// A placeholder version with no build number, as Samba and other
    /// non-Windows servers send.
    pub fn non_windows_version(&self) -> bool {
        matches!(self.version, Some((_, _, 0)))
    }

    /// Joined to a Windows domain: the DNS domain is more than the
    /// computer's own name.
    pub fn in_domain(&self) -> bool {
        match (&self.dns_domain, &self.dns_computer) {
            (Some(domain), Some(computer)) => {
                !domain.eq_ignore_ascii_case(computer) && domain.contains('.')
            }
            _ => false,
        }
    }
}

/// Windows releases by version and build.
pub fn windows_release(major: u8, minor: u8, build: u16) -> Option<&'static str> {
    Some(match (major, minor, build) {
        (_, _, 0) => return None,
        (5, 1, _) => "Windows XP",
        (5, 2, _) => "Windows Server 2003 or XP x64",
        (6, 0, _) => "Windows Vista or Server 2008",
        (6, 1, _) => "Windows 7 or Server 2008 R2",
        (6, 2, _) => "Windows 8 or Server 2012",
        (6, 3, _) => "Windows 8.1 or Server 2012 R2",
        (10, 0, b) => match b {
            ..=10239 => "Windows 10 (preview)",
            10240 => "Windows 10 1507",
            10586 => "Windows 10 1511",
            14393 => "Windows 10 1607 or Server 2016",
            15063 => "Windows 10 1703",
            16299 => "Windows 10 1709",
            17134 => "Windows 10 1803",
            17763 => "Windows 10 1809 or Server 2019",
            18362 => "Windows 10 1903",
            18363 => "Windows 10 1909",
            // Windows 10 2004 to 22H2 all report the base build.
            19041 => "Windows 10 (2004 to 22H2)",
            19042 => "Windows 10 20H2",
            19043 => "Windows 10 21H1",
            19044 => "Windows 10 21H2",
            19045 => "Windows 10 22H2",
            20348 => "Windows Server 2022",
            22000 => "Windows 11 21H2",
            22621 => "Windows 11 22H2",
            22631 => "Windows 11 23H2",
            25398 => "Windows Server 23H2",
            26100 => "Windows 11 24H2 or Server 2025",
            26200 => "Windows 11 25H2",
            10241..=21999 => "Windows 10 or Server",
            _ => "Windows 11 or Server",
        },
        _ => return None,
    })
}

/// The NEGOTIATE message: asks for target information and the version.
/// It names no user, domain or workstation.
pub fn negotiate_message() -> Vec<u8> {
    let mut m = Vec::with_capacity(40);
    m.extend_from_slice(SIGNATURE);
    m.extend_from_slice(&1u32.to_le_bytes());
    // Unicode, OEM, request target, sign, LM key, NTLM, always sign,
    // extended session security, version, 128-bit, key exchange, 56-bit.
    m.extend_from_slice(&0xE208_8297u32.to_le_bytes());
    m.extend_from_slice(&[0; 16]); // empty domain and workstation fields
    m.extend_from_slice(&[10, 0, 0, 0, 0, 0, 0, 15]); // version, NTLM revision 15
    m
}

/// The NEGOTIATE message wrapped in an SPNEGO NegTokenInit offering NTLM
/// only, as SMB sends it.
pub fn spnego_negotiate() -> Vec<u8> {
    let mech_types = der(0xA0, &der(0x30, &NTLM_OID));
    let mech_token = der(0xA2, &der(0x04, &negotiate_message()));
    let init = der(0xA0, &der(0x30, &[mech_types, mech_token].concat()));
    der(0x60, &[SPNEGO_OID.to_vec(), init].concat())
}

/// Which login methods an SPNEGO offer lists: NTLM and Kerberos.
pub fn offers(blob: &[u8]) -> (bool, bool) {
    let has = |needle: &[u8]| blob.windows(needle.len()).any(|w| w == needle);
    (has(&NTLM_OID), KRB_OIDS.iter().any(|oid| has(oid)))
}

/// Find a CHALLENGE message anywhere in `bytes` (inside SPNEGO or
/// CredSSP framing) and read it.
pub fn find_challenge(bytes: &[u8]) -> Option<NtlmInfo> {
    let at = bytes
        .windows(12)
        .position(|w| &w[..8] == SIGNATURE && w[8..12] == [2, 0, 0, 0])?;
    parse_challenge(&bytes[at..])
}

/// Read a CHALLENGE message. Offsets inside it are checked against its
/// length; anything out of range is skipped.
pub fn parse_challenge(msg: &[u8]) -> Option<NtlmInfo> {
    if msg.get(..8)? != SIGNATURE || le32(msg, 8)? != 2 {
        return None;
    }
    let flags = le32(msg, 20)?;
    let field = |at: usize| -> Option<&[u8]> {
        let len = usize::from(le16(msg, at)?);
        let offset = usize::try_from(le32(msg, at + 4)?).ok()?;
        msg.get(offset..offset.checked_add(len)?)
    };
    let mut info = NtlmInfo::default();
    // Version, when the server says it is there.
    if flags & 0x0200_0000 != 0
        && let Some(v) = msg.get(48..56)
    {
        info.version = Some((v[0], v[1], u16::from_le_bytes([v[2], v[3]])));
    }
    let Some(mut pairs) = field(40) else {
        // No target information: fall back to the target name.
        if let Some(name) = field(12).map(utf16le).filter(|s| !s.is_empty()) {
            info.domain = Some(name);
        }
        return Some(info);
    };
    for _ in 0..MAX_PAIRS {
        let (Some(id), Some(len)) = (le16(pairs, 0), le16(pairs, 2)) else {
            break;
        };
        let len = usize::from(len);
        let Some(value) = pairs.get(4..4 + len) else {
            break;
        };
        let text = || Some(utf16le(value)).filter(|s| !s.is_empty());
        match id {
            0 => break,
            1 => info.computer = text(),
            2 => info.domain = text(),
            3 => info.dns_computer = text(),
            4 => info.dns_domain = text(),
            5 => info.dns_forest = text(),
            7 => {
                info.server_time = le64(value, 0)
                    .map(|ft| ft / 10_000_000)
                    .and_then(|s| s.checked_sub(11_644_473_600));
            }
            _ => {}
        }
        pairs = &pairs[4 + len..];
    }
    Some(info)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A CHALLENGE as a Windows 11 23H2 PC in the workgroup-like domain
    /// "LAB" sends it.
    pub(crate) fn challenge_fixture() -> Vec<u8> {
        let parts: [&[u8]; 18] = [
            b"NTLMSSP\0",
            &[0x02, 0x00, 0x00, 0x00],
            // Target name: 6 bytes at 56.
            &[0x06, 0x00, 0x06, 0x00, 0x38, 0x00, 0x00, 0x00],
            &[0x15, 0x82, 0x8A, 0xE2],
            &[0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF],
            &[0; 8],
            // Target info: 104 bytes at 62.
            &[0x68, 0x00, 0x68, 0x00, 0x3E, 0x00, 0x00, 0x00],
            // Version 10.0.22631, NTLM revision 15.
            &[0x0A, 0x00, 0x67, 0x58, 0x00, 0x00, 0x00, 0x0F],
            &[b'L', 0, b'A', 0, b'B', 0],
            &[0x02, 0x00, 0x06, 0x00, b'L', 0, b'A', 0, b'B', 0],
            &[0x01, 0x00, 0x0E, 0x00],
            &[
                b'D', 0, b'E', 0, b'S', 0, b'K', 0, b'-', 0, b'0', 0, b'1', 0,
            ],
            &[0x04, 0x00, 0x12, 0x00],
            b"l\0a\0b\0.\0l\0o\0c\0a\0l\0",
            &[0x03, 0x00, 0x22, 0x00],
            b"d\0e\0s\0k\0-\x000\x001\0.\0l\0a\0b\0.\0l\0o\0c\0a\0l\0",
            // Timestamp 2024-01-01 00:00:00 UTC.
            &[
                0x07, 0x00, 0x08, 0x00, 0x00, 0xC0, 0x89, 0x76, 0x45, 0x3C, 0xDA, 0x01,
            ],
            &[0x00, 0x00, 0x00, 0x00],
        ];
        parts.concat()
    }

    #[test]
    fn negotiate_has_no_names() {
        let m = negotiate_message();
        assert_eq!(m.len(), 40);
        assert_eq!(&m[..8], SIGNATURE);
        assert_eq!(le32(&m, 8), Some(1));
        assert!(m[16..32].iter().all(|&b| b == 0));
        let spnego = spnego_negotiate();
        assert_eq!(spnego[0], 0x60);
        assert_eq!(usize::from(spnego[1]) + 2, spnego.len());
        assert!(spnego.windows(40).any(|w| w == m.as_slice()));
        assert_eq!(offers(&spnego), (true, false));
    }

    #[test]
    fn reads_a_challenge() {
        let fixture = challenge_fixture();
        let info = parse_challenge(&fixture).expect("challenge");
        assert_eq!(info.computer.as_deref(), Some("DESK-01"));
        assert_eq!(info.domain.as_deref(), Some("LAB"));
        assert_eq!(info.dns_computer.as_deref(), Some("desk-01.lab.local"));
        assert_eq!(info.dns_domain.as_deref(), Some("lab.local"));
        assert_eq!(info.version, Some((10, 0, 22631)));
        assert_eq!(info.windows().as_deref(), Some("Windows 11 23H2"));
        assert_eq!(info.server_time, Some(1_704_067_200));
        assert!(info.in_domain());
        // Found inside other framing too.
        let mut wrapped = vec![0xA1, 0x81, 0x99, 0x30, 0x00];
        wrapped.extend_from_slice(&fixture);
        assert_eq!(find_challenge(&wrapped), Some(info));
    }

    #[test]
    fn hostile_challenges_are_bounded() {
        let fixture = challenge_fixture();
        // Every truncation parses or fails without panicking.
        for n in 0..fixture.len() {
            let _ = parse_challenge(&fixture[..n]);
        }
        // Offsets and lengths pointing past the end are ignored.
        let mut bad = fixture.clone();
        bad[44] = 0xFF;
        bad[45] = 0xFF;
        bad[46] = 0xFF;
        bad[47] = 0xFF;
        let info = parse_challenge(&bad).expect("still a challenge");
        assert_eq!(info.computer, None);
        assert_eq!(info.domain.as_deref(), Some("LAB"));
        // A pair longer than what is left stops the walk.
        let mut long = fixture.clone();
        long[64] = 0xFF;
        long[65] = 0x7F;
        assert_eq!(parse_challenge(&long).expect("parses").computer, None);
        // Wrong message type.
        let mut wrong = fixture;
        wrong[8] = 3;
        assert_eq!(parse_challenge(&wrong), None);
        assert_eq!(find_challenge(b"NTLMSSP\0"), None);
    }

    #[test]
    fn windows_builds() {
        assert_eq!(windows_release(10, 0, 19045), Some("Windows 10 22H2"));
        assert_eq!(windows_release(10, 0, 20348), Some("Windows Server 2022"));
        assert_eq!(
            windows_release(6, 1, 7601),
            Some("Windows 7 or Server 2008 R2")
        );
        assert_eq!(windows_release(6, 1, 0), None);
        assert_eq!(windows_release(10, 0, 27000), Some("Windows 11 or Server"));
    }
}
