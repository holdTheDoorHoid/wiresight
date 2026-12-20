//! Windows file sharing (SMB, TCP 445), without logging in.
//!
//! 1. An SMB2 NEGOTIATE learns the newest SMB version the server speaks
//!    and whether it insists on signed traffic.
//! 2. When the server offers NTLM, a SESSION_SETUP carrying only an NTLM
//!    NEGOTIATE gets the server's NTLM CHALLENGE (computer name, domain,
//!    Windows version). The connection is closed there: no user name or
//!    password is ever sent.
//! 3. Optionally, an SMB1 NEGOTIATE on a fresh connection shows whether
//!    the old, insecure SMB version 1 is still switched on.

use std::io::Write;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::ntlm::{self, NtlmInfo};
use super::{connect, le16, le32, read_frame};

/// Largest SMB message read.
const MAX_MESSAGE: usize = 16 * 1024;
/// Dialects offered: 2.0.2, 2.1, 3.0, 3.0.2, 3.1.1.
const DIALECTS: [u16; 5] = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311];
const STATUS_OK: u32 = 0;
const STATUS_MORE_PROCESSING: u32 = 0xC000_0016;

/// What a file server said about itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SmbInfo {
    /// Unix seconds.
    pub at: u64,
    /// Newest version it agreed to, such as "3.1.1".
    pub dialect: Option<String>,
    pub signing_required: bool,
    /// Login methods offered.
    pub ntlm: bool,
    pub kerberos: bool,
    /// From its NTLM challenge.
    pub challenge: Option<NtlmInfo>,
    /// SMB version 1 accepted; `None` when not checked.
    pub smb1: Option<bool>,
}

/// The NetBIOS session header in front of every SMB message.
fn session(message: &[u8]) -> Vec<u8> {
    let n = message.len().min(0x00FF_FFFF) as u32;
    let mut out = Vec::with_capacity(message.len() + 4);
    out.push(0);
    out.extend_from_slice(&n.to_be_bytes()[1..]);
    out.extend_from_slice(message);
    out
}

/// Total length of a NetBIOS-framed message once its header is in.
pub(crate) fn frame_len(b: &[u8]) -> Option<usize> {
    let h = b.get(..4)?;
    if h[0] != 0 {
        // Not a session message (keep-alive or refusal): stop.
        return Some(usize::MAX);
    }
    Some(4 + ((usize::from(h[1] & 1) << 16) | (usize::from(h[2]) << 8) | usize::from(h[3])))
}

fn smb2_header(command: u16, message_id: u64) -> Vec<u8> {
    let mut h = Vec::with_capacity(64);
    h.extend_from_slice(b"\xFESMB");
    h.extend_from_slice(&64u16.to_le_bytes());
    h.extend_from_slice(&0u16.to_le_bytes()); // credit charge
    h.extend_from_slice(&0u32.to_le_bytes()); // status
    h.extend_from_slice(&command.to_le_bytes());
    h.extend_from_slice(&1u16.to_le_bytes()); // credits requested
    h.extend_from_slice(&0u32.to_le_bytes()); // flags
    h.extend_from_slice(&0u32.to_le_bytes()); // next command
    h.extend_from_slice(&message_id.to_le_bytes());
    h.extend_from_slice(&0x0000_FEFFu32.to_le_bytes()); // process id
    h.extend_from_slice(&0u32.to_le_bytes()); // tree id
    h.extend_from_slice(&0u64.to_le_bytes()); // session id
    h.extend_from_slice(&[0; 16]); // signature
    h
}

/// SMB2 NEGOTIATE offering 2.0.2 to 3.1.1, with the pre-authentication
/// context 3.1.1 requires.
pub fn negotiate_request() -> Vec<u8> {
    let mut m = smb2_header(0, 0);
    m.extend_from_slice(&36u16.to_le_bytes());
    m.extend_from_slice(&(DIALECTS.len() as u16).to_le_bytes());
    m.extend_from_slice(&1u16.to_le_bytes()); // signing enabled
    m.extend_from_slice(&0u16.to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes()); // capabilities
    // Client GUID: any value; it identifies nothing.
    m.extend_from_slice(b"Wiresight-probe\0");
    // Negotiate contexts: offset (from the SMB2 header), count, reserved.
    let fixed = 64 + 36 + DIALECTS.len() * 2;
    let context_at = fixed.next_multiple_of(8);
    m.extend_from_slice(&(context_at as u32).to_le_bytes());
    m.extend_from_slice(&1u16.to_le_bytes());
    m.extend_from_slice(&0u16.to_le_bytes());
    for d in DIALECTS {
        m.extend_from_slice(&d.to_le_bytes());
    }
    m.resize(context_at, 0);
    // SMB2_PREAUTH_INTEGRITY_CAPABILITIES: SHA-512, 32-byte salt.
    m.extend_from_slice(&1u16.to_le_bytes());
    m.extend_from_slice(&38u16.to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes());
    m.extend_from_slice(&1u16.to_le_bytes());
    m.extend_from_slice(&32u16.to_le_bytes());
    m.extend_from_slice(&1u16.to_le_bytes());
    m.extend_from_slice(&[0x5A; 32]);
    session(&m)
}

/// SESSION_SETUP carrying `token` (an SPNEGO-wrapped NTLM NEGOTIATE).
pub fn session_setup_request(token: &[u8]) -> Vec<u8> {
    let mut m = smb2_header(1, 1);
    m.extend_from_slice(&25u16.to_le_bytes());
    m.push(0); // flags
    m.push(1); // signing enabled
    m.extend_from_slice(&0u32.to_le_bytes()); // capabilities
    m.extend_from_slice(&0u32.to_le_bytes()); // channel
    m.extend_from_slice(&(64u16 + 24).to_le_bytes());
    m.extend_from_slice(&(token.len().min(0xFFFF) as u16).to_le_bytes());
    m.extend_from_slice(&0u64.to_le_bytes()); // previous session
    m.extend_from_slice(token);
    session(&m)
}

/// An SMB1 NEGOTIATE offering only "NT LM 0.12", so a server that has
/// SMB1 switched off cannot answer it with SMB2.
pub fn smb1_negotiate_request() -> Vec<u8> {
    let mut m = Vec::with_capacity(48);
    m.extend_from_slice(b"\xFFSMB");
    m.push(0x72); // negotiate
    m.extend_from_slice(&0u32.to_le_bytes()); // status
    m.push(0x18); // flags: case-insensitive, canonical names
    m.extend_from_slice(&0xC001u16.to_le_bytes()); // unicode, NT status, long names
    m.extend_from_slice(&0u16.to_le_bytes()); // process id high
    m.extend_from_slice(&[0; 8]); // signature
    m.extend_from_slice(&0u16.to_le_bytes()); // reserved
    m.extend_from_slice(&0xFFFFu16.to_le_bytes()); // tree id
    m.extend_from_slice(&0xFEFFu16.to_le_bytes()); // process id
    m.extend_from_slice(&0u16.to_le_bytes()); // user id
    m.extend_from_slice(&0u16.to_le_bytes()); // multiplex id
    m.push(0); // word count
    let dialect = b"\x02NT LM 0.12\0";
    m.extend_from_slice(&(dialect.len() as u16).to_le_bytes());
    m.extend_from_slice(dialect);
    session(&m)
}

/// The SMB2 header of a reply after the NetBIOS header: status, command
/// and the body after it.
fn smb2_reply(frame: &[u8]) -> Option<(u32, u16, &[u8])> {
    let h = frame.get(4..68)?;
    if h.get(..4)? != b"\xFESMB" || le16(h, 4)? != 64 {
        return None;
    }
    Some((le32(h, 8)?, le16(h, 12)?, &frame[4..]))
}

/// A server's NEGOTIATE reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Negotiated {
    pub dialect: u16,
    pub signing_required: bool,
    /// Its SPNEGO offer of login methods, bounded.
    pub security: Vec<u8>,
}

pub fn parse_negotiate(frame: &[u8]) -> Option<Negotiated> {
    let (status, command, msg) = smb2_reply(frame)?;
    if status != STATUS_OK || command != 0 {
        return None;
    }
    let body = msg.get(64..)?;
    if le16(body, 0)? != 65 {
        return None;
    }
    let mode = le16(body, 2)?;
    let dialect = le16(body, 4)?;
    let offset = usize::from(le16(body, 56)?);
    let len = usize::from(le16(body, 58)?);
    let security = msg
        .get(offset..offset.saturating_add(len))
        .unwrap_or(&[])
        .to_vec();
    Some(Negotiated {
        dialect,
        signing_required: mode & 0x02 != 0,
        security,
    })
}

/// The NTLM challenge in a SESSION_SETUP reply.
pub fn parse_session_setup(frame: &[u8]) -> Option<NtlmInfo> {
    let (status, command, msg) = smb2_reply(frame)?;
    if status != STATUS_MORE_PROCESSING || command != 1 {
        return None;
    }
    let body = msg.get(64..)?;
    if le16(body, 0)? != 9 {
        return None;
    }
    let offset = usize::from(le16(body, 4)?);
    let len = usize::from(le16(body, 6)?);
    ntlm::find_challenge(msg.get(offset..offset.saturating_add(len))?)
}

/// Whether an SMB1 NEGOTIATE reply accepted the dialect.
pub fn parse_smb1_negotiate(frame: &[u8]) -> bool {
    let Some(h) = frame.get(4..37) else {
        return false;
    };
    h[..4] == *b"\xFFSMB"
        && h[4] == 0x72
        && le32(h, 5) == Some(0)
        && h[32] >= 1
        && le16(frame, 37) == Some(0)
}

/// "3.1.1" for 0x0311.
pub fn dialect_name(d: u16) -> String {
    match d {
        0x0202 => "2.0.2".into(),
        0x0210 => "2.1".into(),
        0x0300 => "3.0".into(),
        0x0302 => "3.0.2".into(),
        0x0311 => "3.1.1".into(),
        0x02FF => "2 (wildcard)".into(),
        other => format!("0x{other:04x}"),
    }
}

fn exchange(
    stream: &mut std::net::TcpStream,
    request: &[u8],
    deadline: Instant,
) -> Option<Vec<u8>> {
    stream.write_all(request).ok()?;
    read_frame(stream, MAX_MESSAGE, deadline, frame_len)
}

/// Talk to `addr` (already checked to be local). `None` when it does not
/// speak SMB2 at all.
pub fn probe(addr: SocketAddr, timeout: Duration, smb1: bool, at: u64) -> Option<SmbInfo> {
    let deadline = Instant::now() + timeout * 3;
    let mut info = SmbInfo {
        at,
        ..Default::default()
    };
    let mut spoke = false;
    if let Some(mut stream) = connect(addr, timeout)
        && let Some(reply) = exchange(&mut stream, &negotiate_request(), deadline)
        && let Some(negotiated) = parse_negotiate(&reply)
    {
        spoke = true;
        info.dialect = Some(dialect_name(negotiated.dialect));
        info.signing_required = negotiated.signing_required;
        let (ntlm, kerberos) = ntlm::offers(&negotiated.security);
        info.kerberos = kerberos;
        // Some servers send no offer at all; NTLM is then still worth a try.
        info.ntlm = ntlm || negotiated.security.is_empty();
        if info.ntlm
            && let Some(reply) = exchange(
                &mut stream,
                &session_setup_request(&ntlm::spnego_negotiate()),
                deadline,
            )
        {
            info.challenge = parse_session_setup(&reply);
        }
        // Dropping the stream closes it: authentication is never finished.
    }
    if smb1 {
        let deadline = Instant::now() + timeout * 2;
        if let Some(mut stream) = connect(addr, timeout) {
            spoke = true;
            info.smb1 = Some(
                exchange(&mut stream, &smb1_negotiate_request(), deadline)
                    .is_some_and(|r| parse_smb1_negotiate(&r)),
            );
        }
    }
    spoke.then_some(info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::protocols::ntlm::tests::challenge_fixture;

    /// A NEGOTIATE reply as Windows 11 sends it: dialect 3.1.1, signing
    /// enabled but not required, SPNEGO offering NEGOEX and NTLM.
    fn negotiate_fixture() -> Vec<u8> {
        let spnego: &[u8] = &[
            0x60, 0x28, 0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02, 0xA0, 0x1E, 0x30, 0x1C,
            0xA0, 0x1A, 0x30, 0x18, 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02,
            0x02, 0x1E, 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A,
        ];
        let mut f: Vec<u8> = vec![
            0xFE, b'S', b'M', b'B', 0x40, 0x00, 0x00, 0x00, // magic, size, credit charge
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, // status, command, credits
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // flags (reply), next
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // message id
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // process id, tree id
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // session id
        ];
        f.extend_from_slice(&[0; 16]); // signature
        f.extend_from_slice(&[0x41, 0x00, 0x01, 0x00, 0x11, 0x03, 0x02, 0x00]);
        f.extend_from_slice(&[0xAB; 16]); // server GUID
        f.extend_from_slice(&[0x2F, 0x00, 0x00, 0x00]); // capabilities
        f.extend_from_slice(&[0x00, 0x00, 0x80, 0x00]); // max transact
        f.extend_from_slice(&[0x00, 0x00, 0x80, 0x00]); // max read
        f.extend_from_slice(&[0x00, 0x00, 0x80, 0x00]); // max write
        f.extend_from_slice(&[0x00, 0xC0, 0x89, 0x76, 0x45, 0x3C, 0xDA, 0x01]); // time
        f.extend_from_slice(&[0; 8]); // boot time
        f.extend_from_slice(&[0x80, 0x00, spnego.len() as u8, 0x00]); // security buffer at 128
        f.extend_from_slice(&[0xD0, 0x00, 0x00, 0x00]); // contexts at 208
        f.extend_from_slice(spnego);
        session(&f)
    }

    fn setup_fixture() -> Vec<u8> {
        let challenge = challenge_fixture();
        let mut token = vec![0xA1, 0x81, 0x00, 0x30, 0x81, 0x00];
        token.extend_from_slice(&[0xA0, 0x03, 0x0A, 0x01, 0x01, 0xA2, 0x81, 0x00, 0x04, 0x81]);
        token.push(challenge.len() as u8);
        token.extend_from_slice(&challenge);
        let mut f = smb2_header(1, 1);
        f[8..12].copy_from_slice(&STATUS_MORE_PROCESSING.to_le_bytes());
        f.extend_from_slice(&[0x09, 0x00, 0x00, 0x00, 0x48, 0x00]);
        f.extend_from_slice(&(token.len() as u16).to_le_bytes());
        f.extend_from_slice(&token);
        session(&f)
    }

    #[test]
    fn requests_are_well_formed() {
        let r = negotiate_request();
        assert_eq!(frame_len(&r), Some(r.len()));
        assert_eq!(&r[4..8], b"\xFESMB");
        // The negotiate context starts on an 8-byte boundary.
        let context = le32(&r, 4 + 64 + 28).expect("offset") as usize;
        assert_eq!(context % 8, 0);
        assert_eq!(le16(&r, 4 + context), Some(1));
        let s = session_setup_request(&ntlm::spnego_negotiate());
        assert_eq!(frame_len(&s), Some(s.len()));
        assert_eq!(le16(&s, 4 + 12), Some(1));
        // The token holds an NTLM NEGOTIATE and nothing that looks like a
        // user name or password.
        assert!(s.windows(8).any(|w| w == b"NTLMSSP\0"));
        let one = smb1_negotiate_request();
        assert_eq!(frame_len(&one), Some(one.len()));
        assert!(one.windows(10).any(|w| w == b"NT LM 0.12"));
        assert!(!one.windows(5).any(|w| w == b"SMB 2"));
    }

    #[test]
    fn reads_a_negotiate_reply() {
        let f = negotiate_fixture();
        assert_eq!(frame_len(&f), Some(f.len()));
        let n = parse_negotiate(&f).expect("negotiate");
        assert_eq!(n.dialect, 0x0311);
        assert_eq!(dialect_name(n.dialect), "3.1.1");
        assert!(!n.signing_required);
        assert_eq!(ntlm::offers(&n.security), (true, false));
        // Signing required (domain controllers, newer Windows).
        let mut required = f.clone();
        required[4 + 64 + 2] = 0x03;
        assert!(
            parse_negotiate(&required)
                .expect("negotiate")
                .signing_required
        );
        // An error status is not a reply.
        let mut error = f.clone();
        error[4 + 8..4 + 12].copy_from_slice(&0xC000_0022u32.to_le_bytes());
        assert_eq!(parse_negotiate(&error), None);
        // Truncated anywhere: no panic.
        for n in 0..f.len() {
            let _ = parse_negotiate(&f[..n]);
        }
        // A security buffer pointing past the end is left empty.
        let mut far = f;
        far[4 + 64 + 56] = 0xFF;
        far[4 + 64 + 57] = 0xFF;
        assert!(
            parse_negotiate(&far)
                .expect("negotiate")
                .security
                .is_empty()
        );
    }

    #[test]
    fn reads_the_challenge_from_session_setup() {
        let f = setup_fixture();
        let info = parse_session_setup(&f).expect("challenge");
        assert_eq!(info.computer.as_deref(), Some("DESK-01"));
        assert_eq!(info.windows().as_deref(), Some("Windows 11 23H2"));
        for n in 0..f.len() {
            let _ = parse_session_setup(&f[..n]);
        }
    }

    #[test]
    fn smb1_replies() {
        // Accepted: dialect index 0, word count 17.
        let mut accepted = b"\xFFSMB\x72\0\0\0\0\x98\x01\xC0".to_vec();
        accepted.extend_from_slice(&[0; 20]);
        accepted.push(17);
        accepted.extend_from_slice(&0u16.to_le_bytes());
        accepted.extend_from_slice(&[0; 32]);
        assert!(parse_smb1_negotiate(&session(&accepted)));
        // No dialect chosen (0xFFFF).
        let mut refused = accepted.clone();
        refused[33] = 0xFF;
        refused[34] = 0xFF;
        assert!(!parse_smb1_negotiate(&session(&refused)));
        // An SMB2 reply or nothing at all.
        assert!(!parse_smb1_negotiate(&negotiate_fixture()));
        assert!(!parse_smb1_negotiate(&[]));
        // A non-session NetBIOS header ends the read.
        assert_eq!(frame_len(&[0x83, 0, 0, 1]), Some(usize::MAX));
    }
}
