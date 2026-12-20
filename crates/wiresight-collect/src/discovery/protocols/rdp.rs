//! Remote Desktop (RDP, TCP 3389), without logging in.
//!
//! The opening X.224 connection request says which security the client
//! can use; the server's answer shows whether it requires Network Level
//! Authentication (NLA, through CredSSP), which keeps the login screen
//! away from anyone who has not proved who they are first. A second
//! request offering only TLS tells "supports NLA" from "requires NLA".
//!
//! Optionally, Wiresight opens CredSSP with an NTLM NEGOTIATE inside TLS
//! and reads the server's NTLM CHALLENGE (computer name, domain, Windows
//! version), then closes the connection: no user name or password is ever
//! sent.

use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::ntlm::{self, NtlmInfo};
use super::{Timed, connect, der, le32, read_frame};

/// Largest message read.
const MAX_MESSAGE: usize = 8 * 1024;

pub const PROTOCOL_RDP: u32 = 0;
pub const PROTOCOL_SSL: u32 = 1;
pub const PROTOCOL_HYBRID: u32 = 2;
pub const PROTOCOL_HYBRID_EX: u32 = 8;

/// What a Remote Desktop server said about itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RdpInfo {
    /// Unix seconds.
    pub at: u64,
    /// The security it picked when offered everything.
    pub security: Option<String>,
    /// Network Level Authentication offered.
    pub nla: bool,
    /// Network Level Authentication required; `None` when unclear.
    pub nla_required: Option<bool>,
    /// Allows "restricted admin" logins.
    pub restricted_admin: bool,
    /// A refusal, in words.
    pub refused: Option<String>,
    /// From its NTLM challenge.
    pub challenge: Option<NtlmInfo>,
}

/// A connection request offering `protocols`.
pub fn connection_request(protocols: u32) -> Vec<u8> {
    let mut m = vec![0x03, 0x00, 0x00, 19];
    // X.224 connection request: length 14, CR, no references, class 0.
    m.extend_from_slice(&[14, 0xE0, 0, 0, 0, 0, 0]);
    // RDP negotiation request.
    m.extend_from_slice(&[0x01, 0x00, 0x08, 0x00]);
    m.extend_from_slice(&protocols.to_le_bytes());
    m
}

/// Total length of a TPKT once its header is in.
fn tpkt_len(b: &[u8]) -> Option<usize> {
    let h = b.get(..4)?;
    if h[0] != 3 {
        return Some(usize::MAX);
    }
    Some(usize::from(u16::from_be_bytes([h[2], h[3]])))
}

/// The server's answer to a connection request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirm {
    Selected {
        protocol: u32,
        flags: u8,
    },
    Failure(u32),
    /// No negotiation data: an old server that only knows standard RDP
    /// security.
    Legacy,
}

pub fn parse_confirm(frame: &[u8]) -> Option<Confirm> {
    if tpkt_len(frame)? != frame.len() || frame.len() < 11 {
        return None;
    }
    let li = usize::from(frame[4]);
    if frame[5] & 0xF0 != 0xD0 || li + 5 > frame.len() || li < 6 {
        return None;
    }
    let Some(neg) = frame.get(11..19).filter(|_| li >= 14) else {
        return Some(Confirm::Legacy);
    };
    let value = le32(neg, 4)?;
    match neg[0] {
        0x02 => Some(Confirm::Selected {
            protocol: value,
            flags: neg[1],
        }),
        0x03 => Some(Confirm::Failure(value)),
        _ => None,
    }
}

pub fn protocol_name(p: u32) -> &'static str {
    match p {
        PROTOCOL_RDP => "Standard RDP security (old, weak)",
        PROTOCOL_SSL => "TLS without Network Level Authentication",
        PROTOCOL_HYBRID => "Network Level Authentication (CredSSP)",
        PROTOCOL_HYBRID_EX => "Network Level Authentication (CredSSP, extended)",
        _ => "Other",
    }
}

pub fn failure_name(code: u32) -> String {
    match code {
        1 => "It requires TLS".into(),
        2 => "It does not allow TLS".into(),
        3 => "It has no certificate for TLS".into(),
        4 => "It found the request inconsistent".into(),
        5 => "It requires Network Level Authentication".into(),
        6 => "It requires TLS with a user certificate".into(),
        other => format!("Refused (code {other})"),
    }
}

/// A CredSSP TSRequest carrying `token` (an NTLM message).
pub fn ts_request(token: &[u8]) -> Vec<u8> {
    let version = der(0xA0, &der(0x02, &[6]));
    let item = der(0x30, &der(0xA0, &der(0x04, token)));
    let tokens = der(0xA1, &der(0x30, &item));
    der(0x30, &[version, tokens].concat())
}

/// Total length of a DER element once its header is in.
fn der_len(b: &[u8]) -> Option<usize> {
    if b.first()? != &0x30 {
        return Some(usize::MAX);
    }
    let first = *b.get(1)?;
    match first {
        0..=0x7F => Some(2 + usize::from(first)),
        0x81 => Some(3 + usize::from(*b.get(2)?)),
        0x82 => Some(4 + usize::from(u16::from_be_bytes([*b.get(2)?, *b.get(3)?]))),
        _ => Some(usize::MAX),
    }
}

fn ask(addr: SocketAddr, protocols: u32, timeout: Duration) -> Option<(TcpStream, Confirm)> {
    let deadline = Instant::now() + timeout * 2;
    let mut stream = connect(addr, timeout)?;
    stream.write_all(&connection_request(protocols)).ok()?;
    let reply = read_frame(&mut stream, MAX_MESSAGE, deadline, tpkt_len)?;
    Some((stream, parse_confirm(&reply)?))
}

/// Open CredSSP inside TLS and read the NTLM challenge.
fn credssp_challenge(stream: TcpStream, timeout: Duration) -> Option<NtlmInfo> {
    let deadline = Instant::now() + timeout * 3;
    let _ = stream.set_read_timeout(Some(timeout * 2));
    let _ = stream.set_write_timeout(Some(timeout * 2));
    // Remote Desktop servers use self-made certificates; nothing secret is
    // sent, so the certificate is not checked.
    let connector = native_tls::TlsConnector::builder()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true)
        .build()
        .ok()?;
    let mut tls = connector.connect("rdp", stream).ok()?;
    tls.write_all(&ts_request(&ntlm::negotiate_message()))
        .ok()?;
    tls.set_wait(timeout);
    let reply = read_frame(&mut tls, MAX_MESSAGE, deadline, der_len)?;
    let _ = tls.shutdown();
    ntlm::find_challenge(&reply)
}

/// Talk to `addr` (already checked to be local). `None` when it does not
/// speak RDP.
pub fn probe(addr: SocketAddr, timeout: Duration, challenge: bool, at: u64) -> Option<RdpInfo> {
    let (stream, first) = ask(
        addr,
        PROTOCOL_SSL | PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX,
        timeout,
    )?;
    let mut info = RdpInfo {
        at,
        ..Default::default()
    };
    match first {
        Confirm::Selected { protocol, flags } => {
            info.security = Some(protocol_name(protocol).to_owned());
            info.nla = matches!(protocol, PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX);
            info.restricted_admin = flags & 0x08 != 0;
            if protocol == PROTOCOL_SSL || protocol == PROTOCOL_RDP {
                info.nla_required = Some(false);
            }
            if info.nla && challenge {
                info.challenge = credssp_challenge(stream, timeout);
            }
        }
        Confirm::Failure(code) => info.refused = Some(failure_name(code)),
        Confirm::Legacy => {
            info.security = Some(protocol_name(PROTOCOL_RDP).to_owned());
            info.nla_required = Some(false);
        }
    }
    if info.nla {
        // Offer TLS alone: a server that requires NLA refuses.
        info.nla_required = match ask(addr, PROTOCOL_SSL, timeout) {
            Some((_, Confirm::Failure(5))) => Some(true),
            Some((_, Confirm::Selected { .. } | Confirm::Legacy)) => Some(false),
            _ => None,
        };
    }
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows 11 with NLA: picks CredSSP, flags 0x1F (extended data,
    /// graphics pipeline, restricted admin, redirected authentication).
    const CONFIRM_NLA: [u8; 19] = [
        0x03, 0x00, 0x00, 0x13, 0x0E, 0xD0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x1F, 0x08, 0x00,
        0x02, 0x00, 0x00, 0x00,
    ];
    /// The same server offered TLS only.
    const FAILURE_NLA_REQUIRED: [u8; 19] = [
        0x03, 0x00, 0x00, 0x13, 0x0E, 0xD0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x03, 0x00, 0x08, 0x00,
        0x05, 0x00, 0x00, 0x00,
    ];
    /// An old server: a connection confirm without negotiation data.
    const LEGACY: [u8; 11] = [
        0x03, 0x00, 0x00, 0x0B, 0x06, 0xD0, 0x00, 0x00, 0x12, 0x34, 0x00,
    ];

    #[test]
    fn request_is_well_formed() {
        let r = connection_request(0x0B);
        assert_eq!(r.len(), 19);
        assert_eq!(tpkt_len(&r), Some(19));
        assert_eq!(usize::from(r[4]) + 5, r.len());
        assert_eq!(le32(&r, 15), Some(0x0B));
    }

    #[test]
    fn reads_confirms() {
        assert_eq!(
            parse_confirm(&CONFIRM_NLA),
            Some(Confirm::Selected {
                protocol: PROTOCOL_HYBRID,
                flags: 0x1F
            })
        );
        assert_eq!(
            parse_confirm(&FAILURE_NLA_REQUIRED),
            Some(Confirm::Failure(5))
        );
        assert_eq!(parse_confirm(&LEGACY), Some(Confirm::Legacy));
        assert_eq!(failure_name(5), "It requires Network Level Authentication");
        // Truncated, padded or mislabelled: refused, never a panic.
        for n in 0..CONFIRM_NLA.len() {
            assert_eq!(parse_confirm(&CONFIRM_NLA[..n]), None);
        }
        let mut long = CONFIRM_NLA.to_vec();
        long.push(0);
        assert_eq!(parse_confirm(&long), None);
        let mut not_cc = CONFIRM_NLA;
        not_cc[5] = 0xE0;
        assert_eq!(parse_confirm(&not_cc), None);
        let mut big_li = CONFIRM_NLA;
        big_li[4] = 0xFF;
        assert_eq!(parse_confirm(&big_li), None);
        let mut odd_type = CONFIRM_NLA;
        odd_type[11] = 0x09;
        assert_eq!(parse_confirm(&odd_type), None);
    }

    #[test]
    fn credssp_request_and_reply() {
        let req = ts_request(&ntlm::negotiate_message());
        assert_eq!(der_len(&req), Some(req.len()));
        assert!(req.windows(8).any(|w| w == b"NTLMSSP\0"));
        // A TSRequest reply carrying the challenge.
        let challenge = ntlm::tests::challenge_fixture();
        let reply = ts_request(&challenge);
        assert_eq!(der_len(&reply), Some(reply.len()));
        let info = ntlm::find_challenge(&reply).expect("challenge");
        assert_eq!(info.computer.as_deref(), Some("DESK-01"));
        assert_eq!(der_len(&[0x30, 0x85, 1, 2, 3, 4, 5]), Some(usize::MAX));
        assert_eq!(der_len(&[0x04, 0x01]), Some(usize::MAX));
    }
}
