//! Read-only probes of the services PCs and file servers offer: Windows
//! file sharing (SMB), remote login (SSH) and Remote Desktop (RDP).
//!
//! None of them log in. SMB and RDP stop at the server's NTLM challenge,
//! which carries the computer name, domain and Windows version; no
//! credentials are ever sent, and the connection is closed before any
//! authentication. Everything received is treated as hostile: every read
//! has a byte limit and a deadline, every field is bounds-checked, and
//! every string is cleaned before it is kept.

pub mod ntlm;
pub mod rdp;
pub mod smb;
pub mod ssh;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// Longest text kept from any field.
pub const MAX_TEXT: usize = 128;

pub(crate) fn le16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

pub(crate) fn le32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub(crate) fn le64(b: &[u8], at: usize) -> Option<u64> {
    let s = b.get(at..at.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_le_bytes(a))
}

/// Printable text: control characters become spaces, runs of space
/// collapse, at most `max` characters.
pub fn clean_text(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    let mut space = false;
    for c in text.chars() {
        if count >= max {
            break;
        }
        if c.is_control() || c.is_whitespace() {
            space = !out.is_empty();
            continue;
        }
        if space {
            out.push(' ');
            count += 1;
            space = false;
            if count >= max {
                break;
            }
        }
        out.push(c);
        count += 1;
    }
    out
}

/// UTF-16LE bytes as cleaned text. An odd trailing byte is ignored.
pub(crate) fn utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .take(MAX_TEXT * 2)
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    clean_text(&String::from_utf16_lossy(&units), MAX_TEXT)
}

/// One DER/BER element with a definite length. `content` must be shorter
/// than 64 KiB, which everything built here is.
pub(crate) fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let n = content.len().min(0xFFFF);
    let mut out = Vec::with_capacity(n + 4);
    out.push(tag);
    if n < 0x80 {
        out.push(n as u8);
    } else if n <= 0xFF {
        out.extend_from_slice(&[0x81, n as u8]);
    } else {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, (n & 0xFF) as u8]);
    }
    out.extend_from_slice(&content[..n]);
    out
}

/// A stream whose read wait can be set: plain TCP, or TLS over TCP.
pub(crate) trait Timed: Read + Write {
    fn set_wait(&mut self, wait: Duration);
}

impl Timed for TcpStream {
    fn set_wait(&mut self, wait: Duration) {
        let _ = self.set_read_timeout(Some(wait.max(Duration::from_millis(1))));
    }
}

impl Timed for native_tls::TlsStream<TcpStream> {
    fn set_wait(&mut self, wait: Duration) {
        let _ = self
            .get_ref()
            .set_read_timeout(Some(wait.max(Duration::from_millis(1))));
    }
}

/// Read one message. `frame` gives the message's full length once enough
/// of it has arrived (or `None` while it cannot tell yet). Gives up at
/// `limit` bytes, at `deadline`, or when the peer closes; returns only a
/// complete message.
pub(crate) fn read_frame(
    stream: &mut impl Timed,
    limit: usize,
    deadline: Instant,
    frame: impl Fn(&[u8]) -> Option<usize>,
) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        if let Some(total) = frame(&out) {
            if total > limit || total == 0 {
                return None;
            }
            if out.len() >= total {
                out.truncate(total);
                return Some(out);
            }
        }
        if out.len() >= limit {
            return None;
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        stream.set_wait(deadline - now);
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return None,
            Ok(n) => {
                let take = n.min(limit - out.len());
                out.extend_from_slice(&buf[..take]);
            }
        }
    }
}

/// Connect with a time limit, and set the write wait.
pub(crate) fn connect(addr: std::net::SocketAddr, timeout: Duration) -> Option<TcpStream> {
    let stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_nodelay(true);
    Some(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_little_endian_within_bounds() {
        let b = [1, 2, 3, 4, 5, 6, 7, 8, 9];
        assert_eq!(le16(&b, 0), Some(0x0201));
        assert_eq!(le32(&b, 5), Some(0x0908_0706));
        assert_eq!(le32(&b, 6), None);
        assert_eq!(le64(&b, 1), Some(0x0908_0706_0504_0302));
        assert_eq!(le16(&b, usize::MAX), None);
    }

    #[test]
    fn cleans_text() {
        assert_eq!(clean_text("  a\r\n\tb\u{0}c  ", 10), "a b c");
        assert_eq!(clean_text("abcdef", 3), "abc");
        assert_eq!(utf16le(&[b'H', 0, b'i', 0, 7]), "Hi");
    }

    #[test]
    fn der_lengths() {
        assert_eq!(der(0x04, &[1, 2]), vec![0x04, 2, 1, 2]);
        let long = der(0x04, &[0; 200]);
        assert_eq!(&long[..3], &[0x04, 0x81, 200]);
        let longer = der(0x04, &[0; 300]);
        assert_eq!(&longer[..4], &[0x04, 0x82, 1, 44]);
    }
}
