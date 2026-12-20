//! A web page's icon (`/favicon.ico`) as a fingerprint. Many devices ship
//! the same icon in every unit, so its hash names the product.
//!
//! The hash is the one Shodan uses: MurmurHash3 (32-bit, seed 0) of the
//! icon in base64 with a line break every 76 characters, as a signed
//! number. A SHA-256 is kept too, for display.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Largest icon read.
pub const MAX_ICON: usize = 100 * 1024;

/// A web page icon's fingerprint.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Favicon {
    /// Shodan's hash (`http.favicon.hash`).
    pub mmh3: i32,
    /// SHA-256 as lower-case hex.
    pub sha256: String,
    pub bytes: u32,
    /// The product it belongs to, when known.
    pub product: Option<String>,
}

/// Icons known to belong to one product. Only hashes that are widely
/// published and well established are listed; the list is short on
/// purpose.
const KNOWN: &[(i32, &str)] = &[
    (81_586_312, "Jenkins"),
    (116_323_821, "Spring Boot application"),
    (999_357_577, "Hikvision camera or recorder"),
];

/// The product an icon hash belongs to.
pub fn product(mmh3: i32) -> Option<&'static str> {
    KNOWN.iter().find(|(h, _)| *h == mmh3).map(|(_, p)| *p)
}

/// Base64 with a newline after every 76 characters and at the end, as
/// Python's `base64.encodebytes` writes it.
pub fn base64_lines(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut plain = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                plain.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                plain.push('=');
            }
        }
    }
    let mut out = String::with_capacity(plain.len() + plain.len() / 76 + 1);
    for (i, c) in plain.chars().enumerate() {
        if i > 0 && i % 76 == 0 {
            out.push('\n');
        }
        out.push(c);
    }
    if !data.is_empty() {
        out.push('\n');
    }
    out
}

/// MurmurHash3, x86 32-bit.
pub fn murmur3_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h = seed;
    let (chunks, tail) = data.as_chunks::<4>();
    for chunk in chunks {
        let mut k = u32::from_le_bytes(*chunk);
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    if !tail.is_empty() {
        let mut k = 0u32;
        for (i, &b) in tail.iter().enumerate() {
            k |= u32::from(b) << (8 * i);
        }
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h
}

/// Shodan's favicon hash of `icon`.
pub fn shodan_hash(icon: &[u8]) -> i32 {
    murmur3_32(base64_lines(icon).as_bytes(), 0) as i32
}

/// Fingerprint an icon. `None` for nothing, or for more than [`MAX_ICON`].
pub fn fingerprint(icon: &[u8]) -> Option<Favicon> {
    if icon.is_empty() || icon.len() > MAX_ICON {
        return None;
    }
    let mmh3 = shodan_hash(icon);
    let digest = Sha256::digest(icon);
    let mut sha256 = String::with_capacity(64);
    for byte in digest.iter() {
        sha256.push_str(&format!("{byte:02x}"));
    }
    Some(Favicon {
        mmh3,
        sha256,
        bytes: icon.len() as u32,
        product: product(mmh3).map(str::to_owned),
    })
}

/// A reply body that is an icon rather than an error page: an image type,
/// or bytes that start like one.
pub fn looks_like_image(content_type: Option<&str>, body: &[u8]) -> bool {
    if let Some(ct) = content_type {
        let ct = ct.to_ascii_lowercase();
        if ct.starts_with("image/") {
            return true;
        }
        if ct.starts_with("text/") {
            return false;
        }
    }
    body.starts_with(&[0, 0, 1, 0])
        || body.starts_with(b"\x89PNG")
        || body.starts_with(b"GIF8")
        || body.starts_with(&[0xFF, 0xD8, 0xFF])
        || body.starts_with(b"<svg")
        || body.starts_with(b"BM")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn murmur3_known_values() {
        assert_eq!(murmur3_32(b"", 0), 0);
        assert_eq!(murmur3_32(b"", 1), 0x514E_28B7);
        assert_eq!(murmur3_32(b"hello", 0), 613_153_351);
        assert_eq!(
            murmur3_32(b"The quick brown fox jumps over the lazy dog", 0),
            0x2E4F_F723
        );
    }

    #[test]
    fn base64_like_python() {
        assert_eq!(base64_lines(b""), "");
        assert_eq!(base64_lines(b"hello"), "aGVsbG8=\n");
        assert_eq!(base64_lines(b"ab"), "YWI=\n");
        assert_eq!(base64_lines(b"abc"), "YWJj\n");
        // 57 bytes make exactly one 76-character line.
        let line = base64_lines(&[0u8; 57]);
        assert_eq!(line.len(), 77);
        assert!(line.ends_with('\n'));
        let two = base64_lines(&[0u8; 58]);
        assert_eq!(two.matches('\n').count(), 2);
        assert_eq!(two.find('\n'), Some(76));
    }

    #[test]
    fn fingerprints_and_limits() {
        let icon = [0u8, 0, 1, 0, 1, 0, 16, 16];
        let f = fingerprint(&icon).expect("icon");
        assert_eq!(f.bytes, 8);
        assert_eq!(f.sha256.len(), 64);
        assert_eq!(f.mmh3, shodan_hash(&icon));
        assert!(fingerprint(&[]).is_none());
        assert!(fingerprint(&vec![1u8; MAX_ICON + 1]).is_none());
        assert_eq!(product(81_586_312), Some("Jenkins"));
        assert_eq!(product(1), None);
        assert!(looks_like_image(Some("image/x-icon"), b""));
        assert!(!looks_like_image(Some("text/html"), b"\x89PNG"));
        assert!(looks_like_image(None, &icon));
        assert!(!looks_like_image(None, b"<html>"));
    }
}
