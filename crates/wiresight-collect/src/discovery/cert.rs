//! What a TLS certificate says: who it is for, who issued it, when it is
//! valid, its key and its signature. Read from the DER bytes a device sends
//! during the TLS handshake; nothing is verified, as this is inspection
//! only.
//!
//! The certificate comes from the network and is treated as hostile: the
//! reader has a size limit, never recurses on input, checks every length,
//! and cleans every text before keeping it.

use serde::{Deserialize, Serialize};

/// Largest certificate read.
pub const MAX_CERT: usize = 16 * 1024;
/// Names kept from the subject alternative names.
const MAX_SANS: usize = 16;
/// Longest text kept from a name.
const MAX_TEXT: usize = 100;
/// "Expires soon" means within this many seconds.
pub const SOON: i64 = 30 * 86_400;

/// The parts of a certificate worth showing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CertInfo {
    /// The subject's common name.
    pub subject_cn: Option<String>,
    /// The subject's organisation.
    pub subject_org: Option<String>,
    /// Other names it is valid for (DNS names and addresses).
    pub sans: Vec<String>,
    /// The issuer's common name, or its organisation.
    pub issuer: Option<String>,
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    /// Issued by itself rather than by a certificate authority.
    pub self_signed: bool,
    /// "RSA", "EC", "Ed25519" and so on.
    pub key_type: String,
    pub key_bits: u32,
    /// Such as "SHA-256 with RSA".
    pub signature: String,
}

/// Something wrong with a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertFlag {
    Expired,
    NotYetValid,
    ExpiresSoon,
    WeakKey,
    Sha1,
    Md5,
}

impl CertFlag {
    pub fn label(self) -> &'static str {
        match self {
            CertFlag::Expired => "Certificate expired",
            CertFlag::NotYetValid => "Certificate not valid yet",
            CertFlag::ExpiresSoon => "Expires within 30 days",
            CertFlag::WeakKey => "Weak key (RSA under 2048 bits)",
            CertFlag::Sha1 => "SHA-1 signature",
            CertFlag::Md5 => "MD5 signature",
        }
    }

    /// One plain sentence on what it means.
    pub fn explain(self) -> &'static str {
        match self {
            CertFlag::Expired => {
                "Browsers warn about this page. On a home device it usually means the \
                 certificate was never renewed; update the device if you can."
            }
            CertFlag::NotYetValid => {
                "Its start date is in the future. The device's clock may be wrong."
            }
            CertFlag::ExpiresSoon => "It stops being valid within a month.",
            CertFlag::WeakKey => {
                "Keys this short can be broken with enough computing power. Newer firmware \
                 often fixes it."
            }
            CertFlag::Sha1 | CertFlag::Md5 => {
                "Signed with an outdated method that can be forged. Newer firmware often \
                 fixes it."
            }
        }
    }
}

impl CertInfo {
    /// What is wrong with it at `now` (Unix seconds).
    pub fn flags(&self, now: i64) -> Vec<CertFlag> {
        let mut flags = Vec::new();
        if self.not_after != 0 && now > self.not_after {
            flags.push(CertFlag::Expired);
        } else if self.not_after != 0 && self.not_after - now <= SOON {
            flags.push(CertFlag::ExpiresSoon);
        }
        if self.not_before != 0 && now < self.not_before {
            flags.push(CertFlag::NotYetValid);
        }
        if self.key_type == "RSA" && self.key_bits > 0 && self.key_bits < 2048 {
            flags.push(CertFlag::WeakKey);
        }
        if self.signature.starts_with("SHA-1") {
            flags.push(CertFlag::Sha1);
        }
        if self.signature.starts_with("MD5") || self.signature.starts_with("MD2") {
            flags.push(CertFlag::Md5);
        }
        flags
    }

    /// "RSA 2048-bit".
    pub fn key(&self) -> String {
        match (self.key_type.as_str(), self.key_bits) {
            ("", _) => "Unknown".into(),
            (kind, 0) => kind.to_owned(),
            (kind, bits) => format!("{kind} {bits}-bit"),
        }
    }
}

/// One DER element: its tag, its contents, and what follows it.
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    // High tag numbers never appear in the parts read here.
    if tag & 0x1F == 0x1F {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7F);
        // Zero is the indefinite form, which DER forbids.
        if count == 0 || count > 3 || rest.len() < count {
            return None;
        }
        let len = rest[..count]
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        (len, &rest[count..])
    };
    if len > rest.len() {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// The contents of an element with `tag`.
fn expect(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (t, value, rest) = tlv(input)?;
    (t == tag).then_some((value, rest))
}

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OID: u8 = 0x06;

/// An object identifier in dotted form.
fn oid(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.len() > 32 {
        return None;
    }
    let mut parts: Vec<u64> = Vec::new();
    let mut value: u64 = 0;
    for &b in bytes {
        if value > (u64::MAX >> 8) {
            return None;
        }
        value = (value << 7) | u64::from(b & 0x7F);
        if b & 0x80 == 0 {
            if parts.is_empty() {
                let first = (value / 40).min(2);
                parts.push(first);
                parts.push(value - first * 40);
            } else {
                parts.push(value);
            }
            value = 0;
        }
    }
    Some(
        parts
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join("."),
    )
}

/// Printable text from a name's value.
fn text(tag: u8, bytes: &[u8]) -> Option<String> {
    let raw = match tag {
        // BMPString: UTF-16, big-endian.
        0x1E => {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            String::from_utf16_lossy(&units)
        }
        0x0C | 0x13 | 0x14 | 0x16 | 0x1A => String::from_utf8_lossy(bytes).into_owned(),
        _ => return None,
    };
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT)
        .collect::<String>()
        .trim()
        .to_owned();
    (!clean.is_empty()).then_some(clean)
}

/// The common name and organisation in a distinguished name.
fn name_parts(mut name: &[u8]) -> (Option<String>, Option<String>) {
    let (mut cn, mut org) = (None, None);
    for _ in 0..32 {
        let Some((set, rest)) = expect(name, SET) else {
            break;
        };
        name = rest;
        let mut set = set;
        for _ in 0..8 {
            let Some((pair, after)) = expect(set, SEQUENCE) else {
                break;
            };
            set = after;
            let Some((id, value)) = expect(pair, OID) else {
                continue;
            };
            let Some((tag, value, _)) = tlv(value) else {
                continue;
            };
            match id {
                [0x55, 0x04, 0x03] if cn.is_none() => cn = text(tag, value),
                [0x55, 0x04, 0x0A] if org.is_none() => org = text(tag, value),
                _ => {}
            }
        }
    }
    (cn, org)
}

/// Days since 1970-01-01 of a civil date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// UTCTime or GeneralizedTime, in Unix seconds.
fn time(tag: u8, bytes: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(bytes).ok()?;
    let s = s.strip_suffix('Z')?;
    let digits = |r: std::ops::Range<usize>| -> Option<i64> {
        let part = s.get(r)?;
        part.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| part.parse().ok())?
    };
    let (year, rest) = match tag {
        0x17 => {
            let yy = digits(0..2)?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
        }
        0x18 => (digits(0..4)?, 4),
        _ => return None,
    };
    let month = digits(rest..rest + 2)?;
    let day = digits(rest + 2..rest + 4)?;
    let hour = digits(rest + 4..rest + 6)?;
    let minute = digits(rest + 6..rest + 8)?;
    let second = digits(rest + 8..rest + 10).unwrap_or(0);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

fn signature_name(id: &str) -> String {
    match id {
        "1.2.840.113549.1.1.2" => "MD2 with RSA",
        "1.2.840.113549.1.1.4" => "MD5 with RSA",
        "1.2.840.113549.1.1.5" => "SHA-1 with RSA",
        "1.2.840.113549.1.1.10" => "RSA-PSS",
        "1.2.840.113549.1.1.11" => "SHA-256 with RSA",
        "1.2.840.113549.1.1.12" => "SHA-384 with RSA",
        "1.2.840.113549.1.1.13" => "SHA-512 with RSA",
        "1.2.840.113549.1.1.14" => "SHA-224 with RSA",
        "1.2.840.10045.4.1" => "SHA-1 with ECDSA",
        "1.2.840.10045.4.3.1" => "SHA-224 with ECDSA",
        "1.2.840.10045.4.3.2" => "SHA-256 with ECDSA",
        "1.2.840.10045.4.3.3" => "SHA-384 with ECDSA",
        "1.2.840.10045.4.3.4" => "SHA-512 with ECDSA",
        "1.2.840.10040.4.3" => "SHA-1 with DSA",
        "2.16.840.1.101.3.4.3.2" => "SHA-256 with DSA",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        other => return format!("Other ({other})"),
    }
    .to_owned()
}

/// Bits in a big-endian unsigned integer.
fn int_bits(bytes: &[u8]) -> u32 {
    let bytes = match bytes.iter().position(|&b| b != 0) {
        Some(i) => &bytes[i..],
        None => return 0,
    };
    (bytes.len() as u32 - 1) * 8 + (8 - bytes[0].leading_zeros())
}

/// Key type and size from a SubjectPublicKeyInfo.
fn public_key(spki: &[u8]) -> (String, u32) {
    let parse = || -> Option<(String, u32)> {
        let (algorithm, rest) = expect(spki, SEQUENCE)?;
        let (id, params) = expect(algorithm, OID)?;
        let (key, _) = expect(rest, 0x03)?;
        let key = key.get(1..)?; // unused-bits byte
        match oid(id)?.as_str() {
            "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
                let (seq, _) = expect(key, SEQUENCE)?;
                let (modulus, _) = expect(seq, 0x02)?;
                Some(("RSA".into(), int_bits(modulus)))
            }
            "1.2.840.10045.2.1" => {
                let bits = match expect(params, OID).and_then(|(c, _)| oid(c)).as_deref() {
                    Some("1.2.840.10045.3.1.7") => 256,
                    Some("1.3.132.0.34") => 384,
                    Some("1.3.132.0.35") => 521,
                    Some("1.3.132.0.33") => 224,
                    Some("1.2.840.10045.3.1.1") => 192,
                    _ => 0,
                };
                Some(("EC".into(), bits))
            }
            "1.3.101.112" => Some(("Ed25519".into(), 256)),
            "1.3.101.113" => Some(("Ed448".into(), 456)),
            "1.2.840.10040.4.1" => {
                let (seq, _) = expect(params, SEQUENCE)?;
                let (p, _) = expect(seq, 0x02)?;
                Some(("DSA".into(), int_bits(p)))
            }
            other => Some((format!("Other ({other})"), 0)),
        }
    };
    parse().unwrap_or_default()
}

/// DNS names and addresses from a subjectAltName extension's value.
fn alt_names(value: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let Some((mut list, _)) = expect(value, SEQUENCE) else {
        return out;
    };
    for _ in 0..256 {
        let Some((tag, name, rest)) = tlv(list) else {
            break;
        };
        list = rest;
        let entry = match tag {
            0x82 => text(0x16, name),
            0x87 => match name.len() {
                4 => Some(std::net::Ipv4Addr::new(name[0], name[1], name[2], name[3]).to_string()),
                16 => <[u8; 16]>::try_from(name)
                    .ok()
                    .map(|b| std::net::Ipv6Addr::from(b).to_string()),
                _ => None,
            },
            _ => None,
        };
        if let Some(entry) = entry
            && !out.contains(&entry)
        {
            out.push(entry);
            if out.len() >= MAX_SANS {
                break;
            }
        }
    }
    out
}

/// Read a DER certificate. `None` when it is not one.
pub fn parse(der: &[u8]) -> Option<CertInfo> {
    if der.len() > MAX_CERT {
        return None;
    }
    let (cert, _) = expect(der, SEQUENCE)?;
    let (tbs, rest) = expect(cert, SEQUENCE)?;
    let (outer_alg, _) = expect(rest, SEQUENCE)?;
    let (sig_id, _) = expect(outer_alg, OID)?;

    let mut tbs = tbs;
    // Optional version, [0].
    if let Some((0xA0, _, rest)) = tlv(tbs) {
        tbs = rest;
    }
    let (_serial, tbs) = expect(tbs, 0x02)?;
    let (_alg, tbs) = expect(tbs, SEQUENCE)?;
    let (issuer, tbs) = expect(tbs, SEQUENCE)?;
    let (validity, tbs) = expect(tbs, SEQUENCE)?;
    let (subject, tbs) = expect(tbs, SEQUENCE)?;
    let (spki, tbs) = expect(tbs, SEQUENCE)?;

    let (start_tag, start, after) = tlv(validity)?;
    let (end_tag, end, _) = tlv(after)?;
    let (subject_cn, subject_org) = name_parts(subject);
    let (issuer_cn, issuer_org) = name_parts(issuer);
    let (key_type, key_bits) = public_key(spki);

    // Extensions, [3], for the alternative names.
    let mut sans = Vec::new();
    let mut tail = tbs;
    for _ in 0..4 {
        let Some((tag, value, rest)) = tlv(tail) else {
            break;
        };
        tail = rest;
        if tag != 0xA3 {
            continue;
        }
        let Some((mut list, _)) = expect(value, SEQUENCE) else {
            break;
        };
        for _ in 0..64 {
            let Some((ext, rest)) = expect(list, SEQUENCE) else {
                break;
            };
            list = rest;
            let Some((id, mut ext)) = expect(ext, OID) else {
                continue;
            };
            // Optional "critical" flag.
            if let Some((0x01, _, rest)) = tlv(ext) {
                ext = rest;
            }
            if id == [0x55, 0x1D, 0x11]
                && let Some((value, _)) = expect(ext, 0x04)
            {
                sans = alt_names(value);
            }
        }
    }

    Some(CertInfo {
        subject_cn,
        subject_org,
        sans,
        issuer: issuer_cn.or(issuer_org),
        not_before: time(start_tag, start).unwrap_or(0),
        not_after: time(end_tag, end).unwrap_or(0),
        self_signed: !issuer.is_empty() && issuer == subject,
        key_type,
        key_bits,
        signature: signature_name(&oid(sig_id)?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RSA: &[u8] = include_bytes!("../../tests/fixtures/cert-rsa2048-selfsigned.der");
    const WEAK: &[u8] = include_bytes!("../../tests/fixtures/cert-rsa1024-sha1-expired.der");
    const EC: &[u8] = include_bytes!("../../tests/fixtures/cert-ec256-signed.der");

    /// 2024-01-01 and so on, in Unix seconds.
    const Y2015: i64 = 1_420_070_400;
    const Y2020: i64 = 1_577_836_800;
    const Y2024: i64 = 1_704_067_200;
    const Y2025: i64 = 1_735_689_600;
    const Y2027: i64 = 1_798_761_600;
    const Y2034: i64 = 2_019_686_400;

    #[test]
    fn reads_a_self_signed_rsa_certificate() {
        let c = parse(RSA).expect("cert");
        assert_eq!(c.subject_cn.as_deref(), Some("nas.local"));
        assert_eq!(c.subject_org.as_deref(), Some("Test Org"));
        assert_eq!(c.issuer.as_deref(), Some("nas.local"));
        assert_eq!(c.sans, vec!["nas.local", "router.lan", "192.168.1.10"]);
        assert_eq!((c.not_before, c.not_after), (Y2024, Y2034));
        assert!(c.self_signed);
        assert_eq!(c.key(), "RSA 2048-bit");
        assert_eq!(c.signature, "SHA-256 with RSA");
        assert!(c.flags(Y2025).is_empty());
        assert_eq!(c.flags(Y2034 - 86_400), vec![CertFlag::ExpiresSoon]);
        assert_eq!(c.flags(Y2034 + 1), vec![CertFlag::Expired]);
        assert_eq!(c.flags(Y2015), vec![CertFlag::NotYetValid]);
    }

    #[test]
    fn flags_a_weak_old_certificate() {
        let c = parse(WEAK).expect("cert");
        assert_eq!(c.subject_cn.as_deref(), Some("old-camera"));
        assert!(c.sans.is_empty());
        assert_eq!((c.not_before, c.not_after), (Y2015, Y2020));
        assert_eq!(c.key(), "RSA 1024-bit");
        assert_eq!(c.signature, "SHA-1 with RSA");
        assert_eq!(
            c.flags(Y2025),
            vec![CertFlag::Expired, CertFlag::WeakKey, CertFlag::Sha1]
        );
    }

    #[test]
    fn reads_an_ec_certificate_issued_by_another() {
        let c = parse(EC).expect("cert");
        assert_eq!(c.subject_cn.as_deref(), Some("printer.local"));
        assert_eq!(c.issuer.as_deref(), Some("nas.local"));
        assert!(!c.self_signed);
        assert_eq!(c.key(), "EC 256-bit");
        assert_eq!(c.signature, "SHA-384 with RSA");
        assert_eq!(c.sans, vec!["printer.local"]);
        assert_eq!(c.not_after, Y2027);
    }

    #[test]
    fn hostile_input_is_refused_without_panicking() {
        assert!(parse(b"").is_none());
        assert!(parse(&[0x30]).is_none());
        assert!(parse(&[0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]).is_none());
        assert!(parse(&[0x30, 0x80, 0, 0]).is_none());
        assert!(parse(&vec![0x30; MAX_CERT + 1]).is_none());
        // Every truncation and every single-byte change of a real
        // certificate parses or fails cleanly.
        for n in 0..RSA.len() {
            let _ = parse(&RSA[..n]);
        }
        for i in 0..RSA.len() {
            let mut bytes = RSA.to_vec();
            bytes[i] ^= 0xA5;
            let _ = parse(&bytes);
        }
        // Control characters and long names are cleaned.
        assert_eq!(
            text(0x0C, b"\x1b[31mbad\x07name").as_deref(),
            Some("[31mbadname")
        );
        assert_eq!(text(0x0C, &[b'a'; 500]).map(|t| t.len()), Some(MAX_TEXT));
        assert_eq!(oid(&[0xFF; 40]), None);
    }

    #[test]
    fn times_and_oids() {
        assert_eq!(time(0x17, b"240101000000Z"), Some(Y2024));
        assert_eq!(time(0x18, b"20240101000000Z"), Some(Y2024));
        assert_eq!(time(0x17, b"991231235959Z"), Some(946_684_799));
        assert_eq!(time(0x17, b"241301000000Z"), None);
        assert_eq!(time(0x17, b"2401"), None);
        assert_eq!(
            oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]).as_deref(),
            Some("1.2.840.113549.1.1.11")
        );
    }
}
