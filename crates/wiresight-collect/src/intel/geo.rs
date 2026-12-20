//! DB-IP's free "Lite" databases: city-level location and network owner
//! (AS number and organisation), licensed CC BY 4.0. Downloaded only when
//! the user asks, then used entirely offline.

use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

use super::mmdb::{Reader, Value};
use super::rdap::clean;

/// Shown wherever DB-IP data is displayed, as the licence requires.
pub const ATTRIBUTION: &str = "IP geolocation by DB-IP";
pub const ATTRIBUTION_URL: &str = "https://db-ip.com";
pub const LICENCE: &str = "Creative Commons Attribution 4.0 International (CC BY 4.0)";
pub const LICENCE_URL: &str = "https://creativecommons.org/licenses/by/4.0/";
pub const DOWNLOAD_HOST: &str = "download.db-ip.com";

/// Caps on a download, well above the real sizes (about 60 MB compressed
/// and 130 MB unpacked for the city file).
const MAX_COMPRESSED: u64 = 300 * 1024 * 1024;
const MAX_UNPACKED: u64 = 600 * 1024 * 1024;

/// The two databases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DbKind {
    City,
    Asn,
}

impl DbKind {
    pub const ALL: [DbKind; 2] = [DbKind::City, DbKind::Asn];

    pub fn label(self) -> &'static str {
        match self {
            DbKind::City => "IP to City Lite (location)",
            DbKind::Asn => "IP to ASN Lite (network owner)",
        }
    }

    pub fn what(self) -> &'static str {
        match self {
            DbKind::City => "Country, region and city of an address",
            DbKind::Asn => "AS number and organisation (internet provider, company) of an address",
        }
    }

    /// Approximate download and unpacked sizes, for the button text.
    pub fn approx_size(self) -> &'static str {
        match self {
            DbKind::City => "about 60 MB to download, 130 MB on disk",
            DbKind::Asn => "about 5 MB to download, 10 MB on disk",
        }
    }

    fn stem(self) -> &'static str {
        match self {
            DbKind::City => "dbip-city-lite",
            DbKind::Asn => "dbip-asn-lite",
        }
    }

    pub fn file_name(self) -> String {
        format!("{}.mmdb", self.stem())
    }

    /// Download address for a month's release, such as
    /// `https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz`.
    pub fn url(self, year: i64, month: u32) -> String {
        format!(
            "https://{DOWNLOAD_HOST}/free/{}-{year:04}-{month:02}.mmdb.gz",
            self.stem()
        )
    }

    /// Word that must appear in the file's database type.
    fn expected_type(self) -> &'static str {
        match self {
            DbKind::City => "city",
            DbKind::Asn => "asn",
        }
    }
}

/// Location of an address, from the city database.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Location {
    /// Two-letter ISO 3166 code, upper case.
    pub country_code: String,
    pub country: String,
    pub continent: String,
    /// State, province or region.
    pub region: String,
    pub city: String,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub in_eu: bool,
    /// The block the answer applies to, such as "88.198.0.0/20".
    pub network: String,
}

/// Network owner of an address, from the ASN database.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AsInfo {
    pub number: u32,
    pub organisation: String,
    pub network: String,
}

fn name(value: &Value, field: &str) -> String {
    value
        .path(&[field, "names", "en"])
        .and_then(Value::as_str)
        .map(clean)
        .unwrap_or_default()
}

/// The network `ip` falls in, given the prefix length the database
/// matched.
pub fn network_text(ip: IpAddr, prefix: u8) -> String {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            let len = prefix.min(32);
            let mask = if len == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(len))
            };
            format!("{}/{len}", std::net::Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let len = prefix.min(128);
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(len))
            };
            format!("{}/{len}", std::net::Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

pub(crate) fn location_from(value: &Value, ip: IpAddr, prefix: u8) -> Location {
    let code = value
        .path(&["country", "iso_code"])
        .and_then(Value::as_str)
        .map(clean)
        .unwrap_or_default();
    // Only a real two-letter code is used, so it is safe to show as-is.
    let code = if code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()) {
        code.to_ascii_uppercase()
    } else {
        String::new()
    };
    let coord = |k: &str| {
        value
            .path(&["location", k])
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && v.abs() <= 180.0)
    };
    Location {
        country_code: code,
        country: name(value, "country"),
        continent: name(value, "continent"),
        region: value
            .path(&["subdivisions", "0", "names", "en"])
            .and_then(Value::as_str)
            .map(clean)
            .unwrap_or_default(),
        city: name(value, "city"),
        latitude: coord("latitude"),
        longitude: coord("longitude"),
        in_eu: value
            .path(&["country", "is_in_european_union"])
            .and_then(Value::as_bool)
            .unwrap_or(false),
        network: network_text(ip, prefix),
    }
}

pub(crate) fn as_from(value: &Value, ip: IpAddr, prefix: u8) -> Option<AsInfo> {
    let number = value
        .get("autonomous_system_number")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())?;
    Some(AsInfo {
        number,
        organisation: value
            .get("autonomous_system_organization")
            .and_then(Value::as_str)
            .map(clean)
            .unwrap_or_default(),
        network: network_text(ip, prefix),
    })
}

/// What is installed, as saved next to the files.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Installed {
    /// Release month, such as "2026-12".
    pub release: String,
    /// When it was downloaded (seconds since the Unix epoch).
    pub downloaded_at: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Manifest {
    pub city: Option<Installed>,
    pub asn: Option<Installed>,
    /// Last time Wiresight checked for newer releases.
    pub last_update_check: u64,
    /// That check could not finish (no connection, server error…).
    pub last_check_failed: bool,
    /// What the last check found, in plain words.
    pub last_check_note: String,
}

impl Manifest {
    pub(crate) fn get(&self, kind: DbKind) -> Option<&Installed> {
        match kind {
            DbKind::City => self.city.as_ref(),
            DbKind::Asn => self.asn.as_ref(),
        }
    }

    pub(crate) fn set(&mut self, kind: DbKind, value: Option<Installed>) {
        match kind {
            DbKind::City => self.city = value,
            DbKind::Asn => self.asn = value,
        }
    }

    pub(crate) fn load(dir: &Path) -> Manifest {
        std::fs::read(dir.join("databases.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub(crate) fn save(&self, dir: &Path) -> std::io::Result<()> {
        let json = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        crate::config::write_atomic(&dir.join("databases.json"), &json)
    }
}

/// Progress of a download, shared with the interface.
#[derive(Debug, Default)]
pub struct Progress {
    pub received: AtomicU64,
    pub total: AtomicU64,
    pub cancel: AtomicBool,
}

/// Year and month (1-12) of a Unix time, in UTC.
pub fn year_month(epoch: u64) -> (i64, u32) {
    let (y, m, _) = civil(epoch);
    (y, m)
}

/// `YYYY-MM-DD` of a Unix time, in UTC.
pub fn date_text(epoch: u64) -> String {
    let (y, m, d) = civil(epoch);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
fn civil(epoch: u64) -> (i64, u32, u32) {
    let days = (epoch / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

fn previous_month(year: i64, month: u32) -> (i64, u32) {
    if month <= 1 {
        (year - 1, 12)
    } else {
        (year, month - 1)
    }
}

/// Counts bytes read and stops past a limit or when cancelled.
struct Limited<R> {
    inner: R,
    read: u64,
    limit: u64,
    progress: Option<Arc<Progress>>,
}

impl<R: Read> Read for Limited<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(p) = &self.progress
            && p.cancel.load(Ordering::Relaxed)
        {
            return Err(std::io::Error::other("Download cancelled."));
        }
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        if self.read > self.limit {
            return Err(std::io::Error::other("The file is larger than expected."));
        }
        if let Some(p) = &self.progress {
            p.received.store(self.read, Ordering::Relaxed);
        }
        Ok(n)
    }
}

/// Unpack a gzip stream into `dest`, with size limits.
pub(crate) fn unpack(
    source: impl Read,
    dest: &Path,
    progress: Option<Arc<Progress>>,
) -> Result<u64, String> {
    let limited = Limited {
        inner: source,
        read: 0,
        limit: MAX_COMPRESSED,
        progress,
    };
    let mut gz = Limited {
        inner: flate2::read::MultiGzDecoder::new(limited),
        read: 0,
        limit: MAX_UNPACKED,
        progress: None,
    };
    let mut file = std::fs::File::create(dest).map_err(|e| format!("Could not save it: {e}"))?;
    let written = std::io::copy(&mut gz, &mut file).map_err(|e| e.to_string())?;
    file.flush().map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    Ok(written)
}

/// Open `path` and check it is the kind of database expected.
pub(crate) fn verify(path: &Path, kind: DbKind) -> Result<Reader, String> {
    let mut reader = Reader::open(path).map_err(|e| e.to_string())?;
    let db_type = reader.metadata().database_type.to_ascii_lowercase();
    if !db_type.contains(kind.expected_type()) {
        return Err(format!(
            "The file is a {} database, not the one expected.",
            clean(&reader.metadata().database_type)
        ));
    }
    // A lookup must work end to end.
    reader
        .lookup("1.1.1.1".parse().map_err(|_| "address")?)
        .map_err(|e| e.to_string())?;
    Ok(reader)
}

fn agent() -> Agent {
    Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(20)))
        // A slow line may need a while for 60 MB; reads stall out instead.
        .timeout_recv_body(Some(Duration::from_secs(30 * 60)))
        .user_agent("Wiresight")
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .into()
}

/// Download the latest release of `kind` into `dir` under a temporary
/// name, unpack and verify it. Returns the temporary path, the release
/// month and the reader. The caller moves it into place.
pub(crate) fn download(
    kind: DbKind,
    dir: &Path,
    now: u64,
    progress: Arc<Progress>,
) -> Result<(PathBuf, String), String> {
    fetch(kind, dir, now, progress, None)?
        .ok_or_else(|| "No recent release was found on db-ip.com.".to_owned())
}

/// As [`download`], but only a release newer than `installed` (such as
/// "2026-11"). `Ok(None)` when there is none yet.
pub(crate) fn download_newer(
    kind: DbKind,
    dir: &Path,
    now: u64,
    progress: Arc<Progress>,
    installed: &str,
) -> Result<Option<(PathBuf, String)>, String> {
    fetch(kind, dir, now, progress, Some(installed))
}

/// Release months worth trying at `now`, newest first, skipping any not
/// newer than `newer_than`.
pub(crate) fn candidate_releases(now: u64, newer_than: Option<&str>) -> Vec<(i64, u32)> {
    let (mut year, mut month) = year_month(now);
    let mut out = Vec::new();
    // A new month's file appears on its first day or two; fall back.
    for _ in 0..2 {
        let text = format!("{year:04}-{month:02}");
        if newer_than.is_some_and(|old| text.as_str() <= old) {
            break;
        }
        out.push((year, month));
        (year, month) = previous_month(year, month);
    }
    out
}

fn fetch(
    kind: DbKind,
    dir: &Path,
    now: u64,
    progress: Arc<Progress>,
    newer_than: Option<&str>,
) -> Result<Option<(PathBuf, String)>, String> {
    let candidates = candidate_releases(now, newer_than);
    if candidates.is_empty() {
        return Ok(None);
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("Could not create the folder: {e}"))?;
    let agent = agent();
    for (year, month) in candidates {
        let url = kind.url(year, month);
        let mut response = agent
            .get(&url)
            .call()
            .map_err(|e| format!("Could not reach {DOWNLOAD_HOST}: {e}"))?;
        match response.status().as_u16() {
            200 => {
                let total = response
                    .headers()
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                if total > MAX_COMPRESSED {
                    return Err("The file is larger than expected.".into());
                }
                progress.total.store(total, Ordering::Relaxed);
                progress.received.store(0, Ordering::Relaxed);
                let temp = dir.join(format!("{}.download", kind.stem()));
                let body = response
                    .body_mut()
                    .with_config()
                    .limit(MAX_COMPRESSED)
                    .reader();
                let result = unpack(body, &temp, Some(progress.clone()))
                    .and_then(|_| verify(&temp, kind).map(drop));
                if let Err(e) = result {
                    let _ = std::fs::remove_file(&temp);
                    return Err(e);
                }
                return Ok(Some((temp, format!("{year:04}-{month:02}"))));
            }
            404 => {}
            code => return Err(format!("{DOWNLOAD_HOST} answered with HTTP {code}.")),
        }
    }
    match newer_than {
        // The month after the installed one is not out yet.
        Some(_) => Ok(None),
        None => Err("No recent release was found on db-ip.com.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::super::mmdb::writer::{build, map, text};
    use super::*;

    #[test]
    fn builds_download_urls() {
        assert_eq!(
            DbKind::City.url(2026, 12),
            "https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz"
        );
        assert_eq!(
            DbKind::Asn.url(2027, 1),
            "https://download.db-ip.com/free/dbip-asn-lite-2027-01.mmdb.gz"
        );
        assert_eq!(previous_month(2027, 1), (2026, 12));
    }

    #[test]
    fn converts_dates() {
        assert_eq!(date_text(0), "1970-01-01");
        assert_eq!(date_text(1_766_102_400), "2025-12-19");
        assert_eq!(date_text(951_782_400), "2000-02-29");
        assert_eq!(year_month(1_798_675_200), (2026, 12));
    }

    #[test]
    fn only_newer_releases_are_tried() {
        let december = 1_798_675_200 - 20 * 86_400;
        assert_eq!(candidate_releases(december, None), [(2026, 12), (2026, 11)]);
        // November installed: only December could be newer.
        assert_eq!(candidate_releases(december, Some("2026-11")), [(2026, 12)]);
        // Already the latest: nothing to fetch, no request made.
        assert!(candidate_releases(december, Some("2026-12")).is_empty());
        assert_eq!(
            candidate_releases(december, Some("2026-09")),
            [(2026, 12), (2026, 11)]
        );
        // January falls back to the previous year's December.
        let january = 1_798_675_200 + 5 * 86_400;
        assert_eq!(candidate_releases(january, None), [(2027, 1), (2026, 12)]);
    }

    #[test]
    fn reads_dbip_shaped_records() {
        let city = map(&[
            ("city", map(&[("names", map(&[("en", text("Nuremberg"))]))])),
            (
                "continent",
                map(&[
                    ("code", text("EU")),
                    ("names", map(&[("en", text("Europe"))])),
                ]),
            ),
            (
                "country",
                map(&[
                    ("iso_code", text("de")),
                    ("is_in_european_union", Value::Bool(true)),
                    (
                        "names",
                        map(&[("en", text("Germany")), ("de", text("Deutschland"))]),
                    ),
                ]),
            ),
            (
                "location",
                map(&[
                    ("latitude", Value::Double(49.45)),
                    ("longitude", Value::Double(11.07)),
                ]),
            ),
            (
                "subdivisions",
                Value::Array(vec![map(&[("names", map(&[("en", text("Bavaria"))]))])]),
            ),
        ]);
        let bytes = build(&[("88.198.0.0/20", city)], 24, "DBIP-City-Lite");
        let mut db = Reader::from_bytes(bytes).expect("open");
        let ip: IpAddr = "88.198.3.4".parse().expect("ip");
        let (value, prefix) = db.lookup(ip).expect("lookup").expect("found");
        let loc = location_from(&value, ip, prefix);
        assert_eq!(loc.country_code, "DE");
        assert_eq!(loc.country, "Germany");
        assert_eq!(loc.continent, "Europe");
        assert_eq!(loc.region, "Bavaria");
        assert_eq!(loc.city, "Nuremberg");
        assert_eq!(loc.latitude, Some(49.45));
        assert!(loc.in_eu);
        assert_eq!(loc.network, "88.198.0.0/20");

        let asn = map(&[
            ("autonomous_system_number", Value::Uint(24940)),
            (
                "autonomous_system_organization",
                text("Hetzner Online GmbH"),
            ),
        ]);
        let bytes = build(
            &[("2a01:4f8::/29", asn)],
            28,
            "DBIP-ASN-Lite (compat=GeoLite2-ASN)",
        );
        let mut db = Reader::from_bytes(bytes).expect("open");
        let ip: IpAddr = "2a01:4f8:c0c:1::1".parse().expect("ip");
        let (value, prefix) = db.lookup(ip).expect("lookup").expect("found");
        let info = as_from(&value, ip, prefix).expect("asn");
        assert_eq!(info.number, 24940);
        assert_eq!(info.organisation, "Hetzner Online GmbH");
        assert_eq!(info.network, "2a01:4f8::/29");
    }

    #[test]
    fn unpacks_and_verifies_a_download() {
        let dir = std::env::temp_dir().join(format!("wiresight-geo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let db = build(
            &[(
                "1.0.0.0/8",
                map(&[("autonomous_system_number", Value::Uint(13335))]),
            )],
            24,
            "DBIP-ASN-Lite",
        );
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&db).expect("gzip");
        let packed = gz.finish().expect("gzip");
        let dest = dir.join("asn.download");
        let written = unpack(&packed[..], &dest, None).expect("unpack");
        assert_eq!(written, db.len() as u64);
        assert!(verify(&dest, DbKind::Asn).is_ok());
        assert!(verify(&dest, DbKind::City).is_err());
        // Not gzip at all.
        assert!(unpack(&b"plain text"[..], &dir.join("bad.download"), None).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
