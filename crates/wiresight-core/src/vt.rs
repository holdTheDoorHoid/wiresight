//! VirusTotal file reports: request shape and response parsing.
//!
//! Only a file's SHA-256 is ever sent. Files themselves are never uploaded.
//! The HTTP call lives in the collector; this module is pure so the parsing
//! can be tested without a network.

use serde::{Deserialize, Serialize};

/// Host of the public VirusTotal API, version 3.
pub const API_HOST: &str = "www.virustotal.com";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum VtError {
    #[error("not a SHA-256 hash")]
    BadHash,
    #[error("unexpected response from VirusTotal: {0}")]
    BadResponse(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VtVerdict {
    pub malicious: u32,
    pub suspicious: u32,
    pub harmless: u32,
    pub undetected: u32,
    /// Seconds since the Unix epoch of the most recent scan.
    pub last_analysis: Option<i64>,
    /// The name VirusTotal most commonly sees this file under.
    pub name: Option<String>,
    /// Community score; negative means users voted it harmful.
    pub reputation: Option<i64>,
}

impl VtVerdict {
    /// Number of engines that returned a verdict.
    pub fn engines(&self) -> u32 {
        self.malicious + self.suspicious + self.harmless + self.undetected
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VtLookup {
    Found(VtVerdict),
    /// VirusTotal has never seen a file with this hash.
    NotFound,
}

/// Where a VirusTotal check for one file stands.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum VtState {
    #[default]
    NotChecked,
    /// Waiting its turn; free API keys allow only a few requests a minute.
    Queued,
    Checking,
    Done(VtLookup),
    /// The check could not be completed; the text says why.
    Failed(String),
}

impl VtState {
    pub fn lookup(&self) -> Option<&VtLookup> {
        match self {
            VtState::Done(lookup) => Some(lookup),
            _ => None,
        }
    }
}

/// Lower-cases and validates a SHA-256 so it is safe to place in a URL path.
pub fn normalise_sha256(hash: &str) -> Result<String, VtError> {
    let hash = hash.trim();
    if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(hash.to_ascii_lowercase())
    } else {
        Err(VtError::BadHash)
    }
}

/// URL of the API endpoint that returns the report for a file hash.
pub fn report_url(sha256: &str) -> Result<String, VtError> {
    Ok(format!(
        "https://{API_HOST}/api/v3/files/{}",
        normalise_sha256(sha256)?
    ))
}

/// URL of the human-readable report, for opening in a browser.
pub fn permalink(sha256: &str) -> Result<String, VtError> {
    Ok(format!(
        "https://{API_HOST}/gui/file/{}",
        normalise_sha256(sha256)?
    ))
}

#[derive(Deserialize)]
struct Envelope {
    data: Data,
}

#[derive(Deserialize)]
struct Data {
    attributes: Attributes,
}

#[derive(Deserialize)]
struct Attributes {
    last_analysis_stats: Stats,
    last_analysis_date: Option<i64>,
    meaningful_name: Option<String>,
    reputation: Option<i64>,
}

#[derive(Deserialize)]
struct Stats {
    #[serde(default)]
    malicious: u32,
    #[serde(default)]
    suspicious: u32,
    #[serde(default)]
    harmless: u32,
    #[serde(default)]
    undetected: u32,
}

/// Parse the body of a successful (HTTP 200) file report.
pub fn parse_report(body: &str) -> Result<VtVerdict, VtError> {
    let env: Envelope =
        serde_json::from_str(body).map_err(|e| VtError::BadResponse(e.to_string()))?;
    let a = env.data.attributes;
    Ok(VtVerdict {
        malicious: a.last_analysis_stats.malicious,
        suspicious: a.last_analysis_stats.suspicious,
        harmless: a.last_analysis_stats.harmless,
        undetected: a.last_analysis_stats.undetected,
        last_analysis: a.last_analysis_date,
        name: a.meaningful_name,
        reputation: a.reputation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F";

    #[test]
    fn builds_urls_from_valid_hashes_only() {
        assert_eq!(
            report_url(HASH).expect("valid"),
            "https://www.virustotal.com/api/v3/files/\
             275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        );
        assert!(permalink(HASH).expect("valid").contains("/gui/file/275a"));
        assert_eq!(report_url("abc"), Err(VtError::BadHash));
        // Right length, but would escape the path if accepted.
        let sneaky = format!("{}/../x", &HASH[..59]);
        assert_eq!(sneaky.len(), 64);
        assert_eq!(report_url(&sneaky), Err(VtError::BadHash));
    }

    #[test]
    fn parses_a_report() {
        let body = r#"{
            "data": {
                "id": "275a021b",
                "type": "file",
                "attributes": {
                    "meaningful_name": "eicar.com",
                    "reputation": -120,
                    "last_analysis_date": 1765000000,
                    "last_analysis_stats": {
                        "malicious": 62, "suspicious": 1, "undetected": 8,
                        "harmless": 0, "timeout": 0, "type-unsupported": 3
                    },
                    "last_analysis_results": {}
                }
            }
        }"#;
        let v = parse_report(body).expect("parses");
        assert_eq!(v.malicious, 62);
        assert_eq!(v.suspicious, 1);
        assert_eq!(v.engines(), 71);
        assert_eq!(v.name.as_deref(), Some("eicar.com"));
        assert_eq!(v.reputation, Some(-120));
        assert_eq!(v.last_analysis, Some(1765000000));
    }

    #[test]
    fn tolerates_missing_optional_fields() {
        let body = r#"{"data":{"attributes":{"last_analysis_stats":{"undetected":70}}}}"#;
        let v = parse_report(body).expect("parses");
        assert_eq!(v.malicious, 0);
        assert_eq!(v.undetected, 70);
        assert_eq!(v.name, None);
    }

    #[test]
    fn rejects_other_shapes() {
        assert!(matches!(
            parse_report(r#"{"error":{"code":"QuotaExceededError"}}"#),
            Err(VtError::BadResponse(_))
        ));
        assert!(parse_report("not json").is_err());
    }
}
