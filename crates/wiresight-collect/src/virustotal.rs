//! VirusTotal lookups by file hash.
//!
//! This is the only code in the project that contacts a server, and it only
//! runs when the user asks for a check. It sends the SHA-256 of one file and
//! the user's own API key to VirusTotal over HTTPS. It never uploads a file.

use std::time::Duration;

use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use wiresight_core::VtLookup;
use wiresight_core::vt::{parse_report, report_url};

/// Name the API key is stored under in the Windows Credential Manager.
const KEY_TARGET: &str = "Wiresight/virustotal-api-key";

/// Reports list every engine's result and can run to a few megabytes.
const MAX_REPORT_BYTES: u64 = 8 * 1024 * 1024;

/// VirusTotal API keys are 64 hex characters.
const KEY_LEN: usize = 64;

/// Store the user's VirusTotal API key in the Windows Credential Manager.
pub fn set_api_key(key: &str) -> Result<(), String> {
    let key = key.trim();
    if key.len() != KEY_LEN || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("A VirusTotal API key is 64 letters and digits (0-9, a-f).".into());
    }
    wiresight_win::write_secret(KEY_TARGET, key).map_err(|e| e.to_string())
}

pub fn clear_api_key() -> Result<(), String> {
    wiresight_win::delete_secret(KEY_TARGET).map_err(|e| e.to_string())
}

pub fn has_api_key() -> bool {
    matches!(wiresight_win::read_secret(KEY_TARGET), Ok(Some(_)))
}

fn api_key() -> Result<String, String> {
    match wiresight_win::read_secret(KEY_TARGET) {
        Ok(Some(key)) => Ok(key),
        Ok(None) => Err("Add your VirusTotal API key in Settings first.".into()),
        Err(e) => Err(format!("Could not read the stored API key: {e}")),
    }
}

/// Reusable HTTPS client for VirusTotal.
#[derive(Debug)]
pub struct Client {
    agent: Agent,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    pub fn new() -> Self {
        let config = Agent::config_builder()
            .https_only(true)
            // Redirects could send the API key header to another host.
            .max_redirects(0)
            // Status codes are interpreted below rather than treated as errors.
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(20)))
            .user_agent("Wiresight")
            .tls_config(
                TlsConfig::builder()
                    // The Windows TLS stack and certificate store.
                    .provider(TlsProvider::NativeTls)
                    .root_certs(RootCerts::PlatformVerifier)
                    .build(),
            )
            .build();
        Client {
            agent: config.into(),
        }
    }

    /// Ask VirusTotal what it knows about the file with this SHA-256.
    pub fn lookup(&self, sha256: &str) -> Result<VtLookup, String> {
        let url = report_url(sha256).map_err(|e| e.to_string())?;
        let key = api_key()?;
        let mut response = self
            .agent
            .get(&url)
            .header("x-apikey", &key)
            .header("accept", "application/json")
            .call()
            .map_err(|e| format!("Could not reach VirusTotal: {e}"))?;
        match response.status().as_u16() {
            200 => {
                let body = response
                    .body_mut()
                    .with_config()
                    .limit(MAX_REPORT_BYTES)
                    .read_to_string()
                    .map_err(|e| format!("Could not read VirusTotal's reply: {e}"))?;
                parse_report(&body)
                    .map(VtLookup::Found)
                    .map_err(|e| e.to_string())
            }
            404 => Ok(VtLookup::NotFound),
            401 | 403 => Err("VirusTotal rejected the API key. Check it in Settings.".into()),
            429 => Err(
                "VirusTotal request limit reached (free keys allow 4 a minute, 500 a day). \
                 Try again shortly."
                    .into(),
            ),
            code => Err(format!("VirusTotal answered with HTTP {code}.")),
        }
    }
}
