//! Proxy settings: the signed-in user's WinINet proxy (what the Windows
//! proxy settings page and most browsers use) and the machine-wide WinHTTP
//! proxy (used by Windows services). A program that sets a proxy can read
//! and change everything sent through it, so a change is worth knowing.

use serde::{Deserialize, Serialize};
use wiresight_win::{RegRoot, read_reg_value};

const INTERNET_SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const CONNECTIONS: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";
/// Flag in `DefaultConnectionSettings` for "Automatically detect settings".
const AUTO_DETECT_FLAG: u8 = 0x08;

/// The proxy settings that matter, as text ready to compare and show.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyState {
    /// The user's proxy server when it is switched on, else empty.
    pub user_proxy: String,
    /// Addresses that bypass the user's proxy, when it is on.
    pub user_bypass: String,
    /// Automatic configuration script (PAC file) address.
    pub auto_config_url: String,
    /// "Automatically detect settings" (WPAD).
    pub auto_detect: bool,
    /// The WinHTTP proxy, or empty for a direct connection.
    pub winhttp: String,
}

impl ProxyState {
    /// One line for a status display.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if self.user_proxy.is_empty() {
            parts.push("no proxy for this user".to_owned());
        } else {
            parts.push(format!("proxy {}", self.user_proxy));
        }
        if !self.auto_config_url.is_empty() {
            parts.push(format!("setup script {}", self.auto_config_url));
        }
        if self.auto_detect {
            parts.push("automatic detection on".to_owned());
        }
        if self.winhttp.is_empty() {
            parts.push("Windows services go direct".to_owned());
        } else {
            parts.push(format!("Windows services use {}", self.winhttp));
        }
        let mut text = parts.join(", ");
        if let Some(first) = text.get(..1) {
            text = first.to_uppercase() + &text[1..];
        }
        text
    }
}

fn text(value: &str) -> &str {
    if value.trim().is_empty() {
        "none"
    } else {
        value.trim()
    }
}

/// What changed, one sentence per setting, or nothing.
pub fn describe_changes(old: &ProxyState, new: &ProxyState) -> Vec<String> {
    let mut out = Vec::new();
    if old.user_proxy != new.user_proxy {
        out.push(format!(
            "Proxy server for this user: {} \u{2192} {}.",
            text(&old.user_proxy),
            text(&new.user_proxy)
        ));
    } else if !new.user_proxy.is_empty() && old.user_bypass != new.user_bypass {
        out.push(format!(
            "Addresses that skip the proxy: {} \u{2192} {}.",
            text(&old.user_bypass),
            text(&new.user_bypass)
        ));
    }
    if old.auto_config_url != new.auto_config_url {
        out.push(format!(
            "Proxy setup script: {} \u{2192} {}.",
            text(&old.auto_config_url),
            text(&new.auto_config_url)
        ));
    }
    if old.auto_detect != new.auto_detect {
        let word = |on: bool| if on { "on" } else { "off" };
        out.push(format!(
            "Automatically detect settings: {} \u{2192} {}.",
            word(old.auto_detect),
            word(new.auto_detect)
        ));
    }
    if old.winhttp != new.winhttp {
        let word = |s: &str| {
            if s.is_empty() {
                "direct".to_owned()
            } else {
                s.to_owned()
            }
        };
        out.push(format!(
            "Proxy for Windows services (WinHTTP): {} \u{2192} {}.",
            word(&old.winhttp),
            word(&new.winhttp)
        ));
    }
    out
}

/// The alert text for a change, or `None` when nothing that matters
/// changed.
pub fn change_message(old: &ProxyState, new: &ProxyState) -> Option<String> {
    let lines = describe_changes(old, new);
    if lines.is_empty() {
        return None;
    }
    let added = (old.user_proxy.is_empty() && !new.user_proxy.is_empty())
        || (old.auto_config_url.is_empty() && !new.auto_config_url.is_empty())
        || (old.winhttp.is_empty() && !new.winhttp.is_empty());
    let mut text = format!("The proxy settings changed. {}", lines.join(" "));
    if added {
        text.push_str(
            " Whoever runs a proxy can see and change what passes through it; if you did not \
             set this up, check Windows' proxy settings.",
        );
    }
    Some(text)
}

/// Read the current settings. Registry and WinHTTP settings only: nothing
/// is sent and no proxy is contacted.
pub fn read() -> Result<ProxyState, String> {
    let value = |name: &str| read_reg_value(RegRoot::CurrentUser, INTERNET_SETTINGS, name);
    let enabled = value("ProxyEnable")
        .map_err(|e| e.to_string())?
        .and_then(|v| v.number())
        .unwrap_or(0)
        != 0;
    let string = |name: &str| -> String {
        value(name)
            .ok()
            .flatten()
            .and_then(|v| v.text().map(str::to_owned))
            .unwrap_or_default()
    };
    let auto_detect = match value("AutoDetect").ok().flatten().and_then(|v| v.number()) {
        Some(n) => n != 0,
        None => {
            match read_reg_value(
                RegRoot::CurrentUser,
                CONNECTIONS,
                "DefaultConnectionSettings",
            ) {
                Ok(Some(wiresight_win::RegValue::Bytes(bytes))) => {
                    bytes.get(8).is_some_and(|f| f & AUTO_DETECT_FLAG != 0)
                }
                _ => false,
            }
        }
    };
    let winhttp = match wiresight_win::winhttp_proxy() {
        Ok(p) if p.named => p.proxy,
        Ok(p) if p.automatic => "automatic".to_owned(),
        _ => String::new(),
    };
    Ok(ProxyState {
        user_proxy: if enabled {
            string("ProxyServer")
        } else {
            String::new()
        },
        user_bypass: if enabled {
            string("ProxyOverride")
        } else {
            String::new()
        },
        auto_config_url: string("AutoConfigURL"),
        auto_detect,
        winhttp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describes_old_and_new() {
        let old = ProxyState::default();
        let new = ProxyState {
            user_proxy: "127.0.0.1:8888".into(),
            ..ProxyState::default()
        };
        let text = change_message(&old, &new).expect("message");
        assert!(text.contains("none \u{2192} 127.0.0.1:8888"), "{text}");
        assert!(text.contains("Whoever runs a proxy"));

        // Taking it away is reported without the warning.
        let back = change_message(&new, &old).expect("message");
        assert!(back.contains("127.0.0.1:8888 \u{2192} none"));
        assert!(!back.contains("Whoever"));
    }

    #[test]
    fn nothing_changed_is_quiet() {
        let s = ProxyState {
            auto_detect: true,
            ..ProxyState::default()
        };
        assert_eq!(change_message(&s, &s.clone()), None);
    }

    #[test]
    fn script_detection_and_winhttp() {
        let old = ProxyState::default();
        let new = ProxyState {
            auto_config_url: "http://wpad.example/proxy.pac".into(),
            auto_detect: true,
            winhttp: "10.0.0.1:3128".into(),
            ..ProxyState::default()
        };
        let lines = describe_changes(&old, &new);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[2].contains("direct \u{2192} 10.0.0.1:3128"));
        assert!(new.summary().starts_with("No proxy for this user"));
    }

    #[test]
    fn reading_does_not_fail_on_windows() {
        if cfg!(windows) {
            let state = read().expect("proxy settings");
            assert!(!state.summary().is_empty());
        }
    }
}
