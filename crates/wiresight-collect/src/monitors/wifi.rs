//! WiFi evil twin: a network that copies the name of yours (or of one you
//! use) but offers weaker security, so devices join it and their traffic
//! passes through someone else's hands. Also noticed: your own network
//! losing its password.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use wiresight_win::{WifiInterface, WifiSecurity};

use crate::alerting::{External, ExternalKind};

/// Security of a WiFi network, weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum WifiLevel {
    /// No password, no encryption.
    Open,
    /// Encrypted but with no password (Enhanced Open), so anyone can run
    /// one with the same name.
    EnhancedOpen,
    /// WEP: broken encryption.
    Wep,
    Wpa,
    Wpa2,
    Wpa3,
}

impl WifiLevel {
    pub fn label(self) -> &'static str {
        match self {
            WifiLevel::Open => "open (no password)",
            WifiLevel::EnhancedOpen => "Enhanced Open (no password)",
            WifiLevel::Wep => "WEP",
            WifiLevel::Wpa => "WPA",
            WifiLevel::Wpa2 => "WPA2",
            WifiLevel::Wpa3 => "WPA3",
        }
    }

    /// Anyone can set up a network like this with your network's name.
    pub fn weak(self) -> bool {
        self <= WifiLevel::Wep
    }

    /// From Windows' algorithm numbers (`DOT11_AUTH_ALGORITHM`,
    /// `DOT11_CIPHER_ALGORITHM`).
    pub fn of(security: &WifiSecurity) -> WifiLevel {
        const WEP_CIPHERS: [i32; 3] = [1, 5, 257];
        match security.auth {
            // WPA3 enterprise, WPA3 SAE, WPA3 enterprise 192-bit.
            8 | 9 | 11 => WifiLevel::Wpa3,
            // RSNA (WPA2 enterprise), RSNA PSK (WPA2 personal).
            6 | 7 => WifiLevel::Wpa2,
            // WPA, WPA PSK, WPA none.
            3..=5 => WifiLevel::Wpa,
            // OWE.
            10 => WifiLevel::EnhancedOpen,
            // 802.11 shared key is WEP.
            2 => WifiLevel::Wep,
            // Open system authentication: WEP if a WEP cipher is used.
            _ if WEP_CIPHERS.contains(&security.cipher) => WifiLevel::Wep,
            _ if security.security_enabled && security.cipher != 0 => WifiLevel::Wpa,
            _ => WifiLevel::Open,
        }
    }
}

/// Network name → the best security seen while connected to it.
pub type KnownNetworks = BTreeMap<String, WifiLevel>;

fn ssid_text(ssid: &[u8]) -> String {
    String::from_utf8_lossy(ssid)
        .trim_end_matches('\0')
        .to_owned()
}

/// What the WiFi check found, for a status line.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum WifiStatus {
    /// Not checked (turned off, or not yet).
    #[default]
    Off,
    NoAdapter,
    /// Windows refused the list; on newer versions this means location
    /// access is off for desktop apps.
    Denied,
    Failed(String),
    NotConnected {
        in_range: usize,
    },
    Connected {
        ssid: String,
        level: WifiLevel,
        in_range: usize,
    },
}

impl WifiStatus {
    pub fn text(&self) -> String {
        match self {
            WifiStatus::Off => "Not checked.".to_owned(),
            WifiStatus::NoAdapter => {
                "This PC has no WiFi adapter, so there is nothing to check.".to_owned()
            }
            WifiStatus::Denied => {
                "Windows did not let Wiresight list WiFi networks. On Windows 11 \
                                   this needs location access for desktop apps (Settings › Privacy \
                                   & security › Location)."
                    .to_owned()
            }
            WifiStatus::Failed(e) => format!("Could not list WiFi networks: {e}"),
            WifiStatus::NotConnected { in_range } => {
                format!("Not connected to WiFi; {in_range} networks in range.")
            }
            WifiStatus::Connected {
                ssid,
                level,
                in_range,
            } => format!(
                "Connected to {ssid} ({}); {in_range} networks in range.",
                level.label()
            ),
        }
    }
}

/// Remembers what was announced so a twin that stays in range is
/// reported once, not every few minutes.
#[derive(Debug, Default)]
pub struct WifiWatch {
    announced: BTreeSet<String>,
}

impl WifiWatch {
    /// Check the adapters' view against what is known, update it, and
    /// return the alerts.
    pub fn check(
        &mut self,
        known: &mut KnownNetworks,
        interfaces: &[WifiInterface],
    ) -> (Vec<External>, WifiStatus) {
        let mut out = Vec::new();
        let mut active = BTreeSet::new();
        let mut status = WifiStatus::NotConnected { in_range: 0 };
        for interface in interfaces {
            let in_range = interface
                .networks
                .iter()
                .map(|n| &n.ssid)
                .collect::<BTreeSet<_>>()
                .len();
            // Networks you trust, and the security they should have.
            let mut trusted: BTreeMap<String, WifiLevel> = known
                .iter()
                .filter(|(_, l)| !l.weak())
                .map(|(s, l)| (s.clone(), *l))
                .collect();
            for n in interface.networks.iter().filter(|n| n.remembered) {
                let level = WifiLevel::of(&n.security);
                let ssid = ssid_text(&n.ssid);
                if !level.weak() && !ssid.is_empty() {
                    let e = trusted.entry(ssid).or_insert(level);
                    *e = (*e).max(level);
                }
            }

            if let Some(conn) = &interface.connection {
                let ssid = ssid_text(&conn.ssid);
                let level = WifiLevel::of(&conn.security);
                status = WifiStatus::Connected {
                    ssid: ssid.clone(),
                    level,
                    in_range,
                };
                if !ssid.is_empty() {
                    let before = known.get(&ssid).copied();
                    if let Some(before) = before
                        && !before.weak()
                        && level.weak()
                    {
                        let key = format!("open|{ssid}");
                        active.insert(key.clone());
                        if self.announced.insert(key) {
                            out.push(External {
                                kind: ExternalKind::WifiEvilTwin,
                                subject: ssid.clone(),
                                message: format!(
                                    "You are connected to {ssid}, which used {} before and is \
                                     now {}. Either its password was removed or this is \
                                     another network using the same name. Until you know \
                                     which, avoid signing in to anything over it.",
                                    before.label(),
                                    level.label()
                                ),
                                pid: None,
                                exe: None,
                            });
                        }
                    }
                    if before.is_none_or(|b| level > b) {
                        known.insert(ssid.clone(), level);
                    }
                    if !level.weak() {
                        let e = trusted.entry(ssid).or_insert(level);
                        *e = (*e).max(level);
                    }
                }
            } else if matches!(status, WifiStatus::NotConnected { .. }) {
                status = WifiStatus::NotConnected { in_range };
            }

            for n in &interface.networks {
                let ssid = ssid_text(&n.ssid);
                let level = WifiLevel::of(&n.security);
                let Some(&should) = trusted.get(&ssid) else {
                    continue;
                };
                if !level.weak() || n.connected {
                    continue;
                }
                let key = format!("twin|{ssid}|{level:?}");
                active.insert(key.clone());
                if self.announced.insert(key) {
                    out.push(External {
                        kind: ExternalKind::WifiEvilTwin,
                        subject: ssid.clone(),
                        message: format!(
                            "A WiFi network named {ssid} is in range with {} security, but your \
                             {ssid} uses {}. This can be an \u{201c}evil twin\u{201d} set up to \
                             catch devices that join it by name. Do not connect to the {} one.",
                            level.label(),
                            should.label(),
                            level.label()
                        ),
                        pid: None,
                        exe: None,
                    });
                }
            }
        }
        // Forget twins that went away, so a return is reported again.
        self.announced.retain(|k| active.contains(k));
        (out, status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiresight_win::{WifiConnection, WifiNetwork};

    const OPEN: WifiSecurity = WifiSecurity {
        security_enabled: false,
        auth: 1,
        cipher: 0,
    };
    const WPA2: WifiSecurity = WifiSecurity {
        security_enabled: true,
        auth: 7,
        cipher: 4,
    };

    fn net(ssid: &str, security: WifiSecurity, connected: bool, remembered: bool) -> WifiNetwork {
        WifiNetwork {
            ssid: ssid.as_bytes().to_vec(),
            security,
            access_points: 1,
            signal: 80,
            connected,
            remembered,
        }
    }

    fn interface(conn: Option<WifiSecurity>, networks: Vec<WifiNetwork>) -> WifiInterface {
        WifiInterface {
            description: "Test WiFi".into(),
            connection: conn.map(|security| WifiConnection {
                ssid: b"Home".to_vec(),
                bssid: [0; 6],
                profile: "Home".into(),
                security,
            }),
            networks,
            profiles: vec!["Home".into()],
        }
    }

    #[test]
    fn levels() {
        assert_eq!(WifiLevel::of(&OPEN), WifiLevel::Open);
        assert_eq!(WifiLevel::of(&WPA2), WifiLevel::Wpa2);
        let wep = WifiSecurity {
            security_enabled: true,
            auth: 1,
            cipher: 257,
        };
        assert_eq!(WifiLevel::of(&wep), WifiLevel::Wep);
        let sae = WifiSecurity {
            security_enabled: true,
            auth: 9,
            cipher: 4,
        };
        assert_eq!(WifiLevel::of(&sae), WifiLevel::Wpa3);
        assert!(WifiLevel::Wep.weak() && !WifiLevel::Wpa.weak());
    }

    #[test]
    fn open_twin_of_your_network() {
        let mut known = KnownNetworks::new();
        let mut watch = WifiWatch::default();
        let calm = interface(Some(WPA2), vec![net("Home", WPA2, true, true)]);
        let (alerts, status) = watch.check(&mut known, &[calm]);
        assert!(alerts.is_empty());
        assert!(status.text().contains("Connected to Home (WPA2)"));

        let twin = interface(
            Some(WPA2),
            vec![
                net("Home", WPA2, true, true),
                net("Home", OPEN, false, false),
                net("Cafe", OPEN, false, false),
            ],
        );
        let (alerts, _) = watch.check(&mut known, std::slice::from_ref(&twin));
        assert_eq!(alerts.len(), 1);
        assert!(
            alerts[0].message.contains("evil twin"),
            "{}",
            alerts[0].message
        );
        // Still there: not repeated.
        assert!(watch.check(&mut known, &[twin]).0.is_empty());
    }

    #[test]
    fn remembered_networks_count_too() {
        let mut known = KnownNetworks::new();
        let mut watch = WifiWatch::default();
        let away = interface(
            None,
            vec![
                net("Home", WPA2, false, true),
                net("Home", OPEN, false, false),
            ],
        );
        let (alerts, status) = watch.check(&mut known, &[away]);
        assert_eq!(alerts.len(), 1);
        assert!(matches!(status, WifiStatus::NotConnected { in_range: 1 }));
    }

    #[test]
    fn your_network_losing_its_password() {
        let mut known = KnownNetworks::new();
        let mut watch = WifiWatch::default();
        watch.check(&mut known, &[interface(Some(WPA2), vec![])]);
        let (alerts, _) = watch.check(&mut known, &[interface(Some(OPEN), vec![])]);
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].message.contains("used WPA2 before"));
        // The known level is not lowered.
        assert_eq!(known.get("Home"), Some(&WifiLevel::Wpa2));
    }

    #[test]
    fn open_networks_you_never_trusted_are_fine() {
        let mut known = KnownNetworks::new();
        let mut watch = WifiWatch::default();
        let list = interface(None, vec![net("Airport", OPEN, false, true)]);
        assert!(watch.check(&mut known, &[list]).0.is_empty());
    }
}
