//! Watched devices going offline or coming back. Only devices the user
//! chose are watched, and a device must stay away for a while before it
//! counts as offline, so phones that doze do not flood the alerts.

use std::collections::HashMap;

use crate::alerting::{External, ExternalKind};

/// How long a watched device must be unseen before it is reported
/// offline.
pub const OFFLINE_AFTER_SECS: u64 = 10 * 60;

#[derive(Debug, Clone, Copy)]
struct Seen {
    online: bool,
    /// When it last changed between online and offline.
    since: u64,
    /// Its going offline was reported (so coming back is too).
    announced: bool,
}

/// One device as the network page sees it now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceNow {
    pub key: String,
    pub name: String,
    pub online: bool,
}

#[derive(Debug, Default)]
pub struct DeviceWatch {
    seen: HashMap<String, Seen>,
}

fn duration_words(secs: u64) -> String {
    match secs {
        0..=5399 => format!("{} minutes", (secs + 30) / 60),
        5400..=172_799 => format!("{} hours", (secs + 1800) / 3600),
        _ => format!("{} days", (secs + 43_200) / 86_400),
    }
}

impl DeviceWatch {
    /// Compare the devices with last time. Only keys in `watched` are
    /// reported.
    pub fn update(&mut self, devices: &[DeviceNow], watched: &[String], now: u64) -> Vec<External> {
        let mut out = Vec::new();
        self.seen.retain(|k, _| watched.contains(k));
        for device in devices.iter().filter(|d| watched.contains(&d.key)) {
            let Some(seen) = self.seen.get_mut(&device.key) else {
                self.seen.insert(
                    device.key.clone(),
                    Seen {
                        online: device.online,
                        since: now,
                        announced: false,
                    },
                );
                continue;
            };
            match (seen.online, device.online) {
                (true, false) => {
                    seen.online = false;
                    seen.since = now;
                    seen.announced = false;
                }
                (false, true) => {
                    if seen.announced {
                        out.push(External {
                            kind: ExternalKind::DeviceOnlineOffline,
                            subject: device.name.clone(),
                            message: format!(
                                "{} is back on the network after {} away.",
                                device.name,
                                duration_words(now.saturating_sub(seen.since))
                            ),
                            pid: None,
                            exe: None,
                        });
                    }
                    *seen = Seen {
                        online: true,
                        since: now,
                        announced: false,
                    };
                }
                (false, false)
                    if !seen.announced && now.saturating_sub(seen.since) >= OFFLINE_AFTER_SECS =>
                {
                    seen.announced = true;
                    out.push(External {
                        kind: ExternalKind::DeviceOnlineOffline,
                        subject: device.name.clone(),
                        message: format!(
                            "{} has not been seen on the network for {}.",
                            device.name,
                            duration_words(now.saturating_sub(seen.since))
                        ),
                        pid: None,
                        exe: None,
                    });
                }
                _ => {}
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(online: bool) -> Vec<DeviceNow> {
        vec![DeviceNow {
            key: "mac:aa".into(),
            name: "Printer".into(),
            online,
        }]
    }

    #[test]
    fn offline_after_a_while_then_back() {
        let watched = vec!["mac:aa".to_owned()];
        let mut watch = DeviceWatch::default();
        assert!(watch.update(&dev(true), &watched, 0).is_empty());
        assert!(watch.update(&dev(false), &watched, 100).is_empty());
        // A short nap is not reported.
        assert!(watch.update(&dev(false), &watched, 300).is_empty());
        let off = watch.update(&dev(false), &watched, 100 + OFFLINE_AFTER_SECS);
        assert_eq!(off.len(), 1);
        assert!(off[0].message.contains("has not been seen"));
        assert!(watch.update(&dev(false), &watched, 5_000).is_empty());
        let back = watch.update(&dev(true), &watched, 5_000);
        assert_eq!(back.len(), 1);
        assert!(back[0].message.contains("is back"), "{}", back[0].message);
    }

    #[test]
    fn short_absences_and_unwatched_devices_are_quiet() {
        let mut watch = DeviceWatch::default();
        let watched = vec!["mac:aa".to_owned()];
        watch.update(&dev(true), &watched, 0);
        watch.update(&dev(false), &watched, 10);
        assert!(watch.update(&dev(true), &watched, 200).is_empty());
        // Not watched: nothing at all.
        let mut other = DeviceWatch::default();
        other.update(&dev(true), &[], 0);
        assert!(other.update(&dev(false), &[], 10_000).is_empty());
    }
}
