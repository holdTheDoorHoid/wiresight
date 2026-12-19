//! The Windows Filtering Platform (WFP), driven from user mode.
//!
//! Wiresight adds its filters under its own provider and sublayer, both
//! with fixed keys, so its objects can always be told apart from those of
//! Windows Defender Firewall or other security software, listed, and
//! removed. No driver and no callout is involved: filters only permit or
//! block at the ALE connect (outbound) and receive/accept (inbound) layers.
//!
//! The types in this file are plain data and compile everywhere; the calls
//! into Windows live in `sys.rs`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

#[cfg(windows)]
mod sys;

#[cfg(windows)]
pub use sys::{DeviceMap, Engine, boot_time};

/// Key of Wiresight's WFP provider. Every filter Wiresight adds carries it.
pub const PROVIDER_KEY: u128 = 0x7c3e_51a9_0d2b_4f8e_a61c_59e2_b8d4_3f01;
/// Key of Wiresight's WFP sublayer.
pub const SUBLAYER_KEY: u128 = 0x7c3e_51a9_0d2b_4f8e_a61c_59e2_b8d4_3f02;
/// Weight of the sublayer among all sublayers (0 to 65535, higher is looked
/// at first). High enough to be consulted before most others, below the
/// very top so other security software can still go first. Across
/// sublayers a block always beats a permit, so the weight never lets
/// Wiresight allow what Windows Defender Firewall blocks.
pub const SUBLAYER_WEIGHT: u16 = 0xC000;

/// Where in the network stack a filter applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Layer {
    /// A program on this PC opens an IPv4 connection (or sends the first
    /// UDP packet to an address).
    ConnectV4,
    ConnectV6,
    /// A program on this PC accepts an IPv4 connection (or the first UDP
    /// packet from an address).
    AcceptV4,
    AcceptV6,
}

impl Layer {
    pub const ALL: [Layer; 4] = [
        Layer::ConnectV4,
        Layer::ConnectV6,
        Layer::AcceptV4,
        Layer::AcceptV6,
    ];

    pub fn outbound(self) -> bool {
        matches!(self, Layer::ConnectV4 | Layer::ConnectV6)
    }

    pub fn v6(self) -> bool {
        matches!(self, Layer::ConnectV6 | Layer::AcceptV6)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FilterAction {
    Permit,
    Block,
}

/// How long Windows keeps a filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Persistence {
    /// Stored by Windows and in force after a restart, whether Wiresight
    /// runs or not.
    Persistent,
    /// In force until Windows restarts (or Wiresight removes it), whether
    /// Wiresight runs or not.
    UntilReboot,
    /// Added through a dynamic session: Windows removes it as soon as
    /// Wiresight closes, even if it crashes.
    Session,
}

impl Persistence {
    /// Marker kept in the top byte of a filter key, so the kind of a filter
    /// can be read back from the key alone.
    fn marker(self) -> u8 {
        match self {
            Persistence::Persistent => 0x51,
            Persistence::UntilReboot => 0x52,
            Persistence::Session => 0x53,
        }
    }

    /// Put this kind's marker into `key`.
    pub fn stamp(self, key: u128) -> u128 {
        (key & !(0xFF << 120)) | (u128::from(self.marker()) << 120)
    }

    /// The kind marked in `key`, if it carries a marker.
    pub fn of_key(key: u128) -> Option<Persistence> {
        let top = (key >> 120) as u8;
        [
            Persistence::Persistent,
            Persistence::UntilReboot,
            Persistence::Session,
        ]
        .into_iter()
        .find(|p| p.marker() == top)
    }
}

/// The program a filter applies to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AppId {
    /// An executable, by its full path (for example `C:\Program
    /// Files\App\app.exe`).
    Path(PathBuf),
    /// The Windows kernel ("System", process 4), which owns file and
    /// printer sharing traffic.
    System,
}

/// One condition of a filter. Conditions on different fields must all
/// match; several conditions on the same field match if any one does.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Condition {
    App(AppId),
    RemoteV4 {
        addr: Ipv4Addr,
        prefix: u8,
    },
    RemoteV4Range(Ipv4Addr, Ipv4Addr),
    RemoteV6 {
        addr: Ipv6Addr,
        prefix: u8,
    },
    RemoteV6Range(Ipv6Addr, Ipv6Addr),
    /// Remote port, or an inclusive range when the two differ.
    RemotePort(u16, u16),
    /// Local port, or an inclusive range when the two differ.
    LocalPort(u16, u16),
    /// IP protocol number: 6 for TCP, 17 for UDP.
    Protocol(u8),
    /// Traffic that never leaves this PC.
    Loopback,
}

/// A filter Wiresight wants Windows to have.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FilterSpec {
    /// Unique key; the top byte carries the [`Persistence`] marker.
    pub key: u128,
    pub name: String,
    pub description: String,
    pub layer: Layer,
    pub action: FilterAction,
    /// Order inside Wiresight's sublayer: the matching filter with the
    /// highest weight decides.
    pub weight: u64,
    pub persistence: Persistence,
    pub conditions: Vec<Condition>,
}

/// A filter of Wiresight's provider found in Windows.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InstalledFilter {
    pub key: u128,
    /// Run-time identifier, which blocked-connection events refer to.
    pub id: u64,
    pub layer: Layer,
}

/// A connection Windows refused because of a filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropEvent {
    /// Seconds since the Unix epoch.
    pub time: u64,
    pub filter_id: u64,
    /// The program, as a kernel path such as
    /// `\device\harddiskvolume3\windows\system32\svchost.exe`. Convert with
    /// [`DeviceMap`].
    pub app: Option<String>,
    /// IP protocol number, 0 when unknown.
    pub protocol: u8,
    pub local: Option<IpAddr>,
    pub remote: Option<IpAddr>,
    pub local_port: u16,
    pub remote_port: u16,
}

/// Seconds since the Unix epoch for a Windows FILETIME value.
pub fn filetime_to_unix(filetime: u64) -> u64 {
    const EPOCH_DIFFERENCE: u64 = 11_644_473_600;
    (filetime / 10_000_000).saturating_sub(EPOCH_DIFFERENCE)
}

/// A kernel application ID read from an event: UTF-16 bytes, possibly
/// NUL-terminated. Returns `None` for empty or malformed data.
pub fn app_id_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 {
        return None;
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|&unit| unit != 0)
        .collect();
    let text = String::from_utf16_lossy(&units);
    (!text.is_empty()).then_some(text)
}

/// UTF-16 bytes of an application ID for `text`, NUL-terminated, as Windows
/// stores them.
pub fn app_id_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// Kernel-to-drive-letter path conversion without Windows (for tests and
/// other platforms): `devices` pairs a device such as
/// `\Device\HarddiskVolume3` with its drive, such as `C:`.
pub fn device_to_dos(devices: &[(String, String)], nt: &str) -> Option<PathBuf> {
    let lower = nt.to_lowercase();
    devices.iter().find_map(|(device, drive)| {
        let device = device.to_lowercase();
        let rest = lower.strip_prefix(&device)?;
        // Only a whole path component matches: `\device\harddiskvolume1`
        // must not match `\device\harddiskvolume10`.
        if !rest.starts_with('\\') {
            return None;
        }
        // Keep the original letter case of the remainder.
        let tail = &nt[nt.len() - rest.len()..];
        Some(PathBuf::from(format!("{drive}{tail}")))
    })
}

/// The kernel path of a drive-letter path, lower-cased as Windows does for
/// application IDs.
pub fn dos_to_device(devices: &[(String, String)], dos: &str) -> Option<String> {
    let (drive, rest) = dos.split_at_checked(2)?;
    if !drive.ends_with(':') || !rest.starts_with('\\') {
        return None;
    }
    let (device, _) = devices
        .iter()
        .find(|(_, d)| d.eq_ignore_ascii_case(drive))?;
    Some(format!("{device}{rest}").to_lowercase())
}

#[cfg(not(windows))]
mod fallback {
    use super::{DropEvent, FilterSpec, InstalledFilter};
    use crate::Error;
    use std::path::PathBuf;

    #[derive(Debug)]
    pub struct Engine;

    impl Engine {
        pub fn open() -> Result<Engine, Error> {
            Err(Error::Unsupported)
        }
        pub fn installed(&self) -> Result<Vec<InstalledFilter>, Error> {
            Err(Error::Unsupported)
        }
        pub fn apply(&self, _remove: &[InstalledFilter], _add: &[FilterSpec]) -> Result<(), Error> {
            Err(Error::Unsupported)
        }
        pub fn remove_all(&self) -> Result<usize, Error> {
            Err(Error::Unsupported)
        }
        pub fn enable_drop_events(&self) -> Result<bool, Error> {
            Err(Error::Unsupported)
        }
        pub fn subscribe_drops(
            &self,
            _on_drop: Box<dyn Fn(DropEvent) + Send + Sync>,
        ) -> Result<(), Error> {
            Err(Error::Unsupported)
        }
    }

    #[derive(Debug, Clone, Default)]
    pub struct DeviceMap;

    impl DeviceMap {
        pub fn load() -> DeviceMap {
            DeviceMap
        }
        pub fn to_dos(&self, _nt: &str) -> Option<PathBuf> {
            None
        }
    }

    pub fn boot_time() -> Option<u64> {
        None
    }
}
#[cfg(not(windows))]
pub use fallback::{DeviceMap, Engine, boot_time};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistence_marker_round_trips() {
        let key = 0x1234_5678_9abc_def0_1234_5678_9abc_def0;
        for p in [
            Persistence::Persistent,
            Persistence::UntilReboot,
            Persistence::Session,
        ] {
            let stamped = p.stamp(key);
            assert_eq!(Persistence::of_key(stamped), Some(p));
            // Only the top byte changes.
            assert_eq!(stamped & !(0xFF << 120), key & !(0xFF << 120));
        }
        assert_eq!(Persistence::of_key(key), None);
    }

    #[test]
    fn reads_app_ids() {
        let bytes = app_id_bytes(r"\device\harddiskvolume3\app.exe");
        assert_eq!(bytes.len() % 2, 0);
        assert_eq!(
            app_id_text(&bytes).as_deref(),
            Some(r"\device\harddiskvolume3\app.exe")
        );
        // Odd lengths and empty buffers do not panic.
        assert_eq!(app_id_text(&[]), None);
        assert_eq!(app_id_text(&[0, 0]), None);
        assert_eq!(app_id_text(&[b'a', 0, b'b']).as_deref(), Some("a"));
    }

    #[test]
    fn converts_device_paths() {
        let devices = vec![
            (r"\Device\HarddiskVolume1".to_owned(), "D:".to_owned()),
            (r"\Device\HarddiskVolume10".to_owned(), "C:".to_owned()),
        ];
        assert_eq!(
            device_to_dos(&devices, r"\device\harddiskvolume10\windows\app.exe"),
            Some(PathBuf::from(r"C:\windows\app.exe"))
        );
        assert_eq!(
            device_to_dos(&devices, r"\device\harddiskvolume1\x.exe"),
            Some(PathBuf::from(r"D:\x.exe"))
        );
        assert_eq!(device_to_dos(&devices, r"\device\mup\server\x.exe"), None);
        assert_eq!(
            dos_to_device(&devices, r"c:\Program Files\App.exe").as_deref(),
            Some(r"\device\harddiskvolume10\program files\app.exe")
        );
        assert_eq!(dos_to_device(&devices, r"\\server\share\x.exe"), None);
    }

    #[test]
    fn converts_filetimes() {
        // 2021-01-01T00:00:00Z.
        assert_eq!(filetime_to_unix(132_539_328_000_000_000), 1_609_459_200);
        assert_eq!(filetime_to_unix(0), 0);
    }
}
