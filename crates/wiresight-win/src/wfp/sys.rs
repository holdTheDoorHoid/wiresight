//! Calls into the Windows Filtering Platform management API (fwpuclnt).
//!
//! Every handle is closed and every block of memory WFP hands out is freed
//! through a guard type. Changes are made inside WFP transactions, so a
//! failure part-way leaves Windows as it was.

use std::cell::Cell;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::time::{SystemTime, UNIX_EPOCH};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE, FWP_BYTE_BLOB,
    FWP_BYTE_BLOB_TYPE, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_DATA_TYPE, FWP_FILTER_ENUM_OVERLAPPING,
    FWP_IP_VERSION_V6, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_MATCH_RANGE, FWP_MATCH_TYPE,
    FWP_RANGE_TYPE, FWP_RANGE0, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_UINT64,
    FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0,
    FWP_VALUE0_0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_PORT,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_DISPLAY_DATA0, FWPM_ENGINE_COLLECT_NET_EVENTS, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_ENUM_TEMPLATE0, FWPM_FILTER_FLAG_NONE, FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_NET_EVENT_ENUM_TEMPLATE0, FWPM_NET_EVENT_FLAG_APP_ID_SET,
    FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET, FWPM_NET_EVENT_FLAG_IP_VERSION_SET,
    FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET, FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET,
    FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET, FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET,
    FWPM_NET_EVENT_SUBSCRIPTION0, FWPM_NET_EVENT_TYPE_CLASSIFY_DROP, FWPM_NET_EVENT1,
    FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_PROVIDER0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0,
    FWPM_SUBLAYER_FLAG_PERSISTENT, FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineGetOption0,
    FwpmEngineOpen0, FwpmEngineSetOption0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmNetEventSubscribe0, FwpmNetEventUnsubscribe0, FwpmProviderAdd0,
    FwpmProviderDeleteByKey0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0, FwpmTransactionAbort0,
    FwpmTransactionBegin0, FwpmTransactionCommit0,
};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::Win32::System::SystemInformation::GetTickCount64;
use windows::core::{GUID, HRESULT, PCWSTR, PWSTR};

use super::{
    AppId, Condition, DropEvent, FilterAction, FilterSpec, InstalledFilter, Layer, PROVIDER_KEY,
    Persistence, SUBLAYER_KEY, SUBLAYER_WEIGHT, app_id_bytes, app_id_text, device_to_dos,
    dos_to_device, filetime_to_unix,
};
use crate::Error;
use crate::wide::{from_wide, to_wide};

const ERROR_ACCESS_DENIED: u32 = 5;
const E_ACCESSDENIED: u32 = 0x8007_0005;
const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
const FWP_E_NOT_FOUND: u32 = 0x8032_0008;
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

/// Filters fetched per enumeration call.
const ENUM_BATCH: u32 = 256;
/// Longest application ID accepted from an event, in bytes.
const MAX_APP_ID: u32 = 64 * 1024;

fn check(status: u32, what: &str) -> Result<(), Error> {
    match status {
        0 => Ok(()),
        ERROR_ACCESS_DENIED | E_ACCESSDENIED => Err(Error::AccessDenied),
        other => {
            let message = HRESULT(other as i32).message();
            let message = message.trim();
            Err(Error::Os(if message.is_empty() {
                format!("{what} failed (error 0x{other:08X})")
            } else {
                format!("{what} failed: {message} (0x{other:08X})")
            }))
        }
    }
}

fn layer_key(layer: Layer) -> GUID {
    match layer {
        Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        Layer::AcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Layer::AcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}

/// Memory allocated by WFP, freed with `FwpmFreeMemory0` when dropped.
struct WfpMemory<T>(*mut T);

impl<T> Drop for WfpMemory<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let mut p = self.0.cast::<c_void>();
            // SAFETY: the pointer was returned by a WFP function that
            // allocates with the WFP allocator, and is freed once.
            unsafe { FwpmFreeMemory0(&mut p) };
        }
    }
}

/// A session with the filter engine, closed when dropped. Closing a
/// dynamic session makes Windows delete every object it added.
struct Session(HANDLE);

impl Session {
    fn open(dynamic: bool) -> Result<Session, Error> {
        let mut name = to_wide("Wiresight".as_ref())?;
        let session = FWPM_SESSION0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR::null(),
            },
            flags: if dynamic {
                FWPM_SESSION_FLAG_DYNAMIC
            } else {
                0
            },
            // Wait this long for another program's transaction to finish.
            txnWaitTimeoutInMSec: 10_000,
            ..Default::default()
        };
        let mut handle = HANDLE::default();
        // SAFETY: `session` and the name it points to outlive the call;
        // `handle` is a valid out-pointer and is closed by `Session`.
        let status = unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut handle,
            )
        };
        check(status, "Opening the Windows Filtering Platform")?;
        Ok(Session(handle))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: the handle came from FwpmEngineOpen0 and is closed once.
        let _ = unsafe { FwpmEngineClose0(self.0) };
    }
}

/// An open transaction; aborted when dropped without being committed.
struct Transaction<'a> {
    session: &'a Session,
    open: bool,
}

impl<'a> Transaction<'a> {
    fn begin(session: &'a Session) -> Result<Self, Error> {
        // SAFETY: the session handle is open.
        let status = unsafe { FwpmTransactionBegin0(session.0, 0) };
        check(status, "Starting a filter transaction")?;
        Ok(Transaction {
            session,
            open: true,
        })
    }

    fn commit(mut self) -> Result<(), Error> {
        self.open = false;
        // SAFETY: a transaction is open on this session.
        let status = unsafe { FwpmTransactionCommit0(self.session.0) };
        check(status, "Saving filter changes")
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if self.open {
            // SAFETY: a transaction is open on this session; aborting
            // undoes everything done inside it.
            let _ = unsafe { FwpmTransactionAbort0(self.session.0) };
        }
    }
}

/// Enumeration handle, destroyed when dropped.
struct FilterEnum<'a> {
    session: &'a Session,
    handle: HANDLE,
}

impl Drop for FilterEnum<'_> {
    fn drop(&mut self) {
        // SAFETY: the handle came from FwpmFilterCreateEnumHandle0 on this
        // session and is destroyed once.
        let _ = unsafe { FwpmFilterDestroyEnumHandle0(self.session.0, self.handle) };
    }
}

/// Maps kernel device names (`\Device\HarddiskVolume3`) to drive letters.
#[derive(Debug, Clone, Default)]
pub struct DeviceMap {
    devices: Vec<(String, String)>,
}

impl DeviceMap {
    /// Read the current drive letters.
    pub fn load() -> DeviceMap {
        let mut devices = Vec::new();
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:", letter as char);
            let Ok(wide) = to_wide(drive.as_ref()) else {
                continue;
            };
            let mut buffer = vec![0u16; 1024];
            // SAFETY: `wide` is NUL-terminated; the buffer is writable for
            // its whole length, which the call is told through the slice.
            let written = unsafe { QueryDosDeviceW(PCWSTR(wide.as_ptr()), Some(&mut buffer)) };
            if written == 0 {
                continue;
            }
            let end = (written as usize).min(buffer.len());
            // The answer is a list; the first entry is the current target.
            let target = from_wide(&buffer[..end]);
            if !target.is_empty() {
                devices.push((target, drive));
            }
        }
        DeviceMap { devices }
    }

    /// Drive-letter path for a kernel path, when the drive is mapped.
    pub fn to_dos(&self, nt: &str) -> Option<PathBuf> {
        device_to_dos(&self.devices, nt)
    }

    fn to_device(&self, dos: &Path) -> Option<String> {
        dos_to_device(&self.devices, &dos.to_string_lossy())
    }
}

/// Unix time at which Windows last started, to within a second or so.
pub fn boot_time() -> Option<u64> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    // SAFETY: no arguments, no side effects.
    let up = unsafe { GetTickCount64() } / 1000;
    now.checked_sub(up)
}

type DropCallback = Box<dyn Fn(DropEvent) + Send + Sync>;

/// Wiresight's connection to the filter engine: a normal session for
/// persistent and until-restart filters, and a dynamic session for filters
/// that must disappear when Wiresight closes.
pub struct Engine {
    main: Session,
    dynamic: Session,
    subscription: Cell<Option<HANDLE>>,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine").finish_non_exhaustive()
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Some(handle) = self.subscription.take() {
            // SAFETY: the subscription was made on the main session, which
            // is still open (fields are dropped after this runs).
            let _ = unsafe { FwpmNetEventUnsubscribe0(self.main.0, handle) };
        }
    }
}

/// Everything an `FWPM_FILTER0` points to, kept alive while the filter is
/// added. Values are collected first; pointers into the vectors are taken
/// only once nothing more will be pushed, so they stay valid.
#[derive(Default)]
struct FilterParts {
    name: Vec<u16>,
    description: Vec<u16>,
    weight: u64,
    provider: GUID,
    v4: Vec<FWP_V4_ADDR_AND_MASK>,
    v6: Vec<FWP_V6_ADDR_AND_MASK>,
    arrays16: Vec<FWP_BYTE_ARRAY16>,
    ranges: Vec<FWP_RANGE0>,
    /// Ranges of IPv6 addresses: (range, low array, high array) indexes.
    v6_ranges: Vec<(usize, usize, usize)>,
    blob_data: Vec<Vec<u8>>,
    blobs: Vec<FWP_BYTE_BLOB>,
    app_ids: Vec<WfpMemory<FWP_BYTE_BLOB>>,
    planned: Vec<(GUID, FWP_MATCH_TYPE, Planned)>,
    conditions: Vec<FWPM_FILTER_CONDITION0>,
}

/// A condition value before pointers are taken.
enum Planned {
    U8(u8),
    U16(u16),
    U32(u32),
    V4(usize),
    V6(usize),
    Range(usize),
    Blob(usize),
    AppId(usize),
}

fn value(kind: FWP_DATA_TYPE, set: impl FnOnce(&mut FWP_VALUE0_0)) -> FWP_VALUE0 {
    let mut value = FWP_VALUE0 {
        r#type: kind,
        ..Default::default()
    };
    set(&mut value.Anonymous);
    value
}

impl FilterParts {
    fn port(&mut self, field: GUID, low: u16, high: u16) {
        if low == high {
            self.planned
                .push((field, FWP_MATCH_EQUAL, Planned::U16(low)));
        } else {
            self.ranges.push(FWP_RANGE0 {
                valueLow: value(FWP_UINT16, |v| v.uint16 = low.min(high)),
                valueHigh: value(FWP_UINT16, |v| v.uint16 = low.max(high)),
            });
            self.planned.push((
                field,
                FWP_MATCH_RANGE,
                Planned::Range(self.ranges.len() - 1),
            ));
        }
    }

    fn app(&mut self, app: &AppId, devices: &DeviceMap) -> Result<(), Error> {
        let text = match app {
            AppId::System => "System".to_owned(),
            AppId::Path(path) => {
                let wide = to_wide(path.as_os_str())?;
                let mut blob: *mut FWP_BYTE_BLOB = null_mut();
                // SAFETY: `wide` is NUL-terminated; on success WFP stores a
                // blob it allocated in `blob`, freed by `WfpMemory`.
                let status = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide.as_ptr()), &mut blob) };
                let guard = WfpMemory(blob);
                if status == 0 && !blob.is_null() {
                    self.app_ids.push(guard);
                    self.planned.push((
                        FWPM_CONDITION_ALE_APP_ID,
                        FWP_MATCH_EQUAL,
                        Planned::AppId(self.app_ids.len() - 1),
                    ));
                    return Ok(());
                }
                // Windows only converts paths of files that exist. For
                // others build the kernel path the same way it would.
                devices.to_device(path).ok_or_else(|| {
                    Error::Os(format!(
                        "{} is not on a local drive, so it cannot be matched",
                        path.display()
                    ))
                })?
            }
        };
        self.blob_data.push(app_id_bytes(&text));
        self.planned.push((
            FWPM_CONDITION_ALE_APP_ID,
            FWP_MATCH_EQUAL,
            Planned::Blob(self.blob_data.len() - 1),
        ));
        Ok(())
    }

    fn add_condition(&mut self, condition: &Condition, devices: &DeviceMap) -> Result<(), Error> {
        match condition {
            Condition::App(app) => self.app(app, devices)?,
            Condition::RemoteV4 { addr, prefix } => {
                let prefix = u32::from((*prefix).min(32));
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                self.v4.push(FWP_V4_ADDR_AND_MASK {
                    addr: u32::from(*addr) & mask,
                    mask,
                });
                self.planned.push((
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_MATCH_EQUAL,
                    Planned::V4(self.v4.len() - 1),
                ));
            }
            Condition::RemoteV4Range(low, high) => {
                let (low, high) = (u32::from(*low.min(high)), u32::from(*low.max(high)));
                self.ranges.push(FWP_RANGE0 {
                    valueLow: value(FWP_UINT32, |v| v.uint32 = low),
                    valueHigh: value(FWP_UINT32, |v| v.uint32 = high),
                });
                self.planned.push((
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_MATCH_RANGE,
                    Planned::Range(self.ranges.len() - 1),
                ));
            }
            Condition::RemoteV6 { addr, prefix } => {
                self.v6.push(FWP_V6_ADDR_AND_MASK {
                    addr: addr.octets(),
                    prefixLength: (*prefix).min(128),
                });
                self.planned.push((
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_MATCH_EQUAL,
                    Planned::V6(self.v6.len() - 1),
                ));
            }
            Condition::RemoteV6Range(low, high) => {
                self.arrays16.push(FWP_BYTE_ARRAY16 {
                    byteArray16: (*low.min(high)).octets(),
                });
                self.arrays16.push(FWP_BYTE_ARRAY16 {
                    byteArray16: (*low.max(high)).octets(),
                });
                // The pointers to the two arrays are filled in later.
                self.ranges.push(FWP_RANGE0 {
                    valueLow: value(FWP_BYTE_ARRAY16_TYPE, |_| {}),
                    valueHigh: value(FWP_BYTE_ARRAY16_TYPE, |_| {}),
                });
                let range = self.ranges.len() - 1;
                let n = self.arrays16.len();
                self.v6_ranges.push((range, n - 2, n - 1));
                self.planned.push((
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_MATCH_RANGE,
                    Planned::Range(range),
                ));
            }
            Condition::RemotePort(low, high) => {
                self.port(FWPM_CONDITION_IP_REMOTE_PORT, *low, *high)
            }
            Condition::LocalPort(low, high) => self.port(FWPM_CONDITION_IP_LOCAL_PORT, *low, *high),
            Condition::Protocol(protocol) => self.planned.push((
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_MATCH_EQUAL,
                Planned::U8(*protocol),
            )),
            Condition::Loopback => self.planned.push((
                FWPM_CONDITION_FLAGS,
                FWP_MATCH_FLAGS_ALL_SET,
                Planned::U32(FWP_CONDITION_FLAG_IS_LOOPBACK),
            )),
        }
        Ok(())
    }

    /// Build the filter. Nothing may be pushed into `self` after this,
    /// and `self` must outlive every use of the returned value.
    fn filter(&mut self, spec: &FilterSpec) -> FWPM_FILTER0 {
        // Blob headers for the application IDs built here.
        self.blobs = self
            .blob_data
            .iter_mut()
            .map(|data| FWP_BYTE_BLOB {
                size: data.len() as u32,
                data: data.as_mut_ptr(),
            })
            .collect();
        let arrays = self.arrays16.as_mut_ptr();
        for &(range, low, high) in &self.v6_ranges {
            if let Some(r) = self.ranges.get_mut(range) {
                r.valueLow.Anonymous.byteArray16 = arrays.wrapping_add(low);
                r.valueHigh.Anonymous.byteArray16 = arrays.wrapping_add(high);
            }
        }
        let v4 = self.v4.as_mut_ptr();
        let v6 = self.v6.as_mut_ptr();
        let ranges = self.ranges.as_mut_ptr();
        let blobs = self.blobs.as_mut_ptr();
        self.conditions = self
            .planned
            .iter()
            .map(|(field, match_type, planned)| {
                let mut condition = FWPM_FILTER_CONDITION0 {
                    fieldKey: *field,
                    matchType: *match_type,
                    ..Default::default()
                };
                let v = &mut condition.conditionValue;
                match planned {
                    Planned::U8(x) => {
                        v.r#type = FWP_UINT8;
                        v.Anonymous.uint8 = *x;
                    }
                    Planned::U16(x) => {
                        v.r#type = FWP_UINT16;
                        v.Anonymous.uint16 = *x;
                    }
                    Planned::U32(x) => {
                        v.r#type = FWP_UINT32;
                        v.Anonymous.uint32 = *x;
                    }
                    Planned::V4(i) => {
                        v.r#type = FWP_V4_ADDR_MASK;
                        v.Anonymous.v4AddrMask = v4.wrapping_add(*i);
                    }
                    Planned::V6(i) => {
                        v.r#type = FWP_V6_ADDR_MASK;
                        v.Anonymous.v6AddrMask = v6.wrapping_add(*i);
                    }
                    Planned::Range(i) => {
                        v.r#type = FWP_RANGE_TYPE;
                        v.Anonymous.rangeValue = ranges.wrapping_add(*i);
                    }
                    Planned::Blob(i) => {
                        v.r#type = FWP_BYTE_BLOB_TYPE;
                        v.Anonymous.byteBlob = blobs.wrapping_add(*i);
                    }
                    Planned::AppId(i) => {
                        v.r#type = FWP_BYTE_BLOB_TYPE;
                        v.Anonymous.byteBlob = self.app_ids.get(*i).map_or(null_mut(), |m| m.0);
                    }
                }
                condition
            })
            .collect();

        let mut filter = FWPM_FILTER0 {
            filterKey: GUID::from_u128(spec.key),
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(self.name.as_mut_ptr()),
                description: PWSTR(self.description.as_mut_ptr()),
            },
            flags: if spec.persistence == Persistence::Persistent {
                FWPM_FILTER_FLAG_PERSISTENT
            } else {
                FWPM_FILTER_FLAG_NONE
            },
            providerKey: &mut self.provider,
            layerKey: layer_key(spec.layer),
            subLayerKey: GUID::from_u128(SUBLAYER_KEY),
            weight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut self.weight,
                },
            },
            numFilterConditions: self.conditions.len() as u32,
            filterCondition: if self.conditions.is_empty() {
                null_mut()
            } else {
                self.conditions.as_mut_ptr()
            },
            ..Default::default()
        };
        filter.action.r#type = match spec.action {
            FilterAction::Permit => FWP_ACTION_PERMIT,
            FilterAction::Block => FWP_ACTION_BLOCK,
        };
        filter
    }
}

impl Engine {
    /// Open both sessions. Needs administrator rights.
    pub fn open() -> Result<Engine, Error> {
        Ok(Engine {
            main: Session::open(false)?,
            dynamic: Session::open(true)?,
            subscription: Cell::new(None),
        })
    }

    /// Add the provider and sublayer unless they exist. Call inside a
    /// transaction on the main session.
    fn ensure_provider(&self) -> Result<(), Error> {
        let mut name = to_wide("Wiresight".as_ref())?;
        let mut description =
            to_wide("Rules added by Wiresight, a local network and process monitor".as_ref())?;
        let provider = FWPM_PROVIDER0 {
            providerKey: GUID::from_u128(PROVIDER_KEY),
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR(description.as_mut_ptr()),
            },
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            ..Default::default()
        };
        // SAFETY: `provider` and the strings it points to outlive the call.
        let status = unsafe { FwpmProviderAdd0(self.main.0, &provider, None) };
        if status != FWP_E_ALREADY_EXISTS {
            check(status, "Adding the Wiresight provider")?;
        }
        let mut provider_key = GUID::from_u128(PROVIDER_KEY);
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: GUID::from_u128(SUBLAYER_KEY),
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR(description.as_mut_ptr()),
            },
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &mut provider_key,
            weight: SUBLAYER_WEIGHT,
            ..Default::default()
        };
        // SAFETY: `sublayer`, the strings and the provider key it points to
        // outlive the call.
        let status = unsafe { FwpmSubLayerAdd0(self.main.0, &sublayer, None) };
        if status != FWP_E_ALREADY_EXISTS {
            check(status, "Adding the Wiresight sublayer")?;
        }
        Ok(())
    }

    /// Every filter of Wiresight's provider in the four layers it uses.
    pub fn installed(&self) -> Result<Vec<InstalledFilter>, Error> {
        let mut found = Vec::new();
        for layer in Layer::ALL {
            let mut provider = GUID::from_u128(PROVIDER_KEY);
            let template = FWPM_FILTER_ENUM_TEMPLATE0 {
                providerKey: &mut provider,
                layerKey: layer_key(layer),
                enumType: FWP_FILTER_ENUM_OVERLAPPING,
                actionMask: 0xFFFF_FFFF,
                ..Default::default()
            };
            let mut handle = HANDLE::default();
            // SAFETY: the template and the key it points to outlive the
            // call; `handle` is destroyed by `FilterEnum`.
            let status =
                unsafe { FwpmFilterCreateEnumHandle0(self.main.0, Some(&template), &mut handle) };
            check(status, "Listing filters")?;
            let enumeration = FilterEnum {
                session: &self.main,
                handle,
            };
            loop {
                let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
                let mut count = 0u32;
                // SAFETY: both handles are open; the out-pointers are valid.
                let status = unsafe {
                    FwpmFilterEnum0(
                        self.main.0,
                        enumeration.handle,
                        ENUM_BATCH,
                        &mut entries,
                        &mut count,
                    )
                };
                let entries = WfpMemory(entries);
                check(status, "Listing filters")?;
                if entries.0.is_null() || count == 0 {
                    break;
                }
                let count = count.min(ENUM_BATCH) as usize;
                // SAFETY: WFP returned an array of `count` filter pointers
                // (never more than requested), freed by `entries`.
                let list = unsafe { std::slice::from_raw_parts(entries.0, count) };
                for &entry in list {
                    if entry.is_null() {
                        continue;
                    }
                    // SAFETY: non-null entries point to filters inside the
                    // same allocation, valid until `entries` is dropped.
                    let filter = unsafe { &*entry };
                    found.push(InstalledFilter {
                        key: filter.filterKey.to_u128(),
                        id: filter.filterId,
                        layer,
                    });
                }
                if (count as u32) < ENUM_BATCH {
                    break;
                }
            }
        }
        Ok(found)
    }

    fn delete(session: &Session, id: u64) -> Result<(), Error> {
        // SAFETY: the session is open; deleting by run-time ID.
        let status = unsafe { FwpmFilterDeleteById0(session.0, id) };
        // Already gone is what was wanted.
        if status == FWP_E_FILTER_NOT_FOUND || status == FWP_E_NOT_FOUND {
            return Ok(());
        }
        check(status, "Removing a filter")
    }

    fn add(session: &Session, spec: &FilterSpec, devices: &DeviceMap) -> Result<(), Error> {
        let mut parts = FilterParts {
            name: to_wide(spec.name.as_ref())?,
            description: to_wide(spec.description.as_ref())?,
            weight: spec.weight,
            provider: GUID::from_u128(PROVIDER_KEY),
            ..Default::default()
        };
        for condition in &spec.conditions {
            parts.add_condition(condition, devices)?;
        }
        let filter = parts.filter(spec);
        // SAFETY: `filter` points only into `parts`, which is not touched
        // again until after the call and outlives it.
        let status = unsafe { FwpmFilterAdd0(session.0, &filter, None, None) };
        if status == FWP_E_ALREADY_EXISTS {
            return Ok(());
        }
        check(status, &format!("Adding \"{}\"", spec.name))
    }

    /// Remove and add filters. Changes for each session happen in one
    /// transaction: on error that session's changes are rolled back.
    pub fn apply(&self, remove: &[InstalledFilter], add: &[FilterSpec]) -> Result<(), Error> {
        let devices = DeviceMap::load();
        let in_session = |key: u128| Persistence::of_key(key) == Some(Persistence::Session);

        let txn = Transaction::begin(&self.main)?;
        if !add.is_empty() {
            self.ensure_provider()?;
        }
        for filter in remove.iter().filter(|f| !in_session(f.key)) {
            Self::delete(&self.main, filter.id)?;
        }
        for spec in add.iter().filter(|s| s.persistence != Persistence::Session) {
            Self::add(&self.main, spec, &devices)?;
        }
        txn.commit()?;

        let session_remove: Vec<_> = remove.iter().filter(|f| in_session(f.key)).collect();
        let session_add: Vec<_> = add
            .iter()
            .filter(|s| s.persistence == Persistence::Session)
            .collect();
        if session_remove.is_empty() && session_add.is_empty() {
            return Ok(());
        }
        let txn = Transaction::begin(&self.dynamic)?;
        for filter in session_remove {
            Self::delete(&self.dynamic, filter.id)?;
        }
        for spec in session_add {
            Self::add(&self.dynamic, spec, &devices)?;
        }
        txn.commit()
    }

    /// Remove every Wiresight filter, then the sublayer and provider.
    /// Returns how many filters were removed.
    pub fn remove_all(&self) -> Result<usize, Error> {
        let installed = self.installed()?;
        self.apply(&installed, &[])?;
        let txn = Transaction::begin(&self.main)?;
        let key = GUID::from_u128(SUBLAYER_KEY);
        // SAFETY: the session is open; `key` outlives the call.
        let status = unsafe { FwpmSubLayerDeleteByKey0(self.main.0, &key) };
        if status != FWP_E_SUBLAYER_NOT_FOUND {
            check(status, "Removing the Wiresight sublayer")?;
        }
        let key = GUID::from_u128(PROVIDER_KEY);
        // SAFETY: as above.
        let status = unsafe { FwpmProviderDeleteByKey0(self.main.0, &key) };
        if status != FWP_E_PROVIDER_NOT_FOUND {
            check(status, "Removing the Wiresight provider")?;
        }
        txn.commit()?;
        Ok(installed.len())
    }

    /// Make sure Windows records blocked connections, which it does by
    /// default. Returns true if the setting had to be turned on.
    pub fn enable_drop_events(&self) -> Result<bool, Error> {
        let mut current: *mut FWP_VALUE0 = null_mut();
        // SAFETY: the session is open; WFP allocates the value, freed by
        // `WfpMemory`.
        let status = unsafe {
            FwpmEngineGetOption0(self.main.0, FWPM_ENGINE_COLLECT_NET_EVENTS, &mut current)
        };
        let current = WfpMemory(current);
        check(status, "Reading the event setting")?;
        if !current.0.is_null() {
            // SAFETY: non-null, allocated and filled in by WFP above.
            let value = unsafe { &*current.0 };
            // SAFETY: the union holds `uint32` when the type says so.
            if value.r#type == FWP_UINT32 && unsafe { value.Anonymous.uint32 } != 0 {
                return Ok(false);
            }
        }
        let on = value(FWP_UINT32, |v| v.uint32 = 1);
        // SAFETY: the session is open; `on` outlives the call.
        let status =
            unsafe { FwpmEngineSetOption0(self.main.0, FWPM_ENGINE_COLLECT_NET_EVENTS, &on) };
        check(status, "Turning on blocked-connection events")?;
        Ok(true)
    }

    /// Call `on_drop` for every connection Windows blocks, on a thread
    /// owned by Windows. Keep the callback short. Subscribes once; later
    /// calls do nothing.
    pub fn subscribe_drops(&self, on_drop: DropCallback) -> Result<(), Error> {
        if self.subscription.get().is_some() {
            return Ok(());
        }
        // The callback is leaked on purpose: Windows may still be running
        // it on its own thread while unsubscribing, so it must never be
        // freed. There is one per engine, and one engine per run.
        let context: &'static DropCallback = Box::leak(Box::new(on_drop));
        let mut template = FWPM_NET_EVENT_ENUM_TEMPLATE0::default();
        let subscription = FWPM_NET_EVENT_SUBSCRIPTION0 {
            enumTemplate: &mut template,
            ..Default::default()
        };
        let mut handle = HANDLE::default();
        // SAFETY: `subscription` and `template` outlive the call; the
        // context pointer stays valid forever (leaked above) and
        // `on_net_event` only reads it as a `DropCallback`.
        let status = unsafe {
            FwpmNetEventSubscribe0(
                self.main.0,
                &subscription,
                Some(on_net_event),
                Some((context as *const DropCallback).cast::<c_void>()),
                &mut handle,
            )
        };
        check(status, "Subscribing to blocked-connection events")?;
        self.subscription.set(Some(handle));
        Ok(())
    }
}

/// Called by Windows for each network event.
unsafe extern "system" fn on_net_event(context: *mut c_void, event: *const FWPM_NET_EVENT1) {
    if context.is_null() || event.is_null() {
        return;
    }
    // SAFETY: the context is the leaked `DropCallback` given when
    // subscribing; it is never freed or written.
    let callback = unsafe { &*(context as *const DropCallback) };
    // SAFETY: Windows passes a valid event that lives for this call.
    let event = unsafe { &*event };
    if let Some(drop) = parse_drop(event) {
        callback(drop);
    }
}

/// The facts of a classify-drop event; `None` for every other kind.
fn parse_drop(event: &FWPM_NET_EVENT1) -> Option<DropEvent> {
    if event.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        return None;
    }
    // SAFETY: for classify-drop events the union holds `classifyDrop`.
    let detail = unsafe { event.Anonymous.classifyDrop };
    if detail.is_null() {
        return None;
    }
    // SAFETY: non-null and valid for the duration of the callback.
    let detail = unsafe { &*detail };
    let header = &event.header;
    let flags = header.flags;
    let has = |flag: u32| flags & flag != 0;
    let v6 = has(FWPM_NET_EVENT_FLAG_IP_VERSION_SET) && header.ipVersion == FWP_IP_VERSION_V6;
    let local = has(FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET).then(|| {
        if v6 {
            // SAFETY: with the IPv6 version flag the union holds the
            // 16-byte form.
            IpAddr::V6(Ipv6Addr::from(unsafe {
                header.Anonymous1.localAddrV6.byteArray16
            }))
        } else {
            // SAFETY: otherwise it holds the IPv4 form, in host order.
            IpAddr::V4(Ipv4Addr::from(unsafe { header.Anonymous1.localAddrV4 }))
        }
    });
    let remote = has(FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET).then(|| {
        if v6 {
            // SAFETY: as for the local address.
            IpAddr::V6(Ipv6Addr::from(unsafe {
                header.Anonymous2.remoteAddrV6.byteArray16
            }))
        } else {
            // SAFETY: as for the local address.
            IpAddr::V4(Ipv4Addr::from(unsafe { header.Anonymous2.remoteAddrV4 }))
        }
    });
    let blob = &header.appId;
    let app = if has(FWPM_NET_EVENT_FLAG_APP_ID_SET)
        && !blob.data.is_null()
        && blob.size > 0
        && blob.size <= MAX_APP_ID
    {
        // SAFETY: the blob is non-null and Windows says it holds `size`
        // bytes, which is capped above; it lives for this call.
        let bytes = unsafe { std::slice::from_raw_parts(blob.data, blob.size as usize) };
        app_id_text(bytes)
    } else {
        None
    };
    let stamp = (u64::from(header.timeStamp.dwHighDateTime) << 32)
        | u64::from(header.timeStamp.dwLowDateTime);
    let time = match filetime_to_unix(stamp) {
        0 => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
        t => t,
    };
    Some(DropEvent {
        time,
        filter_id: detail.filterId,
        app,
        protocol: if has(FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) {
            header.ipProtocol
        } else {
            0
        },
        local,
        remote,
        local_port: if has(FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET) {
            header.localPort
        } else {
            0
        },
        remote_port: if has(FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) {
            header.remotePort
        } else {
            0
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_filter_conditions_without_windows() {
        // Builds the structures only; nothing is sent to Windows.
        let spec = FilterSpec {
            key: Persistence::Persistent.stamp(7),
            name: "test".into(),
            description: "test".into(),
            layer: Layer::ConnectV6,
            action: FilterAction::Block,
            weight: 42,
            persistence: Persistence::Persistent,
            conditions: vec![
                Condition::App(AppId::System),
                Condition::RemoteV6Range(
                    "2001:db8::1".parse().unwrap_or(Ipv6Addr::LOCALHOST),
                    Ipv6Addr::LOCALHOST,
                ),
                Condition::RemoteV4 {
                    addr: Ipv4Addr::new(10, 1, 2, 3),
                    prefix: 8,
                },
                Condition::RemotePort(80, 80),
                Condition::LocalPort(1000, 2000),
                Condition::Protocol(6),
                Condition::Loopback,
            ],
        };
        let mut parts = FilterParts {
            name: to_wide("n".as_ref()).unwrap_or_default(),
            description: to_wide("d".as_ref()).unwrap_or_default(),
            weight: spec.weight,
            ..Default::default()
        };
        for c in &spec.conditions {
            assert!(parts.add_condition(c, &DeviceMap::default()).is_ok());
        }
        let filter = parts.filter(&spec);
        assert_eq!(filter.numFilterConditions, 7);
        assert_eq!(parts.v4[0].addr, u32::from(Ipv4Addr::new(10, 0, 0, 0)));
        assert_eq!(parts.v4[0].mask, 0xFF00_0000);
        assert_eq!(parts.blob_data[0], app_id_bytes("System"));
        // SAFETY: reading back a union field this test just wrote.
        let low = unsafe { parts.ranges[0].valueLow.Anonymous.byteArray16 };
        assert_eq!(low, parts.arrays16.as_mut_ptr());
        assert_eq!(filter.flags, FWPM_FILTER_FLAG_PERSISTENT);
    }

    #[test]
    #[ignore = "opens a session with the Windows Filtering Platform; needs administrator rights and must only be run on a test machine"]
    fn lists_installed_filters() {
        let engine = Engine::open().expect("engine");
        let _ = engine.installed().expect("list");
    }
}
