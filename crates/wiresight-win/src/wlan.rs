//! WiFi networks in range and the current connection, from the WLAN
//! service. This reads the list the service already keeps; it does not ask
//! the adapter to scan and sends nothing.

use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WiFi::{
    WLAN_AVAILABLE_NETWORK, WLAN_AVAILABLE_NETWORK_CONNECTED, WLAN_AVAILABLE_NETWORK_HAS_PROFILE,
    WLAN_AVAILABLE_NETWORK_LIST, WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO,
    WLAN_INTERFACE_INFO_LIST, WLAN_PROFILE_INFO, WLAN_PROFILE_INFO_LIST, WlanCloseHandle,
    WlanEnumInterfaces, WlanFreeMemory, WlanGetAvailableNetworkList, WlanGetProfileList,
    WlanOpenHandle, WlanQueryInterface, wlan_interface_state_connected,
    wlan_intf_opcode_current_connection,
};
use windows::core::GUID;

use crate::Error;
use crate::wide::from_wide;

/// Limits on what is read, as a guard against a corrupt list.
const MAX_INTERFACES: usize = 16;
const MAX_NETWORKS: usize = 1024;
const MAX_PROFILES: usize = 1024;

/// Security of a WiFi network, as Windows' raw algorithm numbers
/// (`DOT11_AUTH_ALGORITHM` and `DOT11_CIPHER_ALGORITHM`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WifiSecurity {
    pub security_enabled: bool,
    pub auth: i32,
    pub cipher: i32,
}

/// A network in range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiNetwork {
    /// The network name (SSID) as raw bytes; usually UTF-8.
    pub ssid: Vec<u8>,
    pub security: WifiSecurity,
    /// Number of access points seen with this name and security.
    pub access_points: u32,
    /// Signal quality, 0–100.
    pub signal: u32,
    /// This PC is connected to it.
    pub connected: bool,
    /// Windows has a saved profile for it (a remembered network).
    pub remembered: bool,
}

/// The network an adapter is connected to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiConnection {
    pub ssid: Vec<u8>,
    pub bssid: [u8; 6],
    pub profile: String,
    pub security: WifiSecurity,
}

/// One WiFi adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiInterface {
    pub description: String,
    pub connection: Option<WifiConnection>,
    pub networks: Vec<WifiNetwork>,
    /// Names of saved profiles (remembered networks).
    pub profiles: Vec<String>,
}

struct Client(HANDLE);

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: the handle came from WlanOpenHandle and is closed once.
        let _ = unsafe { WlanCloseHandle(self.0, None) };
    }
}

/// Memory the WLAN service allocated; freed with WlanFreeMemory.
struct WlanMemory<T>(*mut T);

impl<T> Drop for WlanMemory<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a WLAN function that documents
            // WlanFreeMemory as the way to release it; freed once.
            unsafe { WlanFreeMemory(self.0.cast_const().cast()) };
        }
    }
}

fn check(status: u32) -> Result<(), Error> {
    match status {
        0 => Ok(()),
        // ERROR_ACCESS_DENIED: on newer Windows, location access is off.
        5 => Err(Error::AccessDenied),
        // ERROR_SERVICE_NOT_ACTIVE or the WLAN service missing: no WiFi.
        1062 | 1075 | 2 => Err(Error::Unsupported),
        other => Err(Error::Os(format!("WLAN service error {other}"))),
    }
}

fn ssid_bytes(ssid: &windows::Win32::NetworkManagement::WiFi::DOT11_SSID) -> Vec<u8> {
    let len = (ssid.uSSIDLength as usize).min(ssid.ucSSID.len());
    ssid.ucSSID[..len].to_vec()
}

/// Every WiFi adapter with its connection, the networks in range and the
/// saved profiles. `Err(Unsupported)` when the WLAN service is not running
/// (no WiFi), `Err(AccessDenied)` when Windows refuses the list (location
/// access turned off on newer versions).
pub fn wifi_interfaces() -> Result<Vec<WifiInterface>, Error> {
    let mut version = 0u32;
    let mut handle = HANDLE::default();
    // SAFETY: client version 2 is the Vista-and-later API; the out-pointers
    // are valid locals.
    check(unsafe { WlanOpenHandle(2, None, &mut version, &mut handle) })?;
    let client = Client(handle);

    let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
    // SAFETY: `client.0` is an open handle; `list` receives memory freed by
    // the guard below.
    check(unsafe { WlanEnumInterfaces(client.0, None, &mut list) })?;
    let list = WlanMemory(list);
    if list.0.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: the list header is valid when the call succeeded.
    let count = unsafe { (*list.0).dwNumberOfItems } as usize;
    let count = count.min(MAX_INTERFACES);
    // SAFETY: the service allocated `dwNumberOfItems` entries in place of
    // the one-element array; `count` does not exceed it.
    let entries: &[WLAN_INTERFACE_INFO] = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*list.0).InterfaceInfo).cast::<WLAN_INTERFACE_INFO>(),
            count,
        )
    };
    let mut out = Vec::new();
    for entry in entries {
        let guid = entry.InterfaceGuid;
        let connection = if entry.isState == wlan_interface_state_connected {
            current_connection(&client, &guid)
        } else {
            None
        };
        out.push(WifiInterface {
            description: from_wide(&entry.strInterfaceDescription),
            connection,
            networks: networks(&client, &guid)?,
            profiles: profiles(&client, &guid),
        });
    }
    Ok(out)
}

fn current_connection(client: &Client, guid: &GUID) -> Option<WifiConnection> {
    let mut size = 0u32;
    let mut data: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: valid handle and GUID; `data` receives memory freed by the
    // guard; `size` is its length in bytes.
    let status = unsafe {
        WlanQueryInterface(
            client.0,
            guid,
            wlan_intf_opcode_current_connection,
            None,
            &mut size,
            &mut data,
            None,
        )
    };
    let data = WlanMemory(data.cast::<WLAN_CONNECTION_ATTRIBUTES>());
    if status != 0 || data.0.is_null() || (size as usize) < size_of::<WLAN_CONNECTION_ATTRIBUTES>()
    {
        return None;
    }
    // SAFETY: the service returned at least one whole structure (checked
    // against `size` above); it is copied out before the memory is freed.
    let attrs = unsafe { *data.0 };
    let assoc = attrs.wlanAssociationAttributes;
    let security = attrs.wlanSecurityAttributes;
    Some(WifiConnection {
        ssid: ssid_bytes(&assoc.dot11Ssid),
        bssid: assoc.dot11Bssid,
        profile: from_wide(&attrs.strProfileName),
        security: WifiSecurity {
            security_enabled: security.bSecurityEnabled.as_bool(),
            auth: security.dot11AuthAlgorithm.0,
            cipher: security.dot11CipherAlgorithm.0,
        },
    })
}

fn networks(client: &Client, guid: &GUID) -> Result<Vec<WifiNetwork>, Error> {
    let mut list: *mut WLAN_AVAILABLE_NETWORK_LIST = std::ptr::null_mut();
    // SAFETY: valid handle and GUID; flags 0 lists one entry per network
    // name and security, including ones with a profile; `list` receives
    // memory freed by the guard.
    check(unsafe { WlanGetAvailableNetworkList(client.0, guid, 0, None, &mut list) })?;
    let list = WlanMemory(list);
    if list.0.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: the list header is valid when the call succeeded.
    let count = (unsafe { (*list.0).dwNumberOfItems } as usize).min(MAX_NETWORKS);
    // SAFETY: the service allocated `dwNumberOfItems` entries in place of
    // the one-element array; `count` does not exceed it.
    let entries: &[WLAN_AVAILABLE_NETWORK] = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*list.0).Network).cast::<WLAN_AVAILABLE_NETWORK>(),
            count,
        )
    };
    Ok(entries
        .iter()
        .map(|n| WifiNetwork {
            ssid: ssid_bytes(&n.dot11Ssid),
            security: WifiSecurity {
                security_enabled: n.bSecurityEnabled.as_bool(),
                auth: n.dot11DefaultAuthAlgorithm.0,
                cipher: n.dot11DefaultCipherAlgorithm.0,
            },
            access_points: n.uNumberOfBssids,
            signal: n.wlanSignalQuality.min(100),
            connected: n.dwFlags & WLAN_AVAILABLE_NETWORK_CONNECTED != 0,
            remembered: n.dwFlags & WLAN_AVAILABLE_NETWORK_HAS_PROFILE != 0,
        })
        .collect())
}

fn profiles(client: &Client, guid: &GUID) -> Vec<String> {
    let mut list: *mut WLAN_PROFILE_INFO_LIST = std::ptr::null_mut();
    // SAFETY: valid handle and GUID; `list` receives memory freed by the
    // guard.
    let status = unsafe { WlanGetProfileList(client.0, guid, None, &mut list) };
    let list = WlanMemory(list);
    if status != 0 || list.0.is_null() {
        return Vec::new();
    }
    // SAFETY: the list header is valid when the call succeeded.
    let count = (unsafe { (*list.0).dwNumberOfItems } as usize).min(MAX_PROFILES);
    // SAFETY: the service allocated `dwNumberOfItems` entries in place of
    // the one-element array; `count` does not exceed it.
    let entries: &[WLAN_PROFILE_INFO] = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*list.0).ProfileInfo).cast::<WLAN_PROFILE_INFO>(),
            count,
        )
    };
    entries
        .iter()
        .map(|p| from_wide(&p.strProfileName))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_wifi_never_panics() {
        // No WiFi adapter, location access off, or a real list: all fine.
        match wifi_interfaces() {
            Ok(list) => {
                for interface in list {
                    assert!(interface.networks.len() <= MAX_NETWORKS);
                }
            }
            Err(Error::Unsupported | Error::AccessDenied | Error::Os(_)) => {}
            Err(other) => panic!("unexpected error {other}"),
        }
    }
}
