//! Host names for IP addresses.
//!
//! [`names_from_cache`] reads the Windows DNS client cache through WMI (the
//! source `Get-DnsClientCache` uses) and never sends a packet: it lists the
//! names programs on this computer recently looked up and the addresses
//! they resolved to. [`reverse_lookup`] does send a reverse (PTR) query to
//! the configured DNS server and is only used when the user turns it on.

use std::collections::HashMap;
use std::net::IpAddr;

use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::NetworkManagement::Dns::{
    DNS_QUERY_STANDARD, DNS_RECORDA, DNS_RECORDW, DNS_TYPE_PTR, DnsFree, DnsFreeRecordList,
    DnsQuery_W,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoIncrementMTAUsage,
    CoInitializeEx, CoInitializeSecurity, CoSetProxyBlanket, CoUninitialize, EOAC_NONE,
    RPC_C_AUTHN_LEVEL_CALL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::System::Wmi::{
    IWbemClassObject, IWbemLocator, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY,
    WbemLocator,
};
use windows::core::{BSTR, Interface, PCWSTR, w};

/// Most cache records read in one pass.
const MAX_RECORDS: usize = 20_000;
/// How long to wait for each batch of records, in milliseconds.
const WMI_TIMEOUT_MS: i32 = 5_000;

/// Read a NUL-terminated UTF-16 string, at most 1024 units long.
///
/// # Safety
///
/// `ptr` must be null or point at a readable NUL-terminated string.
unsafe fn read_wide(ptr: *const u16) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0;
    // SAFETY: guaranteed by the caller; the loop stops at the terminator or
    // the length cap.
    while len < 1024 && unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: the first `len` units were just read.
    let units = unsafe { std::slice::from_raw_parts(ptr, len) };
    Some(String::from_utf16_lossy(units))
}

/// Undoes `CoInitializeEx` on this thread when dropped.
struct ComScope;

impl Drop for ComScope {
    fn drop(&mut self) {
        // SAFETY: paired with a successful CoInitializeEx on this thread.
        unsafe { CoUninitialize() };
    }
}

/// A property of a WMI object as text, if it is set.
fn text_property(object: &IWbemClassObject, name: PCWSTR) -> Option<String> {
    let mut value = VARIANT::default();
    // SAFETY: `name` is a constant NUL-terminated string and `value` is a
    // valid VARIANT that is cleared when dropped.
    unsafe { object.Get(name, 0, &mut value, None, None) }.ok()?;
    BSTR::try_from(&value)
        .ok()
        .map(|b| String::from_utf16_lossy(&b))
}

fn number_property(object: &IWbemClassObject, name: PCWSTR) -> Option<i64> {
    let mut value = VARIANT::default();
    // SAFETY: as in `text_property`.
    unsafe { object.Get(name, 0, &mut value, None, None) }.ok()?;
    i64::try_from(&value)
        .ok()
        .or_else(|| i32::try_from(&value).ok().map(i64::from))
        .or_else(|| u16::try_from(&value).ok().map(i64::from))
        .or_else(|| u32::try_from(&value).ok().map(i64::from))
}

/// Let a WMI proxy impersonate this user, as local WMI calls require.
fn set_blanket(proxy: &windows::core::IUnknown) -> windows::core::Result<()> {
    /// Windows NT LAN Manager authentication (RPC_C_AUTHN_WINNT).
    const AUTHN_WINNT: u32 = 10;
    /// No authorization service (RPC_C_AUTHZ_NONE).
    const AUTHZ_NONE: u32 = 0;
    // SAFETY: `proxy` is a live COM proxy; the other arguments are constants.
    unsafe {
        CoSetProxyBlanket(
            proxy,
            AUTHN_WINNT,
            AUTHZ_NONE,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
    }
}

/// Set this process's default COM security so WMI calls may impersonate
/// the user, as the DNS cache provider requires. Call once at start-up,
/// before anything else in the process uses COM; a later call fails
/// harmlessly and host names from the cache are then unavailable.
///
/// The work happens on a short-lived thread so the caller's thread keeps
/// whatever COM apartment it needs (a window's thread needs its own).
pub fn init_com_security() -> bool {
    std::thread::spawn(init_com_security_here)
        .join()
        .unwrap_or(false)
}

fn init_com_security_here() -> bool {
    // SAFETY: keeps the process's multithreaded apartment alive for the
    // life of the process (the cookie is deliberately never released), so
    // the security set below is not torn down when this thread leaves COM.
    // Then initialises COM for this thread and sets process-wide defaults
    // from constants. No pointers outlive the call.
    unsafe {
        if CoIncrementMTAUsage().is_err() {
            return false;
        }
        if CoInitializeEx(None, COINIT_MULTITHREADED).is_err() {
            return false;
        }
        let _scope = ComScope;
        CoInitializeSecurity(
            None,
            -1,
            None,
            None,
            RPC_C_AUTHN_LEVEL_DEFAULT,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
            None,
        )
        .is_ok()
    }
}

/// Address records in the DNS client cache: (name looked up, address).
fn cache_records() -> windows::core::Result<Vec<(String, IpAddr)>> {
    // SAFETY: initialises COM for this thread; undone by `ComScope` only if
    // it succeeded. A thread already in another apartment mode gets an
    // error here and the query below still works in that mode.
    let _scope = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }
        .is_ok()
        .then_some(ComScope);
    // SAFETY: standard WMI set-up with a constant class ID.
    let locator: IWbemLocator =
        unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }?;
    let empty = BSTR::new();
    // SAFETY: all arguments are valid BSTRs; this connects to the local
    // machine only.
    let services = unsafe {
        locator.ConnectServer(
            &BSTR::from("ROOT\\StandardCimv2"),
            &empty,
            &empty,
            &empty,
            0,
            &empty,
            None,
        )
    }?;
    // WMI providers refuse calls that do not allow impersonation.
    set_blanket(&services.cast()?)?;
    // SAFETY: constant query text; the enumerator is released when dropped.
    let rows = unsafe {
        services.ExecQuery(
            &BSTR::from("WQL"),
            &BSTR::from("SELECT Entry, Data, Type, Section FROM MSFT_DNSClientCache"),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        )
    }?;
    set_blanket(&rows.cast()?)?;
    let mut out = Vec::new();
    let mut seen = 0;
    while seen < MAX_RECORDS {
        let mut batch: [Option<IWbemClassObject>; 1] = [None];
        let mut returned = 0u32;
        // SAFETY: `batch` and `returned` are valid for the call.
        let _ = unsafe { rows.Next(WMI_TIMEOUT_MS, &mut batch, &mut returned) };
        let Some(object) = batch[0].take().filter(|_| returned > 0) else {
            break;
        };
        seen += 1;
        // Type 1 is an A record and 28 an AAAA record; section 1 is the
        // answer section.
        let kind = number_property(&object, w!("Type"));
        let section = number_property(&object, w!("Section"));
        if !matches!(kind, Some(1 | 28)) || section.is_some_and(|s| s != 1) {
            continue;
        }
        let (Some(entry), Some(data)) = (
            text_property(&object, w!("Entry")),
            text_property(&object, w!("Data")),
        ) else {
            continue;
        };
        if let Ok(ip) = data.trim().parse::<IpAddr>()
            && !entry.is_empty()
        {
            out.push((entry, ip));
        }
    }
    Ok(out)
}

/// Map from IP address to the name it was looked up under, built from the
/// DNS client cache only. Sends nothing over the network. When an address
/// has several names, the shortest is kept.
pub fn names_from_cache() -> HashMap<IpAddr, String> {
    let mut map: HashMap<IpAddr, String> = HashMap::new();
    for (name, ip) in cache_records().unwrap_or_default() {
        if name.ends_with(".arpa") || name.parse::<IpAddr>().is_ok() {
            continue;
        }
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        match map.get(&ip) {
            Some(existing) if existing.len() <= name.len() => {}
            _ => {
                map.insert(ip, name);
            }
        }
    }
    map
}

fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut out = String::with_capacity(72);
            for byte in v6.octets().iter().rev() {
                out.push_str(&format!("{:x}.{:x}.", byte & 0xF, byte >> 4));
            }
            out.push_str("ip6.arpa");
            out
        }
    }
}

/// Ask the configured DNS server for the name of `ip` (a PTR query). This
/// sends a packet; call it only when the user has allowed reverse lookups.
pub fn reverse_lookup(ip: IpAddr) -> Option<String> {
    let wide: Vec<u16> = reverse_name(ip).encode_utf16().chain(Some(0)).collect();
    let mut results: *mut DNS_RECORDA = std::ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated and `results` is a valid out-pointer.
    let status = unsafe {
        DnsQuery_W(
            PCWSTR(wide.as_ptr()),
            DNS_TYPE_PTR,
            DNS_QUERY_STANDARD,
            None,
            &mut results,
            None,
        )
    };
    if status != ERROR_SUCCESS || results.is_null() {
        return None;
    }
    let mut found = None;
    let mut record = results.cast::<DNS_RECORDW>();
    while !record.is_null() && found.is_none() {
        // SAFETY: as in `query`, the list is valid until freed below.
        let current = unsafe { &*record };
        if current.wType == DNS_TYPE_PTR.0 {
            // SAFETY: a PTR record's data is the PTR variant, whose name is
            // a NUL-terminated string inside the list.
            found = unsafe { read_wide(current.Data.PTR.pNameHost.0) };
        }
        record = current.pNext;
    }
    // SAFETY: frees the list DnsQuery_W returned, once.
    unsafe { DnsFree(Some(results.cast_const().cast()), DnsFreeRecordList) };
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_reverse_names() {
        assert_eq!(
            reverse_name("8.8.4.4".parse().expect("ip")),
            "4.4.8.8.in-addr.arpa"
        );
        let v6 = reverse_name("2001:db8::1".parse().expect("ip"));
        assert!(v6.starts_with("1.0.0.0."));
        assert!(v6.ends_with(".8.b.d.0.1.0.0.2.ip6.arpa"));
    }

    #[test]
    fn reads_the_cache_without_crashing() {
        // The cache may be empty on a fresh machine, so only check that the
        // call completes and returns sensible entries.
        for (ip, name) in names_from_cache() {
            assert!(!name.is_empty(), "{ip} has an empty name");
        }
    }

    #[test]
    #[ignore = "prints this machine's DNS cache; run by hand with --ignored --nocapture"]
    fn show_cache() {
        println!("security set: {}", init_com_security());
        let records = cache_records().expect("WMI query");
        println!("{} address records in the cache", records.len());
        let map = names_from_cache();
        println!("{} addresses resolved", map.len());
        for (ip, name) in map.iter().take(10) {
            println!("  {ip} = {name}");
        }
    }
}
