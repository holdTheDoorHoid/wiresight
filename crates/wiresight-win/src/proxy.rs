//! The machine-wide WinHTTP proxy (what `netsh winhttp show proxy` prints),
//! used by Windows services. Read from local settings only: the call does
//! not contact a proxy or run auto-detection.

use windows::Win32::Foundation::{GlobalFree, HGLOBAL};
use windows::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_ACCESS_TYPE_NAMED_PROXY,
    WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_PROXY_INFO, WinHttpGetDefaultProxyConfiguration,
};
use windows::core::PWSTR;

use crate::Error;

/// The WinHTTP default proxy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WinHttpProxy {
    /// A proxy server is set (named proxy).
    pub named: bool,
    /// Windows picks the proxy automatically (newer Windows only).
    pub automatic: bool,
    /// Proxy server list, such as `10.0.0.1:8080`; empty for direct.
    pub proxy: String,
    /// Addresses that bypass the proxy.
    pub bypass: String,
}

/// Copy a string WinHTTP allocated with `GlobalAlloc` and free it.
fn take(text: PWSTR) -> String {
    if text.is_null() {
        return String::new();
    }
    // SAFETY: WinHTTP returned a NUL-terminated string it allocated; it is
    // read once here, before being freed below.
    let out = unsafe { text.to_string() }.unwrap_or_default();
    // SAFETY: the documentation says the caller frees these strings with
    // GlobalFree; the pointer is not used again.
    let _ = unsafe { GlobalFree(Some(HGLOBAL(text.0.cast()))) };
    out
}

/// Read the WinHTTP default proxy configuration.
pub fn winhttp_proxy() -> Result<WinHttpProxy, Error> {
    let mut info = WINHTTP_PROXY_INFO::default();
    // SAFETY: `info` is a valid out-structure; on success the two strings
    // it receives are owned by the caller and freed by `take`.
    unsafe { WinHttpGetDefaultProxyConfiguration(&mut info) }
        .map_err(|e| Error::Os(e.message()))?;
    let proxy = take(info.lpszProxy);
    let bypass = take(info.lpszProxyBypass);
    let kind = info.dwAccessType;
    Ok(WinHttpProxy {
        named: kind == WINHTTP_ACCESS_TYPE_NAMED_PROXY,
        automatic: kind == WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        proxy: if kind == WINHTTP_ACCESS_TYPE_NO_PROXY {
            String::new()
        } else {
            proxy
        },
        bypass,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_winhttp_proxy() {
        let proxy = winhttp_proxy().expect("winhttp proxy");
        // Most machines go direct; either way the result is consistent.
        assert!(proxy.named || proxy.proxy.is_empty() || proxy.automatic);
    }
}
