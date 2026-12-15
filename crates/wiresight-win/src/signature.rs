//! Authenticode verification, for both embedded and catalog signatures.
//!
//! Verification never touches the network: revocation checking is disabled
//! and URL retrieval is restricted to the local cache. That keeps the tool
//! local-only and stops a signature check from becoming a beacon.

use std::ffi::c_void;
use std::path::Path;
use std::ptr;

use windows::Win32::Foundation::{
    CERT_E_CHAINING, CERT_E_EXPIRED, CERT_E_REVOKED, CERT_E_UNTRUSTEDROOT, CloseHandle,
    GENERIC_READ, HANDLE, HWND, TRUST_E_BAD_DIGEST, TRUST_E_EXPLICIT_DISTRUST, TRUST_E_NOSIGNATURE,
    TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_SUBJECT_NOT_TRUSTED,
};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_DATA_UNION_CHOICE, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
    WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvCertFromChain,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, OPEN_EXISTING,
};
use windows::core::{GUID, PCWSTR, w};
use wiresight_core::SignatureStatus;

use crate::wide::{from_wide, to_wide};

/// Largest digest the catalog API can return (SHA-512).
const MAX_HASH_LEN: usize = 64;

/// Closes a file handle on drop.
struct FileHandle(HANDLE);

impl Drop for FileHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful `CreateFileW` and is closed
        // exactly once, here.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Releases a catalog administrator context on drop.
struct CatAdmin(isize);

impl Drop for CatAdmin {
    fn drop(&mut self) {
        // SAFETY: the context came from a successful
        // `CryptCATAdminAcquireContext2` and is released exactly once.
        let _ = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    }
}

/// Releases a catalog context on drop. Borrows the admin context it belongs
/// to so it cannot outlive it.
struct CatInfo<'a> {
    admin: &'a CatAdmin,
    info: isize,
}

impl Drop for CatInfo<'_> {
    fn drop(&mut self) {
        // SAFETY: `info` was returned by `CryptCATAdminEnumCatalogFromHash` for
        // this admin context, which is still alive, and is released once.
        let _ = unsafe { CryptCATAdminReleaseCatalogContext(self.admin.0, self.info, 0) };
    }
}

/// A completed `WinVerifyTrust` call whose provider state is still open, so
/// the signer can be read. Closes the state on drop.
struct TrustState {
    data: WINTRUST_DATA,
    action: GUID,
    result: i32,
}

impl TrustState {
    /// Run verification for `subject`, which must stay alive and unmoved for
    /// as long as the returned value exists.
    ///
    /// # Safety
    /// `subject` must point to a fully initialised `WINTRUST_FILE_INFO` when
    /// `choice` is `WTD_CHOICE_FILE`, or `WINTRUST_CATALOG_INFO` when it is
    /// `WTD_CHOICE_CATALOG`, and every pointer inside that structure must
    /// remain valid until the returned `TrustState` is dropped.
    unsafe fn verify(choice: WINTRUST_DATA_UNION_CHOICE, subject: *mut c_void) -> Self {
        let mut state = TrustState {
            data: WINTRUST_DATA {
                cbStruct: size_of::<WINTRUST_DATA>() as u32,
                dwUIChoice: WTD_UI_NONE,
                fdwRevocationChecks: WTD_REVOKE_NONE,
                dwUnionChoice: choice,
                // Every member of the union is a pointer, so storing through
                // `pFile` is correct for the catalog case too.
                Anonymous: WINTRUST_DATA_0 {
                    pFile: subject.cast(),
                },
                dwStateAction: WTD_STATEACTION_VERIFY,
                dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
                ..Default::default()
            },
            action: WINTRUST_ACTION_GENERIC_VERIFY_V2,
            result: 0,
        };
        // SAFETY: `data` is a correctly sized, initialised WINTRUST_DATA whose
        // subject pointer is valid per this function's contract. A null window
        // handle is allowed because no UI is requested.
        state.result = unsafe {
            WinVerifyTrust(
                HWND(ptr::null_mut()),
                &mut state.action,
                (&raw mut state.data).cast(),
            )
        };
        state
    }

    /// Display name of the leaf certificate that signed the subject.
    fn signer(&self) -> Option<String> {
        // SAFETY: `hWVTStateData` was filled in by WinVerifyTrust with
        // WTD_STATEACTION_VERIFY and has not been closed yet (that happens in
        // `drop`). The helper functions return null on failure, which is
        // checked before every dereference, and the returned pointers stay
        // valid until the state is closed.
        unsafe {
            let provider = WTHelperProvDataFromStateData(self.data.hWVTStateData);
            if provider.is_null() {
                return None;
            }
            let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
            if signer.is_null() {
                return None;
            }
            let cert = WTHelperGetProvCertFromChain(signer, 0);
            if cert.is_null() || (*cert).pCert.is_null() {
                return None;
            }
            let mut name = [0u16; 256];
            let written = CertGetNameStringW(
                (*cert).pCert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                None,
                Some(&mut name),
            );
            // The count includes the terminating NUL; 1 means "empty".
            (written > 1).then(|| from_wide(&name))
        }
    }
}

impl Drop for TrustState {
    fn drop(&mut self) {
        self.data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: same structure and action that were passed to the verifying
        // call; closing releases the provider state exactly once. The subject
        // pointer is still valid per the contract of `verify`.
        unsafe {
            WinVerifyTrust(
                HWND(ptr::null_mut()),
                &mut self.action,
                (&raw mut self.data).cast(),
            );
        }
    }
}

fn describe(code: i32) -> String {
    let known = [
        (
            TRUST_E_BAD_DIGEST,
            "the file's contents do not match its signature",
        ),
        (
            TRUST_E_EXPLICIT_DISTRUST,
            "the signing certificate is explicitly distrusted",
        ),
        (TRUST_E_SUBJECT_NOT_TRUSTED, "the signer is not trusted"),
        (
            CERT_E_UNTRUSTEDROOT,
            "the certificate chain ends in an untrusted root",
        ),
        (CERT_E_CHAINING, "the certificate chain could not be built"),
        (
            CERT_E_EXPIRED,
            "the certificate expired and the signature has no timestamp",
        ),
        (CERT_E_REVOKED, "the signing certificate was revoked"),
    ];
    known
        .iter()
        .find(|(hr, _)| hr.0 == code)
        .map(|(_, text)| (*text).to_owned())
        .unwrap_or_else(|| format!("error 0x{:08X}", code as u32))
}

fn means_no_signature(code: i32) -> bool {
    [
        TRUST_E_NOSIGNATURE,
        TRUST_E_SUBJECT_FORM_UNKNOWN,
        TRUST_E_PROVIDER_UNKNOWN,
    ]
    .iter()
    .any(|hr| hr.0 == code)
}

fn signed(state: &TrustState, via_catalog: bool) -> SignatureStatus {
    SignatureStatus::Signed {
        subject: state
            .signer()
            .unwrap_or_else(|| "(signer name unavailable)".to_owned()),
        via_catalog,
    }
}

/// Look the file up in the system's security catalogs using one hash
/// algorithm. Returns `None` if no catalog lists the file.
fn verify_by_catalog(
    file: &FileHandle,
    path: &[u16],
    algorithm: PCWSTR,
) -> Option<SignatureStatus> {
    let mut admin = 0isize;
    // SAFETY: `admin` is a valid out-pointer and `algorithm` is a static
    // NUL-terminated string. The other arguments are optional and omitted.
    unsafe { CryptCATAdminAcquireContext2(&mut admin, None, algorithm, None, None) }.ok()?;
    let admin = CatAdmin(admin);

    let mut hash = [0u8; MAX_HASH_LEN];
    let mut hash_len = MAX_HASH_LEN as u32;
    // SAFETY: `hash` has room for `hash_len` bytes and both handles are live.
    unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            admin.0,
            file.0,
            &mut hash_len,
            Some(hash.as_mut_ptr()),
            None,
        )
    }
    .ok()?;
    let hash_len = (hash_len as usize).min(MAX_HASH_LEN);

    // SAFETY: the admin context is live and the slice is exactly the bytes the
    // previous call wrote.
    let info = unsafe { CryptCATAdminEnumCatalogFromHash(admin.0, &hash[..hash_len], None, None) };
    if info == 0 {
        return None;
    }
    let info = CatInfo {
        admin: &admin,
        info,
    };

    let mut catalog = CATALOG_INFO {
        cbStruct: size_of::<CATALOG_INFO>() as u32,
        ..Default::default()
    };
    // SAFETY: `catalog` is a correctly sized out-structure and the catalog
    // context is live.
    unsafe { CryptCATCatalogInfoFromContext(info.info, &mut catalog, 0) }.ok()?;

    // The member tag is the file's hash as upper-case hex.
    let mut tag: Vec<u16> = hash[..hash_len]
        .iter()
        .flat_map(|b| format!("{b:02X}").encode_utf16().collect::<Vec<_>>())
        .collect();
    tag.push(0);

    let mut subject = WINTRUST_CATALOG_INFO {
        cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
        pcwszCatalogFilePath: PCWSTR(catalog.wszCatalogFile.as_ptr()),
        pcwszMemberTag: PCWSTR(tag.as_ptr()),
        pcwszMemberFilePath: PCWSTR(path.as_ptr()),
        hMemberFile: file.0,
        pbCalculatedFileHash: hash.as_mut_ptr(),
        cbCalculatedFileHash: hash_len as u32,
        hCatAdmin: admin.0,
        ..Default::default()
    };
    // SAFETY: `subject` is fully initialised and it, `catalog`, `tag`, `hash`,
    // `path`, `file` and `admin` all outlive `state`, which is dropped at the
    // end of this function before any of them.
    let state = unsafe { TrustState::verify(WTD_CHOICE_CATALOG, (&raw mut subject).cast()) };
    Some(if state.result == 0 {
        signed(&state, true)
    } else {
        SignatureStatus::Invalid {
            reason: describe(state.result),
        }
    })
}

/// Check the Authenticode signature of the file at `path`.
///
/// Looks for an embedded signature first, then for an entry in the system's
/// security catalogs (how most files that ship with Windows are signed).
pub fn verify_signature(path: &Path) -> SignatureStatus {
    let wide = match to_wide(path.as_os_str()) {
        Ok(w) => w,
        Err(e) => {
            return SignatureStatus::Unavailable {
                reason: e.to_string(),
            };
        }
    };

    // Open the file once and verify through that handle, so the embedded and
    // catalog checks look at the same file even if the path is swapped.
    // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call;
    // all other arguments are plain values.
    let opened = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    };
    let file = match opened {
        Ok(handle) => FileHandle(handle),
        Err(e) => {
            return SignatureStatus::Unavailable {
                reason: e.message(),
            };
        }
    };

    let mut subject = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        hFile: file.0,
        ..Default::default()
    };
    {
        // SAFETY: `subject` is fully initialised; it, `wide` and `file` outlive
        // `state`, which is dropped at the end of this block.
        let state = unsafe { TrustState::verify(WTD_CHOICE_FILE, (&raw mut subject).cast()) };
        if state.result == 0 {
            return signed(&state, false);
        }
        if !means_no_signature(state.result) {
            return SignatureStatus::Invalid {
                reason: describe(state.result),
            };
        }
    }

    // Newer catalogs index files by SHA-256, older ones by SHA-1.
    for algorithm in [w!("SHA256"), w!("SHA1")] {
        if let Some(status) = verify_by_catalog(&file, &wide, algorithm) {
            return status;
        }
    }
    SignatureStatus::Unsigned
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn system32(name: &str) -> PathBuf {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot is set on Windows");
        PathBuf::from(root).join("System32").join(name)
    }

    #[test]
    fn windows_component_is_signed_by_microsoft() {
        // Signed through a catalog on every supported Windows version.
        match verify_signature(&system32("svchost.exe")) {
            SignatureStatus::Signed { subject, .. } => {
                assert!(subject.contains("Microsoft"), "unexpected signer {subject}");
            }
            other => panic!("expected a valid signature, got {other:?}"),
        }
    }

    #[test]
    fn plain_file_is_unsigned() {
        let path =
            std::env::temp_dir().join(format!("wiresight-unsigned-{}.exe", std::process::id()));
        std::fs::write(&path, b"MZ this is not a real program").expect("write temp file");
        let status = verify_signature(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(status, SignatureStatus::Unsigned);
    }

    #[test]
    fn tampered_copy_of_a_signed_file_is_rejected() {
        // The test binary itself is unsigned, so borrow an embedded-signed file
        // if this machine has one; skip quietly otherwise.
        let candidates = [
            system32("WindowsPowerShell\\v1.0\\powershell.exe"),
            system32("curl.exe"),
        ];
        let Some((source, original)) = candidates.iter().find_map(|p| match verify_signature(p) {
            s @ SignatureStatus::Signed {
                via_catalog: false, ..
            } => Some((p.clone(), s)),
            _ => None,
        }) else {
            eprintln!("no embedded-signed sample found; skipping");
            return;
        };
        assert!(matches!(original, SignatureStatus::Signed { .. }));

        let mut bytes = std::fs::read(&source).expect("read sample");
        // Flip a byte in the middle of the code, well away from the headers
        // and from the signature at the end.
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xFF;
        let path =
            std::env::temp_dir().join(format!("wiresight-tampered-{}.exe", std::process::id()));
        std::fs::write(&path, &bytes).expect("write temp file");
        let status = verify_signature(&path);
        let _ = std::fs::remove_file(&path);
        assert!(
            matches!(status, SignatureStatus::Invalid { .. }),
            "tampered file reported as {status:?}"
        );
    }

    #[test]
    fn missing_file_is_unavailable() {
        let status = verify_signature(Path::new(r"C:\definitely\not\here.exe"));
        assert!(
            matches!(status, SignatureStatus::Unavailable { .. }),
            "{status:?}"
        );
    }
}
