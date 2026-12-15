//! Secret storage in the Windows Credential Manager.
//!
//! Secrets are encrypted by Windows with a key tied to the signed-in user, so
//! an API key never sits in a plain configuration file.

use std::ffi::OsStr;
use std::ptr;

use windows::Win32::Foundation::ERROR_NOT_FOUND;
use windows::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};
use windows::core::{PCWSTR, PWSTR};

use crate::Error;
use crate::wide::to_wide;

/// Credential Manager's limit for a generic credential blob
/// (`CRED_MAX_CREDENTIAL_BLOB_SIZE`, 5 × 512 bytes).
const MAX_SECRET_BYTES: usize = 2560;

fn os_error(e: windows::core::Error) -> Error {
    Error::Os(e.message())
}

fn is_not_found(e: &windows::core::Error) -> bool {
    e.code() == ERROR_NOT_FOUND.to_hresult()
}

/// Frees a credential returned by `CredReadW` on drop.
struct OwnedCredential(*mut CREDENTIALW);

impl Drop for OwnedCredential {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a successful `CredReadW`, which
        // documents `CredFree` as the way to release it; freed exactly once.
        unsafe { CredFree(self.0.cast()) };
    }
}

/// Read the secret stored under `target`, or `None` if there is none.
pub fn read_secret(target: &str) -> Result<Option<String>, Error> {
    let target = to_wide(OsStr::new(target))?;
    let mut raw: *mut CREDENTIALW = ptr::null_mut();
    // SAFETY: `target` is NUL-terminated and outlives the call; `raw` is a
    // valid out-pointer.
    match unsafe { CredReadW(PCWSTR(target.as_ptr()), CRED_TYPE_GENERIC, None, &mut raw) } {
        Ok(()) => {}
        Err(e) if is_not_found(&e) => return Ok(None),
        Err(e) => return Err(os_error(e)),
    }
    if raw.is_null() {
        return Ok(None);
    }
    let credential = OwnedCredential(raw);
    // SAFETY: `CredReadW` succeeded, so `raw` points to a valid CREDENTIALW
    // whose blob pointer and size describe a readable buffer that lives until
    // `credential` is dropped at the end of this function. The bytes are
    // copied out before then.
    let bytes = unsafe {
        let c = &*credential.0;
        if c.CredentialBlob.is_null() || c.CredentialBlobSize == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize).to_vec()
        }
    };
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| Error::BadSecret)
}

/// Store `secret` under `target` for the current user on this machine,
/// replacing any previous value.
pub fn write_secret(target: &str, secret: &str) -> Result<(), Error> {
    if secret.len() > MAX_SECRET_BYTES {
        return Err(Error::SecretTooLong);
    }
    let mut target = to_wide(OsStr::new(target))?;
    let mut user = to_wide(OsStr::new("api-key"))?;
    let mut blob = secret.as_bytes().to_vec();
    let credential = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: PWSTR(target.as_mut_ptr()),
        CredentialBlobSize: blob.len() as u32,
        CredentialBlob: blob.as_mut_ptr(),
        // Stays on this machine; does not roam with a domain profile.
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        UserName: PWSTR(user.as_mut_ptr()),
        ..Default::default()
    };
    // SAFETY: every pointer in `credential` refers to a buffer (`target`,
    // `user`, `blob`) that is alive for the duration of the call, and the blob
    // size matches the buffer length. Windows copies the data.
    let result = unsafe { CredWriteW(&credential, 0) };
    blob.fill(0);
    result.map_err(os_error)
}

/// Remove the secret stored under `target`. Succeeds if there was none.
pub fn delete_secret(target: &str) -> Result<(), Error> {
    let target = to_wide(OsStr::new(target))?;
    // SAFETY: `target` is NUL-terminated and outlives the call.
    match unsafe { CredDeleteW(PCWSTR(target.as_ptr()), CRED_TYPE_GENERIC, None) } {
        Ok(()) => Ok(()),
        Err(e) if is_not_found(&e) => Ok(()),
        Err(e) => Err(os_error(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_a_secret() {
        let target = format!("Wiresight/test/{}", std::process::id());
        delete_secret(&target).expect("clean start");
        assert_eq!(read_secret(&target).expect("read"), None);

        write_secret(&target, "s3cr3t-välue").expect("write");
        assert_eq!(
            read_secret(&target).expect("read").as_deref(),
            Some("s3cr3t-välue")
        );

        write_secret(&target, "replaced").expect("overwrite");
        assert_eq!(
            read_secret(&target).expect("read").as_deref(),
            Some("replaced")
        );

        delete_secret(&target).expect("delete");
        assert_eq!(read_secret(&target).expect("read"), None);
        delete_secret(&target).expect("deleting again is fine");
    }

    #[test]
    fn rejects_bad_input() {
        assert!(matches!(write_secret("a\0b", "x"), Err(Error::EmbeddedNul)));
        let long = "x".repeat(MAX_SECRET_BYTES + 1);
        assert!(matches!(
            write_secret("Wiresight/test/long", &long),
            Err(Error::SecretTooLong)
        ));
    }
}
