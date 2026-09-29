//! Elevated-only raw HID fallback on Windows.
//!
//! Since Windows 10 1903 only elevated processes may open FIDO HID devices directly; everyone
//! else must go through the WebAuthn API ([`super::windows_webauthn`]), which is always
//! preferred for signing. Raw HID is used when the WebAuthn API is unavailable, and for
//! resident key enumeration (CTAP2 credential management), which the WebAuthn API does not
//! expose for external security keys. In both cases the process must be elevated; otherwise
//! [`ElevatedHidAuthenticator::new`] fails with [`FidoError::ElevationRequired`] instead of
//! producing access-denied errors per device.

use transitus_core::logging::Secret;

use super::linux_hid::HidAuthenticator;
use super::{AssertionRequest, AssertionResponse, FidoAuthenticator, FidoError, ResidentKey};
use crate::BoxFuture;

/// [`HidAuthenticator`] gated on process elevation.
#[derive(Clone, Debug)]
pub struct ElevatedHidAuthenticator {
    inner: HidAuthenticator,
}

impl ElevatedHidAuthenticator {
    pub fn new() -> Result<Self, FidoError> {
        if !process_is_elevated() {
            return Err(FidoError::ElevationRequired);
        }
        Ok(Self {
            inner: HidAuthenticator::new(),
        })
    }
}

impl FidoAuthenticator for ElevatedHidAuthenticator {
    fn label(&self) -> String {
        self.inner.label()
    }

    fn get_assertion<'a>(
        &'a self,
        request: &'a AssertionRequest<'a>,
    ) -> BoxFuture<'a, Result<AssertionResponse, FidoError>> {
        self.inner.get_assertion(request)
    }

    fn resident_keys<'a>(
        &'a self,
        pin: Option<&'a Secret<String>>,
    ) -> BoxFuture<'a, Result<Vec<ResidentKey>, FidoError>> {
        self.inner.resident_keys(pin)
    }
}

/// Whether this process runs with an elevated (administrator) token. Errors count as "not
/// elevated".
pub fn process_is_elevated() -> bool {
    elevation::token_is_elevated().unwrap_or(false)
}

/// The only `unsafe` in this file: one token query.
#[allow(unsafe_code)]
mod elevation {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// Closes the token handle on every path.
    struct Token(HANDLE);

    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a handle returned by a successful `OpenProcessToken` and is
            // closed exactly once, here.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    pub(super) fn token_is_elevated() -> Option<bool> {
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle that is always valid and needs
        // no closing; `handle` is a live, writable `HANDLE` for the out-parameter.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) };
        if opened == 0 {
            return None;
        }
        let token = Token(handle);
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned = 0u32;
        let size = u32::try_from(size_of::<TOKEN_ELEVATION>()).ok()?;
        // SAFETY: the token was opened with TOKEN_QUERY; the buffer points at a live
        // `TOKEN_ELEVATION` whose exact size is passed, and `returned` is a writable u32.
        let ok = unsafe {
            GetTokenInformation(
                token.0,
                TokenElevation,
                (&raw mut elevation).cast(),
                size,
                &mut returned,
            )
        };
        (ok != 0).then_some(elevation.TokenIsElevated != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elevation_query_succeeds() {
        // The value depends on how the tests run; the query itself must not fail.
        assert!(elevation::token_is_elevated().is_some());
    }
}
