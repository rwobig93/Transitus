//! Own bindings to the Win32 WebAuthn API (`webauthn.dll`) - the default Windows backend.
//!
//! Since Windows 10 1903, non-elevated processes cannot open FIDO HID devices; the WebAuthn API
//! brokers access instead and shows the system security-key dialog, which handles PIN entry
//! and the touch request itself (the API does not accept a PIN from the caller), so
//! [`FidoAuthenticator::platform_prompts`] is `true` here. No vetted Rust wrapper exists, so
//! this module calls the `windows-sys` raw bindings directly; every `unsafe` block lives in
//! the private `ffi` submodule below, with its own `SAFETY` justification.
//!
//! Mapping onto `PROTOCOL.u2f` (the same as libfido2's `winhello` backend that Win32-OpenSSH
//! uses): `rpId` is the key's application (`ssh:`), the data to sign is passed as the client
//! data with SHA-256 as its hash algorithm, so the authenticator sees
//! `clientDataHash = sha256(data)` exactly as with CTAP2 over HID; the allow list holds the
//! key handle. Only API version 1 entry points are imported (`webauthn.dll` ships with every
//! supported Windows release, 10 22H2+), so linking never fails at process start.
//!
//! Resident key enumeration is not available through this API for external security keys;
//! [`super::platform_management_authenticator`] uses the elevated HID fallback instead.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use transitus_core::logging::Secret;

use super::{AssertionRequest, AssertionResponse, FidoAuthenticator, FidoError, ResidentKey};
use crate::BoxFuture;

/// How long the system dialog waits for the user.
pub const ASSERTION_TIMEOUT_MS: u32 = 60_000;

/// The Windows WebAuthn API backend.
#[derive(Clone, Debug)]
pub struct WebAuthnAuthenticator {
    api_version: u32,
}

impl WebAuthnAuthenticator {
    /// `None` when `webauthn.dll` reports no usable API version.
    pub fn new() -> Option<Self> {
        let api_version = ffi::api_version();
        (api_version >= 1).then_some(Self { api_version })
    }

    /// `WebAuthNGetApiVersionNumber()` of this system.
    pub fn api_version(&self) -> u32 {
        self.api_version
    }
}

/// Cancels the pending WebAuthn operation (closing the system dialog) if the signing future is
/// dropped before the blocking call returns - for example when the session is closed.
struct CancelOnDrop {
    id: Option<ffi::CancellationId>,
    done: Arc<AtomicBool>,
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(id) = &self.id
            && !self.done.load(Ordering::SeqCst)
        {
            ffi::cancel(id);
        }
    }
}

impl FidoAuthenticator for WebAuthnAuthenticator {
    fn label(&self) -> String {
        "security key (Windows)".into()
    }

    fn platform_prompts(&self) -> bool {
        true
    }

    fn get_assertion<'a>(
        &'a self,
        request: &'a AssertionRequest<'a>,
    ) -> BoxFuture<'a, Result<AssertionResponse, FidoError>> {
        let owned = ffi::OwnedRequest::new(request, ASSERTION_TIMEOUT_MS);
        Box::pin(async move {
            let owned = owned?;
            let id = ffi::CancellationId::new();
            let guard = CancelOnDrop {
                id,
                done: Arc::new(AtomicBool::new(false)),
            };
            let done = guard.done.clone();
            let result = tokio::task::spawn_blocking(move || {
                let result = ffi::get_assertion(owned, id);
                done.store(true, Ordering::SeqCst);
                result
            })
            .await;
            guard.done.store(true, Ordering::SeqCst);
            result.map_err(|_| FidoError::Backend("the WebAuthn worker failed".into()))?
        })
    }

    fn resident_keys<'a>(
        &'a self,
        _pin: Option<&'a Secret<String>>,
    ) -> BoxFuture<'a, Result<Vec<ResidentKey>, FidoError>> {
        Box::pin(async {
            Err(FidoError::NotSupported(
                "the Windows WebAuthn API cannot list credentials on security keys; resident key enumeration needs an elevated process".into(),
            ))
        })
    }
}

/// All `unsafe` code of the WebAuthn backend.
#[allow(unsafe_code)]
mod ffi {
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{
        ERROR_TIMEOUT, NTE_INVALID_PARAMETER, NTE_NOT_FOUND, NTE_NOT_SUPPORTED, NTE_USER_CANCELLED,
    };
    use windows_sys::Win32::Networking::WindowsWebServices::{
        WEBAUTHN_ASSERTION, WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
        WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
        WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4, WEBAUTHN_CLIENT_DATA,
        WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, WEBAUTHN_CREDENTIAL,
        WEBAUTHN_CREDENTIAL_CURRENT_VERSION, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        WEBAUTHN_CREDENTIALS, WEBAUTHN_HASH_ALGORITHM_SHA_256,
        WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED,
        WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED, WebAuthNAuthenticatorGetAssertion,
        WebAuthNCancelCurrentOperation, WebAuthNFreeAssertion, WebAuthNGetApiVersionNumber,
        WebAuthNGetCancellationId,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetTopWindow};
    use windows_sys::core::{GUID, HRESULT};

    use super::super::{AssertionRequest, AssertionResponse, FidoError};

    pub(super) fn api_version() -> u32 {
        // SAFETY: takes no arguments and has no preconditions.
        unsafe { WebAuthNGetApiVersionNumber() }
    }

    /// A WebAuthn cancellation id (a GUID; `Copy` and `Send`).
    #[derive(Clone, Copy)]
    pub(super) struct CancellationId(GUID);

    impl CancellationId {
        pub(super) fn new() -> Option<Self> {
            let mut id = GUID::default();
            // SAFETY: `id` is a live, writable GUID for the out-parameter.
            let hr = unsafe { WebAuthNGetCancellationId(&mut id) };
            (hr >= 0).then_some(Self(id))
        }
    }

    pub(super) fn cancel(id: &CancellationId) {
        // SAFETY: points at a live GUID obtained from `WebAuthNGetCancellationId`; cancelling
        // an operation that already finished is a documented no-op error we ignore.
        unsafe {
            WebAuthNCancelCurrentOperation(&id.0);
        }
    }

    /// Owned, FFI-ready request data: the buffers must outlive the blocking call.
    pub(super) struct OwnedRequest {
        rp_id: Vec<u16>,
        client_data: Vec<u8>,
        key_handle: Vec<u8>,
        user_verification: bool,
        timeout_ms: u32,
    }

    impl OwnedRequest {
        pub(super) fn new(
            request: &AssertionRequest<'_>,
            timeout_ms: u32,
        ) -> Result<Self, FidoError> {
            if request.application.contains('\0') {
                return Err(FidoError::InvalidResponse(
                    "application contains NUL".into(),
                ));
            }
            Ok(Self {
                rp_id: request
                    .application
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect(),
                client_data: request.message.to_vec(),
                key_handle: request.key_handle.to_vec(),
                user_verification: request.user_verification,
                timeout_ms,
            })
        }
    }

    /// Frees the API-allocated assertion on every path.
    struct Assertion(*mut WEBAUTHN_ASSERTION);

    impl Drop for Assertion {
        fn drop(&mut self) {
            // SAFETY: `self.0` is the non-null pointer `WebAuthNAuthenticatorGetAssertion`
            // returned; it is freed exactly once, here, with the matching free function.
            unsafe { WebAuthNFreeAssertion(self.0) }
        }
    }

    /// Copies an API-owned buffer.
    ///
    /// # Safety
    /// `ptr` must be null or valid for reads of `len` bytes for the duration of the call.
    unsafe fn copy_bytes(ptr: *const u8, len: u32) -> Vec<u8> {
        let Ok(len) = usize::try_from(len) else {
            return Vec::new();
        };
        if ptr.is_null() || len == 0 {
            return Vec::new();
        }
        // SAFETY: guaranteed by the caller (see the function's safety contract).
        unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec()
    }

    fn map_hresult(hr: HRESULT) -> FidoError {
        const TIMEOUT: HRESULT = (0x8007_0000_u32 | ERROR_TIMEOUT) as HRESULT;
        match hr {
            NTE_USER_CANCELLED => FidoError::Cancelled,
            NTE_NOT_FOUND => FidoError::NoCredential,
            TIMEOUT => FidoError::Timeout,
            NTE_NOT_SUPPORTED => FidoError::NotSupported("rejected by the WebAuthn API".into()),
            NTE_INVALID_PARAMETER => FidoError::Backend("WebAuthn rejected a parameter".into()),
            other => FidoError::Backend(format!("WebAuthn error 0x{:08X}", other as u32)),
        }
    }

    pub(super) fn get_assertion(
        mut request: OwnedRequest,
        cancellation: Option<CancellationId>,
    ) -> Result<AssertionResponse, FidoError> {
        let too_large = |_| FidoError::InvalidResponse("request too large".into());
        let client_data_len = u32::try_from(request.client_data.len()).map_err(too_large)?;
        let key_handle_len = u32::try_from(request.key_handle.len()).map_err(too_large)?;
        let mut credential = WEBAUTHN_CREDENTIAL {
            dwVersion: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
            cbId: key_handle_len,
            pbId: request.key_handle.as_mut_ptr(),
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        };
        let client_data = WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: client_data_len,
            pbClientDataJSON: request.client_data.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };
        let mut cancellation = cancellation.map(|id| id.0);
        let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
            // Version 4 (pCancellationId, allow list) is part of API version 1.
            dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4,
            dwTimeoutMilliseconds: request.timeout_ms,
            CredentialList: WEBAUTHN_CREDENTIALS {
                cCredentials: 1,
                pCredentials: &mut credential,
            },
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            dwUserVerificationRequirement: if request.user_verification {
                WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
            } else {
                WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED
            },
            pCancellationId: cancellation
                .as_mut()
                .map_or(null_mut(), |id| id as *mut GUID),
            ..Default::default()
        };
        // SAFETY: neither function has preconditions; a null result is handled below. The
        // window only parents the system dialog, as libfido2's winhello backend does.
        let hwnd = unsafe {
            let foreground = GetForegroundWindow();
            if foreground.is_null() {
                GetTopWindow(null_mut())
            } else {
                foreground
            }
        };
        if hwnd.is_null() {
            return Err(FidoError::Backend(
                "no window to parent the Windows security key dialog".into(),
            ));
        }
        let mut raw: *mut WEBAUTHN_ASSERTION = null_mut();
        // SAFETY: every pointer refers to a live local or to `request`'s buffers, all of which
        // outlive this synchronous call: `rp_id` is NUL-terminated UTF-16, `client_data` and
        // `credential` carry their exact lengths, `options.CredentialList` points at the one
        // `credential`, `pCancellationId` is null or a live GUID, and `raw` is a writable
        // out-pointer. The call does not retain any of them after returning.
        let hr = unsafe {
            WebAuthNAuthenticatorGetAssertion(
                hwnd,
                request.rp_id.as_ptr(),
                &client_data,
                &options,
                &mut raw,
            )
        };
        if hr < 0 {
            return Err(map_hresult(hr));
        }
        if raw.is_null() {
            return Err(FidoError::InvalidResponse(
                "WebAuthn returned no assertion".into(),
            ));
        }
        let assertion = Assertion(raw);
        // SAFETY: the call succeeded and returned a non-null assertion that stays valid until
        // `WebAuthNFreeAssertion` (when `assertion` drops, after these copies). Only version-1
        // fields are read, which every API version populates, and each buffer is read with
        // the length the API reports for it.
        let (authenticator_data, signature) = unsafe {
            let value = &*assertion.0;
            (
                copy_bytes(value.pbAuthenticatorData, value.cbAuthenticatorData),
                copy_bytes(value.pbSignature, value.cbSignature),
            )
        };
        drop(assertion);
        Ok(AssertionResponse {
            authenticator_data,
            signature,
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn hresults_map_to_fido_errors() {
            assert_eq!(map_hresult(NTE_USER_CANCELLED), FidoError::Cancelled);
            assert_eq!(map_hresult(NTE_NOT_FOUND), FidoError::NoCredential);
            assert_eq!(map_hresult(0x8007_05B4_u32 as HRESULT), FidoError::Timeout);
            assert!(matches!(
                map_hresult(0x8000_4005_u32 as HRESULT),
                FidoError::Backend(_)
            ));
        }

        #[test]
        fn rp_ids_are_nul_terminated_utf16() {
            let request = AssertionRequest {
                application: "ssh:",
                message: b"m",
                key_handle: &[1],
                algorithm: crate::fido::SkAlgorithm::Ed25519,
                user_verification: false,
                pin: None,
            };
            let owned = OwnedRequest::new(&request, 1).unwrap();
            assert_eq!(owned.rp_id, [115, 115, 104, 58, 0]);
            let bad = AssertionRequest {
                application: "ssh:\0x",
                ..request
            };
            assert!(OwnedRequest::new(&bad, 1).is_err());
        }

        #[test]
        fn webauthn_api_is_present() {
            // Every supported Windows release (10 22H2+) ships webauthn.dll.
            assert!(api_version() >= 1);
        }
    }
}
