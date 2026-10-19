//! The Win32 side of the CNG smart card backend: the current user's certificate store and
//! NCrypt key handles behind [`CngProvider`]/[`CngKey`].
//!
//! This module holds the `unsafe` code of the CNG backend. Every unsafe block is one FFI call or one
//! read of memory Windows just filled, with a `// SAFETY:` note. Raw handles never leave this
//! file: certificate contexts and NCrypt handles are owned by RAII wrappers that free them.
//!
//! Only smart card keys held by a CNG key storage provider are listed. Keys are opened with
//! `CRYPT_ACQUIRE_SILENT_FLAG`, so Windows never shows its own PIN dialog; a missing PIN
//! surfaces as [`CngError::PinRequired`] and the backend prompts through the session.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::{
    NTE_INCORRECT_PASSWORD, NTE_SILENT_CONTEXT, SCARD_W_CANCELLED_BY_USER,
    SCARD_W_CARD_NOT_AUTHENTICATED, SCARD_W_CHV_BLOCKED, SCARD_W_WRONG_CHV,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_PKCS1_PADDING_INFO, BCRYPT_SHA256_ALGORITHM, BCRYPT_SHA384_ALGORITHM,
    BCRYPT_SHA512_ALGORITHM, CERT_CONTEXT, CERT_KEY_PROV_INFO_PROP_ID,
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG, CRYPT_ACQUIRE_SILENT_FLAG,
    CRYPT_KEY_PROV_INFO, CertCloseStore, CertDuplicateCertificateContext,
    CertEnumCertificatesInStore, CertFreeCertificateContext, CertGetCertificateContextProperty,
    CertGetNameStringW, CertOpenSystemStoreW, CryptAcquireCertificatePrivateKey, HCERTSTORE,
    MS_SMART_CARD_KEY_STORAGE_PROVIDER, NCRYPT_KEY_HANDLE, NCRYPT_PAD_PKCS1_FLAG,
    NCRYPT_PIN_CACHE_CLEAR_FOR_CALLING_PROCESS_OPTION, NCRYPT_PIN_CACHE_CLEAR_PROPERTY,
    NCRYPT_PIN_PROPERTY, NCryptFreeObject, NCryptOpenStorageProvider, NCryptSetProperty,
    NCryptSignHash,
};
use windows_sys::core::PCWSTR;
use zeroize::Zeroizing;

use super::{CngCertificate, CngError, CngKey, CngProvider};
use crate::smartcard::SignScheme;

/// The certificate store the provider reads by default: the user's personal store, where
/// Windows propagates smart card certificates.
const PERSONAL_STORE: &str = "MY";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Reads a NUL-terminated UTF-16 string.
///
/// # Safety
/// `text` must be null or point to a NUL-terminated UTF-16 string valid for the call.
unsafe fn wide_to_string(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: the caller guarantees NUL termination, so every read up to and including the
    // terminator is inside the allocation.
    while unsafe { *text.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` elements before the terminator were just read.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) })
}

/// Maps an NCrypt `HRESULT` to a [`CngError`]; `operation` names the failing call.
fn map_hresult(hresult: i32, operation: &str) -> CngError {
    if hresult == NTE_SILENT_CONTEXT || hresult == SCARD_W_CARD_NOT_AUTHENTICATED {
        CngError::PinRequired
    } else if hresult == SCARD_W_WRONG_CHV || hresult == NTE_INCORRECT_PASSWORD {
        CngError::PinIncorrect
    } else if hresult == SCARD_W_CHV_BLOCKED {
        CngError::PinLocked
    } else if hresult == SCARD_W_CANCELLED_BY_USER {
        CngError::Failed("the operation was cancelled".into())
    } else {
        CngError::Failed(format!(
            "{operation} failed (HRESULT {:#010X})",
            hresult as u32
        ))
    }
}

fn check(hresult: i32, operation: &str) -> Result<(), CngError> {
    if hresult >= 0 {
        Ok(())
    } else {
        Err(map_hresult(hresult, operation))
    }
}

/// A referenced `CERT_CONTEXT`, released on drop.
struct CertContext(*const CERT_CONTEXT);

impl CertContext {
    fn der(&self) -> &[u8] {
        // SAFETY: a live context points to a valid `CERT_CONTEXT` whose encoded bytes stay
        // valid until the context is released, which `&self` prevents.
        unsafe {
            let context = &*self.0;
            std::slice::from_raw_parts(context.pbCertEncoded, context.cbCertEncoded as usize)
        }
    }

    /// The subject's simple display name (empty when the certificate has none).
    fn label(&self) -> String {
        // SAFETY: `self.0` is a live context; the first call (null buffer) only reports the
        // required length in characters, the second fills a buffer of exactly that size.
        unsafe {
            let len = CertGetNameStringW(
                self.0,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                ptr::null(),
                ptr::null_mut(),
                0,
            );
            if len <= 1 {
                return String::new();
            }
            let mut buffer = vec![0u16; len as usize];
            CertGetNameStringW(
                self.0,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                ptr::null(),
                buffer.as_mut_ptr(),
                len,
            );
            wide_to_string(buffer.as_ptr())
        }
    }

    /// The name of the CNG key storage provider holding the private key, or `None` when the
    /// certificate has no linked key or the key sits in a legacy CAPI provider (those cannot
    /// be used through NCrypt).
    fn cng_provider(&self) -> Option<String> {
        let mut size = 0u32;
        // SAFETY: `self.0` is a live context; a null buffer only reports the needed size.
        let sized = unsafe {
            CertGetCertificateContextProperty(
                self.0,
                CERT_KEY_PROV_INFO_PROP_ID,
                ptr::null_mut(),
                &mut size,
            )
        };
        if sized == 0 || (size as usize) < std::mem::size_of::<CRYPT_KEY_PROV_INFO>() {
            return None;
        }
        // 8-byte aligned storage: `CRYPT_KEY_PROV_INFO` holds pointers.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: the buffer is at least `size` bytes.
        let filled = unsafe {
            CertGetCertificateContextProperty(
                self.0,
                CERT_KEY_PROV_INFO_PROP_ID,
                buffer.as_mut_ptr().cast::<c_void>(),
                &mut size,
            )
        };
        if filled == 0 {
            return None;
        }
        // SAFETY: on success the buffer holds a `CRYPT_KEY_PROV_INFO` whose strings point
        // into the same buffer (NUL-terminated), and the buffer is suitably aligned.
        let (provider_type, provider) = unsafe {
            let info = &*buffer.as_ptr().cast::<CRYPT_KEY_PROV_INFO>();
            (info.dwProvType, wide_to_string(info.pwszProvName))
        };
        // Provider type 0 marks a CNG key storage provider; anything else is a CAPI CSP.
        (provider_type == 0).then_some(provider)
    }
}

impl Drop for CertContext {
    fn drop(&mut self) {
        // SAFETY: the context is owned by this wrapper and released exactly once.
        unsafe { CertFreeCertificateContext(self.0) };
    }
}

/// An open system certificate store, closed on drop.
struct Store(HCERTSTORE);

impl Store {
    fn open(name: &str) -> Result<Self, CngError> {
        let name = wide(name);
        // SAFETY: `name` is NUL-terminated and outlives the call; a zero provider is allowed.
        let handle = unsafe { CertOpenSystemStoreW(0, name.as_ptr()) };
        if handle.is_null() {
            return Err(CngError::Failed(format!(
                "cannot open the certificate store: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self(handle))
    }

    /// Every certificate in the store, each independently referenced.
    fn certificates(&self) -> Vec<CertContext> {
        let mut found = Vec::new();
        let mut previous: *const CERT_CONTEXT = ptr::null();
        loop {
            // SAFETY: `self.0` is an open store; `previous` is null or the context returned
            // by the previous iteration, which this call releases.
            let current = unsafe { CertEnumCertificatesInStore(self.0, previous) };
            if current.is_null() {
                break;
            }
            // SAFETY: `current` is a live context; duplicating adds a reference we own.
            let owned = unsafe { CertDuplicateCertificateContext(current) };
            if !owned.is_null() {
                found.push(CertContext(owned));
            }
            previous = current;
        }
        found
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: the store is owned by this wrapper and closed exactly once; contexts
        // duplicated from it stay valid until released.
        unsafe { CertCloseStore(self.0, 0) };
    }
}

/// [`CngProvider`] over the Windows certificate store and the NCrypt smart card providers.
pub struct NativeCngProvider {
    store: &'static str,
}

impl Default for NativeCngProvider {
    fn default() -> Self {
        Self {
            store: PERSONAL_STORE,
        }
    }
}

/// Whether a key storage provider name is a smart card provider.
fn is_smart_card_provider(name: &str) -> bool {
    name.to_ascii_lowercase().contains("smart card")
}

impl CngProvider for NativeCngProvider {
    fn certificates(&self) -> Result<Vec<CngCertificate>, CngError> {
        let store = Store::open(self.store)?;
        Ok(store
            .certificates()
            .iter()
            .filter_map(|context| {
                let provider = context
                    .cng_provider()
                    .filter(|name| is_smart_card_provider(name))?;
                let label = context.label();
                Some(CngCertificate {
                    der: context.der().to_vec(),
                    label: if label.is_empty() {
                        "certificate".into()
                    } else {
                        label
                    },
                    provider,
                })
            })
            .collect())
    }

    fn open_key(&self, certificate: &CngCertificate) -> Result<Box<dyn CngKey>, CngError> {
        let store = Store::open(self.store)?;
        let context = store
            .certificates()
            .into_iter()
            .find(|context| context.der() == certificate.der)
            .ok_or_else(|| CngError::Failed("the certificate is no longer in the store".into()))?;
        let mut handle: usize = 0;
        let mut key_spec = 0u32;
        let mut caller_frees = 0i32;
        // SAFETY: `context` is live; the out-pointers reference locals that outlive the call.
        // NCrypt-only and silent: no legacy CSP handle, no Windows PIN dialog.
        let acquired = unsafe {
            CryptAcquireCertificatePrivateKey(
                context.0,
                CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG,
                ptr::null(),
                &mut handle,
                &mut key_spec,
                &mut caller_frees,
            )
        };
        if acquired == 0 {
            return Err(CngError::Failed(format!(
                "cannot open the private key: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Box::new(NativeKey {
            handle,
            caller_frees: caller_frees != 0,
            _context: context,
        }))
    }

    fn end_session(&self) {
        let mut provider: usize = 0;
        // SAFETY: `provider` is a local out-parameter; the provider name is a static
        // NUL-terminated wide string.
        let opened = unsafe {
            NCryptOpenStorageProvider(&mut provider, MS_SMART_CARD_KEY_STORAGE_PROVIDER, 0)
        };
        if opened < 0 {
            return;
        }
        let option = NCRYPT_PIN_CACHE_CLEAR_FOR_CALLING_PROCESS_OPTION;
        // SAFETY: `provider` is the handle just opened, the property name is static, and the
        // input is a 4-byte DWORD read from a live local. Best effort: the result is only
        // logged.
        let cleared = unsafe {
            NCryptSetProperty(
                provider,
                NCRYPT_PIN_CACHE_CLEAR_PROPERTY,
                ptr::from_ref(&option).cast::<u8>(),
                std::mem::size_of::<u32>() as u32,
                0,
            )
        };
        if cleared < 0 {
            tracing::debug!(
                hresult = cleared as u32,
                "could not clear the smart card PIN cache"
            );
        }
        // SAFETY: `provider` was opened above and is released once.
        unsafe { NCryptFreeObject(provider) };
    }
}

/// An opened NCrypt private key.
struct NativeKey {
    handle: NCRYPT_KEY_HANDLE,
    /// Windows handed over ownership of `handle`; otherwise it belongs to `_context`.
    caller_frees: bool,
    /// Keeps the certificate (and any handle it caches) alive as long as the key is used.
    _context: CertContext,
}

// SAFETY: an NCrypt key handle and a certificate context are process-wide references that
// Windows allows to be used and released from any thread; `NativeKey` owns both uniquely and
// every use goes through `&mut self`, so no two threads touch them concurrently.
unsafe impl Send for NativeKey {}

impl Drop for NativeKey {
    fn drop(&mut self) {
        if self.caller_frees {
            // SAFETY: the handle is owned (see `caller_frees`) and freed exactly once.
            unsafe { NCryptFreeObject(self.handle) };
        }
    }
}

fn hash_algorithm(scheme: SignScheme) -> PCWSTR {
    match scheme {
        SignScheme::RsaSha256 | SignScheme::EcdsaP256 => BCRYPT_SHA256_ALGORITHM,
        SignScheme::EcdsaP384 => BCRYPT_SHA384_ALGORITHM,
        SignScheme::RsaSha512 | SignScheme::EcdsaP521 => BCRYPT_SHA512_ALGORITHM,
    }
}

impl CngKey for NativeKey {
    fn set_pin(&mut self, pin: &str) -> Result<(), CngError> {
        // NCRYPT_PIN_PROPERTY takes the PIN as a NUL-terminated UTF-16 string; the buffer is
        // wiped when it goes out of scope.
        let pin: Zeroizing<Vec<u16>> = Zeroizing::new(wide(pin));
        let bytes = u32::try_from(pin.len() * 2)
            .map_err(|_| CngError::Failed("the PIN is too long".into()))?;
        // SAFETY: `handle` is a live key handle, the property name is static, and the input
        // is `bytes` bytes of the live `pin` buffer.
        let result = unsafe {
            NCryptSetProperty(
                self.handle,
                NCRYPT_PIN_PROPERTY,
                pin.as_ptr().cast::<u8>(),
                bytes,
                0,
            )
        };
        check(result, "NCryptSetProperty(PIN)")
    }

    fn sign_hash(&mut self, scheme: SignScheme, digest: &[u8]) -> Result<Vec<u8>, CngError> {
        let digest_len = u32::try_from(digest.len())
            .map_err(|_| CngError::Failed("the digest is too long".into()))?;
        let padding = BCRYPT_PKCS1_PADDING_INFO {
            pszAlgId: hash_algorithm(scheme),
        };
        // RSA: PKCS#1 v1.5 with the hash named in the padding info (NCrypt adds the
        // DigestInfo). ECDSA: no padding info, the provider returns raw `r || s`.
        let (padding_info, flags): (*const c_void, u32) = if scheme.is_rsa() {
            (
                ptr::from_ref(&padding).cast::<c_void>(),
                NCRYPT_PAD_PKCS1_FLAG,
            )
        } else {
            (ptr::null(), 0)
        };
        let mut len = 0u32;
        // SAFETY: `handle` is live; `digest` and `padding` outlive both calls; the first call
        // (null output) only reports the signature length.
        let sized = unsafe {
            NCryptSignHash(
                self.handle,
                padding_info,
                digest.as_ptr(),
                digest_len,
                ptr::null_mut(),
                0,
                &mut len,
                flags,
            )
        };
        check(sized, "NCryptSignHash")?;
        let mut signature = vec![0u8; len as usize];
        // SAFETY: as above; `signature` holds exactly `len` writable bytes.
        let signed = unsafe {
            NCryptSignHash(
                self.handle,
                padding_info,
                digest.as_ptr(),
                digest_len,
                signature.as_mut_ptr(),
                len,
                &mut len,
                flags,
            )
        };
        check(signed, "NCryptSignHash")?;
        signature.truncate(len as usize);
        Ok(signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_scheme_hashes_with_the_algorithm_its_name_says() {
        for scheme in [
            SignScheme::RsaSha256,
            SignScheme::RsaSha512,
            SignScheme::EcdsaP256,
            SignScheme::EcdsaP384,
            SignScheme::EcdsaP521,
        ] {
            // SAFETY: the BCRYPT_*_ALGORITHM constants are NUL-terminated static strings.
            let name = unsafe { wide_to_string(hash_algorithm(scheme)) };
            assert_eq!(name, scheme.hash_name(), "{scheme:?}");
        }
    }

    #[test]
    fn hresults_map_to_pin_states() {
        assert!(matches!(
            map_hresult(SCARD_W_CARD_NOT_AUTHENTICATED, "op"),
            CngError::PinRequired
        ));
        assert!(matches!(
            map_hresult(NTE_SILENT_CONTEXT, "op"),
            CngError::PinRequired
        ));
        assert!(matches!(
            map_hresult(SCARD_W_WRONG_CHV, "op"),
            CngError::PinIncorrect
        ));
        assert!(matches!(
            map_hresult(SCARD_W_CHV_BLOCKED, "op"),
            CngError::PinLocked
        ));
        match map_hresult(0x8009_0006_u32 as i32, "NCryptSignHash") {
            CngError::Failed(message) => {
                assert_eq!(message, "NCryptSignHash failed (HRESULT 0x80090006)")
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(check(0, "op").is_ok());
    }

    #[test]
    fn only_smart_card_providers_are_listed() {
        assert!(is_smart_card_provider(
            "Microsoft Smart Card Key Storage Provider"
        ));
        assert!(!is_smart_card_provider(
            "Microsoft Software Key Storage Provider"
        ));
    }

    /// Opens the real user store: proves the FFI links and the enumeration does not crash.
    /// Lists whatever smart card certificates this machine has (usually none).
    #[test]
    fn the_personal_store_can_be_enumerated() {
        let certificates = NativeCngProvider::default()
            .certificates()
            .expect("the personal store opens");
        for certificate in &certificates {
            assert!(!certificate.der.is_empty());
            assert!(is_smart_card_provider(&certificate.provider));
        }
    }

    #[test]
    fn a_missing_store_entry_is_reported() {
        let certificate = CngCertificate {
            der: vec![0x30, 0x00],
            label: "gone".into(),
            provider: "Microsoft Smart Card Key Storage Provider".into(),
        };
        let err = NativeCngProvider::default()
            .open_key(&certificate)
            .err()
            .expect("no such certificate");
        assert!(err.to_string().contains("no longer in the store"));
    }
}
