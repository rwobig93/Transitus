//! The Windows CNG [`CardBackend`]: keys are the certificates in the current user's certificate
//! store whose private key lives on a smart card, signed through NCrypt. CAC/PIV cards with a
//! Windows minidriver therefore work with no PKCS#11 middleware installed (the PuTTY-CAC
//! approach).
//!
//! The platform calls sit behind [`CngProvider`]/[`CngKey`]: [`native`] (Windows only, the sole
//! `unsafe` code of this crate) implements them over the Win32 certificate store and NCrypt,
//! and everything else here - key discovery, PIN policy, signature handling - is plain Rust
//! that the tests drive through a fake provider on any OS.
//!
//! ## PIN flow
//! The smart card key storage provider caches a PIN per process, so a key is first asked to
//! sign without a PIN; only when the provider reports [`CngError::PinRequired`] is the user
//! prompted (through the session's prompter), the PIN handed to the key handle and the
//! signature retried. A wrong or locked PIN blocks that provider for the rest of the
//! authentication so further keys do not spend more attempts. [`finish`](CardBackend::finish)
//! asks the provider to drop this process's PIN cache. The CNG APIs expose no retry counter, so
//! unlike the PKCS#11 backend no "last attempt" warning is shown.
//!
//! NCrypt only: keys that Windows can open only through a legacy CAPI cryptographic service
//! provider are not offered. Cards with a minidriver are reachable through the smart card KSP.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use russh::keys::PublicKey;
use tokio::sync::Mutex;

use super::x509;
use super::{CardBackend, CardKey, PinAsker, SignScheme, blocking};
use crate::BoxFuture;
use crate::signer::{SignerContext, SignerError};

#[cfg(windows)]
pub mod native;

/// A certificate in the Windows store together with the provider that holds its private key.
#[derive(Clone, Debug)]
pub struct CngCertificate {
    /// The DER X.509 certificate.
    pub der: Vec<u8>,
    /// Display name (the certificate's subject).
    pub label: String,
    /// The key storage provider holding the private key ("Microsoft Smart Card Key Storage
    /// Provider"); keys of one provider share PIN state.
    pub provider: String,
}

/// Why a CNG operation failed. Never carries a PIN.
#[derive(Debug, thiserror::Error)]
pub enum CngError {
    /// The key needs a PIN before it can sign.
    #[error("the smart card asks for its PIN")]
    PinRequired,
    #[error("incorrect PIN")]
    PinIncorrect,
    #[error("the PIN is locked; unblock the card with its issuer")]
    PinLocked,
    #[error("{0}")]
    Failed(String),
}

/// An opened private key (an NCrypt key handle, released on drop).
pub trait CngKey: Send {
    /// Hands the PIN to the key storage provider. The PIN is not verified until the next
    /// [`sign_hash`](Self::sign_hash).
    fn set_pin(&mut self, pin: &str) -> Result<(), CngError>;

    /// Signs `digest` (the `scheme` hash of the data): PKCS#1 v1.5 for RSA schemes, the raw
    /// `r || s` for ECDSA. Fails with [`CngError::PinRequired`] when the PIN is needed and not
    /// yet known.
    fn sign_hash(&mut self, scheme: SignScheme, digest: &[u8]) -> Result<Vec<u8>, CngError>;
}

/// The certificate store and key storage the backend reads.
pub trait CngProvider: Send + Sync {
    /// The certificates whose private keys can be used for signing.
    fn certificates(&self) -> Result<Vec<CngCertificate>, CngError>;

    /// Opens `certificate`'s private key without any user interface.
    fn open_key(&self, certificate: &CngCertificate) -> Result<Box<dyn CngKey>, CngError>;

    /// Called when authentication ends: drop cached PINs. Default: nothing.
    fn end_session(&self) {}
}

/// CNG smart card backend. See the [module docs](self).
pub struct CngBackend {
    provider: Arc<dyn CngProvider>,
    keys: StdMutex<Vec<(CngCertificate, PublicKey)>>,
    /// Providers whose PIN was refused, with the reason; not prompted again this authentication.
    blocked: Mutex<HashMap<String, String>>,
}

impl CngBackend {
    pub fn new(provider: Arc<dyn CngProvider>) -> Self {
        Self {
            provider,
            keys: StdMutex::default(),
            blocked: Mutex::default(),
        }
    }

    fn certificate_for(&self, public_key: &PublicKey) -> Option<CngCertificate> {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|(_, key)| key.key_data() == public_key.key_data())
            .map(|(certificate, _)| certificate.clone())
    }
}

fn backend_error(err: CngError) -> SignerError {
    SignerError::Backend(err.to_string())
}

/// One sign attempt on a blocking thread, sharing the key handle between attempts.
async fn sign_attempt(
    key: &Arc<StdMutex<Box<dyn CngKey>>>,
    scheme: SignScheme,
    digest: &[u8],
    pin: Option<transitus_core::logging::Secret<String>>,
) -> Result<Result<Vec<u8>, CngError>, SignerError> {
    let key = key.clone();
    let digest = digest.to_vec();
    blocking(move || {
        let mut key = key.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(pin) = &pin {
            key.set_pin(pin.expose_secret())?;
        }
        key.sign_hash(scheme, &digest)
    })
    .await
}

impl CardBackend for CngBackend {
    fn name(&self) -> &'static str {
        "cng"
    }

    fn keys<'a>(
        &'a self,
        _context: &'a SignerContext<'a>,
    ) -> BoxFuture<'a, Result<Vec<CardKey>, SignerError>> {
        Box::pin(async move {
            let provider = self.provider.clone();
            let certificates = blocking(move || provider.certificates())
                .await?
                .map_err(backend_error)?;
            let mut found = Vec::new();
            for certificate in certificates {
                match x509::public_key_from_certificate(&certificate.der) {
                    Ok(public_key) => found.push((certificate, public_key)),
                    Err(err) => tracing::debug!(
                        certificate = %certificate.label,
                        error = %err,
                        "ignoring a certificate whose key cannot sign for SSH"
                    ),
                }
            }
            let keys = found
                .iter()
                .map(|(certificate, public_key)| CardKey {
                    public_key: public_key.clone(),
                    label: certificate.label.clone(),
                    id: Vec::new(),
                    token: certificate.provider.clone(),
                    has_certificate: true,
                })
                .collect();
            *self.keys.lock().unwrap_or_else(PoisonError::into_inner) = found;
            Ok(keys)
        })
    }

    fn sign_digest<'a>(
        &'a self,
        context: &'a SignerContext<'a>,
        key: &'a PublicKey,
        scheme: SignScheme,
        digest: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, SignerError>> {
        Box::pin(async move {
            let certificate = self
                .certificate_for(key)
                .ok_or(SignerError::UnknownIdentity)?;
            if let Some(reason) = self.blocked.lock().await.get(&certificate.provider) {
                return Err(SignerError::Backend(reason.clone()));
            }
            let provider = self.provider.clone();
            let opened = certificate.clone();
            let handle = blocking(move || provider.open_key(&opened))
                .await?
                .map_err(backend_error)?;
            let handle = Arc::new(StdMutex::new(handle));

            match sign_attempt(&handle, scheme, digest, None).await? {
                Err(CngError::PinRequired) => {}
                other => return other.map_err(backend_error),
            }

            let asker = PinAsker { context };
            let pin = match asker.ask(&certificate.label, false).await {
                Ok(pin) => pin,
                Err(denied) => {
                    let reason = denied.message().to_owned();
                    self.blocked
                        .lock()
                        .await
                        .insert(certificate.provider.clone(), reason.clone());
                    return Err(SignerError::Backend(reason));
                }
            };
            match sign_attempt(&handle, scheme, digest, Some(pin)).await? {
                Ok(signature) => Ok(signature),
                Err(
                    err @ (CngError::PinIncorrect | CngError::PinLocked | CngError::PinRequired),
                ) => {
                    let reason = format!("smart card PIN refused: {err}");
                    tracing::info!(certificate = %certificate.label, error = %err, "smart card login failed");
                    self.blocked
                        .lock()
                        .await
                        .insert(certificate.provider.clone(), reason.clone());
                    Err(SignerError::Backend(reason))
                }
                Err(err) => Err(backend_error(err)),
            }
        })
    }

    fn finish(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.blocked.lock().await.clear();
            let provider = self.provider.clone();
            let _ = blocking(move || provider.end_session()).await;
        })
    }
}
