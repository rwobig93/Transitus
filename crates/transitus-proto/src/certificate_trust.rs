//! Server certificate trust of the rustls-based TLS legs (FTPS, RDP): the user's pins
//! ([`EndpointPinStore`]) and the certificates accepted for a session, then the OS trust store
//! ([`rustls_platform_verifier`]) for an endpoint without a pin. A pinned endpoint is trusted
//! only with its pinned certificate: another one is a change even when the OS store vouches for
//! it. Anything else is refused as an [`UntrustedCertificate`] for the protocol's prompt;
//! nothing is ever accepted silently.
//!
//! VNC (VeNCrypt X509) applies the same ladder through [`KnownCertificates::check`] but keeps its
//! own trust type, see `transitus_rfb::security::trust`.
//!
//! Each protocol crate builds its own rustls verifier around [`CertificateCheck::verify`] (how a
//! refusal leaves the handshake differs) and maps [`DecisionError`] into its own error type. The
//! handshake signature is always verified against the presented certificate
//! ([`CertificateCheck::verify_tls13_signature`]), so a pin also proves the server holds the
//! pinned certificate's private key.

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{self, CryptoProvider};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{self, ClientConfig, DigitallySignedStruct, SignatureScheme};
use transitus_core::storage::{
    EndpointPinFile, EndpointPinStore, Fingerprint, PinFileError as PinError,
};
use transitus_core::trust::TrustDecision;
use x509_cert::der::Decode as _;

/// rustls' `ring` crypto provider, which every rustls-based TLS leg uses (aws-lc-sys carries the
/// OpenSSL license, which `deny.toml` does not allow). rustls deprecates its constructor because
/// `ring` has no post-quantum key exchange; the call is kept in this one place.
#[allow(deprecated)]
pub fn ring_provider() -> CryptoProvider {
    crypto::ring::default_provider()
}

/// What the trust prompt shows about a server certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateInfo {
    /// `host:port` the certificate was presented for.
    pub endpoint: String,
    pub fingerprint: Fingerprint,
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
}

impl CertificateInfo {
    /// The prompt's view of the DER certificate `der`; names it cannot read show as `?`.
    pub fn from_der(endpoint: &str, der: &[u8]) -> Self {
        let parsed = x509_cert::Certificate::from_der(der).ok();
        let tbs = parsed.as_ref().map(x509_cert::Certificate::tbs_certificate);
        let unknown = || "?".to_owned();
        Self {
            endpoint: endpoint.to_owned(),
            fingerprint: Fingerprint::of(der),
            subject: tbs.map_or_else(unknown, |tbs| tbs.subject().to_string()),
            issuer: tbs.map_or_else(unknown, |tbs| tbs.issuer().to_string()),
            not_after: tbs.map_or_else(unknown, |tbs| tbs.validity().not_after.to_string()),
        }
    }
}

/// Why a certificate is not trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustProblem {
    /// Never seen, and the OS trust store does not vouch for it (`reason` says why; a
    /// self-signed certificate is the usual case).
    Unknown { reason: String },
    /// Differs from the certificate pinned for this endpoint: a reinstalled server, or an
    /// attack.
    Changed { pinned: Fingerprint },
}

/// A certificate the handshake refused, for the prompt. `role` says whose certificate it is
/// where a protocol has several kinds (the RDP server or its RD Gateway); `()` where it has one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UntrustedCertificate<R = ()> {
    pub info: CertificateInfo,
    pub problem: TrustProblem,
    pub role: R,
}

impl<R> UntrustedCertificate<R> {
    pub fn new(endpoint: &str, der: &[u8], problem: TrustProblem, role: R) -> Self {
        Self {
            info: CertificateInfo::from_der(endpoint, der),
            problem,
            role,
        }
    }
}

impl<R> fmt::Display for UntrustedCertificate<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the certificate of {} is not trusted",
            self.info.endpoint
        )
    }
}

impl<R: fmt::Debug> std::error::Error for UntrustedCertificate<R> {}

/// What vouches for an endpoint's certificate besides the OS store: its pin and the
/// certificates accepted for this session, as they were when read.
#[derive(Clone, Debug)]
pub struct KnownCertificates {
    pinned: Option<Fingerprint>,
    accepted: Vec<Fingerprint>,
}

impl KnownCertificates {
    /// Only `pinned` vouches, for a protocol that remembers no certificates for the session
    /// here (VNC asks within the handshake and keeps an accept-once to its connection).
    pub fn from_pin(pinned: Option<Fingerprint>) -> Self {
        Self {
            pinned,
            accepted: Vec::new(),
        }
    }

    /// The pin-first ladder for the certificate with `fingerprint`: trusted when these vouch
    /// for it; a change when another certificate is pinned, even one the OS store would vouch
    /// for; else whatever `os_store` says, its error being the reason the certificate is
    /// unknown. `os_store` runs only for an endpoint without a pin.
    pub fn check(
        &self,
        fingerprint: Fingerprint,
        os_store: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), TrustProblem> {
        if self.vouch_for(fingerprint) {
            return Ok(());
        }
        if let Some(pinned) = self.pinned {
            return Err(TrustProblem::Changed { pinned });
        }
        os_store().map_err(|reason| TrustProblem::Unknown { reason })
    }

    pub fn is_pinned(&self) -> bool {
        self.pinned.is_some()
    }

    /// Whether `fingerprint` is the pinned certificate or one accepted for this session.
    pub fn vouch_for(&self, fingerprint: Fingerprint) -> bool {
        self.pinned == Some(fingerprint) || self.accepted.contains(&fingerprint)
    }

    /// The problem with a certificate these do not vouch for and the OS store refused for
    /// `reason`: a change when there is a pin, else unknown.
    pub fn problem(&self, reason: String) -> TrustProblem {
        match self.pinned {
            Some(pinned) => TrustProblem::Changed { pinned },
            None => TrustProblem::Unknown { reason },
        }
    }
}

/// Why [`CertificateTrust::decide`] did not trust a certificate; each protocol crate maps it
/// into its own error type.
#[derive(Debug, thiserror::Error)]
pub enum DecisionError<R = ()> {
    /// The user rejected the certificate, nobody could answer, or the answer is not allowed
    /// for a changed certificate ([`TrustDecision::for_changed`]).
    #[error("the certificate was rejected")]
    Rejected(R),
    /// The certificate was accepted to be remembered, but the pin could not be written.
    #[error("the certificate decision could not be saved: {0}")]
    Pins(PinError),
}

/// The pin-first check of a presented certificate: the OS store and the signature algorithms
/// of one crypto provider. Cheap to clone into a handshake's verifier.
#[derive(Clone)]
pub struct CertificateCheck {
    provider: Arc<CryptoProvider>,
    os: Option<Arc<dyn ServerCertVerifier>>,
}

impl fmt::Debug for CertificateCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateCheck")
            .field("os_store", &self.os.is_some())
            .finish_non_exhaustive()
    }
}

impl CertificateCheck {
    /// Whether `known` or, for an endpoint without a pin, the OS store vouches for
    /// `end_entity`; the problem when neither does.
    pub fn verify(
        &self,
        known: &KnownCertificates,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TrustProblem> {
        known
            .check(Fingerprint::of(end_entity.as_ref()), || match &self.os {
                Some(os) => os
                    .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
                    .map(drop)
                    .map_err(|err| err.to_string()),
                None => Err("no trusted certificate store is in use".to_owned()),
            })
            .map(|()| ServerCertVerified::assertion())
    }

    pub fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    pub fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    pub fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }

    /// A client configuration on this check's crypto provider with `verifier` deciding the
    /// server certificate and no client certificate.
    pub fn client_config(
        &self,
        verifier: Arc<dyn ServerCertVerifier>,
    ) -> Result<ClientConfig, rustls::Error> {
        Ok(ClientConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth())
    }
}

/// Server certificate trust: the OS store, the pins and the certificates accepted for this
/// session. [`Self::scoped`] gives a session its own accepted set.
pub struct CertificateTrust {
    check: CertificateCheck,
    pins: Arc<dyn EndpointPinStore>,
    accepted: Mutex<HashSet<(String, Fingerprint)>>,
    /// Admin policy: a changed certificate is never accepted, whatever the user answers.
    /// Shared with the [`Self::scoped`] trusts, so a policy change reaches running sessions.
    forbid_changed_update: Arc<AtomicBool>,
}

impl fmt::Debug for CertificateTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateTrust")
            .field("os_store", &self.check.os.is_some())
            .field("forbid_changed_update", &self.forbid_changed_update())
            .finish_non_exhaustive()
    }
}

impl CertificateTrust {
    /// The OS trust store plus `pins`; `protocol` names the leg in the log. Without a usable OS
    /// store every certificate needs a pin or a prompt (fails closed, never open).
    pub fn new(pins: Arc<dyn EndpointPinStore>, protocol: &'static str) -> Self {
        let provider = Arc::new(ring_provider());
        let os: Option<Arc<dyn ServerCertVerifier>> = match rustls_platform_verifier::Verifier::new(
            provider.clone(),
        ) {
            Ok(verifier) => Some(Arc::new(verifier)),
            Err(err) => {
                tracing::warn!(protocol, error = %err, "the OS certificate store is unavailable");
                None
            }
        };
        Self::with(provider, os, pins)
    }

    /// Pins only, no OS store (tests: a certificate the test did not pin is never trusted).
    pub fn pins_only(pins: Arc<dyn EndpointPinStore>) -> Self {
        Self::with(Arc::new(ring_provider()), None, pins)
    }

    /// `os` in place of the OS trust store (tests).
    pub fn with_os_store(pins: Arc<dyn EndpointPinStore>, os: Arc<dyn ServerCertVerifier>) -> Self {
        Self::with(Arc::new(ring_provider()), Some(os), pins)
    }

    fn with(
        provider: Arc<CryptoProvider>,
        os: Option<Arc<dyn ServerCertVerifier>>,
        pins: Arc<dyn EndpointPinStore>,
    ) -> Self {
        Self {
            check: CertificateCheck { provider, os },
            pins,
            accepted: Mutex::default(),
            forbid_changed_update: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Applies the admin policy that forbids accepting a changed certificate: every decision
    /// except the rejection it already is fails closed for a [`TrustProblem::Changed`]
    /// certificate, and the old pin is kept. Unknown certificates are unaffected.
    pub fn with_forbid_changed_update(self, forbid: bool) -> Self {
        self.set_forbid_changed_update(forbid);
        self
    }

    /// A trust for one session: the same OS store, pins and admin policy, and its own set of
    /// certificates accepted for the session, empty at first.
    pub fn scoped(&self) -> Self {
        Self {
            check: self.check.clone(),
            pins: self.pins.clone(),
            accepted: Mutex::default(),
            forbid_changed_update: self.forbid_changed_update.clone(),
        }
    }

    /// Changes that admin policy for the certificates decided from now on, by this trust and
    /// by every trust scoped from it or from the same trust.
    pub fn set_forbid_changed_update(&self, forbid: bool) {
        self.forbid_changed_update.store(forbid, Ordering::Relaxed);
    }

    pub fn forbid_changed_update(&self) -> bool {
        self.forbid_changed_update.load(Ordering::Relaxed)
    }

    /// The check a handshake's verifier runs.
    pub fn check(&self) -> &CertificateCheck {
        &self.check
    }

    /// The pin and the accepted-once certificates of `endpoint`, as they are now.
    pub fn known(&self, endpoint: &str) -> Result<KnownCertificates, PinError> {
        let key = EndpointPinFile::key(endpoint);
        let accepted = self
            .accepted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(e, _)| *e == key)
            .map(|(_, fingerprint)| *fingerprint)
            .collect();
        Ok(KnownCertificates {
            pinned: self.pins.pinned(endpoint)?,
            accepted,
        })
    }

    /// Applies the user's decision about `certificate`.
    ///
    /// A *changed* certificate is only trusted by [`TrustDecision::AcceptAndStore`], which
    /// replaces the pin, and not under the admin policy that forbids it
    /// ([`TrustDecision::for_changed`]). If the replacement cannot be written, the decision
    /// still holds for this trust (a session's reconnects included) and the next session
    /// prompts again.
    pub async fn decide<R: Copy>(
        &self,
        certificate: &UntrustedCertificate<R>,
        decision: TrustDecision,
    ) -> Result<(), DecisionError<R>> {
        let info = &certificate.info;
        let changed = matches!(certificate.problem, TrustProblem::Changed { .. });
        let decision = if changed {
            decision.for_changed(self.forbid_changed_update())
        } else {
            decision
        };
        match decision {
            TrustDecision::Reject | TrustDecision::Unavailable => {
                Err(DecisionError::Rejected(certificate.role))
            }
            TrustDecision::AcceptOnce => {
                self.accept_for_session(info);
                Ok(())
            }
            TrustDecision::AcceptAndStore => match self.pin(info).await {
                Ok(()) => Ok(()),
                Err(error) if changed => {
                    tracing::warn!(
                        endpoint = %info.endpoint,
                        %error,
                        "the updated server certificate could not be pinned"
                    );
                    self.accept_for_session(info);
                    Ok(())
                }
                Err(error) => Err(DecisionError::Pins(error)),
            },
        }
    }

    /// Writes the pin on the blocking pool: a file store waits for a lock another process may
    /// hold, which must not stall the async worker.
    async fn pin(&self, info: &CertificateInfo) -> Result<(), PinError> {
        let pins = self.pins.clone();
        let endpoint = info.endpoint.clone();
        let fingerprint = info.fingerprint;
        tokio::task::spawn_blocking(move || pins.pin(&endpoint, fingerprint))
            .await
            .unwrap_or_else(|err| {
                Err(PinError::Io {
                    path: "certificates".into(),
                    source: io::Error::other(err),
                })
            })
    }

    fn accept_for_session(&self, info: &CertificateInfo) {
        self.accepted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((EndpointPinFile::key(&info.endpoint), info.fingerprint));
    }
}

#[cfg(test)]
mod tests;
