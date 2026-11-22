//! FTPS server certificate trust: the user's pins ([`PinStore`]) and the certificates accepted
//! for this session, then the OS trust store ([`rustls_platform_verifier`]) for an endpoint
//! without a pin. A pinned endpoint is trusted only with its pinned certificate: another one is
//! a change even when the OS store vouches for it. Anything else fails the handshake as an
//! [`UntrustedCertificate`] for the [`TrustPrompter`] the app implements; nothing is ever
//! accepted silently.
//!
//! One rustls client configuration ([`CertificateTrust::client_config`]) serves the control
//! connection and every data connection of a server, so data connections resume the control
//! connection's TLS session (servers such as vsftpd require that) and are checked against the
//! same trust. The handshake signature is always verified against the presented certificate,
//! so a pin also proves the server holds the pinned certificate's private key.

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{self, CryptoProvider};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{
    self, CertificateError, ClientConfig, DigitallySignedStruct, OtherError, SignatureScheme,
};
use transitus_core::storage::EndpointPinFile;
pub use transitus_core::storage::{
    EndpointPinStore as PinStore, Fingerprint, MemoryEndpointPins as MemoryPinStore,
    PinFileError as PinError,
};
use transitus_ssh::BoxFuture;
use x509_cert::der::Decode as _;

use crate::error::FtpError;

/// How long an untrusted-certificate question may wait before the connection fails closed;
/// the same as the SSH host key, RDP and VNC prompts.
pub use transitus_core::trust::PROMPT_TIMEOUT as FTP_PROMPT_TIMEOUT;
/// The user's answer to an [`UntrustedCertificate`] (the one SSH, RDP and VNC use too).
pub use transitus_core::trust::TrustDecision;

const PIN_HEADER: &str = "# Transitus FTPS server certificates (endpoint sha256:<fingerprint>)\n";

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
    fn from_der(endpoint: &str, der: &[u8]) -> Self {
        let parsed = x509_cert::Certificate::from_der(der).ok();
        let tbs = parsed.as_ref().map(|cert| &cert.tbs_certificate);
        let unknown = || "?".to_owned();
        Self {
            endpoint: endpoint.to_owned(),
            fingerprint: Fingerprint::of(der),
            subject: tbs.map_or_else(unknown, |tbs| tbs.subject.to_string()),
            issuer: tbs.map_or_else(unknown, |tbs| tbs.issuer.to_string()),
            not_after: tbs.map_or_else(unknown, |tbs| tbs.validity.not_after.to_string()),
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

/// A certificate the handshake refused, for the prompt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UntrustedCertificate {
    pub info: CertificateInfo,
    pub problem: TrustProblem,
}

impl fmt::Display for UntrustedCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the certificate of {} is not trusted",
            self.info.endpoint
        )
    }
}

impl std::error::Error for UntrustedCertificate {}

/// Asks the user about an untrusted certificate. Dropping the future (the session closed or
/// [`FTP_PROMPT_TIMEOUT`] passed) counts as a rejection.
pub trait TrustPrompter: Send + Sync {
    fn ask(&self, certificate: UntrustedCertificate) -> BoxFuture<'static, TrustDecision>;
}

/// Rejects every untrusted certificate (headless use and tests).
#[derive(Debug, Default)]
pub struct RejectUntrusted;

impl TrustPrompter for RejectUntrusted {
    fn ask(&self, _certificate: UntrustedCertificate) -> BoxFuture<'static, TrustDecision> {
        Box::pin(async { TrustDecision::Reject })
    }
}

/// Pins in a text file, one `endpoint sha256:<hex>` line per server (the shared
/// [`EndpointPinFile`] format), written atomically under a lock. Lines it cannot read are kept
/// as they are.
#[derive(Debug)]
pub struct FilePinStore(EndpointPinFile);

impl FilePinStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(EndpointPinFile::new(path, PIN_HEADER))
    }

    /// `<data>/ftp/certificates`, in a directory of its own (the lock is per directory).
    pub fn default_path(data_dir: &Path) -> PathBuf {
        data_dir.join("ftp").join("certificates")
    }

    pub fn path(&self) -> &Path {
        self.0.path()
    }
}

impl PinStore for FilePinStore {
    fn pinned(&self, endpoint: &str) -> Result<Option<Fingerprint>, PinError> {
        self.0.pinned(endpoint)
    }

    fn pin(&self, endpoint: &str, fingerprint: Fingerprint) -> Result<(), PinError> {
        self.0.pin(endpoint, fingerprint)
    }
}

/// Server certificate trust for FTPS connections: the OS store, the pins and the certificates
/// accepted for this session. Share one per app (or per session) behind an `Arc`.
pub struct CertificateTrust {
    provider: Arc<CryptoProvider>,
    os: Option<Arc<dyn ServerCertVerifier>>,
    pins: Arc<dyn PinStore>,
    accepted: Mutex<HashSet<(String, Fingerprint)>>,
}

impl fmt::Debug for CertificateTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateTrust")
            .field("os_store", &self.os.is_some())
            .finish_non_exhaustive()
    }
}

impl CertificateTrust {
    /// The OS trust store plus `pins`. Without a usable OS store every certificate needs a pin
    /// or a prompt (fails closed, never open).
    pub fn new(pins: Arc<dyn PinStore>) -> Self {
        let provider = Arc::new(crypto::ring::default_provider());
        let verifier = rustls_platform_verifier::Verifier::new(provider.clone());
        let os: Option<Arc<dyn ServerCertVerifier>> = match verifier {
            Ok(verifier) => Some(Arc::new(verifier)),
            Err(err) => {
                tracing::warn!(error = %err, "the OS certificate store is unavailable for FTPS");
                None
            }
        };
        Self {
            provider,
            os,
            pins,
            accepted: Mutex::default(),
        }
    }

    /// Pins only, no OS store (tests: a certificate the test did not pin is never trusted).
    pub fn pins_only(pins: Arc<dyn PinStore>) -> Self {
        Self {
            provider: Arc::new(crypto::ring::default_provider()),
            os: None,
            pins,
            accepted: Mutex::default(),
        }
    }

    /// `os` in place of the OS trust store.
    #[cfg(test)]
    fn with_os_store(pins: Arc<dyn PinStore>, os: Arc<dyn ServerCertVerifier>) -> Self {
        Self {
            os: Some(os),
            ..Self::pins_only(pins)
        }
    }

    /// Applies the user's decision about `certificate`. A changed certificate is only trusted
    /// by [`TrustDecision::AcceptAndStore`], which replaces the pin
    /// ([`TrustDecision::for_changed`]); if the replacement cannot be written the decision still
    /// holds for this session.
    pub async fn decide(
        &self,
        certificate: &UntrustedCertificate,
        decision: TrustDecision,
    ) -> Result<(), FtpError> {
        let info = &certificate.info;
        let changed = matches!(certificate.problem, TrustProblem::Changed { .. });
        // No admin policy forbids updating an FTPS pin.
        let decision = if changed {
            decision.for_changed(false)
        } else {
            decision
        };
        match decision {
            TrustDecision::Reject | TrustDecision::Unavailable => {
                Err(FtpError::CertificateRejected)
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
                        "the updated FTPS server certificate could not be pinned"
                    );
                    self.accept_for_session(info);
                    Ok(())
                }
                Err(error) => Err(FtpError::Pins(error.to_string())),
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

    fn accepted_once(&self, endpoint: &str, fingerprint: Fingerprint) -> bool {
        self.accepted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&(EndpointPinFile::key(endpoint), fingerprint))
    }

    /// The rustls configuration for every connection to `endpoint` (`host:port`): control and
    /// data connections share it, and with it the TLS session cache.
    pub fn client_config(self: &Arc<Self>, endpoint: &str) -> Result<Arc<ClientConfig>, FtpError> {
        self.observed_config(endpoint).map(|(config, _)| config)
    }

    /// [`client_config`](Self::client_config) plus the record of the certificate its
    /// connections last presented and had accepted.
    pub fn observed_config(
        self: &Arc<Self>,
        endpoint: &str,
    ) -> Result<(Arc<ClientConfig>, ServerCertificate), FtpError> {
        let seen = ServerCertificate::default();
        let verifier = TrustVerifier {
            trust: self.clone(),
            endpoint: endpoint.to_owned(),
            seen: seen.clone(),
        };
        let config = ClientConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|err| FtpError::Tls(err.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        Ok((Arc::new(config), seen))
    }

    fn verify(
        &self,
        endpoint: &str,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fingerprint = Fingerprint::of(end_entity.as_ref());
        let pinned = self
            .pins
            .pinned(endpoint)
            .map_err(|err| rustls::Error::General(format!("certificate pins: {err}")))?;
        if pinned == Some(fingerprint) || self.accepted_once(endpoint, fingerprint) {
            return Ok(ServerCertVerified::assertion());
        }
        let problem = match pinned {
            // A pin is the only certificate the endpoint may present: another one is a
            // change, even one the OS store vouches for.
            Some(pinned) => TrustProblem::Changed { pinned },
            None => {
                let reason = match &self.os {
                    Some(os) => {
                        match os.verify_server_cert(
                            end_entity,
                            intermediates,
                            server_name,
                            ocsp_response,
                            now,
                        ) {
                            Ok(verified) => return Ok(verified),
                            Err(err) => err.to_string(),
                        }
                    }
                    None => "no trusted certificate store is in use".to_owned(),
                };
                TrustProblem::Unknown { reason }
            }
        };
        let untrusted = UntrustedCertificate {
            info: CertificateInfo::from_der(endpoint, end_entity.as_ref()),
            problem,
        };
        Err(rustls::Error::InvalidCertificate(CertificateError::Other(
            OtherError(Arc::new(untrusted)),
        )))
    }
}

/// The certificate a failed handshake refused, if that is why it failed.
pub(crate) fn untrusted_in(err: &io::Error) -> Option<UntrustedCertificate> {
    let rustls::Error::InvalidCertificate(CertificateError::Other(other)) =
        err.get_ref()?.downcast_ref::<rustls::Error>()?
    else {
        return None;
    };
    other.0.downcast_ref::<UntrustedCertificate>().cloned()
}

/// The certificate fingerprint the connections of one configuration last had accepted; shared
/// between the verifier and the session that reads it.
#[derive(Clone, Debug, Default)]
pub struct ServerCertificate(Arc<Mutex<Option<Fingerprint>>>);

impl ServerCertificate {
    /// The fingerprint of the latest accepted certificate, once a handshake has succeeded.
    pub fn get(&self) -> Option<Fingerprint> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, fingerprint: Fingerprint) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(fingerprint);
    }
}

#[derive(Debug)]
struct TrustVerifier {
    trust: Arc<CertificateTrust>,
    endpoint: String,
    seen: ServerCertificate,
}

impl ServerCertVerifier for TrustVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.trust.verify(
            &self.endpoint,
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        self.seen.set(Fingerprint::of(end_entity.as_ref()));
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.trust.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.trust.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.trust
            .provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use transitus_core::storage::{FileLock, PinFile};

    use super::*;

    fn untrusted(problem: TrustProblem) -> UntrustedCertificate {
        UntrustedCertificate {
            info: CertificateInfo::from_der("Host:21", b"not a certificate"),
            problem,
        }
    }

    #[test]
    fn the_file_store_pins_replaces_and_keeps_other_lines() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = FilePinStore::new(FilePinStore::default_path(dir.path()));
        let (a, b) = (Fingerprint::of(b"a"), Fingerprint::of(b"b"));
        assert_eq!(store.pinned("host:21").expect("read"), None);
        store.pin("Host:21", a).expect("pin");
        store.pin("other:990", b).expect("pin");
        assert_eq!(store.pinned("HOST:21").expect("read"), Some(a));
        store.pin("host:21", b).expect("replace");
        assert_eq!(store.pinned("host:21").expect("read"), Some(b));
        let text = std::fs::read_to_string(store.path()).expect("file");
        assert_eq!(text.lines().filter(|l| l.starts_with("host:")).count(), 1);
        assert!(text.starts_with('#'));
        std::fs::write(store.path(), vec![b'#'; PinFile::MAX_BYTES as usize + 1]).expect("write");
        assert!(matches!(store.pinned("h:1"), Err(PinError::TooLarge(_))));
    }

    /// The bytes the store wrote before the shared pin file: both builds read each other's
    /// files.
    #[test]
    fn the_file_matches_the_golden_bytes_of_earlier_builds() {
        const GOLDEN: &str = concat!(
            "# Transitus FTPS server certificates (endpoint sha256:<fingerprint>)\n",
            "ftp.example:21 sha256:abababababababababababababababababababababababababababababababab\n",
            "other:990 sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n",
        );
        let dir = tempfile::tempdir().expect("temp dir");
        let store = FilePinStore::new(FilePinStore::default_path(dir.path()));
        let (ab, cd) = (
            Fingerprint::from_bytes([0xab; 32]),
            Fingerprint::from_bytes([0xcd; 32]),
        );
        store.pin("FTP.example:21", ab).expect("pin");
        store.pin("other:990", cd).expect("pin");
        assert_eq!(std::fs::read_to_string(store.path()).expect("file"), GOLDEN);

        std::fs::write(store.path(), GOLDEN.replace('\n', "\r\n")).expect("write");
        assert_eq!(store.pinned("ftp.EXAMPLE:21").expect("read"), Some(ab));
        assert_eq!(store.pinned("other:990").expect("read"), Some(cd));
    }

    #[tokio::test]
    async fn decisions_follow_the_problem() {
        let pins = Arc::new(MemoryPinStore::default());
        let trust = CertificateTrust::pins_only(pins.clone());
        let unknown = untrusted(TrustProblem::Unknown {
            reason: "self-signed".into(),
        });
        let changed = untrusted(TrustProblem::Changed {
            pinned: Fingerprint::of(b"old"),
        });
        let fingerprint = unknown.info.fingerprint;

        assert!(matches!(
            trust.decide(&unknown, TrustDecision::Reject).await,
            Err(FtpError::CertificateRejected)
        ));
        assert!(matches!(
            trust.decide(&changed, TrustDecision::AcceptOnce).await,
            Err(FtpError::CertificateRejected)
        ));
        assert!(!trust.accepted_once("host:21", fingerprint));

        trust
            .decide(&unknown, TrustDecision::AcceptOnce)
            .await
            .expect("accepted");
        assert!(trust.accepted_once("HOST:21", fingerprint));
        assert_eq!(
            pins.pinned("host:21").expect("read"),
            None,
            "once is not a pin"
        );

        trust
            .decide(&changed, TrustDecision::AcceptAndStore)
            .await
            .expect("pinned");
        assert_eq!(pins.pinned("host:21").expect("read"), Some(fingerprint));
    }

    /// Stands in for the OS trust store: vouches for every certificate, or for none.
    #[derive(Debug)]
    struct OsStore {
        vouches: bool,
    }

    impl ServerCertVerifier for OsStore {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            if self.vouches {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::InvalidCertificate(
                    CertificateError::UnknownIssuer,
                ))
            }
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("not used".into()))
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("not used".into()))
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            Vec::new()
        }
    }

    /// What `trust` makes of `der` presented by `host:21`: `None` when trusted.
    fn verdict(trust: &CertificateTrust, der: &[u8]) -> Option<TrustProblem> {
        let name = ServerName::try_from("host").expect("name");
        let presented = CertificateDer::from(der.to_vec());
        match trust.verify("host:21", &presented, &[], &name, &[], UnixTime::now()) {
            Ok(_) => None,
            Err(rustls::Error::InvalidCertificate(CertificateError::Other(other))) => Some(
                other
                    .0
                    .downcast_ref::<UntrustedCertificate>()
                    .expect("an untrusted certificate")
                    .problem
                    .clone(),
            ),
            Err(other) => panic!("{other}"),
        }
    }

    #[test]
    fn the_verifier_records_the_certificate_it_accepted() {
        let pins = Arc::new(MemoryPinStore::default());
        pins.pin("host:21", Fingerprint::of(b"pinned"))
            .expect("pin");
        let trust = Arc::new(CertificateTrust::pins_only(pins));
        let (_, seen) = trust.observed_config("host:21").expect("config");
        let verifier = TrustVerifier {
            trust,
            endpoint: "host:21".to_owned(),
            seen: seen.clone(),
        };
        let name = ServerName::try_from("host").expect("name");
        let verify = |der: &[u8]| {
            verifier.verify_server_cert(
                &CertificateDer::from(der.to_vec()),
                &[],
                &name,
                &[],
                UnixTime::now(),
            )
        };
        assert_eq!(seen.get(), None);
        assert!(verify(b"other").is_err());
        assert_eq!(seen.get(), None, "a refused certificate is not recorded");
        assert!(verify(b"pinned").is_ok());
        assert_eq!(seen.get(), Some(Fingerprint::of(b"pinned")));
    }

    #[test]
    fn a_pin_restricts_the_endpoint_to_its_certificate() {
        let (pinned, other) = (b"pinned".as_slice(), b"ca issued".as_slice());
        for vouches in [true, false] {
            let pins = Arc::new(MemoryPinStore::default());
            pins.pin("host:21", Fingerprint::of(pinned)).expect("pin");
            let trust = CertificateTrust::with_os_store(pins, Arc::new(OsStore { vouches }));
            assert_eq!(verdict(&trust, pinned), None, "os store vouches: {vouches}");
            assert_eq!(
                verdict(&trust, other),
                Some(TrustProblem::Changed {
                    pinned: Fingerprint::of(pinned)
                }),
                "os store vouches: {vouches}"
            );
        }
    }

    #[tokio::test]
    async fn a_certificate_the_os_store_vouches_for_that_differs_from_the_pin_is_asked_about() {
        let (pinned, presented) = (b"pinned".as_slice(), b"ca issued".as_slice());
        let pins = Arc::new(MemoryPinStore::default());
        pins.pin("host:21", Fingerprint::of(pinned)).expect("pin");
        let trust =
            CertificateTrust::with_os_store(pins.clone(), Arc::new(OsStore { vouches: true }));
        let changed = TrustProblem::Changed {
            pinned: Fingerprint::of(pinned),
        };
        assert_eq!(verdict(&trust, presented), Some(changed.clone()));
        let certificate = UntrustedCertificate {
            info: CertificateInfo::from_der("host:21", presented),
            problem: changed.clone(),
        };

        for decision in [TrustDecision::Reject, TrustDecision::AcceptOnce] {
            assert!(
                matches!(
                    trust.decide(&certificate, decision).await,
                    Err(FtpError::CertificateRejected)
                ),
                "{decision:?}"
            );
            assert_eq!(
                pins.pinned("host:21").expect("read"),
                Some(Fingerprint::of(pinned)),
                "{decision:?}"
            );
            assert_eq!(
                verdict(&trust, presented),
                Some(changed.clone()),
                "{decision:?}: still asked about"
            );
        }

        trust
            .decide(&certificate, TrustDecision::AcceptAndStore)
            .await
            .expect("update");
        assert_eq!(
            pins.pinned("host:21").expect("read"),
            Some(Fingerprint::of(presented)),
            "the pin is replaced"
        );
        assert_eq!(verdict(&trust, presented), None);
    }

    #[test]
    fn without_a_pin_the_os_store_decides() {
        let pins: Arc<dyn PinStore> = Arc::new(MemoryPinStore::default());
        let vouching =
            CertificateTrust::with_os_store(pins.clone(), Arc::new(OsStore { vouches: true }));
        assert_eq!(verdict(&vouching, b"ca issued"), None);
        let refusing = CertificateTrust::with_os_store(pins, Arc::new(OsStore { vouches: false }));
        let reason = CertificateError::UnknownIssuer;
        assert_eq!(
            verdict(&refusing, b"self-signed"),
            Some(TrustProblem::Unknown {
                reason: rustls::Error::InvalidCertificate(reason).to_string()
            })
        );
    }

    #[test]
    fn an_untrusted_certificate_survives_the_trip_through_io_errors() {
        let certificate = untrusted(TrustProblem::Unknown { reason: "x".into() });
        let err = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
                certificate.clone(),
            )))),
        );
        assert_eq!(untrusted_in(&err), Some(certificate));
        assert_eq!(untrusted_in(&io::Error::other("plain")), None);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_held_pin_lock_delays_only_the_decision_not_the_runtime() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = FilePinStore::default_path(dir.path());
        let lock_dir = path.parent().expect("pin directory").to_path_buf();
        std::fs::create_dir_all(&lock_dir).expect("pin directory");
        let trust = CertificateTrust::pins_only(Arc::new(FilePinStore::new(&path)));
        let unknown = untrusted(TrustProblem::Unknown {
            reason: "self-signed".into(),
        });
        let other_instance = FileLock::acquire_timeout(&lock_dir, Duration::from_secs(1))
            .expect("lock held by another instance");

        let mut deciding = std::pin::pin!(trust.decide(&unknown, TrustDecision::AcceptAndStore));
        for _ in 0..5 {
            tokio::select! {
                _ = &mut deciding => panic!("the decision finished while the lock was held"),
                () = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
        drop(other_instance);

        deciding.await.expect("pinned once the lock is free");
        assert_eq!(
            FilePinStore::new(&path).pinned("host:21").expect("pins"),
            Some(unknown.info.fingerprint)
        );
    }
}
