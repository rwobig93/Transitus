//! FTPS server certificate trust on the shared [`certificate_trust`] ladder: the user's pins
//! ([`PinStore`]) and the certificates accepted for this session, then the OS trust store for
//! an endpoint without a pin. A pinned endpoint is trusted only with its pinned certificate:
//! another one is a change even when the OS store vouches for it. Anything else fails the
//! handshake as an [`UntrustedCertificate`] for the [`TrustPrompter`] the app implements;
//! nothing is ever accepted silently.
//!
//! One rustls client configuration ([`CertificateTrust::client_config`]) serves the control
//! connection and every data connection of a server, so data connections resume the control
//! connection's TLS session (servers such as vsftpd require that) and are checked against the
//! same trust. The handshake signature is always verified against the presented certificate,
//! so a pin also proves the server holds the pinned certificate's private key.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{
    self, CertificateError, ClientConfig, DigitallySignedStruct, OtherError, SignatureScheme,
};
use transitus_core::storage::EndpointPinFile;
pub use transitus_core::storage::{
    EndpointPinStore as PinStore, Fingerprint, MemoryEndpointPins as MemoryPinStore,
    PinFileError as PinError,
};
use transitus_proto::certificate_trust::{self, DecisionError};
pub use transitus_proto::certificate_trust::{CertificateInfo, TrustProblem};
use transitus_ssh::BoxFuture;

use crate::error::FtpError;

/// How long an untrusted-certificate question may wait before the connection fails closed;
/// the same as the SSH host key, RDP and VNC prompts.
pub use transitus_core::trust::PROMPT_TIMEOUT as FTP_PROMPT_TIMEOUT;
/// The user's answer to an [`UntrustedCertificate`] (the one SSH, RDP and VNC use too).
pub use transitus_core::trust::TrustDecision;

const PIN_HEADER: &str = "# Transitus FTPS server certificates (endpoint sha256:<fingerprint>)\n";

/// A certificate the handshake refused, for the prompt. FTPS has one kind of certificate, so
/// its role is `()`.
pub type UntrustedCertificate = certificate_trust::UntrustedCertificate;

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
/// accepted for this session. Share one per app (or per session) behind an `Arc`. No admin
/// policy forbids updating an FTPS pin.
#[derive(Debug)]
pub struct CertificateTrust(certificate_trust::CertificateTrust);

impl CertificateTrust {
    /// The OS trust store plus `pins`. Without a usable OS store every certificate needs a pin
    /// or a prompt (fails closed, never open).
    pub fn new(pins: Arc<dyn PinStore>) -> Self {
        Self(certificate_trust::CertificateTrust::new(pins, "FTPS"))
    }

    /// Pins only, no OS store (tests: a certificate the test did not pin is never trusted).
    pub fn pins_only(pins: Arc<dyn PinStore>) -> Self {
        Self(certificate_trust::CertificateTrust::pins_only(pins))
    }

    /// `os` in place of the OS trust store.
    #[cfg(test)]
    fn with_os_store(pins: Arc<dyn PinStore>, os: Arc<dyn ServerCertVerifier>) -> Self {
        Self(certificate_trust::CertificateTrust::with_os_store(pins, os))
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
        self.0
            .decide(certificate, decision)
            .await
            .map_err(|error| match error {
                DecisionError::Rejected(()) => FtpError::CertificateRejected,
                DecisionError::Pins(error) => FtpError::Pins(error.to_string()),
            })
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
        let config = self
            .0
            .check()
            .client_config(Arc::new(verifier))
            .map_err(|err| FtpError::Tls(err.to_string()))?;
        Ok((Arc::new(config), seen))
    }

    /// Reads the pins anew for every handshake, so a pin written meanwhile (by another
    /// connection or instance) applies at once.
    fn verify(
        &self,
        endpoint: &str,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let known = self
            .0
            .known(endpoint)
            .map_err(|err| rustls::Error::General(format!("certificate pins: {err}")))?;
        self.0
            .check()
            .verify(
                &known,
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            )
            .map_err(|problem| {
                let untrusted =
                    UntrustedCertificate::new(endpoint, end_entity.as_ref(), problem, ());
                rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
                    untrusted,
                ))))
            })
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
        self.trust
            .0
            .check()
            .verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.trust
            .0
            .check()
            .verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.trust.0.check().supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::storage::PinFile;

    use super::*;

    fn untrusted(problem: TrustProblem) -> UntrustedCertificate {
        UntrustedCertificate::new("Host:21", b"not a certificate", problem, ())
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

    /// Reads no pin, cannot write one.
    struct ReadOnlyPins;

    impl PinStore for ReadOnlyPins {
        fn pinned(&self, _: &str) -> Result<Option<Fingerprint>, PinError> {
            Ok(None)
        }

        fn pin(&self, _: &str, _: Fingerprint) -> Result<(), PinError> {
            Err(PinError::Io {
                path: "certificates".into(),
                source: io::Error::from(io::ErrorKind::PermissionDenied),
            })
        }
    }

    /// The FTPS errors of the shared decisions (tested themselves with the shared trust).
    #[tokio::test]
    async fn decisions_map_to_ftp_errors() {
        let pins = Arc::new(MemoryPinStore::default());
        let trust = CertificateTrust::pins_only(pins.clone());
        let unknown = untrusted(TrustProblem::Unknown {
            reason: "self-signed".into(),
        });
        let changed = untrusted(TrustProblem::Changed {
            pinned: Fingerprint::of(b"old"),
        });

        assert!(matches!(
            trust.decide(&unknown, TrustDecision::Reject).await,
            Err(FtpError::CertificateRejected)
        ));
        assert!(matches!(
            trust.decide(&changed, TrustDecision::AcceptOnce).await,
            Err(FtpError::CertificateRejected)
        ));
        trust
            .decide(&changed, TrustDecision::AcceptAndStore)
            .await
            .expect("pinned");
        assert_eq!(
            pins.pinned("host:21").expect("read"),
            Some(unknown.info.fingerprint)
        );

        let read_only = CertificateTrust::pins_only(Arc::new(ReadOnlyPins));
        assert!(matches!(
            read_only
                .decide(&unknown, TrustDecision::AcceptAndStore)
                .await,
            Err(FtpError::Pins(_))
        ));
    }

    /// Stands in for the OS trust store: vouches for every certificate.
    #[derive(Debug)]
    struct VouchingOsStore;

    impl ServerCertVerifier for VouchingOsStore {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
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

    /// The verifier of `trust` for `host:21`, and what it records.
    fn verifier(trust: CertificateTrust) -> (TrustVerifier, ServerCertificate) {
        let trust = Arc::new(trust);
        let (_, seen) = trust.observed_config("host:21").expect("config");
        let verifier = TrustVerifier {
            trust,
            endpoint: "host:21".to_owned(),
            seen: seen.clone(),
        };
        (verifier, seen)
    }

    /// What `verifier` makes of `der`: `None` when trusted, else the certificate it refused.
    fn refused(verifier: &TrustVerifier, der: &[u8]) -> Option<UntrustedCertificate> {
        let name = ServerName::try_from("host").expect("name");
        let err = verifier
            .verify_server_cert(
                &CertificateDer::from(der.to_vec()),
                &[],
                &name,
                &[],
                UnixTime::now(),
            )
            .err()?;
        let refused = untrusted_in(&io::Error::new(io::ErrorKind::InvalidData, err));
        assert!(refused.is_some(), "refused as an untrusted certificate");
        refused
    }

    #[test]
    fn the_verifier_records_the_certificate_it_accepted() {
        let pins = Arc::new(MemoryPinStore::default());
        pins.pin("host:21", Fingerprint::of(b"pinned"))
            .expect("pin");
        let (verifier, seen) = verifier(CertificateTrust::pins_only(pins));
        assert_eq!(seen.get(), None);
        assert!(refused(&verifier, b"other").is_some());
        assert_eq!(seen.get(), None, "a refused certificate is not recorded");
        assert!(refused(&verifier, b"pinned").is_none());
        assert_eq!(seen.get(), Some(Fingerprint::of(b"pinned")));
    }

    #[test]
    fn the_verifier_refuses_a_certificate_the_os_store_vouches_for_that_differs_from_the_pin() {
        let pins = Arc::new(MemoryPinStore::default());
        pins.pin("host:21", Fingerprint::of(b"pinned"))
            .expect("pin");
        let (pinned, _) = verifier(CertificateTrust::with_os_store(
            pins,
            Arc::new(VouchingOsStore),
        ));
        let refused_one = refused(&pinned, b"ca issued").expect("refused");
        assert_eq!(
            refused_one.problem,
            TrustProblem::Changed {
                pinned: Fingerprint::of(b"pinned")
            }
        );
        assert_eq!(refused_one.info.fingerprint, Fingerprint::of(b"ca issued"));
        assert_eq!(refused_one.info.endpoint, "host:21");

        let (unpinned, _) = verifier(CertificateTrust::with_os_store(
            Arc::new(MemoryPinStore::default()),
            Arc::new(VouchingOsStore),
        ));
        assert!(
            refused(&unpinned, b"ca issued").is_none(),
            "without a pin the OS store decides"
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
}
