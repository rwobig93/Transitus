//! The TLS upgrade with server certificate validation (security.md section 4) on the shared
//! [`certificate_trust`] ladder: the user's pins ([`PinStore`]) and the certificates accepted
//! for this session, then the OS trust store for an endpoint without a pin. A pinned endpoint
//! is trusted only with its pinned certificate: another one is a change even when the OS store
//! vouches for it. Anything else fails the handshake and is reported as an
//! [`UntrustedCertificate`] for the prompt path; nothing is ever accepted silently. IronRDP's
//! own `ironrdp-tls` validates only against the OS's native roots (webpki: no revocation checks
//! or intermediate fetching) and always writes TLS secrets to `SSLKEYLOGFILE`, so the RDP leg
//! uses this module. The RD Gateway leg cannot: `ironrdp-mstsgu` opens and secures its own
//! connections, so [`crate::gateway`] feeds the same kind of pins into its validation callback
//! and probes a pinned gateway with this module first.
//!
//! The handshake signature is always verified against the presented certificate, so a pin
//! also proves the server holds the pinned certificate's private key.

use std::sync::{Arc, Mutex, PoisonError};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::client::Resumption;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{self, DigitallySignedStruct, SignatureScheme};
pub(crate) use transitus_proto::certificate_trust::KnownCertificates;
use transitus_proto::certificate_trust::{self, CertificateCheck, DecisionError};
pub use transitus_proto::certificate_trust::{CertificateInfo, TrustProblem};
use x509_cert::der::Decode as _;

use crate::error::RdpError;
use crate::pins::PinStore;

/// Whose certificate it is: the RDP server's, or the RD Gateway's in front of it. Each has its
/// own [`CertificateTrust`], so a gateway pin never stands in for a server on the same endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateRole {
    Server,
    Gateway,
}

impl CertificateRole {
    /// What the certificate belongs to, for error messages.
    pub fn noun(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Gateway => "RD Gateway",
        }
    }
}

/// A certificate the handshake refused, for the prompt.
pub type UntrustedCertificate = certificate_trust::UntrustedCertificate<CertificateRole>;

/// How long an untrusted-certificate question may wait for the user before the connection
/// fails closed; the same as the SSH host key and VNC identity prompts.
pub use transitus_core::trust::PROMPT_TIMEOUT as RDP_PROMPT_TIMEOUT;
/// The user's answer to an [`UntrustedCertificate`] (the one SSH, VNC and FTPS use too).
pub use transitus_core::trust::TrustDecision;

/// Asks the user about an untrusted certificate. Dropping the future (the session closed or
/// [`RDP_PROMPT_TIMEOUT`] passed) counts as a rejection.
pub trait TrustPrompter: Send + Sync {
    fn ask(&self, certificate: UntrustedCertificate) -> crate::BoxFuture<'static, TrustDecision>;
}

/// Rejects every untrusted certificate (headless use and tests).
#[derive(Debug, Default)]
pub struct RejectUntrusted;

impl TrustPrompter for RejectUntrusted {
    fn ask(&self, _certificate: UntrustedCertificate) -> crate::BoxFuture<'static, TrustDecision> {
        Box::pin(async { TrustDecision::Reject })
    }
}

/// Server certificate trust for RDP connections: the OS store, the pins and the certificates
/// accepted for this session. One per session ([`Self::scoped`]), so a certificate trusted for a
/// session never reaches another.
#[derive(Debug)]
pub struct CertificateTrust(certificate_trust::CertificateTrust);

impl CertificateTrust {
    /// The OS trust store plus `pins`. Without a usable OS store every certificate needs a
    /// pin or a prompt (fails closed, never open).
    pub fn new(pins: Arc<dyn PinStore>) -> Self {
        Self(certificate_trust::CertificateTrust::new(pins, "RDP"))
    }

    /// Pins only, no OS store (tests: a certificate the test did not pin is never trusted).
    pub fn pins_only(pins: Arc<dyn PinStore>) -> Self {
        Self(certificate_trust::CertificateTrust::pins_only(pins))
    }

    /// `os` in place of the OS trust store.
    #[cfg(test)]
    pub(crate) fn with_os_store(pins: Arc<dyn PinStore>, os: Arc<dyn ServerCertVerifier>) -> Self {
        Self(certificate_trust::CertificateTrust::with_os_store(pins, os))
    }

    /// Applies the admin policy that forbids accepting a changed certificate: every
    /// decision except the rejection it already is fails closed for a
    /// [`TrustProblem::Changed`] certificate, and the old pin is kept. Unknown certificates
    /// are unaffected.
    pub fn with_forbid_changed_update(self, forbid: bool) -> Self {
        Self(self.0.with_forbid_changed_update(forbid))
    }

    /// A trust for one session: the same OS store, pins and admin policy, and its own set of
    /// certificates accepted for the session, empty at first. A session keeps it across its
    /// reconnects; another session to the same endpoint asks again.
    pub fn scoped(&self) -> Self {
        Self(self.0.scoped())
    }

    /// Changes that admin policy for the certificates decided from now on, by this trust and
    /// by every trust scoped from it or from the same trust.
    pub fn set_forbid_changed_update(&self, forbid: bool) {
        self.0.set_forbid_changed_update(forbid);
    }

    /// Applies the user's decision about `certificate`.
    ///
    /// A *changed* certificate is only trusted by [`TrustDecision::AcceptAndStore`], which
    /// replaces the pin, and not under the admin policy that forbids it
    /// ([`TrustDecision::for_changed`]). If the replacement cannot be written, the decision
    /// still holds for this session (reconnects included) and the next session prompts again.
    pub async fn decide(
        &self,
        certificate: &UntrustedCertificate,
        decision: TrustDecision,
    ) -> Result<(), RdpError> {
        self.0
            .decide(certificate, decision)
            .await
            .map_err(|error| match error {
                DecisionError::Rejected(role) => RdpError::CertificateRejected(role),
                DecisionError::Pins(error) => RdpError::Pins(error.to_string()),
            })
    }

    /// The pin and the accepted-once certificates of `endpoint`, as they are now.
    pub(crate) fn known(&self, endpoint: &str) -> Result<KnownCertificates, RdpError> {
        self.0
            .known(endpoint)
            .map_err(|err| RdpError::Pins(err.to_string()))
    }

    /// Runs the TLS handshake with the server `host` over `stream`. Returns the stream and the
    /// server certificate (DER) whose public key CredSSP binds to.
    pub(crate) async fn upgrade<S>(
        &self,
        stream: S,
        host: &str,
        endpoint: &str,
    ) -> Result<(TlsStream<S>, Vec<u8>), RdpError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let known = self.known(endpoint)?;
        self.upgrade_as(stream, host, endpoint, known, CertificateRole::Server)
            .await
    }

    /// [`Self::upgrade`] for a certificate of `role`, trusted only by `known` or, without a
    /// pin, the OS store.
    pub(crate) async fn upgrade_as<S>(
        &self,
        stream: S,
        host: &str,
        endpoint: &str,
        known: KnownCertificates,
        role: CertificateRole,
    ) -> Result<(TlsStream<S>, Vec<u8>), RdpError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let outcome = Arc::new(Mutex::new(None));
        let verifier = Verifier {
            endpoint: endpoint.to_owned(),
            check: self.0.check().clone(),
            known,
            role,
            outcome: outcome.clone(),
        };
        let mut config = self
            .0
            .check()
            .client_config(Arc::new(verifier))
            .map_err(|err| RdpError::Tls(err.to_string()))?;
        // CredSSP does not support TLS session resumption (MS-CSSP 3.1.5).
        config.resumption = Resumption::disabled();
        let name = ServerName::try_from(host.to_owned())
            .map_err(|err| RdpError::Tls(format!("invalid server name {host:?}: {err}")))?;
        let connected = TlsConnector::from(Arc::new(config))
            .connect(name, stream)
            .await;
        let refused = outcome
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let tls = match (connected, refused) {
            (_, Some(untrusted)) => return Err(RdpError::Untrusted(Box::new(untrusted))),
            (Err(err), None) => return Err(RdpError::Tls(err.to_string())),
            (Ok(tls), None) => tls,
        };
        let der = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .map(|cert| cert.as_ref().to_vec())
            .ok_or_else(|| RdpError::Tls("the server sent no certificate".into()))?;
        Ok((tls, der))
    }
}

/// The subject public key of a DER certificate (what CredSSP's public key binding uses).
pub(crate) fn public_key(der: &[u8]) -> Result<Vec<u8>, RdpError> {
    let cert = x509_cert::Certificate::from_der(der)
        .map_err(|err| RdpError::Tls(format!("unreadable server certificate: {err}")))?;
    cert.tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .map(<[u8]>::to_vec)
        .ok_or_else(|| RdpError::Tls("the server certificate has no public key".into()))
}

/// The verifier of one handshake: the pins as they were before it, so the handshake itself
/// never reads the pin file; a refusal is left in `outcome` for the prompt.
#[derive(Debug)]
struct Verifier {
    endpoint: String,
    check: CertificateCheck,
    known: KnownCertificates,
    role: CertificateRole,
    outcome: Arc<Mutex<Option<UntrustedCertificate>>>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let problem = match self.check.verify(
            &self.known,
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => return Ok(verified),
            Err(problem) => problem,
        };
        *self.outcome.lock().unwrap_or_else(PoisonError::into_inner) = Some(
            UntrustedCertificate::new(&self.endpoint, end_entity.as_ref(), problem, self.role),
        );
        Err(rustls::Error::General(format!(
            "the {} certificate is not trusted",
            self.role.noun()
        )))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.check.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.check.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.check.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::crypto;
    use tokio_rustls::rustls::pki_types::PrivateKeyDer;

    use super::*;

    use crate::pins::{Fingerprint, MemoryPinStore};

    const ENDPOINT: &str = "rdp.test:3389";

    /// A TLS server with a fresh self-signed certificate for `rdp.test`; returns the
    /// acceptor and the certificate's DER.
    fn server() -> (TlsAcceptor, Vec<u8>) {
        let key =
            rcgen::generate_simple_self_signed(vec!["rdp.test".to_owned()]).expect("certificate");
        let der = key.cert.der().to_vec();
        let config =
            ServerConfig::builder_with_provider(Arc::new(crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(der.clone())],
                    PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into()),
                )
                .expect("server config");
        (TlsAcceptor::from(Arc::new(config)), der)
    }

    /// Runs one handshake between `trust` and `acceptor`; on success echoes a byte through.
    async fn handshake(
        trust: &CertificateTrust,
        acceptor: TlsAcceptor,
    ) -> Result<Vec<u8>, RdpError> {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            if let Ok(mut tls) = acceptor.accept(server).await {
                let mut byte = [0];
                if tls.read_exact(&mut byte).await.is_ok() {
                    let _ = tls.write_all(&byte).await;
                    let _ = tls.flush().await;
                }
            }
        });
        let result = match trust.upgrade(client, "rdp.test", ENDPOINT).await {
            Ok((mut tls, der)) => {
                tls.write_all(b"x").await.expect("write");
                tls.flush().await.expect("flush");
                let mut byte = [0];
                tls.read_exact(&mut byte).await.expect("echo");
                Ok(der)
            }
            Err(err) => Err(err),
        };
        drop(server);
        result
    }

    #[tokio::test]
    async fn a_self_signed_certificate_without_a_pin_fails_closed() {
        let (acceptor, der) = server();
        let trust = CertificateTrust::pins_only(Arc::new(MemoryPinStore::default()));

        let Err(RdpError::Untrusted(untrusted)) = handshake(&trust, acceptor).await else {
            panic!("an unpinned self-signed certificate must be refused");
        };
        assert_eq!(untrusted.info.fingerprint, Fingerprint::of(&der));
        assert_eq!(untrusted.info.endpoint, ENDPOINT);
        assert!(
            untrusted.info.subject.contains("rcgen"),
            "{:?}",
            untrusted.info
        );
        assert!(matches!(untrusted.problem, TrustProblem::Unknown { .. }));
    }

    #[tokio::test]
    async fn the_os_store_does_not_vouch_for_a_self_signed_certificate() {
        let (acceptor, _) = server();
        let trust = CertificateTrust::new(Arc::new(MemoryPinStore::default()));
        assert!(matches!(
            handshake(&trust, acceptor).await,
            Err(RdpError::Untrusted(_))
        ));
    }

    #[tokio::test]
    async fn remembering_pins_the_certificate_and_the_next_handshake_passes() {
        let (acceptor, der) = server();
        let pins = Arc::new(MemoryPinStore::default());
        let trust = CertificateTrust::pins_only(pins.clone());
        let Err(RdpError::Untrusted(untrusted)) = handshake(&trust, acceptor.clone()).await else {
            panic!("refused first");
        };

        trust
            .decide(&untrusted, TrustDecision::AcceptAndStore)
            .await
            .expect("pin");

        assert_eq!(
            pins.pinned(ENDPOINT).expect("pins"),
            Some(Fingerprint::of(&der))
        );
        let presented = handshake(&trust, acceptor).await.expect("pinned: trusted");
        assert_eq!(presented, der);
        assert!(!public_key(&presented).expect("public key").is_empty());
    }

    #[tokio::test]
    async fn accept_once_trusts_it_for_this_trust_only_and_reject_fails() {
        let (acceptor, _) = server();
        let pins = Arc::new(MemoryPinStore::default());
        let trust = CertificateTrust::pins_only(pins.clone());
        let Err(RdpError::Untrusted(untrusted)) = handshake(&trust, acceptor.clone()).await else {
            panic!("refused first");
        };
        assert!(matches!(
            trust.decide(&untrusted, TrustDecision::Reject).await,
            Err(RdpError::CertificateRejected(CertificateRole::Server))
        ));

        trust
            .decide(&untrusted, TrustDecision::AcceptOnce)
            .await
            .expect("accept");

        assert!(handshake(&trust, acceptor.clone()).await.is_ok());
        assert_eq!(pins.pinned(ENDPOINT).expect("pins"), None, "not remembered");
        let fresh = CertificateTrust::pins_only(pins);
        assert!(handshake(&fresh, acceptor).await.is_err());
    }

    #[tokio::test]
    async fn accept_once_reaches_only_the_session_it_was_given_in() {
        let (acceptor, _) = server();
        let pins = Arc::new(MemoryPinStore::default());
        let shared = CertificateTrust::pins_only(pins.clone());
        let first = shared.scoped();
        let Err(RdpError::Untrusted(untrusted)) = handshake(&first, acceptor.clone()).await else {
            panic!("refused first");
        };
        first
            .decide(&untrusted, TrustDecision::AcceptOnce)
            .await
            .expect("accept");

        assert!(
            handshake(&first, acceptor.clone()).await.is_ok(),
            "a reconnect of the same session"
        );
        let second = shared.scoped();
        assert!(
            matches!(
                handshake(&second, acceptor.clone()).await,
                Err(RdpError::Untrusted(_))
            ),
            "another session to the same endpoint asks again"
        );
        assert!(handshake(&shared, acceptor).await.is_err());
        assert_eq!(pins.pinned(ENDPOINT).expect("pins"), None);

        shared.set_forbid_changed_update(true);
        assert!(first.0.forbid_changed_update() && second.0.forbid_changed_update());
    }

    #[tokio::test]
    async fn a_certificate_that_differs_from_the_pin_is_reported_as_changed() {
        let (acceptor, _) = server();
        let pins = Arc::new(MemoryPinStore::default());
        let old = Fingerprint::of(b"the certificate seen before");
        pins.pin(ENDPOINT, old).expect("pin");
        let trust = CertificateTrust::pins_only(pins);

        let Err(RdpError::Untrusted(untrusted)) = handshake(&trust, acceptor).await else {
            panic!("a changed certificate must be refused");
        };
        assert_eq!(untrusted.problem, TrustProblem::Changed { pinned: old });
    }

    #[tokio::test]
    async fn updating_a_changed_certificate_replaces_the_pin_and_later_sessions_do_not_ask() {
        let (acceptor, der) = server();
        let pins = Arc::new(MemoryPinStore::default());
        pins.pin(ENDPOINT, Fingerprint::of(b"the certificate seen before"))
            .expect("pin");
        let trust = CertificateTrust::pins_only(pins.clone());
        let Err(RdpError::Untrusted(untrusted)) = handshake(&trust, acceptor.clone()).await else {
            panic!("refused first");
        };

        trust
            .decide(&untrusted, TrustDecision::AcceptAndStore)
            .await
            .expect("update");

        assert_eq!(
            pins.pinned(ENDPOINT).expect("pins"),
            Some(Fingerprint::of(&der)),
            "the pin is replaced"
        );
        assert!(
            handshake(&trust, acceptor.clone()).await.is_ok(),
            "a reconnect in the same session"
        );
        let next_session = CertificateTrust::pins_only(pins);
        assert!(
            handshake(&next_session, acceptor).await.is_ok(),
            "the next session is not asked again"
        );
    }

    #[tokio::test]
    async fn the_admin_policy_refuses_to_update_a_changed_certificate_and_keeps_the_old_pin() {
        let (acceptor, _) = server();
        let pins = Arc::new(MemoryPinStore::default());
        let old = Fingerprint::of(b"the certificate seen before");
        pins.pin(ENDPOINT, old).expect("pin");
        let trust = CertificateTrust::pins_only(pins.clone()).with_forbid_changed_update(true);
        let Err(RdpError::Untrusted(untrusted)) = handshake(&trust, acceptor.clone()).await else {
            panic!("refused first");
        };

        for decision in [
            TrustDecision::AcceptAndStore,
            TrustDecision::AcceptOnce,
            TrustDecision::Reject,
        ] {
            assert!(
                matches!(
                    trust.decide(&untrusted, decision).await,
                    Err(RdpError::CertificateRejected(CertificateRole::Server))
                ),
                "{decision:?}"
            );
        }
        assert_eq!(pins.pinned(ENDPOINT).expect("pins"), Some(old));
        assert!(
            handshake(&trust, acceptor).await.is_err(),
            "a reconnect is refused too"
        );
    }

    #[tokio::test]
    async fn rejecting_or_accepting_once_a_changed_certificate_keeps_the_old_pin() {
        let (acceptor, _) = server();
        let pins = Arc::new(MemoryPinStore::default());
        let old = Fingerprint::of(b"the certificate seen before");
        pins.pin(ENDPOINT, old).expect("pin");
        let trust = CertificateTrust::pins_only(pins.clone());
        let Err(RdpError::Untrusted(untrusted)) = handshake(&trust, acceptor.clone()).await else {
            panic!("refused first");
        };

        for decision in [TrustDecision::Reject, TrustDecision::AcceptOnce] {
            assert!(
                matches!(
                    trust.decide(&untrusted, decision).await,
                    Err(RdpError::CertificateRejected(CertificateRole::Server))
                ),
                "{decision:?}"
            );
            assert_eq!(
                pins.pinned(ENDPOINT).expect("pins"),
                Some(old),
                "{decision:?}"
            );
            assert!(
                matches!(
                    handshake(&trust, acceptor.clone()).await,
                    Err(RdpError::Untrusted(_))
                ),
                "{decision:?}: still refused"
            );
        }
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

    #[tokio::test]
    async fn without_a_pin_a_certificate_the_os_store_vouches_for_is_trusted() {
        let (acceptor, der) = server();
        let pins = Arc::new(MemoryPinStore::default());
        let trust = CertificateTrust::with_os_store(pins.clone(), Arc::new(VouchingOsStore));

        assert_eq!(handshake(&trust, acceptor).await.expect("trusted"), der);
        assert_eq!(pins.pinned(ENDPOINT).expect("pins"), None, "nothing pinned");
    }

    #[tokio::test]
    async fn a_certificate_the_os_store_vouches_for_that_differs_from_the_pin_is_asked_about() {
        let (acceptor, der) = server();
        let pins = Arc::new(MemoryPinStore::default());
        let old = Fingerprint::of(b"the certificate seen before");
        pins.pin(ENDPOINT, old).expect("pin");
        let trust = CertificateTrust::with_os_store(pins.clone(), Arc::new(VouchingOsStore));

        let Err(RdpError::Untrusted(untrusted)) = handshake(&trust, acceptor.clone()).await else {
            panic!("a changed certificate must not be accepted silently");
        };
        assert_eq!(untrusted.problem, TrustProblem::Changed { pinned: old });
        assert_eq!(untrusted.info.fingerprint, Fingerprint::of(&der));

        for decision in [TrustDecision::Reject, TrustDecision::AcceptOnce] {
            assert!(
                matches!(
                    trust.decide(&untrusted, decision).await,
                    Err(RdpError::CertificateRejected(CertificateRole::Server))
                ),
                "{decision:?}"
            );
            assert_eq!(
                pins.pinned(ENDPOINT).expect("pins"),
                Some(old),
                "{decision:?}"
            );
            assert!(
                matches!(
                    handshake(&trust, acceptor.clone()).await,
                    Err(RdpError::Untrusted(_))
                ),
                "{decision:?}: still asked about"
            );
        }

        trust
            .decide(&untrusted, TrustDecision::AcceptAndStore)
            .await
            .expect("update");
        assert_eq!(
            pins.pinned(ENDPOINT).expect("pins"),
            Some(Fingerprint::of(&der)),
            "the pin is replaced"
        );
        let next_session = CertificateTrust::with_os_store(pins, Arc::new(VouchingOsStore));
        assert!(handshake(&next_session, acceptor).await.is_ok());
    }

    /// Reads fine, cannot write.
    struct ReadOnlyPins(Fingerprint);

    impl PinStore for ReadOnlyPins {
        fn pinned(&self, _: &str) -> Result<Option<Fingerprint>, crate::pins::PinError> {
            Ok(Some(self.0))
        }

        fn pin(&self, _: &str, _: Fingerprint) -> Result<(), crate::pins::PinError> {
            Err(crate::pins::PinError::Io {
                path: "certificates".into(),
                source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            })
        }
    }

    #[tokio::test]
    async fn a_failed_pin_replace_keeps_the_update_for_this_session_only() {
        let (acceptor, _) = server();
        let old = Fingerprint::of(b"the certificate seen before");
        let pins: Arc<dyn PinStore> = Arc::new(ReadOnlyPins(old));
        let trust = CertificateTrust::pins_only(pins.clone());
        let Err(RdpError::Untrusted(untrusted)) = handshake(&trust, acceptor.clone()).await else {
            panic!("refused first");
        };

        trust
            .decide(&untrusted, TrustDecision::AcceptAndStore)
            .await
            .expect("the decision holds even though the pin could not be written");

        assert!(
            handshake(&trust, acceptor.clone()).await.is_ok(),
            "this session"
        );
        let next_session = CertificateTrust::pins_only(pins);
        assert!(
            matches!(
                handshake(&next_session, acceptor).await,
                Err(RdpError::Untrusted(_))
            ),
            "the next session asks again"
        );
    }

    #[tokio::test]
    async fn an_unknown_certificate_whose_pin_cannot_be_written_still_errors() {
        let unknown = UntrustedCertificate {
            info: CertificateInfo::from_der(ENDPOINT, b"cert"),
            problem: TrustProblem::Unknown {
                reason: "self-signed".into(),
            },
            role: CertificateRole::Server,
        };
        let trust = CertificateTrust::pins_only(Arc::new(ReadOnlyPins(Fingerprint::of(b"x"))));
        assert!(matches!(
            trust.decide(&unknown, TrustDecision::AcceptAndStore).await,
            Err(RdpError::Pins(_))
        ));
    }
}
