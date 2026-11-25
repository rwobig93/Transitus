use std::time::Duration;

use tokio_rustls::rustls::CertificateError;
use transitus_core::storage::{FileLock, MemoryEndpointPins};

use super::*;

const ENDPOINT: &str = "host:21";

fn untrusted(problem: TrustProblem) -> UntrustedCertificate {
    UntrustedCertificate::new("Host:21", b"not a certificate", problem, ())
}

fn changed_from(pinned: &[u8]) -> TrustProblem {
    TrustProblem::Changed {
        pinned: Fingerprint::of(pinned),
    }
}

fn unknown() -> TrustProblem {
    TrustProblem::Unknown {
        reason: "self-signed".into(),
    }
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

fn os_store(vouches: bool) -> Arc<dyn ServerCertVerifier> {
    Arc::new(OsStore { vouches })
}

/// What `trust` makes of `der` presented by `host:21`: `None` when trusted.
fn verdict(trust: &CertificateTrust, der: &[u8]) -> Option<TrustProblem> {
    let name = ServerName::try_from("host").expect("name");
    let known = trust.known(ENDPOINT).expect("pins");
    let presented = CertificateDer::from(der.to_vec());
    trust
        .check()
        .verify(&known, &presented, &[], &name, &[], UnixTime::now())
        .err()
}

/// Reads fine, cannot write.
struct ReadOnlyPins(Option<Fingerprint>);

impl EndpointPinStore for ReadOnlyPins {
    fn pinned(&self, _: &str) -> Result<Option<Fingerprint>, PinError> {
        Ok(self.0)
    }

    fn pin(&self, _: &str, _: Fingerprint) -> Result<(), PinError> {
        Err(PinError::Io {
            path: "certificates".into(),
            source: io::Error::from(io::ErrorKind::PermissionDenied),
        })
    }
}

#[tokio::test]
async fn decisions_follow_the_problem() {
    let pins = Arc::new(MemoryEndpointPins::default());
    let trust = CertificateTrust::pins_only(pins.clone());
    let unknown = untrusted(unknown());
    let changed = untrusted(changed_from(b"old"));
    let fingerprint = unknown.info.fingerprint;

    assert!(matches!(
        trust.decide(&unknown, TrustDecision::Reject).await,
        Err(DecisionError::Rejected(()))
    ));
    assert!(matches!(
        trust.decide(&unknown, TrustDecision::Unavailable).await,
        Err(DecisionError::Rejected(()))
    ));
    assert!(matches!(
        trust.decide(&changed, TrustDecision::AcceptOnce).await,
        Err(DecisionError::Rejected(()))
    ));
    assert!(!trust.known(ENDPOINT).expect("pins").vouch_for(fingerprint));

    trust
        .decide(&unknown, TrustDecision::AcceptOnce)
        .await
        .expect("accepted");
    assert!(
        trust.known("HOST:21").expect("pins").vouch_for(fingerprint),
        "accepted for the endpoint whatever the host's case"
    );
    assert_eq!(
        pins.pinned(ENDPOINT).expect("read"),
        None,
        "once is not a pin"
    );

    trust
        .decide(&changed, TrustDecision::AcceptAndStore)
        .await
        .expect("pinned");
    assert_eq!(pins.pinned(ENDPOINT).expect("read"), Some(fingerprint));
}

#[test]
fn a_pin_restricts_the_endpoint_to_its_certificate() {
    let (pinned, other) = (b"pinned".as_slice(), b"ca issued".as_slice());
    for vouches in [true, false] {
        let pins = Arc::new(MemoryEndpointPins::default());
        pins.pin(ENDPOINT, Fingerprint::of(pinned)).expect("pin");
        let trust = CertificateTrust::with_os_store(pins, os_store(vouches));
        assert_eq!(verdict(&trust, pinned), None, "os store vouches: {vouches}");
        assert_eq!(
            verdict(&trust, other),
            Some(changed_from(pinned)),
            "os store vouches: {vouches}"
        );
    }
}

#[tokio::test]
async fn a_certificate_the_os_store_vouches_for_that_differs_from_the_pin_is_asked_about() {
    let (pinned, presented) = (b"pinned".as_slice(), b"ca issued".as_slice());
    let pins = Arc::new(MemoryEndpointPins::default());
    pins.pin(ENDPOINT, Fingerprint::of(pinned)).expect("pin");
    let trust = CertificateTrust::with_os_store(pins.clone(), os_store(true));
    let changed = changed_from(pinned);
    assert_eq!(verdict(&trust, presented), Some(changed.clone()));
    let certificate = UntrustedCertificate::new(ENDPOINT, presented, changed.clone(), ());

    for decision in [TrustDecision::Reject, TrustDecision::AcceptOnce] {
        assert!(
            matches!(
                trust.decide(&certificate, decision).await,
                Err(DecisionError::Rejected(()))
            ),
            "{decision:?}"
        );
        assert_eq!(
            pins.pinned(ENDPOINT).expect("read"),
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
        pins.pinned(ENDPOINT).expect("read"),
        Some(Fingerprint::of(presented)),
        "the pin is replaced"
    );
    assert_eq!(verdict(&trust, presented), None);
    let next_session = CertificateTrust::with_os_store(pins, os_store(true));
    assert_eq!(verdict(&next_session, presented), None);
}

#[test]
fn the_ladder_trusts_a_pin_match_refuses_a_mismatch_and_asks_the_os_store_only_without_a_pin() {
    let (pinned, other) = (Fingerprint::of(b"pinned"), Fingerprint::of(b"other"));
    let os_must_not_run = || -> Result<(), String> { panic!("a pin decides alone") };

    let known = KnownCertificates::from_pin(Some(pinned));
    assert_eq!(known.check(pinned, os_must_not_run), Ok(()), "match");
    assert_eq!(
        known.check(other, os_must_not_run),
        Err(TrustProblem::Changed { pinned }),
        "a mismatch is a change even when the OS store would vouch"
    );

    let first_sight = KnownCertificates::from_pin(None);
    assert_eq!(
        first_sight.check(other, || Ok(())),
        Ok(()),
        "OS store vouches"
    );
    assert_eq!(
        first_sight.check(other, || Err("self-signed".into())),
        Err(TrustProblem::Unknown {
            reason: "self-signed".into()
        }),
        "first sight without the OS store"
    );
}

#[test]
fn without_a_pin_the_os_store_decides() {
    let pins: Arc<dyn EndpointPinStore> = Arc::new(MemoryEndpointPins::default());
    let vouching = CertificateTrust::with_os_store(pins.clone(), os_store(true));
    assert_eq!(verdict(&vouching, b"ca issued"), None);
    let refusing = CertificateTrust::with_os_store(pins.clone(), os_store(false));
    let reason = CertificateError::UnknownIssuer;
    assert_eq!(
        verdict(&refusing, b"self-signed"),
        Some(TrustProblem::Unknown {
            reason: rustls::Error::InvalidCertificate(reason).to_string()
        })
    );
    assert_eq!(
        verdict(&CertificateTrust::pins_only(pins), b"self-signed"),
        Some(TrustProblem::Unknown {
            reason: "no trusted certificate store is in use".into()
        }),
        "without an OS store nothing unpinned is trusted"
    );
}

#[tokio::test]
async fn accept_once_reaches_only_the_session_it_was_given_in() {
    let pins = Arc::new(MemoryEndpointPins::default());
    let shared = CertificateTrust::pins_only(pins.clone());
    let first = shared.scoped();
    let certificate = untrusted(unknown());
    first
        .decide(&certificate, TrustDecision::AcceptOnce)
        .await
        .expect("accept");

    assert_eq!(verdict(&first, b"not a certificate"), None, "this session");
    let second = shared.scoped();
    assert_eq!(
        verdict(&second, b"not a certificate"),
        Some(TrustProblem::Unknown {
            reason: "no trusted certificate store is in use".into()
        }),
        "another session to the same endpoint asks again"
    );
    assert!(verdict(&shared, b"not a certificate").is_some());
    assert_eq!(pins.pinned(ENDPOINT).expect("pins"), None);

    shared.set_forbid_changed_update(true);
    assert!(first.forbid_changed_update() && second.forbid_changed_update());
}

#[tokio::test]
async fn the_admin_policy_refuses_to_update_a_changed_certificate_and_keeps_the_old_pin() {
    let pins = Arc::new(MemoryEndpointPins::default());
    let old = Fingerprint::of(b"the certificate seen before");
    pins.pin(ENDPOINT, old).expect("pin");
    let trust = CertificateTrust::pins_only(pins.clone()).with_forbid_changed_update(true);
    let changed =
        UntrustedCertificate::new(ENDPOINT, b"new", TrustProblem::Changed { pinned: old }, ());

    for decision in [
        TrustDecision::AcceptAndStore,
        TrustDecision::AcceptOnce,
        TrustDecision::Reject,
    ] {
        assert!(
            matches!(
                trust.decide(&changed, decision).await,
                Err(DecisionError::Rejected(()))
            ),
            "{decision:?}"
        );
    }
    assert_eq!(pins.pinned(ENDPOINT).expect("pins"), Some(old));
    assert!(
        verdict(&trust, b"new").is_some(),
        "a reconnect is refused too"
    );
}

#[tokio::test]
async fn the_admin_policy_can_turn_on_after_the_trust_was_built() {
    let pins = Arc::new(MemoryEndpointPins::default());
    let old = Fingerprint::of(b"the certificate seen before");
    pins.pin(ENDPOINT, old).expect("pin");
    let trust = CertificateTrust::pins_only(pins.clone());
    let changed =
        UntrustedCertificate::new(ENDPOINT, b"new", TrustProblem::Changed { pinned: old }, ());

    trust.set_forbid_changed_update(true);
    assert!(matches!(
        trust.decide(&changed, TrustDecision::AcceptAndStore).await,
        Err(DecisionError::Rejected(()))
    ));
    assert_eq!(pins.pinned(ENDPOINT).expect("pins"), Some(old));

    trust.set_forbid_changed_update(false);
    trust
        .decide(&changed, TrustDecision::AcceptAndStore)
        .await
        .expect("the update is allowed again");
    assert_eq!(
        pins.pinned(ENDPOINT).expect("pins"),
        Some(Fingerprint::of(b"new"))
    );
}

#[tokio::test]
async fn the_admin_policy_does_not_affect_an_unknown_certificate() {
    let pins = Arc::new(MemoryEndpointPins::default());
    let trust = CertificateTrust::pins_only(pins.clone()).with_forbid_changed_update(true);

    trust
        .decide(&untrusted(unknown()), TrustDecision::AcceptAndStore)
        .await
        .expect("remember");

    assert_eq!(
        pins.pinned(ENDPOINT).expect("pins"),
        Some(Fingerprint::of(b"not a certificate"))
    );
}

#[tokio::test]
async fn a_failed_pin_replace_keeps_the_update_for_this_session_only() {
    let old = Fingerprint::of(b"the certificate seen before");
    let pins: Arc<dyn EndpointPinStore> = Arc::new(ReadOnlyPins(Some(old)));
    let trust = CertificateTrust::pins_only(pins.clone());
    let changed =
        UntrustedCertificate::new(ENDPOINT, b"new", TrustProblem::Changed { pinned: old }, ());

    trust
        .decide(&changed, TrustDecision::AcceptAndStore)
        .await
        .expect("the decision holds even though the pin could not be written");

    assert_eq!(verdict(&trust, b"new"), None, "this session");
    let next_session = CertificateTrust::pins_only(pins);
    assert_eq!(
        verdict(&next_session, b"new"),
        Some(TrustProblem::Changed { pinned: old }),
        "the next session asks again"
    );
}

#[tokio::test]
async fn an_unknown_certificate_whose_pin_cannot_be_written_still_errors() {
    let trust = CertificateTrust::pins_only(Arc::new(ReadOnlyPins(None)));
    assert!(matches!(
        trust
            .decide(&untrusted(unknown()), TrustDecision::AcceptAndStore)
            .await,
        Err(DecisionError::Pins(_))
    ));
    assert!(
        verdict(&trust, b"not a certificate").is_some(),
        "nothing was accepted"
    );
}

#[tokio::test]
async fn the_role_is_kept_for_the_rejection() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Gateway;

    let trust = CertificateTrust::pins_only(Arc::new(MemoryEndpointPins::default()));
    let certificate = UntrustedCertificate::new(ENDPOINT, b"x", unknown(), Gateway);
    assert!(matches!(
        trust.decide(&certificate, TrustDecision::Reject).await,
        Err(DecisionError::Rejected(Gateway))
    ));
    assert_eq!(
        certificate.to_string(),
        "the certificate of host:21 is not trusted"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_held_pin_lock_delays_only_the_decision_not_the_runtime() {
    let dir = tempfile::tempdir().expect("temp dir");
    let lock_dir = dir.path().join("pins");
    std::fs::create_dir_all(&lock_dir).expect("pin directory");
    let path = lock_dir.join("certificates");
    let trust = CertificateTrust::pins_only(Arc::new(FilePins(EndpointPinFile::new(
        &path,
        "# test pins\n",
    ))));
    let unknown = untrusted(unknown());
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
        EndpointPinFile::new(&path, "# test pins\n")
            .pinned(ENDPOINT)
            .expect("pins"),
        Some(unknown.info.fingerprint)
    );
}

struct FilePins(EndpointPinFile);

impl EndpointPinStore for FilePins {
    fn pinned(&self, endpoint: &str) -> Result<Option<Fingerprint>, PinError> {
        self.0.pinned(endpoint)
    }

    fn pin(&self, endpoint: &str, fingerprint: Fingerprint) -> Result<(), PinError> {
        self.0.pin(endpoint, fingerprint)
    }
}
