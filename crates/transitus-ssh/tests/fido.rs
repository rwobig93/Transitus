//! FIDO security key (`sk-*`) signing: hardware-free tests through a software CTAP2
//! authenticator plugged in via `FidoAuthenticator`, end to end against the in-process russh
//! server (which verifies `sk-*` signatures with ssh-key's `PROTOCOL.u2f` verifier), plus a
//! hand-parsed check of the signature blob layout. Real-device tests are `#[ignore]`d and
//! gated on environment variables (see the bottom of this file).

mod common;

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use p256::ecdsa::signature::Signer as _;
use russh::MethodKind;
use russh::keys::signature::Verifier as _;
use russh::keys::ssh_key::private::{EcdsaKeypair, Ed25519Keypair, KeypairData};
use russh::keys::ssh_key::public::{EcdsaPublicKey, KeyData};
use russh::keys::ssh_key::sha2::{Digest, Sha256};
use russh::keys::ssh_key::{EcdsaCurve, Signature};
use russh::keys::{Algorithm, PrivateKey};
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_core::storage::FileLock;
use transitus_ssh::BoxFuture;
use transitus_ssh::auth::{AuthMethodKind, AuthOrder, AuthRegistry};
use transitus_ssh::client::SshClient;
use transitus_ssh::credentials::{CredentialError, CredentialProvider};
use transitus_ssh::fido::{
    AUTH_DATA_USER_PRESENT, AUTH_DATA_USER_VERIFIED, AssertionRequest, AssertionResponse,
    CounterStore, DEFAULT_APPLICATION, FidoAuthenticator, FidoError, FidoKeySource, FidoKeySpec,
    FidoSigner, FileCounterStore, MemoryCounterStore, ResidentKey, SK_RESIDENT_KEY,
    SK_USER_PRESENCE_REQUIRED, SK_USER_VERIFICATION_REQUIRED, SkAlgorithm, SkKey,
    list_resident_keys, sk_public_key,
};
use transitus_ssh::prompt::{AuthPrompter, NoPrompter, PromptKind, PromptRequest, PromptResponse};
use transitus_ssh::signer::{SignerContext, SshSigner};
use transitus_vault::EntryKind;

enum SoftKey {
    Ed25519(Ed25519Keypair),
    P256(p256::ecdsa::SigningKey),
}

struct SoftCredential {
    application: String,
    key: SoftKey,
    raw_public: Vec<u8>,
    algorithm: SkAlgorithm,
    resident: Option<(String, bool)>,
}

/// Behavior switches for failure-path tests.
#[derive(Default)]
struct Quirks {
    /// Always report this counter instead of an increasing one (replay / clone).
    fixed_counter: Option<u32>,
    /// Omit the user-presence flag.
    no_user_presence: bool,
    /// Never set the user-verified flag, even after a correct PIN.
    no_user_verification: bool,
    /// Demand a PIN for every assertion (an `alwaysUv` authenticator).
    always_pin: bool,
    /// Never answer (waits for a touch that does not come).
    hang: bool,
    /// Sign with an unrelated key.
    wrong_key: bool,
    /// Answer the first wrong PIN with the block that lasts until the key is unplugged.
    pin_auth_blocked: bool,
}

/// CTAP2 authenticator in software: builds authenticator data and signs
/// `authenticatorData || sha256(message)` exactly like a security key.
struct SoftAuthenticator {
    credentials: Mutex<HashMap<Vec<u8>, SoftCredential>>,
    counter: AtomicU32,
    pin: &'static str,
    quirks: Quirks,
    seen_pins: Mutex<Vec<Option<String>>>,
    assertions: AtomicUsize,
}

impl SoftAuthenticator {
    fn new(quirks: Quirks) -> Arc<Self> {
        Arc::new(Self {
            credentials: Mutex::default(),
            counter: AtomicU32::new(0),
            pin: "1234",
            quirks,
            seen_pins: Mutex::default(),
            assertions: AtomicUsize::new(0),
        })
    }

    /// Creates a credential (like `ssh-keygen -t ed25519-sk`) and returns its key.
    fn enroll(&self, algorithm: SkAlgorithm, application: &str, flags: u8) -> SkKey {
        self.enroll_with(algorithm, application, flags, None)
    }

    fn enroll_resident(&self, algorithm: SkAlgorithm, application: &str, user: &str, uv: bool) {
        self.enroll_with(
            algorithm,
            application,
            SK_USER_PRESENCE_REQUIRED | SK_RESIDENT_KEY,
            Some((user.to_owned(), uv)),
        );
    }

    fn enroll_with(
        &self,
        algorithm: SkAlgorithm,
        application: &str,
        flags: u8,
        resident: Option<(String, bool)>,
    ) -> SkKey {
        let (key, raw_public) = soft_key(algorithm);
        let public = sk_public_key(algorithm, &raw_public, application).unwrap();
        let mut credentials = self.credentials.lock().unwrap();
        let key_handle = format!("handle-{}", credentials.len()).into_bytes();
        credentials.insert(
            key_handle.clone(),
            SoftCredential {
                application: application.to_owned(),
                key,
                raw_public,
                algorithm,
                resident,
            },
        );
        SkKey::new(public, key_handle, flags, format!("soft-{algorithm:?}")).unwrap()
    }

    fn assertion(&self, request: &AssertionRequest<'_>) -> Result<AssertionResponse, FidoError> {
        self.assertions.fetch_add(1, Ordering::SeqCst);
        self.seen_pins
            .lock()
            .unwrap()
            .push(request.pin.map(|pin| pin.expose_secret().clone()));
        let credentials = self.credentials.lock().unwrap();
        let credential = credentials
            .get(request.key_handle)
            .filter(|credential| credential.application == request.application)
            .ok_or(FidoError::NoCredential)?;
        let verified = match request.pin {
            Some(pin) if pin.expose_secret() == self.pin => true,
            Some(_) if self.quirks.pin_auth_blocked => return Err(FidoError::PinAuthBlocked),
            Some(_) => return Err(FidoError::PinInvalid),
            None if self.quirks.always_pin || request.user_verification => {
                return Err(FidoError::PinRequired);
            }
            None => false,
        };
        let counter = self
            .quirks
            .fixed_counter
            .unwrap_or_else(|| self.counter.fetch_add(1, Ordering::SeqCst) + 1);
        let mut flags = 0;
        if !self.quirks.no_user_presence {
            flags |= AUTH_DATA_USER_PRESENT;
        }
        if verified && !self.quirks.no_user_verification {
            flags |= AUTH_DATA_USER_VERIFIED;
        }
        let authenticator_data = auth_data(&credential.application, flags, counter);
        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(&Sha256::digest(request.message));
        let signature = if self.quirks.wrong_key {
            sign(&soft_key(credential.algorithm).0, &signed)
        } else {
            sign(&credential.key, &signed)
        };
        Ok(AssertionResponse {
            authenticator_data,
            signature,
        })
    }
}

impl FidoAuthenticator for SoftAuthenticator {
    fn label(&self) -> String {
        "soft key".into()
    }

    fn get_assertion<'a>(
        &'a self,
        request: &'a AssertionRequest<'a>,
    ) -> BoxFuture<'a, Result<AssertionResponse, FidoError>> {
        if self.quirks.hang {
            return Box::pin(std::future::pending());
        }
        let result = self.assertion(request);
        Box::pin(async move { result })
    }

    fn resident_keys<'a>(
        &'a self,
        pin: Option<&'a Secret<String>>,
    ) -> BoxFuture<'a, Result<Vec<ResidentKey>, FidoError>> {
        let result = match pin {
            None => Err(FidoError::PinRequired),
            Some(pin) if pin.expose_secret() != self.pin => Err(FidoError::PinInvalid),
            Some(_) => Ok(self
                .credentials
                .lock()
                .unwrap()
                .iter()
                .filter_map(|(handle, credential)| {
                    let (user, uv) = credential.resident.clone()?;
                    Some(
                        ResidentKey::new(
                            credential.algorithm,
                            &credential.raw_public,
                            credential.application.clone(),
                            "",
                            user.clone(),
                            user,
                            handle.clone(),
                            uv,
                            "soft key",
                        )
                        .unwrap(),
                    )
                })
                .collect()),
        };
        Box::pin(async move { result })
    }
}

fn soft_key(algorithm: SkAlgorithm) -> (SoftKey, Vec<u8>) {
    match algorithm {
        SkAlgorithm::Ed25519 => {
            let key = ed25519_key();
            let keypair = key.key_data().ed25519().unwrap().clone();
            let raw = keypair.public.0.to_vec();
            (SoftKey::Ed25519(keypair), raw)
        }
        SkAlgorithm::EcdsaP256 => {
            let key = ecdsa_p256_key();
            let Some(EcdsaKeypair::NistP256 { private, public }) = key.key_data().ecdsa() else {
                unreachable!()
            };
            let signing = p256::ecdsa::SigningKey::from_slice(private.as_slice()).unwrap();
            (SoftKey::P256(signing), public.as_bytes().to_vec())
        }
    }
}

fn sign(key: &SoftKey, data: &[u8]) -> Vec<u8> {
    match key {
        SoftKey::Ed25519(keypair) => {
            let signature: Signature = keypair.try_sign(data).unwrap();
            signature.as_bytes().to_vec()
        }
        SoftKey::P256(signing) => {
            let signature: p256::ecdsa::Signature = signing.sign(data);
            signature.to_der().as_bytes().to_vec()
        }
    }
}

fn auth_data(application: &str, flags: u8, counter: u32) -> Vec<u8> {
    let mut data = Sha256::digest(application.as_bytes()).to_vec();
    data.push(flags);
    data.extend_from_slice(&counter.to_be_bytes());
    data
}

#[derive(Clone, Copy)]
enum Touch {
    /// The notice stays open until the signer drops it.
    Pending,
    Cancel,
}

/// Answers PIN prompts from a script and holds touch notices open (or cancels them); records
/// every request.
struct FidoPrompter {
    pins: Mutex<VecDeque<&'static str>>,
    touch: Touch,
    seen: Mutex<Vec<PromptRequest>>,
}

impl FidoPrompter {
    fn new(pins: Vec<&'static str>, touch: Touch) -> Arc<Self> {
        Arc::new(Self {
            pins: Mutex::new(pins.into()),
            touch,
            seen: Mutex::default(),
        })
    }

    /// `(kind, attempt, field count)` of every prompt seen.
    fn summary(&self) -> Vec<(PromptKind, u32, usize)> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|request| (request.kind.clone(), request.attempt, request.fields.len()))
            .collect()
    }
}

impl AuthPrompter for FidoPrompter {
    fn prompt<'a>(&'a self, request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse> {
        self.seen.lock().unwrap().push(request.clone());
        match request.kind {
            PromptKind::Touch { .. } => match self.touch {
                Touch::Pending => Box::pin(std::future::pending()),
                Touch::Cancel => Box::pin(async { PromptResponse::Cancelled }),
            },
            _ => {
                let answer = self.pins.lock().unwrap().pop_front();
                Box::pin(async move {
                    match answer {
                        Some(pin) => PromptResponse::Answers(vec![Secret::new(pin.to_owned())]),
                        None => PromptResponse::Cancelled,
                    }
                })
            }
        }
    }
}

fn pin_kind() -> PromptKind {
    PromptKind::Pin {
        device_label: "soft key".into(),
    }
}

fn touch_kind() -> PromptKind {
    PromptKind::Touch {
        device_label: "soft key".into(),
    }
}

fn signer(
    authenticator: &Arc<SoftAuthenticator>,
    keys: impl IntoIterator<Item = SkKey>,
    counters: Arc<dyn CounterStore>,
) -> FidoSigner {
    FidoSigner::new(
        keys.into_iter()
            .map(|key| FidoKeySpec::new(FidoKeySource::Loaded(key)))
            .collect(),
        authenticator.clone(),
        counters,
    )
}

fn context(prompter: &dyn AuthPrompter) -> SignerContext<'_> {
    SignerContext {
        host: "server.example",
        port: 22,
        username: "alice",
        prompter,
    }
}

async fn sign_once(
    signer: &FidoSigner,
    key: &SkKey,
    prompter: &dyn AuthPrompter,
    message: &[u8],
) -> Result<Vec<u8>, FidoError> {
    bounded(signer.sign_message(&context(prompter), key, message)).await
}

async fn authenticate(
    server: &TestServer,
    signer: Arc<FidoSigner>,
    prompter: Arc<dyn AuthPrompter>,
) -> Result<transitus_ssh::auth::AuthSuccess, transitus_ssh::error::SshError> {
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry.register_signer(signer);
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .expect("connect");
    bounded(client.authenticate(&registry, prompter)).await
}

/// Reads an SSH `string` from the front of `data`.
fn take_string<'a>(data: &mut &'a [u8]) -> &'a [u8] {
    let len = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
    let (value, rest) = data[4..].split_at(len);
    *data = rest;
    value
}

#[tokio::test]
async fn sk_keys_authenticate_end_to_end_against_the_server() {
    for (algorithm, wire_name) in [
        (SkAlgorithm::Ed25519, "sk-ssh-ed25519@openssh.com"),
        (SkAlgorithm::EcdsaP256, "sk-ecdsa-sha2-nistp256@openssh.com"),
    ] {
        let authenticator = SoftAuthenticator::new(Quirks::default());
        let key = authenticator.enroll(algorithm, DEFAULT_APPLICATION, SK_USER_PRESENCE_REQUIRED);
        let server = TestServer::start(Behavior {
            methods: vec![MethodKind::PublicKey],
            keys: vec![key.public_key().clone()],
            ..Behavior::default()
        })
        .await;
        let signer = Arc::new(signer(
            &authenticator,
            [key],
            Arc::new(MemoryCounterStore::new()),
        ));
        let prompter = FidoPrompter::new(Vec::new(), Touch::Pending);

        let success = authenticate(&server, signer, prompter.clone())
            .await
            .unwrap_or_else(|err| panic!("{wire_name}: {err}; server log: {:?}", server.log()));

        assert_eq!(success.method, AuthMethodKind::PublicKey);
        // The server verified the sk signature before accepting (russh only calls
        // `auth_publickey` after signature verification).
        assert_eq!(
            server.log_with("auth:publickey:"),
            [format!("auth:publickey:{wire_name}")]
        );
        assert_eq!(authenticator.assertions.load(Ordering::SeqCst), 1);
        assert_eq!(prompter.summary(), [(touch_kind(), 1, 0)]);
    }
}

#[tokio::test]
async fn signature_blob_follows_protocol_u2f_layout() {
    // Independent of ssh-key's sk encoder/verifier: parse the blob by hand and verify the
    // inner signature as a plain Ed25519/ECDSA signature over
    // sha256(application) || flags || counter || sha256(message).
    for algorithm in [SkAlgorithm::Ed25519, SkAlgorithm::EcdsaP256] {
        let authenticator = SoftAuthenticator::new(Quirks::default());
        let key = authenticator.enroll(algorithm, "ssh:work", SK_USER_PRESENCE_REQUIRED);
        let signer = signer(
            &authenticator,
            [key.clone()],
            Arc::new(MemoryCounterStore::new()),
        );
        let message = b"session id || userauth request";

        let blob = sign_once(&signer, &key, &NoPrompter, message)
            .await
            .unwrap();

        let mut rest = blob.as_slice();
        let name = take_string(&mut rest);
        let inner = take_string(&mut rest);
        assert_eq!(
            rest.len(),
            5,
            "byte flags || uint32 counter follow the signature"
        );
        let (flags, counter) = (rest[0], u32::from_be_bytes(rest[1..5].try_into().unwrap()));
        assert_eq!(flags, AUTH_DATA_USER_PRESENT);
        assert_eq!(counter, 1);

        let mut signed = Sha256::digest(b"ssh:work").to_vec();
        signed.push(flags);
        signed.extend_from_slice(&counter.to_be_bytes());
        signed.extend_from_slice(&Sha256::digest(message));
        match (algorithm, key.public_key().key_data()) {
            (SkAlgorithm::Ed25519, KeyData::SkEd25519(sk)) => {
                assert_eq!(name, b"sk-ssh-ed25519@openssh.com");
                assert_eq!(inner.len(), 64);
                let plain = KeyData::Ed25519(*sk.public_key());
                let signature = Signature::new(Algorithm::Ed25519, inner.to_vec()).unwrap();
                plain
                    .verify(&signed, &signature)
                    .expect("plain Ed25519 verification");
            }
            (SkAlgorithm::EcdsaP256, KeyData::SkEcdsaSha2NistP256(sk)) => {
                assert_eq!(name, b"sk-ecdsa-sha2-nistp256@openssh.com");
                // Inner signature is `mpint r || mpint s`, not DER.
                let mut mpints = inner;
                let r = take_string(&mut mpints);
                let s = take_string(&mut mpints);
                assert!(mpints.is_empty() && r.len() <= 33 && s.len() <= 33);
                let plain = KeyData::Ecdsa(EcdsaPublicKey::NistP256(*sk.ec_point()));
                let signature = Signature::new(
                    Algorithm::Ecdsa {
                        curve: EcdsaCurve::NistP256,
                    },
                    inner.to_vec(),
                )
                .unwrap();
                plain
                    .verify(&signed, &signature)
                    .expect("plain ECDSA verification");
            }
            other => panic!("unexpected key {other:?}"),
        }
    }
}

#[tokio::test]
async fn a_counter_that_does_not_increase_is_rejected() {
    let authenticator = SoftAuthenticator::new(Quirks {
        fixed_counter: Some(7),
        ..Quirks::default()
    });
    let key = authenticator.enroll(
        SkAlgorithm::Ed25519,
        DEFAULT_APPLICATION,
        SK_USER_PRESENCE_REQUIRED,
    );
    let counters = Arc::new(MemoryCounterStore::new());
    let signer = signer(&authenticator, [key.clone()], counters.clone());

    sign_once(&signer, &key, &NoPrompter, b"first")
        .await
        .unwrap();
    let second = sign_once(&signer, &key, &NoPrompter, b"second").await;

    assert_eq!(
        second,
        Err(FidoError::CounterNotIncreasing {
            previous: 7,
            current: 7
        })
    );
    assert_eq!(counters.last(&key.credential_id()), Some(7));
}

#[tokio::test]
async fn replayed_counter_fails_authentication_on_the_next_connection() {
    let authenticator = SoftAuthenticator::new(Quirks {
        fixed_counter: Some(42),
        ..Quirks::default()
    });
    let key = authenticator.enroll(
        SkAlgorithm::EcdsaP256,
        DEFAULT_APPLICATION,
        SK_USER_PRESENCE_REQUIRED,
    );
    let server = TestServer::start(Behavior {
        methods: vec![MethodKind::PublicKey],
        keys: vec![key.public_key().clone()],
        ..Behavior::default()
    })
    .await;
    // One counter store shared by both sessions, as the application does.
    let counters: Arc<dyn CounterStore> = Arc::new(MemoryCounterStore::new());
    let first = Arc::new(signer(&authenticator, [key.clone()], counters.clone()));
    let second = Arc::new(signer(&authenticator, [key], counters));

    authenticate(&server, first, Arc::new(NoPrompter))
        .await
        .expect("first connection");
    let err = authenticate(&server, second, Arc::new(NoPrompter))
        .await
        .expect_err("replayed counter must not authenticate");

    assert!(!err.to_string().is_empty());
    assert_eq!(
        server.log_with("auth:publickey:").len(),
        1,
        "the second signature is never sent"
    );
}

/// Answers like the wrapped authenticator but holds each response back for longer the earlier
/// the request arrived, so unserialized signatures would finish in reverse counter order.
struct SlowAuthenticator(Arc<SoftAuthenticator>);

impl FidoAuthenticator for SlowAuthenticator {
    fn label(&self) -> String {
        self.0.label()
    }

    fn get_assertion<'a>(
        &'a self,
        request: &'a AssertionRequest<'a>,
    ) -> BoxFuture<'a, Result<AssertionResponse, FidoError>> {
        let result = self.0.assertion(request);
        let arrived = self.0.assertions.load(Ordering::SeqCst) as u64;
        let delay = std::time::Duration::from_millis(5 * 11u64.saturating_sub(arrived));
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            result
        })
    }

    fn resident_keys<'a>(
        &'a self,
        pin: Option<&'a Secret<String>>,
    ) -> BoxFuture<'a, Result<Vec<ResidentKey>, FidoError>> {
        self.0.resident_keys(pin)
    }
}

#[tokio::test]
async fn concurrent_signatures_with_one_key_record_counters_in_device_order() {
    let authenticator = SoftAuthenticator::new(Quirks::default());
    let key = authenticator.enroll(
        SkAlgorithm::Ed25519,
        DEFAULT_APPLICATION,
        SK_USER_PRESENCE_REQUIRED,
    );
    let counters = Arc::new(MemoryCounterStore::new());
    let signer = FidoSigner::new(
        vec![FidoKeySpec::new(FidoKeySource::Loaded(key.clone()))],
        Arc::new(SlowAuthenticator(authenticator.clone())),
        counters.clone(),
    );

    let messages: Vec<String> = (0..10).map(|n| format!("message {n}")).collect();
    let context = context(&NoPrompter);
    let results =
        bounded(futures::future::join_all(messages.iter().map(|message| {
            signer.sign_message(&context, &key, message.as_bytes())
        })))
        .await;

    let failures: Vec<_> = results
        .iter()
        .filter_map(|result| result.as_ref().err())
        .collect();
    assert!(
        failures.is_empty(),
        "a later counter finishing first must not make an earlier signature look like a replay: {failures:?}"
    );
    assert_eq!(authenticator.assertions.load(Ordering::SeqCst), 10);
    assert_eq!(counters.last(&key.credential_id()), Some(10));
}

#[tokio::test]
async fn counters_in_the_file_store_catch_a_replay_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let authenticator = SoftAuthenticator::new(Quirks {
        fixed_counter: Some(42),
        ..Quirks::default()
    });
    let key = authenticator.enroll(
        SkAlgorithm::Ed25519,
        DEFAULT_APPLICATION,
        SK_USER_PRESENCE_REQUIRED,
    );
    let first = signer(
        &authenticator,
        [key.clone()],
        Arc::new(FileCounterStore::new(dir.path())),
    );
    sign_once(&first, &key, &NoPrompter, b"before restart")
        .await
        .unwrap();

    // A new process: fresh signer and store over the same data directory.
    let second = signer(
        &authenticator,
        [key.clone()],
        Arc::new(FileCounterStore::new(dir.path())),
    );
    assert_eq!(
        sign_once(&second, &key, &NoPrompter, b"after restart").await,
        Err(FidoError::CounterNotIncreasing {
            previous: 42,
            current: 42
        })
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_held_counter_file_lock_delays_only_the_signature_not_the_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let authenticator = SoftAuthenticator::new(Quirks::default());
    let key = authenticator.enroll(
        SkAlgorithm::Ed25519,
        DEFAULT_APPLICATION,
        SK_USER_PRESENCE_REQUIRED,
    );
    let counters = Arc::new(FileCounterStore::new(dir.path()));
    let store_dir = counters.path().parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&store_dir).unwrap();
    let signer = signer(&authenticator, [key.clone()], counters.clone());
    let other_instance = FileLock::acquire_timeout(&store_dir, Duration::from_secs(1)).unwrap();

    let mut signing = Box::pin(sign_once(&signer, &key, &NoPrompter, b"held"));
    assert_pending_while_ticking(&mut signing, 5).await;
    drop(other_instance);

    signing.await.unwrap();
    assert!(
        std::fs::read_to_string(counters.path())
            .unwrap()
            .ends_with(" 1\n"),
        "the counter was recorded once the lock was free"
    );
}

/// The auth-adapter fix (a signer error completes the exchange with a placeholder instead
/// of wedging russh) must hold for `sk-*` keys, whose signature blobs carry extra fields.
#[tokio::test]
async fn a_security_key_that_fails_to_sign_is_skipped_and_the_next_key_signs() {
    for failing in [SkAlgorithm::Ed25519, SkAlgorithm::EcdsaP256] {
        let authenticator = SoftAuthenticator::new(Quirks::default());
        let broken = authenticator.enroll(failing, DEFAULT_APPLICATION, SK_USER_PRESENCE_REQUIRED);
        let working = authenticator.enroll(
            SkAlgorithm::Ed25519,
            "ssh:second",
            SK_USER_PRESENCE_REQUIRED,
        );
        // The authenticator no longer knows the first key's handle: its assertion fails.
        authenticator
            .credentials
            .lock()
            .unwrap()
            .remove(broken.key_handle());
        let server = TestServer::start(Behavior {
            methods: vec![MethodKind::PublicKey],
            keys: vec![broken.public_key().clone(), working.public_key().clone()],
            ..Behavior::default()
        })
        .await;
        let signer = Arc::new(signer(
            &authenticator,
            [broken, working],
            Arc::new(MemoryCounterStore::new()),
        ));

        let success = authenticate(&server, signer, Arc::new(NoPrompter))
            .await
            .unwrap_or_else(|err| panic!("{failing:?}: {err}; server log: {:?}", server.log()));

        assert_eq!(success.method, AuthMethodKind::PublicKey);
        assert_eq!(
            server.log_with("auth:publickey:"),
            ["auth:publickey:sk-ssh-ed25519@openssh.com"],
            "only the working key authenticates"
        );
    }
}

#[tokio::test]
async fn missing_presence_or_verification_flags_are_rejected() {
    let authenticator = SoftAuthenticator::new(Quirks {
        no_user_presence: true,
        ..Quirks::default()
    });
    let key = authenticator.enroll(
        SkAlgorithm::Ed25519,
        DEFAULT_APPLICATION,
        SK_USER_PRESENCE_REQUIRED,
    );
    let signer_up = signer(
        &authenticator,
        [key.clone()],
        Arc::new(MemoryCounterStore::new()),
    );
    assert_eq!(
        sign_once(&signer_up, &key, &NoPrompter, b"m").await,
        Err(FidoError::UserPresenceMissing)
    );

    let authenticator = SoftAuthenticator::new(Quirks {
        no_user_verification: true,
        ..Quirks::default()
    });
    let key = authenticator.enroll(
        SkAlgorithm::Ed25519,
        DEFAULT_APPLICATION,
        SK_USER_PRESENCE_REQUIRED | SK_USER_VERIFICATION_REQUIRED,
    );
    let signer_uv = signer(
        &authenticator,
        [key.clone()],
        Arc::new(MemoryCounterStore::new()),
    );
    let prompter = FidoPrompter::new(vec!["1234"], Touch::Pending);
    assert_eq!(
        sign_once(&signer_uv, &key, &*prompter, b"m").await,
        Err(FidoError::UserVerificationMissing)
    );
}

#[tokio::test]
async fn signatures_from_the_wrong_key_are_rejected_locally() {
    let authenticator = SoftAuthenticator::new(Quirks {
        wrong_key: true,
        ..Quirks::default()
    });
    let key = authenticator.enroll(
        SkAlgorithm::EcdsaP256,
        DEFAULT_APPLICATION,
        SK_USER_PRESENCE_REQUIRED,
    );
    let counters = Arc::new(MemoryCounterStore::new());
    let signer = signer(&authenticator, [key.clone()], counters.clone());

    assert_eq!(
        sign_once(&signer, &key, &NoPrompter, b"m").await,
        Err(FidoError::SignatureMismatch)
    );
    // A forged answer never advances the stored counter.
    assert_eq!(counters.last(&key.credential_id()), None);
}

#[tokio::test]
async fn verify_required_keys_prompt_for_the_pin_and_retry_a_wrong_one() {
    let authenticator = SoftAuthenticator::new(Quirks::default());
    let key = authenticator.enroll(
        SkAlgorithm::Ed25519,
        DEFAULT_APPLICATION,
        SK_USER_PRESENCE_REQUIRED | SK_USER_VERIFICATION_REQUIRED,
    );
    let server = TestServer::start(Behavior {
        methods: vec![MethodKind::PublicKey],
        keys: vec![key.public_key().clone()],
        ..Behavior::default()
    })
    .await;
    let signer = Arc::new(signer(
        &authenticator,
        [key],
        Arc::new(MemoryCounterStore::new()),
    ));
    let prompter = FidoPrompter::new(vec!["0000", "1234"], Touch::Pending);

    authenticate(&server, signer, prompter.clone())
        .await
        .unwrap_or_else(|err| panic!("{err}; server log: {:?}", server.log()));

    assert_eq!(
        prompter.summary(),
        [
            (pin_kind(), 1, 1),
            (touch_kind(), 1, 0),
            (pin_kind(), 2, 1),
            (touch_kind(), 1, 0),
        ]
    );
    assert_eq!(
        *authenticator.seen_pins.lock().unwrap(),
        [Some("0000".to_owned()), Some("1234".to_owned())]
    );
    let seen = prompter.seen.lock().unwrap();
    assert!(seen.iter().all(|request| request.host == "127.0.0.1"));
    assert!(!seen[0].fields[0].echo, "PIN input is hidden");
}

#[tokio::test]
async fn a_pin_demanded_by_the_authenticator_is_prompted_then_not_reused() {
    let authenticator = SoftAuthenticator::new(Quirks {
        always_pin: true,
        ..Quirks::default()
    });
    let key = authenticator.enroll(
        SkAlgorithm::Ed25519,
        DEFAULT_APPLICATION,
        SK_USER_PRESENCE_REQUIRED,
    );
    let signer = signer(
        &authenticator,
        [key.clone()],
        Arc::new(MemoryCounterStore::new()),
    );
    let prompter = FidoPrompter::new(vec!["1234", "1234"], Touch::Pending);

    sign_once(&signer, &key, &*prompter, b"one").await.unwrap();
    sign_once(&signer, &key, &*prompter, b"two").await.unwrap();

    // Each signing operation asks again: the PIN is never cached across operations.
    assert_eq!(
        *authenticator.seen_pins.lock().unwrap(),
        [None, Some("1234".to_owned()), None, Some("1234".to_owned())]
    );
    let pins = prompter
        .summary()
        .into_iter()
        .filter(|(kind, ..)| *kind == pin_kind())
        .count();
    assert_eq!(pins, 2);
}

#[tokio::test]
async fn pin_prompts_stop_after_the_attempt_limit_and_without_a_ui() {
    let authenticator = SoftAuthenticator::new(Quirks::default());
    let key = authenticator.enroll(
        SkAlgorithm::Ed25519,
        DEFAULT_APPLICATION,
        SK_USER_PRESENCE_REQUIRED | SK_USER_VERIFICATION_REQUIRED,
    );
    let signer = signer(
        &authenticator,
        [key.clone()],
        Arc::new(MemoryCounterStore::new()),
    );
    let prompter = FidoPrompter::new(vec!["1", "2", "3", "4"], Touch::Pending);

    assert_eq!(
        sign_once(&signer, &key, &*prompter, b"m").await,
        Err(FidoError::PinInvalid)
    );
    assert_eq!(authenticator.assertions.load(Ordering::SeqCst), 3);

    assert_eq!(
        sign_once(&signer, &key, &NoPrompter, b"m").await,
        Err(FidoError::PromptUnavailable)
    );
    assert_eq!(authenticator.assertions.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_temporary_block_does_not_ask_for_the_pin_again() {
    let authenticator = SoftAuthenticator::new(Quirks {
        pin_auth_blocked: true,
        ..Quirks::default()
    });
    let key = authenticator.enroll(
        SkAlgorithm::Ed25519,
        DEFAULT_APPLICATION,
        SK_USER_PRESENCE_REQUIRED | SK_USER_VERIFICATION_REQUIRED,
    );
    let signer = signer(
        &authenticator,
        [key.clone()],
        Arc::new(MemoryCounterStore::new()),
    );
    let prompter = FidoPrompter::new(vec!["1", "1234"], Touch::Pending);

    assert_eq!(
        sign_once(&signer, &key, &*prompter, b"m").await,
        Err(FidoError::PinAuthBlocked)
    );
    assert_eq!(authenticator.assertions.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cancelling_the_touch_notice_abandons_the_assertion() {
    let authenticator = SoftAuthenticator::new(Quirks {
        hang: true,
        ..Quirks::default()
    });
    let key = authenticator.enroll(
        SkAlgorithm::Ed25519,
        DEFAULT_APPLICATION,
        SK_USER_PRESENCE_REQUIRED,
    );
    let signer = signer(
        &authenticator,
        [key.clone()],
        Arc::new(MemoryCounterStore::new()),
    );
    let prompter = FidoPrompter::new(Vec::new(), Touch::Cancel);

    assert_eq!(
        sign_once(&signer, &key, &*prompter, b"m").await,
        Err(FidoError::Cancelled)
    );
}

#[tokio::test]
async fn key_stubs_load_from_files_and_certificates_follow_plain_keys() {
    let authenticator = SoftAuthenticator::new(Quirks::default());
    let key = authenticator.enroll(
        SkAlgorithm::Ed25519,
        DEFAULT_APPLICATION,
        SK_USER_PRESENCE_REQUIRED,
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("id_ed25519_sk");
    std::fs::write(&path, key.to_openssh().unwrap()).unwrap();
    let stub = PrivateKey::from_openssh(std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(transitus_ssh::fido::is_security_key(&stub));
    assert!(matches!(stub.key_data(), KeypairData::SkEd25519(_)));

    let ca = ed25519_key();
    let mut builder = russh::keys::ssh_key::certificate::Builder::new_with_random_nonce(
        &mut rng(),
        key.public_key().key_data().clone(),
        0,
        u64::MAX >> 1,
    )
    .unwrap();
    builder.valid_principal("alice").unwrap();
    let certificate = builder.sign(&ca).unwrap();
    let signer = FidoSigner::new(
        vec![FidoKeySpec::new(FidoKeySource::File(path)).with_certificate(certificate)],
        authenticator.clone(),
        Arc::new(MemoryCounterStore::new()),
    );

    let identities = bounded(signer.identities(&context(&NoPrompter)))
        .await
        .unwrap();

    let summary: Vec<(bool, String)> = identities
        .iter()
        .map(|identity| (identity.is_certificate(), identity.comment.clone()))
        .collect();
    assert_eq!(
        summary,
        [
            (false, "id_ed25519_sk".to_owned()),
            (true, "id_ed25519_sk".to_owned())
        ]
    );
    assert_eq!(
        identities[0].public_key.key_data(),
        key.public_key().key_data()
    );
}

/// Vault stand-in holding OpenSSH key text.
#[derive(Default)]
struct StubVault {
    entries: Mutex<HashMap<CredentialRef, Vec<u8>>>,
}

impl StubVault {
    fn store(&self, entry: EntryKind) -> CredentialRef {
        let EntryKind::SshKey { private_key, .. } = entry else {
            panic!("expected an SSH key entry")
        };
        let credential = CredentialRef::random();
        self.entries
            .lock()
            .unwrap()
            .insert(credential, private_key.expose_secret().clone());
        credential
    }
}

impl CredentialProvider for StubVault {
    fn resolve(
        &self,
        credential: CredentialRef,
    ) -> BoxFuture<'_, Result<EntryKind, CredentialError>> {
        let entry = self.entries.lock().unwrap().get(&credential).cloned();
        Box::pin(async move {
            entry
                .map(|bytes| EntryKind::SshKey {
                    private_key: Secret::new(bytes),
                    passphrase: None,
                })
                .ok_or(CredentialError::NotFound)
        })
    }
}

#[tokio::test]
async fn resident_keys_enumerate_with_metadata_and_import_as_vault_references() {
    let authenticator = SoftAuthenticator::new(Quirks::default());
    authenticator.enroll_resident(SkAlgorithm::Ed25519, "ssh:", "alice", false);
    authenticator.enroll_resident(SkAlgorithm::EcdsaP256, "ssh:prod", "ops", true);
    // A non-SSH (web) resident credential is not offered.
    authenticator.enroll_resident(SkAlgorithm::EcdsaP256, "webauthn.example", "web", false);
    let prompter = FidoPrompter::new(vec!["9999", "1234"], Touch::Pending);

    let mut keys = bounded(list_resident_keys(&*authenticator, &*prompter))
        .await
        .unwrap();
    keys.sort_by(|a, b| a.application.cmp(&b.application));

    let summary: Vec<(String, String, SkAlgorithm, bool)> = keys
        .iter()
        .map(|key| {
            (
                key.application.clone(),
                key.user_name.clone(),
                key.algorithm(),
                key.requires_user_verification,
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            (
                "ssh:".to_owned(),
                "alice".to_owned(),
                SkAlgorithm::Ed25519,
                false
            ),
            (
                "ssh:prod".to_owned(),
                "ops".to_owned(),
                SkAlgorithm::EcdsaP256,
                true
            ),
        ]
    );
    assert!(keys.iter().all(|key| key.device_label == "soft key"));
    assert!(keys[0].fingerprint().starts_with("SHA256:"));
    // Wrong PIN first, then the right one; both through PromptKind::Pin.
    assert_eq!(prompter.summary(), [(pin_kind(), 1, 1), (pin_kind(), 2, 1)]);
    let uv_key = keys[1].to_sk_key();
    assert!(uv_key.requires_user_verification());
    assert_eq!(
        uv_key.flags(),
        SK_USER_PRESENCE_REQUIRED | SK_USER_VERIFICATION_REQUIRED | SK_RESIDENT_KEY
    );

    // Import the first key into the vault and authenticate with the vault reference.
    let vault = Arc::new(StubVault::default());
    let credential = vault.store(keys[0].to_vault_entry().unwrap());
    let server = TestServer::start(Behavior {
        methods: vec![MethodKind::PublicKey],
        keys: vec![keys[0].public_key().clone()],
        ..Behavior::default()
    })
    .await;
    let signer = Arc::new(
        FidoSigner::new(
            vec![FidoKeySpec::new(FidoKeySource::Vault(credential))],
            authenticator.clone(),
            Arc::new(MemoryCounterStore::new()),
        )
        .with_credentials(vault),
    );
    let identities = bounded(signer.identities(&context(&NoPrompter)))
        .await
        .unwrap();
    assert_eq!(identities.len(), 1);
    assert_eq!(
        identities[0].comment, "ssh: (alice)",
        "label survives the import"
    );

    authenticate(&server, signer, Arc::new(NoPrompter))
        .await
        .unwrap_or_else(|err| panic!("{err}; server log: {:?}", server.log()));
    assert_eq!(
        server.log_with("auth:publickey:"),
        ["auth:publickey:sk-ssh-ed25519@openssh.com"]
    );
}

// Real hardware checks run with `cargo test -p transitus-ssh --test fido -- --ignored`.
//
// Manual checklist (YubiKey 5 / SoloKey; once on Windows 11 non-elevated, once on Linux):
// 1. Touch: `ssh-keygen -t ed25519-sk -f k1` and `-t ecdsa-sk -f k2`; with
//    TRANSITUS_FIDO_TEST_KEY=k1 (then k2) run `real_device_signs_with_a_key_file`; each signature
//    waits for a touch (Windows: system dialog; Linux: "Touch your security key" on stderr),
//    and not touching until the timeout fails the test instead of signing.
// 2. PIN-protected resident keys: set a PIN, `ssh-keygen -t ed25519-sk -O resident
//    -O verify-required -O user=alice -f k3`; with TRANSITUS_FIDO_TEST_KEY=k3 and
//    TRANSITUS_FIDO_TEST_PIN the key signs after PIN + touch; a wrong PIN is rejected and
//    re-prompted (at most 3 attempts, never cached across the two signatures).
//    `real_device_lists_resident_keys` (Windows: elevated shell) lists k3 with application
//    `ssh:`, user `alice`, algorithm and fingerprint matching `ssh-keygen -lf k3.pub`.
// 3. Counter enforcement: the key-file test asserts the second counter exceeds the first;
//    then connect to a real OpenSSH server with the same key twice in one app session and
//    confirm the second login's counter (sshd `-d` log) is higher.
// 4. Removed key: unplug the key and sign - the key is skipped with a "no FIDO security key"
//    error and authentication falls through to the next method.

/// Prompter for manual runs: PIN from `TRANSITUS_FIDO_TEST_PIN`, touch notices on stderr.
struct EnvPrompter;

impl AuthPrompter for EnvPrompter {
    fn prompt<'a>(&'a self, request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse> {
        eprintln!("[fido test] {}: {}", request.name, request.instructions);
        let response = match request.kind {
            PromptKind::Touch { .. } => return Box::pin(std::future::pending()),
            _ => match std::env::var("TRANSITUS_FIDO_TEST_PIN") {
                Ok(pin) => PromptResponse::Answers(vec![Secret::new(pin)]),
                Err(_) => PromptResponse::Unavailable,
            },
        };
        Box::pin(async move { response })
    }
}

/// Signs twice with the `sk-*` key file in `TRANSITUS_FIDO_TEST_KEY` on a real security key
/// (touch it twice), checking both signatures and that the counter increased.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a real FIDO security key; set TRANSITUS_FIDO_TEST_KEY (and TRANSITUS_FIDO_TEST_PIN for verify-required keys)"]
async fn real_device_signs_with_a_key_file() {
    let Ok(path) = std::env::var("TRANSITUS_FIDO_TEST_KEY") else {
        eprintln!("TRANSITUS_FIDO_TEST_KEY not set; skipping");
        return;
    };
    let text = std::fs::read_to_string(&path).unwrap();
    let key =
        SkKey::from_private_key(&PrivateKey::from_openssh(text).unwrap(), "test key").unwrap();
    let counters = Arc::new(MemoryCounterStore::new());
    let signer = FidoSigner::platform(
        vec![FidoKeySpec::new(FidoKeySource::Loaded(key.clone()))],
        counters.clone(),
    )
    .unwrap();
    let context = context(&EnvPrompter);

    signer
        .sign_message(&context, &key, b"transitus fido test 1")
        .await
        .unwrap();
    let first = counters.last(&key.credential_id()).unwrap();
    signer
        .sign_message(&context, &key, b"transitus fido test 2")
        .await
        .unwrap();
    let second = counters.last(&key.credential_id()).unwrap();

    assert!(second > first || (first == 0 && second == 0));
}

/// Lists resident SSH keys on a real, PIN-protected security key (`TRANSITUS_FIDO_TEST_PIN`).
/// On Windows this needs an elevated shell.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a real PIN-protected FIDO security key; set TRANSITUS_FIDO_TEST_PIN"]
async fn real_device_lists_resident_keys() {
    if std::env::var("TRANSITUS_FIDO_TEST_PIN").is_err() {
        eprintln!("TRANSITUS_FIDO_TEST_PIN not set; skipping");
        return;
    }
    let authenticator = transitus_ssh::fido::platform_management_authenticator().unwrap();
    let keys = list_resident_keys(&*authenticator, &EnvPrompter)
        .await
        .unwrap();
    for key in &keys {
        eprintln!("{key:?} {}", key.fingerprint());
    }
}
