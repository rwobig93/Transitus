//! Auth negotiator behavior against the in-process russh server: documented order, first
//! success wins, fall-through on missing/locked agents, agent and certificate ordering,
//! vault-backed credentials, and the external extension point used by Kerberos, FIDO and smart card auth.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use russh::MethodKind;
use russh::keys::{HashAlg, PrivateKey, PublicKey};
use transitus_core::logging::Secret;
use transitus_ssh::BoxFuture;
use transitus_ssh::agent::{AgentSigner, SystemAgent};
use transitus_ssh::auth::{
    AttemptOutcome, AttemptResult, AuthError, AuthMethod, AuthMethodKind, AuthOrder, AuthRegistry,
    AuthSession, GssapiBackend, GssapiContext, GssapiTarget, PasswordSource,
};
use transitus_ssh::client::SshClient;
use transitus_ssh::error::SshError;
use transitus_ssh::events::SshEvent;
use transitus_ssh::fido::{
    DEFAULT_APPLICATION, SK_USER_PRESENCE_REQUIRED, SkAlgorithm, SkKey, sk_public_key,
};
use transitus_ssh::keys::LoadedKey;
use transitus_ssh::prompt::{NoPrompter, PromptKind};
use transitus_ssh::signer::{
    KeySource, KeySpec, LocalKeySigner, SignerContext, SignerError, SignerIdentity, SshSigner,
    sign_with_private_key,
};

fn results(success: &transitus_ssh::auth::AuthSuccess) -> Vec<(AuthMethodKind, AttemptResult)> {
    success
        .attempts
        .iter()
        .map(|attempt| (attempt.method, attempt.result.clone()))
        .collect()
}

fn auth_log(server: &TestServer) -> Vec<String> {
    server.log_with("auth:")
}

/// GSSAPI backend that must never be started when the server does not offer the method.
#[derive(Default)]
struct CountingGssapi {
    starts: AtomicUsize,
}

impl GssapiBackend for CountingGssapi {
    fn mechanisms(&self) -> Vec<Vec<u8>> {
        vec![vec![0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02]]
    }

    fn start<'a>(
        &'a self,
        _target: &'a GssapiTarget,
    ) -> BoxFuture<'a, Result<Option<Box<dyn GssapiContext>>, AuthError>> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(None) })
    }
}

fn kbd_and_password_server() -> Behavior {
    Behavior {
        methods: vec![MethodKind::KeyboardInteractive, MethodKind::Password],
        password: Some("hunter2".into()),
        keyboard_interactive: Some((
            vec![("Verification code: ".into(), false)],
            vec!["123456".into()],
        )),
        ..Behavior::default()
    }
}

#[tokio::test]
async fn negotiator_tries_methods_in_documented_order_and_stops_at_first_success() {
    let server = TestServer::start(kbd_and_password_server()).await;
    let (credentials, credential) = MemoryCredentials::password("hunter2");
    let gssapi = Arc::new(CountingGssapi::default());
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry
        .register_password(PasswordSource::Credential {
            provider: credentials,
            credential,
        })
        .register_gssapi(gssapi.clone())
        .register_signer(Arc::new(LocalKeySigner::from_keys([LoadedKey::new(
            ed25519_key(),
            "unused",
        )])));
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["123456"])]);

    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let mut events = client.subscribe();
    let success = bounded(client.authenticate(&registry, prompter.clone()))
        .await
        .unwrap();

    assert_eq!(success.method, AuthMethodKind::KeyboardInteractive);
    assert_eq!(
        results(&success),
        vec![
            (
                AuthMethodKind::None,
                AttemptResult::Rejected {
                    partial_success: false
                }
            ),
            (AuthMethodKind::PublicKey, AttemptResult::NotOffered),
            (AuthMethodKind::GssapiWithMic, AttemptResult::NotOffered),
            (
                AuthMethodKind::KeyboardInteractive,
                AttemptResult::Succeeded
            ),
        ]
    );
    assert_eq!(
        auth_log(&server),
        [
            "auth:none",
            "auth:keyboard-interactive",
            "auth:keyboard-interactive-response"
        ],
        "password must never be attempted once keyboard-interactive succeeded"
    );
    assert_eq!(gssapi.starts.load(Ordering::SeqCst), 0);
    // The server's challenge reached the UI verbatim.
    let seen = prompter.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].kind, PromptKind::KeyboardInteractive);
    assert_eq!(seen[0].name, "Fixture MFA");
    assert_eq!(seen[0].instructions, "Enter the codes");
    assert_eq!(seen[0].fields[0].text, "Verification code: ");
    assert!(!seen[0].fields[0].echo);
    let events = drain(&mut events);
    assert!(events.contains(&SshEvent::AuthSucceeded {
        method: AuthMethodKind::KeyboardInteractive,
        label: "keyboard-interactive".into(),
    }));
    assert_eq!(
        events.first(),
        Some(&SshEvent::SigningIn {
            host: client.config().host.clone(),
            port: client.config().port,
            limit: transitus_ssh::client::SIGN_IN_TIMEOUT,
        }),
        "the sign-in and its own limit are announced before any method"
    );
    assert_eq!(
        client.authenticated().map(|a| a.method),
        Some(AuthMethodKind::KeyboardInteractive)
    );
}

#[tokio::test]
async fn rejected_keyboard_interactive_falls_through_to_password() {
    let server = TestServer::start(kbd_and_password_server()).await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["000000"])]);
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let success = bounded(client.authenticate(&password_registry("hunter2"), prompter))
        .await
        .unwrap();

    assert_eq!(success.method, AuthMethodKind::Password);
    assert_eq!(
        auth_log(&server),
        [
            "auth:none",
            "auth:keyboard-interactive",
            "auth:keyboard-interactive-response",
            "auth:password"
        ]
    );
}

#[tokio::test]
async fn configured_order_overrides_the_default() {
    let server = TestServer::start(kbd_and_password_server()).await;
    let mut registry = password_registry("hunter2");
    registry.set_order(AuthOrder::parse(&["password", "keyboard-interactive"]).unwrap());
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["123456"])]);
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let success = bounded(client.authenticate(&registry, prompter.clone()))
        .await
        .unwrap();

    assert_eq!(success.method, AuthMethodKind::Password);
    assert_eq!(auth_log(&server), ["auth:password"]);
    assert!(prompter.seen.lock().unwrap().is_empty());
}

/// A server asking one keyboard-interactive round of `prompts`, accepting `answers`.
fn kbd_only_server(prompts: &[(&str, bool)], answers: &[&str]) -> Behavior {
    Behavior {
        methods: vec![MethodKind::KeyboardInteractive],
        keyboard_interactive: Some((
            prompts
                .iter()
                .map(|(text, echo)| ((*text).into(), *echo))
                .collect(),
            answers.iter().map(|answer| (*answer).into()).collect(),
        )),
        ..Behavior::default()
    }
}

/// Authenticates against `server` with the standard registry plus a stored keyboard-interactive
/// password `hunter2`.
async fn with_stored_kbd_password(
    server: &TestServer,
    prompter: Arc<ScriptedPrompter>,
) -> transitus_ssh::auth::AuthSuccess {
    let (credentials, credential) = MemoryCredentials::password("hunter2");
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry.register_keyboard_interactive_password(credentials, credential);
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    bounded(client.authenticate(&registry, prompter))
        .await
        .unwrap()
}

#[tokio::test]
async fn a_stored_password_answers_the_keyboard_interactive_password_question_first() {
    let server = TestServer::start(kbd_only_server(&[("Password: ", false)], &["hunter2"])).await;
    let prompter = ScriptedPrompter::new(Vec::new());
    let success = with_stored_kbd_password(&server, prompter.clone()).await;

    assert_eq!(success.method, AuthMethodKind::KeyboardInteractive);
    assert!(
        prompter.seen.lock().unwrap().is_empty(),
        "the stored password runs before the prompting method"
    );
}

#[tokio::test]
async fn a_stored_password_never_answers_a_hidden_one_time_code_prompt() {
    let server = TestServer::start(kbd_only_server(
        &[("Verification code: ", false)],
        &["123456"],
    ))
    .await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["123456"])]);
    let success = with_stored_kbd_password(&server, prompter.clone()).await;

    assert_eq!(success.method, AuthMethodKind::KeyboardInteractive);
    let seen = prompter.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "the code prompt goes to the user");
    assert_eq!(seen[0].fields[0].text, "Verification code: ");
    assert_eq!(
        server.log_with("auth:keyboard-interactive-response").len(),
        1,
        "the stored password is never sent as the code"
    );
}

#[tokio::test]
async fn a_keyboard_interactive_round_asking_more_than_a_password_goes_to_the_prompt() {
    let server = TestServer::start(kbd_only_server(
        &[("Password: ", false), ("Code: ", true)],
        &["hunter2", "42"],
    ))
    .await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["hunter2", "42"])]);
    let success = with_stored_kbd_password(&server, prompter.clone()).await;

    assert_eq!(success.method, AuthMethodKind::KeyboardInteractive);
    assert_eq!(prompter.kinds(), [PromptKind::KeyboardInteractive]);
}

#[tokio::test]
async fn a_keyboard_interactive_round_with_more_than_sixteen_questions_fails_unasked() {
    let texts: Vec<String> = (1..=17).map(|n| format!("Question {n}: ")).collect();
    let prompts: Vec<(&str, bool)> = texts.iter().map(|text| (text.as_str(), true)).collect();
    let answers = vec!["x"; 17];
    let server = TestServer::start(kbd_only_server(&prompts, &answers)).await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(answers)]);
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let registry = AuthRegistry::standard(AuthOrder::default());
    let err = bounded(client.authenticate(&registry, prompter.clone()))
        .await
        .unwrap_err();

    assert!(
        matches!(err, SshError::Auth(AuthError::TooManyPrompts(17))),
        "{err}"
    );
    assert!(
        prompter.seen.lock().unwrap().is_empty(),
        "nothing was shown"
    );
}

#[tokio::test]
async fn cancelled_keyboard_interactive_aborts_without_trying_password() {
    let server = TestServer::start(kbd_and_password_server()).await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Cancel]);
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let err = bounded(client.authenticate(&password_registry("hunter2"), prompter))
        .await
        .unwrap_err();

    assert!(matches!(err, SshError::Auth(AuthError::Cancelled)), "{err}");
    assert!(!auth_log(&server).contains(&"auth:password".to_owned()));
}

#[tokio::test]
async fn exhausted_methods_report_every_attempt() {
    let server = TestServer::start(kbd_and_password_server()).await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["000000"])]);
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let err = bounded(client.authenticate(&password_registry("wrong"), prompter))
        .await
        .unwrap_err();
    let SshError::Auth(AuthError::Exhausted { attempts }) = err else {
        panic!("expected exhausted, got {err}");
    };
    let methods: Vec<_> = attempts.iter().map(|a| a.method).collect();
    assert_eq!(
        methods,
        [
            AuthMethodKind::None,
            AuthMethodKind::KeyboardInteractive,
            AuthMethodKind::Password
        ]
    );
    assert!(client.authenticated().is_none());
}

fn missing_platform_agent() -> SystemAgent {
    #[cfg(unix)]
    let agent: Arc<dyn transitus_ssh::agent::SshAgentClient> = Arc::new(
        transitus_ssh::agent::UnixSocketAgent::new(std::env::temp_dir().join(format!(
            "transitus-missing-agent-{}.sock",
            std::process::id()
        ))),
    );
    #[cfg(windows)]
    let agent: Arc<dyn transitus_ssh::agent::SshAgentClient> =
        Arc::new(transitus_ssh::agent::NamedPipeAgent::new(format!(
            r"\\.\pipe\transitus-missing-agent-{}",
            std::process::id()
        )));
    SystemAgent::from_candidates(vec![agent])
}

#[tokio::test]
async fn missing_and_locked_agents_fall_through_publickey_to_keyboard_interactive() {
    let server = TestServer::start(Behavior {
        methods: vec![MethodKind::PublicKey, MethodKind::KeyboardInteractive],
        keyboard_interactive: Some((vec![("OTP: ".into(), true)], vec!["42".into()])),
        ..Behavior::default()
    })
    .await;
    let locked = InMemoryAgent::start();
    locked.add(&ed25519_key()).await;
    locked.client().lock(b"lock-passphrase").await.unwrap();

    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry
        .register_signer(Arc::new(AgentSigner::new(Arc::new(
            missing_platform_agent(),
        ))))
        .register_signer(Arc::new(AgentSigner::new(locked)));
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["42"])]);
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let success = bounded(client.authenticate(&registry, prompter))
        .await
        .unwrap();

    assert_eq!(success.method, AuthMethodKind::KeyboardInteractive);
    assert!(matches!(
        results(&success)[1],
        (
            AuthMethodKind::PublicKey,
            AttemptResult::NotApplicable { .. }
        )
    ));
    assert!(
        server.log_with("auth:publickey").is_empty(),
        "no key may be offered from a missing or locked agent"
    );
}

#[tokio::test]
async fn agent_keys_are_offered_first_and_duplicates_only_once() {
    let agent_key = ed25519_key();
    let local_key = ecdsa_p256_key();
    let server = TestServer::start(Behavior {
        methods: vec![MethodKind::PublicKey],
        keys: vec![local_key.public_key().clone()],
        ..Behavior::default()
    })
    .await;
    let agent = InMemoryAgent::start();
    agent.add(&agent_key).await;

    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry
        .register_signer(Arc::new(AgentSigner::new(agent)))
        // Same key again from a second backend: must not be offered twice.
        .register_signer(Arc::new(LocalKeySigner::from_keys([
            LoadedKey::new(agent_key.clone(), "dup"),
            LoadedKey::new(local_key.clone(), "local"),
        ])));
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let success = bounded(client.authenticate(&registry, Arc::new(NoPrompter)))
        .await
        .unwrap();

    assert_eq!(success.method, AuthMethodKind::PublicKey);
    let offered = server.log_with("auth:publickey-offered:");
    assert_eq!(
        offered,
        [
            "auth:publickey-offered:ssh-ed25519",
            "auth:publickey-offered:ecdsa-sha2-nistp256"
        ]
    );
    assert_eq!(
        server.log_with("auth:publickey:"),
        ["auth:publickey:ecdsa-sha2-nistp256"]
    );
}

#[tokio::test]
async fn agent_held_key_signs_successfully() {
    let key = ed25519_key();
    let server = TestServer::start(Behavior {
        methods: vec![MethodKind::PublicKey],
        keys: vec![key.public_key().clone()],
        ..Behavior::default()
    })
    .await;
    let agent = InMemoryAgent::start();
    agent.add(&key).await;
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry.register_signer(Arc::new(AgentSigner::new(agent)));
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let success = bounded(client.authenticate(&registry, Arc::new(NoPrompter)))
        .await
        .unwrap();
    assert_eq!(success.method, AuthMethodKind::PublicKey);
    assert_eq!(
        server.log_with("auth:publickey:"),
        ["auth:publickey:ssh-ed25519"]
    );
}

#[tokio::test]
async fn certificates_are_tried_after_plain_keys() {
    let key = ed25519_key();
    let certificate = user_certificate(&key, "alice");
    let server = TestServer::start(Behavior {
        methods: vec![MethodKind::PublicKey],
        keys: vec![key.public_key().clone()],
        certificates_only: true,
        ..Behavior::default()
    })
    .await;
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry.register_signer(Arc::new(LocalKeySigner::from_keys([LoadedKey::new(
        key,
        "id_ed25519",
    )
    .with_certificate(certificate)])));
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let success = bounded(client.authenticate(&registry, Arc::new(NoPrompter)))
        .await
        .unwrap_or_else(|err| panic!("{err}; server log: {:?}", server.log()));

    assert_eq!(success.method, AuthMethodKind::PublicKey);
    let log = auth_log(&server);
    let plain = log
        .iter()
        .position(|e| e == "auth:publickey-offered:ssh-ed25519")
        .expect("plain key offered");
    let cert = log
        .iter()
        .position(|e| e == "auth:certificate")
        .expect("certificate used");
    assert!(plain < cert, "plain keys before certificates: {log:?}");
}

/// A Kerberos backend whose context cannot be created (no ticket, no reachable KDC).
struct FailingGssapi;

impl GssapiBackend for FailingGssapi {
    fn mechanisms(&self) -> Vec<Vec<u8>> {
        Vec::new()
    }

    fn start<'a>(
        &'a self,
        _target: &'a GssapiTarget,
    ) -> BoxFuture<'a, Result<Option<Box<dyn GssapiContext>>, AuthError>> {
        Box::pin(async { Err(AuthError::Gssapi("no KDC reachable".into())) })
    }
}

#[tokio::test]
async fn a_failing_gssapi_attempt_falls_through_to_publickey() {
    let key = ed25519_key();
    let server = TestServer::start(Behavior {
        methods: vec![MethodKind::PublicKey, MethodKind::GssapiWithMic],
        keys: vec![key.public_key().clone()],
        ..Behavior::default()
    })
    .await;
    let mut registry = AuthRegistry::standard(AuthOrder::new([
        AuthMethodKind::None,
        AuthMethodKind::GssapiWithMic,
        AuthMethodKind::PublicKey,
    ]));
    registry
        .register_gssapi(Arc::new(FailingGssapi))
        .register_signer(Arc::new(LocalKeySigner::from_keys([LoadedKey::new(
            key, "id",
        )])));
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let success = bounded(client.authenticate(&registry, Arc::new(NoPrompter)))
        .await
        .unwrap();

    assert_eq!(success.method, AuthMethodKind::PublicKey);
    assert_eq!(
        results(&success),
        vec![
            (
                AuthMethodKind::None,
                AttemptResult::Rejected {
                    partial_success: false
                }
            ),
            (
                AuthMethodKind::GssapiWithMic,
                AttemptResult::NotApplicable {
                    reason: "gssapi: no KDC reachable".into()
                }
            ),
            (AuthMethodKind::PublicKey, AttemptResult::Succeeded),
        ]
    );
}

#[tokio::test]
async fn the_local_signer_never_offers_security_key_stubs() {
    let key = ed25519_key();
    let raw_public = ed25519_key().public_key().key_data().ed25519().unwrap().0;
    let stub = SkKey::new(
        sk_public_key(SkAlgorithm::Ed25519, &raw_public, DEFAULT_APPLICATION).unwrap(),
        vec![7; 16],
        SK_USER_PRESENCE_REQUIRED,
        "sk",
    )
    .unwrap()
    .to_private_key()
    .unwrap();
    let server = TestServer::start(Behavior {
        methods: vec![MethodKind::PublicKey],
        keys: vec![key.public_key().clone()],
        ..Behavior::default()
    })
    .await;
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry.register_signer(Arc::new(LocalKeySigner::from_keys([
        LoadedKey::new(stub, "sk"),
        LoadedKey::new(key, "id"),
    ])));
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let success = bounded(client.authenticate(&registry, Arc::new(NoPrompter)))
        .await
        .unwrap();

    assert_eq!(success.method, AuthMethodKind::PublicKey);
    assert_eq!(
        server.log_with("auth:publickey-offered:"),
        ["auth:publickey-offered:ssh-ed25519"]
    );
}

/// Delegates to a [`LocalKeySigner`] and records the RSA hash each signature was made with.
struct HashRecorder {
    inner: LocalKeySigner,
    hashes: std::sync::Mutex<Vec<Option<HashAlg>>>,
}

impl SshSigner for HashRecorder {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn identities<'a>(
        &'a self,
        context: &'a SignerContext<'a>,
    ) -> BoxFuture<'a, Result<Vec<SignerIdentity>, SignerError>> {
        self.inner.identities(context)
    }

    fn sign<'a>(
        &'a self,
        context: &'a SignerContext<'a>,
        identity: &'a SignerIdentity,
        hash_alg: Option<HashAlg>,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, SignerError>> {
        self.hashes.lock().unwrap().push(hash_alg);
        self.inner.sign(context, identity, hash_alg, data)
    }
}

/// `tests/fixtures/auth_rsa3072{,.pub}` is a throwaway test-only key, never trusted anywhere,
/// generated once with `ssh-keygen -t rsa -b 3072 -N "" -C transitus-test-only -f auth_rsa3072`
/// (a 3072-bit RSA generation is too slow for a debug build).
#[tokio::test]
async fn an_rsa_key_file_authenticates_with_a_sha2_signature() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let public = PublicKey::from_openssh(
        &std::fs::read_to_string(fixtures.join("auth_rsa3072.pub")).unwrap(),
    )
    .unwrap();
    let server = TestServer::start(Behavior {
        methods: vec![MethodKind::PublicKey],
        keys: vec![public],
        ..Behavior::default()
    })
    .await;
    let signer = Arc::new(HashRecorder {
        inner: LocalKeySigner::new(
            vec![KeySpec::new(KeySource::File(fixtures.join("auth_rsa3072")))],
            None,
        ),
        hashes: Default::default(),
    });
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry.register_signer(signer.clone());
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let success = bounded(client.authenticate(&registry, Arc::new(NoPrompter)))
        .await
        .unwrap_or_else(|err| panic!("{err}; server log: {:?}", server.log()));

    assert_eq!(success.method, AuthMethodKind::PublicKey);
    let hashes = signer.hashes.lock().unwrap().clone();
    assert!(
        matches!(hashes.as_slice(), [Some(HashAlg::Sha256 | HashAlg::Sha512)]),
        "never ssh-rsa with SHA-1: {hashes:?}"
    );
}

/// A signer backend defined outside the crate, as FIDO and smart card auth will.
struct ExternalSigner {
    key: PrivateKey,
    signs: AtomicUsize,
    finished: AtomicUsize,
}

impl SshSigner for ExternalSigner {
    fn name(&self) -> &str {
        "external"
    }

    fn identities<'a>(
        &'a self,
        _context: &'a SignerContext<'a>,
    ) -> BoxFuture<'a, Result<Vec<SignerIdentity>, SignerError>> {
        let identity = SignerIdentity::from_key(self.key.public_key().clone(), "token");
        Box::pin(async move { Ok(vec![identity]) })
    }

    fn sign<'a>(
        &'a self,
        _context: &'a SignerContext<'a>,
        _identity: &'a SignerIdentity,
        hash_alg: Option<HashAlg>,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, SignerError>> {
        self.signs.fetch_add(1, Ordering::SeqCst);
        let result = sign_with_private_key(&self.key, hash_alg, data);
        Box::pin(async move { result })
    }

    fn auth_finished(&self) -> BoxFuture<'_, ()> {
        self.finished.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {})
    }
}

/// A whole auth method defined outside the crate.
struct ExternalPasswordMethod {
    attempts: AtomicUsize,
}

impl AuthMethod for ExternalPasswordMethod {
    fn kind(&self) -> AuthMethodKind {
        AuthMethodKind::Password
    }

    fn label(&self) -> String {
        "external-password".into()
    }

    fn attempt<'a>(
        &'a self,
        session: &'a mut AuthSession<'_>,
    ) -> BoxFuture<'a, Result<AttemptOutcome, AuthError>> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            session
                .try_password(&Secret::new("hunter2".to_owned()))
                .await
        })
    }
}

#[tokio::test]
async fn externally_defined_signer_and_method_plug_into_the_registry() {
    let key = ed25519_key();
    let server = TestServer::start(Behavior {
        methods: vec![MethodKind::PublicKey, MethodKind::Password],
        keys: vec![key.public_key().clone()],
        password: Some("hunter2".into()),
        ..Behavior::default()
    })
    .await;
    let signer = Arc::new(ExternalSigner {
        key,
        signs: AtomicUsize::new(0),
        finished: AtomicUsize::new(0),
    });
    let method = Arc::new(ExternalPasswordMethod {
        attempts: AtomicUsize::new(0),
    });

    // Signer path.
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry
        .register_signer(signer.clone())
        .register(method.clone());
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let success = bounded(client.authenticate(&registry, Arc::new(NoPrompter)))
        .await
        .unwrap();
    assert_eq!(success.method, AuthMethodKind::PublicKey);
    assert_eq!(signer.signs.load(Ordering::SeqCst), 1);
    assert_eq!(
        signer.finished.load(Ordering::SeqCst),
        1,
        "auth_finished hook runs"
    );
    assert_eq!(method.attempts.load(Ordering::SeqCst), 0);

    // Method path: without the signer, the external method wins and its label is reported.
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry.register(method.clone());
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let success = bounded(client.authenticate(&registry, Arc::new(NoPrompter)))
        .await
        .unwrap();
    assert_eq!(success.method, AuthMethodKind::Password);
    assert_eq!(success.label, "external-password");
    assert_eq!(method.attempts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn vault_backed_password_and_key_authenticate() {
    use std::sync::Mutex;
    use transitus_ssh::credentials::VaultCredentials;
    use transitus_vault::{EntryKind, KeyringKek, KeyringStore, Vault, VaultEntry};

    #[derive(Default)]
    struct MemoryKeyring(Mutex<std::collections::HashMap<(String, String), Vec<u8>>>);
    impl KeyringStore for MemoryKeyring {
        fn get(
            &self,
            service: &str,
            account: &str,
        ) -> transitus_vault::Result<Option<Secret<Vec<u8>>>> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(&(service.into(), account.into()))
                .map(|bytes| Secret::new(bytes.clone())))
        }
        fn set(&self, service: &str, account: &str, secret: &[u8]) -> transitus_vault::Result<()> {
            self.0
                .lock()
                .unwrap()
                .insert((service.into(), account.into()), secret.to_vec());
            Ok(())
        }
        fn delete(&self, service: &str, account: &str) -> transitus_vault::Result<()> {
            self.0
                .lock()
                .unwrap()
                .remove(&(service.into(), account.into()));
            Ok(())
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let kek = KeyringKek::with_store(Box::new(MemoryKeyring::default()), uuid_v4());
    kek.provision().unwrap();
    let mut vault = Vault::create(dir.path(), &kek).unwrap();

    let key = ed25519_key();
    let key_text = to_openssh(&key, Some("stored-passphrase"));
    let key_entry = VaultEntry::new(EntryKind::SshKey {
        private_key: Secret::new(key_text.into_bytes()),
        passphrase: Some(Secret::new("stored-passphrase".into())),
    });
    let password_entry = VaultEntry::new(EntryKind::Password(Secret::new("hunter2".into())));
    vault.put_entry(&key_entry).unwrap();
    vault.put_entry(&password_entry).unwrap();
    let credentials = Arc::new(VaultCredentials::new(Arc::new(Mutex::new(vault))));

    let server = TestServer::start(Behavior {
        methods: vec![MethodKind::PublicKey, MethodKind::Password],
        keys: vec![key.public_key().clone()],
        password: Some("hunter2".into()),
        ..Behavior::default()
    })
    .await;

    // Vault key (encrypted, stored passphrase - no prompt needed).
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry.register_signer(Arc::new(LocalKeySigner::new(
        vec![KeySpec::new(KeySource::Vault(key_entry.id))],
        Some(credentials.clone()),
    )));
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let success = bounded(client.authenticate(&registry, Arc::new(NoPrompter)))
        .await
        .unwrap();
    assert_eq!(success.method, AuthMethodKind::PublicKey);

    // Vault password.
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry.register_password(PasswordSource::Credential {
        provider: credentials,
        credential: password_entry.id,
    });
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let success = bounded(client.authenticate(&registry, Arc::new(NoPrompter)))
        .await
        .unwrap();
    assert_eq!(success.method, AuthMethodKind::Password);
}

fn uuid_v4() -> uuid::Uuid {
    uuid::Uuid::new_v4()
}
