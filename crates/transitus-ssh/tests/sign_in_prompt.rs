//! A registry built with `prompt_sign_in` (a session without a stored credential): the user is
//! asked how to sign in before anything is tried, and only that is tried - a password through
//! `password` or the server's keyboard-interactive password question, or the chosen key file.

mod common;

use std::path::PathBuf;
use std::sync::Arc;

use common::*;
use russh::MethodKind;
use russh::keys::PrivateKey;
use transitus_core::model::CredentialRef;
use transitus_ssh::auth::{
    AttemptResult, AuthError, AuthMethodKind, AuthOrder, AuthRegistry, AuthSuccess, NoneMethod,
};
use transitus_ssh::client::SshClient;
use transitus_ssh::credentials::CredentialProvider;
use transitus_ssh::error::SshError;
use transitus_ssh::prompt::{AuthPrompter, NoPrompter, PromptKind};

/// The order of a session whose authentication setting is the default (publickey).
fn order() -> AuthOrder {
    AuthOrder::new([
        AuthMethodKind::None,
        AuthMethodKind::PublicKey,
        AuthMethodKind::Password,
        AuthMethodKind::GssapiWithMic,
        AuthMethodKind::KeyboardInteractive,
    ])
}

fn prompted(order: AuthOrder) -> AuthRegistry {
    let mut registry = AuthRegistry::new(order);
    registry.register(Arc::new(NoneMethod)).prompt_sign_in();
    registry
}

/// Takes `password` (`hunter2`), keyboard-interactive answered with it, and `key`.
fn every_method(key: &PrivateKey) -> Behavior {
    Behavior {
        methods: vec![
            MethodKind::PublicKey,
            MethodKind::KeyboardInteractive,
            MethodKind::Password,
        ],
        password: Some("hunter2".into()),
        keyboard_interactive: Some((vec![("Password: ".into(), false)], vec!["hunter2".into()])),
        keys: vec![key.public_key().clone()],
        ..Behavior::default()
    }
}

async fn sign_in(
    server: &TestServer,
    registry: &AuthRegistry,
    prompter: Arc<dyn AuthPrompter>,
) -> Result<AuthSuccess, SshError> {
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    bounded(client.authenticate(registry, prompter)).await
}

fn key_file(dir: &tempfile::TempDir, key: &PrivateKey, passphrase: Option<&str>) -> PathBuf {
    let path = dir.path().join("chosen_key");
    std::fs::write(&path, to_openssh(key, passphrase)).expect("write key file");
    path
}

const BOTH: PromptKind = PromptKind::SignIn {
    password: true,
    key_file: true,
};

#[tokio::test]
async fn the_prompt_comes_before_any_key_and_a_password_signs_in_with_password() {
    let key = ed25519_key();
    let server = TestServer::start(every_method(&key)).await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["hunter2"])]);

    let success = sign_in(&server, &prompted(order()), prompter.clone())
        .await
        .unwrap_or_else(|err| panic!("{err}"));

    assert_eq!(success.method, AuthMethodKind::Password);
    assert_eq!(
        server.log_with("auth:"),
        ["auth:none", "auth:password"],
        "no key and no keyboard-interactive round before or after the chosen password"
    );
    assert_eq!(prompter.kinds(), [BOTH]);
    assert!(matches!(
        success.attempts[1].result,
        AttemptResult::NotApplicable { .. }
    ));
}

#[tokio::test]
async fn a_key_file_chosen_at_the_prompt_signs_in_with_that_key_only() {
    let key = ed25519_key();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = key_file(&dir, &key, Some("open sesame"));
    let server = TestServer::start(every_method(&key)).await;
    let prompter =
        ScriptedPrompter::new(vec![ScriptedResponse::KeyFile(path, Some("open sesame"))]);

    let success = sign_in(&server, &prompted(order()), prompter.clone())
        .await
        .unwrap_or_else(|err| panic!("{err}; server log: {:?}", server.log()));

    assert_eq!(success.method, AuthMethodKind::PublicKey);
    let log = server.log_with("auth:");
    assert!(
        log.iter()
            .all(|entry| entry == "auth:none" || entry.starts_with("auth:publickey")),
        "{log:?}"
    );
    assert_eq!(
        prompter.kinds(),
        [BOTH],
        "the passphrase typed with the key opened it"
    );
}

#[tokio::test]
async fn a_wrong_passphrase_typed_with_the_key_is_asked_for_again() {
    let key = ed25519_key();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = key_file(&dir, &key, Some("open sesame"));
    let server = TestServer::start(every_method(&key)).await;
    let prompter = ScriptedPrompter::new(vec![
        ScriptedResponse::KeyFile(path, Some("wrong")),
        ScriptedResponse::Answers(vec!["open sesame"]),
    ]);

    let success = sign_in(&server, &prompted(order()), prompter.clone())
        .await
        .unwrap_or_else(|err| panic!("{err}"));

    assert_eq!(success.method, AuthMethodKind::PublicKey);
    assert_eq!(
        prompter.kinds(),
        [
            BOTH,
            PromptKind::KeyPassphrase {
                key_label: "chosen_key".into()
            }
        ]
    );
}

#[tokio::test]
async fn a_key_the_server_refuses_ends_the_sign_in_without_trying_a_password() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = key_file(&dir, &ed25519_key(), None);
    let server = TestServer::start(every_method(&ed25519_key())).await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::KeyFile(path, None)]);

    let err = sign_in(&server, &prompted(order()), prompter.clone())
        .await
        .unwrap_err();

    assert!(
        matches!(err, SshError::Auth(AuthError::Exhausted { .. })),
        "{err}"
    );
    let log = server.log_with("auth:");
    assert!(
        !log.iter()
            .any(|entry| entry == "auth:password" || entry.starts_with("auth:keyboard")),
        "{log:?}"
    );
    assert_eq!(prompter.kinds(), [BOTH], "asked once");
}

#[tokio::test]
async fn a_password_answers_the_keyboard_interactive_question_of_a_server_without_password() {
    let server = TestServer::start(Behavior {
        methods: vec![MethodKind::KeyboardInteractive],
        keyboard_interactive: Some((vec![("Password: ".into(), false)], vec!["hunter2".into()])),
        ..Behavior::default()
    })
    .await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["hunter2"])]);

    let success = sign_in(&server, &prompted(order()), prompter.clone())
        .await
        .unwrap_or_else(|err| panic!("{err}"));

    assert_eq!(success.method, AuthMethodKind::KeyboardInteractive);
    assert_eq!(
        prompter.kinds(),
        [PromptKind::SignIn {
            password: true,
            key_file: false
        }],
        "the chosen password answered the server's question"
    );
}

#[tokio::test]
async fn keyboard_interactive_first_in_the_order_takes_the_password() {
    let key = ed25519_key();
    let server = TestServer::start(every_method(&key)).await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["hunter2"])]);
    let order = AuthOrder::new([
        AuthMethodKind::None,
        AuthMethodKind::KeyboardInteractive,
        AuthMethodKind::PublicKey,
        AuthMethodKind::Password,
    ]);

    let success = sign_in(&server, &prompted(order), prompter)
        .await
        .unwrap_or_else(|err| panic!("{err}"));

    assert_eq!(success.method, AuthMethodKind::KeyboardInteractive);
    assert!(!server.log().contains(&"auth:password".to_owned()));
}

#[tokio::test]
async fn cancelling_the_prompt_cancels_the_sign_in() {
    let server = TestServer::start(every_method(&ed25519_key())).await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Cancel]);

    let err = sign_in(&server, &prompted(order()), prompter)
        .await
        .unwrap_err();

    assert!(matches!(err, SshError::Auth(AuthError::Cancelled)), "{err}");
    assert_eq!(server.log_with("auth:"), ["auth:none"]);
}

#[tokio::test]
async fn nothing_is_tried_when_nobody_can_answer() {
    let server = TestServer::start(every_method(&ed25519_key())).await;

    let err = sign_in(&server, &prompted(order()), Arc::new(NoPrompter))
        .await
        .unwrap_err();

    assert!(
        matches!(err, SshError::Auth(AuthError::Exhausted { .. })),
        "{err}"
    );
    assert_eq!(server.log_with("auth:"), ["auth:none"]);
}

#[tokio::test]
async fn each_authentication_asks_again() {
    let key = ed25519_key();
    let server = TestServer::start(every_method(&key)).await;
    let registry = prompted(order());
    let prompter = ScriptedPrompter::new(vec![
        ScriptedResponse::Answers(vec!["hunter2"]),
        ScriptedResponse::Answers(vec!["hunter2"]),
    ]);

    for _ in 0..2 {
        sign_in(&server, &registry, prompter.clone())
            .await
            .unwrap_or_else(|err| panic!("{err}"));
    }

    assert_eq!(prompter.kinds(), [BOTH, BOTH], "nothing carried over");
}

/// A registry that can read saved credentials from `credentials`.
fn prompted_with(credentials: Arc<dyn CredentialProvider>) -> AuthRegistry {
    let mut registry = prompted(order());
    registry.sign_in_credentials(credentials);
    registry
}

#[tokio::test]
async fn a_saved_password_signs_in_like_a_chosen_password() {
    let key = ed25519_key();
    let server = TestServer::start(every_method(&key)).await;
    let (credentials, credential) = MemoryCredentials::password("hunter2");
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Credential(credential)]);

    let success = sign_in(&server, &prompted_with(credentials), prompter.clone())
        .await
        .unwrap_or_else(|err| panic!("{err}"));

    assert_eq!(success.method, AuthMethodKind::Password);
    assert_eq!(server.log_with("auth:"), ["auth:none", "auth:password"]);
    assert_eq!(prompter.kinds(), [BOTH], "asked once");
}

#[tokio::test]
async fn a_saved_key_signs_in_with_publickey_only() {
    let key = ed25519_key();
    let server = TestServer::start(every_method(&key)).await;
    let (credentials, credential) = MemoryCredentials::key(&key);
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Credential(credential)]);

    let success = sign_in(&server, &prompted_with(credentials), prompter)
        .await
        .unwrap_or_else(|err| panic!("{err}; server log: {:?}", server.log()));

    assert_eq!(success.method, AuthMethodKind::PublicKey);
    let log = server.log_with("auth:");
    assert!(
        log.iter()
            .all(|entry| entry == "auth:none" || entry.starts_with("auth:publickey")),
        "{log:?}"
    );
}

#[tokio::test]
async fn a_saved_credential_that_cannot_be_read_ends_the_sign_in() {
    let server = TestServer::start(every_method(&ed25519_key())).await;
    let (credentials, _) = MemoryCredentials::password("hunter2");
    let prompter =
        ScriptedPrompter::new(vec![ScriptedResponse::Credential(CredentialRef::random())]);

    let err = sign_in(&server, &prompted_with(credentials), prompter)
        .await
        .unwrap_err();

    assert!(
        matches!(err, SshError::Auth(AuthError::Exhausted { .. })),
        "{err}"
    );
    assert_eq!(
        server.log_with("auth:"),
        ["auth:none"],
        "nothing else was tried"
    );
}

#[tokio::test]
async fn a_saved_credential_without_a_vault_signs_in_with_nothing() {
    let server = TestServer::start(every_method(&ed25519_key())).await;
    let prompter =
        ScriptedPrompter::new(vec![ScriptedResponse::Credential(CredentialRef::random())]);

    let err = sign_in(&server, &prompted(order()), prompter)
        .await
        .unwrap_err();

    assert!(
        matches!(err, SshError::Auth(AuthError::Exhausted { .. })),
        "{err}"
    );
    assert_eq!(server.log_with("auth:"), ["auth:none"]);
}
