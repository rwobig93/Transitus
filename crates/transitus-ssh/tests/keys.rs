//! Key loading: OpenSSH and PuTTY PPK (v2/v3, plain and encrypted) fixtures generated at
//! test time load, decrypt through the prompt callback, and produce signers the in-process
//! server accepts.

mod common;

use std::sync::Arc;

use common::*;
use russh::MethodKind;
use russh::keys::PrivateKey;
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_ssh::BoxFuture;
use transitus_ssh::auth::{AttemptResult, AuthMethodKind, AuthOrder, AuthRegistry, PasswordSource};
use transitus_ssh::client::SshClient;
use transitus_ssh::credentials::{CredentialError, CredentialProvider};
use transitus_ssh::fido::{
    DEFAULT_APPLICATION, SK_USER_PRESENCE_REQUIRED, SkAlgorithm, SkKey, sk_public_key,
};
use transitus_ssh::keys::{
    self, KeyError, KeyFormat, LoadedKey, PassphrasePrompt, load_private_key,
};
use transitus_ssh::prompt::{NoPrompter, PromptKind};
use transitus_ssh::signer::{KeySource, KeySpec, LocalKeySigner};
use transitus_vault::EntryKind;

async fn load(text: &str, prompter: &ScriptedPrompter) -> Result<PrivateKey, KeyError> {
    let prompt = PassphrasePrompt {
        prompter,
        host: "fixture",
        username: "alice",
    };
    load_private_key(text, "fixture-key", None, Some(&prompt)).await
}

async fn authenticates_with(server: &TestServer, key: PrivateKey) {
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry.register_signer(Arc::new(LocalKeySigner::from_keys([LoadedKey::new(
        key, "loaded",
    )])));
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let success = bounded(client.authenticate(&registry, Arc::new(NoPrompter)))
        .await
        .expect("loaded key must authenticate");
    assert_eq!(success.method, AuthMethodKind::PublicKey);
}

#[tokio::test]
async fn openssh_and_ppk_fixtures_load_and_produce_usable_signers() {
    let ed25519 = ed25519_key_for_ppk();
    let ecdsa = ecdsa_p256_key();
    let server = TestServer::start(Behavior {
        methods: vec![MethodKind::PublicKey],
        keys: vec![ed25519.public_key().clone(), ecdsa.public_key().clone()],
        ..Behavior::default()
    })
    .await;

    let fixtures: Vec<(&str, String, KeyFormat, bool, &PrivateKey)> = vec![
        (
            "openssh ed25519",
            to_openssh(&ed25519, None),
            KeyFormat::OpenSsh,
            false,
            &ed25519,
        ),
        (
            "openssh ecdsa",
            to_openssh(&ecdsa, None),
            KeyFormat::OpenSsh,
            false,
            &ecdsa,
        ),
        (
            "openssh encrypted",
            to_openssh(&ed25519, Some("s3cret")),
            KeyFormat::OpenSsh,
            true,
            &ed25519,
        ),
        (
            "ppk v3",
            ed25519_to_ppk(&ed25519, "fixture", PpkEncryption::None),
            KeyFormat::PuttyV3,
            false,
            &ed25519,
        ),
        (
            "ppk v3 argon2id",
            ed25519_to_ppk(&ed25519, "fixture", PpkEncryption::V3Argon2id("s3cret")),
            KeyFormat::PuttyV3,
            true,
            &ed25519,
        ),
        (
            "ppk v2 encrypted",
            ed25519_to_ppk(&ed25519, "fixture", PpkEncryption::V2("s3cret")),
            KeyFormat::PuttyV2,
            true,
            &ed25519,
        ),
    ];

    for (name, text, format, encrypted, original) in fixtures {
        assert_eq!(keys::detect_format(&text), format, "{name}");
        assert_eq!(keys::is_encrypted(&text).unwrap(), encrypted, "{name}");
        let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["s3cret"])]);
        let key = load(&text, &prompter)
            .await
            .unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(
            key.public_key().key_data(),
            original.public_key().key_data(),
            "{name}"
        );
        let expected_prompts = if encrypted {
            vec![PromptKind::KeyPassphrase {
                key_label: "fixture-key".into(),
            }]
        } else {
            Vec::new()
        };
        assert_eq!(prompter.kinds(), expected_prompts, "{name}");
        authenticates_with(&server, key).await;
    }
}

#[tokio::test]
async fn wrong_passphrase_reprompts_then_gives_up() {
    let key = ed25519_key_for_ppk();
    let ppk = ed25519_to_ppk(&key, "fixture", PpkEncryption::V3Argon2id("right"));

    let prompter = ScriptedPrompter::new(vec![
        ScriptedResponse::Answers(vec!["wrong"]),
        ScriptedResponse::Answers(vec!["right"]),
    ]);
    let loaded = load(&ppk, &prompter).await.unwrap();
    assert_eq!(loaded.public_key().key_data(), key.public_key().key_data());
    let attempts: Vec<u32> = prompter
        .seen
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.attempt)
        .collect();
    assert_eq!(attempts, [1, 2]);

    let prompter = ScriptedPrompter::new(vec![
        ScriptedResponse::Answers(vec!["a"]),
        ScriptedResponse::Answers(vec!["b"]),
        ScriptedResponse::Answers(vec!["c"]),
        ScriptedResponse::Answers(vec!["right"]),
    ]);
    let err = load(&ppk, &prompter).await.unwrap_err();
    assert!(matches!(err, KeyError::WrongPassphrase), "{err}");
    assert_eq!(prompter.seen.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn encrypted_key_without_prompt_or_with_cancel_fails_cleanly() {
    let text = to_openssh(&ed25519_key(), Some("pw"));
    assert!(matches!(
        load_private_key(&text, "k", None, None).await,
        Err(KeyError::PromptUnavailable)
    ));
    let stored = Secret::new("not-it".to_owned());
    assert!(matches!(
        load_private_key(&text, "k", Some(&stored), None).await,
        Err(KeyError::WrongPassphrase)
    ));
    let stored = Secret::new("pw".to_owned());
    assert!(
        load_private_key(&text, "k", Some(&stored), None)
            .await
            .is_ok()
    );
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Cancel]);
    assert!(matches!(
        load(&text, &prompter).await,
        Err(KeyError::Cancelled)
    ));
    assert!(matches!(
        keys::decode_private_key(&text, None),
        Err(KeyError::PassphraseRequired)
    ));
}

#[tokio::test]
async fn cancelled_passphrase_skips_the_key_file_and_falls_through() {
    let key = ed25519_key_for_ppk();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("id_ed25519.ppk");
    std::fs::write(
        &path,
        ed25519_to_ppk(&key, "file", PpkEncryption::V3Argon2id("pw")),
    )
    .unwrap();
    let server = TestServer::start(Behavior {
        methods: vec![MethodKind::PublicKey, MethodKind::Password],
        keys: vec![key.public_key().clone()],
        password: Some("hunter2".into()),
        ..Behavior::default()
    })
    .await;
    let (credentials, credential) = MemoryCredentials::password("hunter2");
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry
        .register_signer(Arc::new(LocalKeySigner::new(
            vec![KeySpec::new(KeySource::File(path.clone()))],
            None,
        )))
        .register_password(PasswordSource::Credential {
            provider: credentials,
            credential,
        });
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Cancel]);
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
    assert!(matches!(
        success.attempts[1].result,
        AttemptResult::NotApplicable { .. }
    ));
    assert_eq!(
        prompter.kinds(),
        [PromptKind::KeyPassphrase {
            key_label: "id_ed25519.ppk".into()
        }]
    );

    // The same file with the passphrase answered authenticates by key.
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["pw"])]);
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let success = bounded(client.authenticate(&registry, prompter))
        .await
        .unwrap();
    assert_eq!(success.method, AuthMethodKind::PublicKey);
}

#[test]
fn read_key_file_round_trips_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    std::fs::write(&path, b"PuTTY-User-Key-File-3: ssh-ed25519\n").unwrap();
    let bytes = keys::read_key_file(&path).unwrap();
    assert_eq!(
        keys::key_text(&bytes).unwrap(),
        "PuTTY-User-Key-File-3: ssh-ed25519\n"
    );
    assert!(matches!(
        keys::read_key_file(&dir.path().join("missing")),
        Err(KeyError::Io(_))
    ));
}

fn security_key_stub() -> PrivateKey {
    let raw_public = ed25519_key().public_key().key_data().ed25519().unwrap().0;
    SkKey::new(
        sk_public_key(SkAlgorithm::Ed25519, &raw_public, DEFAULT_APPLICATION).unwrap(),
        vec![7; 16],
        SK_USER_PRESENCE_REQUIRED,
        "sk",
    )
    .unwrap()
    .to_private_key()
    .unwrap()
}

/// Vault stand-in returning one OpenSSH key text as an `SshKey` entry.
struct SingleKeyVault(String);

impl CredentialProvider for SingleKeyVault {
    fn resolve(
        &self,
        _credential: CredentialRef,
    ) -> BoxFuture<'_, Result<EntryKind, CredentialError>> {
        let text = self.0.clone().into_bytes();
        Box::pin(async move {
            Ok(EntryKind::SshKey {
                private_key: Secret::new(text),
                passphrase: None,
            })
        })
    }
}

#[test]
fn is_security_key_recognises_only_openssh_sk_stubs() {
    let sk = security_key_stub();
    assert!(keys::is_security_key(&to_openssh(&sk, None)));
    let encrypted = to_openssh(&sk, Some("pw"));
    assert!(keys::is_encrypted(&encrypted).unwrap());
    assert!(keys::is_security_key(&encrypted));

    let ed25519 = ed25519_key_for_ppk();
    assert!(!keys::is_security_key(&to_openssh(&ed25519, None)));
    assert!(!keys::is_security_key(&to_openssh(&ed25519, Some("pw"))));
    assert!(!keys::is_security_key(&to_openssh(&ecdsa_p256_key(), None)));
    assert!(!keys::is_security_key(&ed25519_to_ppk(
        &ed25519,
        "fixture",
        PpkEncryption::None
    )));
    assert!(!keys::is_security_key("not a key"));
    assert!(!keys::is_security_key(
        "-----BEGIN OPENSSH PRIVATE KEY-----\ngarbage\n-----END OPENSSH PRIVATE KEY-----\n"
    ));
}

#[tokio::test]
async fn encrypted_security_key_files_and_vault_entries_are_skipped_without_a_passphrase_prompt() {
    let key = ed25519_key();
    let encrypted_sk = to_openssh(&security_key_stub(), Some("pw"));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("id_ed25519_sk");
    std::fs::write(&path, &encrypted_sk).unwrap();
    let server = TestServer::start(Behavior {
        methods: vec![MethodKind::PublicKey],
        keys: vec![key.public_key().clone()],
        ..Behavior::default()
    })
    .await;
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry.register_signer(Arc::new(LocalKeySigner::new(
        vec![
            KeySpec::new(KeySource::File(path)),
            KeySpec::new(KeySource::Vault(CredentialRef::random())),
            KeySpec::new(KeySource::Loaded(Box::new(LoadedKey::new(key, "plain")))),
        ],
        Some(Arc::new(SingleKeyVault(encrypted_sk))),
    )));
    let prompter = ScriptedPrompter::new(Vec::new());
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let success = bounded(client.authenticate(&registry, prompter.clone()))
        .await
        .unwrap();

    assert_eq!(success.method, AuthMethodKind::PublicKey);
    assert_eq!(prompter.kinds(), []);
    assert_eq!(
        server.log_with("auth:publickey-offered:"),
        ["auth:publickey-offered:ssh-ed25519"]
    );
}

#[tokio::test]
async fn encrypted_ordinary_key_file_still_prompts_once_and_loads() {
    let key = ed25519_key();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("id_ed25519");
    std::fs::write(&path, to_openssh(&key, Some("pw"))).unwrap();
    let server = TestServer::start(Behavior {
        methods: vec![MethodKind::PublicKey],
        keys: vec![key.public_key().clone()],
        ..Behavior::default()
    })
    .await;
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry.register_signer(Arc::new(LocalKeySigner::new(
        vec![KeySpec::new(KeySource::File(path))],
        None,
    )));
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["pw"])]);
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let success = bounded(client.authenticate(&registry, prompter.clone()))
        .await
        .unwrap();

    assert_eq!(success.method, AuthMethodKind::PublicKey);
    assert_eq!(
        prompter.kinds(),
        [PromptKind::KeyPassphrase {
            key_label: "id_ed25519".into()
        }]
    );
}
