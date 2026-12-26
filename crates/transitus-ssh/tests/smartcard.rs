//! Smart card publickey authentication against the in-process russh server.
//!
//! - PKCS#11: a SoftHSM2 token (see `softhsm/mod.rs`) supplies RSA and ECDSA keys exposed as
//!   public-key objects and/or X.509 certificates; the server verifies every signature, so a
//!   successful login proves the whole slot -> key -> PIN -> `C_Sign` -> SSH blob chain.
//! - Windows CNG: a fake [`CngProvider`] with software P-256 keys drives the same signer logic
//!   on every OS (the real Win32 provider has its own tests in `smartcard/windows_cng/native.rs`).
//! - Real hardware (YubiKey PIV, CAC): `#[ignore]`d tests gated by environment variables; the
//!   manual checklist is `docs/dev/smartcard-ssh-manual-checks.md`.
//!
//! SoftHSM2 tests skip loudly when the module is missing, unless `TRANSITUS_REQUIRE_SOFTHSM` is
//! set (CI).

mod common;
mod softhsm;

use std::io;
use std::sync::{Arc, Mutex, Once};

use common::*;
use cryptoki::session::SessionState;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use russh::MethodKind;
use russh::keys::ssh_key::public::{EcdsaPublicKey, KeyData};
use russh::keys::ssh_key::{Algorithm, EcdsaCurve, Signature};
use russh::keys::{Certificate, HashAlg, PrivateKey, PublicKey};
use softhsm::{Exposure, KeyKind, KeySpec, Token, softhsm};
use transitus_core::model::SmartCardKeyChoice;
use transitus_ssh::auth::{AttemptResult, AuthError, AuthMethodKind, AuthRegistry, AuthSuccess};
use transitus_ssh::client::SshClient;
use transitus_ssh::error::SshError;
use transitus_ssh::prompt::{NoPrompter, PromptKind};
use transitus_ssh::signer::{SignerContext, SignerError, SshSigner};
use transitus_ssh::smartcard::pkcs11::Pkcs11Backend;
use transitus_ssh::smartcard::{
    CardBackend, CngCertificate, CngError, CngKey, CngProvider, KeyFilter, MAX_LISTED_KEYS,
    SignScheme, SmartCardSigner,
};

/// The shared SoftHSM2 fixture and a guard serializing this test against the others in the
/// process (see `SoftHsm::serialize`), or an early return when SoftHSM2 is not installed.
/// Usage: `let (hsm, _serial) = hsm!();`.
macro_rules! hsm {
    () => {
        match softhsm() {
            Some(hsm) => (hsm, hsm.serialize().await),
            None => return,
        }
    };
}

fn key_server(keys: Vec<PublicKey>, certificates_only: bool) -> Behavior {
    Behavior {
        methods: vec![MethodKind::PublicKey],
        keys,
        certificates_only,
        ..Behavior::default()
    }
}

async fn authenticate(
    server: &TestServer,
    signer: SmartCardSigner,
    prompter: Arc<ScriptedPrompter>,
) -> Result<AuthSuccess, SshError> {
    let mut registry = AuthRegistry::standard(Default::default());
    registry.register_signer(Arc::new(signer));
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    bounded(client.authenticate(&registry, prompter)).await
}

fn pin_prompts(prompter: &ScriptedPrompter) -> Vec<String> {
    prompter
        .kinds()
        .into_iter()
        .filter_map(|kind| match kind {
            PromptKind::Pin { device_label } => Some(device_label),
            _ => None,
        })
        .collect()
}

fn token_signer(hsm: &softhsm::SoftHsm, token: &Token) -> SmartCardSigner {
    SmartCardSigner::pkcs11_module(hsm.module.clone())
        .with_filter(KeyFilter::default().token_label(token.label.clone()))
}

/// Signs `data` as the negotiator would and checks the blob against `public_key`.
async fn sign_and_verify(
    signer: &SmartCardSigner,
    context: &SignerContext<'_>,
    identity: &transitus_ssh::signer::SignerIdentity,
    hash_alg: Option<HashAlg>,
) -> Signature {
    use russh::keys::signature::Verifier;
    let data = b"ssh userauth signed data";
    let blob = signer
        .sign(context, identity, hash_alg, data)
        .await
        .unwrap_or_else(|err| panic!("sign failed: {err}"));
    let signature = Signature::try_from(blob.as_slice()).expect("decodable blob");
    identity
        .public_key
        .key_data()
        .verify(data, &signature)
        .expect("signature verifies against the token's public key");
    assert!(
        identity
            .public_key
            .key_data()
            .verify(b"other data", &signature)
            .is_err()
    );
    signature
}

#[tokio::test]
async fn softhsm_rsa_key_authenticates_after_one_pin_prompt() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p5-rsa",
        "246810",
        &[KeySpec::new(
            KeyKind::Rsa,
            "rsa auth",
            1,
            Exposure::PublicKey,
        )],
    );
    let server = TestServer::start(key_server(token.keys.clone(), false)).await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["246810"])]);

    let success = authenticate(&server, token_signer(hsm, &token), prompter.clone())
        .await
        .unwrap_or_else(|err| panic!("{err}; server log: {:?}", server.log()));

    assert_eq!(success.method, AuthMethodKind::PublicKey);
    assert!(
        server
            .log_with("auth:publickey:")
            .contains(&"auth:publickey:ssh-rsa".to_owned())
    );
    assert_eq!(pin_prompts(&prompter), ["p5-rsa"]);
}

#[tokio::test]
async fn softhsm_p521_key_authenticates_after_one_pin_prompt() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p5-p521",
        "135790",
        &[KeySpec::new(
            KeyKind::P521,
            "p521 auth",
            1,
            Exposure::PublicKey,
        )],
    );
    let server = TestServer::start(key_server(token.keys.clone(), false)).await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["135790"])]);

    let success = authenticate(&server, token_signer(hsm, &token), prompter.clone())
        .await
        .unwrap_or_else(|err| panic!("{err}; server log: {:?}", server.log()));

    assert_eq!(success.method, AuthMethodKind::PublicKey);
    assert!(
        server
            .log_with("auth:publickey:")
            .contains(&"auth:publickey:ecdsa-sha2-nistp521".to_owned())
    );
    assert_eq!(pin_prompts(&prompter), ["p5-p521"]);
}

#[tokio::test]
async fn softhsm_ecdsa_keys_authenticate_on_both_curves() {
    let (hsm, _serial) = hsm!();
    for (kind, name) in [(KeyKind::P256, "p5-p256"), (KeyKind::P384, "p5-p384")] {
        let token = hsm.provision(
            name,
            "135790",
            &[KeySpec::new(kind, "ec auth", 1, Exposure::PublicKey)],
        );
        let server = TestServer::start(key_server(token.keys.clone(), false)).await;
        let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["135790"])]);
        authenticate(&server, token_signer(hsm, &token), prompter)
            .await
            .unwrap_or_else(|err| panic!("{name}: {err}; server log: {:?}", server.log()));
        let expected = match kind {
            KeyKind::P256 => "auth:publickey:ecdsa-sha2-nistp256",
            _ => "auth:publickey:ecdsa-sha2-nistp384",
        };
        assert!(server.log().contains(&expected.to_owned()), "{name}");
    }
}

#[tokio::test]
async fn softhsm_signatures_validate_against_the_public_key_for_every_scheme() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p5-schemes",
        "112233",
        &[
            KeySpec::new(KeyKind::Rsa, "rsa", 1, Exposure::PublicKey),
            KeySpec::new(KeyKind::P256, "p256", 2, Exposure::PublicKey),
            KeySpec::new(KeyKind::P384, "p384", 3, Exposure::PublicKey),
            KeySpec::new(KeyKind::P521, "p521", 4, Exposure::PublicKey),
        ],
    );
    let signer = token_signer(hsm, &token);
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["112233"])]);
    let context = SignerContext {
        host: "host",
        port: 22,
        username: "alice",
        prompter: &*prompter,
    };

    let identities = signer.identities(&context).await.unwrap();
    assert_eq!(identities.len(), 4);
    // Discovery reads public objects only: no PIN was asked yet.
    assert!(pin_prompts(&prompter).is_empty());

    for identity in &identities {
        match identity.public_key.key_data() {
            KeyData::Rsa(_) => {
                let sha256 =
                    sign_and_verify(&signer, &context, identity, Some(HashAlg::Sha256)).await;
                assert_eq!(
                    sha256.algorithm(),
                    Algorithm::Rsa {
                        hash: Some(HashAlg::Sha256)
                    }
                );
                let sha512 =
                    sign_and_verify(&signer, &context, identity, Some(HashAlg::Sha512)).await;
                assert_eq!(
                    sha512.algorithm(),
                    Algorithm::Rsa {
                        hash: Some(HashAlg::Sha512)
                    }
                );
                // Legacy SHA-1 ssh-rsa is refused rather than signed.
                assert!(signer.sign(&context, identity, None, b"x").await.is_err());
            }
            KeyData::Ecdsa(EcdsaPublicKey::NistP256(_)) => {
                let signature = sign_and_verify(&signer, &context, identity, None).await;
                assert_eq!(
                    signature.algorithm(),
                    Algorithm::Ecdsa {
                        curve: EcdsaCurve::NistP256
                    }
                );
            }
            KeyData::Ecdsa(EcdsaPublicKey::NistP384(_)) => {
                let signature = sign_and_verify(&signer, &context, identity, None).await;
                assert_eq!(
                    signature.algorithm(),
                    Algorithm::Ecdsa {
                        curve: EcdsaCurve::NistP384
                    }
                );
            }
            KeyData::Ecdsa(EcdsaPublicKey::NistP521(_)) => {
                let signature = sign_and_verify(&signer, &context, identity, None).await;
                assert_eq!(
                    signature.algorithm(),
                    Algorithm::Ecdsa {
                        curve: EcdsaCurve::NistP521
                    }
                );
            }
            other => panic!("unexpected key {other:?}"),
        }
    }
    // One login served all keys and all signatures.
    assert_eq!(pin_prompts(&prompter), ["p5-schemes"]);
}

#[tokio::test]
async fn softhsm_keys_are_discovered_from_public_objects_and_x509_certificates() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p5-exposure",
        "112233",
        &[
            KeySpec::new(KeyKind::P256, "plain", 1, Exposure::PublicKey),
            KeySpec::new(KeyKind::P256, "cert only", 2, Exposure::Certificate),
            KeySpec::new(KeyKind::Rsa, "both", 3, Exposure::Both),
        ],
    );
    let backend = Pkcs11Backend::from_module(hsm.module.clone());
    let prompter = ScriptedPrompter::new(vec![]);
    let context = SignerContext {
        host: "host",
        port: 22,
        username: "alice",
        prompter: &*prompter,
    };

    let keys = backend.keys(&context).await.unwrap();
    let ours: Vec<_> = keys
        .iter()
        .filter(|key| key.token == "p5-exposure")
        .collect();
    assert_eq!(
        ours.len(),
        3,
        "one entry per key, certificate and public object merged"
    );
    let find = |label: &str| ours.iter().find(|key| key.label == label).unwrap();

    // Plain public-key path: no certificate on the token.
    assert!(!find("plain").has_certificate);
    assert_eq!(find("plain").public_key, token.keys[0]);
    // Certificate-backed path: the public key is lifted from the X.509 certificate alone.
    assert!(find("cert only").has_certificate);
    assert_eq!(find("cert only").public_key, token.keys[1]);
    assert!(find("both").has_certificate);
    assert_eq!(find("both").public_key, token.keys[2]);
    assert!(
        pin_prompts(&prompter).is_empty(),
        "discovery never asks for a PIN"
    );
}

#[tokio::test]
async fn softhsm_certificate_only_key_authenticates() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p5-cert-auth",
        "112233",
        &[KeySpec::new(
            KeyKind::P256,
            "piv auth",
            1,
            Exposure::Certificate,
        )],
    );
    let server = TestServer::start(key_server(token.keys.clone(), false)).await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["112233"])]);
    authenticate(&server, token_signer(hsm, &token), prompter)
        .await
        .unwrap_or_else(|err| panic!("{err}; server log: {:?}", server.log()));
}

fn openssh_certificate(public_key: &PublicKey, principal: &str) -> Certificate {
    let ca = ed25519_key();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut builder = russh::keys::ssh_key::certificate::Builder::new_with_random_nonce(
        &mut rng(),
        public_key.key_data().clone(),
        now - 60,
        now + 3600,
    )
    .unwrap();
    builder
        .cert_type(russh::keys::ssh_key::certificate::CertType::User)
        .unwrap()
        .valid_principal(principal)
        .unwrap();
    builder.sign(&ca).unwrap()
}

#[tokio::test]
async fn softhsm_openssh_certificate_is_offered_after_the_plain_key() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p5-openssh-cert",
        "112233",
        &[KeySpec::new(KeyKind::P256, "auth", 1, Exposure::Both)],
    );
    let certificate = openssh_certificate(&token.keys[0], "alice");
    // The server accepts only certificates: the plain key is offered first and rejected.
    let server = TestServer::start(key_server(token.keys.clone(), true)).await;
    let signer = token_signer(hsm, &token).with_openssh_certificate(certificate);
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["112233"])]);

    authenticate(&server, signer, prompter.clone())
        .await
        .unwrap_or_else(|err| panic!("{err}; server log: {:?}", server.log()));

    let log = server.log_with("auth:");
    let plain = log
        .iter()
        .position(|e| e == "auth:publickey:ecdsa-sha2-nistp256")
        .expect("plain key tried first");
    let cert = log
        .iter()
        .position(|e| e == "auth:certificate")
        .expect("certificate used");
    assert!(plain < cert, "{log:?}");
    // Both attempts shared one login.
    assert_eq!(pin_prompts(&prompter).len(), 1);
}

#[tokio::test]
async fn softhsm_key_filter_narrows_the_offered_identities() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p5-filter",
        "112233",
        &[
            KeySpec::new(KeyKind::P256, "first", 1, Exposure::PublicKey),
            KeySpec::new(KeyKind::P256, "second", 2, Exposure::PublicKey),
        ],
    );
    let prompter = ScriptedPrompter::new(vec![]);
    let context = SignerContext {
        host: "host",
        port: 22,
        username: "alice",
        prompter: &*prompter,
    };
    let base = || SmartCardSigner::pkcs11_module(hsm.module.clone());

    let by_label = base().with_filter(
        KeyFilter::default()
            .token_label("p5-filter")
            .key_label("second"),
    );
    let identities = by_label.identities(&context).await.unwrap();
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].public_key, token.keys[1]);

    let fingerprint = token.keys[0].fingerprint(HashAlg::Sha256).to_string();
    let by_fingerprint = base().with_filter(KeyFilter::default().fingerprint(fingerprint));
    let identities = by_fingerprint.identities(&context).await.unwrap();
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].public_key, token.keys[0]);

    let nothing = base().with_filter(KeyFilter::default().token_label("no such token"));
    assert!(matches!(
        nothing.identities(&context).await,
        Err(SignerError::ChosenKeyNotFound)
    ));
    assert!(
        base().identities(&context).await.unwrap().len() >= 2,
        "unfiltered offers every key"
    );
}

#[tokio::test]
async fn softhsm_lists_every_key_without_a_pin_and_a_choice_signs_with_only_that_key() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p17-pick",
        "112233",
        &[
            KeySpec::new(KeyKind::P256, "first", 1, Exposure::PublicKey),
            KeySpec::new(KeyKind::P256, "second", 2, Exposure::PublicKey),
        ],
    );
    let base = || SmartCardSigner::pkcs11_module(hsm.module.clone());

    // Listing has no prompter to ask for a PIN, and reports public data only.
    let mut listed = base().list_keys().await.unwrap();
    listed.retain(|info| info.token == "p17-pick");
    listed.sort_by(|a, b| a.label.cmp(&b.label));
    assert_eq!(
        listed
            .iter()
            .map(|info| info.label.as_str())
            .collect::<Vec<_>>(),
        ["first", "second"]
    );
    for (info, key) in listed.iter().zip(&token.keys) {
        assert_eq!(
            info.fingerprint,
            key.fingerprint(HashAlg::Sha256).to_string()
        );
        assert_eq!(info.algorithm, "ecdsa-sha2-nistp256");
    }

    // The choice made from the list offers exactly that key, and only it is signed with.
    let filter = KeyFilter::from(&listed[1].choice());
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["112233"])]);
    let chosen = base().with_filter(filter.clone());
    let server = TestServer::start(key_server(token.keys.clone(), false)).await;
    authenticate(&server, chosen, prompter.clone())
        .await
        .unwrap_or_else(|err| panic!("{err}; server log: {:?}", server.log()));
    assert_eq!(pin_prompts(&prompter), ["p17-pick"]);

    // A server that accepts only the other key is not offered it: no fallback.
    let other_only = TestServer::start(key_server(vec![token.keys[0].clone()], false)).await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["112233"])]);
    let result = authenticate(&other_only, base().with_filter(filter), prompter.clone()).await;
    assert!(result.is_err(), "the other key must not be tried");

    // A choice that matches no key on the cards signs nothing and says so.
    let gone = SmartCardKeyChoice {
        fingerprint: Some("SHA256:gone".to_owned()),
        ..listed[1].choice()
    };
    let prompter = ScriptedPrompter::new(vec![]);
    let err = authenticate(
        &server,
        base().with_filter(KeyFilter::from(&gone)),
        prompter.clone(),
    )
    .await
    .unwrap_err();
    assert!(pin_prompts(&prompter).is_empty(), "no key was signed with");
    let SshError::Auth(AuthError::Exhausted { attempts }) = err else {
        panic!("unexpected error {err}");
    };
    assert!(attempts.iter().any(|attempt| matches!(
        &attempt.result,
        AttemptResult::NotApplicable { reason }
            if reason == "the chosen smart card key was not found"
    )));
}

#[tokio::test]
async fn softhsm_pkcs11_module_is_found_by_path_and_shared_between_signers() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p5-by-path",
        "112233",
        &[KeySpec::new(KeyKind::P256, "auth", 1, Exposure::PublicKey)],
    );
    let server = TestServer::start(key_server(token.keys.clone(), false)).await;
    // Two signers (as two concurrent connections would create) on the same module path: the
    // module is initialized once per process, so both must work.
    for _ in 0..2 {
        let signer = SmartCardSigner::pkcs11(Some(&hsm.module_path))
            .unwrap()
            .with_filter(KeyFilter::default().token_label("p5-by-path"));
        let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["112233"])]);
        authenticate(&server, signer, prompter)
            .await
            .unwrap_or_else(|err| panic!("{err}; server log: {:?}", server.log()));
    }
}

#[tokio::test]
async fn an_unloadable_pkcs11_module_is_a_signer_error_not_a_panic() {
    let signer = SmartCardSigner::pkcs11(Some(std::path::Path::new("/no/such/pkcs11-module.so")))
        .expect("an explicit path always wins discovery");
    let prompter = ScriptedPrompter::new(vec![]);
    let context = SignerContext {
        host: "host",
        port: 22,
        username: "alice",
        prompter: &*prompter,
    };
    match signer.identities(&context).await {
        Err(SignerError::Backend(message)) => assert!(message.contains("cannot load"), "{message}"),
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn softhsm_logout_and_session_close_follow_auth_finished_and_drop() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p5-teardown",
        "112233",
        &[KeySpec::new(KeyKind::P256, "auth", 1, Exposure::PublicKey)],
    );
    // A long-lived probe session observes the token-wide login state.
    let probe = hsm.module.open_public_session(token.slot).unwrap();
    let (state, baseline) = hsm.observe(&token, &probe);
    assert_eq!(state, SessionState::RoPublic);

    // Full authentication: `auth_finished` runs when it ends.
    let server = TestServer::start(key_server(token.keys.clone(), false)).await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["112233"])]);
    authenticate(&server, token_signer(hsm, &token), prompter)
        .await
        .unwrap();
    let (state, count) = hsm.observe(&token, &probe);
    assert_eq!(
        state,
        SessionState::RoPublic,
        "logged out after authentication"
    );
    assert_eq!(count, baseline, "no PKCS#11 session left open");

    // Signer dropped without `auth_finished`: the session guard still logs out and closes.
    let signer = token_signer(hsm, &token);
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["112233"])]);
    let context = SignerContext {
        host: "host",
        port: 22,
        username: "alice",
        prompter: &*prompter,
    };
    let identities = signer.identities(&context).await.unwrap();
    signer
        .sign(&context, &identities[0], None, b"data")
        .await
        .unwrap();
    let (state, count) = hsm.observe(&token, &probe);
    assert!(
        matches!(state, SessionState::RoUser | SessionState::RwUser),
        "logged in while the signer lives: {state:?}"
    );
    if let (Some(open), Some(baseline)) = (count, baseline) {
        assert_eq!(open, baseline + 1, "the signer holds one session");
    }
    drop(signer);
    let (state, count) = hsm.observe(&token, &probe);
    assert_eq!(
        state,
        SessionState::RoPublic,
        "logged out when the signer is dropped"
    );
    assert_eq!(count, baseline, "no PKCS#11 session left open");

    // Explicit `auth_finished` does the same and can be repeated.
    let signer = token_signer(hsm, &token);
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["112233"])]);
    let context = SignerContext {
        prompter: &*prompter,
        ..context
    };
    let identities = signer.identities(&context).await.unwrap();
    signer
        .sign(&context, &identities[0], None, b"data")
        .await
        .unwrap();
    signer.auth_finished().await;
    signer.auth_finished().await;
    assert_eq!(hsm.observe(&token, &probe).0, SessionState::RoPublic);
}

/// Signs once with the first key of `signer`.
async fn signs(signer: &SmartCardSigner, prompter: &ScriptedPrompter) -> Result<(), SignerError> {
    let context = SignerContext {
        host: "host",
        port: 22,
        username: "alice",
        prompter,
    };
    let identities = signer.identities(&context).await?;
    signer
        .sign(&context, &identities[0], None, b"data")
        .await
        .map(|_| ())
}

#[tokio::test]
async fn closing_one_session_keeps_the_other_logged_in() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p5-two-users",
        "112233",
        &[KeySpec::new(KeyKind::P256, "auth", 1, Exposure::PublicKey)],
    );
    let pin = || ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["112233"])]);
    let (first, first_prompter) = (token_signer(hsm, &token), pin());
    let (second, second_prompter) = (token_signer(hsm, &token), pin());
    signs(&first, &first_prompter).await.unwrap();
    signs(&second, &second_prompter).await.unwrap();

    first.auth_finished().await;
    signs(&second, &second_prompter)
        .await
        .expect("the second connection is still logged in");
    assert_eq!(pin_prompts(&second_prompter).len(), 1);

    second.auth_finished().await;
    assert_eq!(hsm.session_state(&token), SessionState::RoPublic);
}

#[tokio::test]
async fn a_public_session_does_not_log_out() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p5-public",
        "112233",
        &[KeySpec::new(KeyKind::P256, "auth", 1, Exposure::PublicKey)],
    );
    let signer = token_signer(hsm, &token);
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["112233"])]);
    signs(&signer, &prompter).await.unwrap();

    hsm.module.open_public_session(token.slot).unwrap().close();

    signs(&signer, &prompter)
        .await
        .expect("listing keys does not log the signer out");
    assert_eq!(pin_prompts(&prompter).len(), 1);
}

#[tokio::test]
async fn a_wrong_pin_costs_one_attempt_across_all_keys_of_the_token() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p5-pin-retry",
        "112233",
        &[
            KeySpec::new(KeyKind::P256, "first", 1, Exposure::PublicKey),
            KeySpec::new(KeyKind::P256, "second", 2, Exposure::PublicKey),
        ],
    );
    let server = TestServer::start(key_server(token.keys.clone(), false)).await;
    assert!(!hsm.pin_flags(&token).count_low);

    // Two keys on the token, one wrong PIN: one prompt, one spent attempt (the token's retry
    // state moves to "count low"), and both keys fail without a second prompt.
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["000000"])]);
    let result = authenticate(&server, token_signer(hsm, &token), prompter.clone()).await;
    assert!(result.is_err());
    assert_eq!(pin_prompts(&prompter).len(), 1);
    assert!(
        hsm.pin_flags(&token).count_low,
        "exactly one attempt was spent"
    );
    assert!(server.log_with("auth:publickey:").is_empty());

    // The right PIN still works afterwards.
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["112233"])]);
    authenticate(&server, token_signer(hsm, &token), prompter)
        .await
        .unwrap();
}

/// A signer restricted to `token` and the typed key id and/or label, as the session editor
/// stores them (no fingerprint).
fn typed_signer(
    hsm: &softhsm::SoftHsm,
    token: &Token,
    id: Option<&str>,
    label: Option<&str>,
) -> SmartCardSigner {
    let choice = SmartCardKeyChoice {
        token_label: Some(token.label.clone()),
        key_label: label.map(str::to_owned),
        key_id: id.map(str::to_owned),
        fingerprint: None,
    };
    SmartCardSigner::pkcs11_module(hsm.module.clone()).with_filter(KeyFilter::from(&choice))
}

/// The `NotApplicable` reason of the publickey attempt in a failed authentication.
fn publickey_reason(err: SshError) -> String {
    let SshError::Auth(AuthError::Exhausted { attempts }) = err else {
        panic!("unexpected error {err}");
    };
    attempts
        .iter()
        .find_map(|attempt| match &attempt.result {
            AttemptResult::NotApplicable { reason } => Some(reason.clone()),
            _ => None,
        })
        .expect("a publickey attempt that found no key")
}

#[tokio::test]
async fn softhsm_private_only_key_is_found_by_id_or_label_after_login_and_authenticates() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p30-hidden",
        "246810",
        &[
            KeySpec::new(KeyKind::P256, "listed", 1, Exposure::PublicKey),
            KeySpec::new(KeyKind::Rsa, "hidden rsa", 0x2A, Exposure::PrivateOnly),
        ],
    );
    let hidden = token.keys[1].clone();

    // The login-free listing is unchanged: it shows the public key only.
    let listed = SmartCardSigner::pkcs11_module(hsm.module.clone())
        .list_keys()
        .await
        .unwrap();
    let labels: Vec<&str> = listed
        .iter()
        .filter(|info| info.token == "p30-hidden")
        .map(|info| info.label.as_str())
        .collect();
    assert_eq!(labels, ["listed"]);

    let server = TestServer::start(key_server(vec![hidden.clone()], false)).await;
    for (id, label) in [(Some("2A"), None), (None, Some("hidden rsa"))] {
        let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["246810"])]);
        let success = authenticate(
            &server,
            typed_signer(hsm, &token, id, label),
            prompter.clone(),
        )
        .await
        .unwrap_or_else(|err| panic!("{id:?}/{label:?}: {err}; server log: {:?}", server.log()));
        assert_eq!(success.method, AuthMethodKind::PublicKey);
        assert_eq!(pin_prompts(&prompter), ["p30-hidden"], "one PIN, at lookup");
    }
    assert!(
        server
            .log_with("auth:publickey:")
            .contains(&"auth:publickey:ssh-rsa".to_owned())
    );
}

#[tokio::test]
async fn softhsm_key_shown_only_after_login_takes_its_public_half_from_the_private_object() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p30-login-only",
        "246810",
        &[
            KeySpec::new(KeyKind::P256, "login ec", 3, Exposure::LoginOnly),
            KeySpec::new(KeyKind::P256, "private ec", 4, Exposure::PrivateOnly),
        ],
    );
    let prompter = ScriptedPrompter::new(vec![
        ScriptedResponse::Answers(vec!["246810"]),
        ScriptedResponse::Answers(vec!["246810"]),
    ]);
    let context = SignerContext {
        host: "host",
        port: 22,
        username: "alice",
        prompter: &*prompter,
    };

    // A public-key object marked private is read once logged in.
    let signer = typed_signer(hsm, &token, None, Some("login ec"));
    let identities = signer.identities(&context).await.unwrap();
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].public_key, token.keys[0]);
    sign_and_verify(&signer, &context, &identities[0], None).await;
    signer.auth_finished().await;

    // A private EC key alone: SoftHSM2 (2.6) gives it no CKA_EC_POINT or CKA_PUBLIC_KEY_INFO,
    // so its public half cannot be derived and the error says so instead of guessing.
    let signer = typed_signer(hsm, &token, Some("04"), None);
    match signer.identities(&context).await {
        Err(SignerError::ChosenKeyLookup(reason)) => {
            assert!(reason.contains("public key is not readable"), "{reason}");
            assert!(reason.contains("id 04"), "{reason}");
        }
        other => panic!("{:?}", other.map(|identities| identities.len())),
    }
    signer.auth_finished().await;
}

#[tokio::test]
async fn softhsm_ambiguous_or_missing_typed_keys_are_refused_by_name() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p30-ambiguous",
        "246810",
        &[
            KeySpec::new(KeyKind::Rsa, "dup", 5, Exposure::PrivateOnly),
            KeySpec::new(KeyKind::Rsa, "dup", 6, Exposure::PrivateOnly),
        ],
    );
    let server = TestServer::start(key_server(token.keys.clone(), false)).await;

    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["246810"])]);
    let err = authenticate(
        &server,
        typed_signer(hsm, &token, None, Some("dup")),
        prompter,
    )
    .await
    .unwrap_err();
    let reason = publickey_reason(err);
    assert!(reason.contains("label \"dup\""), "{reason}");
    assert!(reason.contains("2 private keys"), "{reason}");
    assert!(server.log_with("auth:publickey:").is_empty(), "no guess");

    // The id tells them apart.
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["246810"])]);
    authenticate(
        &server,
        typed_signer(hsm, &token, Some("06"), Some("dup")),
        prompter,
    )
    .await
    .unwrap_or_else(|err| panic!("{err}; server log: {:?}", server.log()));

    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["246810"])]);
    let err = authenticate(
        &server,
        typed_signer(hsm, &token, Some("99"), None),
        prompter,
    )
    .await
    .unwrap_err();
    let reason = publickey_reason(err);
    assert!(reason.contains("id 99"), "{reason}");
    assert!(reason.contains("no private key"), "{reason}");

    // A key id that is not hex is refused before any PIN is asked for.
    let prompter = ScriptedPrompter::new(vec![]);
    let err = authenticate(
        &server,
        typed_signer(hsm, &token, Some("0g"), None),
        prompter.clone(),
    )
    .await
    .unwrap_err();
    assert!(publickey_reason(err).contains("hex"));
    assert!(pin_prompts(&prompter).is_empty());
}

#[tokio::test]
async fn softhsm_a_wrong_pin_at_lookup_fails_fast() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p30-wrong-pin",
        "246810",
        &[KeySpec::new(
            KeyKind::Rsa,
            "hidden",
            7,
            Exposure::PrivateOnly,
        )],
    );
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["000000"])]);
    let context = SignerContext {
        host: "host",
        port: 22,
        username: "alice",
        prompter: &*prompter,
    };
    let signer = typed_signer(hsm, &token, Some("07"), None);
    for _ in 0..2 {
        match signer.identities(&context).await {
            Err(SignerError::ChosenKeyLookup(reason)) => {
                assert!(reason.contains("incorrect PIN"), "{reason}");
                assert!(reason.contains("id 07"), "{reason}");
            }
            other => panic!("{:?}", other.map(|identities| identities.len())),
        }
    }
    assert_eq!(
        pin_prompts(&prompter).len(),
        1,
        "the failed login is not retried"
    );
    assert!(hsm.pin_flags(&token).count_low, "one attempt was spent");
    signer.auth_finished().await;
}

#[tokio::test]
async fn a_cancelled_or_unavailable_pin_skips_the_token_without_prompting_again() {
    let (hsm, _serial) = hsm!();
    let token = hsm.provision(
        "p5-pin-cancel",
        "112233",
        &[
            KeySpec::new(KeyKind::P256, "first", 1, Exposure::PublicKey),
            KeySpec::new(KeyKind::P256, "second", 2, Exposure::PublicKey),
        ],
    );
    let server = TestServer::start(key_server(token.keys.clone(), false)).await;

    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Cancel]);
    assert!(
        authenticate(&server, token_signer(hsm, &token), prompter.clone())
            .await
            .is_err()
    );
    assert_eq!(pin_prompts(&prompter).len(), 1);

    // Headless: the prompter has no user; the token is left alone and the error says why.
    let signer = token_signer(hsm, &token);
    let context = SignerContext {
        host: "host",
        port: 22,
        username: "alice",
        prompter: &NoPrompter,
    };
    let identities = signer.identities(&context).await.unwrap();
    let err = signer
        .sign(&context, &identities[0], None, b"data")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("no interactive user"), "{err}");
    let err = signer
        .sign(&context, &identities[1], None, b"data")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("no interactive user"), "{err}");

    // The token was never touched: the right PIN still works afterwards.
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["112233"])]);
    authenticate(&server, token_signer(hsm, &token), prompter)
        .await
        .unwrap();
}

/// Captures every tracing event of the process, for the PIN redaction scan.
struct LogCapture;

static CAPTURED: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct CaptureWriter;

impl io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        CAPTURED.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
    type Writer = CaptureWriter;

    fn make_writer(&'a self) -> CaptureWriter {
        CaptureWriter
    }
}

fn capture_logs() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(LogCapture)
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("no other global subscriber");
    });
}

#[tokio::test]
async fn softhsm_pins_never_reach_the_logs() {
    let (hsm, _serial) = hsm!();
    capture_logs();
    const PIN: &str = "SENTINEL-PIN-91827";
    const WRONG_PIN: &str = "SENTINEL-WRONG-55123";
    let good = hsm.provision(
        "p5-log-good",
        PIN,
        &[KeySpec::new(KeyKind::P256, "auth", 1, Exposure::Both)],
    );
    let bad = hsm.provision(
        "p5-log-bad",
        PIN,
        &[KeySpec::new(KeyKind::P256, "auth", 1, Exposure::Both)],
    );

    // A successful login and a refused one, both through the PIN entry path.
    let server = TestServer::start(key_server(
        good.keys.iter().chain(&bad.keys).cloned().collect(),
        false,
    ))
    .await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec![PIN])]);
    authenticate(&server, token_signer(hsm, &good), prompter)
        .await
        .unwrap();
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec![WRONG_PIN])]);
    assert!(
        authenticate(&server, token_signer(hsm, &bad), prompter)
            .await
            .is_err()
    );

    let log = String::from_utf8_lossy(&CAPTURED.lock().unwrap()).into_owned();
    assert!(
        log.contains("smart card login succeeded") && log.contains("smart card login failed"),
        "the PIN entry paths were exercised and logged:\n{log}"
    );
    for secret in [PIN, WRONG_PIN] {
        assert!(!log.contains(secret), "a PIN leaked into the logs:\n{log}");
    }
}

/// What the fake certificate store and key handle observed.
#[derive(Default)]
struct CngLog {
    events: Vec<String>,
    schemes: Vec<(SignScheme, Vec<u8>)>,
}

struct FakeCert {
    der: Vec<u8>,
    label: String,
    signing_key: Option<p256::ecdsa::SigningKey>,
}

struct FakeCng {
    certs: Vec<FakeCert>,
    provider: &'static str,
    correct_pin: &'static str,
    /// The provider's per-process PIN cache already holds the PIN.
    pin_cached: bool,
    log: Arc<Mutex<CngLog>>,
}

struct FakeKey {
    signing_key: Option<p256::ecdsa::SigningKey>,
    pin_given: bool,
    pin_ok: bool,
    correct_pin: &'static str,
    log: Arc<Mutex<CngLog>>,
}

impl CngProvider for FakeCng {
    fn certificates(&self) -> Result<Vec<CngCertificate>, CngError> {
        Ok(self
            .certs
            .iter()
            .map(|cert| CngCertificate {
                der: cert.der.clone(),
                label: cert.label.clone(),
                provider: self.provider.to_owned(),
            })
            .collect())
    }

    fn open_key(&self, certificate: &CngCertificate) -> Result<Box<dyn CngKey>, CngError> {
        let cert = self
            .certs
            .iter()
            .find(|cert| cert.der == certificate.der)
            .ok_or_else(|| CngError::Failed("unknown certificate".into()))?;
        self.log.lock().unwrap().events.push("open".into());
        Ok(Box::new(FakeKey {
            signing_key: cert.signing_key.clone(),
            pin_given: false,
            pin_ok: self.pin_cached,
            correct_pin: self.correct_pin,
            log: self.log.clone(),
        }))
    }

    fn end_session(&self) {
        self.log.lock().unwrap().events.push("end_session".into());
    }
}

impl CngKey for FakeKey {
    fn set_pin(&mut self, pin: &str) -> Result<(), CngError> {
        self.log.lock().unwrap().events.push("set_pin".into());
        self.pin_given = true;
        self.pin_ok = pin == self.correct_pin;
        Ok(())
    }

    fn sign_hash(&mut self, scheme: SignScheme, digest: &[u8]) -> Result<Vec<u8>, CngError> {
        self.log
            .lock()
            .unwrap()
            .schemes
            .push((scheme, digest.to_vec()));
        if !self.pin_ok {
            return Err(if self.pin_given {
                CngError::PinIncorrect
            } else {
                CngError::PinRequired
            });
        }
        let key = self
            .signing_key
            .as_ref()
            .ok_or_else(|| CngError::Failed("this key cannot sign".into()))?;
        let signature: p256::ecdsa::Signature = key
            .sign_prehash(digest)
            .map_err(|err| CngError::Failed(err.to_string()))?;
        Ok(signature.to_bytes().to_vec())
    }
}

/// A software P-256 key with its SSH public key and an X.509 certificate around it.
fn software_p256_cert(label: &str) -> (FakeCert, PublicKey) {
    let private = PrivateKey::random(
        &mut rng(),
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
    )
    .unwrap();
    let scalar = match private.key_data() {
        russh::keys::ssh_key::private::KeypairData::Ecdsa(
            russh::keys::ssh_key::private::EcdsaKeypair::NistP256 { private, .. },
        ) => private.as_ref().to_vec(),
        _ => unreachable!(),
    };
    let signing_key = p256::ecdsa::SigningKey::from_slice(&scalar).unwrap();
    let public = private.public_key().clone();
    let cert = FakeCert {
        der: softhsm::certificate(&public),
        label: label.to_owned(),
        signing_key: Some(signing_key),
    };
    (cert, public)
}

fn fake_cng(
    certs: Vec<FakeCert>,
    correct_pin: &'static str,
    pin_cached: bool,
) -> (Arc<FakeCng>, Arc<Mutex<CngLog>>) {
    let log = Arc::new(Mutex::new(CngLog::default()));
    let provider = Arc::new(FakeCng {
        certs,
        provider: "Microsoft Smart Card Key Storage Provider",
        correct_pin,
        pin_cached,
        log: log.clone(),
    });
    (provider, log)
}

#[tokio::test]
async fn cng_key_authenticates_after_a_pin_prompt_and_clears_the_pin_cache_at_the_end() {
    let (cert, public) = software_p256_cert("CN=Alice Card (PIV Authentication)");
    let (provider, log) = fake_cng(vec![cert], "424242", false);
    let server = TestServer::start(key_server(vec![public], false)).await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["424242"])]);

    let success = authenticate(&server, SmartCardSigner::cng(provider), prompter.clone())
        .await
        .unwrap_or_else(|err| panic!("{err}; server log: {:?}", server.log()));

    assert_eq!(success.method, AuthMethodKind::PublicKey);
    assert_eq!(
        pin_prompts(&prompter),
        ["CN=Alice Card (PIV Authentication)"]
    );
    let log = log.lock().unwrap();
    // First sign without a PIN (the provider may have it cached), then with it.
    assert_eq!(log.events, ["open", "set_pin", "end_session"]);
    assert_eq!(log.schemes.len(), 2);
    assert!(
        log.schemes
            .iter()
            .all(|(scheme, _)| *scheme == SignScheme::EcdsaP256)
    );
}

#[tokio::test]
async fn cng_lists_its_keys_without_opening_one_and_stops_at_the_limit() {
    let (cert, public) = software_p256_cert("CN=Alice Card");
    let (provider, log) = fake_cng(vec![cert], "424242", false);
    let listed = SmartCardSigner::cng(provider).list_keys().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].label, "CN=Alice Card");
    assert_eq!(listed[0].token, "Microsoft Smart Card Key Storage Provider");
    assert_eq!(
        listed[0].fingerprint,
        public.fingerprint(HashAlg::Sha256).to_string()
    );
    assert!(log.lock().unwrap().events.is_empty(), "no key was opened");

    let many = (0..MAX_LISTED_KEYS + 3)
        .map(|n| software_p256_cert(&format!("CN=Card {n}")).0)
        .collect();
    let (provider, _log) = fake_cng(many, "424242", false);
    let listed = SmartCardSigner::cng(provider).list_keys().await.unwrap();
    assert_eq!(listed.len(), MAX_LISTED_KEYS);
}

#[tokio::test]
async fn cng_key_with_a_cached_pin_signs_without_prompting() {
    let (cert, public) = software_p256_cert("CN=Cached");
    let (provider, log) = fake_cng(vec![cert], "424242", true);
    let server = TestServer::start(key_server(vec![public], false)).await;
    let prompter = ScriptedPrompter::new(vec![]);

    authenticate(&server, SmartCardSigner::cng(provider), prompter.clone())
        .await
        .unwrap_or_else(|err| panic!("{err}; server log: {:?}", server.log()));

    assert!(pin_prompts(&prompter).is_empty());
    assert_eq!(log.lock().unwrap().events, ["open", "end_session"]);
}

#[tokio::test]
async fn cng_wrong_pin_blocks_the_provider_for_the_rest_of_the_authentication() {
    let (first, first_public) = software_p256_cert("CN=First");
    let (second, second_public) = software_p256_cert("CN=Second");
    let (provider, _log) = fake_cng(vec![first, second], "424242", false);
    let server = TestServer::start(key_server(vec![first_public, second_public], false)).await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec!["000000"])]);

    let result = authenticate(&server, SmartCardSigner::cng(provider), prompter.clone()).await;

    assert!(result.is_err());
    assert_eq!(
        pin_prompts(&prompter).len(),
        1,
        "one wrong PIN, one attempt spent"
    );
}

#[tokio::test]
async fn cng_pin_prompt_cancellation_is_reported_and_not_repeated() {
    let (first, first_public) = software_p256_cert("CN=First");
    let (second, second_public) = software_p256_cert("CN=Second");
    let (provider, _log) = fake_cng(vec![first, second], "424242", false);
    let server = TestServer::start(key_server(vec![first_public, second_public], false)).await;
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Cancel]);

    let result = authenticate(&server, SmartCardSigner::cng(provider), prompter.clone()).await;

    assert!(result.is_err());
    assert_eq!(pin_prompts(&prompter).len(), 1);
}

#[tokio::test]
async fn cng_rsa_schemes_hash_on_the_host_and_reach_the_provider() {
    use sha2::{Digest, Sha256, Sha512};
    // An RSA certificate whose key cannot actually sign: only the scheme and digest handed to
    // the provider are asserted (the token's answer fails local verification).
    let rsa_public = PublicKey::from(KeyData::Rsa(
        russh::keys::ssh_key::public::RsaPublicKey::new(
            russh::keys::ssh_key::Mpint::from_bytes(&[1, 0, 1]).unwrap(),
            russh::keys::ssh_key::Mpint::from_bytes(&[0xC5; 256]).unwrap(),
        )
        .unwrap(),
    ));
    let cert = FakeCert {
        der: softhsm::certificate(&rsa_public),
        label: "CN=RSA".into(),
        signing_key: None,
    };
    let (provider, log) = fake_cng(vec![cert], "424242", true);
    let signer = SmartCardSigner::cng(provider);
    let prompter = ScriptedPrompter::new(vec![]);
    let context = SignerContext {
        host: "host",
        port: 22,
        username: "alice",
        prompter: &*prompter,
    };
    let identities = signer.identities(&context).await.unwrap();
    assert_eq!(identities.len(), 1);

    let _ = signer
        .sign(&context, &identities[0], Some(HashAlg::Sha256), b"payload")
        .await;
    let _ = signer
        .sign(&context, &identities[0], Some(HashAlg::Sha512), b"payload")
        .await;

    let log = log.lock().unwrap();
    assert_eq!(
        log.schemes,
        [
            (SignScheme::RsaSha256, Sha256::digest(b"payload").to_vec()),
            (SignScheme::RsaSha512, Sha512::digest(b"payload").to_vec()),
        ]
    );
}

/// Signs with every key of a real token and verifies the signatures locally.
async fn sign_with_real_token(signer: SmartCardSigner, pin: &'static str) {
    let prompter = ScriptedPrompter::new(vec![ScriptedResponse::Answers(vec![pin])]);
    let context = SignerContext {
        host: "host",
        port: 22,
        username: "user",
        prompter: &*prompter,
    };
    let identities = signer.identities(&context).await.expect("identities");
    assert!(!identities.is_empty(), "the token offers no usable key");
    for identity in &identities {
        let hash =
            matches!(identity.public_key.key_data(), KeyData::Rsa(_)).then_some(HashAlg::Sha256);
        sign_and_verify(&signer, &context, identity, hash).await;
        eprintln!("signed with {}", identity.comment);
    }
    signer.auth_finished().await;
}

/// `TRANSITUS_HW_PKCS11_PIN=<pin> [TRANSITUS_HW_PKCS11_MODULE=<path>] cargo test -p
/// transitus-ssh --test smartcard -- --ignored hardware_pkcs11`
#[tokio::test]
#[ignore = "needs a real smart card: set TRANSITUS_HW_PKCS11_PIN (and optionally TRANSITUS_HW_PKCS11_MODULE)"]
async fn hardware_pkcs11_token_signs_and_verifies() {
    let pin: &'static str = Box::leak(
        std::env::var("TRANSITUS_HW_PKCS11_PIN")
            .expect("TRANSITUS_HW_PKCS11_PIN")
            .into_boxed_str(),
    );
    let module = std::env::var_os("TRANSITUS_HW_PKCS11_MODULE").map(std::path::PathBuf::from);
    let signer = SmartCardSigner::pkcs11(module.as_deref()).expect("a PKCS#11 module");
    sign_with_real_token(signer, pin).await;
}

/// `TRANSITUS_HW_CNG_PIN=<pin> cargo test -p transitus-ssh --test smartcard -- --ignored
/// hardware_cng`
#[cfg(windows)]
#[tokio::test]
#[ignore = "needs a real smart card with a Windows minidriver: set TRANSITUS_HW_CNG_PIN"]
async fn hardware_cng_token_signs_and_verifies() {
    let pin: &'static str = Box::leak(
        std::env::var("TRANSITUS_HW_CNG_PIN")
            .expect("TRANSITUS_HW_CNG_PIN")
            .into_boxed_str(),
    );
    sign_with_real_token(SmartCardSigner::windows_cng(), pin).await;
}
