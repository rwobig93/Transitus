use russh::keys::PrivateKey;

use super::*;

#[test]
fn fingerprint_text_matching_is_lenient_on_format_only() {
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let fp = HostKeyFingerprint::from_key(key.public_key());
    let text = fp.to_string();
    assert!(text.starts_with("SHA256:"));
    let bare = text.strip_prefix("SHA256:").unwrap();
    assert!(fp.matches_text(&text));
    assert!(fp.matches_text(&format!("  {bare}=  ")));
    assert!(!fp.matches_text(""));
    assert!(!fp.matches_text("SHA256:"));
    assert!(!fp.matches_text(&bare.to_ascii_lowercase()));
    assert!(!fp.matches_text(&bare[1..]));
}

/// Vectors printed by OpenSSH 10.3 `ssh-keygen -lv -E sha256 -f <fixture>`.
#[test]
fn fingerprint_and_randomart_match_ssh_keygen() {
    let cases = [
        (
            include_str!("../../tests/fixtures/randomart_ed25519.pub"),
            "SHA256:QmFx7ET8d1UHmHJ9FrB2gSL0LhTHlvgJtU5B8s+CSk8",
            "\
+--[ED25519 256]--+
|      +=++==.=++=|
|     . o++B=*.o *|
|      .o o=Boo = |
|     .  o *o= o  |
|      ..SE = +   |
|      ..+ . .    |
|       . .       |
|                 |
|                 |
+----[SHA256]-----+",
        ),
        (
            include_str!("../../tests/fixtures/randomart_rsa3072.pub"),
            "SHA256:abbLfcOEN0ZdBfjZLhGejEA346iND2he7uOiZwvrpZw",
            "\
+---[RSA 3072]----+
|         .. +...o|
|          .+.o. .|
|          ...* * |
|       . =  o O .|
|      o S .o   o |
|     o = +. = . .|
|    . o o .= . . |
|   . *+o.o  +    |
|   .E+.+=... .   |
+----[SHA256]-----+",
        ),
    ];
    for (public_key, fingerprint, art) in cases {
        let key = PublicKey::from_openssh(public_key.trim()).unwrap();
        let fp = HostKeyFingerprint::from_key(&key);
        assert_eq!(fp.to_string(), fingerprint);
        assert_eq!(fp.randomart(key.key_data()), art);
    }
}

#[test]
fn policy_overlays_admin_wins() {
    let user = HostKeyPolicyOverlay {
        tofu: Some(false),
        strict_kex_required: Some(false),
        allow_legacy_hostkey_algos: Some(true),
    };
    let admin = HostKeyPolicyOverlay {
        strict_kex_required: Some(true),
        allow_legacy_hostkey_algos: Some(false),
        ..HostKeyPolicyOverlay::default()
    };
    let resolved = HostKeyPolicy::resolve(&user, &admin);
    assert_eq!(
        resolved,
        HostKeyPolicy {
            tofu: false,
            strict_kex_required: true,
            allow_legacy_hostkey_algos: false,
            sources: HostKeyPolicySources {
                tofu: PolicySource::User,
                strict_kex_required: PolicySource::Admin,
                allow_legacy_hostkey_algos: PolicySource::Admin,
            },
        }
    );
    assert_eq!(
        HostKeyPolicy::resolve(
            &HostKeyPolicyOverlay::default(),
            &HostKeyPolicyOverlay::default()
        ),
        HostKeyPolicy::default()
    );
}

#[test]
fn each_refusing_field_names_the_layer_that_set_it() {
    let legacy = RestrictedSetting::LegacyHostKeys;
    let off = HostKeyPolicyOverlay {
        tofu: Some(false),
        strict_kex_required: Some(true),
        allow_legacy_hostkey_algos: Some(false),
    };
    let none = HostKeyPolicyOverlay::default();

    let by_default = HostKeyPolicy::resolve(&none, &none);
    assert_eq!(by_default.legacy_restriction(), Restriction::user(legacy));
    let by_user = HostKeyPolicy::resolve(&off, &none);
    assert_eq!(by_user.legacy_restriction(), Restriction::user(legacy));
    assert_eq!(
        by_user.tofu_restriction(),
        Restriction::user(RestrictedSetting::ConfirmNewHosts)
    );
    let by_admin = HostKeyPolicy::resolve(&none, &off);
    assert_eq!(by_admin.legacy_restriction(), Restriction::admin(legacy));
    assert_eq!(
        by_admin.strict_kex_restriction(),
        Restriction::admin(RestrictedSetting::StrictKex)
    );
    assert_eq!(
        by_admin.tofu_restriction(),
        Restriction::admin(RestrictedSetting::ConfirmNewHosts)
    );
}

#[test]
fn strict_kex_is_added_once() {
    let mut preferred = russh::Preferred::default();
    preferred.kex = preferred
        .kex
        .iter()
        .copied()
        .filter(|k| *k != russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT)
        .collect::<Vec<_>>()
        .into();
    let once = ensure_strict_kex(preferred);
    let twice = ensure_strict_kex(once.clone());
    let count = |p: &russh::Preferred| {
        p.kex
            .iter()
            .filter(|k| **k == russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT)
            .count()
    };
    assert_eq!(count(&once), 1);
    assert_eq!(count(&twice), 1);
}

#[test]
fn legacy_classification() {
    assert!(is_legacy_host_key_algorithm("ssh-rsa"));
    assert!(is_legacy_host_key_algorithm("ssh-dss"));
    assert!(!is_legacy_host_key_algorithm("rsa-sha2-512"));
    assert!(!is_legacy_host_key_algorithm("ssh-ed25519"));
    let ed = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    assert!(!is_legacy_key(ed.public_key().key_data()));
    let rsa1024 = PublicKey::from_openssh(RSA_1024).unwrap();
    assert!(is_legacy_key(rsa1024.key_data()));
    assert_eq!(
        HostKeyFingerprint::from_key(&rsa1024)
            .randomart(rsa1024.key_data())
            .lines()
            .next(),
        Some("+---[RSA 1024]----+")
    );
    let rsa3072 =
        PublicKey::from_openssh(include_str!("../../tests/fixtures/randomart_rsa3072.pub").trim())
            .unwrap();
    assert!(!is_legacy_key(rsa3072.key_data()));
}

/// Generated by OpenSSH 10.3 `ssh-keygen -t rsa -b 1024`.
const RSA_1024: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC0tm+LbBKtdcuIDe5HWEMA5CuEsIft/TvEopU2p6QRUYsyJMR4m4lF4sFQwpBE3vVbbCnA/zev56HMsKLpX4ZtBR4MuzoY3bc7wpawgoVkVmcmdntL2GAyHAOnRhIPNBp/PvsLXIaO8SJIafmJUQvWQiCXAZZj28+PSBMn+v6Knw==";

fn negotiated(host_key: &str, strict_kex: bool) -> NegotiatedAlgorithms {
    NegotiatedAlgorithms {
        kex: "curve25519-sha256".into(),
        host_key: host_key.into(),
        client_cipher: "chacha20-poly1305@openssh.com".into(),
        server_cipher: "chacha20-poly1305@openssh.com".into(),
        client_mac: "none".into(),
        server_mac: "none".into(),
        strict_kex,
        host_key_fingerprint: None,
    }
}

#[test]
fn kex_review_applies_strict_kex_and_legacy_policy() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::new(dir.path().join("known_hosts")));
    let verifier = |policy| {
        KnownHostsVerifier::new(store.clone(), Arc::new(NoHostKeyPrompter)).with_policy(policy)
    };
    let context = HostKeyContext {
        host: "h".into(),
        port: 22,
    };
    let default = verifier(HostKeyPolicy::default());
    assert_eq!(
        default.review_kex(&context, &negotiated("ssh-ed25519", false)),
        KexVerdict::Proceed,
        "missing strict kex only warns by default"
    );
    assert!(matches!(
        default.review_kex(&context, &negotiated("ssh-rsa", true)),
        KexVerdict::Refuse { .. }
    ));
    assert_eq!(
        default.review_kex(&context, &negotiated("rsa-sha2-512", true)),
        KexVerdict::Proceed
    );
    let strict = verifier(HostKeyPolicy {
        strict_kex_required: true,
        ..HostKeyPolicy::default()
    });
    assert!(matches!(
        strict.review_kex(&context, &negotiated("ssh-ed25519", false)),
        KexVerdict::Refuse { .. }
    ));
    assert_eq!(
        strict.review_kex(&context, &negotiated("ssh-ed25519", true)),
        KexVerdict::Proceed
    );
    let legacy = verifier(HostKeyPolicy {
        allow_legacy_hostkey_algos: true,
        ..HostKeyPolicy::default()
    });
    assert_eq!(
        legacy.review_kex(&context, &negotiated("ssh-rsa", true)),
        KexVerdict::Proceed
    );
}

#[test]
fn a_kex_refusal_names_the_setting_and_its_layer() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::new(dir.path().join("known_hosts")));
    let context = HostKeyContext {
        host: "h".into(),
        port: 22,
    };
    let review = |admin: HostKeyPolicyOverlay, negotiated: NegotiatedAlgorithms| {
        KnownHostsVerifier::new(store.clone(), Arc::new(NoHostKeyPrompter))
            .with_policy(HostKeyPolicy::resolve(
                &HostKeyPolicyOverlay {
                    strict_kex_required: Some(true),
                    ..HostKeyPolicyOverlay::default()
                },
                &admin,
            ))
            .review_kex(&context, &negotiated)
    };
    let legacy_off = HostKeyPolicyOverlay {
        allow_legacy_hostkey_algos: Some(false),
        ..HostKeyPolicyOverlay::default()
    };

    let KexVerdict::Refuse { reason, by } = review(
        HostKeyPolicyOverlay::default(),
        negotiated("ssh-ed25519", false),
    ) else {
        panic!("strict KEX is required");
    };
    assert_eq!(by, Some(Restriction::user(RestrictedSetting::StrictKex)));
    assert!(
        reason.contains("the global setting Strict key exchange requires it"),
        "{reason}"
    );

    let KexVerdict::Refuse { reason, by } =
        review(HostKeyPolicyOverlay::default(), negotiated("ssh-rsa", true))
    else {
        panic!("legacy host keys are off by default");
    };
    assert_eq!(
        by,
        Some(Restriction::user(RestrictedSetting::LegacyHostKeys))
    );
    assert!(
        reason.contains("which the global setting Accept legacy host keys does not allow"),
        "{reason}"
    );

    let KexVerdict::Refuse { reason, by } = review(legacy_off, negotiated("ssh-rsa", true)) else {
        panic!("the admin policy forbids legacy host keys");
    };
    assert_eq!(
        by,
        Some(Restriction::admin(RestrictedSetting::LegacyHostKeys))
    );
    assert!(reason.contains("the administrator policy"), "{reason}");
}

#[test]
fn a_policy_change_reaches_the_next_review_of_the_same_verifier() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::new(dir.path().join("known_hosts")));
    let verifier = KnownHostsVerifier::new(store, Arc::new(NoHostKeyPrompter));
    let context = HostKeyContext {
        host: "h".into(),
        port: 22,
    };
    let without_strict_kex = negotiated("ssh-ed25519", false);
    assert_eq!(
        verifier.review_kex(&context, &without_strict_kex),
        KexVerdict::Proceed
    );

    verifier.set_policy(HostKeyPolicy {
        strict_kex_required: true,
        ..HostKeyPolicy::default()
    });
    assert!(verifier.policy().strict_kex_required);
    assert!(matches!(
        verifier.review_kex(&context, &without_strict_kex),
        KexVerdict::Refuse { .. }
    ));

    verifier.set_policy(HostKeyPolicy::default());
    assert_eq!(
        verifier.review_kex(&context, &without_strict_kex),
        KexVerdict::Proceed
    );
}

#[test]
fn the_changed_key_rule_can_be_switched_on_a_shared_verifier() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::new(dir.path().join("known_hosts")));
    let verifier = KnownHostsVerifier::new(store, Arc::new(NoHostKeyPrompter));
    assert!(!verifier.forbids_changed_key_override());
    verifier.set_forbid_changed_key_override(true);
    assert!(verifier.forbids_changed_key_override());
    verifier.set_forbid_changed_key_override(false);
    assert!(!verifier.forbids_changed_key_override());
}

#[tokio::test]
async fn legacy_host_keys_are_refused_unless_policy_allows_them() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::new(dir.path().join("known_hosts")));
    let key = PublicKeyOrCertificate::from(PublicKey::from_openssh(RSA_1024).unwrap());
    let context = HostKeyContext {
        host: "h".into(),
        port: 22,
    };
    let strict = KnownHostsVerifier::new(store.clone(), Arc::new(NoHostKeyPrompter));
    match strict.verify(&context, &key).await {
        HostKeyDecision::Reject { reason, by } => {
            assert!(
                reason.contains("the global setting Accept legacy host keys"),
                "{reason}"
            );
            assert_eq!(
                by,
                Some(Restriction::user(RestrictedSetting::LegacyHostKeys))
            );
        }
        HostKeyDecision::Accept => panic!("1024-bit RSA host key accepted"),
    }
    // With legacy allowed it reaches the TOFU step (refused here: no interactive user).
    let lenient =
        KnownHostsVerifier::new(store, Arc::new(NoHostKeyPrompter)).with_policy(HostKeyPolicy {
            allow_legacy_hostkey_algos: true,
            ..HostKeyPolicy::default()
        });
    match lenient.verify(&context, &key).await {
        HostKeyDecision::Reject { reason, .. } => {
            assert!(reason.contains("no interactive user"), "{reason}")
        }
        HostKeyDecision::Accept => panic!("accepted without a prompt"),
    }
}

#[tokio::test]
async fn a_trusted_ca_certificate_over_a_legacy_key_is_refused_unless_policy_allows_it() {
    use russh::keys::ssh_key::certificate::{Builder, CertType};

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::new(dir.path().join("known_hosts")));
    let ca = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let ca_line = crate::known_hosts::format_key(ca.public_key().key_data()).unwrap();
    let cas = dir.path().join("cas");
    std::fs::write(&cas, format!("@cert-authority * {ca_line}\n")).unwrap();
    let now = unix_now();
    let mut builder = Builder::new_with_random_nonce(
        &mut rand::rng(),
        PublicKey::from_openssh(RSA_1024)
            .unwrap()
            .key_data()
            .clone(),
        now - 60,
        now + 3600,
    )
    .unwrap();
    builder.cert_type(CertType::Host).unwrap();
    builder.valid_principal("h").unwrap();
    let certificate = PublicKeyOrCertificate::Certificate(builder.sign(&ca).unwrap());
    let verifier = |allow_legacy_hostkey_algos| {
        KnownHostsVerifier::new(store.clone(), Arc::new(NoHostKeyPrompter))
            .with_read_only(Arc::new(ReadOnlyKnownHosts::new(&cas)))
            .with_policy(HostKeyPolicy {
                allow_legacy_hostkey_algos,
                ..HostKeyPolicy::default()
            })
    };

    match verifier(false).verify(&context(), &certificate).await {
        HostKeyDecision::Reject { reason, .. } => {
            assert!(
                reason.contains("certified host key is a legacy"),
                "{reason}"
            )
        }
        HostKeyDecision::Accept => panic!("a 1024-bit RSA host key accepted through its CA"),
    }
    assert_eq!(
        verifier(true).verify(&context(), &certificate).await,
        HostKeyDecision::Accept
    );
}

/// Answers every TOFU prompt the same way.
struct Answer(HostKeyPromptResponse);

impl HostKeyPrompter for Answer {
    fn confirm_new_host_key<'a>(
        &'a self,
        _request: &'a HostKeyPromptRequest,
    ) -> BoxFuture<'a, HostKeyPromptResponse> {
        let answer = self.0;
        Box::pin(async move { answer })
    }
}

fn context() -> HostKeyContext {
    HostKeyContext {
        host: "h".into(),
        port: 22,
    }
}

fn new_host_key() -> PublicKeyOrCertificate {
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    PublicKeyOrCertificate::from(key.public_key().clone())
}

fn key_data(key: &PublicKeyOrCertificate) -> &KeyData {
    match key {
        PublicKeyOrCertificate::PublicKey { key, .. } => key.key_data(),
        PublicKeyOrCertificate::Certificate(_) => unreachable!("plain keys only"),
    }
}

fn accept_and_store() -> Arc<dyn HostKeyPrompter> {
    Arc::new(Answer(HostKeyPromptResponse::AcceptAndStore))
}

fn assert_safe_reason(reason: &str) {
    assert!(!reason.is_empty());
    assert!(!reason.contains(char::is_control), "{reason:?}");
}

#[tokio::test]
async fn a_failed_store_of_an_accepted_key_still_accepts_with_one_warning() {
    let dir = tempfile::tempdir().unwrap();
    // The store lock file is a directory, so every write fails while reads still work.
    std::fs::create_dir(dir.path().join(".lock")).unwrap();
    let store = Arc::new(KnownHostsStore::new(dir.path().join("known_hosts")));
    let verifier = KnownHostsVerifier::new(store.clone(), accept_and_store());
    let key = new_host_key();

    let (decision, warnings) = verifier.verify_noted(&context(), &key).await;

    assert_eq!(decision, HostKeyDecision::Accept);
    match warnings.as_slice() {
        [SshWarning::HostKeyNotStored(reason)] => assert_safe_reason(reason),
        other => panic!("expected one HostKeyNotStored, got {other:?}"),
    }
    assert!(!store.path().exists());
    assert_eq!(
        verifier.verify(&context(), &key).await,
        HostKeyDecision::Accept
    );
}

#[tokio::test]
async fn an_unreadable_source_and_a_key_listed_elsewhere_accepts_with_one_warning() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::new(dir.path().join("known_hosts")));
    let key = new_host_key();
    let name = HostName::new("h", 22).unwrap();
    store.add_host_key(&name, key_data(&key)).unwrap();
    // A directory cannot be read as a known_hosts file on any platform.
    let unreadable = dir.path().join("unreadable");
    std::fs::create_dir(&unreadable).unwrap();
    let verifier = KnownHostsVerifier::new(store, accept_and_store())
        .with_read_only(Arc::new(ReadOnlyKnownHosts::new(&unreadable)));

    let (decision, warnings) = verifier.verify_noted(&context(), &key).await;

    assert_eq!(decision, HostKeyDecision::Accept);
    match warnings.as_slice() {
        [SshWarning::KnownHostsUnreadable(reason)] => {
            assert_safe_reason(reason);
            assert!(
                reason.contains(&unreadable.display().to_string()),
                "{reason}"
            );
        }
        other => panic!("expected one KnownHostsUnreadable, got {other:?}"),
    }

    // An unknown host is still refused, without warnings.
    let unknown = HostKeyContext {
        host: "unknown".into(),
        port: 22,
    };
    let (decision, warnings) = verifier.verify_noted(&unknown, &new_host_key()).await;
    match decision {
        HostKeyDecision::Reject { reason, .. } => {
            assert!(reason.contains("could not be read completely"), "{reason}")
        }
        HostKeyDecision::Accept => panic!("TOFU despite an unreadable source"),
    }
    assert!(warnings.is_empty(), "{warnings:?}");
}

#[tokio::test]
async fn readable_sources_and_a_stored_key_give_no_warnings() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::new(dir.path().join("known_hosts")));
    let verifier = KnownHostsVerifier::new(store.clone(), accept_and_store());
    let key = new_host_key();

    for _ in 0..2 {
        let (decision, warnings) = verifier.verify_noted(&context(), &key).await;
        assert_eq!(decision, HostKeyDecision::Accept);
        assert!(warnings.is_empty(), "{warnings:?}");
    }
    assert!(store.path().exists());
}

/// The OpenSSH user and global files of `dir`, neither written yet.
fn openssh_in(dir: &std::path::Path) -> crate::known_hosts::OpenSshKnownHosts {
    crate::known_hosts::OpenSshKnownHosts {
        user: Some(dir.join("user_known_hosts")),
        global: Some(dir.join("ssh_known_hosts")),
    }
}

fn rejection(decision: HostKeyDecision) -> String {
    match decision {
        HostKeyDecision::Reject { reason, .. } => reason,
        HostKeyDecision::Accept => panic!("accepted"),
    }
}

#[tokio::test]
async fn a_stored_key_revoked_in_the_global_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::new(dir.path().join("known_hosts")));
    let key = new_host_key();
    let name = HostName::new("h", 22).unwrap();
    store.add_host_key(&name, key_data(&key)).unwrap();
    let openssh = openssh_in(dir.path());
    let revoked = crate::known_hosts::format_key(key_data(&key)).unwrap();
    std::fs::write(
        openssh.global.as_ref().unwrap(),
        format!("@revoked * {revoked}\n"),
    )
    .unwrap();
    let verifier = KnownHostsVerifier::new(store, accept_and_store());
    assert_eq!(
        verifier.verify(&context(), &key).await,
        HostKeyDecision::Accept
    );

    assert!(verifier.set_read_only(openssh.sources(&[])));
    let reason = rejection(verifier.verify(&context(), &key).await);
    assert!(reason.contains("revoked"), "{reason}");
    assert!(reason.contains("ssh_known_hosts"), "{reason}");
    assert!(!verifier.set_read_only(openssh.sources(&[])));
}

#[tokio::test]
async fn a_cert_authority_in_the_global_file_trusts_its_host_certificates() {
    use russh::keys::ssh_key::certificate::{Builder, CertType};

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::new(dir.path().join("known_hosts")));
    let ca = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let host = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let now = unix_now();
    let mut builder = Builder::new_with_random_nonce(
        &mut rand::rng(),
        host.public_key().key_data().clone(),
        now - 60,
        now + 3600,
    )
    .unwrap();
    builder.cert_type(CertType::Host).unwrap();
    builder.valid_principal("h").unwrap();
    let certificate = PublicKeyOrCertificate::Certificate(builder.sign(&ca).unwrap());
    let openssh = openssh_in(dir.path());
    let ca_line = crate::known_hosts::format_key(ca.public_key().key_data()).unwrap();
    std::fs::write(
        openssh.global.as_ref().unwrap(),
        format!("@cert-authority * {ca_line}\n"),
    )
    .unwrap();
    let verifier = KnownHostsVerifier::new(store.clone(), Arc::new(NoHostKeyPrompter));
    verifier.set_read_only(openssh.sources(&[]));

    let (decision, warnings) = verifier.verify_noted(&context(), &certificate).await;

    assert_eq!(decision, HostKeyDecision::Accept);
    assert!(warnings.is_empty(), "{warnings:?}");
    assert!(!store.path().exists());
}

#[tokio::test]
async fn missing_openssh_files_are_empty() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::new(dir.path().join("known_hosts")));
    let key = new_host_key();
    store
        .add_host_key(&HostName::new("h", 22).unwrap(), key_data(&key))
        .unwrap();
    let verifier = KnownHostsVerifier::new(store, accept_and_store());
    let admin = dir.path().join("admin_known_hosts");
    verifier.set_read_only(openssh_in(dir.path()).sources(&[admin]));

    let (decision, warnings) = verifier.verify_noted(&context(), &key).await;
    assert_eq!(decision, HostKeyDecision::Accept);
    assert!(warnings.is_empty(), "{warnings:?}");
    let unknown = HostKeyContext {
        host: "unknown".into(),
        port: 22,
    };
    assert_eq!(
        verifier.verify(&unknown, &new_host_key()).await,
        HostKeyDecision::Accept,
        "an unknown host is offered for TOFU"
    );
}

#[tokio::test]
async fn a_malformed_or_unreadable_global_file_blocks_tofu() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::new(dir.path().join("known_hosts")));
    let openssh = openssh_in(dir.path());
    let global = openssh.global.clone().unwrap();
    std::fs::write(&global, "h ssh-ed25519 not-base64\n").unwrap();
    let verifier = KnownHostsVerifier::new(store, accept_and_store());
    verifier.set_read_only(openssh.sources(&[]));

    let reason = rejection(verifier.verify(&context(), &new_host_key()).await);
    assert!(reason.contains("malformed"), "{reason}");

    std::fs::remove_file(&global).unwrap();
    std::fs::create_dir(&global).unwrap();
    let reason = rejection(verifier.verify(&context(), &new_host_key()).await);
    assert!(reason.contains("could not be read completely"), "{reason}");
}

#[tokio::test]
async fn an_unreadable_revocation_warns_for_a_trusted_host_and_still_blocks_tofu() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::new(dir.path().join("known_hosts")));
    let key = new_host_key();
    store
        .add_host_key(&HostName::new("h", 22).unwrap(), key_data(&key))
        .unwrap();
    let openssh = openssh_in(dir.path());
    let global = openssh.global.clone().unwrap();
    std::fs::write(&global, "# hosts\n@revoked * ssh-ed25519 not-base64\n").unwrap();
    let verifier = KnownHostsVerifier::new(store, accept_and_store());
    verifier.set_read_only(openssh.sources(&[]));

    let (decision, warnings) = verifier.verify_noted(&context(), &key).await;

    assert_eq!(decision, HostKeyDecision::Accept);
    match warnings.as_slice() {
        [SshWarning::RevocationUnreadable(location)] => {
            assert_safe_reason(location);
            assert!(location.ends_with("ssh_known_hosts:2"), "{location}");
        }
        other => panic!("expected one RevocationUnreadable, got {other:?}"),
    }

    let unknown = HostKeyContext {
        host: "unknown".into(),
        port: 22,
    };
    let (decision, warnings) = verifier.verify_noted(&unknown, &new_host_key()).await;
    let reason = rejection(decision);
    assert!(reason.contains("malformed"), "{reason}");
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// Accepts every TOFU prompt once and keeps the requests.
#[derive(Default)]
struct Recorded(Mutex<Vec<HostKeyPromptRequest>>);

impl HostKeyPrompter for Recorded {
    fn confirm_new_host_key<'a>(
        &'a self,
        request: &'a HostKeyPromptRequest,
    ) -> BoxFuture<'a, HostKeyPromptResponse> {
        self.0.lock().unwrap().push(request.clone());
        Box::pin(async { HostKeyPromptResponse::AcceptOnce })
    }
}

fn host_certificate(ca: &PrivateKey, principal: &str) -> PublicKeyOrCertificate {
    use russh::keys::ssh_key::certificate::{Builder, CertType};

    let host = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let now = unix_now();
    let mut builder = Builder::new_with_random_nonce(
        &mut rand::rng(),
        host.public_key().key_data().clone(),
        now - 60,
        now + 3600,
    )
    .unwrap();
    builder.cert_type(CertType::Host).unwrap();
    builder.valid_principal(principal).unwrap();
    PublicKeyOrCertificate::Certificate(builder.sign(ca).unwrap())
}

#[tokio::test]
async fn a_ca_covered_host_without_its_certificate_gets_the_danger_prompt_or_a_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::new(dir.path().join("known_hosts")));
    let ca = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let ca_line = crate::known_hosts::format_key(ca.public_key().key_data()).unwrap();
    let cas = dir.path().join("cas");
    std::fs::write(&cas, format!("@cert-authority h {ca_line}\n")).unwrap();
    let ca_fingerprint = HostKeyFingerprint::from_key_data(ca.public_key().key_data());
    let prompter = Arc::new(Recorded::default());
    let verifier = KnownHostsVerifier::new(store, prompter.clone())
        .with_read_only(Arc::new(ReadOnlyKnownHosts::new(&cas)));
    let other_ca = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let elsewhere = HostKeyContext {
        host: "elsewhere".into(),
        port: 22,
    };

    assert_eq!(
        verifier
            .verify(&context(), &host_certificate(&ca, "h"))
            .await,
        HostKeyDecision::Accept,
        "a valid certificate needs no prompt"
    );
    assert!(prompter.0.lock().unwrap().is_empty());
    for presented in [new_host_key(), host_certificate(&other_ca, "h")] {
        assert_eq!(
            verifier.verify(&context(), &presented).await,
            HostKeyDecision::Accept
        );
    }
    assert_eq!(
        verifier.verify(&elsewhere, &new_host_key()).await,
        HostKeyDecision::Accept
    );
    let requests = prompter.0.lock().unwrap().clone();
    let covering: Vec<(&Vec<HostKeyFingerprint>, bool)> = requests
        .iter()
        .map(|request| (&request.covering_cas, request.presented_as_certificate))
        .collect();
    assert_eq!(
        covering,
        [
            (&vec![ca_fingerprint], false),
            (&vec![ca_fingerprint], true),
            (&Vec::new(), false),
        ]
    );

    verifier.set_require_ca_certificate(true);
    let reason = rejection(verifier.verify(&context(), &new_host_key()).await);
    assert!(reason.contains(&ca_fingerprint.to_string()), "{reason}");
    assert!(reason.contains("administrator policy requires"), "{reason}");
    assert_eq!(
        verifier.verify(&elsewhere, &new_host_key()).await,
        HostKeyDecision::Accept,
        "a host no CA covers is asked as before"
    );
    assert_eq!(prompter.0.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn a_stray_byte_in_a_host_field_never_ends_in_silent_trust() {
    let dir = tempfile::tempdir().unwrap();
    let key_line = |key: &KeyData| crate::known_hosts::format_key(key).unwrap();
    let bad = HostKeyContext {
        host: "bad.lan".into(),
        port: 22,
    };
    let presented = new_host_key();
    let trusted = key_line(key_data(&presented));
    let ca = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let ca_line = key_line(ca.public_key().key_data());
    let verifier = |name: &str, text: Vec<u8>| {
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        let store = Arc::new(KnownHostsStore::new(dir.path().join("store")));
        let prompter = Arc::new(Recorded::default());
        let verifier = KnownHostsVerifier::new(store, prompter.clone())
            .with_read_only(Arc::new(ReadOnlyKnownHosts::new(&path)));
        (verifier, prompter)
    };
    let line = |field: &[u8], key: &str| [field, b" ", key.as_bytes(), b"\n"].concat();

    let excluded = line(b"*.lan,!bad\xe9.lan", &trusted);
    let (plain, asked) = verifier("plain", excluded);
    plain.verify(&bad, &presented).await;
    assert_eq!(asked.0.lock().unwrap().len(), 1, "the user is asked");

    let excluded = line(b"@cert-authority *.lan,!bad\xe9.lan", &ca_line);
    let (authority, asked) = verifier("authority", excluded);
    authority
        .verify(&bad, &host_certificate(&ca, "bad.lan"))
        .await;
    assert_eq!(asked.0.lock().unwrap().len(), 1, "the user is asked");

    let mut both = line(b"@revoked bad.lan\xe9", &trusted);
    both.extend(line(b"bad.lan", &trusted));
    let (revoked, asked) = verifier("revoked", both);
    let reason = rejection(revoked.verify(&bad, &presented).await);
    assert!(reason.contains("is revoked"), "{reason}");
    assert!(asked.0.lock().unwrap().is_empty());
}
