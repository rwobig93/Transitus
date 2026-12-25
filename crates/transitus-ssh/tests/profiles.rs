//! Algorithm profiles against a real russh server: "Modern" never falls back to legacy
//! algorithms, "Legacy network gear" negotiates them, and the standing warning data follows.

mod common;

use std::borrow::Cow;
use std::sync::Arc;

use common::{bounded, ed25519_key};
use russh::keys::PrivateKey;
use russh::keys::ssh_key::Algorithm;
use russh::server::Handler;
use russh::{Preferred, cipher, kex, mac};
use transitus_proto::restriction::{RestrictedSetting, Restriction};
use transitus_ssh::algorithms::{AlgorithmKind, HostKeyAlgo};
use transitus_ssh::client::{SshClient, SshConnectConfig};
use transitus_ssh::error::SshError;
use transitus_ssh::hostkey::{HostKeyPolicy, HostKeyPolicyOverlay};
use transitus_ssh::profile::{AlgorithmProfile, legacy_in_use};
use transitus_ssh::verifier::PinnedHostKeys;

struct NoAuth;

impl Handler for NoAuth {
    type Error = russh::Error;
}

/// A server that only speaks what old network gear speaks: DH group1 + SHA-1, AES-CBC,
/// HMAC-SHA-1 (host key stays Ed25519).
fn legacy_only_preferences() -> Preferred {
    Preferred {
        kex: Cow::Owned(vec![
            kex::DH_G1_SHA1,
            kex::EXTENSION_SUPPORT_AS_SERVER,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        ]),
        cipher: Cow::Owned(vec![cipher::AES_128_CBC]),
        mac: Cow::Owned(vec![mac::HMAC_SHA1]),
        ..Preferred::default()
    }
}

/// Connects `profile` to an in-memory server offering `server_preferred`.
async fn connect(
    profile: &AlgorithmProfile,
    server_preferred: Preferred,
) -> Result<SshClient, SshError> {
    connect_under(
        profile,
        server_preferred,
        vec![ed25519_key()],
        &HostKeyPolicy::default(),
    )
    .await
}

/// Connects `profile` under `policy` to an in-memory server holding `hosts`; every host key is
/// pinned, so the connection only fails on negotiation.
async fn connect_under(
    profile: &AlgorithmProfile,
    server_preferred: Preferred,
    hosts: Vec<PrivateKey>,
    policy: &HostKeyPolicy,
) -> Result<SshClient, SshError> {
    let pinned = Arc::new(PinnedHostKeys::new(
        hosts.iter().map(|host| host.public_key().clone()),
    ));
    let mut server_config = russh::server::Config::default();
    server_config.keys = hosts;
    server_config.preferred = server_preferred;
    server_config.inactivity_timeout = None;
    let server_config = Arc::new(server_config);
    let (client_end, server_end) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        if let Ok(running) = russh::server::run_stream(server_config, server_end, NoAuth).await {
            let _ = running.await;
        }
    });
    let mut config = SshConnectConfig::new("127.0.0.1", 22, "alice");
    profile
        .apply_to(&mut config, policy)
        .expect("profile is valid");
    bounded(SshClient::connect_stream(client_end, config, pinned)).await
}

#[tokio::test]
async fn modern_profile_fails_against_a_legacy_only_server_without_falling_back() {
    let result = connect(&AlgorithmProfile::modern(), legacy_only_preferences()).await;
    match result {
        Err(SshError::NoCommonAlgo { kind, blocked, .. }) => {
            assert_eq!(kind, AlgorithmKind::Kex);
            assert_eq!(blocked, None, "no setting is behind it");
        }
        Err(other) => panic!("expected a no-common-algorithm failure, got {other:?}"),
        Ok(_) => panic!("Modern must not negotiate legacy algorithms"),
    }
}

#[tokio::test]
async fn legacy_network_gear_profile_connects_to_the_same_server() {
    let profile = AlgorithmProfile::legacy_network_gear();
    let client = connect(&profile, legacy_only_preferences())
        .await
        .expect("legacy profile connects");
    let negotiated = client.negotiated().expect("kex finished");
    assert_eq!(negotiated.kex, "diffie-hellman-group1-sha1");
    assert_eq!(negotiated.client_cipher, "aes128-cbc");
    assert_eq!(negotiated.server_cipher, "aes128-cbc");
    assert_eq!(negotiated.client_mac, "hmac-sha1");

    // The standing indicator: the profile is flagged and the live session is on legacy
    // algorithms.
    assert!(profile.legacy_report().needs_warning());
    let in_use: Vec<_> = legacy_in_use(&negotiated).iter().map(|u| u.name).collect();
    assert_eq!(
        in_use,
        ["diffie-hellman-group1-sha1", "aes128-cbc", "hmac-sha1"]
    );
}

fn triple_des_only_preferences() -> Preferred {
    Preferred {
        cipher: Cow::Owned(vec![cipher::TRIPLE_DES_CBC]),
        ..Preferred::default()
    }
}

#[tokio::test]
async fn legacy_network_gear_profile_negotiates_3des_cbc_and_modern_does_not() {
    match connect(&AlgorithmProfile::modern(), triple_des_only_preferences()).await {
        Err(SshError::NoCommonAlgo { kind, .. }) => assert_eq!(kind, AlgorithmKind::Cipher),
        Err(other) => panic!("expected a no-common-cipher failure, got {other:?}"),
        Ok(_) => panic!("Modern must not negotiate 3des-cbc"),
    }

    let client = connect(
        &AlgorithmProfile::legacy_network_gear(),
        triple_des_only_preferences(),
    )
    .await
    .expect("legacy profile connects");
    let negotiated = client.negotiated().expect("kex finished");
    assert_eq!(negotiated.client_cipher, "3des-cbc");
    assert_eq!(negotiated.server_cipher, "3des-cbc");
    assert!(
        legacy_in_use(&negotiated)
            .iter()
            .any(|u| u.name == "3des-cbc")
    );
}

#[tokio::test]
async fn modern_profile_negotiates_modern_algorithms_with_a_default_server() {
    let client = connect(&AlgorithmProfile::modern(), Preferred::default())
        .await
        .expect("modern connects");
    let negotiated = client.negotiated().expect("kex finished");
    assert_eq!(negotiated.kex, "mlkem768x25519-sha256");
    assert_eq!(negotiated.client_cipher, "chacha20-poly1305@openssh.com");
    assert_eq!(negotiated.server_cipher, "chacha20-poly1305@openssh.com");
    assert_eq!(
        negotiated.host_key, "ssh-ed25519",
        "the certificate offer does not break a server without certificates"
    );
    assert!(negotiated.strict_kex);
    assert!(legacy_in_use(&negotiated).is_empty());
}

#[tokio::test]
async fn legacy_profile_still_prefers_modern_algorithms_when_the_server_has_them() {
    let client = connect(
        &AlgorithmProfile::legacy_network_gear(),
        Preferred::default(),
    )
    .await
    .expect("connects");
    let negotiated = client.negotiated().expect("kex finished");
    assert_eq!(negotiated.kex, "mlkem768x25519-sha256");
    assert!(legacy_in_use(&negotiated).is_empty());
}

fn rsa_host_key() -> PrivateKey {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/auth_rsa3072");
    PrivateKey::from_openssh(std::fs::read_to_string(path).expect("fixture")).expect("rsa key")
}

fn server_host_keys(keys: Vec<Algorithm>) -> Preferred {
    Preferred {
        key: Cow::Owned(keys),
        ..Preferred::default()
    }
}

/// A profile that prefers `ssh-rsa` over Ed25519, so only the offer decides which one wins.
fn sha1_rsa_first_profile() -> AlgorithmProfile {
    let mut profile = AlgorithmProfile::modern();
    profile.allow_legacy = true;
    profile.host_key = vec![HostKeyAlgo::SshRsa, HostKeyAlgo::Ed25519];
    profile
}

fn legacy_host_keys(allow: bool) -> HostKeyPolicy {
    HostKeyPolicy {
        allow_legacy_hostkey_algos: allow,
        ..HostKeyPolicy::default()
    }
}

const SHA1_RSA: Algorithm = Algorithm::Rsa { hash: None };

#[tokio::test]
async fn a_server_offering_ssh_rsa_and_ed25519_negotiates_ed25519_when_legacy_host_keys_are_forbidden()
 {
    let hosts = || vec![rsa_host_key(), ed25519_key()];
    let server = || server_host_keys(vec![SHA1_RSA, Algorithm::Ed25519]);

    let client = connect_under(
        &sha1_rsa_first_profile(),
        server(),
        hosts(),
        &legacy_host_keys(false),
    )
    .await
    .expect("connects with the modern host key");
    assert_eq!(client.negotiated().unwrap().host_key, "ssh-ed25519");

    let client = connect_under(
        &sha1_rsa_first_profile(),
        server(),
        hosts(),
        &legacy_host_keys(true),
    )
    .await
    .expect("connects as before");
    assert_eq!(
        client.negotiated().unwrap().host_key,
        "ssh-rsa",
        "with legacy host keys allowed the profile order still decides"
    );
}

#[tokio::test]
async fn a_server_offering_only_ssh_rsa_is_not_negotiated_unless_legacy_host_keys_are_allowed() {
    let server = || server_host_keys(vec![SHA1_RSA]);

    let user_setting = Restriction::user(RestrictedSetting::LegacyHostKeys);
    let admin_policy = Restriction::admin(RestrictedSetting::LegacyHostKeys);
    let admin_locked = HostKeyPolicy::resolve(
        &HostKeyPolicyOverlay {
            allow_legacy_hostkey_algos: Some(true),
            ..HostKeyPolicyOverlay::default()
        },
        &HostKeyPolicyOverlay {
            allow_legacy_hostkey_algos: Some(false),
            ..HostKeyPolicyOverlay::default()
        },
    );
    for (policy, by, names) in [
        (
            legacy_host_keys(false),
            user_setting,
            "but the global setting Accept legacy host keys blocks it",
        ),
        (
            admin_locked,
            admin_policy,
            "but the administrator policy (Accept legacy host keys) blocks it",
        ),
    ] {
        let err = match connect_under(
            &AlgorithmProfile::legacy_network_gear(),
            server(),
            vec![rsa_host_key()],
            &policy,
        )
        .await
        {
            Err(err) => err,
            Ok(_) => panic!("ssh-rsa must not be offered"),
        };
        let SshError::NoCommonAlgo { kind, blocked, .. } = &err else {
            panic!("expected no common host key algorithm, got {err:?}");
        };
        assert_eq!(*kind, AlgorithmKind::HostKey);
        let blocked = blocked.as_ref().expect("the setting that left ssh-rsa out");
        assert_eq!(blocked.names, ["ssh-rsa"]);
        assert_eq!(blocked.by, by);
        assert_eq!(err.restriction(), Some(by));
        let text = err.to_string();
        assert!(
            text.contains("the server offers ssh-rsa")
                && text.contains("profile \"Legacy network gear\" allows ssh-rsa")
                && text.contains(names),
            "{text}"
        );
    }

    let client = connect_under(
        &AlgorithmProfile::legacy_network_gear(),
        server(),
        vec![rsa_host_key()],
        &legacy_host_keys(true),
    )
    .await
    .expect("connects as before");
    assert_eq!(client.negotiated().unwrap().host_key, "ssh-rsa");
}
