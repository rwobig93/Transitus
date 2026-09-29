//! Algorithm profiles against a real russh server: "Modern" never falls back to legacy
//! algorithms, "Legacy network gear" negotiates them, and the standing warning data follows.

mod common;

use std::borrow::Cow;
use std::sync::Arc;

use common::{bounded, ed25519_key};
use russh::server::Handler;
use russh::{Preferred, cipher, kex, mac};
use transitus_ssh::client::{SshClient, SshConnectConfig};
use transitus_ssh::error::SshError;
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
    let host = ed25519_key();
    let pinned = Arc::new(PinnedHostKeys::new([host.public_key().clone()]));
    let server_config = Arc::new(russh::server::Config {
        keys: vec![host],
        preferred: server_preferred,
        inactivity_timeout: None,
        ..Default::default()
    });
    let (client_end, server_end) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        if let Ok(running) = russh::server::run_stream(server_config, server_end, NoAuth).await {
            let _ = running.await;
        }
    });
    let mut config = SshConnectConfig::new("127.0.0.1", 22, "alice");
    profile.apply_to(&mut config).expect("profile is valid");
    bounded(SshClient::connect_stream(client_end, config, pinned)).await
}

#[tokio::test]
async fn modern_profile_fails_against_a_legacy_only_server_without_falling_back() {
    let result = connect(&AlgorithmProfile::modern(), legacy_only_preferences()).await;
    match result {
        Err(SshError::Protocol(russh::Error::NoCommonAlgo { kind, .. })) => {
            assert!(matches!(kind, russh::AlgorithmKind::Kex), "{kind:?}");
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
    assert_eq!(negotiated.cipher, "aes128-cbc");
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

#[tokio::test]
async fn modern_profile_negotiates_modern_algorithms_with_a_default_server() {
    let client = connect(&AlgorithmProfile::modern(), Preferred::default())
        .await
        .expect("modern connects");
    let negotiated = client.negotiated().expect("kex finished");
    assert_eq!(negotiated.kex, "mlkem768x25519-sha256");
    assert_eq!(negotiated.cipher, "chacha20-poly1305@openssh.com");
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
