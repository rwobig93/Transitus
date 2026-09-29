//! Real-KDC `gssapi-with-mic` end-to-end test (5-10). russh's server has no GSSAPI, so this
//! needs an MIT KDC plus an OpenSSH server with `GSSAPIAuthentication yes` and a ticket in the
//! client's credential cache. `scripts/kerberos-e2e.sh` builds that environment in a
//! container and runs this test; it is `#[ignore]`d for the normal suite and additionally
//! gated by `TRANSITUS_KRB5_E2E=1`.
//!
//! Environment: `TRANSITUS_KRB5_E2E_HOST` (default `localhost`), `_PORT` (default 22),
//! `_USER` (required), `_HOST_KEY_FILE` (required, the server's `ssh_host_*_key.pub`, pinned
//! so no host key is trusted blindly).

use std::sync::Arc;

use russh::keys::PublicKey;
use transitus_ssh::auth::{AuthMethodKind, AuthOrder, AuthRegistry};
use transitus_ssh::client::{SshClient, SshConnectConfig};
use transitus_ssh::gssapi::{KerberosBackend, KerberosConfig};
use transitus_ssh::prompt::NoPrompter;
use transitus_ssh::verifier::PinnedHostKeys;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

#[tokio::test]
#[ignore = "needs a Kerberos KDC, an OpenSSH server with GSSAPI and a ticket; run scripts/kerberos-e2e.sh"]
async fn gssapi_with_mic_authenticates_against_a_real_kdc_with_delegation_off() {
    if env("TRANSITUS_KRB5_E2E").as_deref() != Some("1") {
        eprintln!("TRANSITUS_KRB5_E2E=1 not set; skipping the real-KDC test");
        return;
    }
    let host = env("TRANSITUS_KRB5_E2E_HOST").unwrap_or_else(|| "localhost".into());
    let port = env("TRANSITUS_KRB5_E2E_PORT").map_or(22, |port| port.parse().expect("port"));
    let user = env("TRANSITUS_KRB5_E2E_USER").expect("TRANSITUS_KRB5_E2E_USER");
    let key_file =
        env("TRANSITUS_KRB5_E2E_HOST_KEY_FILE").expect("TRANSITUS_KRB5_E2E_HOST_KEY_FILE");
    let host_key = PublicKey::from_openssh(&std::fs::read_to_string(key_file).expect("host key"))
        .expect("host key parses");

    let config = KerberosConfig::default();
    assert!(
        !config.delegate_credentials,
        "delegation must default to off"
    );
    let mut registry =
        AuthRegistry::standard(AuthOrder::parse(&["none", "gssapi-with-mic"]).expect("order"));
    registry.register_gssapi(Arc::new(KerberosBackend::system(config)));

    let mut client = SshClient::connect(
        SshConnectConfig::new(host, port, user),
        Arc::new(PinnedHostKeys::new([host_key])),
    )
    .await
    .expect("connect");
    let success = client
        .authenticate(&registry, Arc::new(NoPrompter))
        .await
        .expect("gssapi-with-mic authentication");
    assert_eq!(success.method, AuthMethodKind::GssapiWithMic);
    client.disconnect().await.expect("disconnect");
}
