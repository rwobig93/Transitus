//! Real-KDC `gssapi-with-mic` end-to-end test (5-10). russh's server has no GSSAPI, so this
//! needs an MIT KDC plus an OpenSSH server with `GSSAPIAuthentication yes` and a ticket in the
//! client's credential cache. `scripts/kerberos-e2e.sh` builds that environment in a
//! container and runs this test; it is `#[ignore]`d for the normal suite and additionally
//! gated by `TRANSITUS_KRB5_E2E=1`.
//!
//! Environment: `TRANSITUS_KRB5_E2E_HOST` (default `localhost`), `_PORT` (default 22),
//! `_USER` (required), `_HOST_KEY_FILE` (required, the server's `ssh_host_*_key.pub`, pinned
//! so no host key is trusted blindly). `_USER_KEY_FILE` (an unencrypted private
//! key the server accepts, used by the fall-through test).

use std::sync::Arc;

use russh::keys::PublicKey;
use tokio::io::AsyncReadExt;
use transitus_ssh::BoxFuture;
use transitus_ssh::auth::{
    AttemptResult, AuthError, AuthMethodKind, AuthOrder, AuthRegistry, GssapiBackend,
    GssapiContext, GssapiStep, GssapiTarget,
};
use transitus_ssh::client::{SshClient, SshConnectConfig};
use transitus_ssh::gssapi::{KerberosBackend, KerberosConfig};
use transitus_ssh::keys::{LoadedKey, decode_private_key};
use transitus_ssh::prompt::NoPrompter;
use transitus_ssh::pty::SessionRequest;
use transitus_ssh::signer::LocalKeySigner;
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

/// Delegates to a real Kerberos context but fails its second step, after the first token went
/// out and the server answered.
struct StepFails(KerberosBackend);

struct FailsOnSecondStep {
    inner: Box<dyn GssapiContext>,
    steps: usize,
}

impl GssapiBackend for StepFails {
    fn label(&self) -> String {
        self.0.label()
    }

    fn mechanisms(&self) -> Vec<Vec<u8>> {
        self.0.mechanisms()
    }

    fn start<'a>(
        &'a self,
        target: &'a GssapiTarget,
    ) -> BoxFuture<'a, Result<Option<Box<dyn GssapiContext>>, AuthError>> {
        Box::pin(async move {
            Ok(self.0.start(target).await?.map(|inner| {
                Box::new(FailsOnSecondStep { inner, steps: 0 }) as Box<dyn GssapiContext>
            }))
        })
    }
}

impl GssapiContext for FailsOnSecondStep {
    fn step(
        &mut self,
        selected_mechanism: Option<Vec<u8>>,
        input_token: Option<Vec<u8>>,
        mic_data: Vec<u8>,
    ) -> BoxFuture<'_, Result<GssapiStep, AuthError>> {
        self.steps += 1;
        if self.steps == 2 {
            return Box::pin(async { Err(AuthError::Gssapi("injected".into())) });
        }
        self.inner.step(selected_mechanism, input_token, mic_data)
    }
}

#[tokio::test]
#[ignore = "needs a Kerberos KDC, an OpenSSH server with GSSAPI and a ticket; run scripts/kerberos-e2e.sh"]
async fn a_gssapi_failure_after_the_first_token_falls_through_to_publickey() {
    if env("TRANSITUS_KRB5_E2E").as_deref() != Some("1") {
        eprintln!("TRANSITUS_KRB5_E2E=1 not set; skipping the real-KDC test");
        return;
    }
    let host = env("TRANSITUS_KRB5_E2E_HOST").unwrap_or_else(|| "localhost".into());
    let port = env("TRANSITUS_KRB5_E2E_PORT").map_or(22, |port| port.parse().expect("port"));
    let user = env("TRANSITUS_KRB5_E2E_USER").expect("TRANSITUS_KRB5_E2E_USER");
    let host_key_file =
        env("TRANSITUS_KRB5_E2E_HOST_KEY_FILE").expect("TRANSITUS_KRB5_E2E_HOST_KEY_FILE");
    let user_key_file =
        env("TRANSITUS_KRB5_E2E_USER_KEY_FILE").expect("TRANSITUS_KRB5_E2E_USER_KEY_FILE");
    let host_key =
        PublicKey::from_openssh(&std::fs::read_to_string(host_key_file).expect("host key"))
            .expect("host key parses");
    let user_key = decode_private_key(
        &std::fs::read_to_string(user_key_file).expect("user key"),
        None,
    )
    .expect("user key decodes");

    let mut registry = AuthRegistry::standard(AuthOrder::new([
        AuthMethodKind::None,
        AuthMethodKind::GssapiWithMic,
        AuthMethodKind::PublicKey,
    ]));
    registry
        .register_gssapi(Arc::new(StepFails(KerberosBackend::system(
            KerberosConfig::default(),
        ))))
        .register_signer(Arc::new(LocalKeySigner::from_keys([LoadedKey::new(
            user_key, "e2e",
        )])));

    let mut client = SshClient::connect(
        SshConnectConfig::new(host, port, user),
        Arc::new(PinnedHostKeys::new([host_key])),
    )
    .await
    .expect("connect");
    let success = client
        .authenticate(&registry, Arc::new(NoPrompter))
        .await
        .expect("publickey after the failed gssapi exchange");
    assert_eq!(success.method, AuthMethodKind::PublicKey);
    assert!(
        success.attempts.iter().any(|attempt| {
            attempt.method == AuthMethodKind::GssapiWithMic
                && attempt.result
                    == AttemptResult::NotApplicable {
                        reason: "gssapi: injected".into(),
                    }
        }),
        "the injected step failure was reached: {:?}",
        success.attempts
    );

    let mut session = client
        .open_session(&SessionRequest::exec("echo usable"))
        .await
        .expect("the connection still opens a channel");
    let (mut reader, _writer) = session.take_io().expect("session io");
    let mut output = String::new();
    reader
        .read_to_string(&mut output)
        .await
        .expect("command output");
    assert_eq!(output.trim(), "usable");
    client.disconnect().await.expect("disconnect");
}
