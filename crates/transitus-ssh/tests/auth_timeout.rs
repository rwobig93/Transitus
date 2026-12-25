//! The authentication phase is bounded by its own sign-in timeout, whatever the connect timeout
//! is, and the bound leaves out the waits on the user: a server that never answers
//! authentication times out, a prompt or a signer waiting on the user does not count. Runs on a
//! paused clock against an in-memory server, so the elapsed times are exact.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::ed25519_key;
use russh::keys::{HashAlg, PrivateKey};
use russh::server::{Auth, Handler, PublicKeyOffer, VerifiedPublicKey};
use russh::{MethodKind, MethodSet};
use tokio::time::Instant;
use transitus_core::logging::Secret;
use transitus_ssh::BoxFuture;
use transitus_ssh::auth::{AuthMethodKind, AuthOrder, AuthRegistry, PasswordSource};
use transitus_ssh::client::{SIGN_IN_TIMEOUT, SshClient, SshConnectConfig};
use transitus_ssh::error::{ConnectPhase, SshError};
use transitus_ssh::prompt::{AuthPrompter, NoPrompter, PromptRequest, PromptResponse};
use transitus_ssh::signer::{
    SignerContext, SignerError, SignerIdentity, SshSigner, sign_with_private_key,
};
use transitus_ssh::verifier::PinnedHostKeys;

/// Deliberately shorter than the sign-in timeout: it must not bound signing in.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Fails a hung test instead of blocking CI; generous because the clock is paused and the
/// sign-in budget is long.
async fn bounded<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(600), future)
        .await
        .expect("test step timed out")
}

/// A server that takes its time over authentication and never decides `password` or a
/// signed `publickey` request.
#[derive(Clone, Copy)]
struct Stalling {
    /// How long rejecting `none` takes; `None` never answers it.
    none: Option<Duration>,
    /// How long accepting a public key offer takes.
    offered: Duration,
}

impl Handler for Stalling {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        let Some(delay) = self.none else {
            return std::future::pending().await;
        };
        tokio::time::sleep(delay).await;
        Ok(Auth::reject())
    }

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        std::future::pending().await
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        tokio::time::sleep(self.offered).await;
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        std::future::pending().await
    }
}

/// A client connected to `server` over an in-memory pipe, handshake done.
async fn connect(server: Stalling) -> SshClient {
    let host = ed25519_key();
    let verifier = Arc::new(PinnedHostKeys::new([host.public_key().clone()]));
    let mut server_config = russh::server::Config::default();
    server_config.methods = MethodSet::from(&[MethodKind::Password, MethodKind::PublicKey][..]);
    server_config.auth_rejection_time = Duration::ZERO;
    server_config.auth_rejection_time_initial = Some(Duration::ZERO);
    server_config.keys = vec![host];
    server_config.inactivity_timeout = None;
    let server_config = Arc::new(server_config);
    let (client_end, server_end) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        if let Ok(running) = russh::server::run_stream(server_config, server_end, server).await {
            let _ = running.await;
        }
    });
    let mut config = SshConnectConfig::new("127.0.0.1", 22, "alice");
    config.connect_timeout = CONNECT_TIMEOUT;
    bounded(SshClient::connect_stream(client_end, config, verifier))
        .await
        .expect("handshake")
}

fn password_registry() -> AuthRegistry {
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry.register_password(PasswordSource::Prompt);
    registry
}

fn assert_timed_out(result: Result<impl std::fmt::Debug, SshError>) {
    let Err(err) = result else {
        panic!("expected an authentication timeout, got {result:?}");
    };
    match &err {
        SshError::Timeout { timeout, phase, .. } => {
            assert_eq!(*timeout, SIGN_IN_TIMEOUT);
            assert_eq!(*phase, Some(ConnectPhase::SignIn));
        }
        other => panic!("expected an authentication timeout, got {other:?}"),
    }
    assert!(err.to_string().contains("timed out after"), "{err}");
    assert!(!err.retryable());
}

/// Answers every prompt after `delay`.
struct SlowPrompter {
    delay: Duration,
}

impl AuthPrompter for SlowPrompter {
    fn prompt<'a>(&'a self, _request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse> {
        Box::pin(async move {
            tokio::time::sleep(self.delay).await;
            PromptResponse::Answers(vec![Secret::new("hunter2".to_owned())])
        })
    }
}

/// Holds one key; listing and signing each take `delay` (a token login, a touch).
struct SlowSigner {
    key: PrivateKey,
    delay: Duration,
}

impl SshSigner for SlowSigner {
    fn name(&self) -> &str {
        "slow"
    }

    fn identities<'a>(
        &'a self,
        _context: &'a SignerContext<'a>,
    ) -> BoxFuture<'a, Result<Vec<SignerIdentity>, SignerError>> {
        Box::pin(async move {
            tokio::time::sleep(self.delay).await;
            Ok(vec![SignerIdentity::from_key(
                self.key.public_key().clone(),
                "slow",
            )])
        })
    }

    fn sign<'a>(
        &'a self,
        _context: &'a SignerContext<'a>,
        _identity: &'a SignerIdentity,
        hash_alg: Option<HashAlg>,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, SignerError>> {
        Box::pin(async move {
            tokio::time::sleep(self.delay).await;
            sign_with_private_key(&self.key, hash_alg, data)
        })
    }
}

#[tokio::test(start_paused = true)]
async fn a_server_that_never_answers_authentication_times_out_after_one_budget() {
    let mut client = connect(Stalling {
        none: None,
        offered: Duration::ZERO,
    })
    .await;
    let started = Instant::now();
    let result = bounded(client.authenticate(&password_registry(), Arc::new(NoPrompter))).await;
    assert_timed_out(result);
    assert_eq!(started.elapsed(), SIGN_IN_TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn an_open_prompt_pauses_the_budget_and_the_rest_applies_after_the_answer() {
    let mut client = connect(Stalling {
        none: Some(SIGN_IN_TIMEOUT / 4),
        offered: Duration::ZERO,
    })
    .await;
    let prompt = SIGN_IN_TIMEOUT * 5;
    let started = Instant::now();
    let result = bounded(client.authenticate(
        &password_registry(),
        Arc::new(SlowPrompter { delay: prompt }),
    ))
    .await;
    assert_timed_out(result);
    // A quarter of the budget before the prompt, the rest after the answer.
    assert_eq!(started.elapsed(), prompt + SIGN_IN_TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn a_signer_waiting_on_the_user_pauses_the_budget() {
    let mut client = connect(Stalling {
        none: Some(SIGN_IN_TIMEOUT / 4),
        offered: SIGN_IN_TIMEOUT / 4,
    })
    .await;
    let delay = SIGN_IN_TIMEOUT * 3;
    let mut registry = AuthRegistry::standard(AuthOrder::new([
        AuthMethodKind::None,
        AuthMethodKind::PublicKey,
    ]));
    registry.register_signer(Arc::new(SlowSigner {
        key: ed25519_key(),
        delay,
    }));
    let started = Instant::now();
    let result = bounded(client.authenticate(&registry, Arc::new(NoPrompter))).await;
    assert_timed_out(result);
    // Listing and signing are left out; the server's time before and after them counts.
    assert_eq!(started.elapsed(), delay * 2 + SIGN_IN_TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn a_silent_server_times_out_the_handshake_after_the_connect_timeout() {
    // Nothing answers on the other end, so the version exchange never starts.
    let (client_end, _silent) = tokio::io::duplex(64 * 1024);
    let verifier = Arc::new(PinnedHostKeys::new([]));
    let mut config = SshConnectConfig::new("127.0.0.1", 22, "alice");
    config.connect_timeout = CONNECT_TIMEOUT;
    let started = Instant::now();
    let err = bounded(SshClient::connect_stream(client_end, config, verifier))
        .await
        .unwrap_err();
    match &err {
        SshError::Timeout { timeout, phase, .. } => {
            assert_eq!(*timeout, CONNECT_TIMEOUT);
            assert_eq!(*phase, Some(ConnectPhase::Handshake));
        }
        other => panic!("expected a handshake timeout, got {other:?}"),
    }
    assert!(err.to_string().contains("timed out after"), "{err}");
    assert!(err.retryable());
    assert_eq!(started.elapsed(), CONNECT_TIMEOUT);
}
