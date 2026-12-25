//! A server that sends `SSH_MSG_DISCONNECT` while the client signs in is reported with its
//! reason code and message instead of the bare channel error the next call would fail with.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::ed25519_key;
use russh::server::Handler;
use russh::{Disconnect, MethodKind, MethodSet};
use transitus_core::logging::Secret;
use transitus_ssh::BoxFuture;
use transitus_ssh::auth::{AuthOrder, AuthRegistry, PasswordSource};
use transitus_ssh::client::{SshClient, SshConnectConfig};
use transitus_ssh::error::{ConnectPhase, SshError};
use transitus_ssh::prompt::{AuthPrompter, PromptRequest, PromptResponse};
use transitus_ssh::verifier::PinnedHostKeys;

async fn bounded<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(30), future)
        .await
        .expect("test step timed out")
}

/// Rejects every attempt.
struct Rejects;

impl Handler for Rejects {
    type Error = russh::Error;

    async fn authentication_banner(&mut self) -> Result<Option<String>, Self::Error> {
        Ok(Some("Authorised use only\n".into()))
    }
}

/// While the client waits for the password, the server ends the connection; then it answers.
struct DisconnectsWhilePrompting {
    server: Arc<Mutex<Option<russh::server::Handle>>>,
}

impl AuthPrompter for DisconnectsWhilePrompting {
    fn prompt<'a>(&'a self, _request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse> {
        Box::pin(async move {
            let server = self.server.lock().unwrap().clone().expect("server running");
            let _ = server
                .disconnect(
                    Disconnect::ProtocolError,
                    "Too many authentication failures".into(),
                    String::new(),
                )
                .await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            PromptResponse::Answers(vec![Secret::new("hunter2".to_owned())])
        })
    }
}

#[tokio::test]
async fn a_disconnect_during_sign_in_reports_the_servers_code_and_message() {
    let host = ed25519_key();
    let verifier = Arc::new(PinnedHostKeys::new([host.public_key().clone()]));
    let mut server_config = russh::server::Config::default();
    server_config.methods = MethodSet::from(&[MethodKind::Password][..]);
    server_config.auth_rejection_time = Duration::ZERO;
    server_config.auth_rejection_time_initial = Some(Duration::ZERO);
    server_config.keys = vec![host];
    server_config.inactivity_timeout = None;
    let server_config = Arc::new(server_config);
    let (client_end, server_end) = tokio::io::duplex(64 * 1024);
    let server = Arc::new(Mutex::new(None));
    let published = server.clone();
    tokio::spawn(async move {
        if let Ok(running) = russh::server::run_stream(server_config, server_end, Rejects).await {
            *published.lock().unwrap() = Some(running.handle());
            let _ = running.await;
        }
    });
    let prompter = Arc::new(DisconnectsWhilePrompting { server });

    let config = SshConnectConfig::new("127.0.0.1", 22, "alice");
    let mut client = bounded(SshClient::connect_stream(client_end, config, verifier))
        .await
        .expect("handshake");
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry.register_password(PasswordSource::Prompt);

    let err = bounded(client.authenticate(&registry, prompter))
        .await
        .expect_err("the server hung up");
    match &err {
        SshError::ServerDisconnected {
            code,
            description,
            phase,
            banner,
        } => {
            assert_eq!(banner.as_deref(), Some("Authorised use only\n"));
            assert_eq!(*code, Some(2));
            assert_eq!(description, "Too many authentication failures");
            assert_eq!(*phase, ConnectPhase::SignIn);
        }
        other => panic!("expected the server's disconnect, got {other:?}"),
    }
    assert_eq!(
        err.to_string(),
        "server banner: Authorised use only\n\
         the server closed the connection during sign-in: disconnect 2 (protocol error): \
         Too many authentication failures"
    );
    assert!(!err.retryable());
}
