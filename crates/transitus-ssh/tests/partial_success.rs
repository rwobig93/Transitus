//! A server that accepts the chosen password as one step of several (partial success) and asks
//! for a second factor over keyboard-interactive: the sign-in prompt comes first, then the
//! server's own question, and cancelling that question cancels the sign-in.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{ScriptedPrompter, ScriptedResponse, bounded, ed25519_key};
use russh::server::{Auth, Handler, Response};
use russh::{MethodKind, MethodSet};
use transitus_ssh::auth::{
    AuthError, AuthMethodKind, AuthOrder, AuthRegistry, AuthSuccess, NoneMethod,
};
use transitus_ssh::client::{SshClient, SshConnectConfig};
use transitus_ssh::error::SshError;
use transitus_ssh::prompt::PromptKind;
use transitus_ssh::verifier::PinnedHostKeys;

type Log = Arc<Mutex<Vec<String>>>;

/// `password` (`hunter2`) is accepted only as the first step; keyboard-interactive then takes
/// the code `123456`.
struct TwoStep {
    log: Log,
}

impl TwoStep {
    fn log(&self, entry: &str) {
        self.log.lock().unwrap().push(entry.to_owned());
    }
}

impl Handler for TwoStep {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        self.log("auth:none");
        Ok(Auth::reject())
    }

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.log("auth:password");
        Ok(if password == "hunter2" {
            Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::KeyboardInteractive][..])),
                partial_success: true,
            }
        } else {
            Auth::reject()
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        match response {
            None => {
                self.log("auth:keyboard-interactive");
                Ok(Auth::Partial {
                    name: "Second factor".into(),
                    instructions: String::new().into(),
                    prompts: vec![("Code: ".into(), false)].into(),
                })
            }
            Some(response) => {
                let got: Vec<String> = response
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                    .collect();
                self.log("auth:keyboard-interactive-response");
                Ok(if got == ["123456"] {
                    Auth::Accept
                } else {
                    Auth::reject()
                })
            }
        }
    }
}

async fn sign_in(prompter: Arc<ScriptedPrompter>) -> (Result<AuthSuccess, SshError>, Vec<String>) {
    let host = ed25519_key();
    let verifier = Arc::new(PinnedHostKeys::new([host.public_key().clone()]));
    let mut server_config = russh::server::Config::default();
    server_config.methods =
        MethodSet::from(&[MethodKind::Password, MethodKind::KeyboardInteractive][..]);
    server_config.auth_rejection_time = Duration::ZERO;
    server_config.auth_rejection_time_initial = Some(Duration::ZERO);
    server_config.keys = vec![host];
    server_config.inactivity_timeout = None;
    let server_config = Arc::new(server_config);
    let log = Log::default();
    let (client_end, server_end) = tokio::io::duplex(64 * 1024);
    let handler = TwoStep { log: log.clone() };
    tokio::spawn(async move {
        if let Ok(running) = russh::server::run_stream(server_config, server_end, handler).await {
            let _ = running.await;
        }
    });

    let config = SshConnectConfig::new("127.0.0.1", 22, "alice");
    let mut client = bounded(SshClient::connect_stream(client_end, config, verifier))
        .await
        .expect("handshake");
    let mut registry = AuthRegistry::new(AuthOrder::new([
        AuthMethodKind::None,
        AuthMethodKind::Password,
        AuthMethodKind::KeyboardInteractive,
    ]));
    registry.register(Arc::new(NoneMethod)).prompt_sign_in();
    let result = bounded(client.authenticate(&registry, prompter)).await;
    let log = log.lock().unwrap().clone();
    (result, log)
}

#[tokio::test]
async fn a_partially_accepted_password_is_followed_by_the_servers_own_question() {
    let prompter = ScriptedPrompter::new(vec![
        ScriptedResponse::Answers(vec!["hunter2"]),
        ScriptedResponse::Answers(vec!["123456"]),
    ]);

    let (result, log) = sign_in(prompter.clone()).await;

    let success = result.unwrap_or_else(|err| panic!("{err}; server log: {log:?}"));
    assert_eq!(success.method, AuthMethodKind::KeyboardInteractive);
    assert_eq!(
        prompter.kinds(),
        [
            PromptKind::SignIn {
                password: true,
                key_file: false
            },
            PromptKind::KeyboardInteractive
        ],
        "the sign-in prompt first, then the server's question"
    );
    assert_eq!(
        log,
        [
            "auth:none",
            "auth:password",
            "auth:keyboard-interactive",
            "auth:keyboard-interactive-response"
        ]
    );
}

#[tokio::test]
async fn cancelling_the_follow_up_question_cancels_the_sign_in() {
    let prompter = ScriptedPrompter::new(vec![
        ScriptedResponse::Answers(vec!["hunter2"]),
        ScriptedResponse::Cancel,
    ]);

    let (result, log) = sign_in(prompter.clone()).await;

    let err = result.expect_err("the follow-up was cancelled");
    assert!(matches!(err, SshError::Auth(AuthError::Cancelled)), "{err}");
    assert_eq!(prompter.kinds().len(), 2);
    assert_eq!(
        log,
        ["auth:none", "auth:password", "auth:keyboard-interactive"],
        "no answer reached the server"
    );
}
