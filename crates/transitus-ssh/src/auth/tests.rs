use super::*;

#[test]
fn default_order_matches_the_documented_sequence() {
    assert_eq!(
        AuthOrder::default().kinds(),
        &[
            AuthMethodKind::None,
            AuthMethodKind::PublicKey,
            AuthMethodKind::GssapiWithMic,
            AuthMethodKind::KeyboardInteractive,
            AuthMethodKind::Password,
        ]
    );
}

#[test]
fn order_parses_wire_names_and_drops_duplicates() {
    let order = AuthOrder::parse(&["password", "publickey", "password"]).unwrap();
    assert_eq!(
        order.kinds(),
        &[AuthMethodKind::Password, AuthMethodKind::PublicKey]
    );
    assert!(matches!(
        AuthOrder::parse(&["hostbased"]),
        Err(AuthError::UnknownMethod(name)) if name == "hostbased"
    ));
}

#[test]
fn only_password_prompts_count_as_password_questions() {
    for text in [
        "Password: ",
        "alice@host's password:",
        "LDAP PASSWORD:",
        "Enter passphrase:",
    ] {
        assert!(is_password_prompt(text), "{text}");
    }
    for text in [
        "Verification code: ",
        "One-time password (OATH) for `alice': ",
        "OTP password:",
        "Enter PASSCODE:",
        "Kennwort:",
        "",
    ] {
        assert!(!is_password_prompt(text), "{text}");
    }
}

struct Named(AuthMethodKind, &'static str);

impl AuthMethod for Named {
    fn kind(&self) -> AuthMethodKind {
        self.0
    }
    fn label(&self) -> String {
        self.1.into()
    }
    fn attempt<'a>(
        &'a self,
        _session: &'a mut AuthSession<'_>,
    ) -> BoxFuture<'a, Result<AttemptOutcome, AuthError>> {
        Box::pin(async { Ok(AttemptOutcome::Success) })
    }
}

fn labels(plan: &[Arc<dyn AuthMethod>]) -> Vec<String> {
    plan.iter().map(|method| method.label()).collect()
}

#[test]
fn plan_follows_order_then_registration_and_omits_unordered_kinds() {
    let mut registry = AuthRegistry::new(AuthOrder::new([
        AuthMethodKind::KeyboardInteractive,
        AuthMethodKind::Password,
    ]));
    registry
        .register(Arc::new(Named(AuthMethodKind::Password, "pw-1")))
        .register(Arc::new(Named(AuthMethodKind::None, "none")))
        .register(Arc::new(Named(AuthMethodKind::KeyboardInteractive, "ki")))
        .register(Arc::new(Named(AuthMethodKind::Password, "pw-2")));
    assert_eq!(labels(&registry.plan()), ["ki", "pw-1", "pw-2"]);

    registry.set_order(AuthOrder::default());
    assert_eq!(labels(&registry.plan()), ["none", "ki", "pw-1", "pw-2"]);
}

/// Picks `order` and counts how often it was asked.
struct Picks {
    order: Option<AuthOrder>,
    asked: std::sync::atomic::AtomicUsize,
}

impl OrderDecider for Picks {
    fn decide(&self) -> BoxFuture<'_, Option<AuthOrder>> {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let order = self.order.clone();
        Box::pin(async move { order })
    }
}

#[tokio::test]
async fn a_decider_picks_the_order_of_each_authentication_once() {
    let mut registry = AuthRegistry::new(AuthOrder::default());
    registry
        .register(Arc::new(Named(AuthMethodKind::Password, "pw")))
        .register(Arc::new(Named(AuthMethodKind::KeyboardInteractive, "ki")));
    assert_eq!(labels(&registry.decided_plan().await), ["ki", "pw"]);

    let picks = Arc::new(Picks {
        order: Some(AuthOrder::new([
            AuthMethodKind::Password,
            AuthMethodKind::KeyboardInteractive,
        ])),
        asked: Default::default(),
    });
    registry.set_decider(picks.clone());
    assert_eq!(labels(&registry.decided_plan().await), ["pw", "ki"]);
    assert_eq!(picks.asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        labels(&registry.plan()),
        ["ki", "pw"],
        "the registry's own order is unchanged"
    );

    registry.set_decider(Arc::new(Picks {
        order: None,
        asked: Default::default(),
    }));
    assert_eq!(
        labels(&registry.decided_plan().await),
        ["ki", "pw"],
        "a decider without an answer keeps the registry's order"
    );
}

#[test]
fn method_errors_continue_unless_they_end_the_connection_or_the_user_cancels() {
    let continuing = [
        AuthError::Gssapi("no ticket".into()),
        AuthError::Signer(SignerError::Sign("refused".into())),
        AuthError::Credential(CredentialError::Locked),
        AuthError::Key(KeyError::UnknownFormat),
    ];
    for err in continuing {
        assert!(err.continues(), "{err} should fall through");
    }
    let aborting = [
        AuthError::Cancelled,
        AuthError::Disconnected,
        AuthError::Signer(SignerError::Disconnected),
        AuthError::Ssh(russh::Error::KexInit),
        AuthError::TooManyRounds,
        AuthError::TooManyPrompts(17),
        AuthError::UnknownMethod("x".into()),
        AuthError::AnswerCount {
            expected: 1,
            got: 2,
        },
        AuthError::Exhausted {
            attempts: Vec::new(),
        },
    ];
    for err in aborting {
        assert!(!err.continues(), "{err} should end authentication");
    }
}

#[test]
fn exhausted_error_summarizes_attempts_without_secrets() {
    let err = AuthError::Exhausted {
        attempts: vec![
            AuthAttempt {
                method: AuthMethodKind::PublicKey,
                label: "publickey".into(),
                result: AttemptResult::NotApplicable {
                    reason: "no keys available".into(),
                },
            },
            AuthAttempt {
                method: AuthMethodKind::Password,
                label: "password".into(),
                result: AttemptResult::Rejected {
                    partial_success: false,
                },
            },
        ],
    };
    assert_eq!(
        err.to_string(),
        "no authentication method succeeded (publickey n/a: no keys available, password rejected)"
    );
}
