//! Signing in the way the user says at the sign-in prompt, for a session without a stored
//! credential (see [`AuthRegistry::prompt_sign_in`](super::AuthRegistry::prompt_sign_in)).
//!
//! The first `publickey`, `keyboard-interactive` or `password` slot the server offers asks one
//! [`PromptKind::SignIn`] question; nothing is tried before it. The answer drives one method:
//! a password goes to whichever of `password` and `keyboard-interactive` (answering the server's
//! password question) the plan visits first, or to the other when the server does not offer
//! that one; a key file, or a key from the vault, goes to `publickey` with that key only. Every other slot then stands
//! aside, unless the server accepted the choice as one
//! step of several (partial success): the slots after it then prompt as usual (the server's own
//! `keyboard-interactive` questions, a password prompt). One [`PromptedSignIn`] serves one
//! authentication; nothing is remembered for the next.

use std::sync::{Arc, Mutex, PoisonError};

use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;

use super::{
    AttemptOutcome, AuthError, AuthMethod, AuthMethodKind, AuthOrder, AuthSession, PasswordMethod,
    PasswordSource, PublicKeyMethod,
};
use crate::BoxFuture;
use crate::credentials::{CredentialError, CredentialProvider};
use crate::keys::{KeyError, PassphrasePrompt};
use crate::prompt::{KeyFileAnswer, PromptField, PromptKind, PromptRequest, PromptResponse};
use crate::signer::{self, KeySource, KeySpec, LocalKeySigner, SignerError};
use transitus_vault::EntryKind;

/// What the user answered at the sign-in prompt, until a method uses it.
enum Choice {
    Password(Secret<String>),
    KeyFile(KeyFileAnswer),
    /// A key kept in the vault, read when the key method runs.
    VaultKey(CredentialRef),
}

/// What a slot does with the sign-in prompt's answer.
enum Step {
    /// Sign in with the user's choice now.
    Use(Choice),
    /// The choice was accepted as one step of several: this method asks for what follows.
    FollowUp,
    Skip(&'static str),
}

#[derive(Default)]
struct State {
    asked: bool,
    /// Somebody answered the prompt (it was not unavailable).
    answered: bool,
    choice: Option<Choice>,
    /// The server accepted the chosen sign-in, or a step after it, as one step of several.
    partial: bool,
}

/// The sign-in prompt of one authentication, shared by the slots it drives.
pub(super) struct PromptedSignIn {
    /// Whichever of `password` and `keyboard-interactive` takes a chosen password when the
    /// server offers both: the one the plan visits first.
    password_slot: AuthMethodKind,
    /// Reads the credential a user chooses from the vault.
    credentials: Option<Arc<dyn CredentialProvider>>,
    state: Mutex<State>,
}

impl PromptedSignIn {
    /// The sign-in of one authentication run in `order`.
    pub(super) fn new(
        order: &AuthOrder,
        credentials: Option<Arc<dyn CredentialProvider>>,
    ) -> Arc<Self> {
        let password_slot = order
            .kinds()
            .iter()
            .copied()
            .find(|kind| {
                matches!(
                    kind,
                    AuthMethodKind::Password | AuthMethodKind::KeyboardInteractive
                )
            })
            .unwrap_or(AuthMethodKind::Password);
        Arc::new(Self {
            password_slot,
            credentials,
            state: Mutex::default(),
        })
    }

    /// The method of this sign-in for the `kind` slot of the plan, if it has one there.
    pub(super) fn method(self: &Arc<Self>, kind: AuthMethodKind) -> Option<Arc<dyn AuthMethod>> {
        matches!(
            kind,
            AuthMethodKind::PublicKey
                | AuthMethodKind::KeyboardInteractive
                | AuthMethodKind::Password
        )
        .then(|| {
            Arc::new(PromptedMethod {
                kind,
                sign_in: self.clone(),
            }) as Arc<dyn AuthMethod>
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the `kind` slot signs in with a chosen password: the plan's first password slot,
    /// or the other one when the server does not offer that.
    fn takes_password(&self, session: &AuthSession<'_>, kind: AuthMethodKind) -> bool {
        match kind {
            AuthMethodKind::Password | AuthMethodKind::KeyboardInteractive
                if kind == self.password_slot =>
            {
                true
            }
            AuthMethodKind::Password | AuthMethodKind::KeyboardInteractive => !session
                .offered_methods()
                .is_none_or(|offered| offered.contains(&self.password_slot)),
            _ => false,
        }
    }

    async fn step(
        &self,
        session: &mut AuthSession<'_>,
        kind: AuthMethodKind,
    ) -> Result<Step, AuthError> {
        if !self.state().asked {
            let choice = ask(session, self.credentials.as_deref()).await;
            let mut state = self.state();
            state.asked = true;
            state.choice = choice?;
            state.answered = state.choice.is_some();
        }
        let takes_password = self.takes_password(session, kind);
        let mut state = self.state();
        let serves = match &state.choice {
            Some(Choice::KeyFile(_) | Choice::VaultKey(_)) => kind == AuthMethodKind::PublicKey,
            Some(Choice::Password(_)) => takes_password,
            None => false,
        };
        if serves && let Some(choice) = state.choice.take() {
            return Ok(Step::Use(choice));
        }
        if state.partial {
            return Ok(Step::FollowUp);
        }
        Ok(Step::Skip(if !state.answered {
            "no interactive prompt available"
        } else if state.choice.is_some() {
            "not the sign-in chosen at the prompt"
        } else {
            "only the sign-in chosen at the prompt is tried"
        }))
    }

    fn record(&self, outcome: &AttemptOutcome) {
        if matches!(
            outcome,
            AttemptOutcome::Failure {
                partial_success: true,
                ..
            }
        ) {
            self.state().partial = true;
        }
    }
}

/// Asks how to sign in; `None` when nobody can answer.
async fn ask(
    session: &mut AuthSession<'_>,
    credentials: Option<&dyn CredentialProvider>,
) -> Result<Option<Choice>, AuthError> {
    let offered = session.offered_methods();
    let offers = |kind| offered.is_none_or(|offered: &[AuthMethodKind]| offered.contains(&kind));
    let request = PromptRequest {
        kind: PromptKind::SignIn {
            password: offers(AuthMethodKind::Password)
                || offers(AuthMethodKind::KeyboardInteractive),
            key_file: offers(AuthMethodKind::PublicKey),
        },
        host: session.host().to_owned(),
        username: session.username().to_owned(),
        name: "Sign in".into(),
        instructions: format!("Sign in as {}@{}", session.username(), session.host()),
        fields: vec![PromptField {
            text: "Password: ".into(),
            echo: false,
        }],
        attempt: 1,
    };
    match session.prompter().prompt(&request).await {
        PromptResponse::Answers(mut answers) if answers.len() == 1 => {
            Ok(Some(Choice::Password(answers.remove(0))))
        }
        PromptResponse::Answers(answers) => Err(AuthError::AnswerCount {
            expected: 1,
            got: answers.len(),
        }),
        PromptResponse::KeyFile(answer) => Ok(Some(Choice::KeyFile(answer))),
        PromptResponse::Credential(credential) => {
            let provider = credentials.ok_or(CredentialError::Vault(
                "no credential vault is available to this sign-in".into(),
            ))?;
            Ok(Some(match provider.resolve(credential).await? {
                EntryKind::Password(password) => Choice::Password(password),
                EntryKind::SshKey { .. } | EntryKind::KeyFileRef(_) => Choice::VaultKey(credential),
            }))
        }
        PromptResponse::Cancelled => Err(AuthError::Cancelled),
        PromptResponse::Unavailable => Ok(None),
    }
}

/// `publickey` with the chosen key file only; a passphrase it still needs is asked for, and
/// cancelling that cancels the sign-in.
async fn sign_in_with_key_file(
    session: &mut AuthSession<'_>,
    answer: KeyFileAnswer,
) -> Result<AttemptOutcome, AuthError> {
    let loaded = {
        let context = session.signer_context();
        let prompt = PassphrasePrompt {
            prompter: context.prompter,
            host: context.host,
            username: context.username,
        };
        signer::load_key_file(&answer.path, answer.passphrase.as_ref(), &prompt).await
    };
    drop(answer);
    let loaded = match loaded {
        Ok(loaded) => loaded,
        Err(SignerError::Key(KeyError::Cancelled)) => return Err(AuthError::Cancelled),
        Err(err) => return Err(err.into()),
    };
    let method = PublicKeyMethod::new(vec![Arc::new(LocalKeySigner::from_keys([loaded]))]);
    let outcome = method.run(session).await;
    method.finished().await;
    outcome
}

/// One slot of a [`PromptedSignIn`].
struct PromptedMethod {
    kind: AuthMethodKind,
    sign_in: Arc<PromptedSignIn>,
}

impl PromptedMethod {
    async fn run(&self, session: &mut AuthSession<'_>) -> Result<AttemptOutcome, AuthError> {
        let outcome = match (self.sign_in.step(session, self.kind).await?, self.kind) {
            (Step::Use(Choice::KeyFile(answer)), AuthMethodKind::PublicKey) => {
                sign_in_with_key_file(session, answer).await?
            }
            (Step::Use(Choice::VaultKey(credential)), AuthMethodKind::PublicKey) => {
                let signer = LocalKeySigner::new(
                    vec![KeySpec::new(KeySource::Vault(credential))],
                    self.sign_in.credentials.clone(),
                );
                let method = PublicKeyMethod::new(vec![Arc::new(signer)]);
                let outcome = method.run(session).await;
                method.finished().await;
                outcome?
            }
            (Step::Use(Choice::Password(password)), AuthMethodKind::Password) => {
                session.try_password(&password).await?
            }
            (Step::Use(Choice::Password(password)), _) => {
                session
                    .try_keyboard_interactive_with_password("", password)
                    .await?
            }
            (Step::FollowUp, AuthMethodKind::KeyboardInteractive) => {
                session.try_keyboard_interactive("").await?
            }
            (Step::FollowUp, AuthMethodKind::Password) => {
                PasswordMethod::new(PasswordSource::Prompt)
                    .run(session)
                    .await?
            }
            (Step::FollowUp, _) => AttemptOutcome::NotApplicable {
                reason: "no key is tried without the user choosing it".into(),
            },
            // `step` hands a key file to the `publickey` slot only.
            (Step::Use(Choice::KeyFile(_) | Choice::VaultKey(_)), _) => {
                AttemptOutcome::NotApplicable {
                    reason: "a key signs in with publickey".into(),
                }
            }
            (Step::Skip(reason), _) => AttemptOutcome::NotApplicable {
                reason: reason.into(),
            },
        };
        self.sign_in.record(&outcome);
        Ok(outcome)
    }
}

impl AuthMethod for PromptedMethod {
    fn kind(&self) -> AuthMethodKind {
        self.kind
    }

    fn attempt<'a>(
        &'a self,
        session: &'a mut AuthSession<'_>,
    ) -> BoxFuture<'a, Result<AttemptOutcome, AuthError>> {
        Box::pin(self.run(session))
    }
}
