//! The single UI callback every interactive auth step goes through: keyboard-interactive
//! challenges (MFA/OTP), password prompts, the sign-in choice of a session without a stored
//! credential and private-key passphrases.
//!
//! Prompts are forwarded verbatim - `name`, `instructions` and each field's text are exactly
//! what the server (or key loader) sent - so a phishing-style server prompt is visible to the
//! user rather than auto-answered. The UI must render them as plain text, never through the
//! terminal emulator. Nothing in this crate answers a prompt on the user's behalf.
//!
//! [`AuthPause`] tracks the waits on the user so the authentication timeout leaves them out.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::watch;
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;

use crate::BoxFuture;

/// What a [`PromptRequest`] is asking for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PromptKind {
    /// A server `keyboard-interactive` info request (one or more fields).
    KeyboardInteractive,
    /// The account password for `password` authentication (one hidden field).
    Password,
    /// How to sign in, asked before anything is tried for a session without a stored
    /// credential: one hidden field for the password, which a prompter that knows this kind
    /// may replace with a key file ([`PromptResponse::KeyFile`]) or a saved credential ([`PromptResponse::Credential`]). `password` and `key_file`
    /// say whether the server takes a password (`password` or `keyboard-interactive`) and a
    /// key (`publickey`).
    SignIn { password: bool, key_file: bool },
    /// The account of a server outside SSH (FTP) that takes a user name and a password and has
    /// none for this connect: two fields, the user name (echoed, starting with the request's
    /// `username`) and the hidden password. A prompter that knows this kind may answer with a
    /// saved credential ([`PromptResponse::Credential`]).
    Account,
    /// The passphrase of an encrypted private key (one hidden field). `key_label` names the
    /// key (file name or vault entry), never its contents.
    KeyPassphrase { key_label: String },
    /// A hardware token PIN (FIDO security key in FIDO support, smart card in smart card auth). `device_label`
    /// names the token.
    Pin { device_label: String },
    /// "Touch your security key" (FIDO support FIDO user presence). Carries no fields: the prompt is
    /// informational and stays open while the authenticator waits for the touch. The caller
    /// drops the prompt future once the key answers, so the UI must close the notice when
    /// its future is dropped; answering [`PromptResponse::Cancelled`] aborts the signing
    /// operation. Touch itself is physical and can never be answered by the UI.
    Touch { device_label: String },
}

/// One input field of a prompt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptField {
    pub text: String,
    /// Whether the typed answer may be shown on screen.
    pub echo: bool,
}

/// A request for user input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptRequest {
    pub kind: PromptKind,
    pub host: String,
    pub username: String,
    /// Keyboard-interactive `name`, or a short title for other kinds.
    pub name: String,
    /// Keyboard-interactive `instructions`, or an explanatory line for other kinds.
    pub instructions: String,
    pub fields: Vec<PromptField>,
    /// 1-based attempt number (retries after a wrong passphrase count up).
    pub attempt: u32,
}

/// A private key file chosen at a [`PromptKind::SignIn`] prompt.
#[derive(Debug)]
pub struct KeyFileAnswer {
    pub path: PathBuf,
    /// Typed at the sign-in prompt; when absent or wrong for an encrypted key, the passphrase
    /// is asked for on its own.
    pub passphrase: Option<Secret<String>>,
}

/// The user's answer to a [`PromptRequest`].
#[derive(Debug)]
pub enum PromptResponse {
    /// One answer per field, in order.
    Answers(Vec<Secret<String>>),
    /// Sign in with this key file instead of the password: only an answer to
    /// [`PromptKind::SignIn`], every other prompt takes it as cancelled.
    KeyFile(KeyFileAnswer),
    /// Sign in with this credential of the vault, as one assigned to the session would: only an
    /// answer to [`PromptKind::SignIn`] or [`PromptKind::Account`], every other prompt takes it as cancelled.
    Credential(CredentialRef),
    /// The user dismissed the prompt: keyboard-interactive and password authentication abort
    /// the whole negotiation; a key passphrase prompt only skips that key.
    Cancelled,
    /// No interactive user is available (headless/scripted runs): the method is treated as
    /// not applicable and the negotiator moves on.
    Unavailable,
}

/// The question asked before trusted X11 forwarding is enabled for one connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedX11Request {
    /// The host the session connects to (the destination, never a jump host).
    pub host: String,
    pub port: u16,
    /// What the user must be shown before answering.
    pub warning: &'static str,
}

/// UI callback for interactive authentication input.
pub trait AuthPrompter: Send + Sync {
    fn prompt<'a>(&'a self, request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse>;

    /// Whether the user allows trusted X11 forwarding for this connection. Only an explicit
    /// `true` enables it; a prompter that cannot ask (the default) refuses.
    fn confirm_trusted_x11<'a>(&'a self, _request: &'a TrustedX11Request) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
}

/// Prompter for headless sessions: every prompt is [`PromptResponse::Unavailable`].
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPrompter;

impl AuthPrompter for NoPrompter {
    fn prompt<'a>(&'a self, _request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse> {
        Box::pin(async { PromptResponse::Unavailable })
    }
}

/// Tracks the waits on the user during authentication: prompts, signer operations (FIDO touch,
/// smart card PIN, OS dialogs) and app-side dialogs such as a vault unlock. The authentication
/// timeout does not elapse while at least one [`AuthPauseGuard`] is alive. Clones share the
/// count.
#[derive(Clone, Debug)]
pub struct AuthPause(Arc<PauseCount>);

#[derive(Debug)]
struct PauseCount {
    open: Mutex<usize>,
    paused: watch::Sender<bool>,
}

impl PauseCount {
    fn update(&self, change: impl FnOnce(&mut usize)) {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        change(&mut open);
        let now = *open > 0;
        self.paused.send_if_modified(|paused| {
            let changed = *paused != now;
            *paused = now;
            changed
        });
    }
}

impl AuthPause {
    pub fn new() -> Self {
        Self(Arc::new(PauseCount {
            open: Mutex::new(0),
            paused: watch::Sender::new(false),
        }))
    }

    /// Pauses the authentication timeout until the returned guard is dropped.
    pub fn hold(&self) -> AuthPauseGuard {
        self.0.update(|open| *open += 1);
        AuthPauseGuard(self.0.clone())
    }

    /// Whether a wait on the user is open.
    pub fn is_paused(&self) -> bool {
        *self.0.paused.borrow()
    }

    /// `true` while a wait on the user is open.
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.0.paused.subscribe()
    }
}

impl Default for AuthPause {
    fn default() -> Self {
        Self::new()
    }
}

/// One open wait on the user; see [`AuthPause::hold`].
#[must_use = "the pause ends when the guard is dropped"]
#[derive(Debug)]
pub struct AuthPauseGuard(Arc<PauseCount>);

impl Drop for AuthPauseGuard {
    fn drop(&mut self) {
        self.0.update(|open| *open = open.saturating_sub(1));
    }
}

/// Holds an [`AuthPause`] for as long as each call to the wrapped prompter waits, so every
/// prompt kind pauses the authentication timeout. The wrapped prompter is called as soon as
/// the wrapper is, as it would be unwrapped: a notice raised next to other work (FIDO touch)
/// is shown even when its future is dropped before it is polled.
pub struct PausingPrompter {
    inner: Arc<dyn AuthPrompter>,
    pause: AuthPause,
}

impl PausingPrompter {
    pub fn new(inner: Arc<dyn AuthPrompter>, pause: AuthPause) -> Self {
        Self { inner, pause }
    }
}

impl AuthPrompter for PausingPrompter {
    fn prompt<'a>(&'a self, request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse> {
        let held = self.pause.hold();
        let answer = self.inner.prompt(request);
        Box::pin(async move {
            let _held = held;
            answer.await
        })
    }

    fn confirm_trusted_x11<'a>(&'a self, request: &'a TrustedX11Request) -> BoxFuture<'a, bool> {
        let held = self.pause.hold();
        let answer = self.inner.confirm_trusted_x11(request);
        Box::pin(async move {
            let _held = held;
            answer.await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_guards_keep_it_paused_until_both_end() {
        let pause = AuthPause::new();
        let mut paused = pause.subscribe();
        assert!(!pause.is_paused());
        let first = pause.hold();
        let second = pause.clone().hold();
        assert!(pause.is_paused());
        assert!(*paused.borrow_and_update());
        drop(first);
        assert!(pause.is_paused());
        assert!(
            !paused.has_changed().unwrap(),
            "still paused, nothing to report"
        );
        drop(second);
        assert!(!pause.is_paused());
        assert!(paused.has_changed().unwrap());
        assert!(!*paused.borrow_and_update());
    }

    struct Pending;

    impl AuthPrompter for Pending {
        fn prompt<'a>(&'a self, _request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse> {
            Box::pin(std::future::pending())
        }
    }

    #[tokio::test]
    async fn a_prompt_pauses_while_it_waits_and_not_after() {
        let pause = AuthPause::new();
        let prompter = PausingPrompter::new(Arc::new(Pending), pause.clone());
        let request = PromptRequest {
            kind: PromptKind::Password,
            host: "host".into(),
            username: "alice".into(),
            name: String::new(),
            instructions: String::new(),
            fields: Vec::new(),
            attempt: 1,
        };
        let mut waiting = prompter.prompt(&request);
        assert!(pause.is_paused(), "paused from the call on");
        assert!(futures::poll!(&mut waiting).is_pending());
        assert!(pause.is_paused());
        drop(waiting);
        assert!(!pause.is_paused(), "a dropped prompt ends its pause");
    }
}
