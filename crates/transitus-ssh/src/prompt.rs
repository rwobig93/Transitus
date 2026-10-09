//! The single UI callback every interactive auth step goes through: keyboard-interactive
//! challenges (MFA/OTP), password prompts and private-key passphrases.
//!
//! Prompts are forwarded verbatim - `name`, `instructions` and each field's text are exactly
//! what the server (or key loader) sent - so a phishing-style server prompt is visible to the
//! user rather than auto-answered. The UI must render them as plain text, never through the
//! terminal emulator. Nothing in this crate answers a prompt on the user's behalf.

use transitus_core::logging::Secret;

use crate::BoxFuture;

/// What a [`PromptRequest`] is asking for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PromptKind {
    /// A server `keyboard-interactive` info request (one or more fields).
    KeyboardInteractive,
    /// The account password for `password` authentication (one hidden field).
    Password,
    /// The passphrase of an encrypted private key (one hidden field). `key_label` names the
    /// key (file name or vault entry), never its contents.
    KeyPassphrase { key_label: String },
    /// A hardware token PIN (FIDO security key in 5-13, smart card in 5-14). `device_label`
    /// names the token.
    Pin { device_label: String },
    /// "Touch your security key" (5-13 FIDO user presence). Carries no fields: the prompt is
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

/// The user's answer to a [`PromptRequest`].
#[derive(Debug)]
pub enum PromptResponse {
    /// One answer per field, in order.
    Answers(Vec<Secret<String>>),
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
