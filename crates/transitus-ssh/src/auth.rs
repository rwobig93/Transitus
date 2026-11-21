//! Pluggable SSH user authentication.
//!
//! - [`AuthMethod`] - one wire method's attempt logic (object-safe, so methods register at
//!   runtime). Built-ins: [`NoneMethod`], [`PublicKeyMethod`] (driven by registered
//!   [`SshSigner`]s), [`GssapiMethod`] (driven by a [`GssapiBackend`]),
//!   [`KeyboardInteractiveMethod`], [`StoredPasswordKeyboardInteractive`] and
//!   [`PasswordMethod`].
//! - [`AuthRegistry`] - the per-session set of methods, signers and GSSAPI backends plus the
//!   configurable [`AuthOrder`], which an [`OrderDecider`] may replace when authentication
//!   starts. Kerberos support (`register_gssapi`), FIDO support and smart card auth (`register_signer`)
//!   extend it from their own modules; nothing in this file's dispatch loop changes.
//! - [`AuthNegotiator`] - the dispatch loop: runs the registry's plan in order, skips
//!   methods the server did not offer, stops at the first success and reports which method
//!   won ([`AuthSuccess`]) for the status bar. Bounded by a budget that pauses while
//!   the [`AuthPause`] is held (prompts, signer calls, app-side waits on the user).
//! - [`AuthSession`] - the per-connection view an `AuthMethod` drives russh through.
//!
//! Default order (the SSH client Steps, 3): `none` (discovers the offered methods) -> `publickey`
//! (an assigned credential's key first, then agent keys, vault/file keys and other signer
//! backends in registration order, then OpenSSH user certificates) -> `gssapi-with-mic` ->
//! `keyboard-interactive` -> `password`.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use russh::MethodKind;
use russh::client::{AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::{Algorithm, HashAlg};
use tokio::sync::broadcast;
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_proto::timeout::pausable_timeout;
use transitus_vault::EntryKind;

pub use russh::{GssapiError, GssapiStep};

use crate::BoxFuture;
use crate::credentials::{CredentialError, CredentialProvider};
use crate::events::SshEvent;
use crate::handler::ClientHandler;
use crate::keys::KeyError;
use crate::prompt::{
    AuthPause, AuthPrompter, PausingPrompter, PromptField, PromptKind, PromptRequest,
    PromptResponse,
};
use crate::signer::{
    RusshSignerAdapter, SignerContext, SignerError, SignerIdentity, SshSigner, order_identities,
};

/// Upper bound on keyboard-interactive info-request rounds per attempt, so a hostile server
/// cannot keep the client prompting forever.
pub const MAX_KEYBOARD_INTERACTIVE_ROUNDS: u32 = 16;

/// Upper bound on the questions of one keyboard-interactive round: each is a field of the
/// dialog, so a hostile server could otherwise freeze the UI with thousands of them.
pub const MAX_KEYBOARD_INTERACTIVE_PROMPTS: usize = 16;

/// Whether a keyboard-interactive prompt asks for the account password, judged from its text
/// so that a stored password never answers a one-time-code prompt (and lands in the server's
/// failed-2FA log). Unrecognised wording, localised prompts included, goes to the prompter.
fn is_password_prompt(text: &str) -> bool {
    let text = text.to_lowercase();
    let one_time = text.contains("one-time")
        || text.contains("one time")
        || text
            .split(|c: char| !c.is_alphanumeric())
            .any(|word| word == "otp");
    (text.contains("password") || text.contains("passphrase")) && !one_time
}

/// An SSH user authentication method (RFC 4252 method name).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthMethodKind {
    None,
    PublicKey,
    GssapiWithMic,
    KeyboardInteractive,
    Password,
}

impl AuthMethodKind {
    pub const ALL: [AuthMethodKind; 5] = [
        AuthMethodKind::None,
        AuthMethodKind::PublicKey,
        AuthMethodKind::GssapiWithMic,
        AuthMethodKind::KeyboardInteractive,
        AuthMethodKind::Password,
    ];

    /// The RFC 4252 method name.
    pub fn wire_name(self) -> &'static str {
        match self {
            AuthMethodKind::None => "none",
            AuthMethodKind::PublicKey => "publickey",
            AuthMethodKind::GssapiWithMic => "gssapi-with-mic",
            AuthMethodKind::KeyboardInteractive => "keyboard-interactive",
            AuthMethodKind::Password => "password",
        }
    }

    fn from_russh(kind: MethodKind) -> Option<Self> {
        match kind {
            MethodKind::None => Some(AuthMethodKind::None),
            MethodKind::PublicKey => Some(AuthMethodKind::PublicKey),
            MethodKind::GssapiWithMic => Some(AuthMethodKind::GssapiWithMic),
            MethodKind::KeyboardInteractive => Some(AuthMethodKind::KeyboardInteractive),
            MethodKind::Password => Some(AuthMethodKind::Password),
            MethodKind::HostBased => None,
        }
    }
}

impl fmt::Display for AuthMethodKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.wire_name())
    }
}

impl FromStr for AuthMethodKind {
    type Err = AuthError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        AuthMethodKind::ALL
            .into_iter()
            .find(|kind| kind.wire_name() == name)
            .ok_or_else(|| AuthError::UnknownMethod(name.to_owned()))
    }
}

/// The order methods are attempted in; kinds absent from the order are never attempted.
/// Configurable per session/profile (stores it as method names, see [`AuthOrder::parse`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthOrder(Vec<AuthMethodKind>);

impl AuthOrder {
    pub const DEFAULT: [AuthMethodKind; 5] = AuthMethodKind::ALL;

    /// Builds an order from `kinds`, keeping the first occurrence of duplicates.
    pub fn new(kinds: impl IntoIterator<Item = AuthMethodKind>) -> Self {
        let mut order = Vec::new();
        for kind in kinds {
            if !order.contains(&kind) {
                order.push(kind);
            }
        }
        Self(order)
    }

    /// Parses RFC 4252 method names, e.g. `["publickey", "password"]`.
    pub fn parse<S: AsRef<str>>(names: &[S]) -> Result<Self, AuthError> {
        names
            .iter()
            .map(|name| name.as_ref().parse())
            .collect::<Result<Vec<_>, _>>()
            .map(Self::new)
    }

    pub fn kinds(&self) -> &[AuthMethodKind] {
        &self.0
    }
}

impl Default for AuthOrder {
    fn default() -> Self {
        Self::new(Self::DEFAULT)
    }
}

/// Result of one [`AuthMethod::attempt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// Fully authenticated.
    Success,
    /// The server rejected the attempt (or accepted it as one factor of several when
    /// `partial_success` is set); `remaining` is the server's list of methods that can
    /// continue.
    Failure {
        remaining: Vec<AuthMethodKind>,
        partial_success: bool,
    },
    /// The method could not even be tried (no keys, no agent, no stored password, no
    /// interactive user, no Kerberos ticket, ...). The negotiator moves on.
    NotApplicable { reason: String },
}

impl AttemptOutcome {
    fn from_auth_result(result: AuthResult) -> Self {
        match result {
            AuthResult::Success => AttemptOutcome::Success,
            AuthResult::Failure {
                remaining_methods,
                partial_success,
            } => AttemptOutcome::Failure {
                remaining: remaining_methods
                    .iter()
                    .copied()
                    .filter_map(AuthMethodKind::from_russh)
                    .collect(),
                partial_success,
            },
        }
    }
}

/// What happened to one planned method, in the order the negotiator visited them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttemptResult {
    Succeeded,
    Rejected {
        partial_success: bool,
    },
    NotApplicable {
        reason: String,
    },
    /// Skipped because the server's last list of continuable methods did not include it.
    NotOffered,
}

/// One entry of the negotiation report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthAttempt {
    pub method: AuthMethodKind,
    pub label: String,
    pub result: AttemptResult,
}

/// Successful authentication: which method won (for the status bar) and the full report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthSuccess {
    pub method: AuthMethodKind,
    pub label: String,
    pub attempts: Vec<AuthAttempt>,
}

/// Authentication failure. Never carries secret material.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("authentication was cancelled by the user")]
    Cancelled,
    #[error("no authentication method succeeded ({})", summarize(.attempts))]
    Exhausted { attempts: Vec<AuthAttempt> },
    #[error("unknown authentication method `{0}`")]
    UnknownMethod(String),
    #[error(
        "the server sent more than {MAX_KEYBOARD_INTERACTIVE_ROUNDS} keyboard-interactive rounds"
    )]
    TooManyRounds,
    #[error(
        "the server asked {0} keyboard-interactive questions in one round, more than \
         {MAX_KEYBOARD_INTERACTIVE_PROMPTS}"
    )]
    TooManyPrompts(usize),
    #[error("the prompt returned {got} answers for {expected} fields")]
    AnswerCount { expected: usize, got: usize },
    #[error("the connection closed during authentication")]
    Disconnected,
    #[error("ssh error during authentication: {0}")]
    Ssh(#[from] russh::Error),
    #[error(transparent)]
    Signer(#[from] SignerError),
    #[error(transparent)]
    Credential(#[from] CredentialError),
    #[error(transparent)]
    Key(#[from] KeyError),
    /// Failure reported by a GSSAPI backend.
    #[error("gssapi: {0}")]
    Gssapi(String),
}

impl AuthError {
    /// Whether the negotiator moves on to the next method after this error from one method
    /// (a missing ticket, a refusing signer or vault) instead of ending authentication.
    fn continues(&self) -> bool {
        match self {
            AuthError::Gssapi(_) | AuthError::Credential(_) | AuthError::Key(_) => true,
            AuthError::Signer(err) => !matches!(err, SignerError::Disconnected),
            AuthError::Cancelled
            | AuthError::Exhausted { .. }
            | AuthError::UnknownMethod(_)
            | AuthError::TooManyRounds
            | AuthError::TooManyPrompts(_)
            | AuthError::AnswerCount { .. }
            | AuthError::Disconnected
            | AuthError::Ssh(_) => false,
        }
    }
}

impl From<russh::SendError> for AuthError {
    fn from(_: russh::SendError) -> Self {
        AuthError::Disconnected
    }
}

fn summarize(attempts: &[AuthAttempt]) -> String {
    if attempts.is_empty() {
        return "no methods configured".into();
    }
    attempts
        .iter()
        .map(|attempt| {
            let result = match &attempt.result {
                AttemptResult::Succeeded => "succeeded".to_owned(),
                AttemptResult::Rejected {
                    partial_success: true,
                } => "partial".to_owned(),
                AttemptResult::Rejected { .. } => "rejected".to_owned(),
                AttemptResult::NotApplicable { reason } => format!("n/a: {reason}"),
                AttemptResult::NotOffered => "not offered".to_owned(),
            };
            format!("{} {result}", attempt.label)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// One authentication method. Implementations drive the server through the
/// [`AuthSession`] helpers; they are registered with [`AuthRegistry::register`].
pub trait AuthMethod: Send + Sync {
    /// The wire method this attempt uses; decides its slot in the [`AuthOrder`] and whether
    /// the server offers it.
    fn kind(&self) -> AuthMethodKind;

    /// Display label for the status bar and reports (defaults to the wire name).
    fn label(&self) -> String {
        self.kind().wire_name().to_owned()
    }

    /// Runs one attempt.
    fn attempt<'a>(
        &'a self,
        session: &'a mut AuthSession<'_>,
    ) -> BoxFuture<'a, Result<AttemptOutcome, AuthError>>;

    /// Called once negotiation has finished, successfully or not, so the method can release
    /// resources (decrypted keys, agent connections, token sessions). Default: nothing.
    fn finished(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// Per-connection authentication context: the russh handle plus who/where/how-to-prompt.
pub struct AuthSession<'s> {
    handle: &'s mut Handle<ClientHandler>,
    username: String,
    host: String,
    port: u16,
    prompter: Arc<dyn AuthPrompter>,
    pause: AuthPause,
    events: broadcast::Sender<SshEvent>,
    offered: Option<Vec<AuthMethodKind>>,
    rsa_hash: Option<Option<HashAlg>>,
}

impl<'s> AuthSession<'s> {
    /// Every prompt through `prompter` holds `pause` while it waits.
    pub(crate) fn new(
        handle: &'s mut Handle<ClientHandler>,
        username: String,
        host: String,
        port: u16,
        prompter: Arc<dyn AuthPrompter>,
        pause: AuthPause,
        events: broadcast::Sender<SshEvent>,
    ) -> Self {
        Self {
            handle,
            username,
            host,
            port,
            prompter: Arc::new(PausingPrompter::new(prompter, pause.clone())),
            pause,
            events,
            offered: None,
            rsa_hash: None,
        }
    }

    /// The waits on the user of this authentication; a method that waits on the user other
    /// than through [`prompter`](Self::prompter) holds it meanwhile.
    pub fn pause(&self) -> &AuthPause {
        &self.pause
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn prompter(&self) -> &dyn AuthPrompter {
        &*self.prompter
    }

    /// Methods the server listed in its last failure response (`None` before any response).
    pub fn offered_methods(&self) -> Option<&[AuthMethodKind]> {
        self.offered.as_deref()
    }

    /// Context for [`SshSigner`] calls made by this session.
    pub fn signer_context(&self) -> SignerContext<'_> {
        SignerContext {
            host: &self.host,
            port: self.port,
            username: &self.username,
            prompter: &*self.prompter,
        }
    }

    /// Attempts the `none` method.
    pub async fn try_none(&mut self) -> Result<AttemptOutcome, AuthError> {
        let result = self.handle.authenticate_none(self.username.clone()).await?;
        Ok(AttemptOutcome::from_auth_result(result))
    }

    /// Attempts `password` with `password`. russh zeroizes its copy after sending.
    pub async fn try_password(
        &mut self,
        password: &Secret<String>,
    ) -> Result<AttemptOutcome, AuthError> {
        let result = self
            .handle
            .authenticate_password(self.username.clone(), password.expose_secret().clone())
            .await?;
        Ok(AttemptOutcome::from_auth_result(result))
    }

    async fn rsa_hash(&mut self) -> Option<HashAlg> {
        if let Some(hash) = self.rsa_hash {
            return hash;
        }
        // Without server-sig-algs, OpenSSH also defaults to rsa-sha2-256 (never silently to
        // SHA-1 `ssh-rsa`).
        let hash = match self.handle.best_supported_rsa_hash().await {
            Ok(Some(hash)) => hash,
            _ => Some(HashAlg::Sha256),
        };
        self.rsa_hash = Some(hash);
        hash
    }

    /// Attempts `publickey` for one `identity` of `signer` (certificate identities use
    /// OpenSSH certificate auth).
    pub async fn try_publickey(
        &mut self,
        signer: &dyn SshSigner,
        identity: &SignerIdentity,
    ) -> Result<AttemptOutcome, AuthError> {
        let is_rsa = matches!(identity.public_key.algorithm(), Algorithm::Rsa { .. });
        let hash_alg = if is_rsa { self.rsa_hash().await } else { None };
        let context = SignerContext {
            host: &self.host,
            port: self.port,
            username: &self.username,
            prompter: &*self.prompter,
        };
        let mut adapter = RusshSignerAdapter::new(signer, &context, identity, &self.pause);
        let result = match &identity.certificate {
            Some(certificate) => {
                self.handle
                    .authenticate_certificate_with(
                        self.username.clone(),
                        certificate.clone(),
                        hash_alg,
                        &mut adapter,
                    )
                    .await?
            }
            None => {
                self.handle
                    .authenticate_publickey_with(
                        self.username.clone(),
                        identity.public_key.clone(),
                        hash_alg,
                        &mut adapter,
                    )
                    .await?
            }
        };
        // The signer failed and the exchange was completed with a placeholder (see
        // `RusshSignerAdapter`): the server's verdict on it is meaningless.
        if let Some(err) = adapter.failure.take() {
            return Err(AuthError::Signer(err));
        }
        Ok(AttemptOutcome::from_auth_result(result))
    }

    /// Attempts `keyboard-interactive`, forwarding every info request verbatim to the
    /// session's [`AuthPrompter`].
    pub async fn try_keyboard_interactive(
        &mut self,
        submethods: &str,
    ) -> Result<AttemptOutcome, AuthError> {
        self.keyboard_interactive(submethods, None).await
    }

    /// Attempts `keyboard-interactive`, answering the first round that asks for exactly one
    /// hidden answer whose prompt names a password or passphrase with `password`; every other
    /// info request (one-time codes included) goes to the session's [`AuthPrompter`].
    pub async fn try_keyboard_interactive_with_password(
        &mut self,
        submethods: &str,
        password: Secret<String>,
    ) -> Result<AttemptOutcome, AuthError> {
        self.keyboard_interactive(submethods, Some(password)).await
    }

    async fn keyboard_interactive(
        &mut self,
        submethods: &str,
        mut password: Option<Secret<String>>,
    ) -> Result<AttemptOutcome, AuthError> {
        let mut response = self
            .handle
            .authenticate_keyboard_interactive_start(
                self.username.clone(),
                Some(submethods.to_owned()),
            )
            .await?;
        let mut round = 0;
        loop {
            let (name, instructions, prompts) = match response {
                KeyboardInteractiveAuthResponse::Success => return Ok(AttemptOutcome::Success),
                KeyboardInteractiveAuthResponse::Failure {
                    remaining_methods,
                    partial_success,
                } => {
                    return Ok(AttemptOutcome::from_auth_result(AuthResult::Failure {
                        remaining_methods,
                        partial_success,
                    }));
                }
                KeyboardInteractiveAuthResponse::InfoRequest {
                    name,
                    instructions,
                    prompts,
                } => (name, instructions, prompts),
            };
            round += 1;
            if round > MAX_KEYBOARD_INTERACTIVE_ROUNDS {
                return Err(AuthError::TooManyRounds);
            }
            if prompts.len() > MAX_KEYBOARD_INTERACTIVE_PROMPTS {
                return Err(AuthError::TooManyPrompts(prompts.len()));
            }
            let fields: Vec<PromptField> = prompts
                .into_iter()
                .map(|prompt| PromptField {
                    text: prompt.prompt,
                    echo: prompt.echo,
                })
                .collect();
            let expected = fields.len();
            let request = PromptRequest {
                kind: PromptKind::KeyboardInteractive,
                host: self.host.clone(),
                username: self.username.clone(),
                name,
                instructions,
                fields,
                attempt: round,
            };
            let asks_password = matches!(
                request.fields.as_slice(),
                [field] if !field.echo && is_password_prompt(&field.text)
            );
            let answers =
                if expected == 0 && request.name.is_empty() && request.instructions.is_empty() {
                    // Empty round (servers use it to finish the exchange): nothing to show.
                    Vec::new()
                } else if let Some(password) = password.take_if(|_| asks_password) {
                    vec![password]
                } else {
                    match self.prompter.prompt(&request).await {
                        PromptResponse::Answers(answers) if answers.len() == expected => answers,
                        PromptResponse::Answers(answers) => {
                            return Err(AuthError::AnswerCount {
                                expected,
                                got: answers.len(),
                            });
                        }
                        PromptResponse::Cancelled => return Err(AuthError::Cancelled),
                        PromptResponse::Unavailable if expected == 0 => Vec::new(),
                        PromptResponse::Unavailable => {
                            return Ok(AttemptOutcome::NotApplicable {
                                reason: "no interactive prompt available".into(),
                            });
                        }
                    }
                };
            // russh's API takes owned strings; these copies live only until the response
            // packet is written.
            let responses = answers
                .iter()
                .map(|answer| answer.expose_secret().clone())
                .collect();
            drop(answers);
            response = self
                .handle
                .authenticate_keyboard_interactive_respond(responses)
                .await?;
        }
    }

    /// Attempts `gssapi-with-mic` with `mechanisms` (DER OIDs), stepping `context`.
    pub async fn try_gssapi_with_mic(
        &mut self,
        mechanisms: Vec<Vec<u8>>,
        context: &mut dyn GssapiContext,
    ) -> Result<AttemptOutcome, AuthError> {
        let mut adapter = GssapiAdapter(context);
        let result = self
            .handle
            .authenticate_gssapi_with_mic(self.username.clone(), mechanisms, &mut adapter)
            .await?;
        Ok(AttemptOutcome::from_auth_result(result))
    }
}

/// The `none` method: normally rejected, but its failure response lists the methods the
/// server accepts, which lets the negotiator skip everything else.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoneMethod;

impl AuthMethod for NoneMethod {
    fn kind(&self) -> AuthMethodKind {
        AuthMethodKind::None
    }

    fn attempt<'a>(
        &'a self,
        session: &'a mut AuthSession<'_>,
    ) -> BoxFuture<'a, Result<AttemptOutcome, AuthError>> {
        Box::pin(session.try_none())
    }
}

/// `publickey` over every registered [`SshSigner`]: collects identities from each signer
/// (a failing or empty signer is logged and skipped), orders them plain-keys-first then
/// certificates, and tries each until one succeeds, one partially succeeds, or the server
/// stops offering `publickey`.
pub struct PublicKeyMethod {
    signers: Vec<Arc<dyn SshSigner>>,
}

impl PublicKeyMethod {
    pub fn new(signers: Vec<Arc<dyn SshSigner>>) -> Self {
        Self { signers }
    }

    async fn run(&self, session: &mut AuthSession<'_>) -> Result<AttemptOutcome, AuthError> {
        let mut per_signer = Vec::with_capacity(self.signers.len());
        // Why the chosen key is missing; a lookup failure names the key and wins.
        let mut chosen_missing = None;
        {
            let context = session.signer_context();
            for (index, signer) in self.signers.iter().enumerate() {
                // Listing may unlock a key or log in to a token (passphrase, PIN).
                let held = session.pause().hold();
                let listed = signer.identities(&context).await;
                drop(held);
                match listed {
                    Ok(identities) => per_signer.push((index, identities)),
                    Err(SignerError::ChosenKeyNotFound) => {
                        chosen_missing
                            .get_or_insert_with(|| SignerError::ChosenKeyNotFound.to_string());
                        tracing::info!(signer = signer.name(), "the chosen key was not found");
                    }
                    Err(SignerError::ChosenKeyLookup(reason)) => {
                        tracing::info!(signer = signer.name(), error = %reason, "the chosen key could not be looked up");
                        chosen_missing = Some(reason);
                    }
                    Err(err) => tracing::info!(
                        signer = signer.name(),
                        error = %err,
                        "ssh signer unavailable; skipping"
                    ),
                }
            }
        }
        let identities = order_identities(per_signer);
        if identities.is_empty() {
            let reason = chosen_missing.unwrap_or_else(|| "no keys available".into());
            return Ok(AttemptOutcome::NotApplicable { reason });
        }
        let mut last = None;
        for (index, identity) in identities {
            let signer = &*self.signers[index];
            let outcome = match session.try_publickey(signer, &identity).await {
                Ok(outcome) => outcome,
                // A signer failing for one key (token removed, agent refused) should not end
                // the whole method; connection loss still does.
                Err(AuthError::Signer(SignerError::Disconnected)) => {
                    return Err(AuthError::Disconnected);
                }
                Err(AuthError::Signer(err)) => {
                    tracing::info!(signer = signer.name(), error = %err, "ssh key signing failed; trying next key");
                    continue;
                }
                Err(err) => return Err(err),
            };
            match &outcome {
                AttemptOutcome::Success => return Ok(outcome),
                AttemptOutcome::Failure {
                    partial_success: true,
                    ..
                } => return Ok(outcome),
                AttemptOutcome::Failure { remaining, .. }
                    if !remaining.contains(&AuthMethodKind::PublicKey) =>
                {
                    return Ok(outcome);
                }
                _ => last = Some(outcome),
            }
        }
        Ok(last.unwrap_or(AttemptOutcome::NotApplicable {
            reason: "every key failed to sign".into(),
        }))
    }
}

impl AuthMethod for PublicKeyMethod {
    fn kind(&self) -> AuthMethodKind {
        AuthMethodKind::PublicKey
    }

    fn attempt<'a>(
        &'a self,
        session: &'a mut AuthSession<'_>,
    ) -> BoxFuture<'a, Result<AttemptOutcome, AuthError>> {
        Box::pin(self.run(session))
    }

    fn finished(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            for signer in &self.signers {
                signer.auth_finished().await;
            }
        })
    }
}

/// `keyboard-interactive` (MFA/OTP); prompts go to the session's [`AuthPrompter`].
#[derive(Clone, Debug, Default)]
pub struct KeyboardInteractiveMethod {
    /// Submethod hint sent to the server (usually empty).
    pub submethods: String,
}

impl AuthMethod for KeyboardInteractiveMethod {
    fn kind(&self) -> AuthMethodKind {
        AuthMethodKind::KeyboardInteractive
    }

    fn attempt<'a>(
        &'a self,
        session: &'a mut AuthSession<'_>,
    ) -> BoxFuture<'a, Result<AttemptOutcome, AuthError>> {
        Box::pin(session.try_keyboard_interactive(&self.submethods))
    }
}

/// Where [`PasswordMethod`] gets the password.
#[derive(Clone)]
pub enum PasswordSource {
    /// A vault [`EntryKind::Password`] entry, resolved only when the method runs.
    Credential {
        provider: Arc<dyn CredentialProvider>,
        credential: CredentialRef,
    },
    /// Ask the user through the session's [`AuthPrompter`].
    Prompt,
}

/// The password of a stored credential, or the outcome of a method that cannot use it.
async fn stored_password(
    provider: &dyn CredentialProvider,
    credential: CredentialRef,
) -> Result<Secret<String>, AttemptOutcome> {
    match provider.resolve(credential).await {
        Ok(EntryKind::Password(password)) => Ok(password),
        Ok(_) => Err(AttemptOutcome::NotApplicable {
            reason: "the referenced credential is not a password".into(),
        }),
        Err(err) => Err(AttemptOutcome::NotApplicable {
            reason: err.to_string(),
        }),
    }
}

/// `keyboard-interactive` that answers the server's password question with a stored vault
/// password, read only when the method runs (see
/// [`AuthSession::try_keyboard_interactive_with_password`]).
#[derive(Clone)]
pub struct StoredPasswordKeyboardInteractive {
    provider: Arc<dyn CredentialProvider>,
    credential: CredentialRef,
}

impl StoredPasswordKeyboardInteractive {
    pub fn new(provider: Arc<dyn CredentialProvider>, credential: CredentialRef) -> Self {
        Self {
            provider,
            credential,
        }
    }

    async fn run(&self, session: &mut AuthSession<'_>) -> Result<AttemptOutcome, AuthError> {
        match stored_password(&*self.provider, self.credential).await {
            Ok(password) => {
                session
                    .try_keyboard_interactive_with_password("", password)
                    .await
            }
            Err(outcome) => Ok(outcome),
        }
    }
}

impl AuthMethod for StoredPasswordKeyboardInteractive {
    fn kind(&self) -> AuthMethodKind {
        AuthMethodKind::KeyboardInteractive
    }

    fn attempt<'a>(
        &'a self,
        session: &'a mut AuthSession<'_>,
    ) -> BoxFuture<'a, Result<AttemptOutcome, AuthError>> {
        Box::pin(self.run(session))
    }
}

/// `password` authentication.
#[derive(Clone)]
pub struct PasswordMethod {
    source: PasswordSource,
}

impl PasswordMethod {
    pub fn new(source: PasswordSource) -> Self {
        Self { source }
    }

    async fn run(&self, session: &mut AuthSession<'_>) -> Result<AttemptOutcome, AuthError> {
        let password = match &self.source {
            PasswordSource::Credential {
                provider,
                credential,
            } => match stored_password(&**provider, *credential).await {
                Ok(password) => password,
                Err(outcome) => return Ok(outcome),
            },
            PasswordSource::Prompt => {
                let request = PromptRequest {
                    kind: PromptKind::Password,
                    host: session.host().to_owned(),
                    username: session.username().to_owned(),
                    name: "Password".into(),
                    instructions: format!("Password for {}@{}", session.username(), session.host()),
                    fields: vec![PromptField {
                        text: "Password: ".into(),
                        echo: false,
                    }],
                    attempt: 1,
                };
                match session.prompter().prompt(&request).await {
                    PromptResponse::Answers(mut answers) if answers.len() == 1 => answers.remove(0),
                    PromptResponse::Answers(answers) => {
                        return Err(AuthError::AnswerCount {
                            expected: 1,
                            got: answers.len(),
                        });
                    }
                    PromptResponse::Cancelled => return Err(AuthError::Cancelled),
                    PromptResponse::Unavailable => {
                        return Ok(AttemptOutcome::NotApplicable {
                            reason: "no interactive prompt available".into(),
                        });
                    }
                }
            }
        };
        session.try_password(&password).await
    }
}

impl AuthMethod for PasswordMethod {
    fn kind(&self) -> AuthMethodKind {
        AuthMethodKind::Password
    }

    fn attempt<'a>(
        &'a self,
        session: &'a mut AuthSession<'_>,
    ) -> BoxFuture<'a, Result<AttemptOutcome, AuthError>> {
        Box::pin(self.run(session))
    }
}

/// Target of a GSSAPI security context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GssapiTarget {
    /// Server host name as dialled (the backend derives the `host/<fqdn>` SPN).
    pub host: String,
    pub username: String,
}

/// A `gssapi-with-mic` backend (Windows SSPI / Linux GSSAPI in Kerberos support).
pub trait GssapiBackend: Send + Sync {
    /// Label for reports and the status bar.
    fn label(&self) -> String {
        "gssapi-with-mic".into()
    }

    /// DER-encoded mechanism OIDs to offer (Kerberos 5: `1.2.840.113554.1.2.2`).
    fn mechanisms(&self) -> Vec<Vec<u8>>;

    /// Starts a fresh security context, or `Ok(None)` when no credentials are available
    /// (no ticket), which makes the method not applicable.
    fn start<'a>(
        &'a self,
        target: &'a GssapiTarget,
    ) -> BoxFuture<'a, Result<Option<Box<dyn GssapiContext>>, AuthError>>;
}

/// One in-progress GSSAPI security context (mirrors russh's `GssapiAuthenticator`, but
/// object-safe).
pub trait GssapiContext: Send {
    /// See `russh::GssapiAuthenticator::gssapi_step`: verify `selected_mechanism` on the
    /// first step, consume `input_token`, and once established return the MIC over
    /// `mic_data`.
    fn step(
        &mut self,
        selected_mechanism: Option<Vec<u8>>,
        input_token: Option<Vec<u8>>,
        mic_data: Vec<u8>,
    ) -> BoxFuture<'_, Result<GssapiStep, AuthError>>;

    /// A GSS-API error reported by the server (informational). Default: logged only.
    fn error(&mut self, error: GssapiError) {
        tracing::info!(?error, "server reported a gssapi error");
    }
}

struct GssapiAdapter<'a>(&'a mut dyn GssapiContext);

impl russh::GssapiAuthenticator for GssapiAdapter<'_> {
    type Error = AuthError;

    fn gssapi_step(
        &mut self,
        selected_mechanism: Option<Vec<u8>>,
        input_token: Option<Vec<u8>>,
        mic_data: Vec<u8>,
    ) -> impl Future<Output = Result<GssapiStep, Self::Error>> + Send {
        self.0.step(selected_mechanism, input_token, mic_data)
    }

    fn gssapi_error(&mut self, error: GssapiError) -> impl Future<Output = ()> + Send {
        self.0.error(error);
        async {}
    }
}

/// `gssapi-with-mic` over a registered [`GssapiBackend`].
pub struct GssapiMethod {
    backend: Arc<dyn GssapiBackend>,
}

impl GssapiMethod {
    pub fn new(backend: Arc<dyn GssapiBackend>) -> Self {
        Self { backend }
    }

    async fn run(&self, session: &mut AuthSession<'_>) -> Result<AttemptOutcome, AuthError> {
        let target = GssapiTarget {
            host: session.host().to_owned(),
            username: session.username().to_owned(),
        };
        let Some(mut context) = self.backend.start(&target).await? else {
            return Ok(AttemptOutcome::NotApplicable {
                reason: "no GSSAPI credentials available".into(),
            });
        };
        session
            .try_gssapi_with_mic(self.backend.mechanisms(), &mut *context)
            .await
    }
}

impl AuthMethod for GssapiMethod {
    fn kind(&self) -> AuthMethodKind {
        AuthMethodKind::GssapiWithMic
    }

    fn label(&self) -> String {
        self.backend.label()
    }

    fn attempt<'a>(
        &'a self,
        session: &'a mut AuthSession<'_>,
    ) -> BoxFuture<'a, Result<AttemptOutcome, AuthError>> {
        Box::pin(self.run(session))
    }
}

/// Picks the attempt order when an authentication starts, from what is only known then (such
/// as the kind of a stored credential, read from the vault on demand).
pub trait OrderDecider: Send + Sync {
    /// The order for this authentication; `None` keeps the registry's own.
    fn decide(&self) -> BoxFuture<'_, Option<AuthOrder>>;
}

/// Per-session authentication configuration: methods, signers, GSSAPI backends, order.
#[derive(Clone, Default)]
pub struct AuthRegistry {
    order: AuthOrder,
    decider: Option<Arc<dyn OrderDecider>>,
    methods: Vec<Arc<dyn AuthMethod>>,
    signers: Vec<Arc<dyn SshSigner>>,
    pause: AuthPause,
}

impl AuthRegistry {
    /// An empty registry using `order`.
    pub fn new(order: AuthOrder) -> Self {
        Self {
            order,
            decider: None,
            methods: Vec::new(),
            signers: Vec::new(),
            pause: AuthPause::new(),
        }
    }

    /// The waits on the user of authentications run with this registry (clones share it).
    /// Prompts and signer calls hold it on their own; a component that waits on the user
    /// another way (a credential provider asking for a vault unlock) holds it meanwhile, so
    /// the authentication timeout leaves that wait out.
    pub fn pause(&self) -> &AuthPause {
        &self.pause
    }

    /// `none` and `keyboard-interactive` registered; add signers, a password source and
    /// GSSAPI backends as the session configures them.
    pub fn standard(order: AuthOrder) -> Self {
        let mut registry = Self::new(order);
        registry
            .register(Arc::new(NoneMethod))
            .register(Arc::new(KeyboardInteractiveMethod::default()));
        registry
    }

    pub fn order(&self) -> &AuthOrder {
        &self.order
    }

    pub fn set_order(&mut self, order: AuthOrder) -> &mut Self {
        self.order = order;
        self
    }

    /// Lets `decider` replace the order once at the start of every authentication.
    pub fn set_decider(&mut self, decider: Arc<dyn OrderDecider>) -> &mut Self {
        self.decider = Some(decider);
        self
    }

    /// Adds a method; methods of the same kind run in registration order.
    pub fn register(&mut self, method: Arc<dyn AuthMethod>) -> &mut Self {
        self.methods.push(method);
        self
    }

    /// Adds a publickey signing backend; signers are consulted in registration order
    /// (register the agent first for "agent keys first").
    pub fn register_signer(&mut self, signer: Arc<dyn SshSigner>) -> &mut Self {
        self.signers.push(signer);
        self
    }

    /// Adds a `gssapi-with-mic` backend.
    pub fn register_gssapi(&mut self, backend: Arc<dyn GssapiBackend>) -> &mut Self {
        self.register(Arc::new(GssapiMethod::new(backend)))
    }

    /// Adds `password` authentication from `source`.
    pub fn register_password(&mut self, source: PasswordSource) -> &mut Self {
        self.register(Arc::new(PasswordMethod::new(source)))
    }

    /// Adds `keyboard-interactive` answered with the stored password of `credential`; it runs
    /// before every other `keyboard-interactive` method.
    pub fn register_keyboard_interactive_password(
        &mut self,
        provider: Arc<dyn CredentialProvider>,
        credential: CredentialRef,
    ) -> &mut Self {
        let method = StoredPasswordKeyboardInteractive::new(provider, credential);
        self.methods.insert(0, Arc::new(method));
        self
    }

    pub fn signers(&self) -> &[Arc<dyn SshSigner>] {
        &self.signers
    }

    /// The methods the negotiator will visit, in order: for each kind in the
    /// [`AuthOrder`], the signer-driven [`PublicKeyMethod`] (for `publickey`, when any signer
    /// is registered) followed by registered methods of that kind.
    pub fn plan(&self) -> Vec<Arc<dyn AuthMethod>> {
        self.plan_in(&self.order)
    }

    /// The [`plan`](Self::plan) of one authentication: in the order the decider picks now,
    /// or the registry's own without a decider or when it keeps it.
    pub async fn decided_plan(&self) -> Vec<Arc<dyn AuthMethod>> {
        let decided = match &self.decider {
            Some(decider) => decider.decide().await,
            None => None,
        };
        self.plan_in(decided.as_ref().unwrap_or(&self.order))
    }

    fn plan_in(&self, order: &AuthOrder) -> Vec<Arc<dyn AuthMethod>> {
        let mut plan: Vec<Arc<dyn AuthMethod>> = Vec::new();
        for kind in order.kinds() {
            if *kind == AuthMethodKind::PublicKey && !self.signers.is_empty() {
                plan.push(Arc::new(PublicKeyMethod::new(self.signers.clone())));
            }
            plan.extend(
                self.methods
                    .iter()
                    .filter(|method| method.kind() == *kind)
                    .cloned(),
            );
        }
        plan
    }
}

/// Runs an [`AuthRegistry`]'s plan against a connection.
pub struct AuthNegotiator;

impl AuthNegotiator {
    /// Tries each planned method in order, skipping methods the server's last response did
    /// not offer, and stops at the first full success. User cancellation and connection loss
    /// abort immediately; everything else falls through to the next method.
    ///
    /// The attempts are bounded by `budget`, which does not elapse while the session's
    /// [`AuthPause`] is held (a prompt or signer waiting on the user); `None` when it runs
    /// out. Every planned method is told it [`finished`](AuthMethod::finished) either way.
    pub async fn run(
        registry: &AuthRegistry,
        session: &mut AuthSession<'_>,
        budget: Duration,
    ) -> Option<Result<AuthSuccess, AuthError>> {
        let plan = registry.decided_plan().await;
        let paused = session.pause.subscribe();
        let result = pausable_timeout(budget, paused, Self::dispatch(&plan, session)).await;
        for method in &plan {
            method.finished().await;
        }
        result
    }

    async fn dispatch(
        plan: &[Arc<dyn AuthMethod>],
        session: &mut AuthSession<'_>,
    ) -> Result<AuthSuccess, AuthError> {
        let mut attempts = Vec::with_capacity(plan.len());
        for method in plan {
            let kind = method.kind();
            let label = method.label();
            let offered = session
                .offered
                .as_ref()
                .is_none_or(|offered| offered.contains(&kind));
            if kind != AuthMethodKind::None && !offered {
                attempts.push(AuthAttempt {
                    method: kind,
                    label,
                    result: AttemptResult::NotOffered,
                });
                continue;
            }
            let _ = session.events.send(SshEvent::AuthAttempt {
                method: kind,
                label: label.clone(),
            });
            let outcome = match method.attempt(session).await {
                Ok(outcome) => outcome,
                Err(err) if err.continues() => {
                    tracing::info!(method = %kind, error = %err, "ssh authentication method failed; trying the next one");
                    AttemptOutcome::NotApplicable {
                        reason: err.to_string(),
                    }
                }
                Err(err) => return Err(err),
            };
            let result = match outcome {
                AttemptOutcome::Success => {
                    attempts.push(AuthAttempt {
                        method: kind,
                        label: label.clone(),
                        result: AttemptResult::Succeeded,
                    });
                    let _ = session.events.send(SshEvent::AuthSucceeded {
                        method: kind,
                        label: label.clone(),
                    });
                    tracing::info!(method = %kind, "ssh authentication succeeded");
                    return Ok(AuthSuccess {
                        method: kind,
                        label,
                        attempts,
                    });
                }
                AttemptOutcome::Failure {
                    remaining,
                    partial_success,
                } => {
                    session.offered = Some(remaining);
                    AttemptResult::Rejected { partial_success }
                }
                AttemptOutcome::NotApplicable { reason } => AttemptResult::NotApplicable { reason },
            };
            tracing::debug!(method = %kind, ?result, "ssh authentication attempt finished");
            attempts.push(AuthAttempt {
                method: kind,
                label,
                result,
            });
        }
        Err(AuthError::Exhausted { attempts })
    }
}

#[cfg(test)]
mod tests {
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
}
