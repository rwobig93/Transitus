//! Interactive prompts of the connect flow, as modal dialogs: authentication input (password,
//! keyboard-interactive, key passphrase, PIN, security key touch; the SSH client, FIDO and smart card auth), first-seen
//! host keys (TOFU) and changed host keys with the out-of-band override, the username
//! the session model does not store yet, and the FTPS server certificates FTP file sessions
//! ask about ([`certificate`]).
//!
//! # Two halves
//!
//! - [`PromptHub`] runs on the connection tasks. It implements `AuthPrompter` and
//!   `HostKeyPrompter`: each prompt becomes a [`HubEvent`] for the UI thread plus a one-shot
//!   reply the task awaits. If the task stops waiting (the connection was closed, the security
//!   key was touched), a [`HubEvent::Withdrawn`] removes the dialog.
//! - [`PromptQueue`] is the UI state: pending prompts in arrival order, the first one shown
//!   through `dialogs::modal`. Plain state and messages, no iced beyond `view`.
//!
//! # Security
//!
//! Server-supplied prompt text is shown verbatim as plain text (control characters removed),
//! never through the terminal emulator, and nothing is answered on the user's behalf. Typed
//! secrets go into `Secret` when submitted and the draft is zeroized when the prompt ends;
//! copies iced makes while typing are outside our control. Nothing here logs answers.
//! Host key decisions are the verifier's: a changed key is only a notice here, and the
//! override needs the new fingerprint typed in after checking it out of band.
//!
//! # Keyboard
//!
//! Every prompt can be answered without a mouse (the contract is in `dialogs`). A new dialog
//! starts with focus on its first input or, when it has none, on its safest button. Escape is
//! the dialog's cancel; Enter presses the focused button, and neither is ever an accepting
//! answer. On an unknown host key focus starts on Reject, Escape rejects from any focus, and
//! Enter with nothing focused does nothing, so accepting means Tab to "Accept once" or "Accept
//! and store" and pressing it. On a changed host key focus starts on Close, Escape dismisses,
//! Tab reaches Override and the fingerprint field (Shift+Tab from Close) has no Enter-to-submit,
//! so replacing a stored key takes a deliberate press of the Override button (absent altogether
//! under the policy). The trusted X11 question works like the host key one: focus starts
//! on "Do not forward", Escape denies, and allowing takes Tab to "Forward (trusted)" and a press.
//! It is asked per connection, remembers nothing, and no answer (closed dialog, timeout) denies.
//! An FTPS certificate question works like the RDP one: focus starts on Reject (Close for a
//! changed certificate), Escape rejects, and trusting takes Tab to a trust button and a press.

mod certificate;
mod origin;
mod sign_in;

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use iced::widget::{column, container, row, space, text};
use iced::{Element, Font, Length};
use tokio::sync::{mpsc, oneshot};
use transitus_core::logging::Secret;
use transitus_ftp::TrustDecision;
use transitus_ssh::BoxFuture;
use transitus_ssh::hostkey::{
    ChangedHostKey, HostKeyPromptRequest, HostKeyPromptResponse, HostKeyPrompter,
};
use transitus_ssh::prompt::{
    AuthPrompter, PromptKind, PromptRequest, PromptResponse, TrustedX11Request,
};
use transitus_ssh::x11::TRUSTED_PROMPT_TIMEOUT;
use zeroize::Zeroizing;

pub use self::certificate::CertificateRequest;
use self::origin::PromptOrigin;
pub use self::origin::{TabPrompter, TabVerifier};
pub use self::sign_in::NotedVerifier;
use self::sign_in::SignInNote;
use super::spec::ConnectSpec;
use super::status_bar::clean_remote_text;
use crate::dialogs::ModalKeys;
use crate::remote_prompt::Reply;
use crate::strings;
use crate::style;
use crate::widgets::key_check::key_check;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};
use crate::workspace::TabId;

/// Longest server-supplied prompt line shown, in characters.
const MAX_PROMPT_TEXT: usize = 2000;
/// Most lines of one server-supplied prompt text shown (the instructions of a
/// keyboard-interactive round can be long).
const MAX_PROMPT_LINES: usize = 50;
/// The dialog's width.
const DIALOG_WIDTH: f32 = 600.0;
/// Id of the control a prompt starts with focus on: its first input, or for a prompt with none
/// its safest button (Reject on a host key, Close on a changed one, Cancel or OK elsewhere),
/// never an accepting one. `Outcome::Focus` asks the owner to focus it.
pub const PROMPT_INPUT_ID: &str = "session-prompt-input";
/// Id of the fingerprint field of the changed host key dialog; focus does not start there.
const PROMPT_FINGERPRINT_ID: &str = "session-prompt-fingerprint";

/// Identifies one prompt.
pub type PromptId = u64;

/// What the connection tasks ask the UI. `tab` is the tab whose connection asks, when it
/// asked through a [`TabPrompter`] or [`TabVerifier`]; without one the host stands in.
#[derive(Clone, Debug)]
pub enum HubEvent {
    Auth {
        id: PromptId,
        request: Box<PromptRequest>,
        tab: Option<TabId>,
        reply: Reply<PromptResponse>,
    },
    HostKey {
        id: PromptId,
        request: Box<HostKeyPromptRequest>,
        tab: Option<TabId>,
        /// The login inherited from a profile the connection signs in with once the key is
        /// trusted ([`NotedVerifier`]).
        sign_in: Option<String>,
        reply: Reply<HostKeyPromptResponse>,
    },
    /// May the connection to this host forward trusted X11 (`true` allows)?
    TrustedX11 {
        id: PromptId,
        request: Box<TrustedX11Request>,
        tab: Option<TabId>,
        reply: Reply<bool>,
    },
    /// Is this FTPS server certificate trusted?
    Certificate {
        id: PromptId,
        request: Box<CertificateRequest>,
        reply: Reply<TrustDecision>,
    },
    /// A connection was refused because the host key changed (a notice; nothing waits).
    HostKeyChanged(Box<ChangedHostKey>),
    /// Something a connection tells the user (a notice; nothing waits).
    Notice(String),
    /// The asking task stopped waiting for prompt `id`.
    Withdrawn(PromptId),
}

/// The connection side of the prompts. Cheap to clone; one per app.
#[derive(Clone)]
pub struct PromptHub {
    tx: mpsc::UnboundedSender<HubEvent>,
    next: Arc<AtomicU64>,
}

impl fmt::Debug for PromptHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PromptHub")
    }
}

/// Sends [`HubEvent::Withdrawn`] when the waiting future is dropped before an answer.
struct Withdraw<'a> {
    hub: &'a PromptHub,
    id: PromptId,
    armed: bool,
}

impl Drop for Withdraw<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.hub.tx.send(HubEvent::Withdrawn(self.id));
        }
    }
}

impl PromptHub {
    /// The hub and the receiver the UI reads its events from.
    pub fn new() -> (Self, mpsc::UnboundedReceiver<HubEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (
            Self {
                tx,
                next: Arc::new(AtomicU64::new(1)),
            },
            rx,
        )
    }

    fn id(&self) -> PromptId {
        self.next.fetch_add(1, Ordering::Relaxed)
    }

    /// Sends `event` (built around a fresh id, the asking tab when the call runs in a
    /// [`PromptOrigin`] scope, and a reply) and waits for the answer. `closed` is the answer
    /// when the UI is gone or drops the prompt unanswered.
    async fn ask<T>(
        &self,
        event: impl FnOnce(PromptId, Option<TabId>, Reply<T>) -> HubEvent,
        closed: T,
    ) -> T {
        let id = self.id();
        let (sender, receiver) = oneshot::channel();
        let tab = PromptOrigin::current();
        if self.tx.send(event(id, tab, Reply::new(sender))).is_err() {
            return closed;
        }
        let mut withdraw = Withdraw {
            hub: self,
            id,
            armed: true,
        };
        let answer = receiver.await;
        withdraw.armed = false;
        answer.unwrap_or(closed)
    }

    /// Asks whether to trust an FTPS server certificate; a dialog closed unanswered, or no UI,
    /// rejects it.
    pub async fn ask_certificate(&self, request: CertificateRequest) -> TrustDecision {
        self.ask(
            |id, _, reply| HubEvent::Certificate {
                id,
                request: Box::new(request),
                reply,
            },
            TrustDecision::Reject,
        )
        .await
    }

    /// Shows `text` in a notice dialog; the connection does not wait for it.
    pub fn notice(&self, text: String) {
        let _ = self.tx.send(HubEvent::Notice(text));
    }
}

impl AuthPrompter for PromptHub {
    fn prompt<'a>(&'a self, request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse> {
        Box::pin(self.ask(
            |id, tab, reply| HubEvent::Auth {
                id,
                request: Box::new(request.clone()),
                tab,
                reply,
            },
            PromptResponse::Cancelled,
        ))
    }

    fn confirm_trusted_x11<'a>(&'a self, request: &'a TrustedX11Request) -> BoxFuture<'a, bool> {
        Box::pin(self.ask(
            |id, tab, reply| HubEvent::TrustedX11 {
                id,
                request: Box::new(request.clone()),
                tab,
                reply,
            },
            false,
        ))
    }
}

impl HostKeyPrompter for PromptHub {
    fn confirm_new_host_key<'a>(
        &'a self,
        request: &'a HostKeyPromptRequest,
    ) -> BoxFuture<'a, HostKeyPromptResponse> {
        Box::pin(self.ask(
            |id, tab, reply| HubEvent::HostKey {
                id,
                request: Box::new(request.clone()),
                tab,
                sign_in: SignInNote::current(),
                reply,
            },
            HostKeyPromptResponse::Reject,
        ))
    }

    fn host_key_changed(&self, change: &ChangedHostKey) {
        let _ = self
            .tx
            .send(HubEvent::HostKeyChanged(Box::new(change.clone())));
    }
}

// ---------------------------------------------------------------------------------------------
// UI state
// ---------------------------------------------------------------------------------------------

/// One pending dialog. `tab` on the connection prompts is the tab that asked, when known.
enum Pending {
    Auth {
        id: PromptId,
        request: Box<PromptRequest>,
        tab: Option<TabId>,
        /// Typed answers (passwords, PINs); wiped when the prompt ends.
        answers: Vec<Zeroizing<String>>,
        reply: Reply<PromptResponse>,
    },
    HostKey {
        id: PromptId,
        request: Box<HostKeyPromptRequest>,
        tab: Option<TabId>,
        sign_in: Option<String>,
        /// A host a trusted CA covers came without a valid certificate: the accept buttons wait
        /// for the user to tick that they checked the key.
        confirmed: bool,
        reply: Reply<HostKeyPromptResponse>,
    },
    TrustedX11 {
        id: PromptId,
        request: Box<TrustedX11Request>,
        tab: Option<TabId>,
        reply: Reply<bool>,
    },
    Certificate {
        id: PromptId,
        request: Box<CertificateRequest>,
        reply: Reply<TrustDecision>,
    },
    Changed {
        change: Box<ChangedHostKey>,
        typed: String,
        /// The override's result text (success or refusal); `busy` while it runs.
        result: Option<Result<String, String>>,
        busy: bool,
    },
    Username {
        spec: Box<ConnectSpec>,
        input: String,
        /// Connect into this existing tab (a restored layout) instead of a new one.
        tab: Option<TabId>,
    },
    Notice {
        text: String,
    },
}

impl Pending {
    /// Nobody waits for this prompt's answer any more.
    fn is_stale(&self) -> bool {
        match self {
            Self::Auth { reply, .. } => reply.is_closed(),
            Self::HostKey { reply, .. } => reply.is_closed(),
            Self::TrustedX11 { reply, .. } => reply.is_closed(),
            Self::Certificate { reply, .. } => reply.is_closed(),
            Self::Changed { .. } | Self::Username { .. } | Self::Notice { .. } => false,
        }
    }

    fn id(&self) -> Option<PromptId> {
        match self {
            Self::Auth { id, .. }
            | Self::HostKey { id, .. }
            | Self::TrustedX11 { id, .. }
            | Self::Certificate { id, .. } => Some(*id),
            _ => None,
        }
    }

    /// Who waits for the answer: the asking tab when the prompt knows it, else its host;
    /// `None` for notices and a username asked before its tab opens.
    fn asker(&self) -> Option<Asker<'_>> {
        let from = |tab: Option<TabId>, host, port| {
            Some(tab.map_or(Asker::Host { host, port }, Asker::Tab))
        };
        match self {
            Self::Auth { request, tab, .. } => from(*tab, &request.host, None),
            Self::HostKey { request, tab, .. } => from(*tab, &request.host, Some(request.port)),
            Self::TrustedX11 { request, tab, .. } => from(*tab, &request.host, Some(request.port)),
            Self::Certificate { request, .. } => from(None, &request.host, Some(request.port)),
            Self::Username { tab, .. } => tab.map(Asker::Tab),
            Self::Changed { .. } | Self::Notice { .. } => None,
        }
    }
}

/// Who a pending prompt waits on, as far as the queue knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asker<'a> {
    /// A prompt asked for this tab.
    Tab(TabId),
    /// A connection to `host` (on `port`, when the prompt says) asks; the prompt does not
    /// know the tab.
    Host { host: &'a str, port: Option<u16> },
}

/// Who the dialog on screen is for; see [`PromptQueue::front_owner`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrontOwner<'a> {
    Asked(Asker<'a>),
    /// A notice, a changed host key, or a user name asked before its tab opens.
    Unbound,
}

impl Drop for Pending {
    fn drop(&mut self) {
        match self {
            Self::Auth { reply, .. } => {
                // An unanswered prompt going away is a cancel, never a silent hang.
                reply.send(PromptResponse::Cancelled);
            }
            Self::HostKey { reply, .. } => {
                reply.send(HostKeyPromptResponse::Reject);
            }
            Self::TrustedX11 { reply, .. } => {
                reply.send(false);
            }
            Self::Certificate { reply, .. } => {
                reply.send(TrustDecision::Reject);
            }
            _ => {}
        }
    }
}

/// Messages of the prompt dialogs; each acts on the dialog on screen.
#[derive(Clone)]
pub enum Message {
    /// Text of input `index` changed (may be a secret: never printed, see `Debug`).
    Input(usize, String),
    Submit,
    Cancel,
    HostKey(HostKeyPromptResponse),
    /// The user ticked (or cleared) that they checked a key that came without its certificate.
    HostKeyConfirmed(bool),
    /// The answer to the trusted X11 question: `true` allows forwarding.
    TrustedX11(bool),
    /// The answer to an FTPS certificate question.
    Certificate(TrustDecision),
    /// Replace the stored key with the changed one (after typing its fingerprint).
    Override,
    /// Close a notice or a changed-key dialog.
    Dismiss,
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(index, _) => write!(f, "Input({index}, <redacted>)"),
            Self::Submit => f.write_str("Submit"),
            Self::Cancel => f.write_str("Cancel"),
            Self::HostKey(answer) => write!(f, "HostKey({answer:?})"),
            Self::HostKeyConfirmed(on) => write!(f, "HostKeyConfirmed({on})"),
            Self::TrustedX11(allow) => write!(f, "TrustedX11({allow})"),
            Self::Certificate(decision) => write!(f, "Certificate({decision:?})"),
            Self::Override => f.write_str("Override"),
            Self::Dismiss => f.write_str("Dismiss"),
        }
    }
}

/// What the owner of the queue has to do after a message.
#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    Nothing,
    /// The username was entered: connect this (into `tab` when it is set).
    Connect {
        spec: Box<ConnectSpec>,
        tab: Option<TabId>,
    },
    /// Run the verifier's override for this change with the typed fingerprint.
    Override {
        change: Box<ChangedHostKey>,
        typed: String,
    },
    /// A new first dialog is on screen: focus its input.
    Focus,
}

/// The pending prompts, first one shown. See the module docs.
#[derive(Default)]
pub struct PromptQueue {
    /// Each prompt with the sequence number it arrived with.
    items: VecDeque<(u64, Pending)>,
    next_seq: u64,
    /// Admin policy: a changed host key cannot be overridden.
    forbid_changed_update: bool,
}

/// The kind of the dialog on screen; see [`PromptQueue::showing`].
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Showing {
    Auth,
    HostKey,
    TrustedX11,
    Certificate,
    Other,
}

impl fmt::Debug for PromptQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PromptQueue")
            .field("pending", &self.items.len())
            .finish()
    }
}

impl PromptQueue {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Applies the admin policy that forbids accepting a changed host key: the
    /// changed-host-key dialog then offers Close only and never starts an override (the
    /// verifier refuses one too).
    pub fn set_forbid_changed_update(&mut self, forbid: bool) {
        self.forbid_changed_update = forbid;
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// What the dialog on screen asks (the first one somebody still waits for).
    #[cfg(test)]
    pub fn showing(&self) -> Option<Showing> {
        let (_, item) = self.items.iter().find(|(_, item)| !item.is_stale())?;
        Some(match item {
            Pending::Auth { .. } => Showing::Auth,
            Pending::HostKey { .. } => Showing::HostKey,
            Pending::TrustedX11 { .. } => Showing::TrustedX11,
            Pending::Certificate { .. } => Showing::Certificate,
            _ => Showing::Other,
        })
    }

    /// Takes in an event from the hub. Returns [`Outcome::Focus`] when it put a new dialog on
    /// screen.
    pub fn on_hub(&mut self, event: HubEvent) -> Outcome {
        let was_empty = self.first_id();
        match event {
            HubEvent::Auth {
                id,
                request,
                tab,
                reply,
            } => {
                let answers = request
                    .fields
                    .iter()
                    .map(|_| Zeroizing::new(String::new()))
                    .collect();
                self.push(Pending::Auth {
                    id,
                    request,
                    tab,
                    answers,
                    reply,
                });
            }
            HubEvent::HostKey {
                id,
                request,
                tab,
                sign_in,
                reply,
            } => {
                self.push(Pending::HostKey {
                    id,
                    request,
                    tab,
                    sign_in,
                    confirmed: false,
                    reply,
                });
            }
            HubEvent::TrustedX11 {
                id,
                request,
                tab,
                reply,
            } => {
                self.push(Pending::TrustedX11 {
                    id,
                    request,
                    tab,
                    reply,
                });
            }
            HubEvent::Certificate { id, request, reply } => {
                self.push(Pending::Certificate { id, request, reply });
            }
            HubEvent::HostKeyChanged(change) => {
                // One dialog per host: a reconnect that hits the same change replaces it.
                self.items.retain(|(_, item)| {
                    !matches!(item, Pending::Changed { change: old, .. }
                        if old.host() == change.host() && old.port() == change.port())
                });
                self.push(Pending::Changed {
                    change,
                    typed: String::new(),
                    result: None,
                    busy: false,
                });
            }
            HubEvent::Notice(text) => self.notice(text),
            HubEvent::Withdrawn(id) => self.items.retain(|(_, item)| item.id() != Some(id)),
        }
        self.prune();
        self.focus_if_new(was_empty)
    }

    /// Asks for the username of `spec` before connecting it (into `tab` when set).
    pub fn ask_username(
        &mut self,
        spec: ConnectSpec,
        suggestion: String,
        tab: Option<TabId>,
    ) -> Outcome {
        let before = self.first_id();
        self.push(Pending::Username {
            spec: Box::new(spec),
            input: suggestion,
            tab,
        });
        self.focus_if_new(before)
    }

    /// Shows a notice (for example why a session could not be opened).
    pub fn notice(&mut self, text: String) {
        self.push(Pending::Notice { text });
    }

    /// The result of an override that [`Outcome::Override`] started.
    pub fn override_finished(&mut self, host: &str, port: u16, result: Result<String, String>) {
        for (_, item) in &mut self.items {
            if let Pending::Changed {
                change,
                result: slot,
                busy,
                typed,
            } = item
                && change.host() == host
                && change.port() == port
            {
                *busy = false;
                if result.is_err() {
                    typed.clear();
                }
                *slot = Some(result.clone());
            }
        }
    }

    /// Who the prompts somebody still waits for are for, in arrival order.
    pub fn askers(&self) -> impl Iterator<Item = Asker<'_>> {
        self.items
            .iter()
            .filter(|(_, item)| !item.is_stale())
            .filter_map(|(_, item)| item.asker())
    }

    /// Who the dialog on screen is for; `None` while no dialog is shown.
    pub fn front_owner(&self) -> Option<FrontOwner<'_>> {
        let (_, front) = self.items.front()?;
        Some(front.asker().map_or(FrontOwner::Unbound, FrontOwner::Asked))
    }

    /// Drops prompts nobody waits for any more.
    pub fn prune(&mut self) {
        self.items.retain(|(_, item)| !item.is_stale());
    }

    /// Identifies the dialog on screen, to notice when it changes.
    fn first_id(&self) -> Option<u64> {
        self.items.front().map(|(seq, _)| *seq)
    }

    fn push(&mut self, item: Pending) {
        self.next_seq += 1;
        self.items.push_back((self.next_seq, item));
    }

    fn focus_if_new(&self, before: Option<u64>) -> Outcome {
        let now = self.first_id();
        if now.is_some() && now != before {
            Outcome::Focus
        } else {
            Outcome::Nothing
        }
    }

    pub fn update(&mut self, message: Message) -> Outcome {
        self.prune();
        let before = self.first_id();
        let Some((_, front)) = self.items.front_mut() else {
            return Outcome::Nothing;
        };
        let (done, outcome) = match (front, message) {
            (Pending::Auth { answers, .. }, Message::Input(index, value)) => {
                if let Some(answer) = answers.get_mut(index) {
                    // The old text is wiped as it is replaced; the new text moves in unchanged.
                    *answer = Zeroizing::new(value);
                }
                (false, Outcome::Nothing)
            }
            (Pending::Auth { answers, reply, .. }, Message::Submit) => {
                let secrets = answers
                    .iter_mut()
                    .map(|answer| Secret::new(std::mem::take(&mut **answer)))
                    .collect();
                reply.send(PromptResponse::Answers(secrets));
                (true, Outcome::Nothing)
            }
            (Pending::Auth { reply, .. }, Message::Cancel) => {
                reply.send(PromptResponse::Cancelled);
                (true, Outcome::Nothing)
            }
            (Pending::HostKey { confirmed, .. }, Message::HostKeyConfirmed(on)) => {
                *confirmed = on;
                (false, Outcome::Nothing)
            }
            (
                Pending::HostKey {
                    request,
                    confirmed,
                    reply,
                    ..
                },
                Message::HostKey(answer),
            ) => {
                let unconfirmed = !request.covering_cas.is_empty() && !*confirmed;
                if unconfirmed && answer != HostKeyPromptResponse::Reject {
                    (false, Outcome::Nothing)
                } else {
                    reply.send(answer);
                    (true, Outcome::Nothing)
                }
            }
            (Pending::HostKey { reply, .. }, Message::Cancel) => {
                reply.send(HostKeyPromptResponse::Reject);
                (true, Outcome::Nothing)
            }
            (Pending::TrustedX11 { reply, .. }, Message::TrustedX11(allow)) => {
                reply.send(allow);
                (true, Outcome::Nothing)
            }
            (Pending::TrustedX11 { reply, .. }, Message::Cancel) => {
                reply.send(false);
                (true, Outcome::Nothing)
            }
            (Pending::Certificate { request, reply, .. }, Message::Certificate(decision)) => {
                reply.send(request.allowed(decision, self.forbid_changed_update));
                (true, Outcome::Nothing)
            }
            (Pending::Certificate { reply, .. }, Message::Cancel) => {
                reply.send(TrustDecision::Reject);
                (true, Outcome::Nothing)
            }
            (Pending::Changed { typed, .. }, Message::Input(_, value)) => {
                *typed = value;
                (false, Outcome::Nothing)
            }
            // Only the Override message starts this: a stray Submit (Enter) never does.
            (
                Pending::Changed {
                    change,
                    typed,
                    busy,
                    result,
                },
                Message::Override,
            ) if !self.forbid_changed_update && !*busy && !typed.trim().is_empty() => {
                *busy = true;
                *result = None;
                let outcome = Outcome::Override {
                    change: change.clone(),
                    typed: typed.clone(),
                };
                (false, outcome)
            }
            (
                Pending::Changed { .. } | Pending::Notice { .. },
                Message::Dismiss | Message::Cancel,
            ) => (true, Outcome::Nothing),
            (Pending::Notice { .. }, Message::Submit) => (true, Outcome::Nothing),
            (Pending::Username { input, .. }, Message::Input(_, value)) => {
                *input = value;
                (false, Outcome::Nothing)
            }
            (Pending::Username { input, spec, tab }, Message::Submit)
                if !input.trim().is_empty() =>
            {
                let spec = (**spec).clone().with_typed_username(input.trim());
                (
                    true,
                    Outcome::Connect {
                        spec: Box::new(spec),
                        tab: *tab,
                    },
                )
            }
            (Pending::Username { .. }, Message::Cancel) => (true, Outcome::Nothing),
            _ => (false, Outcome::Nothing),
        };
        if done {
            self.items.pop_front();
        }
        match outcome {
            Outcome::Nothing => self.focus_if_new(before),
            outcome => outcome,
        }
    }

    /// The dialog for the first pending prompt, if any.
    pub fn view(&self) -> Option<Element<'_, Message>> {
        let (_, front) = self.items.front()?;
        let body: Element<'_, Message> = match front {
            Pending::Auth {
                request, answers, ..
            } => auth_view(request, answers),
            Pending::HostKey {
                request,
                sign_in,
                confirmed,
                ..
            } => host_key_view(request, sign_in.as_deref(), *confirmed),
            Pending::TrustedX11 { request, .. } => trusted_x11_view(request),
            Pending::Certificate { request, .. } => {
                certificate::view(request, self.forbid_changed_update)
            }
            Pending::Changed {
                change,
                typed,
                result,
                busy,
            } => changed_view(
                change,
                typed,
                result.as_ref(),
                *busy,
                self.forbid_changed_update,
            ),
            Pending::Username { spec, input, .. } => username_view(spec, input),
            Pending::Notice { text: notice } => column![
                text(notice.as_str()),
                row![
                    space::horizontal(),
                    ButtonKind::Primary
                        .button(strings::PROMPT_OK)
                        .id(PROMPT_INPUT_ID)
                        .on_press(Message::Dismiss)
                ]
            ]
            .spacing(12)
            .into(),
        };
        let mut content = column![body].spacing(8);
        if self.items.len() > 1 {
            content =
                content.push(text(strings::prompt_more_waiting(self.items.len() - 1)).size(12));
        }
        let dialog: Element<'_, Message> = container(style::scroll(content))
            .padding(16)
            .max_width(DIALOG_WIDTH)
            .max_height(600)
            .style(style::card)
            .into();
        Some(self.front_keys()?.wrap(dialog))
    }

    /// What Escape and Enter do on the dialog on screen. Escape backs out of every dialog and
    /// Enter does the dialog's default, but neither ever answers a trust question with
    /// "accept": Escape rejects a host key or dismisses a changed one (its override needs the
    /// typed fingerprint and a deliberate press of its own button), and the two trust dialogs
    /// have no Enter default at all, so Enter there presses only the focused button.
    fn front_keys(&self) -> Option<ModalKeys<Message>> {
        let (_, front) = self.items.front()?;
        Some(match front {
            Pending::Auth { request, .. } => {
                let keys = ModalKeys::new("auth").cancel(Message::Cancel);
                if matches!(request.kind, PromptKind::Touch { .. }) {
                    keys
                } else {
                    keys.default_action(Message::Submit)
                }
            }
            Pending::HostKey { .. } => {
                ModalKeys::new("host-key").cancel(Message::HostKey(HostKeyPromptResponse::Reject))
            }
            Pending::TrustedX11 { .. } => {
                ModalKeys::new("trusted-x11").cancel(Message::TrustedX11(false))
            }
            Pending::Certificate { request, .. } => {
                ModalKeys::new(request.scope()).cancel(Message::Certificate(TrustDecision::Reject))
            }
            Pending::Changed { .. } => ModalKeys::new("changed-host-key").cancel(Message::Dismiss),
            Pending::Username { .. } => ModalKeys::new("username")
                .cancel(Message::Cancel)
                .default_action(Message::Submit),
            Pending::Notice { .. } => ModalKeys::new("notice")
                .cancel(Message::Dismiss)
                .default_action(Message::Dismiss),
        })
    }
}

fn plain(input: &str) -> String {
    // Keep line breaks of multi-line instructions; everything else goes through the cleaner.
    let mut lines: Vec<String> = input
        .lines()
        .take(MAX_PROMPT_LINES + 1)
        .map(|line| clean_remote_text(line, MAX_PROMPT_TEXT))
        .collect();
    if lines.len() > MAX_PROMPT_LINES {
        lines.truncate(MAX_PROMPT_LINES);
        lines.push("\u{2026}".to_owned());
    }
    lines.join("\n")
}

fn auth_view<'a>(
    request: &'a PromptRequest,
    answers: &'a [Zeroizing<String>],
) -> Element<'a, Message> {
    let mut content = column![
        WindowHeader::new(strings::prompt_auth_title(&request.kind)),
        text(strings::prompt_for(
            &clean_remote_text(&request.username, 100),
            &clean_remote_text(&request.host, 255)
        ))
        .size(13),
    ]
    .spacing(8);
    if !request.name.trim().is_empty() {
        content = content.push(text(plain(&request.name)));
    }
    if !request.instructions.trim().is_empty() {
        content = content.push(text(plain(&request.instructions)));
    }
    if request.attempt > 1 {
        content = content.push(text(strings::prompt_attempt(request.attempt)).style(text::danger));
    }
    for (index, (field, answer)) in request.fields.iter().zip(answers).enumerate() {
        let mut input = style::text_field(strings::PROMPT_ANSWER_PLACEHOLDER, answer)
            .secure(!field.echo)
            .on_input(move |value| Message::Input(index, value))
            .on_submit(Message::Submit);
        if index == 0 {
            input = input.id(PROMPT_INPUT_ID);
        }
        content = content.push(column![text(plain(&field.text)), input].spacing(4));
    }
    let touch = matches!(request.kind, PromptKind::Touch { .. });
    let mut buttons = ButtonRow::new();
    let cancel = ButtonKind::Secondary
        .button(strings::PROMPT_CANCEL)
        .on_press(Message::Cancel);
    // With no field to type in (a security key touch) Cancel is what gets focus.
    buttons = buttons.push(if request.fields.is_empty() {
        cancel.id(PROMPT_INPUT_ID)
    } else {
        cancel
    });
    if !touch {
        buttons = buttons.push(
            ButtonKind::Primary
                .button(strings::PROMPT_SUBMIT)
                .on_press(Message::Submit),
        );
    }
    content.push(buttons).into()
}

fn host_key_view<'a>(
    request: &'a HostKeyPromptRequest,
    sign_in: Option<&'a str>,
    confirmed: bool,
) -> Element<'a, Message> {
    let host = clean_remote_text(&request.host, 255);
    let ca_covered = !request.covering_cas.is_empty();
    let (title, intro) = if ca_covered {
        let authorities: Vec<String> = request
            .covering_cas
            .iter()
            .map(ToString::to_string)
            .collect();
        (
            strings::HOSTKEY_CA_EXPECTED_TITLE,
            strings::hostkey_ca_expected_intro(&host, request.port, &authorities),
        )
    } else {
        (
            strings::HOSTKEY_UNKNOWN_TITLE,
            strings::hostkey_unknown_intro(&host, request.port),
        )
    };
    let mut content = column![
        WindowHeader::new(title),
        text(intro),
        text(strings::hostkey_type(&request.key_type)),
        text(strings::hostkey_fingerprint(
            &request.fingerprint.to_string()
        ))
        .font(Font::MONOSPACE),
        text(request.randomart.as_str())
            .font(Font::MONOSPACE)
            .size(12),
    ]
    .spacing(8);
    if request.presented_as_certificate {
        content = content.push(text(strings::HOSTKEY_UNTRUSTED_CERTIFICATE));
    }
    if let Some(sign_in) = sign_in {
        content = content.push(text(sign_in).size(13));
    }
    content = content.push(text(strings::HOSTKEY_VERIFY_ADVICE).size(13));
    // Without a certificate from the host's CA the accept buttons are dangerous and wait for
    // the user to tick that the key was checked.
    let accept_kind = if ca_covered {
        content = content.push(
            key_check(confirmed)
                .label(strings::HOSTKEY_CA_EXPECTED_CONFIRM)
                .on_toggle(Message::HostKeyConfirmed),
        );
        ButtonKind::Danger
    } else {
        ButtonKind::Secondary
    };
    let accept = |response| (!ca_covered || confirmed).then_some(Message::HostKey(response));
    content
        .push(
            ButtonRow::new()
                // Reject has focus and is what Escape answers; it is also the emphasised
                // button. Accepting means moving focus to an accept button and pressing it.
                .push(
                    ButtonKind::Primary
                        .button(strings::HOSTKEY_REJECT)
                        .id(PROMPT_INPUT_ID)
                        .on_press(Message::HostKey(HostKeyPromptResponse::Reject)),
                )
                .push(
                    accept_kind
                        .button(strings::HOSTKEY_ACCEPT_ONCE)
                        .on_press_maybe(accept(HostKeyPromptResponse::AcceptOnce)),
                )
                .push(
                    accept_kind
                        .button(strings::HOSTKEY_ACCEPT_STORE)
                        .on_press_maybe(accept(HostKeyPromptResponse::AcceptAndStore)),
                ),
        )
        .into()
}

fn trusted_x11_view(request: &TrustedX11Request) -> Element<'_, Message> {
    column![
        WindowHeader::new(strings::trusted_x11_title(
            &clean_remote_text(&request.host, 255),
            request.port
        )),
        text(request.warning),
        text(strings::trusted_x11_timeout_note(
            TRUSTED_PROMPT_TIMEOUT.as_secs()
        ))
        .size(12),
        ButtonRow::new()
            // Deny has focus and is what Escape answers; forwarding means moving focus to the
            // other button and pressing it. Nothing is remembered for the next connection.
            .push(
                ButtonKind::Primary
                    .button(strings::TRUSTED_X11_DENY)
                    .id(PROMPT_INPUT_ID)
                    .on_press(Message::TrustedX11(false)),
            )
            .push(
                ButtonKind::Danger
                    .button(strings::TRUSTED_X11_ALLOW)
                    .on_press(Message::TrustedX11(true)),
            ),
    ]
    .spacing(8)
    .into()
}

fn changed_view<'a>(
    change: &'a ChangedHostKey,
    typed: &'a str,
    result: Option<&'a Result<String, String>>,
    busy: bool,
    forbidden: bool,
) -> Element<'a, Message> {
    let mut content = column![
        WindowHeader::new(strings::HOSTKEY_CHANGED_TITLE).danger(),
        text(strings::hostkey_changed_intro(
            &clean_remote_text(change.host(), 255),
            change.port(),
            change.same_key_type()
        )),
        text(strings::hostkey_type(&change.presented_key_type())),
        text(strings::hostkey_fingerprint(
            &change.presented_fingerprint().to_string()
        ))
        .font(Font::MONOSPACE),
        text(change.presented_randomart())
            .font(Font::MONOSPACE)
            .size(12),
    ]
    .spacing(8);
    for known in change.known() {
        content = content.push(text(strings::hostkey_known(&known.to_string())).size(12));
    }
    if forbidden {
        // No fingerprint entry and no override button, only the reason and Close.
        return content
            .push(text(strings::CHANGED_IDENTITY_FORBIDDEN).size(13))
            .push(
                ButtonRow::new().push(
                    ButtonKind::Primary
                        .button(strings::PROMPT_CLOSE)
                        .id(PROMPT_INPUT_ID)
                        .on_press(Message::Dismiss),
                ),
            )
            .into();
    }
    content = content.push(text(strings::HOSTKEY_OVERRIDE_ADVICE).size(13));
    let mut input = style::text_field(strings::HOSTKEY_OVERRIDE_PLACEHOLDER, typed)
        .id(PROMPT_FINGERPRINT_ID)
        .font(Font::MONOSPACE);
    if !busy {
        // No `on_submit`: Enter in this field must not replace a stored host key. Overriding
        // is the Override button, reached with Tab and pressed on purpose.
        input = input.on_input(|value| Message::Input(0, value));
    }
    content = content.push(input);
    match result {
        Some(Ok(done)) => content = content.push(text(done.as_str())),
        Some(Err(refused)) => content = content.push(text(refused.as_str()).style(text::danger)),
        None => {}
    }
    let override_button = ButtonKind::Danger.button(strings::HOSTKEY_OVERRIDE);
    let override_button = if busy || typed.trim().is_empty() {
        override_button
    } else {
        override_button.on_press(Message::Override)
    };
    content
        .push(
            ButtonRow::new()
                // Close has focus on open (not the field), so Enter can only dismiss.
                .push(
                    ButtonKind::Secondary
                        .button(strings::PROMPT_CLOSE)
                        .id(PROMPT_INPUT_ID)
                        .on_press(Message::Dismiss),
                )
                .push(override_button),
        )
        .into()
}

fn username_view<'a>(spec: &'a ConnectSpec, input: &'a str) -> Element<'a, Message> {
    let submit = ButtonKind::Primary.button(strings::PROMPT_CONNECT);
    let submit = if input.trim().is_empty() {
        submit
    } else {
        submit.on_press(Message::Submit)
    };
    column![
        WindowHeader::new(strings::prompt_username_title(&spec.title)),
        text(strings::PROMPT_USERNAME_HINT).size(13),
        style::text_field(strings::PROMPT_USERNAME_PLACEHOLDER, input)
            .id(PROMPT_INPUT_ID)
            .on_input(|value| Message::Input(0, value))
            .on_submit(Message::Submit),
        ButtonRow::new()
            .push(
                ButtonKind::Secondary
                    .button(strings::PROMPT_CANCEL)
                    .on_press(Message::Cancel),
            )
            .push(submit),
    ]
    .spacing(8)
    .width(Length::Fill)
    .into()
}

#[cfg(test)]
mod tests {
    use transitus_ssh::prompt::PromptField;

    use super::*;
    use crate::session::test_support::bounded;

    fn password_request() -> PromptRequest {
        PromptRequest {
            kind: PromptKind::Password,
            host: "router".into(),
            username: "alice".into(),
            name: "Password".into(),
            instructions: "Password for alice@router".into(),
            fields: vec![PromptField {
                text: "Password: ".into(),
                echo: false,
            }],
            attempt: 1,
        }
    }

    #[test]
    fn long_server_instructions_show_their_first_fifty_lines() {
        let instructions: Vec<String> = (1..=100).map(|n| format!("line {n}")).collect();
        let shown = plain(&instructions.join("\n"));
        let lines: Vec<&str> = shown.lines().collect();
        assert_eq!(lines.len(), MAX_PROMPT_LINES + 1);
        assert_eq!(lines[MAX_PROMPT_LINES - 1], "line 50");
        assert_eq!(lines[MAX_PROMPT_LINES], "\u{2026}");

        let fifty = plain(&instructions[..50].join("\n"));
        assert_eq!(fifty.lines().count(), 50, "fifty lines are shown whole");
    }

    #[tokio::test]
    async fn an_answer_typed_in_the_dialog_reaches_the_waiting_connection() {
        let (hub, mut rx) = PromptHub::new();
        let mut queue = PromptQueue::default();
        let request = password_request();
        let asking = tokio::spawn({
            let hub = hub.clone();
            async move { hub.prompt(&request).await }
        });

        let event = bounded(rx.recv()).await.expect("event");
        assert_eq!(queue.on_hub(event), Outcome::Focus);
        drop(queue.view().expect("dialog shown"));
        queue.update(Message::Input(0, "hunter2".into()));
        queue.update(Message::Submit);

        let PromptResponse::Answers(answers) = bounded(asking).await.expect("task") else {
            panic!("expected answers");
        };
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].expose_secret(), "hunter2");
        assert!(queue.is_empty());
    }

    #[tokio::test]
    async fn cancelling_or_closing_the_dialog_cancels_the_prompt() {
        let (hub, mut rx) = PromptHub::new();
        let mut queue = PromptQueue::default();
        let request = password_request();
        let first = tokio::spawn({
            let hub = hub.clone();
            let request = request.clone();
            async move { hub.prompt(&request).await }
        });
        queue.on_hub(bounded(rx.recv()).await.expect("event"));
        queue.update(Message::Cancel);
        assert!(matches!(
            bounded(first).await.expect("task"),
            PromptResponse::Cancelled
        ));

        let second = tokio::spawn({
            let hub = hub.clone();
            async move { hub.prompt(&request).await }
        });
        queue.on_hub(bounded(rx.recv()).await.expect("event"));
        drop(queue);
        assert!(matches!(
            bounded(second).await.expect("task"),
            PromptResponse::Cancelled
        ));
    }

    #[tokio::test]
    async fn a_prompt_the_connection_stops_waiting_for_goes_away() {
        let (hub, mut rx) = PromptHub::new();
        let mut queue = PromptQueue::default();
        let request = PromptRequest {
            kind: PromptKind::Touch {
                device_label: "YubiKey".into(),
            },
            fields: Vec::new(),
            ..password_request()
        };
        let asking = tokio::spawn({
            let hub = hub.clone();
            async move { hub.prompt(&request).await }
        });
        queue.on_hub(bounded(rx.recv()).await.expect("event"));
        assert_eq!(queue.len(), 1);

        // The key was touched: the signer drops the prompt future.
        asking.abort();
        let withdrawn = bounded(rx.recv()).await.expect("withdrawn");
        assert!(matches!(withdrawn, HubEvent::Withdrawn(_)));
        queue.on_hub(withdrawn);

        assert!(queue.is_empty());
    }

    /// The hub event of a changed host key, produced by a real verifier that knows another key.
    async fn changed_key_event() -> HubEvent {
        use transitus_ssh::hostkey::KnownHostsVerifier;
        use transitus_ssh::known_hosts::{HostName, KnownHostsStore};
        use transitus_ssh::russh::keys::ssh_key::Algorithm;
        use transitus_ssh::russh::keys::{PrivateKey, PublicKeyOrCertificate};
        use transitus_ssh::verifier::{HostKeyContext, HostKeyDecision, HostKeyVerifier};

        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(KnownHostsStore::new(KnownHostsStore::default_path(
            dir.path(),
        )));
        let key = || PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
        let name = HostName::new("router", 22).expect("name");
        store
            .add_host_key(&name, key().public_key().key_data())
            .expect("known key");
        let (hub, mut rx) = PromptHub::new();
        let verifier = KnownHostsVerifier::new(store, Arc::new(hub));
        let context = HostKeyContext {
            host: "router".into(),
            port: 22,
        };
        let presented = PublicKeyOrCertificate::from(key().public_key().clone());
        let decision = bounded(verifier.verify(&context, &presented)).await;
        assert!(matches!(decision, HostKeyDecision::Reject { .. }));
        bounded(rx.recv()).await.expect("changed event")
    }

    #[tokio::test]
    async fn a_changed_host_key_dialog_starts_the_override_only_when_the_policy_allows_it() {
        let mut queue = PromptQueue::default();
        assert_eq!(queue.on_hub(changed_key_event().await), Outcome::Focus);
        drop(queue.view().expect("dialog shown"));
        queue.update(Message::Input(0, "SHA256:typed".into()));
        assert!(matches!(
            queue.update(Message::Override),
            Outcome::Override { .. }
        ));
    }

    #[tokio::test]
    async fn the_host_key_dialogs_are_headed_by_a_window_title() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::ui::Part;

        let mut queue = PromptQueue::default();
        assert_eq!(queue.on_hub(changed_key_event().await), Outcome::Focus);
        let titles = collect::<Part, _>(queue.view().expect("dialog shown"));
        assert_eq!(
            titles,
            [Part::WindowTitle(strings::HOSTKEY_CHANGED_TITLE.to_owned())]
        );

        let (event, _decision) = unknown_key().await;
        let mut queue = PromptQueue::default();
        assert_eq!(queue.on_hub(event), Outcome::Focus);
        let titles = collect::<Part, _>(queue.view().expect("dialog shown"));
        assert_eq!(
            titles,
            [Part::WindowTitle(strings::HOSTKEY_UNKNOWN_TITLE.to_owned())]
        );
    }

    #[tokio::test]
    async fn the_policy_leaves_the_changed_host_key_dialog_with_close_only() {
        let mut queue = PromptQueue::default();
        queue.set_forbid_changed_update(true);
        assert_eq!(queue.on_hub(changed_key_event().await), Outcome::Focus);
        // The dialog renders (without the fingerprint entry and the override button) ...
        drop(queue.view().expect("dialog shown"));
        assert_eq!(
            strings::CHANGED_IDENTITY_FORBIDDEN,
            "Your administrator does not allow accepting a changed server identity"
        );
        // ... and a stray override message starts nothing.
        queue.update(Message::Input(0, "SHA256:typed".into()));
        assert_eq!(queue.update(Message::Override), Outcome::Nothing);
        assert_eq!(queue.update(Message::Submit), Outcome::Nothing);
        assert_eq!(queue.len(), 1);
        queue.update(Message::Dismiss);
        assert!(queue.is_empty());
    }

    #[test]
    fn a_username_prompt_hands_back_the_spec_with_the_name() {
        let spec = crate::session::spec::ConnectSpec::quick(
            &crate::panels::session_tree::QuickConnect {
                protocol: crate::panels::session_tree::QuickProtocol::Ssh,
                username: None,
                host: "h".into(),
                port: 22,
                port_typed: true,
            },
            &crate::session::spec::no_profiles(),
            &transitus_core::settings::ProxyMode::System,
        )
        .expect("spec");
        let mut queue = PromptQueue::default();
        let tab = Some(TabId::test(7));
        assert_eq!(queue.ask_username(spec, String::new(), tab), Outcome::Focus);

        assert_eq!(
            queue.update(Message::Submit),
            Outcome::Nothing,
            "empty is refused"
        );
        queue.update(Message::Input(0, " bob ".into()));
        let Outcome::Connect { spec, tab: into } = queue.update(Message::Submit) else {
            panic!("connect");
        };
        assert_eq!(spec.username(), Some("bob"));
        assert_eq!(into, tab);
        assert!(queue.is_empty());
    }

    #[tokio::test]
    async fn each_waiting_prompt_names_its_tab_or_its_host_and_notices_name_none() {
        let spec = crate::session::spec::ConnectSpec::quick(
            &crate::panels::session_tree::QuickConnect {
                protocol: crate::panels::session_tree::QuickProtocol::Ssh,
                username: None,
                host: "h".into(),
                port: 22,
                port_typed: true,
            },
            &crate::session::spec::no_profiles(),
            &transitus_core::settings::ProxyMode::System,
        )
        .expect("spec");
        let (hub, mut rx) = PromptHub::new();
        let mut queue = PromptQueue::default();
        queue.notice("note".into());
        queue.ask_username(spec.clone(), String::new(), None);
        queue.ask_username(spec, String::new(), Some(TabId::test(7)));
        let request = password_request();
        let asking = tokio::spawn(async move { hub.prompt(&request).await });
        queue.on_hub(bounded(rx.recv()).await.expect("event"));

        let askers: Vec<Asker<'_>> = queue.askers().collect();
        assert_eq!(
            askers,
            [
                Asker::Tab(TabId::test(7)),
                Asker::Host {
                    host: "router",
                    port: None
                }
            ]
        );

        asking.abort();
        let _ = asking.await;
        assert_eq!(
            queue.askers().count(),
            1,
            "a prompt nobody waits for is not waited on"
        );
    }

    #[test]
    fn notices_are_dismissed() {
        let mut queue = PromptQueue::default();
        queue.notice("nope".into());
        drop(queue.view());
        queue.update(Message::Dismiss);
        assert!(queue.is_empty());
    }

    #[test]
    fn typed_answers_never_show_up_in_debug_output() {
        let message = Message::Input(0, "hunter2".into());
        let printed = format!("{message:?}");
        assert!(!printed.contains("hunter2"), "{printed}");
    }

    /// The typed answers are held in wiping types.
    #[test]
    fn typed_answers_are_held_in_zeroizing_buffers() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &[T]) {}
        let (reply, _answer) = oneshot::channel();
        let mut queue = PromptQueue::default();
        queue.on_hub(HubEvent::Auth {
            id: 1,
            request: Box::new(password_request()),
            tab: None,
            reply: Reply::new(reply),
        });
        queue.update(Message::Input(0, "hunter2".into()));
        let Some((_, Pending::Auth { answers, .. })) = queue.items.front() else {
            panic!("the auth dialog is first");
        };
        assert_zeroize_on_drop(answers);
        assert_eq!(answers[0].as_str(), "hunter2");
    }

    // ---- keyboard ----

    use iced::keyboard::key::Named;
    use transitus_ssh::verifier::HostKeyDecision;

    use crate::dialogs::keys::harness::{Ui, press};

    /// The messages as the names they debug-print to.
    fn names(messages: &[Message]) -> Vec<String> {
        messages.iter().map(|m| format!("{m:?}")).collect()
    }

    fn focus_id() -> String {
        Ui::<Message>::named(PROMPT_INPUT_ID)
    }

    /// A real verifier with an empty known_hosts asks about an unknown host key: the hub event
    /// the dialog is built from, and the verifier's decision once the dialog answers.
    async fn unknown_key() -> (HubEvent, tokio::task::JoinHandle<HostKeyDecision>) {
        use transitus_ssh::hostkey::KnownHostsVerifier;
        use transitus_ssh::known_hosts::KnownHostsStore;
        use transitus_ssh::russh::keys::ssh_key::Algorithm;
        use transitus_ssh::russh::keys::{PrivateKey, PublicKeyOrCertificate};
        use transitus_ssh::verifier::{HostKeyContext, HostKeyVerifier};

        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(KnownHostsStore::new(KnownHostsStore::default_path(
            dir.path(),
        )));
        let (hub, mut rx) = PromptHub::new();
        let verifier = KnownHostsVerifier::new(store, Arc::new(hub));
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
        let presented = PublicKeyOrCertificate::from(key.public_key().clone());
        let context = HostKeyContext {
            host: "router".into(),
            port: 22,
        };
        let decision = tokio::spawn(async move {
            let _keep = dir;
            verifier.verify(&context, &presented).await
        });
        (bounded(rx.recv()).await.expect("host key event"), decision)
    }

    /// Opens an unknown host key dialog, lets `keys` press keys on it, hands what the dialog
    /// published back to the queue and returns those messages and the verifier's decision (None
    /// while the question is still open).
    async fn ask_host_key(
        keys: impl FnOnce(&mut Ui<'_, Message>) -> Vec<Message>,
    ) -> (Vec<String>, Option<HostKeyDecision>) {
        let (event, decision) = unknown_key().await;
        let mut queue = PromptQueue::default();
        assert_eq!(queue.on_hub(event), Outcome::Focus);
        let sent = {
            let mut ui = Ui::new(queue.view().expect("dialog shown"));
            keys(&mut ui)
        };
        let printed = names(&sent);
        for message in sent {
            queue.update(message);
        }
        if queue.is_empty() {
            (printed, Some(bounded(decision).await.expect("verifier")))
        } else {
            (printed, None)
        }
    }

    fn rejected(decision: &Option<HostKeyDecision>) -> bool {
        matches!(decision, Some(HostKeyDecision::Reject { .. }))
    }

    #[tokio::test]
    async fn an_unknown_host_key_is_rejected_by_enter_on_the_focused_reject_and_by_escape() {
        // Focus starts on Reject (the id the app focuses), and Enter presses it.
        let (sent, decision) = ask_host_key(|ui| {
            ui.focus(PROMPT_INPUT_ID);
            assert_eq!(ui.focused(), Some(focus_id()));
            assert_eq!(ui.focused_position(), Some(0), "Reject is the first button");
            ui.tap(Named::Enter)
        })
        .await;
        assert_eq!(sent, ["HostKey(Reject)"]);
        assert!(rejected(&decision));

        // Space presses the focused button too.
        let (sent, decision) = ask_host_key(|ui| {
            ui.focus(PROMPT_INPUT_ID);
            ui.tap(Named::Space)
        })
        .await;
        assert_eq!(sent, ["HostKey(Reject)"]);
        assert!(rejected(&decision));

        // Escape rejects with nothing focused and from every button.
        for tabs in [None, Some(0), Some(1), Some(2)] {
            let (sent, decision) = ask_host_key(|ui| {
                if let Some(tabs) = tabs {
                    ui.focus(PROMPT_INPUT_ID);
                    for _ in 0..tabs {
                        ui.tab();
                    }
                    assert_eq!(ui.focused_position(), Some(tabs));
                }
                ui.send(&[press(Named::Escape, false)], None)
            })
            .await;
            assert_eq!(sent, ["HostKey(Reject)"], "Escape after {tabs:?} tabs");
            assert!(rejected(&decision));
        }
    }

    #[tokio::test]
    async fn enter_with_nothing_focused_does_nothing_on_an_unknown_host_key() {
        let (sent, decision) = ask_host_key(|ui| {
            assert_eq!(ui.focused_position(), None, "nothing focused yet");
            ui.tap(Named::Enter)
        })
        .await;
        assert!(sent.is_empty(), "published {sent:?}");
        assert_eq!(decision, None, "the question is still open");

        // No Enter default exists to fall back on: only the focused button answers.
        let (event, _decision) = unknown_key().await;
        let mut queue = PromptQueue::default();
        queue.on_hub(event);
        let keys = queue.front_keys().expect("dialog shown");
        assert!(keys.default_message().is_none());
        assert!(keys.cancel_message().is_some(), "Escape still rejects");
    }

    #[tokio::test]
    async fn accepting_an_unknown_host_key_needs_focus_on_an_accept_button_and_a_press() {
        // Reject, Accept once, Accept and store: Tab moves right.
        let (sent, decision) = ask_host_key(|ui| {
            ui.focus(PROMPT_INPUT_ID);
            ui.tab();
            assert_eq!(ui.focused_position(), Some(1));
            ui.tap(Named::Enter)
        })
        .await;
        assert_eq!(sent, ["HostKey(AcceptOnce)"]);
        assert_eq!(decision, Some(HostKeyDecision::Accept));

        let (sent, decision) = ask_host_key(|ui| {
            ui.focus(PROMPT_INPUT_ID);
            ui.tab();
            ui.tab();
            assert_eq!(ui.focused_position(), Some(2));
            ui.tap(Named::Space)
        })
        .await;
        assert_eq!(sent, ["HostKey(AcceptAndStore)"]);
        assert_eq!(decision, Some(HostKeyDecision::Accept));
    }

    #[tokio::test]
    async fn no_amount_of_enter_or_escape_accepts_an_unknown_host_key() {
        // Enter with nothing focused sends nothing at all.
        let (sent, decision) = ask_host_key(|ui| {
            let mut all = ui.tap(Named::Enter);
            all.extend(ui.tap(Named::Enter));
            all
        })
        .await;
        assert!(sent.is_empty(), "published {sent:?}");
        assert_eq!(decision, None);

        // Enter on the initially focused button sends only Reject, and Escape after it too.
        let (sent, decision) = ask_host_key(|ui| {
            ui.focus(PROMPT_INPUT_ID);
            let mut all = ui.tap(Named::Enter);
            all.extend(ui.tap(Named::Enter));
            all.extend(ui.send(&[press(Named::Escape, false)], None));
            all
        })
        .await;
        assert!(!sent.is_empty());
        assert!(sent.iter().all(|m| m == "HostKey(Reject)"), "{sent:?}");
        assert!(rejected(&decision));
    }

    #[tokio::test]
    async fn an_enter_held_down_from_the_previous_dialog_cannot_answer_a_host_key() {
        // The user pressed Enter in the password dialog; the host key dialog appears while it
        // is still down: its repeats and its release arrive here.
        let (sent, decision) = ask_host_key(|ui| {
            ui.focus(PROMPT_INPUT_ID);
            let mut events: Vec<iced::Event> = (0..20).map(|_| press(Named::Enter, true)).collect();
            events.push(crate::dialogs::keys::harness::release(Named::Enter));
            ui.send(&events, None)
        })
        .await;
        assert!(sent.is_empty(), "nothing was answered: {sent:?}");
        assert_eq!(decision, None, "the question is still open");
    }

    /// The hub event and answer channel of a password prompt with `fields` fields.
    async fn auth(
        request: PromptRequest,
    ) -> (PromptQueue, tokio::task::JoinHandle<PromptResponse>) {
        let (hub, mut rx) = PromptHub::new();
        let mut queue = PromptQueue::default();
        let asking = tokio::spawn(async move { hub.prompt(&request).await });
        assert_eq!(
            queue.on_hub(bounded(rx.recv()).await.expect("event")),
            Outcome::Focus
        );
        (queue, asking)
    }

    #[tokio::test]
    async fn a_password_prompt_is_answered_and_cancelled_from_the_keyboard() {
        let (queue, _asking) = auth(password_request()).await;
        let mut ui = Ui::new(queue.view().expect("dialog"));
        ui.focus(PROMPT_INPUT_ID);
        assert_eq!(
            ui.focused(),
            Some(focus_id()),
            "the first field starts focused"
        );
        assert_eq!(
            names(&ui.tap(Named::Enter)),
            ["Submit"],
            "Enter in the field"
        );
        assert_eq!(
            names(&ui.send(&[press(Named::Escape, false)], None)),
            ["Cancel"]
        );

        // Tab goes field, Cancel, Submit; each presses with Enter.
        ui.tab();
        assert_eq!(names(&ui.tap(Named::Enter)), ["Cancel"]);
        ui.tab();
        assert_eq!(names(&ui.tap(Named::Enter)), ["Submit"]);
    }

    #[tokio::test]
    async fn every_field_of_a_multi_field_prompt_is_reachable_with_tab() {
        let request = PromptRequest {
            fields: vec![
                PromptField {
                    text: "Old: ".into(),
                    echo: false,
                },
                PromptField {
                    text: "New: ".into(),
                    echo: false,
                },
            ],
            ..password_request()
        };
        let (queue, _asking) = auth(request).await;
        let mut ui = Ui::new(queue.view().expect("dialog"));
        ui.focus(PROMPT_INPUT_ID);
        assert_eq!(ui.focused_position(), Some(0));
        ui.tab();
        assert_eq!(ui.focused_position(), Some(1), "the second field");
        assert_eq!(ui.focused(), None, "it has no id, Tab still gets there");
        assert_eq!(names(&ui.tap(Named::Enter)), ["Submit"]);
    }

    #[tokio::test]
    async fn a_security_key_touch_prompt_focuses_cancel_and_has_no_default() {
        let request = PromptRequest {
            kind: PromptKind::Touch {
                device_label: "YubiKey".into(),
            },
            fields: Vec::new(),
            ..password_request()
        };
        let (queue, _asking) = auth(request).await;
        let mut ui = Ui::new(queue.view().expect("dialog"));
        assert!(
            ui.tap(Named::Enter).is_empty(),
            "nothing to submit, and nothing focused yet"
        );
        ui.focus(PROMPT_INPUT_ID);
        assert_eq!(names(&ui.tap(Named::Enter)), ["Cancel"]);
        assert_eq!(
            names(&ui.send(&[press(Named::Escape, false)], None)),
            ["Cancel"]
        );
    }

    fn fingerprint_id() -> String {
        Ui::<Message>::named(PROMPT_FINGERPRINT_ID)
    }

    /// A queue showing a changed host key dialog with `typed` in the fingerprint field.
    async fn changed_queue(typed: &str) -> PromptQueue {
        let mut queue = PromptQueue::default();
        assert_eq!(queue.on_hub(changed_key_event().await), Outcome::Focus);
        queue.update(Message::Input(0, typed.into()));
        queue
    }

    fn escape() -> Vec<iced::Event> {
        vec![press(Named::Escape, false)]
    }

    #[tokio::test]
    async fn a_changed_host_key_dialog_starts_on_close_not_in_the_fingerprint_field() {
        let queue = changed_queue("SHA256:typed").await;
        let mut ui = Ui::new(queue.view().expect("dialog"));
        // The app's focus step asks for this id.
        ui.focus(PROMPT_INPUT_ID);
        assert_eq!(ui.focused(), Some(focus_id()));
        assert_ne!(ui.focused(), Some(fingerprint_id()));
        // Tab order is the field, Close, Override: Close is the second stop.
        assert_eq!(ui.focused_position(), Some(1));
        assert_eq!(names(&ui.tap(Named::Enter)), ["Dismiss"]);
    }

    #[tokio::test]
    async fn escape_dismisses_a_changed_host_key_from_every_focus() {
        let queue = changed_queue("SHA256:typed").await;
        let mut ui = Ui::new(queue.view().expect("dialog"));
        assert_eq!(names(&ui.send(&escape(), None)), ["Dismiss"], "unfocused");
        ui.focus(PROMPT_INPUT_ID);
        assert_eq!(names(&ui.send(&escape(), None)), ["Dismiss"], "from Close");
        ui.tab();
        assert_eq!(ui.focused_position(), Some(2));
        assert_eq!(
            names(&ui.send(&escape(), None)),
            ["Dismiss"],
            "from Override"
        );
        ui.focus(PROMPT_FINGERPRINT_ID);
        assert_eq!(ui.focused(), Some(fingerprint_id()));
        assert_eq!(names(&ui.send(&escape(), None)), ["Dismiss"], "from field");
    }

    #[tokio::test]
    async fn tab_from_close_reaches_override_and_enter_there_overrides_only_with_a_fingerprint() {
        let queue = changed_queue("SHA256:typed").await;
        let mut ui = Ui::new(queue.view().expect("dialog"));
        assert_eq!(ui.focusables().len(), 3, "field, Close and Override");
        ui.focus(PROMPT_INPUT_ID);
        ui.tab();
        assert_eq!(ui.focused_position(), Some(2), "Override follows Close");
        assert_eq!(names(&ui.tap(Named::Enter)), ["Override"]);
        drop(ui);

        // An empty or whitespace-only field leaves Override without a press handler, so it is
        // not a tab stop and Enter after the Tab publishes nothing (not even Dismiss).
        for typed in ["", "   "] {
            let queue = changed_queue(typed).await;
            let mut ui = Ui::new(queue.view().expect("dialog"));
            assert_eq!(
                ui.focusables().len(),
                2,
                "only the field and Close take focus"
            );
            ui.focus(PROMPT_INPUT_ID);
            ui.tab();
            assert!(ui.tap(Named::Enter).is_empty(), "typed {typed:?}");
        }
    }

    #[tokio::test]
    async fn enter_on_override_does_nothing_while_the_override_runs() {
        let mut queue = changed_queue("SHA256:typed").await;
        assert!(matches!(
            queue.update(Message::Override),
            Outcome::Override { .. }
        ));
        let mut ui = Ui::new(queue.view().expect("dialog"));
        ui.focus(PROMPT_INPUT_ID);
        ui.tab();
        assert!(ui.tap(Named::Enter).is_empty(), "busy");
    }

    #[tokio::test]
    async fn shift_tab_from_close_reaches_the_field_where_enter_replaces_nothing() {
        let mut queue = changed_queue("SHA256:typed").await;
        let mut ui = Ui::new(queue.view().expect("dialog"));
        ui.focus(PROMPT_INPUT_ID);
        ui.shift_tab();
        assert_eq!(ui.focused(), Some(fingerprint_id()));
        assert!(
            ui.tap(Named::Enter).is_empty(),
            "the field has no Enter-to-submit"
        );
        // Typing still reaches the field.
        let typed = ui.type_text("x");
        assert_eq!(names(&typed), ["Input(0, <redacted>)"]);
        drop(ui);
        for message in typed {
            queue.update(message);
        }
        let Some((_, Pending::Changed { typed, .. })) = queue.items.front() else {
            panic!("the changed dialog is first");
        };
        assert_eq!(typed, "SHA256:typedx");

        // A Submit (what an Enter-to-submit would send) starts no override.
        assert_eq!(queue.update(Message::Submit), Outcome::Nothing);
    }

    #[tokio::test]
    async fn enter_with_nothing_focused_does_nothing_on_a_changed_host_key() {
        let queue = changed_queue("SHA256:typed").await;
        let mut ui = Ui::new(queue.view().expect("dialog"));
        assert_eq!(ui.focused_position(), None);
        assert!(ui.tap(Named::Enter).is_empty());
        let keys = queue.front_keys().expect("dialog shown");
        assert!(keys.default_message().is_none());
    }

    #[tokio::test]
    async fn under_the_policy_the_changed_host_key_dialog_focuses_close_and_enter_closes_it() {
        let mut queue = PromptQueue::default();
        queue.set_forbid_changed_update(true);
        assert_eq!(queue.on_hub(changed_key_event().await), Outcome::Focus);

        let mut ui = Ui::new(queue.view().expect("dialog"));
        ui.focus(PROMPT_INPUT_ID);
        assert_eq!(ui.focused(), Some(focus_id()));
        assert_eq!(ui.focusables().len(), 1, "Close is the only control");
        assert_eq!(names(&ui.tap(Named::Enter)), ["Dismiss"]);
        assert_eq!(
            names(&ui.send(&[press(Named::Escape, false)], None)),
            ["Dismiss"]
        );
    }

    #[test]
    fn the_username_prompt_submits_with_enter_and_cancels_with_escape() {
        let spec = crate::session::spec::ConnectSpec::quick(
            &crate::panels::session_tree::QuickConnect {
                protocol: crate::panels::session_tree::QuickProtocol::Ssh,
                username: None,
                host: "h".into(),
                port: 22,
                port_typed: true,
            },
            &crate::session::spec::no_profiles(),
            &transitus_core::settings::ProxyMode::System,
        )
        .expect("spec");
        let mut queue = PromptQueue::default();
        assert_eq!(queue.ask_username(spec, "bob".into(), None), Outcome::Focus);

        let mut ui = Ui::new(queue.view().expect("dialog"));
        ui.focus(PROMPT_INPUT_ID);
        assert_eq!(ui.focused(), Some(focus_id()));
        assert_eq!(names(&ui.tap(Named::Enter)), ["Submit"]);
        assert_eq!(
            names(&ui.send(&[press(Named::Escape, false)], None)),
            ["Cancel"]
        );
    }

    #[test]
    fn a_notice_is_dismissed_with_enter_or_escape_and_focuses_ok() {
        let mut queue = PromptQueue::default();
        queue.notice("nope".into());

        let mut ui = Ui::new(queue.view().expect("dialog"));
        ui.focus(PROMPT_INPUT_ID);
        assert_eq!(ui.focused(), Some(focus_id()));
        assert_eq!(names(&ui.tap(Named::Enter)), ["Dismiss"]);
        assert_eq!(
            names(&ui.send(&[press(Named::Escape, false)], None)),
            ["Dismiss"]
        );
    }

    // ---- trusted X11 ----

    fn x11_request() -> TrustedX11Request {
        TrustedX11Request {
            host: "dest.example".into(),
            port: 2222,
            warning: transitus_ssh::x11::X11ForwardConfig::TRUSTED_WARNING,
        }
    }

    /// The question as a connection asks it and the dialog queue that shows it; the handle
    /// resolves to the answer the connection gets (false when the dialog went away).
    async fn x11_question() -> (PromptQueue, tokio::task::JoinHandle<bool>) {
        let (hub, mut rx) = PromptHub::new();
        let mut queue = PromptQueue::default();
        let asking = tokio::spawn(async move { hub.confirm_trusted_x11(&x11_request()).await });
        assert_eq!(
            queue.on_hub(bounded(rx.recv()).await.expect("event")),
            Outcome::Focus
        );
        (queue, asking)
    }

    /// Opens the dialog, lets `keys` press keys on it and hands the messages to the queue.
    async fn ask_x11(
        keys: impl FnOnce(&mut Ui<'_, Message>) -> Vec<Message>,
    ) -> (Vec<String>, Option<bool>) {
        let (mut queue, asking) = x11_question().await;
        let sent = {
            let mut ui = Ui::new(queue.view().expect("dialog shown"));
            keys(&mut ui)
        };
        let printed = names(&sent);
        for message in sent {
            queue.update(message);
        }
        if queue.is_empty() {
            (printed, Some(bounded(asking).await.expect("connection")))
        } else {
            (printed, None)
        }
    }

    #[test]
    fn the_trusted_x11_warning_shown_is_the_engines() {
        assert_eq!(
            strings::EDITOR_X11_TRUSTED_WARNING,
            transitus_ssh::x11::X11ForwardConfig::TRUSTED_WARNING
        );
        assert_eq!(x11_request().warning, strings::EDITOR_X11_TRUSTED_WARNING);
        let title = strings::trusted_x11_title("dest.example", 2222);
        assert_eq!(title, "Allow trusted X11 forwarding to dest.example:2222?");
    }

    #[tokio::test]
    async fn the_trusted_x11_dialog_starts_on_do_not_forward_and_enter_denies() {
        let (sent, answer) = ask_x11(|ui| {
            ui.focus(PROMPT_INPUT_ID);
            assert_eq!(ui.focused(), Some(focus_id()));
            assert_eq!(ui.focused_position(), Some(0), "Do not forward is first");
            assert_eq!(ui.focusables().len(), 2, "no remember checkbox");
            ui.tap(Named::Enter)
        })
        .await;
        assert_eq!(sent, ["TrustedX11(false)"]);
        assert_eq!(answer, Some(false));
    }

    #[tokio::test]
    async fn escape_denies_trusted_x11_from_every_focus() {
        for tabs in [None, Some(0), Some(1)] {
            let (sent, answer) = ask_x11(|ui| {
                if let Some(tabs) = tabs {
                    ui.focus(PROMPT_INPUT_ID);
                    for _ in 0..tabs {
                        ui.tab();
                    }
                    assert_eq!(ui.focused_position(), Some(tabs));
                }
                ui.send(&escape(), None)
            })
            .await;
            assert_eq!(sent, ["TrustedX11(false)"], "Escape after {tabs:?} tabs");
            assert_eq!(answer, Some(false));
        }
    }

    #[tokio::test]
    async fn forwarding_trusted_x11_needs_focus_on_its_button_and_a_deliberate_press() {
        let (sent, answer) = ask_x11(|ui| {
            ui.focus(PROMPT_INPUT_ID);
            ui.tab();
            assert_eq!(ui.focused_position(), Some(1));
            ui.tap(Named::Enter)
        })
        .await;
        assert_eq!(sent, ["TrustedX11(true)"]);
        assert_eq!(answer, Some(true));

        // Enter with nothing focused has no default to fall back on.
        let (sent, answer) = ask_x11(|ui| ui.tap(Named::Enter)).await;
        assert!(sent.is_empty(), "published {sent:?}");
        assert_eq!(answer, None);
        let (queue, _asking) = x11_question().await;
        let keys = queue.front_keys().expect("dialog shown");
        assert!(keys.default_message().is_none());
        assert!(keys.cancel_message().is_some(), "Escape still denies");
    }

    #[tokio::test]
    async fn an_enter_held_down_cannot_answer_the_trusted_x11_question() {
        let (sent, answer) = ask_x11(|ui| {
            ui.focus(PROMPT_INPUT_ID);
            let mut events: Vec<iced::Event> = (0..20).map(|_| press(Named::Enter, true)).collect();
            events.push(crate::dialogs::keys::harness::release(Named::Enter));
            ui.send(&events, None)
        })
        .await;
        assert!(sent.is_empty(), "nothing was answered: {sent:?}");
        assert_eq!(answer, None, "the question is still open");

        // Even a Tab to the forward button and a held key do not press it.
        let (sent, answer) = ask_x11(|ui| {
            ui.focus(PROMPT_INPUT_ID);
            ui.tab();
            let events: Vec<iced::Event> = (0..20).map(|_| press(Named::Enter, true)).collect();
            ui.send(&events, None)
        })
        .await;
        assert!(sent.is_empty(), "nothing was answered: {sent:?}");
        assert_eq!(answer, None);
    }

    #[tokio::test]
    async fn closing_the_dialog_or_losing_the_connection_denies_trusted_x11() {
        let (queue, asking) = x11_question().await;
        drop(queue);
        assert!(!bounded(asking).await.expect("connection"));

        // A connection that stops waiting (its time ran out) takes the dialog away.
        let (hub, mut rx) = PromptHub::new();
        let mut queue = PromptQueue::default();
        let request = x11_request();
        let waited = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            hub.confirm_trusted_x11(&request),
        );
        let (answer, event) = tokio::join!(waited, bounded(rx.recv()));
        assert!(answer.is_err(), "nobody answered");
        queue.on_hub(event.expect("question"));
        let withdrawn = bounded(rx.recv()).await.expect("withdrawn");
        assert!(matches!(withdrawn, HubEvent::Withdrawn(_)));
        queue.on_hub(withdrawn);
        assert!(queue.is_empty());
    }

    #[tokio::test]
    async fn trusted_x11_questions_of_two_connections_are_answered_one_at_a_time() {
        let (hub, mut rx) = PromptHub::new();
        let mut queue = PromptQueue::default();
        let ask = |host: &str| {
            let hub = hub.clone();
            let request = TrustedX11Request {
                host: host.into(),
                ..x11_request()
            };
            tokio::spawn(async move { hub.confirm_trusted_x11(&request).await })
        };
        let first = ask("one.example");
        queue.on_hub(bounded(rx.recv()).await.expect("first"));
        let second = ask("two.example");
        queue.on_hub(bounded(rx.recv()).await.expect("second"));
        assert_eq!(queue.len(), 2);

        queue.update(Message::TrustedX11(true));
        assert!(bounded(first).await.expect("first"));
        assert_eq!(queue.len(), 1, "the other question is still open");
        queue.update(Message::TrustedX11(false));
        assert!(!bounded(second).await.expect("second"));
    }

    #[tokio::test]
    async fn a_new_kind_of_dialog_does_not_inherit_focus_from_the_one_before() {
        // A host key dialog with Reject focused, replaced by the next dialog in the queue.
        let (event, _decision) = unknown_key().await;
        let mut queue = PromptQueue::default();
        queue.on_hub(event);
        queue.notice("next".into());

        let mut ui = Ui::new(queue.view().expect("dialog"));
        ui.focus(PROMPT_INPUT_ID);
        let cache = ui.into_cache();
        queue.update(Message::HostKey(HostKeyPromptResponse::Reject));
        let mut ui = Ui::rebuild(queue.view().expect("notice"), cache);
        assert_eq!(
            ui.focused(),
            None,
            "the notice's OK button starts unfocused until the app focuses it"
        );
        assert!(ui.tap(Named::Space).is_empty());
    }

    #[tokio::test]
    async fn the_host_key_dialog_names_an_inherited_login_and_only_then() {
        let note = "This connection will sign in with a stored credential inherited from Ops";
        for sign_in in [None, Some(note.to_owned())] {
            let (event, _decision) = unknown_key().await;
            let HubEvent::HostKey {
                id,
                request,
                tab,
                sign_in: none,
                reply,
            } = event
            else {
                panic!("not a host key question");
            };
            assert_eq!(none, None, "asked outside a noted verifier");
            let mut queue = PromptQueue::default();
            queue.on_hub(HubEvent::HostKey {
                id,
                request,
                tab,
                sign_in: sign_in.clone(),
                reply,
            });
            let texts = crate::credential_origin::probe::texts(queue.view().expect("dialog shown"));
            assert_eq!(
                texts.iter().any(|line| line == note),
                sign_in.is_some(),
                "{texts:?}"
            );
        }
    }

    #[test]
    fn a_notice_from_a_connection_is_shown_and_waits_for_nobody() {
        let (hub, mut rx) = PromptHub::new();
        hub.notice("the credential was not used".into());
        let mut queue = PromptQueue::default();
        queue.on_hub(rx.try_recv().expect("a notice"));
        assert_eq!(queue.showing(), Some(Showing::Other));
        assert_eq!(queue.front_owner(), Some(FrontOwner::Unbound));
        assert_eq!(queue.askers().count(), 0);
        queue.update(Message::Dismiss);
        assert!(queue.is_empty());
    }

    #[tokio::test]
    async fn a_host_without_the_certificate_of_its_ca_is_accepted_only_after_the_confirmation() {
        use transitus_ssh::hostkey::HostKeyFingerprint;
        use transitus_ssh::russh::keys::PrivateKey;
        use transitus_ssh::russh::keys::ssh_key::Algorithm;

        let (event, decision) = unknown_key().await;
        let HubEvent::HostKey {
            id,
            mut request,
            tab,
            sign_in,
            reply,
        } = event
        else {
            panic!("not a host key question");
        };
        let ca = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
        let ca = HostKeyFingerprint::from_key(ca.public_key());
        request.covering_cas = vec![ca];
        let mut queue = PromptQueue::default();
        queue.on_hub(HubEvent::HostKey {
            id,
            request,
            tab,
            sign_in,
            reply,
        });
        let texts = crate::credential_origin::probe::texts(queue.view().expect("dialog shown"));
        assert!(
            texts
                .iter()
                .any(|line| line.contains(&ca.to_string()) && line.contains("router port 22")),
            "{texts:?}"
        );

        queue.update(Message::HostKey(HostKeyPromptResponse::AcceptOnce));
        assert_eq!(queue.len(), 1, "no answer before the confirmation");
        queue.update(Message::HostKeyConfirmed(true));
        queue.update(Message::HostKeyConfirmed(false));
        queue.update(Message::HostKey(HostKeyPromptResponse::AcceptAndStore));
        assert_eq!(queue.len(), 1, "the confirmation was cleared again");
        queue.update(Message::HostKeyConfirmed(true));
        queue.update(Message::HostKey(HostKeyPromptResponse::AcceptOnce));
        assert!(queue.is_empty());
        assert_eq!(
            bounded(decision).await.expect("task"),
            HostKeyDecision::Accept
        );
    }

    #[tokio::test]
    async fn rejecting_a_host_without_the_certificate_of_its_ca_needs_no_confirmation() {
        let (event, decision) = unknown_key().await;
        let HubEvent::HostKey {
            id,
            mut request,
            tab,
            sign_in,
            reply,
        } = event
        else {
            panic!("not a host key question");
        };
        request.covering_cas = vec![request.fingerprint];
        let mut queue = PromptQueue::default();
        queue.on_hub(HubEvent::HostKey {
            id,
            request,
            tab,
            sign_in,
            reply,
        });
        queue.update(Message::HostKey(HostKeyPromptResponse::Reject));
        assert!(queue.is_empty());
        assert!(matches!(
            bounded(decision).await.expect("task"),
            HostKeyDecision::Reject { .. }
        ));
    }
}
