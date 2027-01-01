//! Interactive prompts of the connect flow, as modal dialogs: authentication input (password,
//! keyboard-interactive, key passphrase, PIN, security key touch; the SSH client, FIDO and smart card auth),
//! the sign-in choice of a session without a credential ([`sign_in_method`]), first-seen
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
//! answers live in [`SecretField`]s, go into `Secret` when submitted and are zeroized when the
//! prompt ends; iced is given only bullets unless the server asks for an answer to be echoed.
//! Nothing here logs answers.
//! Host key decisions are the verifier's: a changed key is only a notice here, and the
//! override needs the new fingerprint typed in after checking it out of band.
//!
//! # Keyboard
//!
//! Every prompt can be answered without a mouse (the contract is in `dialogs`). Left and Right
//! move focus between the buttons of a row (not past its ends) like Tab and Shift+Tab. A new dialog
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
mod credential_entry;
mod key_history;
mod origin;
mod sign_in;
mod sign_in_method;

use std::collections::VecDeque;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use iced::widget::{column, container, text};
use iced::{Element, Font, Length};
use tokio::sync::{mpsc, oneshot};
use transitus_core::logging::Secret;
use transitus_ftp::TrustDecision;
use transitus_ssh::BoxFuture;
use transitus_ssh::hostkey::{
    ChangedHostKey, HostKeyPromptRequest, HostKeyPromptResponse, HostKeyPrompter,
};
use transitus_ssh::prompt::{
    AuthPrompter, KeyFileAnswer, PromptKind, PromptRequest, PromptResponse, TrustedX11Request,
};
use transitus_ssh::x11::TRUSTED_PROMPT_TIMEOUT;

pub use self::certificate::CertificateRequest;
pub use self::credential_entry::{
    CredentialEntry, EnteredCredential, EntryCommands, EntryMessage, EntryMethod, SavedCredentials,
};
pub use self::key_history::KeyFileHistory;
use self::origin::PromptOrigin;
pub use self::origin::{TabPrompter, TabVerifier, TunnelWarnings};
pub use self::sign_in::NotedVerifier;
use self::sign_in::SignInNote;
use super::spec::ConnectSpec;
use super::status_bar::clean_remote_text;
use crate::dialogs::ModalKeys;
use crate::dialogs::secret_field::SecretField;
use crate::import_export::picker::FileRequest;
use crate::remote_prompt::{self, Reply};
use crate::session_lock::VaultSlot;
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

/// One pending dialog. `tab` on the connection prompts is the tab that asked, when known.
enum Pending {
    Auth {
        id: PromptId,
        request: Box<PromptRequest>,
        tab: Option<TabId>,
        /// Typed answers (passwords, PINs); wiped when the prompt ends.
        answers: Vec<SecretField>,
        /// The method choice and key file of a sign-in prompt.
        sign_in: Option<Box<CredentialEntry>>,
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
    /// An edit of the entry of a sign-in prompt (may hold a secret: never printed, see `Debug`).
    Entry(EntryMessage),
    /// Show the file dialog for the key file of sign-in prompt `PromptId`; the app answers
    /// with [`Message::KeyPicked`].
    BrowseKey(PromptId),
    /// The file dialog's answer for sign-in prompt `PromptId` (`None` when cancelled).
    KeyPicked(PromptId, Option<PathBuf>),
    /// Show the vault's unlock dialog for the saved credentials of a sign-in prompt; the app
    /// answers with [`PromptQueue::refresh_saved`].
    Unlock,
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
    /// Copy the text of the notice on screen, which stays open.
    CopyNotice,
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(index, _) => write!(f, "Input({index}, <redacted>)"),
            Self::Entry(edit) => write!(f, "Entry({edit:?})"),
            Self::BrowseKey(id) => write!(f, "BrowseKey({id})"),
            Self::KeyPicked(id, path) => write!(f, "KeyPicked({id}, {})", path.is_some()),
            Self::Unlock => f.write_str("Unlock"),
            Self::Submit => f.write_str("Submit"),
            Self::Cancel => f.write_str("Cancel"),
            Self::HostKey(answer) => write!(f, "HostKey({answer:?})"),
            Self::HostKeyConfirmed(on) => write!(f, "HostKeyConfirmed({on})"),
            Self::TrustedX11(allow) => write!(f, "TrustedX11({allow})"),
            Self::Certificate(decision) => write!(f, "Certificate({decision:?})"),
            Self::Override => f.write_str("Override"),
            Self::Dismiss => f.write_str("Dismiss"),
            Self::CopyNotice => f.write_str("CopyNotice"),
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
    /// Put this text on the clipboard.
    Copy(String),
}

/// The pending prompts, first one shown. See the module docs.
#[derive(Default)]
pub struct PromptQueue {
    /// Each prompt with the sequence number it arrived with.
    items: VecDeque<(u64, Pending)>,
    next_seq: u64,
    /// Admin policy: a changed host key cannot be overridden.
    forbid_changed_update: bool,
    /// The key files signed in with at sign-in prompts, offered by the next ones.
    key_history: KeyFileHistory,
    /// The vault the Saved choice of a sign-in prompt lists.
    vault: VaultSlot,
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

    /// Uses `history` (the saved one) for the key files of sign-in prompts.
    pub fn set_key_history(&mut self, history: KeyFileHistory) {
        self.key_history = history;
    }

    /// Offers the credentials of `vault` at sign-in prompts.
    pub fn set_vault(&mut self, vault: VaultSlot) {
        self.vault = vault;
    }

    /// The key files signed in with at sign-in prompts.
    #[cfg(test)]
    pub fn key_history(&self) -> &KeyFileHistory {
        &self.key_history
    }

    /// The file dialog Browse on sign-in prompt `id` opens; `None` once the prompt is gone.
    pub fn key_file_request(&self, id: PromptId) -> Option<FileRequest> {
        self.items.iter().find_map(|(_, item)| match item {
            Pending::Auth {
                id: asked,
                sign_in: Some(entry),
                ..
            } if *asked == id => Some(entry.file_request()),
            _ => None,
        })
    }

    /// Lists `saved` at every sign-in prompt, as the vault stands now; what was typed stays.
    pub fn refresh_saved(&mut self, saved: &SavedCredentials) {
        for (_, item) in &mut self.items {
            if let Pending::Auth {
                sign_in: Some(entry),
                ..
            } = item
            {
                entry.set_saved(saved.clone());
            }
        }
    }

    /// Takes the file dialog's answer into sign-in prompt `id`, wherever it is in the queue.
    fn key_picked(&mut self, id: PromptId, path: Option<PathBuf>) {
        let Some(path) = path else {
            return;
        };
        for (_, item) in &mut self.items {
            if let Pending::Auth {
                id: asked,
                sign_in: Some(entry),
                ..
            } = item
                && *asked == id
            {
                entry.picked(&path);
            }
        }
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
                    .map(|_| SecretField::default())
                    .collect();
                let sign_in = sign_in_method::entry_of(
                    &request,
                    &self.key_history,
                    self.vault.get().as_deref(),
                );
                self.push(Pending::Auth {
                    id,
                    request,
                    tab,
                    answers,
                    sign_in,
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
        // The file dialog answers after a while: the prompt may no longer be in front.
        if let Message::KeyPicked(id, path) = message {
            self.key_picked(id, path);
            return Outcome::Nothing;
        }
        let Some((_, front)) = self.items.front_mut() else {
            return Outcome::Nothing;
        };
        let (done, outcome) = match (front, message) {
            (
                Pending::Auth {
                    sign_in: Some(entry),
                    ..
                },
                Message::Entry(edit),
            ) => {
                entry.update(edit);
                (false, Outcome::Nothing)
            }
            (
                Pending::Auth {
                    sign_in: Some(entry),
                    reply,
                    request,
                    ..
                },
                Message::Submit,
            ) => match entry.take() {
                Some(EnteredCredential::KeyFile {
                    path,
                    mut passphrase,
                    ..
                }) => {
                    // Recorded when submitted: whether the server takes the key is only known
                    // to the connection.
                    self.key_history.record(&path.to_string_lossy());
                    let passphrase = (!passphrase.is_empty())
                        .then(|| Secret::new(std::mem::take(&mut *passphrase)));
                    reply.send(PromptResponse::KeyFile(KeyFileAnswer { path, passphrase }));
                    (true, Outcome::Nothing)
                }
                Some(EnteredCredential::Password {
                    username,
                    mut password,
                }) => {
                    let password = Secret::new(std::mem::take(&mut *password));
                    // The account of a protocol outside SSH answers its user name and password.
                    let answers = if matches!(request.kind, PromptKind::Account) {
                        vec![Secret::new(username), password]
                    } else {
                        vec![password]
                    };
                    reply.send(PromptResponse::Answers(answers));
                    (true, Outcome::Nothing)
                }
                Some(EnteredCredential::Saved(credential)) => {
                    reply.send(PromptResponse::Credential(credential));
                    (true, Outcome::Nothing)
                }
                // An invalid entry waits.
                None => (false, Outcome::Nothing),
            },
            (Pending::Auth { answers, .. }, Message::Input(index, value)) => {
                if let Some(answer) = answers.get_mut(index) {
                    answer.set(value);
                }
                (false, Outcome::Nothing)
            }
            (Pending::Auth { answers, reply, .. }, Message::Submit) => {
                let secrets = answers.iter_mut().map(SecretField::take).collect();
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
            (Pending::Notice { text }, Message::CopyNotice) => (false, Outcome::Copy(text.clone())),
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
                id,
                request,
                sign_in: Some(entry),
                ..
            } => sign_in_method::view(*id, request, entry),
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
            Pending::Notice { text: notice } => remote_prompt::notice(
                notice,
                PROMPT_INPUT_ID,
                Message::CopyNotice,
                Message::Dismiss,
            ),
        };
        let mut content = column![body].spacing(8);
        if self.items.len() > 1 {
            content =
                content.push(text(strings::prompt_more_waiting(self.items.len() - 1)).size(12));
        }
        let dialog: Element<'_, Message> = container(style::scroll_form(content))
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

fn auth_view<'a>(request: &'a PromptRequest, answers: &'a [SecretField]) -> Element<'a, Message> {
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
        let mut input = if field.echo {
            answer.plain(strings::PROMPT_ANSWER_PLACEHOLDER)
        } else {
            answer.masked(strings::PROMPT_ANSWER_PLACEHOLDER)
        }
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
mod tests;
