//! Interactive prompts of the connect flow, as modal dialogs: authentication input (password,
//! keyboard-interactive, key passphrase, PIN, security key touch; 5-1/5-13/5-14), first-seen
//! host keys (TOFU) and changed host keys with the out-of-band override (5-2), and the
//! username the session model does not store yet.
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

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use iced::widget::{button, column, container, row, scrollable, space, text, text_input};
use iced::{Element, Font, Length};
use tokio::sync::{mpsc, oneshot};
use transitus_core::logging::Secret;
use transitus_ssh::BoxFuture;
use transitus_ssh::hostkey::{
    ChangedHostKey, HostKeyPromptRequest, HostKeyPromptResponse, HostKeyPrompter,
};
use transitus_ssh::prompt::{AuthPrompter, PromptKind, PromptRequest, PromptResponse};
use zeroize::Zeroizing;

use super::spec::ConnectSpec;
use super::status_bar::clean_remote_text;
use crate::strings;
use crate::workspace::TabId;

/// Longest server-supplied prompt text shown, in characters.
const MAX_PROMPT_TEXT: usize = 2000;
/// The dialog's width.
const DIALOG_WIDTH: f32 = 520.0;
/// Id of the first input of the prompt on screen, for focusing it.
pub const PROMPT_INPUT_ID: &str = "session-prompt-input";

/// Identifies one prompt.
pub type PromptId = u64;

/// A one-shot answer channel that can travel inside a (cloneable) message.
pub struct Reply<T>(Arc<Mutex<Option<oneshot::Sender<T>>>>);

impl<T> Clone for Reply<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> fmt::Debug for Reply<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Reply")
    }
}

impl<T> Reply<T> {
    fn new(sender: oneshot::Sender<T>) -> Self {
        Self(Arc::new(Mutex::new(Some(sender))))
    }

    /// Answers; false when already answered or nobody waits any more.
    pub fn send(&self, value: T) -> bool {
        let sender = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        sender.is_some_and(|sender| sender.send(value).is_ok())
    }

    /// Whether the asking side stopped waiting (or the answer was given).
    pub fn is_closed(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_none_or(oneshot::Sender::is_closed)
    }
}

/// What the connection tasks ask the UI.
#[derive(Clone, Debug)]
pub enum HubEvent {
    Auth {
        id: PromptId,
        request: Box<PromptRequest>,
        reply: Reply<PromptResponse>,
    },
    HostKey {
        id: PromptId,
        request: Box<HostKeyPromptRequest>,
        reply: Reply<HostKeyPromptResponse>,
    },
    /// A connection was refused because the host key changed (a notice; nothing waits).
    HostKeyChanged(Box<ChangedHostKey>),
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

    /// Sends `event` (built around a fresh id and reply) and waits for the answer. `closed`
    /// is the answer when the UI is gone or drops the prompt unanswered.
    async fn ask<T>(&self, event: impl FnOnce(PromptId, Reply<T>) -> HubEvent, closed: T) -> T {
        let id = self.id();
        let (sender, receiver) = oneshot::channel();
        if self.tx.send(event(id, Reply::new(sender))).is_err() {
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
}

impl AuthPrompter for PromptHub {
    fn prompt<'a>(&'a self, request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse> {
        Box::pin(self.ask(
            |id, reply| HubEvent::Auth {
                id,
                request: Box::new(request.clone()),
                reply,
            },
            PromptResponse::Cancelled,
        ))
    }
}

impl HostKeyPrompter for PromptHub {
    fn confirm_new_host_key<'a>(
        &'a self,
        request: &'a HostKeyPromptRequest,
    ) -> BoxFuture<'a, HostKeyPromptResponse> {
        Box::pin(self.ask(
            |id, reply| HubEvent::HostKey {
                id,
                request: Box::new(request.clone()),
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

/// One pending dialog.
enum Pending {
    Auth {
        id: PromptId,
        request: Box<PromptRequest>,
        /// Typed answers (passwords, PINs); wiped when the prompt ends (12-4).
        answers: Vec<Zeroizing<String>>,
        reply: Reply<PromptResponse>,
    },
    HostKey {
        id: PromptId,
        request: Box<HostKeyPromptRequest>,
        reply: Reply<HostKeyPromptResponse>,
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
            Self::Changed { .. } | Self::Username { .. } | Self::Notice { .. } => false,
        }
    }

    fn id(&self) -> Option<PromptId> {
        match self {
            Self::Auth { id, .. } | Self::HostKey { id, .. } => Some(*id),
            _ => None,
        }
    }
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
    /// Admin policy (7-16): a changed host key cannot be overridden.
    forbid_changed_update: bool,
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

    /// Applies the admin policy that forbids accepting a changed host key (7-16): the
    /// changed-host-key dialog then offers Close only and never starts an override (the
    /// verifier refuses one too).
    pub fn set_forbid_changed_update(&mut self, forbid: bool) {
        self.forbid_changed_update = forbid;
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Takes in an event from the hub. Returns [`Outcome::Focus`] when it put a new dialog on
    /// screen.
    pub fn on_hub(&mut self, event: HubEvent) -> Outcome {
        let was_empty = self.first_id();
        match event {
            HubEvent::Auth { id, request, reply } => {
                let answers = request
                    .fields
                    .iter()
                    .map(|_| Zeroizing::new(String::new()))
                    .collect();
                self.push(Pending::Auth {
                    id,
                    request,
                    answers,
                    reply,
                });
            }
            HubEvent::HostKey { id, request, reply } => {
                self.push(Pending::HostKey { id, request, reply });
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
            (Pending::HostKey { reply, .. }, Message::HostKey(answer)) => {
                reply.send(answer);
                (true, Outcome::Nothing)
            }
            (Pending::HostKey { reply, .. }, Message::Cancel) => {
                reply.send(HostKeyPromptResponse::Reject);
                (true, Outcome::Nothing)
            }
            (Pending::Changed { typed, .. }, Message::Input(_, value)) => {
                *typed = value;
                (false, Outcome::Nothing)
            }
            (
                Pending::Changed {
                    change,
                    typed,
                    busy,
                    result,
                },
                Message::Override | Message::Submit,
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
                let spec = (**spec).clone().with_username(input.trim());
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
            Pending::HostKey { request, .. } => host_key_view(request),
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
                    button(text(strings::PROMPT_OK)).on_press(Message::Dismiss)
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
        Some(
            container(scrollable(content))
                .padding(16)
                .max_width(DIALOG_WIDTH)
                .max_height(600)
                .style(container::rounded_box)
                .into(),
        )
    }
}

fn plain(input: &str) -> String {
    // Keep line breaks of multi-line instructions; everything else goes through the cleaner.
    input
        .lines()
        .map(|line| clean_remote_text(line, MAX_PROMPT_TEXT))
        .collect::<Vec<_>>()
        .join("\n")
}

fn auth_view<'a>(
    request: &'a PromptRequest,
    answers: &'a [Zeroizing<String>],
) -> Element<'a, Message> {
    let mut content = column![
        text(strings::prompt_auth_title(&request.kind)).size(18),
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
        let mut input = text_input(strings::PROMPT_ANSWER_PLACEHOLDER, answer)
            .secure(!field.echo)
            .on_input(move |value| Message::Input(index, value))
            .on_submit(Message::Submit);
        if index == 0 {
            input = input.id(PROMPT_INPUT_ID);
        }
        content = content.push(column![text(plain(&field.text)), input].spacing(4));
    }
    let touch = matches!(request.kind, PromptKind::Touch { .. });
    let mut buttons = row![space::horizontal()].spacing(8);
    buttons = buttons.push(
        button(text(strings::PROMPT_CANCEL))
            .style(button::secondary)
            .on_press(Message::Cancel),
    );
    if !touch {
        buttons = buttons.push(button(text(strings::PROMPT_SUBMIT)).on_press(Message::Submit));
    }
    content.push(buttons).into()
}

fn host_key_view(request: &HostKeyPromptRequest) -> Element<'_, Message> {
    let mut content = column![
        text(strings::HOSTKEY_UNKNOWN_TITLE).size(18),
        text(strings::hostkey_unknown_intro(
            &clean_remote_text(&request.host, 255),
            request.port
        )),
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
    content = content.push(text(strings::HOSTKEY_VERIFY_ADVICE).size(13));
    content
        .push(
            row![
                space::horizontal(),
                button(text(strings::HOSTKEY_REJECT))
                    .style(button::secondary)
                    .on_press(Message::HostKey(HostKeyPromptResponse::Reject)),
                button(text(strings::HOSTKEY_ACCEPT_ONCE))
                    .style(button::secondary)
                    .on_press(Message::HostKey(HostKeyPromptResponse::AcceptOnce)),
                button(text(strings::HOSTKEY_ACCEPT_STORE))
                    .on_press(Message::HostKey(HostKeyPromptResponse::AcceptAndStore)),
            ]
            .spacing(8),
        )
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
        text(strings::HOSTKEY_CHANGED_TITLE)
            .size(18)
            .style(text::danger),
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
        // 7-16: no fingerprint entry and no override button, only the reason and Close.
        return content
            .push(text(strings::CHANGED_IDENTITY_FORBIDDEN).size(13))
            .push(
                row![
                    space::horizontal(),
                    button(text(strings::PROMPT_CLOSE)).on_press(Message::Dismiss),
                ]
                .spacing(8),
            )
            .into();
    }
    content = content.push(text(strings::HOSTKEY_OVERRIDE_ADVICE).size(13));
    let mut input = text_input(strings::HOSTKEY_OVERRIDE_PLACEHOLDER, typed)
        .id(PROMPT_INPUT_ID)
        .font(Font::MONOSPACE);
    if !busy {
        input = input
            .on_input(|value| Message::Input(0, value))
            .on_submit(Message::Override);
    }
    content = content.push(input);
    match result {
        Some(Ok(done)) => content = content.push(text(done.as_str())),
        Some(Err(refused)) => content = content.push(text(refused.as_str()).style(text::danger)),
        None => {}
    }
    let override_button = button(text(strings::HOSTKEY_OVERRIDE)).style(button::danger);
    let override_button = if busy || typed.trim().is_empty() {
        override_button
    } else {
        override_button.on_press(Message::Override)
    };
    content
        .push(
            row![
                space::horizontal(),
                button(text(strings::PROMPT_CLOSE))
                    .style(button::secondary)
                    .on_press(Message::Dismiss),
                override_button,
            ]
            .spacing(8),
        )
        .into()
}

fn username_view<'a>(spec: &'a ConnectSpec, input: &'a str) -> Element<'a, Message> {
    let submit = button(text(strings::PROMPT_CONNECT));
    let submit = if input.trim().is_empty() {
        submit
    } else {
        submit.on_press(Message::Submit)
    };
    column![
        text(strings::prompt_username_title(&spec.title)).size(18),
        text(strings::PROMPT_USERNAME_HINT).size(13),
        text_input(strings::PROMPT_USERNAME_PLACEHOLDER, input)
            .id(PROMPT_INPUT_ID)
            .on_input(|value| Message::Input(0, value))
            .on_submit(Message::Submit),
        row![
            space::horizontal(),
            button(text(strings::PROMPT_CANCEL))
                .style(button::secondary)
                .on_press(Message::Cancel),
            submit,
        ]
        .spacing(8),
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
                host: "h".into(),
                port: 22,
            },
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

    /// 12-4: the typed answers are held in wiping types.
    #[test]
    fn typed_answers_are_held_in_zeroizing_buffers() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &[T]) {}
        let (reply, _answer) = oneshot::channel();
        let mut queue = PromptQueue::default();
        queue.on_hub(HubEvent::Auth {
            id: 1,
            request: Box::new(password_request()),
            reply: Reply::new(reply),
        });
        queue.update(Message::Input(0, "hunter2".into()));
        let Some((_, Pending::Auth { answers, .. })) = queue.items.front() else {
            panic!("the auth dialog is first");
        };
        assert_zeroize_on_drop(answers);
        assert_eq!(answers[0].as_str(), "hunter2");
    }
}
