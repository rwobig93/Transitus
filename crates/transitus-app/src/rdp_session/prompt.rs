//! The RDP connect dialogs: the account (user name, and the password when no vault credential
//! supplies it) and untrusted server certificates (7-2).
//!
//! # Security
//!
//! Certificate decisions are the user's alone: nothing is answered on their behalf, a prompt
//! whose session went away is withdrawn (its reply is closed), and a *changed* certificate
//! (7-15) gets its own prompt with the previous and the presented fingerprint side by side,
//! "Close" first and "Update and connect" never the default, and no trust-once. A typed
//! password becomes a `Secret` on submit and the draft is zeroized whenever the dialog ends.
//! Certificate names come from the server and are shown as plain text, control characters
//! removed.
//!
//! # Keyboard
//!
//! Every dialog can be answered without a mouse (the contract is in `dialogs`). The account
//! dialog starts with focus on the user name, a certificate question on Reject (Close for a
//! changed certificate). On a certificate question Escape rejects from any focus and Enter
//! presses only the focused button (nothing focused, nothing happens), so accepting means moving
//! focus to an accept button and pressing it; the account dialog's Enter connects and Escape
//! cancels.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use iced::widget::{column, container, row, space, text};
use iced::{Element, Font, Length};
use tokio::sync::oneshot;
use transitus_core::logging::Secret;
use transitus_rdp::{TrustDecision, TrustProblem, UntrustedCertificate};
use zeroize::Zeroizing;

use super::RdpTarget;
use super::monitor_picker::{self, MonitorPicker};
use crate::dialogs::ModalKeys;
use crate::dialogs::home::DialogOwner;
use crate::session::status_bar::clean_remote_text;
use crate::strings;
use crate::style;
use crate::widgets::key_button::key_button;
use crate::workspace::TabId;

/// The dialog's width.
const DIALOG_WIDTH: f32 = 640.0;
/// Id of the first input of the dialog, for focusing it.
pub const INPUT_ID: &str = "rdp-prompt-input";
/// Longest certificate name shown, in characters.
const MAX_NAME: usize = 300;

/// The one-shot answer to a certificate question, cloneable so it can travel in a message.
#[derive(Clone)]
pub struct TrustReply(Arc<Mutex<Option<oneshot::Sender<TrustDecision>>>>);

impl fmt::Debug for TrustReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TrustReply")
    }
}

impl TrustReply {
    pub fn new(sender: oneshot::Sender<TrustDecision>) -> Self {
        Self(Arc::new(Mutex::new(Some(sender))))
    }

    /// Answers; false when already answered or nobody waits any more.
    fn send(&self, decision: TrustDecision) -> bool {
        let sender = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        sender.is_some_and(|sender| sender.send(decision).is_ok())
    }

    /// Whether the session stopped waiting (it was closed).
    fn is_closed(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_none_or(oneshot::Sender::is_closed)
    }
}

/// A certificate question from a session thread.
#[derive(Clone, Debug)]
pub struct TrustAsk {
    pub certificate: UntrustedCertificate,
    pub reply: TrustReply,
    /// The tab whose session asks.
    pub tab: TabId,
}

/// What the account dialog completes: connect `target`, into `tab` when it exists already.
#[derive(Clone, Debug)]
pub struct AccountRequest {
    pub target: RdpTarget,
    pub tab: Option<TabId>,
    /// Whether the password has to be typed (no vault credential for it).
    pub needs_password: bool,
    /// 7-12: the session signs in with its smart card at the server's screen, so neither a
    /// password nor a user name is needed.
    pub card_sign_in: bool,
}

enum Pending {
    Account {
        request: AccountRequest,
        username: String,
        /// Wiped when the dialog ends (12-4).
        password: Zeroizing<String>,
        /// 7-3: a tab or monitors.
        monitors: MonitorPicker,
    },
    Trust {
        ask: TrustAsk,
    },
    Notice(String),
}

#[derive(Clone)]
pub enum Message {
    Username(String),
    /// The typed password: never printed, see `Debug`.
    Password(String),
    Submit,
    Cancel,
    Trust(TrustDecision),
    Dismiss,
    /// The monitor choice of the account dialog (7-3).
    Monitors(monitor_picker::Message),
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Username(name) => f.debug_tuple("Username").field(name).finish(),
            Self::Password(_) => f.write_str("Password(<redacted>)"),
            Self::Submit => f.write_str("Submit"),
            Self::Cancel => f.write_str("Cancel"),
            Self::Trust(decision) => f.debug_tuple("Trust").field(decision).finish(),
            Self::Dismiss => f.write_str("Dismiss"),
            Self::Monitors(message) => f.debug_tuple("Monitors").field(message).finish(),
        }
    }
}

/// What the dialog asks the session integration to do.
pub enum Outcome {
    None,
    /// The dialog was answered and the next one is now on screen: focus its first control.
    Focus,
    /// The account dialog of an existing tab was cancelled.
    Cancelled {
        request: Box<AccountRequest>,
    },
    Connect {
        request: Box<AccountRequest>,
        username: String,
        /// `None` when the vault supplies it.
        password: Option<Secret<String>>,
        /// 7-3: where the desktop goes (`MonitorPicker::setup`) and the choice to remember.
        monitors: Box<MonitorPicker>,
    },
}

/// Pending dialogs in arrival order; the first one is shown.
#[derive(Default)]
pub struct PromptQueue {
    items: VecDeque<Pending>,
    /// Admin policy (7-16): a changed certificate cannot be updated.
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
    /// Whether no dialog is waiting.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Applies the admin policy that forbids accepting a changed certificate (7-16): the
    /// changed-certificate prompt then offers Close only.
    pub fn set_forbid_changed_update(&mut self, forbid: bool) {
        self.forbid_changed_update = forbid;
    }

    pub fn ask_account(
        &mut self,
        request: AccountRequest,
        username: String,
        monitors: MonitorPicker,
    ) {
        self.items.push_back(Pending::Account {
            request,
            username,
            password: Zeroizing::new(String::new()),
            monitors,
        });
    }

    /// The request of the account dialog shown first, if that is one.
    #[cfg(test)]
    pub fn account_request(&self) -> Option<&AccountRequest> {
        match self.items.front()? {
            Pending::Account { request, .. } => Some(request),
            _ => None,
        }
    }

    /// The username field of the account dialog shown first, if that is one.
    #[cfg(test)]
    pub fn account_username(&self) -> Option<&str> {
        match self.items.front()? {
            Pending::Account { username, .. } => Some(username),
            _ => None,
        }
    }

    pub fn ask_trust(&mut self, ask: TrustAsk) {
        self.items.push_back(Pending::Trust { ask });
    }

    pub fn notice(&mut self, text: String) {
        self.items.push_back(Pending::Notice(text));
    }

    /// The tabs a dialog waits on: an account dialog for an open tab, or a certificate
    /// question its session still waits for.
    pub fn tabs_waiting(&self) -> impl Iterator<Item = TabId> + '_ {
        self.items.iter().filter_map(|item| match item {
            Pending::Account { request, .. } => request.tab,
            Pending::Trust { ask } => (!ask.reply.is_closed()).then_some(ask.tab),
            Pending::Notice(_) => None,
        })
    }

    /// Who the dialog on screen is for; `None` while no dialog is shown.
    pub fn front_owner(&self) -> Option<DialogOwner> {
        Some(match self.items.front()? {
            Pending::Account { request, .. } => {
                request.tab.map_or(DialogOwner::Recent, DialogOwner::Tab)
            }
            Pending::Trust { ask } => DialogOwner::Tab(ask.tab),
            Pending::Notice(_) => DialogOwner::Recent,
        })
    }

    /// Whether a certificate question is queued.
    pub fn has_trust(&self) -> bool {
        self.items
            .iter()
            .any(|item| matches!(item, Pending::Trust { .. }))
    }

    /// Drops certificate questions nobody waits for any more (their session closed).
    pub fn prune(&mut self) {
        self.items.retain(|item| match item {
            Pending::Trust { ask, .. } => !ask.reply.is_closed(),
            _ => true,
        });
    }

    pub fn update(&mut self, message: Message) -> Outcome {
        self.prune();
        let waiting = self.items.len();
        let Some(front) = self.items.front_mut() else {
            return Outcome::None;
        };
        match (front, message) {
            (Pending::Account { username, .. }, Message::Username(value)) => *username = value,
            (Pending::Account { password, .. }, Message::Password(value)) => {
                // The old draft is wiped as it is replaced; the new text moves in unchanged.
                *password = Zeroizing::new(value);
            }
            (Pending::Account { monitors, .. }, Message::Monitors(message)) => {
                monitors.update(message);
            }
            (
                Pending::Account {
                    request, username, ..
                },
                Message::Submit,
            ) if username.trim().is_empty() && !request.card_sign_in => {}
            (Pending::Account { monitors, .. }, Message::Submit) if !monitors.is_ready() => {}
            (
                Pending::Account {
                    request,
                    username,
                    password,
                    monitors,
                },
                Message::Submit,
            ) => {
                let request = Box::new(request.clone());
                let username = username.trim().to_owned();
                let password = request
                    .needs_password
                    .then(|| Secret::new(std::mem::take(&mut **password)));
                let monitors = Box::new(monitors.clone());
                // Dropping the prompt zeroizes what is left of the draft.
                self.items.pop_front();
                return Outcome::Connect {
                    request,
                    username,
                    password,
                    monitors,
                };
            }
            (Pending::Trust { ask }, Message::Trust(decision)) => {
                // Accept-once is not allowed for a changed certificate (the TLS layer refuses
                // it too); answer what it counts as.
                // 7-16: under the admin policy neither is offered for a changed certificate.
                let decision = match (decision, &ask.certificate.problem) {
                    (TrustDecision::AcceptOnce, TrustProblem::Changed { .. }) => {
                        TrustDecision::Reject
                    }
                    (TrustDecision::AcceptAndRemember, TrustProblem::Changed { .. })
                        if self.forbid_changed_update =>
                    {
                        TrustDecision::Reject
                    }
                    (decision, _) => decision,
                };
                ask.reply.send(decision);
                self.items.pop_front();
            }
            (Pending::Trust { ask }, Message::Cancel) => {
                ask.reply.send(TrustDecision::Reject);
                self.items.pop_front();
            }
            (Pending::Account { .. }, Message::Cancel | Message::Dismiss) => {
                if let Some(Pending::Account { request, .. }) = self.items.pop_front()
                    && request.tab.is_some()
                {
                    return Outcome::Cancelled {
                        request: Box::new(request),
                    };
                }
            }
            (_, Message::Cancel | Message::Dismiss) => {
                self.items.pop_front();
            }
            _ => {}
        }
        // One was answered and another takes its place: the new dialog starts focused (the
        // widgets of the old one must not leave their focus behind on the new one).
        if self.items.len() < waiting && !self.items.is_empty() {
            Outcome::Focus
        } else {
            Outcome::None
        }
    }

    /// What Escape and Enter do on the dialog on screen. Escape backs out of every dialog and
    /// Enter does the dialog's default, but neither ever answers a certificate question with
    /// "accept": Escape rejects (Close on a changed certificate is a rejection too) and a
    /// certificate question has no Enter default, so Enter presses only the focused button and
    /// accepting means Tab to an accept button and pressing it.
    fn front_keys(&self) -> Option<ModalKeys<Message>> {
        Some(match self.items.front()? {
            Pending::Account { .. } => ModalKeys::new("account")
                .cancel(Message::Cancel)
                .default_action(Message::Submit),
            Pending::Trust { ask } => {
                let scope = match ask.certificate.problem {
                    TrustProblem::Unknown { .. } => "certificate",
                    TrustProblem::Changed { .. } => "changed-certificate",
                };
                ModalKeys::new(scope).cancel(Message::Trust(TrustDecision::Reject))
            }
            Pending::Notice(_) => ModalKeys::new("notice")
                .cancel(Message::Dismiss)
                .default_action(Message::Dismiss),
        })
    }

    pub fn view(&self) -> Option<Element<'_, Message>> {
        let body = match self.items.front()? {
            Pending::Account {
                request,
                username,
                password,
                monitors,
            } => account_view(request, username, password, monitors),
            Pending::Trust { ask } => trust_view(&ask.certificate, self.forbid_changed_update),
            Pending::Notice(notice) => column![
                text(notice.as_str()),
                row![
                    space::horizontal(),
                    key_button(text(strings::PROMPT_OK))
                        .id(INPUT_ID)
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
            .max_height(640)
            .style(style::card)
            .into();
        Some(self.front_keys()?.wrap(dialog))
    }
}

fn account_view<'a>(
    request: &'a AccountRequest,
    username: &'a str,
    password: &'a str,
    monitors: &'a MonitorPicker,
) -> Element<'a, Message> {
    let mut content = column![
        text(strings::RDP_ACCOUNT_TITLE).size(18),
        text(strings::rdp_account_intro(&request.target.endpoint())).size(13),
        style::text_field(strings::RDP_USERNAME_PLACEHOLDER, username)
            .id(INPUT_ID)
            .on_input(Message::Username)
            .on_submit(Message::Submit),
    ]
    .spacing(8);
    if request.needs_password {
        content = content.push(
            style::text_field(strings::RDP_PASSWORD_PLACEHOLDER, password)
                .secure(true)
                .on_input(Message::Password)
                .on_submit(Message::Submit),
        );
    } else if request.card_sign_in {
        content = content.push(text(strings::RDP_SMARTCARD_SIGN_IN_ACCOUNT).size(13));
    } else {
        content = content.push(text(strings::RDP_PASSWORD_FROM_VAULT).size(13));
    }
    if let Some(picker) = monitors.view() {
        content = content.push(picker.map(Message::Monitors));
    }
    let submit = key_button(text(strings::RDP_CONNECT));
    content
        .push(
            row![
                space::horizontal(),
                key_button(text(strings::PROMPT_CANCEL))
                    .style(style::button_secondary)
                    .on_press(Message::Cancel),
                if username.trim().is_empty() || !monitors.is_ready() {
                    submit
                } else {
                    submit.on_press(Message::Submit)
                },
            ]
            .spacing(8),
        )
        .into()
}

/// The buttons of the changed-certificate prompt, in display order and with what each answers.
/// Close comes first, is the primary button and has focus (Enter presses it, Escape answers it);
/// updating is never the default and there is no trust-once for a changed certificate.
const CHANGED_CHOICES: [(&str, TrustDecision); 2] = [
    (strings::IDENTITY_CHANGED_CLOSE, TrustDecision::Reject),
    (
        strings::IDENTITY_CHANGED_UPDATE,
        TrustDecision::AcceptAndRemember,
    ),
];

/// The only button left when the admin policy forbids accepting a changed identity (7-16).
const CHANGED_CHOICES_FORBIDDEN: [(&str, TrustDecision); 1] =
    [(strings::IDENTITY_CHANGED_CLOSE, TrustDecision::Reject)];

/// The buttons of the changed-certificate prompt: Close only when the policy forbids updating.
fn changed_choices(forbidden: bool) -> &'static [(&'static str, TrustDecision)] {
    if forbidden {
        &CHANGED_CHOICES_FORBIDDEN
    } else {
        &CHANGED_CHOICES
    }
}

/// What the changed-certificate prompt shows, control characters removed.
#[derive(Debug, PartialEq, Eq)]
struct ChangedText {
    title: String,
    previous: String,
    current: String,
    subject: String,
    issuer: String,
    expires: String,
}

impl ChangedText {
    /// `None` for an unknown certificate.
    fn of(certificate: &UntrustedCertificate) -> Option<Self> {
        let TrustProblem::Changed { pinned } = &certificate.problem else {
            return None;
        };
        let info = &certificate.info;
        let clean = |value: &str| clean_remote_text(value, MAX_NAME);
        Some(Self {
            title: strings::rdp_cert_changed_title(&clean(&info.endpoint)),
            previous: pinned.colon_hex(),
            current: info.fingerprint.colon_hex(),
            subject: strings::rdp_cert_subject(&clean(&info.subject)),
            issuer: strings::rdp_cert_issuer(&clean(&info.issuer)),
            expires: strings::rdp_cert_expires(&clean(&info.not_after)),
        })
    }
}

fn trust_view(certificate: &UntrustedCertificate, forbidden: bool) -> Element<'_, Message> {
    if let Some(changed) = ChangedText::of(certificate) {
        return changed_view(changed, forbidden);
    }
    let info = &certificate.info;
    let endpoint = clean_remote_text(&info.endpoint, MAX_NAME);
    let reason = match &certificate.problem {
        TrustProblem::Unknown { reason } => clean_remote_text(reason, MAX_NAME),
        TrustProblem::Changed { .. } => String::new(),
    };
    column![
        text(strings::RDP_CERT_UNKNOWN_TITLE).size(18),
        text(strings::rdp_cert_unknown_intro(&endpoint, &reason)),
        text(strings::rdp_cert_subject(&clean_remote_text(
            &info.subject,
            MAX_NAME
        ))),
        text(strings::rdp_cert_issuer(&clean_remote_text(
            &info.issuer,
            MAX_NAME
        ))),
        text(strings::rdp_cert_expires(&clean_remote_text(
            &info.not_after,
            MAX_NAME
        ))),
        text(strings::rdp_cert_fingerprint(&info.fingerprint.colon_hex()))
            .font(Font::MONOSPACE)
            .size(12),
        text(strings::RDP_CERT_VERIFY_ADVICE).size(13),
        row![
            space::horizontal(),
            // Reject has focus and is what Escape answers; it is also the emphasised button.
            // Accepting means moving focus to an accept button and pressing it.
            key_button(text(strings::RDP_CERT_REJECT))
                .id(INPUT_ID)
                .style(style::button_primary)
                .on_press(Message::Trust(TrustDecision::Reject)),
            key_button(text(strings::RDP_CERT_ACCEPT_ONCE))
                .style(style::button_secondary)
                .on_press(Message::Trust(TrustDecision::AcceptOnce)),
            key_button(text(strings::RDP_CERT_REMEMBER))
                .style(style::button_secondary)
                .on_press(Message::Trust(TrustDecision::AcceptAndRemember)),
        ]
        .spacing(8),
    ]
    .spacing(8)
    .into()
}

/// The changed-certificate prompt: the warning, both fingerprints side by side, the current
/// certificate's details, then Close and Update (Close only, with the policy message, when the
/// admin policy forbids accepting a changed identity, 7-16).
fn changed_view<'a>(shown: ChangedText, forbidden: bool) -> Element<'a, Message> {
    let fingerprint = |label: &'static str, value: String| {
        column![
            text(label).size(13),
            text(value).font(Font::MONOSPACE).size(12),
        ]
        .spacing(4)
        .width(Length::FillPortion(1))
    };
    let mut buttons = row![space::horizontal()].spacing(8);
    for (index, (label, decision)) in changed_choices(forbidden).iter().copied().enumerate() {
        let style = if index == 0 {
            style::button_primary
        } else {
            style::button_danger
        };
        let choice = key_button(text(label))
            .style(style)
            .on_press(Message::Trust(decision));
        // Close comes first: it is what has focus (updating is never the default).
        buttons = buttons.push(if index == 0 {
            choice.id(INPUT_ID)
        } else {
            choice
        });
    }
    let mut content = column![
        text(shown.title).size(18).style(text::danger),
        text(strings::IDENTITY_CHANGED_WARNING)
            .size(13)
            .style(text::danger),
        row![
            fingerprint(strings::IDENTITY_CHANGED_PREVIOUS, shown.previous),
            fingerprint(strings::IDENTITY_CHANGED_CURRENT, shown.current),
        ]
        .spacing(16),
        text(shown.subject).size(13),
        text(shown.issuer).size(13),
        text(shown.expires).size(13),
    ]
    .spacing(8);
    if forbidden {
        content = content.push(text(strings::CHANGED_IDENTITY_FORBIDDEN).size(13));
    }
    content.push(buttons).into()
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{RdpMonitorChoice, RdpSecurity};
    use transitus_rdp::{CertificateInfo, Fingerprint};

    use super::*;
    use crate::rdp_session::RdpKey;

    fn target() -> RdpTarget {
        RdpTarget {
            key: RdpKey::Quick {
                host: "win".into(),
                port: 3389,
                username: None,
            },
            title: "win".into(),
            host: "win".into(),
            port: 3389,
            security: RdpSecurity::Nla,
            credential: None,
            scale_percent: None,
            reconnect_attempts: 5,
            chain: None,
            tab_title: Default::default(),
            folder: None,
        }
    }

    fn certificate(problem: TrustProblem) -> UntrustedCertificate {
        UntrustedCertificate {
            info: CertificateInfo {
                endpoint: "win:3389".into(),
                fingerprint: Fingerprint::of(b"new"),
                subject: "CN=win\x1b[31m".into(),
                issuer: "CN=win".into(),
                not_after: "2030".into(),
            },
            problem,
        }
    }

    fn ask(problem: TrustProblem) -> (TrustAsk, oneshot::Receiver<TrustDecision>) {
        let (tx, rx) = oneshot::channel();
        (
            TrustAsk {
                certificate: certificate(problem),
                reply: TrustReply::new(tx),
                tab: TabId::test(1),
            },
            rx,
        )
    }

    #[test]
    fn the_account_dialog_needs_a_user_name_and_hands_over_the_password_once() {
        let mut queue = PromptQueue::default();
        queue.ask_account(
            AccountRequest {
                target: target(),
                tab: None,
                needs_password: true,
                card_sign_in: false,
            },
            String::new(),
            MonitorPicker::new(Vec::new(), &RdpMonitorChoice::default()),
        );
        assert!(matches!(queue.update(Message::Submit), Outcome::None));
        queue.update(Message::Username(r" CORP\alice ".into()));
        queue.update(Message::Password("hunter2".into()));

        let Outcome::Connect {
            username, password, ..
        } = queue.update(Message::Submit)
        else {
            panic!("a complete account connects");
        };
        assert_eq!(username, r"CORP\alice");
        assert_eq!(password.expect("typed").expose_secret(), "hunter2");
        assert!(queue.is_empty());
    }

    /// 12-4: the typed password is held in a wiping type and never printed.
    #[test]
    fn the_typed_password_is_zeroizing_and_never_shows_up_in_debug_output() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let printed = format!("{:?}", Message::Password("hunter2".into()));
        assert!(!printed.contains("hunter2"), "{printed}");

        let mut queue = PromptQueue::default();
        queue.ask_account(
            AccountRequest {
                target: target(),
                tab: None,
                needs_password: true,
                card_sign_in: false,
            },
            String::new(),
            MonitorPicker::new(Vec::new(), &RdpMonitorChoice::default()),
        );
        queue.update(Message::Password("hunter2".into()));
        let Some(Pending::Account { password, .. }) = queue.items.front() else {
            panic!("the account dialog is first");
        };
        assert_zeroize_on_drop(password);
        assert_eq!(password.as_str(), "hunter2");
    }

    /// 7-12: smart card sign-in asks for no password and needs no user name.
    #[test]
    fn smart_card_sign_in_connects_without_a_password_or_user_name() {
        let mut queue = PromptQueue::default();
        queue.ask_account(
            AccountRequest {
                target: target(),
                tab: None,
                needs_password: false,
                card_sign_in: true,
            },
            String::new(),
            MonitorPicker::new(Vec::new(), &RdpMonitorChoice::default()),
        );
        queue.update(Message::Password("typed anyway".into()));
        let Outcome::Connect {
            request,
            username,
            password,
            ..
        } = queue.update(Message::Submit)
        else {
            panic!("smart card sign-in connects without a user name");
        };
        assert!(request.card_sign_in);
        assert!(username.is_empty());
        assert!(password.is_none(), "no password is handed over");
    }

    #[test]
    fn the_account_dialog_hands_over_the_chosen_monitors() {
        let monitor = |name: &str, x: i32| transitus_display::Monitor {
            name: name.into(),
            x,
            y: 0,
            width: 1920,
            height: 1080,
            scale: 1.25,
            primary: x == 0,
        };
        let mut queue = PromptQueue::default();
        queue.ask_account(
            AccountRequest {
                target: target(),
                tab: None,
                needs_password: false,
                card_sign_in: false,
            },
            "alice".into(),
            MonitorPicker::new(
                vec![monitor("A", 0), monitor("B", 1920)],
                &RdpMonitorChoice::default(),
            ),
        );
        queue.update(Message::Monitors(monitor_picker::Message::OnMonitors(true)));
        for name in ["A", "B"] {
            queue.update(Message::Monitors(monitor_picker::Message::Select(
                name.to_owned(),
                false,
            )));
        }
        assert!(
            matches!(queue.update(Message::Submit), Outcome::None),
            "no monitor selected"
        );
        queue.update(Message::Monitors(monitor_picker::Message::Select(
            "B".to_owned(),
            true,
        )));

        let Outcome::Connect { monitors, .. } = queue.update(Message::Submit) else {
            panic!("connects");
        };
        let setup = monitors.setup().expect("monitors");
        assert_eq!(setup.layout.len(), 1);
        assert_eq!(setup.layout.primary().name, "B");
        assert_eq!(setup.placement_scale, 1.25);
        assert_ne!(monitors.choice(), RdpMonitorChoice::default());
    }

    #[test]
    fn an_unknown_certificate_is_answered_only_by_the_user() {
        let mut queue = PromptQueue::default();
        let (ask, mut rx) = ask(TrustProblem::Unknown {
            reason: "self-signed".into(),
        });
        queue.ask_trust(ask);
        queue.update(Message::Submit);
        assert!(rx.try_recv().is_err(), "enter does not accept");

        queue.update(Message::Trust(TrustDecision::AcceptOnce));

        assert_eq!(rx.try_recv(), Ok(TrustDecision::AcceptOnce));
        assert!(queue.is_empty());
    }

    #[test]
    fn the_changed_certificate_prompt_shows_both_fingerprints_and_maps_its_buttons() {
        let previous = Fingerprint::of(b"old");
        let changed = certificate(TrustProblem::Changed { pinned: previous });
        let shown = ChangedText::of(&changed).expect("a changed certificate");
        assert_eq!(shown.previous, previous.colon_hex());
        assert_eq!(shown.current, changed.info.fingerprint.colon_hex());
        assert_ne!(shown.previous, shown.current);
        assert!(shown.title.contains("win:3389") && shown.title.contains("changed"));
        assert!(!shown.subject.contains('\x1b'), "server text is cleaned");
        // Builds without panicking.
        let _ = trust_view(&changed, false);

        // Close first (the primary) answers Reject; only Update answers AcceptAndRemember;
        // there is no trust-once.
        assert_eq!(
            CHANGED_CHOICES,
            [
                (strings::IDENTITY_CHANGED_CLOSE, TrustDecision::Reject),
                (
                    strings::IDENTITY_CHANGED_UPDATE,
                    TrustDecision::AcceptAndRemember
                ),
            ]
        );
        assert_eq!(strings::IDENTITY_CHANGED_UPDATE, "Update and connect");
        assert_eq!(strings::IDENTITY_CHANGED_CLOSE, "Close");

        // An unknown certificate has no previous fingerprint and keeps its own prompt.
        let unknown = certificate(TrustProblem::Unknown { reason: "x".into() });
        assert!(ChangedText::of(&unknown).is_none());
        let _ = trust_view(&unknown, false);
    }

    #[test]
    fn the_policy_leaves_the_changed_certificate_prompt_with_close_and_the_policy_message() {
        assert_eq!(
            changed_choices(true),
            [(strings::IDENTITY_CHANGED_CLOSE, TrustDecision::Reject)],
            "no update option"
        );
        assert_eq!(changed_choices(false), CHANGED_CHOICES);
        let changed = certificate(TrustProblem::Changed {
            pinned: Fingerprint::of(b"old"),
        });
        // Builds without panicking, for a changed and (unaffected) an unknown certificate.
        let _ = trust_view(&changed, true);
        let _ = trust_view(
            &certificate(TrustProblem::Unknown { reason: "x".into() }),
            true,
        );
    }

    #[test]
    fn under_the_policy_a_stray_update_answer_for_a_changed_certificate_is_a_rejection() {
        let mut queue = PromptQueue::default();
        queue.set_forbid_changed_update(true);
        let (changed, mut rx) = ask(TrustProblem::Changed {
            pinned: Fingerprint::of(b"old"),
        });
        queue.ask_trust(changed);
        queue.update(Message::Trust(TrustDecision::AcceptAndRemember));
        assert_eq!(rx.try_recv(), Ok(TrustDecision::Reject));

        // An unknown certificate can still be remembered.
        let (unknown, mut rx) = ask(TrustProblem::Unknown { reason: "x".into() });
        queue.ask_trust(unknown);
        queue.update(Message::Trust(TrustDecision::AcceptAndRemember));
        assert_eq!(rx.try_recv(), Ok(TrustDecision::AcceptAndRemember));
    }

    #[test]
    fn a_changed_certificate_is_answered_by_close_or_update_and_never_by_accept_once() {
        for (decision, expected) in [
            (TrustDecision::Reject, TrustDecision::Reject),
            (
                TrustDecision::AcceptAndRemember,
                TrustDecision::AcceptAndRemember,
            ),
            (TrustDecision::AcceptOnce, TrustDecision::Reject),
        ] {
            let mut queue = PromptQueue::default();
            let (ask, mut rx) = ask(TrustProblem::Changed {
                pinned: Fingerprint::of(b"old"),
            });
            queue.ask_trust(ask);
            queue.update(Message::Submit);
            assert!(rx.try_recv().is_err(), "enter does not answer");

            queue.update(Message::Trust(decision));

            assert_eq!(rx.try_recv(), Ok(expected), "{decision:?}");
            assert!(queue.is_empty());
        }
    }

    #[test]
    fn cancelling_rejects_and_a_closed_session_withdraws_its_question() {
        let mut queue = PromptQueue::default();
        let (first, mut rx) = ask(TrustProblem::Unknown { reason: "x".into() });
        queue.ask_trust(first);
        queue.update(Message::Cancel);
        assert_eq!(rx.try_recv(), Ok(TrustDecision::Reject));

        let (second, rx) = ask(TrustProblem::Unknown { reason: "x".into() });
        queue.ask_trust(second);
        drop(rx);
        queue.prune();
        assert!(queue.is_empty());
    }

    // ---- keyboard (12-42) ----

    use iced::keyboard::key::Named;

    use crate::dialogs::keys::harness::{Ui, press, release};

    /// The messages as the names they debug-print to.
    fn names(messages: &[Message]) -> Vec<String> {
        messages.iter().map(|m| format!("{m:?}")).collect()
    }

    fn focus_id() -> String {
        Ui::<Message>::named(INPUT_ID)
    }

    fn escape() -> iced::Event {
        press(Named::Escape, false)
    }

    /// A queue with one certificate question and the receiver of its answer.
    fn trust_queue(
        problem: TrustProblem,
        forbid_update: bool,
    ) -> (PromptQueue, oneshot::Receiver<TrustDecision>) {
        let mut queue = PromptQueue::default();
        queue.set_forbid_changed_update(forbid_update);
        let (ask, rx) = ask(problem);
        queue.ask_trust(ask);
        (queue, rx)
    }

    fn unknown() -> TrustProblem {
        TrustProblem::Unknown { reason: "x".into() }
    }

    fn changed() -> TrustProblem {
        TrustProblem::Changed {
            pinned: Fingerprint::of(b"old"),
        }
    }

    #[test]
    fn an_unknown_certificate_is_rejected_by_enter_on_the_focused_reject_and_by_escape() {
        for (focused, keys) in [
            (true, "enter"),
            (true, "space"),
            (true, "escape"),
            (false, "escape"),
        ] {
            let (mut queue, mut rx) = trust_queue(unknown(), false);
            let sent = {
                let mut ui = Ui::new(queue.view().expect("dialog"));
                if focused {
                    ui.focus(INPUT_ID);
                    assert_eq!(ui.focused(), Some(focus_id()));
                }
                match keys {
                    "enter" => ui.tap(Named::Enter),
                    "space" => ui.tap(Named::Space),
                    _ => ui.send(&[escape()], None),
                }
            };
            assert_eq!(names(&sent), ["Trust(Reject)"], "{keys}, focused {focused}");
            for message in sent {
                queue.update(message);
            }
            assert_eq!(rx.try_recv(), Ok(TrustDecision::Reject));
        }
    }

    #[test]
    fn escape_rejects_a_certificate_from_every_focus() {
        for problem in [unknown(), changed()] {
            for tabs in [None, Some(0), Some(1), Some(2)] {
                let (mut queue, mut rx) = trust_queue(problem.clone(), false);
                let sent = {
                    let mut ui = Ui::new(queue.view().expect("dialog"));
                    if let Some(tabs) = tabs {
                        ui.focus(INPUT_ID);
                        for _ in 0..tabs {
                            ui.tab();
                        }
                    }
                    ui.send(&[escape()], None)
                };
                assert_eq!(names(&sent), ["Trust(Reject)"], "after {tabs:?} tabs");
                for message in sent {
                    queue.update(message);
                }
                assert_eq!(rx.try_recv(), Ok(TrustDecision::Reject));
            }
        }
    }

    #[test]
    fn enter_with_nothing_focused_does_nothing_on_a_certificate_question() {
        for problem in [unknown(), changed()] {
            let (queue, mut rx) = trust_queue(problem, false);
            let mut ui = Ui::new(queue.view().expect("dialog"));
            assert_eq!(ui.focused_position(), None, "nothing focused yet");
            assert!(ui.tap(Named::Enter).is_empty());
            drop(ui);
            assert!(rx.try_recv().is_err(), "the question is still open");

            // No Enter default exists to fall back on; Escape still rejects.
            let keys = queue.front_keys().expect("dialog shown");
            assert!(keys.default_message().is_none());
            assert!(keys.cancel_message().is_some());
        }
    }

    #[test]
    fn accepting_a_certificate_needs_focus_on_an_accept_button_and_a_press() {
        for (tabs, expected, answer) in [
            (1, "Trust(AcceptOnce)", TrustDecision::AcceptOnce),
            (
                2,
                "Trust(AcceptAndRemember)",
                TrustDecision::AcceptAndRemember,
            ),
        ] {
            let (mut queue, mut rx) = trust_queue(unknown(), false);
            let sent = {
                let mut ui = Ui::new(queue.view().expect("dialog"));
                ui.focus(INPUT_ID);
                for _ in 0..tabs {
                    ui.tab();
                }
                assert_eq!(ui.focused_position(), Some(tabs));
                ui.tap(Named::Enter)
            };
            assert_eq!(names(&sent), [expected]);
            for message in sent {
                queue.update(message);
            }
            assert_eq!(rx.try_recv(), Ok(answer));
        }
    }

    #[test]
    fn no_amount_of_enter_or_escape_accepts_a_certificate() {
        for problem in [unknown(), changed()] {
            let (queue, mut rx) = trust_queue(problem, false);
            let mut ui = Ui::new(queue.view().expect("dialog"));
            // Nothing focused: Enter sends nothing. On the focused Reject: only Reject.
            assert!(ui.tap(Named::Enter).is_empty());
            ui.focus(INPUT_ID);
            let mut all = ui.tap(Named::Enter);
            all.extend(ui.tap(Named::Enter));
            all.extend(ui.send(&[escape()], None));
            assert!(!all.is_empty());
            assert!(names(&all).iter().all(|m| m == "Trust(Reject)"), "{all:?}");
            assert!(rx.try_recv().is_err(), "nothing was applied here");
        }
    }

    #[test]
    fn a_changed_certificate_starts_on_close_and_updating_is_only_a_deliberate_press() {
        let (queue, _rx) = trust_queue(changed(), false);
        let mut ui = Ui::new(queue.view().expect("dialog"));
        ui.focus(INPUT_ID);
        assert_eq!(ui.focused(), Some(focus_id()));
        assert_eq!(ui.focused_position(), Some(0), "Close comes first");
        assert_eq!(names(&ui.tap(Named::Enter)), ["Trust(Reject)"]);
        ui.tab();
        assert_eq!(names(&ui.tap(Named::Enter)), ["Trust(AcceptAndRemember)"]);

        // Under the policy there is nothing to move to.
        let (queue, _rx) = trust_queue(changed(), true);
        let mut ui = Ui::new(queue.view().expect("dialog"));
        assert_eq!(ui.focusables().len(), 1, "Close only");
        ui.focus(INPUT_ID);
        assert_eq!(names(&ui.tap(Named::Enter)), ["Trust(Reject)"]);
    }

    #[test]
    fn an_enter_held_down_from_the_previous_dialog_cannot_answer_a_certificate() {
        let (mut queue, mut rx) = trust_queue(unknown(), false);
        let mut ui = Ui::new(queue.view().expect("dialog"));
        ui.focus(INPUT_ID);
        let mut events: Vec<iced::Event> = (0..20).map(|_| press(Named::Enter, true)).collect();
        events.push(release(Named::Enter));
        assert!(ui.send(&events, None).is_empty());
        drop(ui);
        assert!(rx.try_recv().is_err(), "the question is still open");
        assert!(!queue.is_empty());
        queue.update(Message::Cancel);
    }

    fn account_queue(needs_password: bool) -> PromptQueue {
        let mut queue = PromptQueue::default();
        queue.ask_account(
            AccountRequest {
                target: target(),
                tab: None,
                needs_password,
                card_sign_in: false,
            },
            "alice".into(),
            MonitorPicker::new(Vec::new(), &RdpMonitorChoice::default()),
        );
        queue
    }

    #[test]
    fn the_account_dialog_reaches_the_password_with_tab_and_connects_with_enter() {
        let queue = account_queue(true);
        let mut ui = Ui::new(queue.view().expect("dialog"));
        ui.focus(INPUT_ID);
        assert_eq!(ui.focused(), Some(focus_id()), "the user name has focus");
        assert_eq!(names(&ui.tap(Named::Enter)), ["Submit"]);
        ui.tab();
        assert_eq!(ui.focused_position(), Some(1), "the password field");
        assert_eq!(names(&ui.tap(Named::Enter)), ["Submit"]);
        ui.tab();
        assert_eq!(names(&ui.tap(Named::Enter)), ["Cancel"]);
        ui.tab();
        assert_eq!(names(&ui.tap(Named::Enter)), ["Submit"], "Connect");
        assert_eq!(names(&ui.send(&[escape()], None)), ["Cancel"]);
    }

    #[test]
    fn enter_connects_from_the_account_dialog_when_nothing_has_focus() {
        let mut queue = account_queue(false);
        let sent = Ui::new(queue.view().expect("dialog")).tap(Named::Enter);
        assert_eq!(names(&sent), ["Submit"]);
        let Outcome::Connect { username, .. } = queue.update(sent.into_iter().next().expect("one"))
        else {
            panic!("a complete account connects");
        };
        assert_eq!(username, "alice");
    }

    #[test]
    fn a_notice_is_dismissed_with_enter_or_escape_and_focuses_ok() {
        let mut queue = PromptQueue::default();
        queue.notice("no".into());
        let mut ui = Ui::new(queue.view().expect("dialog"));
        ui.focus(INPUT_ID);
        assert_eq!(ui.focused(), Some(focus_id()));
        assert_eq!(names(&ui.tap(Named::Enter)), ["Dismiss"]);
        assert_eq!(names(&ui.send(&[escape()], None)), ["Dismiss"]);
    }

    fn account_queue_for(tab: Option<TabId>) -> PromptQueue {
        let mut queue = PromptQueue::default();
        queue.ask_account(
            AccountRequest {
                target: target(),
                tab,
                needs_password: true,
                card_sign_in: false,
            },
            String::new(),
            MonitorPicker::new(Vec::new(), &RdpMonitorChoice::default()),
        );
        queue
    }

    #[test]
    fn cancelling_the_account_dialog_of_an_existing_tab_hands_the_request_back() {
        for message in [Message::Cancel, Message::Dismiss] {
            let mut queue = account_queue_for(Some(TabId::test(7)));
            let Outcome::Cancelled { request } = queue.update(message) else {
                panic!("a cancelled account dialog of a tab is reported");
            };
            assert_eq!(request.tab, Some(TabId::test(7)));
            assert!(queue.is_empty());
        }
    }

    #[test]
    fn cancelling_an_account_dialog_without_a_tab_reports_nothing() {
        let mut queue = account_queue_for(None);
        assert!(matches!(queue.update(Message::Cancel), Outcome::None));
        assert!(queue.is_empty());
    }

    #[test]
    fn answering_a_dialog_with_another_waiting_asks_for_focus_on_the_next() {
        let mut queue = PromptQueue::default();
        let (first, _rx1) = ask(unknown());
        let (second, _rx2) = ask(unknown());
        queue.ask_trust(first);
        queue.ask_trust(second);

        assert!(matches!(queue.update(Message::Cancel), Outcome::Focus));
        assert!(
            matches!(queue.update(Message::Cancel), Outcome::None),
            "nothing is left to focus"
        );
        assert!(matches!(queue.update(Message::Cancel), Outcome::None));
    }

    #[test]
    fn a_new_kind_of_dialog_does_not_inherit_focus_from_the_one_before() {
        let (mut queue, _rx) = trust_queue(unknown(), false);
        queue.notice("next".into());
        let mut ui = Ui::new(queue.view().expect("dialog"));
        ui.focus(INPUT_ID);
        let cache = ui.into_cache();
        queue.update(Message::Cancel);
        let mut ui = Ui::rebuild(queue.view().expect("notice"), cache);
        assert_eq!(ui.focused(), None, "until the app focuses the new dialog");
        assert!(ui.tap(Named::Space).is_empty());
    }
}
