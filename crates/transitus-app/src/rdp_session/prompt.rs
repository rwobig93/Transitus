//! The RDP connect dialogs: the account (user name, and the password when no vault credential
//! supplies it; the RD Gateway account when the gateway needs one typed) and untrusted server
//! and RD Gateway certificates. A gateway certificate question says it is the gateway's.
//!
//! # Security
//!
//! Certificate decisions are the user's alone, with the rules every remote desktop identity
//! question shares (`remote_prompt`): a prompt whose session went away is withdrawn (its reply
//! is closed), and a *changed* certificate gets its own prompt with the previous and the
//! presented fingerprint side by side, "Close" first and "Update and connect" never the default,
//! and no trust-once. A typed password (the server's or the gateway's) becomes a `Secret` on
//! submit; until then it lives, like a security key PIN, in a [`SecretField`] that is drawn from
//! bullets only and wiped whenever the dialog ends. Certificate names come from the server and are
//! shown as plain text, control characters removed.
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
use std::time::Instant;

use iced::Element;
use iced::widget::{column, text};
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_rdp::channels::webauthn::{OperationKind, PinPurpose};
use transitus_rdp::{CertificateRole, TrustDecision, TrustProblem, UntrustedCertificate};

use super::RdpTarget;
use super::gateway::GatewayAccount;
use super::monitor_picker::{self, MonitorPicker};
use super::vault_read::VaultPasswords;
use super::webauthn::{AllowAsk, PinAsk, TouchAsk, timeout_seconds};
use crate::dialogs::ModalKeys;
use crate::dialogs::home::DialogOwner;
use crate::dialogs::secret_field::SecretField;
use crate::remote_prompt::{
    self, ChangedIdentity, IdentityQuestion, Labels, Presented, Reply, UnknownIdentity,
};
use crate::session::prompt::{
    CredentialEntry, EnteredCredential, EntryCommands, EntryMessage, EntryMethod, SavedCredentials,
};
use crate::session::status_bar::clean_remote_text;
use crate::strings;
use crate::style;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};
use crate::workspace::TabId;

/// Id of the first input of the dialog, for focusing it.
pub const INPUT_ID: &str = "rdp-prompt-input";
/// Longest certificate name shown, in characters.
const MAX_NAME: usize = 300;
/// Longest website shown, in characters (a host name is at most 253).
const MAX_RP_ID: usize = 253;

/// The one-shot answer to a certificate question, cloneable so it can travel in a message.
pub type TrustReply = Reply<TrustDecision>;

/// A certificate question from a session thread.
#[derive(Clone, Debug)]
pub struct TrustAsk {
    pub certificate: UntrustedCertificate,
    pub reply: TrustReply,
    /// The tab whose session asks.
    pub tab: TabId,
    /// The credential inherited from a profile the session signs in with once the certificate
    /// is trusted; the question names it.
    pub sign_in: Option<String>,
}

/// What the account dialog completes: connect `target`, into `tab` when it exists already.
#[derive(Clone, Debug)]
pub struct AccountRequest {
    pub target: RdpTarget,
    pub tab: Option<TabId>,
    /// Whether the password has to be typed (no vault credential for it).
    pub needs_password: bool,
    /// The session signs in with its smart card at the server's screen, so neither a
    /// password nor a user name is needed.
    pub card_sign_in: bool,
    /// The RD Gateway account to ask for as well; `None` when the gateway needs none typed (or
    /// there is no gateway).
    pub gateway: Option<GatewayAsk>,
    /// The vault credentials read when the connect started, which the connect signs in with
    /// unless the dialog asked for them.
    pub passwords: VaultPasswords,
}

impl AccountRequest {
    /// The line the dialog adds about the stored credentials: a source the policy blocks.
    pub fn credential_note(&self) -> Option<&'static str> {
        self.passwords
            .blocked()
            .then_some(strings::CREDENTIAL_SOURCE_BLOCKED)
    }
}

/// The RD Gateway part of the account dialog.
#[derive(Clone, Debug)]
pub struct GatewayAsk {
    /// The gateway's `host:port`.
    pub endpoint: String,
    /// What the gateway user name field starts with.
    pub username: String,
}

/// The typed RD Gateway account; the password draft is wiped when the dialog ends.
struct GatewayDraft {
    username: String,
    password: SecretField,
}

enum Pending {
    Account {
        request: Box<AccountRequest>,
        username: String,
        /// The user name, password and Saved choice when the password is asked for; the two fields
        /// above are used without it.
        entry: Option<Box<CredentialEntry>>,
        /// A tab or monitors.
        monitors: MonitorPicker,
        gateway: Option<GatewayDraft>,
    },
    Trust {
        ask: TrustAsk,
    },
    /// A WebAuthn request of the server waits for Allow or Deny.
    WebAuthnAllow {
        ask: AllowAsk,
    },
    /// The security key asks for its PIN; the draft is wiped when the dialog ends.
    WebAuthnPin {
        ask: PinAsk,
        pin: SecretField,
    },
    /// The security key waits for a touch; Cancel stops the ceremony.
    WebAuthnTouch {
        ask: TouchAsk,
    },
    Notice(String),
}

#[derive(Clone)]
pub enum Message {
    Username(String),
    /// An edit of the account entry (may hold a secret: never printed, see `Debug`).
    Entry(EntryMessage),
    GatewayUsername(String),
    /// The typed RD Gateway password: never printed, see `Debug`.
    GatewayPassword(String),
    /// Show the vault's unlock dialog for the saved credentials of the account dialog; the app
    /// answers with [`PromptQueue::refresh_saved`].
    Unlock,
    Submit,
    Cancel,
    Trust(TrustDecision),
    Dismiss,
    /// Copy the text of the notice on screen, which stays open.
    CopyNotice,
    /// The monitor choice of the account dialog.
    Monitors(monitor_picker::Message),
    /// Allow the WebAuthn request on screen (Deny is `Cancel`).
    AllowWebAuthn,
    /// The typed security key PIN: never printed, see `Debug`.
    Pin(String),
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Username(name) => f.debug_tuple("Username").field(name).finish(),
            Self::Entry(edit) => write!(f, "Entry({edit:?})"),
            Self::GatewayUsername(name) => f.debug_tuple("GatewayUsername").field(name).finish(),
            Self::GatewayPassword(_) => f.write_str("GatewayPassword(<redacted>)"),
            Self::Unlock => f.write_str("Unlock"),
            Self::Submit => f.write_str("Submit"),
            Self::Cancel => f.write_str("Cancel"),
            Self::Trust(decision) => f.debug_tuple("Trust").field(decision).finish(),
            Self::Dismiss => f.write_str("Dismiss"),
            Self::Monitors(message) => f.debug_tuple("Monitors").field(message).finish(),
            Self::AllowWebAuthn => f.write_str("AllowWebAuthn"),
            Self::Pin(_) => f.write_str("Pin(<redacted>)"),
            Self::CopyNotice => f.write_str("CopyNotice"),
        }
    }
}

/// What the dialog asks the session integration to do.
pub enum Outcome {
    None,
    /// The dialog was answered and the next one is now on screen: focus its first control.
    Focus,
    /// Put this text on the clipboard.
    Copy(String),
    /// The account dialog of an existing tab was cancelled.
    Cancelled {
        request: Box<AccountRequest>,
    },
    Connect {
        request: Box<AccountRequest>,
        username: String,
        /// `None` when the vault supplies it.
        password: Option<Secret<String>>,
        /// The RD Gateway account typed in the dialog, when it asked for one.
        gateway: Option<GatewayAccount>,
        /// Where the desktop goes (`MonitorPicker::setup`) and the choice to remember.
        monitors: Box<MonitorPicker>,
    },
    /// The account dialog was answered with a saved credential of the vault.
    Saved {
        request: Box<AccountRequest>,
        credential: CredentialRef,
        gateway: Option<GatewayAccount>,
        monitors: Box<MonitorPicker>,
    },
}

/// Pending dialogs in arrival order; the first one is shown.
#[derive(Default)]
pub struct PromptQueue {
    items: VecDeque<Pending>,
    /// Admin policy: a changed certificate cannot be updated.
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

    /// Applies the admin policy that forbids accepting a changed certificate: the
    /// changed-certificate prompt then offers Close only.
    pub fn set_forbid_changed_update(&mut self, forbid: bool) {
        self.forbid_changed_update = forbid;
    }

    pub fn ask_account(
        &mut self,
        request: AccountRequest,
        username: String,
        monitors: MonitorPicker,
        saved: Option<SavedCredentials>,
    ) {
        let gateway = request.gateway.as_ref().map(|gateway| GatewayDraft {
            username: gateway.username.clone(),
            password: SecretField::default(),
        });
        let entry = request.needs_password.then(|| {
            let mut methods = vec![EntryMethod::Password];
            if saved.is_some() {
                methods.push(EntryMethod::Saved);
            }
            let mut entry = CredentialEntry::new(&methods)
                .expect("a password method")
                .with_username(&username)
                .allowing_empty_password();
            if let Some(saved) = saved {
                entry = entry.with_saved(saved);
            }
            Box::new(entry)
        });
        self.items.push_back(Pending::Account {
            request: Box::new(request),
            username,
            entry,
            monitors,
            gateway,
        });
    }

    /// Lists `saved` at every account dialog, as the vault stands now; what was typed stays.
    pub fn refresh_saved(&mut self, saved: &SavedCredentials) {
        for item in &mut self.items {
            if let Pending::Account {
                entry: Some(entry), ..
            } = item
            {
                entry.set_saved(saved.clone());
            }
        }
    }

    /// The request of the account dialog shown first, if that is one.
    #[cfg(test)]
    pub fn account_request(&self) -> Option<&AccountRequest> {
        match self.items.front()? {
            Pending::Account { request, .. } => Some(request.as_ref()),
            _ => None,
        }
    }

    /// The username field of the account dialog shown first, if that is one.
    #[cfg(test)]
    pub fn account_username(&self) -> Option<&str> {
        match self.items.front()? {
            Pending::Account {
                username, entry, ..
            } => Some(
                entry
                    .as_ref()
                    .and_then(|entry| entry.username())
                    .unwrap_or(username),
            ),
            _ => None,
        }
    }

    pub fn ask_trust(&mut self, ask: TrustAsk) {
        self.items.push_back(Pending::Trust { ask });
    }

    pub fn notice(&mut self, text: String) {
        self.items.push_back(Pending::Notice(text));
    }

    /// Queues the Allow question of a WebAuthn request.
    pub fn ask_webauthn(&mut self, ask: AllowAsk) {
        self.items.push_back(Pending::WebAuthnAllow { ask });
    }

    /// Queues the security key PIN question of a WebAuthn ceremony.
    pub fn ask_webauthn_pin(&mut self, ask: PinAsk) {
        // The key is chosen once it asks for the PIN, so its touch wait is over and would
        // otherwise hide the PIN question.
        self.end_webauthn_touch(ask.tab);
        self.items.push_back(Pending::WebAuthnPin {
            ask,
            pin: SecretField::default(),
        });
    }

    /// Queues the wait for a touch of a WebAuthn ceremony; a repeated notice of the same tab
    /// only renews the one already queued.
    pub fn ask_webauthn_touch(&mut self, ask: TouchAsk) {
        let queued = self.items.iter_mut().find_map(|item| match item {
            Pending::WebAuthnTouch { ask: queued } if queued.tab == ask.tab => Some(queued),
            _ => None,
        });
        match queued {
            Some(queued) => *queued = ask,
            None => self.items.push_back(Pending::WebAuthnTouch { ask }),
        }
    }

    /// Withdraws the touch dialog of `tab` (its ceremony ended).
    pub fn end_webauthn_touch(&mut self, tab: TabId) {
        self.items
            .retain(|item| !matches!(item, Pending::WebAuthnTouch { ask } if ask.tab == tab));
    }

    /// Whether a touch dialog is queued; it counts down, so the window redraws every second.
    pub fn has_touch(&self) -> bool {
        self.items
            .iter()
            .any(|item| matches!(item, Pending::WebAuthnTouch { .. }))
    }

    /// Withdraws every WebAuthn question of `tab` (its session is gone): Allow questions are
    /// answered as denied, PIN questions as cancelled, the touch dialog goes.
    pub fn end_webauthn(&mut self, tab: TabId) {
        self.end_webauthn_touch(tab);
        self.items.retain(|item| match item {
            Pending::WebAuthnAllow { ask } if ask.tab == tab => {
                ask.reply.send(false);
                false
            }
            Pending::WebAuthnPin { ask, .. } if ask.tab == tab => {
                ask.reply.send(None);
                false
            }
            _ => true,
        });
    }

    /// Withdraws the PIN question of `tab` (its ceremony ended), answered as cancelled.
    pub fn end_webauthn_pin(&mut self, tab: TabId) {
        self.items.retain(|item| match item {
            Pending::WebAuthnPin { ask, .. } if ask.tab == tab => {
                ask.reply.send(None);
                false
            }
            _ => true,
        });
    }

    /// How many WebAuthn questions are queued (tests).
    #[cfg(test)]
    pub fn webauthn_pending(&self) -> usize {
        self.items
            .iter()
            .filter(|item| {
                matches!(
                    item,
                    Pending::WebAuthnAllow { .. } | Pending::WebAuthnPin { .. }
                )
            })
            .count()
    }

    /// The tabs a dialog waits on: an account dialog for an open tab, or a certificate
    /// question its session still waits for.
    pub fn tabs_waiting(&self) -> impl Iterator<Item = TabId> + '_ {
        self.items.iter().filter_map(|item| match item {
            Pending::Account { request, .. } => request.tab,
            Pending::Trust { ask } => (!ask.reply.is_closed()).then_some(ask.tab),
            Pending::WebAuthnAllow { ask } => (!ask.reply.is_closed()).then_some(ask.tab),
            Pending::WebAuthnPin { ask, .. } => (!ask.reply.is_closed()).then_some(ask.tab),
            Pending::WebAuthnTouch { ask } => Some(ask.tab),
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
            Pending::WebAuthnAllow { ask } => DialogOwner::Tab(ask.tab),
            Pending::WebAuthnPin { ask, .. } => DialogOwner::Tab(ask.tab),
            Pending::WebAuthnTouch { ask } => DialogOwner::Tab(ask.tab),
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
            Pending::WebAuthnAllow { ask } => !ask.reply.is_closed(),
            Pending::WebAuthnPin { ask, .. } => !ask.reply.is_closed(),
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
            (Pending::Notice(text), Message::CopyNotice) => return Outcome::Copy(text.clone()),
            (
                Pending::Account {
                    entry: Some(entry), ..
                },
                Message::Username(value),
            ) => entry.update(EntryMessage::Username(value)),
            (
                Pending::Account {
                    entry: Some(entry), ..
                },
                Message::Entry(edit),
            ) => entry.update(edit),
            (Pending::Account { username, .. }, Message::Username(value)) => *username = value,
            (Pending::Account { monitors, .. }, Message::Monitors(message)) => {
                monitors.update(message);
            }
            (
                Pending::Account {
                    gateway: Some(gateway),
                    ..
                },
                Message::GatewayUsername(value),
            ) => gateway.username = value,
            (
                Pending::Account {
                    gateway: Some(gateway),
                    ..
                },
                Message::GatewayPassword(value),
            ) => gateway.password.set(value),
            (
                Pending::Account {
                    request,
                    username,
                    entry,
                    gateway,
                    ..
                },
                Message::Submit,
            ) if !account_complete(request, username, entry.as_deref(), gateway.as_ref()) => {}
            (Pending::Account { monitors, .. }, Message::Submit) if !monitors.is_ready() => {}
            (
                Pending::Account {
                    request,
                    username,
                    monitors,
                    gateway,
                    entry,
                },
                Message::Submit,
            ) => {
                let request = request.clone();
                let (username, password, saved) = match entry.as_mut() {
                    Some(entry) => match entry.take() {
                        Some(EnteredCredential::Password {
                            username,
                            mut password,
                        }) => (
                            username,
                            Some(Secret::new(std::mem::take(&mut *password))),
                            None,
                        ),
                        Some(EnteredCredential::Saved(credential)) => {
                            (String::new(), None, Some(credential))
                        }
                        Some(EnteredCredential::KeyFile { .. }) | None => return Outcome::None,
                    },
                    None => (username.trim().to_owned(), None, None),
                };
                let gateway = gateway
                    .as_mut()
                    .map(|gateway| GatewayAccount::new(&gateway.username, gateway.password.take()));
                let monitors = Box::new(monitors.clone());
                // Dropping the prompt zeroizes what is left of the drafts.
                self.items.pop_front();
                if let Some(credential) = saved {
                    return Outcome::Saved {
                        request,
                        credential,
                        gateway,
                        monitors,
                    };
                }
                return Outcome::Connect {
                    request,
                    username,
                    password,
                    gateway,
                    monitors,
                };
            }
            (Pending::Trust { ask }, Message::Trust(decision)) => {
                // Accept-once is not allowed for a changed certificate (the TLS layer refuses
                // it too), nor an update under the admin policy; answer what it counts as.
                let question = question(
                    &ask.certificate,
                    ask.sign_in.as_deref(),
                    self.forbid_changed_update,
                );
                ask.reply.send(question.answer(decision));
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
                    return Outcome::Cancelled { request };
                }
            }
            (Pending::WebAuthnAllow { ask }, Message::AllowWebAuthn) => {
                ask.reply.send(true);
                self.items.pop_front();
            }
            (Pending::WebAuthnAllow { ask }, Message::Cancel | Message::Dismiss) => {
                ask.reply.send(false);
                self.items.pop_front();
            }
            (Pending::WebAuthnPin { pin, .. }, Message::Pin(value)) => {
                pin.set(value);
            }
            (Pending::WebAuthnPin { ask, pin }, Message::Submit) if !pin.is_empty() => {
                ask.reply.send(Some(pin.take()));
                self.items.pop_front();
            }
            (Pending::WebAuthnPin { ask, .. }, Message::Cancel | Message::Dismiss) => {
                ask.reply.send(None);
                self.items.pop_front();
            }
            (Pending::WebAuthnTouch { ask }, Message::Cancel | Message::Dismiss) => {
                ask.cancel.cancel();
                self.items.pop_front();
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
            Pending::Trust { ask } => question(
                &ask.certificate,
                ask.sign_in.as_deref(),
                self.forbid_changed_update,
            )
            .keys(Message::Trust),
            Pending::WebAuthnAllow { .. } => {
                ModalKeys::new("webauthn-allow").cancel(Message::Cancel)
            }
            Pending::WebAuthnPin { .. } => ModalKeys::new("webauthn-pin")
                .cancel(Message::Cancel)
                .default_action(Message::Submit),
            Pending::WebAuthnTouch { .. } => {
                ModalKeys::new("webauthn-touch").cancel(Message::Cancel)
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
                entry,
                monitors,
                gateway,
            } => account_view(
                request,
                username,
                entry.as_deref(),
                monitors,
                gateway.as_ref(),
            ),
            Pending::Trust { ask } => question(
                &ask.certificate,
                ask.sign_in.as_deref(),
                self.forbid_changed_update,
            )
            .view(INPUT_ID, Message::Trust),
            Pending::WebAuthnAllow { ask } => allow_view(ask),
            Pending::WebAuthnPin { ask, pin } => pin_view(ask, pin),
            Pending::WebAuthnTouch { ask } => touch_view(ask),
            Pending::Notice(notice) => {
                remote_prompt::notice(notice, INPUT_ID, Message::CopyNotice, Message::Dismiss)
            }
        };
        let keys = self.front_keys()?;
        Some(remote_prompt::dialog(body, self.items.len() - 1, keys))
    }
}

/// The Allow question: only the session, its saved host and the website are shown. Deny holds the
/// focus, so Enter never allows.
fn allow_view(ask: &AllowAsk) -> Element<'_, Message> {
    let request = &ask.request;
    let register = request.kind == OperationKind::MakeCredential;
    let rp_id = clean_remote_text(&request.rp_id, MAX_RP_ID);
    column![
        WindowHeader::new(strings::RDP_WEBAUTHN_ALLOW_TITLE),
        text(strings::rdp_webauthn_allow_intro(
            &clean_remote_text(&ask.session, MAX_NAME),
            &clean_remote_text(&request.remote_host, MAX_NAME),
        )),
        text(strings::rdp_webauthn_site(&rp_id)),
        text(strings::rdp_webauthn_operation(register)).size(13),
        text(strings::rdp_webauthn_allow_timeout(timeout_seconds(
            request.timeout
        )))
        .size(13),
        ButtonRow::new()
            .push(
                ButtonKind::Primary
                    .button(strings::RDP_WEBAUTHN_DENY)
                    .id(INPUT_ID)
                    .on_press(Message::Cancel),
            )
            .push(
                ButtonKind::Secondary
                    .button(strings::RDP_WEBAUTHN_ALLOW)
                    .on_press(Message::AllowWebAuthn),
            ),
    ]
    .spacing(8)
    .into()
}

/// The wait for a touch: the time left, and Cancel.
fn touch_view(ask: &TouchAsk) -> Element<'_, Message> {
    let rp_id = clean_remote_text(&ask.rp_id, MAX_RP_ID);
    column![
        WindowHeader::new(strings::RDP_WEBAUTHN_TOUCH_TITLE),
        text(strings::rdp_webauthn_touch_countdown(
            ask.left(Instant::now())
        )),
        text(strings::rdp_webauthn_site(&rp_id)).size(13),
        ButtonRow::new().push(
            ButtonKind::Secondary
                .button(strings::PROMPT_CANCEL)
                .id(INPUT_ID)
                .on_press(Message::Cancel),
        ),
    ]
    .spacing(8)
    .into()
}

/// The title and text of the PIN question: a listing names the session and the site and says
/// what the PIN lets the server see.
pub(super) fn pin_texts(ask: &PinAsk, rp_id: &str) -> (&'static str, String) {
    match ask.purpose {
        PinPurpose::Ceremony => (
            strings::RDP_WEBAUTHN_PIN_TITLE,
            strings::rdp_webauthn_pin_intro(rp_id, ask.retries),
        ),
        PinPurpose::Listing => (
            strings::RDP_WEBAUTHN_LISTING_PIN_TITLE,
            strings::rdp_webauthn_listing_pin_intro(
                &clean_remote_text(&ask.session, MAX_RP_ID),
                rp_id,
                ask.retries,
            ),
        ),
    }
}

/// The security key PIN question.
fn pin_view<'a>(ask: &PinAsk, pin: &'a SecretField) -> Element<'a, Message> {
    let rp_id = clean_remote_text(&ask.rp_id, MAX_RP_ID);
    let (title, intro) = pin_texts(ask, &rp_id);
    let submit = ButtonKind::Primary.button(strings::RDP_WEBAUTHN_PIN_SUBMIT);
    column![
        WindowHeader::new(title),
        text(intro).size(13),
        pin.masked(strings::RDP_WEBAUTHN_PIN_PLACEHOLDER)
            .id(INPUT_ID)
            .on_input(Message::Pin)
            .on_submit(Message::Submit),
        ButtonRow::new()
            .push(
                ButtonKind::Secondary
                    .button(strings::PROMPT_CANCEL)
                    .on_press(Message::Cancel),
            )
            .push(if pin.is_empty() {
                submit
            } else {
                submit.on_press(Message::Submit)
            }),
    ]
    .spacing(8)
    .into()
}

/// Whether the account dialog has what it needs: a user name (unless the smart card signs in), or
/// the entry's choice when it asks for the password,
/// and the RD Gateway user name when it asks for the gateway account.
fn account_complete(
    request: &AccountRequest,
    username: &str,
    entry: Option<&CredentialEntry>,
    gateway: Option<&GatewayDraft>,
) -> bool {
    entry.map_or(
        request.card_sign_in || !username.trim().is_empty(),
        CredentialEntry::is_valid,
    ) && gateway.is_none_or(|gateway| !gateway.username.trim().is_empty())
}

fn account_view<'a>(
    request: &'a AccountRequest,
    username: &'a str,
    entry: Option<&'a CredentialEntry>,
    monitors: &'a MonitorPicker,
    gateway: Option<&'a GatewayDraft>,
) -> Element<'a, Message> {
    let mut content = column![
        WindowHeader::new(strings::RDP_ACCOUNT_TITLE),
        text(strings::rdp_account_intro(&request.target.endpoint())).size(13),
    ]
    .spacing(8);
    if let Some(entry) = entry {
        content = content.push(entry.view(
            Message::Entry,
            EntryCommands {
                submit: Message::Submit,
                browse: Message::Cancel,
                unlock: Message::Unlock,
                focus_id: INPUT_ID,
            },
        ));
    } else {
        content = content.push(
            style::text_field(strings::RDP_USERNAME_PLACEHOLDER, username)
                .id(INPUT_ID)
                .on_input(Message::Username)
                .on_submit(Message::Submit),
        );
        content = content.push(
            text(if request.card_sign_in {
                strings::RDP_SMARTCARD_SIGN_IN_ACCOUNT
            } else {
                strings::RDP_PASSWORD_FROM_VAULT
            })
            .size(13),
        );
    }
    if let Some(note) = request.credential_note() {
        content = content.push(text(note).size(13));
    }
    if let (Some(ask), Some(draft)) = (&request.gateway, gateway) {
        content = content
            .push(text(strings::rdp_gateway_account_intro(&ask.endpoint)).size(13))
            .push(
                style::text_field(strings::RDP_GATEWAY_ACCOUNT_USERNAME, &draft.username)
                    .on_input(Message::GatewayUsername)
                    .on_submit(Message::Submit),
            )
            .push(
                draft
                    .password
                    .masked(strings::RDP_GATEWAY_ACCOUNT_PASSWORD)
                    .on_input(Message::GatewayPassword)
                    .on_submit(Message::Submit),
            );
    }
    if let Some(picker) = monitors.view() {
        content = content.push(picker.map(Message::Monitors));
    }
    let submit = ButtonKind::Primary.button(strings::RDP_CONNECT);
    let gateway_missing = gateway.is_some_and(|draft| draft.username.trim().is_empty());
    content
        .push(
            ButtonRow::new()
                .push(
                    ButtonKind::Secondary
                        .button(strings::PROMPT_CANCEL)
                        .on_press(Message::Cancel),
                )
                .push(
                    if entry.map_or(username.trim().is_empty(), |entry| !entry.is_valid())
                        || gateway_missing
                        || !monitors.is_ready()
                    {
                        submit
                    } else {
                        submit.on_press(Message::Submit)
                    },
                ),
        )
        .into()
}

/// The certificate question `certificate` asks, as every remote desktop identity question is
/// shown (`remote_prompt`), with the `sign_in` line of an inherited credential; `forbid_update`
/// is the admin policy. Server text is cleaned.
fn question(
    certificate: &UntrustedCertificate,
    sign_in: Option<&str>,
    forbid_update: bool,
) -> IdentityQuestion {
    let info = &certificate.info;
    let clean = |value: &str| clean_remote_text(value, MAX_NAME);
    let mut details = vec![
        strings::rdp_cert_subject(&clean(&info.subject)),
        strings::rdp_cert_issuer(&clean(&info.issuer)),
        strings::rdp_cert_expires(&clean(&info.not_after)),
    ];
    details.extend(sign_in.map(str::to_owned));
    let gateway = certificate.role == CertificateRole::Gateway;
    let endpoint = clean(&info.endpoint);
    let presented = match &certificate.problem {
        TrustProblem::Unknown { reason } => {
            let (title, named) = if gateway {
                (
                    strings::RDP_GATEWAY_CERT_UNKNOWN_TITLE,
                    strings::rdp_gateway_endpoint(&endpoint),
                )
            } else {
                (strings::RDP_CERT_UNKNOWN_TITLE, endpoint)
            };
            let intro = strings::rdp_cert_unknown_intro(&named, &clean(reason));
            Presented::Unknown(UnknownIdentity {
                title: title.to_owned(),
                lines: std::iter::once(intro).chain(details).collect(),
                fingerprint: strings::rdp_cert_fingerprint(&info.fingerprint.colon_hex()),
                notes: vec![strings::RDP_CERT_VERIFY_ADVICE.to_owned()],
                labels: Labels {
                    reject: strings::RDP_CERT_REJECT,
                    once: strings::RDP_CERT_ACCEPT_ONCE,
                    remember: strings::RDP_CERT_REMEMBER,
                },
            })
        }
        TrustProblem::Changed { pinned } => Presented::Changed(ChangedIdentity {
            title: if gateway {
                strings::rdp_gateway_cert_changed_title(&endpoint)
            } else {
                strings::rdp_cert_changed_title(&endpoint)
            },
            previous: pinned.colon_hex(),
            previous_note: None,
            current: info.fingerprint.colon_hex(),
            details,
        }),
    };
    IdentityQuestion::new(presented, forbid_update)
}

#[cfg(test)]
mod tests;
