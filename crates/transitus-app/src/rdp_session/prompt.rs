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
//! submit and the draft is zeroized whenever the dialog ends. Certificate names come from the
//! server and are shown as plain text, control characters removed.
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
use iced::widget::{column, row, space, text};
use transitus_core::logging::Secret;
use transitus_rdp::channels::webauthn::{OperationKind, PinPurpose};
use transitus_rdp::{CertificateRole, TrustDecision, TrustProblem, UntrustedCertificate};
use zeroize::Zeroizing;

use super::RdpTarget;
use super::gateway::GatewayAccount;
use super::monitor_picker::{self, MonitorPicker};
use super::vault_read::VaultPasswords;
use super::webauthn::{AllowAsk, PinAsk, TouchAsk, timeout_seconds};
use crate::dialogs::ModalKeys;
use crate::dialogs::home::DialogOwner;
use crate::remote_prompt::{
    self, ChangedIdentity, IdentityQuestion, Labels, Presented, Reply, UnknownIdentity,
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
    password: Zeroizing<String>,
}

enum Pending {
    Account {
        request: Box<AccountRequest>,
        username: String,
        /// Wiped when the dialog ends.
        password: Zeroizing<String>,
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
        pin: Zeroizing<String>,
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
    /// The typed password: never printed, see `Debug`.
    Password(String),
    GatewayUsername(String),
    /// The typed RD Gateway password: never printed, see `Debug`.
    GatewayPassword(String),
    Submit,
    Cancel,
    Trust(TrustDecision),
    Dismiss,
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
            Self::Password(_) => f.write_str("Password(<redacted>)"),
            Self::GatewayUsername(name) => f.debug_tuple("GatewayUsername").field(name).finish(),
            Self::GatewayPassword(_) => f.write_str("GatewayPassword(<redacted>)"),
            Self::Submit => f.write_str("Submit"),
            Self::Cancel => f.write_str("Cancel"),
            Self::Trust(decision) => f.debug_tuple("Trust").field(decision).finish(),
            Self::Dismiss => f.write_str("Dismiss"),
            Self::Monitors(message) => f.debug_tuple("Monitors").field(message).finish(),
            Self::AllowWebAuthn => f.write_str("AllowWebAuthn"),
            Self::Pin(_) => f.write_str("Pin(<redacted>)"),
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
        /// The RD Gateway account typed in the dialog, when it asked for one.
        gateway: Option<GatewayAccount>,
        /// Where the desktop goes (`MonitorPicker::setup`) and the choice to remember.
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
    ) {
        let gateway = request.gateway.as_ref().map(|gateway| GatewayDraft {
            username: gateway.username.clone(),
            password: Zeroizing::new(String::new()),
        });
        self.items.push_back(Pending::Account {
            request: Box::new(request),
            username,
            password: Zeroizing::new(String::new()),
            monitors,
            gateway,
        });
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
            pin: Zeroizing::new(String::new()),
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
            ) => gateway.password = Zeroizing::new(value),
            (
                Pending::Account {
                    request,
                    username,
                    gateway,
                    ..
                },
                Message::Submit,
            ) if !account_complete(request, username, gateway.as_ref()) => {}
            (Pending::Account { monitors, .. }, Message::Submit) if !monitors.is_ready() => {}
            (
                Pending::Account {
                    request,
                    username,
                    password,
                    monitors,
                    gateway,
                },
                Message::Submit,
            ) => {
                let request = request.clone();
                let username = username.trim().to_owned();
                let password = request
                    .needs_password
                    .then(|| Secret::new(std::mem::take(&mut **password)));
                let gateway = gateway.as_mut().map(|gateway| {
                    let password = Secret::new(std::mem::take(&mut *gateway.password));
                    GatewayAccount::new(&gateway.username, password)
                });
                let monitors = Box::new(monitors.clone());
                // Dropping the prompt zeroizes what is left of the drafts.
                self.items.pop_front();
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
                *pin = Zeroizing::new(value);
            }
            (Pending::WebAuthnPin { ask, pin }, Message::Submit) if !pin.is_empty() => {
                ask.reply
                    .send(Some(Secret::new(std::mem::take(&mut **pin))));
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
                password,
                monitors,
                gateway,
            } => account_view(request, username, password, monitors, gateway.as_ref()),
            Pending::Trust { ask } => question(
                &ask.certificate,
                ask.sign_in.as_deref(),
                self.forbid_changed_update,
            )
            .view(INPUT_ID, Message::Trust),
            Pending::WebAuthnAllow { ask } => allow_view(ask),
            Pending::WebAuthnPin { ask, pin } => pin_view(ask, pin),
            Pending::WebAuthnTouch { ask } => touch_view(ask),
            Pending::Notice(notice) => column![
                text(notice.as_str()),
                row![
                    space::horizontal(),
                    ButtonKind::Primary
                        .button(strings::PROMPT_OK)
                        .id(INPUT_ID)
                        .on_press(Message::Dismiss)
                ]
            ]
            .spacing(12)
            .into(),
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
fn pin_view<'a>(ask: &PinAsk, pin: &str) -> Element<'a, Message> {
    let rp_id = clean_remote_text(&ask.rp_id, MAX_RP_ID);
    let (title, intro) = pin_texts(ask, &rp_id);
    let submit = ButtonKind::Primary.button(strings::RDP_WEBAUTHN_PIN_SUBMIT);
    column![
        WindowHeader::new(title),
        text(intro).size(13),
        style::text_field(strings::RDP_WEBAUTHN_PIN_PLACEHOLDER, pin)
            .id(INPUT_ID)
            .secure(true)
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

/// Whether the account dialog has what it needs: a user name (unless the smart card signs in)
/// and the RD Gateway user name when it asks for the gateway account.
fn account_complete(
    request: &AccountRequest,
    username: &str,
    gateway: Option<&GatewayDraft>,
) -> bool {
    (request.card_sign_in || !username.trim().is_empty())
        && gateway.is_none_or(|gateway| !gateway.username.trim().is_empty())
}

fn account_view<'a>(
    request: &'a AccountRequest,
    username: &'a str,
    password: &'a str,
    monitors: &'a MonitorPicker,
    gateway: Option<&'a GatewayDraft>,
) -> Element<'a, Message> {
    let mut content = column![
        WindowHeader::new(strings::RDP_ACCOUNT_TITLE),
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
                style::text_field(strings::RDP_GATEWAY_ACCOUNT_PASSWORD, &draft.password)
                    .secure(true)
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
                    if username.trim().is_empty() || gateway_missing || !monitors.is_ready() {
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
mod tests {
    use tokio::sync::oneshot;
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
            connect: transitus_core::model::ConnectAttemptsSettings::RDP,
            chain: None,
            tab_title: Default::default(),
            folder: None,
            action_bar: true,
            bar_position: Default::default(),
            inherited_login: None,
            gateway: None,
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
            role: transitus_rdp::CertificateRole::Server,
        }
    }

    fn ask(problem: TrustProblem) -> (TrustAsk, oneshot::Receiver<TrustDecision>) {
        let (tx, rx) = oneshot::channel();
        (
            TrustAsk {
                certificate: certificate(problem),
                reply: TrustReply::new(tx),
                tab: TabId::test(1),
                sign_in: None,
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
                gateway: None,
                passwords: VaultPasswords::default(),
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

    #[test]
    fn the_gateway_account_is_asked_apart_from_the_servers_and_needs_its_own_user_name() {
        let mut queue = PromptQueue::default();
        queue.ask_account(
            AccountRequest {
                target: target(),
                tab: None,
                needs_password: false,
                card_sign_in: false,
                gateway: Some(GatewayAsk {
                    endpoint: "gw.example.com:443".into(),
                    username: String::new(),
                }),
                passwords: VaultPasswords::default(),
            },
            r"CORP\alice".into(),
            MonitorPicker::new(Vec::new(), &RdpMonitorChoice::default()),
        );
        assert!(queue.view().is_some());
        assert!(
            matches!(queue.update(Message::Submit), Outcome::None),
            "the gateway user name is missing"
        );
        queue.update(Message::GatewayUsername(r" CORP\gw-alice ".into()));
        queue.update(Message::GatewayPassword("gateway-secret".into()));
        let printed = format!("{:?}", Message::GatewayPassword("gateway-secret".into()));
        assert!(!printed.contains("gateway-secret"), "{printed}");

        let Outcome::Connect {
            username,
            password,
            gateway,
            ..
        } = queue.update(Message::Submit)
        else {
            panic!("a complete account connects");
        };
        assert_eq!(username, r"CORP\alice");
        assert!(
            password.is_none(),
            "the server password comes from the vault"
        );
        let gateway = gateway.expect("the typed gateway account");
        assert_eq!(gateway.account(), r"CORP\gw-alice");
        assert_eq!(gateway.password(), "gateway-secret");
        assert!(!format!("{gateway:?}").contains("gateway-secret"));
    }

    #[test]
    fn a_gateway_certificate_question_says_it_is_the_gateways() {
        let mut unknown = certificate(TrustProblem::Unknown {
            reason: "self-signed".into(),
        });
        unknown.role = transitus_rdp::CertificateRole::Gateway;
        let Presented::Unknown(shown) = question(&unknown, None, false).presented else {
            panic!("an unknown certificate");
        };
        assert_eq!(shown.title, strings::RDP_GATEWAY_CERT_UNKNOWN_TITLE);
        assert!(
            shown.lines[0].starts_with("The RD Gateway win:3389 presented"),
            "{:?}",
            shown.lines
        );

        let mut changed = certificate(TrustProblem::Changed {
            pinned: Fingerprint::of(b"old"),
        });
        changed.role = transitus_rdp::CertificateRole::Gateway;
        let Presented::Changed(shown) = question(&changed, None, false).presented else {
            panic!("a changed certificate");
        };
        assert_eq!(
            shown.title,
            strings::rdp_gateway_cert_changed_title("win:3389")
        );

        let server = certificate(TrustProblem::Unknown {
            reason: "self-signed".into(),
        });
        let Presented::Unknown(shown) = question(&server, None, false).presented else {
            panic!("an unknown certificate");
        };
        assert_eq!(shown.title, strings::RDP_CERT_UNKNOWN_TITLE);
    }

    /// The typed password is held in a wiping type and never printed.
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
                gateway: None,
                passwords: VaultPasswords::default(),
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

    /// Smart card sign-in asks for no password and needs no user name.
    #[test]
    fn smart_card_sign_in_connects_without_a_password_or_user_name() {
        let mut queue = PromptQueue::default();
        queue.ask_account(
            AccountRequest {
                target: target(),
                tab: None,
                needs_password: false,
                card_sign_in: true,
                gateway: None,
                passwords: VaultPasswords::default(),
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
                gateway: None,
                passwords: VaultPasswords::default(),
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
        let Presented::Changed(shown) = question(&changed, None, false).presented else {
            panic!("a changed certificate gets the changed prompt");
        };
        assert_eq!(shown.previous, previous.colon_hex());
        assert_eq!(shown.current, changed.info.fingerprint.colon_hex());
        assert_ne!(shown.previous, shown.current);
        assert!(shown.title.contains("win:3389") && shown.title.contains("changed"));
        assert_eq!(shown.details.len(), 3, "subject, issuer, expiry");
        assert!(
            shown.details.iter().all(|line| !line.contains('\x1b')),
            "server text is cleaned"
        );

        // Close first (the primary) answers Reject; only Update answers AcceptAndRemember;
        // there is no trust-once.
        assert_eq!(
            question(&changed, None, false).choices(),
            [
                (strings::IDENTITY_CHANGED_CLOSE, TrustDecision::Reject),
                (
                    strings::IDENTITY_CHANGED_UPDATE,
                    TrustDecision::AcceptAndRemember
                ),
            ]
        );

        // An unknown certificate has no previous fingerprint and keeps its own prompt.
        let unknown = certificate(TrustProblem::Unknown {
            reason: "self\x1b[0m-signed".into(),
        });
        let Presented::Unknown(shown) = question(&unknown, None, false).presented else {
            panic!("an unknown certificate gets the unknown prompt");
        };
        assert_eq!(shown.title, strings::RDP_CERT_UNKNOWN_TITLE);
        assert!(shown.lines.iter().all(|line| !line.contains('\x1b')));
        assert!(shown.lines[0].contains("win:3389"));
        assert_eq!(
            question(&unknown, None, false).choices(),
            [
                (strings::RDP_CERT_REJECT, TrustDecision::Reject),
                (strings::RDP_CERT_ACCEPT_ONCE, TrustDecision::AcceptOnce),
                (strings::RDP_CERT_REMEMBER, TrustDecision::AcceptAndRemember),
            ]
        );
    }

    #[test]
    fn the_certificate_question_names_an_inherited_credential_and_only_then() {
        let note = "This connection will sign in with a stored credential inherited from Lab";
        let unknown = certificate(TrustProblem::Unknown {
            reason: "self-signed".into(),
        });
        let changed = certificate(TrustProblem::Changed {
            pinned: Fingerprint::of(b"old"),
        });
        for certificate in [&unknown, &changed] {
            let lines = |sign_in| match question(certificate, sign_in, false).presented {
                Presented::Unknown(shown) => shown.lines,
                Presented::Changed(shown) => shown.details,
            };
            assert!(!lines(None).iter().any(|line| line.contains("inherited")));
            assert_eq!(lines(Some(note)).last().map(String::as_str), Some(note));
        }
    }

    #[test]
    fn the_policy_leaves_the_changed_certificate_prompt_with_close_and_the_policy_message() {
        let changed = certificate(TrustProblem::Changed {
            pinned: Fingerprint::of(b"old"),
        });
        let forbidden = question(&changed, None, true);
        assert!(forbidden.forbid_update);
        assert_eq!(
            forbidden.choices(),
            [(strings::IDENTITY_CHANGED_CLOSE, TrustDecision::Reject)],
            "no update option"
        );
        // The unknown certificate prompt is unaffected.
        let unknown = certificate(TrustProblem::Unknown { reason: "x".into() });
        assert_eq!(
            question(&unknown, None, true)
                .choices::<TrustDecision>()
                .len(),
            3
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

    // ---- keyboard ----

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
                gateway: None,
                passwords: VaultPasswords::default(),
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
                gateway: None,
                passwords: VaultPasswords::default(),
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
