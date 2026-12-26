//! The questions a VNC connection asks the user, as dialogs (the style RDP and SSH questions
//! use): an unknown or changed server identity, whether a password may go to a server that does
//! not prove its identity, and the password a server needs that no stored credential supplies.
//! They wait in arrival order; the first one is drawn over the window of the tab that asks
//! (`VncSessions::overlay`).
//!
//! # Security
//!
//! The identity question follows the shared rules of `remote_prompt`: the user's decision
//! alone, withdrawn when its connection stops waiting, Close first and no trust-once for a
//! changed identity, Close only under the admin policy. A typed password stays in a zeroizing
//! draft, moves to the tab as bytes on Connect (the draft is wiped) and is never printed.
//! The question before a password goes to a server that does not prove its identity is withdrawn
//! like the identity one and starts on "Do not send".
//!
//! # Keyboard
//!
//! The identity question starts on Reject (Close) and the unverified-server password question on
//! "Do not send"; Escape refuses and Enter presses only the focused button. The password question
//! starts on the password field; Enter connects and Escape cancels.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Mutex;

use iced::Element;
use iced::widget::{column, text};
use transitus_core::model::CredentialRef;
use transitus_rfb::security::{Fingerprint, PresentedIdentity, TrustDecision, UnverifiedLogin};
use transitus_vault::Vault;
use zeroize::Zeroizing;

use crate::dialogs::ModalKeys;
use crate::dialogs::home::DialogOwner;
use crate::remote_prompt::{
    self, ChangedIdentity, IdentityQuestion, Labels, Presented, Reply, UnknownIdentity,
};
use crate::session::prompt::{
    CredentialEntry, EnteredCredential, EntryCommands, EntryMessage, EntryMethod, SavedCredentials,
};
use crate::strings;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};
use crate::workspace::TabId;

/// Id of the control a question starts on: Reject (Close), or the password field.
pub const INPUT_ID: &str = "vnc-prompt-input";

/// A server identity question of `tab`'s connection number `generation`: unknown, or changed
/// from the pinned `previous` fingerprint.
#[derive(Debug)]
pub struct IdentityAsk {
    pub tab: TabId,
    pub generation: u64,
    pub identity: PresentedIdentity,
    pub previous: Option<Fingerprint>,
    /// What the server showed for the previous identity, when the pin kept it.
    pub previous_display: Option<String>,
    /// Admin policy: a changed identity cannot be accepted.
    pub forbid_update: bool,
    /// The login inherited from a profile the connection signs in with once the identity is
    /// trusted; the question names it.
    pub sign_in: Option<String>,
    pub reply: Reply<TrustDecision>,
}

impl IdentityAsk {
    /// The question as every remote desktop identity question is shown.
    pub fn question(&self) -> IdentityQuestion {
        let identity = &self.identity;
        let endpoint = crate::session::spec::endpoint(&identity.host, identity.port);
        let presented = match self.previous {
            None => Presented::Unknown(UnknownIdentity {
                title: strings::vnc_identity_title(identity.kind, &endpoint),
                lines: Vec::new(),
                fingerprint: strings::vnc_identity_fingerprint(&identity.display_fingerprint),
                notes: identity
                    .chain_error
                    .as_deref()
                    .map(strings::vnc_identity_chain_error)
                    .into_iter()
                    .chain(self.sign_in.clone())
                    .chain([strings::VNC_IDENTITY_CHECK.to_owned()])
                    .collect(),
                labels: Labels {
                    reject: strings::VNC_TRUST_REJECT,
                    once: strings::VNC_TRUST_ONCE,
                    remember: strings::VNC_TRUST_STORE,
                },
            }),
            Some(previous) => Presented::Changed(ChangedIdentity {
                title: strings::vnc_changed_title(identity.kind, &endpoint),
                previous: previous.to_string(),
                previous_note: self
                    .previous_display
                    .as_deref()
                    .map(strings::vnc_changed_previous_display),
                current: identity.fingerprint.to_string(),
                details: std::iter::once(strings::vnc_changed_display_fingerprint(
                    &identity.display_fingerprint,
                ))
                .chain(self.sign_in.clone())
                .collect(),
            }),
        };
        IdentityQuestion::new(presented, self.forbid_update)
    }
}

/// What the user said to sending the password to a server that does not prove its identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginConsent {
    Refuse,
    /// Send it for this connection.
    Once,
    /// Send it, and do not ask again while the tab is open.
    ForTab,
}

/// Whether `tab`'s connection number `generation` may send the password over a security type
/// that does not check the server's identity.
#[derive(Debug)]
pub struct LoginAsk {
    pub tab: TabId,
    pub generation: u64,
    pub login: UnverifiedLogin,
    pub reply: Reply<LoginConsent>,
}

/// The password `tab`'s connection number `generation` ended without.
struct PasswordAsk {
    tab: TabId,
    generation: u64,
    title: String,
    /// Where the tab stands (why it asks), as its bar says it.
    summary: String,
    /// The typed account or the chosen saved credential; its secrets are wiped when replaced and
    /// when the dialog ends.
    entry: CredentialEntry,
}

enum Pending {
    Identity(IdentityAsk),
    Login(LoginAsk),
    Password(PasswordAsk),
    /// Something a connect tells the user; nobody waits for it.
    Notice(String),
}

/// What a question is about, for deciding whether it still applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    Identity,
    Login,
    Password,
}

impl Pending {
    /// The tab a question is for; `None` for a notice.
    fn tab(&self) -> Option<TabId> {
        match self {
            Self::Identity(ask) => Some(ask.tab),
            Self::Login(ask) => Some(ask.tab),
            Self::Password(ask) => Some(ask.tab),
            Self::Notice(_) => None,
        }
    }

    /// Whether the question still applies: `current` says so for its tab's connection; a
    /// notice stays until it is dismissed.
    fn applies(&self, current: &impl Fn(TabId, u64, Asked) -> bool) -> bool {
        match self {
            Self::Identity(ask) => {
                !ask.reply.is_closed() && current(ask.tab, ask.generation, Asked::Identity)
            }
            Self::Login(ask) => {
                !ask.reply.is_closed() && current(ask.tab, ask.generation, Asked::Login)
            }
            Self::Password(ask) => current(ask.tab, ask.generation, Asked::Password),
            Self::Notice(_) => true,
        }
    }

    /// Whether nobody waits for the answer any more (the connection gave up on it).
    fn withdrawn(&self) -> bool {
        match self {
            Self::Identity(ask) => ask.reply.is_closed(),
            Self::Login(ask) => ask.reply.is_closed(),
            Self::Password(_) | Self::Notice(_) => false,
        }
    }
}

#[derive(Clone)]
pub enum Message {
    Trust(TrustDecision),
    Login(LoginConsent),
    /// An edit of the account entry (may hold a secret: never printed, see `Debug`).
    Entry(EntryMessage),
    /// Show the vault's unlock dialog for the saved credentials of the password question; the app
    /// answers with [`PromptQueue::refresh_saved`].
    Unlock,
    Submit,
    Cancel,
    /// Copy the text of the notice on screen, which stays open.
    CopyNotice,
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Trust(decision) => f.debug_tuple("Trust").field(decision).finish(),
            Self::Login(consent) => f.debug_tuple("Login").field(consent).finish(),
            Self::Entry(edit) => write!(f, "Entry({edit:?})"),
            Self::Unlock => f.write_str("Unlock"),
            Self::Submit => f.write_str("Submit"),
            Self::Cancel => f.write_str("Cancel"),
            Self::CopyNotice => f.write_str("CopyNotice"),
        }
    }
}

/// What answering a question asks `VncSessions` to do.
pub enum Outcome {
    None,
    /// The question was answered and the next one is now on screen: focus its first control.
    Focus,
    /// Put this text on the clipboard.
    Copy(String),
    /// Connect `tab` again with `password` (wiped when dropped), as `username` when typed.
    Connect {
        tab: TabId,
        username: Option<String>,
        password: Zeroizing<Vec<u8>>,
    },
    /// Connect `tab` again with the saved `credential` chosen.
    ConnectSaved {
        tab: TabId,
        credential: CredentialRef,
    },
}

impl fmt::Debug for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Focus => f.write_str("Focus"),
            Self::Copy(_) => f.write_str("Copy"),
            Self::Connect { tab, .. } => f
                .debug_struct("Connect")
                .field("tab", tab)
                .finish_non_exhaustive(),
            Self::ConnectSaved { tab, credential } => f
                .debug_struct("ConnectSaved")
                .field("tab", tab)
                .field("credential", credential)
                .finish(),
        }
    }
}

/// Pending questions in arrival order; the first one is shown.
#[derive(Default)]
pub struct PromptQueue {
    items: VecDeque<Pending>,
}

impl fmt::Debug for PromptQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PromptQueue")
            .field("pending", &self.items.len())
            .finish()
    }
}

impl PromptQueue {
    /// Whether no question is waiting.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn ask_identity(&mut self, ask: IdentityAsk) {
        self.items.push_back(Pending::Identity(ask));
    }

    pub fn ask_login(&mut self, ask: LoginAsk) {
        self.items.push_back(Pending::Login(ask));
    }

    /// Shows `text` in a notice dialog.
    pub fn notice(&mut self, text: String) {
        self.items.push_back(Pending::Notice(text));
    }

    /// Tests: the notices waiting, in order.
    #[cfg(test)]
    pub fn notices(&self) -> Vec<&str> {
        self.items
            .iter()
            .filter_map(|item| match item {
                Pending::Notice(text) => Some(text.as_str()),
                _ => None,
            })
            .collect()
    }

    /// Tests: the tab whose unverified-server password question is on screen.
    #[cfg(test)]
    pub fn login_on_screen(&self) -> Option<TabId> {
        match self.items.front()? {
            Pending::Login(ask) => Some(ask.tab),
            _ => None,
        }
    }

    /// Tests: the sign-in line of each identity question waiting, in order.
    #[cfg(test)]
    pub fn identity_sign_ins(&self) -> Vec<Option<&str>> {
        self.items
            .iter()
            .filter_map(|item| match item {
                Pending::Identity(ask) => Some(ask.sign_in.as_deref()),
                _ => None,
            })
            .collect()
    }

    /// Asks for the password of `tab`, whose connection number `generation` ended needing one;
    /// a tab asking already keeps its question (and draft), now for `generation`.
    pub fn ask_password(
        &mut self,
        tab: TabId,
        generation: u64,
        title: String,
        summary: String,
        username: &str,
        vault: Option<&Mutex<Vault>>,
    ) {
        let asking = self.items.iter_mut().find_map(|item| match item {
            Pending::Password(ask) if ask.tab == tab => Some(ask),
            _ => None,
        });
        match asking {
            Some(ask) => {
                ask.generation = generation;
                ask.summary = summary;
            }
            None => {
                let saved = SavedCredentials::of(vault);
                let mut methods = vec![EntryMethod::Password];
                if saved.is_some() {
                    methods.push(EntryMethod::Saved);
                }
                let mut entry = CredentialEntry::new(&methods)
                    .expect("a password method")
                    .with_username(username)
                    .with_optional_username();
                if let Some(saved) = saved {
                    entry = entry.with_saved(saved);
                }
                self.items.push_back(Pending::Password(PasswordAsk {
                    tab,
                    generation,
                    title,
                    summary,
                    entry,
                }));
            }
        }
    }

    /// Lists `saved` at every password question, as the vault stands now; what was typed stays.
    pub fn refresh_saved(&mut self, saved: &SavedCredentials) {
        for item in &mut self.items {
            if let Pending::Password(ask) = item {
                ask.entry.set_saved(saved.clone());
            }
        }
    }

    /// Who the dialog on screen is for: a question's tab, anybody for a notice.
    pub fn front_owner(&self) -> Option<DialogOwner> {
        Some(
            self.items
                .front()?
                .tab()
                .map_or(DialogOwner::Recent, DialogOwner::Tab),
        )
    }

    /// The tabs a question waits on.
    pub fn tabs_waiting(&self) -> impl Iterator<Item = TabId> + '_ {
        self.items
            .iter()
            .filter(|item| !item.withdrawn())
            .filter_map(Pending::tab)
    }

    /// Drops the questions nobody waits for: withdrawn by their connection, or no longer
    /// `current` (the tab closed, or another connection replaced the asking one).
    pub fn prune(&mut self, current: impl Fn(TabId, u64, Asked) -> bool) {
        self.items.retain(|item| item.applies(&current));
    }

    pub fn update(&mut self, message: Message) -> Outcome {
        self.items.retain(|item| !item.withdrawn());
        let waiting = self.items.len();
        let Some(front) = self.items.front_mut() else {
            return Outcome::None;
        };
        match (front, message) {
            (Pending::Notice(text), Message::CopyNotice) => return Outcome::Copy(text.clone()),
            (Pending::Identity(ask), Message::Trust(decision)) => {
                ask.reply.send(ask.question().answer(decision));
                self.items.pop_front();
            }
            (Pending::Identity(ask), Message::Cancel) => {
                ask.reply.send(TrustDecision::Reject);
                self.items.pop_front();
            }
            (Pending::Login(ask), Message::Login(consent)) => {
                ask.reply.send(consent);
                self.items.pop_front();
            }
            (Pending::Login(ask), Message::Cancel) => {
                ask.reply.send(LoginConsent::Refuse);
                self.items.pop_front();
            }
            (Pending::Password(ask), Message::Entry(edit)) => ask.entry.update(edit),
            (Pending::Password(ask), Message::Submit) => {
                let tab = ask.tab;
                let outcome = match ask.entry.take() {
                    Some(EnteredCredential::Password { username, password }) => {
                        // The bytes move out of the entry without a copy.
                        let mut password = password;
                        Outcome::Connect {
                            tab,
                            username: (!username.is_empty()).then_some(username),
                            password: Zeroizing::new(std::mem::take(&mut *password).into_bytes()),
                        }
                    }
                    Some(EnteredCredential::Saved(credential)) => {
                        Outcome::ConnectSaved { tab, credential }
                    }
                    Some(EnteredCredential::KeyFile { .. }) | None => Outcome::None,
                };
                if matches!(outcome, Outcome::None) {
                    return outcome;
                }
                self.items.pop_front();
                return outcome;
            }
            (Pending::Password(_), Message::Cancel) => {
                // Dropping the question wipes its draft; the tab stays closed with Reconnect.
                self.items.pop_front();
            }
            (Pending::Notice(_), Message::Submit | Message::Cancel) => {
                self.items.pop_front();
            }
            _ => {}
        }
        if self.items.len() < waiting && !self.items.is_empty() {
            Outcome::Focus
        } else {
            Outcome::None
        }
    }

    fn front_keys(&self) -> Option<ModalKeys<Message>> {
        Some(match self.items.front()? {
            Pending::Identity(ask) => ask.question().keys(Message::Trust),
            Pending::Login(_) => {
                ModalKeys::new("vnc-unverified-login").cancel(Message::Login(LoginConsent::Refuse))
            }
            Pending::Password(_) => ModalKeys::new("vnc-password")
                .cancel(Message::Cancel)
                .default_action(Message::Submit),
            Pending::Notice(_) => ModalKeys::new("notice")
                .cancel(Message::Cancel)
                .default_action(Message::Submit),
        })
    }

    pub fn view(&self) -> Option<Element<'_, Message>> {
        let body = match self.items.front()? {
            Pending::Identity(ask) => ask.question().view(INPUT_ID, Message::Trust),
            Pending::Login(ask) => login_view(ask),
            Pending::Password(ask) => password_view(ask),
            Pending::Notice(notice) => {
                remote_prompt::notice(notice, INPUT_ID, Message::CopyNotice, Message::Submit)
            }
        };
        let keys = self.front_keys()?;
        Some(remote_prompt::dialog(body, self.items.len() - 1, keys))
    }
}

/// The password question for a server that does not prove its identity: "Do not send" comes
/// first, is the primary button and has focus, and there is no Enter default.
fn login_view(ask: &LoginAsk) -> Element<'_, Message> {
    let login = &ask.login;
    let endpoint = crate::session::spec::endpoint(&login.host, login.port);
    column![
        WindowHeader::new(strings::vnc_unverified_login_title(&endpoint)).danger(),
        text(strings::vnc_unverified_login_warning(
            &login.security_name()
        )),
        text(strings::VNC_UNVERIFIED_LOGIN_HINT)
            .size(13)
            .style(crate::theme::secondary_text),
        ButtonRow::new()
            .push(
                ButtonKind::Primary
                    .button(strings::VNC_LOGIN_REFUSE)
                    .id(INPUT_ID)
                    .on_press(Message::Login(LoginConsent::Refuse)),
            )
            .push(
                ButtonKind::Danger
                    .button(strings::VNC_LOGIN_ONCE)
                    .on_press(Message::Login(LoginConsent::Once)),
            )
            .push(
                ButtonKind::Danger
                    .button(strings::VNC_LOGIN_FOR_TAB)
                    .on_press(Message::Login(LoginConsent::ForTab)),
            ),
    ]
    .spacing(10)
    .into()
}

fn password_view(ask: &PasswordAsk) -> Element<'_, Message> {
    let connect = ButtonKind::Primary.button(strings::VNC_CONNECT);
    column![
        WindowHeader::new(ask.title.as_str()),
        text(ask.summary.as_str())
            .size(13)
            .style(crate::theme::secondary_text),
        ask.entry.view(
            Message::Entry,
            EntryCommands {
                submit: Message::Submit,
                browse: Message::Cancel,
                unlock: Message::Unlock,
                focus_id: INPUT_ID,
            },
        ),
        ButtonRow::new()
            .push(
                ButtonKind::Secondary
                    .button(strings::PROMPT_CANCEL)
                    .on_press(Message::Cancel),
            )
            .push(connect.on_press_maybe(ask.entry.is_valid().then_some(Message::Submit))),
    ]
    .spacing(10)
    .into()
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;
    use tokio::sync::oneshot;
    use transitus_rfb::security::IdentityKind;

    use super::*;
    use crate::dialogs::keys::harness::Ui;

    fn presented(data: &[u8]) -> PresentedIdentity {
        PresentedIdentity {
            host: "kvm.lan".into(),
            port: 5900,
            kind: IdentityKind::TlsCertificate,
            fingerprint: Fingerprint::of(data),
            display_fingerprint: Fingerprint::of(data).to_string(),
            chain_error: Some("UnknownIssuer".into()),
        }
    }

    fn identity(
        tab: u64,
        previous: Option<Fingerprint>,
        forbid_update: bool,
    ) -> (IdentityAsk, oneshot::Receiver<TrustDecision>) {
        let (tx, rx) = oneshot::channel();
        let ask = IdentityAsk {
            tab: TabId::test(tab),
            generation: 1,
            identity: presented(b"new"),
            previous,
            previous_display: previous.map(|_| "aa-bb".to_owned()),
            forbid_update,
            sign_in: None,
            reply: Reply::new(tx),
        };
        (ask, rx)
    }

    fn names(messages: &[Message]) -> Vec<String> {
        messages.iter().map(|m| format!("{m:?}")).collect()
    }

    #[test]
    fn an_identity_question_is_for_its_tab_and_its_answer_reaches_the_connection() {
        let mut queue = PromptQueue::default();
        let (ask, mut rx) = identity(3, None, false);
        queue.ask_identity(ask);
        assert_eq!(queue.front_owner(), Some(DialogOwner::Tab(TabId::test(3))));
        assert_eq!(queue.tabs_waiting().collect::<Vec<_>>(), [TabId::test(3)]);

        queue.update(Message::Submit);
        assert!(rx.try_recv().is_err(), "Submit does not answer an identity");
        queue.update(Message::Trust(TrustDecision::AcceptAndStore));
        assert_eq!(rx.try_recv(), Ok(TrustDecision::AcceptAndStore));
        assert!(queue.is_empty());
        assert_eq!(queue.front_owner(), None);
    }

    #[test]
    fn the_unverified_password_question_answers_its_connection_and_escape_refuses() {
        let login = |tab| {
            let (tx, rx) = oneshot::channel();
            let ask = LoginAsk {
                tab: TabId::test(tab),
                generation: 1,
                login: UnverifiedLogin {
                    host: "kvm.lan".into(),
                    port: 5900,
                    security_type: 30,
                },
                reply: Reply::new(tx),
            };
            (ask, rx)
        };
        let mut queue = PromptQueue::default();
        let (ask, mut rx) = login(4);
        queue.ask_login(ask);
        assert_eq!(queue.front_owner(), Some(DialogOwner::Tab(TabId::test(4))));
        assert!(queue.view().is_some());
        queue.update(Message::Submit);
        assert!(rx.try_recv().is_err(), "there is no Enter default");
        queue.update(Message::Login(LoginConsent::ForTab));
        assert_eq!(rx.try_recv(), Ok(LoginConsent::ForTab));
        assert!(queue.is_empty());

        let (ask, mut rx) = login(4);
        queue.ask_login(ask);
        queue.update(Message::Cancel);
        assert_eq!(rx.try_recv(), Ok(LoginConsent::Refuse));

        // A connection that stopped waiting withdraws its question.
        let (ask, rx) = login(5);
        queue.ask_login(ask);
        drop(rx);
        assert_eq!(queue.tabs_waiting().count(), 0);
    }

    #[test]
    fn the_identity_question_keeps_the_vnc_wording_and_both_fingerprints() {
        let (unknown, _rx) = identity(1, None, false);
        let Presented::Unknown(shown) = unknown.question().presented else {
            panic!("unknown");
        };
        assert!(shown.title.contains("kvm.lan:5900"), "{}", shown.title);
        assert!(
            shown
                .fingerprint
                .contains(&unknown.identity.display_fingerprint)
        );
        assert_eq!(
            shown.notes,
            [
                strings::vnc_identity_chain_error("UnknownIssuer"),
                strings::VNC_IDENTITY_CHECK.to_owned()
            ]
        );
        assert_eq!(
            unknown.question().choices(),
            [
                (strings::VNC_TRUST_REJECT, TrustDecision::Reject),
                (strings::VNC_TRUST_ONCE, TrustDecision::AcceptOnce),
                (strings::VNC_TRUST_STORE, TrustDecision::AcceptAndStore),
            ]
        );

        let old = Fingerprint::of(b"old");
        let (changed, _rx) = identity(1, Some(old), false);
        let Presented::Changed(shown) = changed.question().presented else {
            panic!("changed");
        };
        assert_eq!(shown.previous, old.to_string());
        assert_eq!(shown.current, changed.identity.fingerprint.to_string());
        assert_eq!(
            shown.previous_note.as_deref(),
            Some("Previously shown by the server: aa-bb")
        );
        assert!(shown.title.contains("kvm.lan:5900") && shown.title.contains("changed"));
        assert!(shown.details[0].contains(&changed.identity.display_fingerprint));
    }

    #[test]
    fn a_changed_identity_is_answered_by_close_or_update_and_the_policy_rejects_an_update() {
        for (forbid, given, expected) in [
            (false, TrustDecision::Reject, TrustDecision::Reject),
            (
                false,
                TrustDecision::AcceptAndStore,
                TrustDecision::AcceptAndStore,
            ),
            (false, TrustDecision::AcceptOnce, TrustDecision::Reject),
            (true, TrustDecision::AcceptAndStore, TrustDecision::Reject),
        ] {
            let mut queue = PromptQueue::default();
            let (ask, mut rx) = identity(1, Some(Fingerprint::of(b"old")), forbid);
            queue.ask_identity(ask);
            queue.update(Message::Trust(given));
            assert_eq!(rx.try_recv(), Ok(expected), "{given:?}, policy {forbid}");
        }
        // The policy leaves an unknown identity alone.
        let mut queue = PromptQueue::default();
        let (ask, mut rx) = identity(1, None, true);
        queue.ask_identity(ask);
        queue.update(Message::Trust(TrustDecision::AcceptAndStore));
        assert_eq!(rx.try_recv(), Ok(TrustDecision::AcceptAndStore));
    }

    #[test]
    fn a_question_nobody_waits_for_or_of_a_replaced_connection_is_withdrawn() {
        let mut queue = PromptQueue::default();
        let (first, rx) = identity(1, None, false);
        let (second, _rx) = identity(2, None, false);
        queue.ask_identity(first);
        queue.ask_identity(second);
        queue.ask_password(TabId::test(3), 4, "t".into(), "s".into(), "", None);

        drop(rx);
        assert_eq!(
            queue.tabs_waiting().collect::<Vec<_>>(),
            [TabId::test(2), TabId::test(3)],
            "the closed reply no longer counts"
        );
        queue.prune(|_, _, _| true);
        assert_eq!(queue.front_owner(), Some(DialogOwner::Tab(TabId::test(2))));

        queue.prune(|tab, generation, asked| {
            !(tab == TabId::test(3) && generation == 4 && asked == Asked::Password)
        });
        assert_eq!(queue.tabs_waiting().collect::<Vec<_>>(), [TabId::test(2)]);
        queue.prune(|_, _, _| false);
        assert!(queue.is_empty());
    }

    #[test]
    fn a_notice_offers_copy_which_returns_its_text_and_keeps_it_open() {
        let text = "The server said:\n  access denied  ".to_owned();
        let mut queue = PromptQueue::default();
        queue.notice(text.clone());
        let mut ui = Ui::new(queue.view().expect("notice"));
        assert_eq!(ui.focusables().len(), 2, "Copy and OK");
        ui.tab();
        assert_eq!(names(&ui.tap(Named::Space)), ["CopyNotice"]);
        drop(ui);

        let outcome = queue.update(Message::CopyNotice);

        assert!(matches!(outcome, Outcome::Copy(copied) if copied == text));
        assert!(!queue.is_empty());
    }

    #[test]
    fn two_questions_queue_and_answering_the_first_focuses_the_second() {
        let mut queue = PromptQueue::default();
        let (first, mut rx1) = identity(1, None, false);
        let (second, mut rx2) = identity(2, None, false);
        queue.ask_identity(first);
        queue.ask_identity(second);
        assert_eq!(queue.front_owner(), Some(DialogOwner::Tab(TabId::test(1))));

        assert!(matches!(queue.update(Message::Cancel), Outcome::Focus));
        assert_eq!(rx1.try_recv(), Ok(TrustDecision::Reject), "Cancel rejects");
        assert_eq!(queue.front_owner(), Some(DialogOwner::Tab(TabId::test(2))));
        assert!(matches!(
            queue.update(Message::Trust(TrustDecision::AcceptOnce)),
            Outcome::None
        ));
        assert_eq!(rx2.try_recv(), Ok(TrustDecision::AcceptOnce));
    }

    #[test]
    fn the_password_connects_its_tab_once_with_the_typed_value_and_is_never_printed() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let printed = format!(
            "{:?}",
            Message::Entry(EntryMessage::Password("hunter2".into()))
        );
        assert!(!printed.contains("hunter2"), "{printed}");

        let mut queue = PromptQueue::default();
        queue.ask_password(TabId::test(5), 1, "t".into(), "s".into(), "", None);
        assert_eq!(queue.front_owner(), Some(DialogOwner::Tab(TabId::test(5))));
        assert!(
            matches!(queue.update(Message::Submit), Outcome::None),
            "nothing typed yet"
        );
        queue.update(Message::Entry(EntryMessage::Password("hunter2".into())));
        assert!(matches!(queue.items.front(), Some(Pending::Password(_))));

        let outcome = queue.update(Message::Submit);
        let printed = format!("{outcome:?}");
        assert!(!printed.contains("hunter2"), "{printed}");
        let Outcome::Connect {
            tab,
            username,
            password,
        } = outcome
        else {
            panic!("Connect");
        };
        assert_eq!(tab, TabId::test(5));
        assert_eq!(username, None, "no user name typed");
        assert_zeroize_on_drop(&password);
        assert_eq!(password.as_slice(), b"hunter2");
        assert!(queue.is_empty(), "asked once");
        assert!(matches!(queue.update(Message::Submit), Outcome::None));
    }

    #[test]
    fn cancelling_the_password_drops_it_and_a_second_ask_for_the_tab_keeps_one_question() {
        let mut queue = PromptQueue::default();
        queue.ask_password(TabId::test(5), 1, "t".into(), "first".into(), "", None);
        queue.update(Message::Entry(EntryMessage::Password("typed".into())));
        queue.ask_password(TabId::test(5), 2, "t".into(), "second".into(), "", None);
        assert_eq!(queue.items.len(), 1);
        let Some(Pending::Password(ask)) = queue.items.front() else {
            panic!("password");
        };
        assert_eq!((ask.generation, ask.summary.as_str()), (2, "second"));
        assert!(ask.entry.is_valid(), "the typed password stays");

        assert!(matches!(queue.update(Message::Cancel), Outcome::None));
        assert!(queue.is_empty());
    }

    #[test]
    fn the_password_question_starts_on_the_field_enter_connects_and_escape_cancels() {
        let mut queue = PromptQueue::default();
        queue.ask_password(TabId::test(5), 1, "t".into(), "s".into(), "", None);
        queue.update(Message::Entry(EntryMessage::Password("pw".into())));
        let mut ui = Ui::new(queue.view().expect("dialog"));
        ui.focus(INPUT_ID);
        assert_eq!(ui.focused(), Some(Ui::<Message>::named(INPUT_ID)));
        assert_eq!(ui.focused_position(), Some(0), "the field comes first");
        assert_eq!(names(&ui.tap(Named::Enter)), ["Submit"]);
        assert_eq!(
            names(&ui.send(
                &[crate::dialogs::keys::harness::press(Named::Escape, false)],
                None
            )),
            ["Cancel"]
        );
        ui.tab();
        assert_eq!(
            names(&ui.tap(Named::Enter)),
            ["Submit"],
            "the password field"
        );
        ui.tab();
        assert_eq!(names(&ui.tap(Named::Enter)), ["Cancel"]);
        ui.tab();
        assert_eq!(names(&ui.tap(Named::Enter)), ["Submit"], "Connect");
    }

    #[test]
    fn the_identity_dialog_starts_on_reject_and_escape_rejects() {
        for previous in [None, Some(Fingerprint::of(b"old"))] {
            let mut queue = PromptQueue::default();
            let (ask, _rx) = identity(1, previous, false);
            queue.ask_identity(ask);
            let mut ui = Ui::new(queue.view().expect("dialog"));
            assert!(ui.tap(Named::Enter).is_empty(), "no Enter default");
            ui.focus(INPUT_ID);
            assert_eq!(ui.focused_position(), Some(0), "Reject or Close first");
            assert_eq!(names(&ui.tap(Named::Enter)), ["Trust(Reject)"]);
            assert_eq!(
                names(&ui.send(
                    &[crate::dialogs::keys::harness::press(Named::Escape, false)],
                    None
                )),
                ["Trust(Reject)"]
            );
        }
    }

    #[test]
    fn the_identity_question_is_headed_by_a_window_title() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::ui::Part;

        for previous in [None, Some(Fingerprint::of(b"old"))] {
            let (ask, _rx) = identity(1, previous, false);
            let title = match ask.question().presented {
                Presented::Unknown(ref shown) => shown.title.clone(),
                Presented::Changed(ref shown) => shown.title.clone(),
            };
            let parts = collect::<Part, _>(ask.question().view(INPUT_ID, Message::Trust));
            assert_eq!(parts, [Part::WindowTitle(title)], "{previous:?}");
        }
    }

    #[test]
    fn the_identity_question_names_an_inherited_login_and_only_then() {
        let note = "This connection will sign in with a stored credential inherited from Lab";
        for previous in [None, Some(Fingerprint::of(b"old"))] {
            let (plain, _rx) = identity(1, previous, false);
            let shown = |ask: &IdentityAsk| {
                crate::credential_origin::probe::texts(
                    ask.question().view(INPUT_ID, Message::Trust),
                )
            };
            assert!(!shown(&plain).iter().any(|line| line.contains("inherited")));
            let noted = IdentityAsk {
                sign_in: Some(note.to_owned()),
                ..plain
            };
            assert!(
                shown(&noted).iter().any(|line| line == note),
                "{previous:?}"
            );
        }
    }

    #[test]
    fn a_typed_user_name_goes_with_the_password_and_a_blank_one_is_left_out() {
        for (typed, expected) in [("carol", Some("carol")), ("  ", None)] {
            let mut queue = PromptQueue::default();
            queue.ask_password(TabId::test(5), 1, "t".into(), "s".into(), "bob", None);
            queue.update(Message::Entry(EntryMessage::Username(typed.into())));
            queue.update(Message::Entry(EntryMessage::Password("pw".into())));
            let Outcome::Connect {
                username, password, ..
            } = queue.update(Message::Submit)
            else {
                panic!("Connect");
            };
            assert_eq!(username.as_deref(), expected);
            assert_eq!(password.as_slice(), b"pw");
        }
    }

    #[test]
    fn the_user_name_of_the_tab_fills_the_field_and_a_password_alone_is_enough() {
        let mut queue = PromptQueue::default();
        queue.ask_password(TabId::test(5), 1, "t".into(), "s".into(), "", None);
        queue.update(Message::Entry(EntryMessage::Password("pw".into())));
        let Outcome::Connect { username, .. } = queue.update(Message::Submit) else {
            panic!("a password-only server needs no user name");
        };
        assert_eq!(username, None);

        queue.ask_password(TabId::test(5), 1, "t".into(), "s".into(), "bob", None);
        queue.update(Message::Entry(EntryMessage::Password("pw".into())));
        let Outcome::Connect { username, .. } = queue.update(Message::Submit) else {
            panic!("Connect");
        };
        assert_eq!(username.as_deref(), Some("bob"));
    }

    #[test]
    fn a_saved_credential_chosen_at_the_password_question_connects_with_it() {
        let login = crate::session::test_support::LockedLogin::new(None, "pw");
        login.answer_at(true, std::time::Instant::now());
        let vault = login.vault();
        let mut queue = PromptQueue::default();
        queue.ask_password(
            TabId::test(5),
            1,
            "t".into(),
            "s".into(),
            "",
            Some(vault.as_ref()),
        );
        queue.update(Message::Entry(EntryMessage::Method(EntryMethod::Saved)));
        assert!(
            matches!(queue.update(Message::Submit), Outcome::None),
            "nothing chosen yet"
        );
        queue.update(Message::Entry(EntryMessage::Saved(login.id)));
        let outcome = queue.update(Message::Submit);
        assert!(
            matches!(outcome, Outcome::ConnectSaved { tab, credential }
                if tab == TabId::test(5) && credential == login.id),
            "{outcome:?}"
        );
        assert!(queue.is_empty());
    }

    #[test]
    fn a_notice_is_for_anybody_waits_on_no_tab_and_goes_with_ok_or_escape() {
        for close in [Message::Submit, Message::Cancel] {
            let mut queue = PromptQueue::default();
            queue.notice("not used".into());
            assert_eq!(queue.front_owner(), Some(DialogOwner::Recent));
            assert_eq!(queue.tabs_waiting().count(), 0);
            queue.prune(|_, _, _| false);
            assert_eq!(queue.notices(), ["not used"], "no connection holds it");
            drop(queue.view().expect("dialog"));
            queue.update(close);
            assert!(queue.is_empty());
        }
    }

    /// A password question with the Saved choice open, over a locked vault.
    fn saved_queue(dir: &tempfile::TempDir) -> PromptQueue {
        let kek = transitus_vault::MasterPasswordKek::for_tests(
            transitus_core::logging::Secret::new("pw".to_owned()),
        )
        .expect("kek");
        let mut vault = Vault::create(dir.path(), &kek).expect("vault");
        vault.lock();
        let mut queue = PromptQueue::default();
        queue.ask_password(
            TabId::test(5),
            1,
            "t".into(),
            "s".into(),
            "bob",
            Some(&Mutex::new(vault)),
        );
        queue.update(Message::Entry(EntryMessage::Method(EntryMethod::Saved)));
        queue
    }

    #[test]
    fn a_locked_sign_in_prompt_offers_unlock() {
        let dir = tempfile::tempdir().expect("tempdir");
        let queue = saved_queue(&dir);
        let mut ui = Ui::new(queue.view().expect("dialog"));
        ui.tab();
        ui.tab();
        assert_eq!(names(&ui.tap(Named::Enter)), ["Unlock"]);
    }

    #[test]
    fn unlocking_fills_the_saved_list_and_keeps_typed_text() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut queue = saved_queue(&dir);
        queue.update(Message::Entry(EntryMessage::Password("hunter2".into())));
        queue.refresh_saved(&SavedCredentials::Available(vec![
            crate::session_lock::CredentialName::new(CredentialRef::random(), None),
        ]));

        let mut ui = Ui::new(queue.view().expect("dialog"));
        ui.focus(INPUT_ID);
        assert!(ui.focused().is_some(), "the list to choose from");
        drop(ui);

        queue.update(Message::Entry(EntryMessage::Method(EntryMethod::Password)));
        let Outcome::Connect {
            username, password, ..
        } = queue.update(Message::Submit)
        else {
            panic!("Connect");
        };
        assert_eq!(username.as_deref(), Some("bob"));
        assert_eq!(password.as_slice(), b"hunter2");
    }
}
