//! The RDP connect dialogs: the account (user name, and the password when no vault credential
//! supplies it) and untrusted server certificates (7-2).
//!
//! # Security
//!
//! Certificate decisions are the user's alone: nothing is answered on their behalf, a prompt
//! whose session went away is withdrawn (its reply is closed), and a *changed* certificate is
//! only trusted after its new fingerprint is typed in, as for SSH host keys (5-2). A typed
//! password becomes a `Secret` on submit and the draft is zeroized whenever the dialog ends.
//! Certificate names come from the server and are shown as plain text, control characters
//! removed.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use iced::widget::{button, column, container, row, scrollable, space, text, text_input};
use iced::{Element, Font};
use tokio::sync::oneshot;
use transitus_core::logging::Secret;
use transitus_rdp::{TrustDecision, TrustProblem, UntrustedCertificate};
use zeroize::Zeroize;

use super::RdpTarget;
use crate::session::status_bar::clean_remote_text;
use crate::strings;
use crate::workspace::TabId;

/// The dialog's width.
const DIALOG_WIDTH: f32 = 560.0;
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
}

/// What the account dialog completes: connect `target`, into `tab` when it exists already.
#[derive(Clone, Debug)]
pub struct AccountRequest {
    pub target: RdpTarget,
    pub tab: Option<TabId>,
    /// Whether the password has to be typed (no vault credential for it).
    pub needs_password: bool,
}

enum Pending {
    Account {
        request: AccountRequest,
        username: String,
        password: String,
    },
    Trust {
        ask: TrustAsk,
        typed: String,
    },
    Notice(String),
}

impl Drop for Pending {
    fn drop(&mut self) {
        if let Self::Account { password, .. } = self {
            password.zeroize();
        }
    }
}

#[derive(Clone, Debug)]
pub enum Message {
    Username(String),
    Password(String),
    Submit,
    Cancel,
    Trust(TrustDecision),
    /// The fingerprint typed to trust a changed certificate.
    Typed(String),
    Dismiss,
}

/// What the dialog asks the session integration to do.
pub enum Outcome {
    None,
    Connect {
        request: AccountRequest,
        username: String,
        /// `None` when the vault supplies it.
        password: Option<Secret<String>>,
    },
}

/// Pending dialogs in arrival order; the first one is shown.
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
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn ask_account(&mut self, request: AccountRequest, username: String) {
        self.items.push_back(Pending::Account {
            request,
            username,
            password: String::new(),
        });
    }

    pub fn ask_trust(&mut self, ask: TrustAsk) {
        self.items.push_back(Pending::Trust {
            ask,
            typed: String::new(),
        });
    }

    pub fn notice(&mut self, text: String) {
        self.items.push_back(Pending::Notice(text));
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
        let Some(front) = self.items.front_mut() else {
            return Outcome::None;
        };
        match (front, message) {
            (Pending::Account { username, .. }, Message::Username(value)) => *username = value,
            (Pending::Account { password, .. }, Message::Password(mut value)) => {
                password.zeroize();
                *password = std::mem::take(&mut value);
            }
            (Pending::Account { username, .. }, Message::Submit) if username.trim().is_empty() => {}
            (
                Pending::Account {
                    request,
                    username,
                    password,
                },
                Message::Submit,
            ) => {
                let request = request.clone();
                let username = username.trim().to_owned();
                let password = request
                    .needs_password
                    .then(|| Secret::new(std::mem::take(password)));
                // Dropping the prompt zeroizes what is left of the draft.
                self.items.pop_front();
                return Outcome::Connect {
                    request,
                    username,
                    password,
                };
            }
            (Pending::Trust { ask, .. }, Message::Trust(decision)) => {
                ask.reply.send(decision);
                self.items.pop_front();
            }
            (Pending::Trust { typed, .. }, Message::Typed(value)) => *typed = value,
            (Pending::Trust { ask, typed }, Message::Submit) => {
                if matches!(ask.certificate.problem, TrustProblem::Changed { .. })
                    && fingerprint_matches(typed, &ask.certificate)
                {
                    ask.reply.send(TrustDecision::AcceptAndRemember);
                    self.items.pop_front();
                }
            }
            (Pending::Trust { ask, .. }, Message::Cancel) => {
                ask.reply.send(TrustDecision::Reject);
                self.items.pop_front();
            }
            (_, Message::Cancel | Message::Dismiss) => {
                self.items.pop_front();
            }
            _ => {}
        }
        Outcome::None
    }

    pub fn view(&self) -> Option<Element<'_, Message>> {
        let body = match self.items.front()? {
            Pending::Account {
                request,
                username,
                password,
            } => account_view(request, username, password),
            Pending::Trust { ask, typed } => trust_view(&ask.certificate, typed),
            Pending::Notice(notice) => column![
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
                .max_height(640)
                .style(container::rounded_box)
                .into(),
        )
    }
}

/// Whether `typed` is the certificate's fingerprint (case, colons and spaces ignored).
fn fingerprint_matches(typed: &str, certificate: &UntrustedCertificate) -> bool {
    let normalize = |value: &str| {
        value
            .chars()
            .filter(char::is_ascii_hexdigit)
            .map(|c| c.to_ascii_uppercase())
            .collect::<String>()
    };
    let expected = normalize(&certificate.info.fingerprint.colon_hex());
    !expected.is_empty() && normalize(typed) == expected
}

fn account_view<'a>(
    request: &'a AccountRequest,
    username: &'a str,
    password: &'a str,
) -> Element<'a, Message> {
    let mut content = column![
        text(strings::RDP_ACCOUNT_TITLE).size(18),
        text(strings::rdp_account_intro(&request.target.endpoint())).size(13),
        text_input(strings::RDP_USERNAME_PLACEHOLDER, username)
            .id(INPUT_ID)
            .on_input(Message::Username)
            .on_submit(Message::Submit),
    ]
    .spacing(8);
    if request.needs_password {
        content = content.push(
            text_input(strings::RDP_PASSWORD_PLACEHOLDER, password)
                .secure(true)
                .on_input(Message::Password)
                .on_submit(Message::Submit),
        );
    } else {
        content = content.push(text(strings::RDP_PASSWORD_FROM_VAULT).size(13));
    }
    let submit = button(text(strings::RDP_CONNECT));
    content
        .push(
            row![
                space::horizontal(),
                button(text(strings::PROMPT_CANCEL))
                    .style(button::secondary)
                    .on_press(Message::Cancel),
                if username.trim().is_empty() {
                    submit
                } else {
                    submit.on_press(Message::Submit)
                },
            ]
            .spacing(8),
        )
        .into()
}

fn trust_view<'a>(certificate: &'a UntrustedCertificate, typed: &'a str) -> Element<'a, Message> {
    let info = &certificate.info;
    let endpoint = clean_remote_text(&info.endpoint, MAX_NAME);
    let (title, intro) = match &certificate.problem {
        TrustProblem::Unknown { reason } => (
            text(strings::RDP_CERT_UNKNOWN_TITLE).size(18),
            strings::rdp_cert_unknown_intro(&endpoint, &clean_remote_text(reason, MAX_NAME)),
        ),
        TrustProblem::Changed { .. } => (
            text(strings::RDP_CERT_CHANGED_TITLE)
                .size(18)
                .style(text::danger),
            strings::rdp_cert_changed_intro(&endpoint),
        ),
    };
    let mut content = column![
        title,
        text(intro),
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
    ]
    .spacing(8);
    let reject = button(text(strings::RDP_CERT_REJECT))
        .style(button::secondary)
        .on_press(Message::Trust(TrustDecision::Reject));
    let buttons = match &certificate.problem {
        TrustProblem::Unknown { .. } => {
            content = content.push(text(strings::RDP_CERT_VERIFY_ADVICE).size(13));
            row![
                space::horizontal(),
                reject,
                button(text(strings::RDP_CERT_ACCEPT_ONCE))
                    .style(button::secondary)
                    .on_press(Message::Trust(TrustDecision::AcceptOnce)),
                button(text(strings::RDP_CERT_REMEMBER))
                    .on_press(Message::Trust(TrustDecision::AcceptAndRemember)),
            ]
        }
        TrustProblem::Changed { pinned } => {
            content = content
                .push(
                    text(strings::rdp_cert_pinned(&pinned.colon_hex()))
                        .font(Font::MONOSPACE)
                        .size(12),
                )
                .push(text(strings::RDP_CERT_CHANGED_ADVICE).size(13))
                .push(
                    text_input(strings::RDP_CERT_TYPE_PLACEHOLDER, typed)
                        .id(INPUT_ID)
                        .font(Font::MONOSPACE)
                        .on_input(Message::Typed)
                        .on_submit(Message::Submit),
                );
            let replace = button(text(strings::RDP_CERT_REPLACE)).style(button::danger);
            row![
                space::horizontal(),
                reject,
                if fingerprint_matches(typed, certificate) {
                    replace.on_press(Message::Submit)
                } else {
                    replace
                },
            ]
        }
    };
    content.push(buttons.spacing(8)).into()
}

#[cfg(test)]
mod tests {
    use transitus_core::model::RdpSecurity;
    use transitus_rdp::{CertificateInfo, Fingerprint};

    use super::*;
    use crate::rdp_session::RdpKey;

    fn target() -> RdpTarget {
        RdpTarget {
            key: RdpKey::Quick {
                host: "win".into(),
                port: 3389,
            },
            title: "win".into(),
            host: "win".into(),
            port: 3389,
            security: RdpSecurity::Nla,
            credential: None,
            scale_percent: None,
            reconnect_attempts: 5,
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
            },
            String::new(),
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
    fn a_changed_certificate_needs_its_new_fingerprint_typed() {
        let mut queue = PromptQueue::default();
        let (ask, mut rx) = ask(TrustProblem::Changed {
            pinned: Fingerprint::of(b"old"),
        });
        let new = ask.certificate.info.fingerprint.colon_hex();
        queue.ask_trust(ask);
        queue.update(Message::Typed("AB:CD".into()));
        queue.update(Message::Submit);
        assert!(rx.try_recv().is_err(), "a wrong fingerprint does nothing");

        queue.update(Message::Typed(new.to_lowercase().replace(':', " ")));
        queue.update(Message::Submit);

        assert_eq!(rx.try_recv(), Ok(TrustDecision::AcceptAndRemember));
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
}
