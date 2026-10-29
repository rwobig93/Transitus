//! The FTPS server certificate question ([`CertificateRequest`]): an FTP file session
//! (`files::ftp`) asks it through the `PromptHub` when the OS trust store and the pins do not
//! vouch for a certificate, and it is answered in the prompt dialogs.
//!
//! It looks and behaves like the RDP certificate prompt (7-2, 7-15, 7-16): an unknown
//! certificate offers Reject (focused, what Escape answers), trust for this session, or trust
//! and remember (pin); a changed one shows both fingerprints with Close first and Update second
//! and never trusts once; under the admin policy that forbids accepting a changed identity it
//! offers Close only. Certificate names come from the server and are shown as plain text with
//! control characters removed.

use iced::widget::{Column, column, row, text};
use iced::{Element, Font, Length};
use transitus_ftp::{TrustDecision, TrustProblem, UntrustedCertificate};

use super::{Message, PROMPT_INPUT_ID};
use crate::session::status_bar::clean_remote_text;
use crate::strings;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

/// Longest certificate name shown, in characters.
const MAX_NAME: usize = 300;

/// An untrusted FTPS certificate of the server at `host`:`port`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateRequest {
    /// The server's host as the session names it; tabs connecting to it show a waiting mark.
    pub host: String,
    pub port: u16,
    pub certificate: UntrustedCertificate,
    /// The login inherited from a profile the session signs in with once the certificate is
    /// trusted; the question names it.
    pub sign_in: Option<String>,
}

impl CertificateRequest {
    fn changed(&self) -> bool {
        matches!(self.certificate.problem, TrustProblem::Changed { .. })
    }

    /// The answer `decision` counts as: trusting a changed certificate once is a rejection (the
    /// TLS layer refuses it too), and so is updating it while the admin policy forbids that.
    pub fn allowed(&self, decision: TrustDecision, forbid_changed_update: bool) -> TrustDecision {
        match decision {
            TrustDecision::AcceptOnce if self.changed() => TrustDecision::Reject,
            TrustDecision::AcceptAndRemember if self.changed() && forbid_changed_update => {
                TrustDecision::Reject
            }
            decision => decision,
        }
    }

    /// The keyboard scope of the dialog.
    pub fn scope(&self) -> &'static str {
        if self.changed() {
            "changed-certificate"
        } else {
            "certificate"
        }
    }
}

/// The dialog body: the unknown or the changed certificate, with its buttons.
pub fn view(request: &CertificateRequest, forbidden: bool) -> Element<'_, Message> {
    let info = &request.certificate.info;
    let clean = |value: &str| clean_remote_text(value, MAX_NAME);
    let details = column![
        text(strings::rdp_cert_subject(&clean(&info.subject))).size(13),
        text(strings::rdp_cert_issuer(&clean(&info.issuer))).size(13),
        text(strings::rdp_cert_expires(&clean(&info.not_after))).size(13),
    ]
    .spacing(4);
    let with_sign_in = |content: Column<'static, Message>| match request.sign_in.clone() {
        Some(sign_in) => content.push(text(sign_in).size(13)),
        None => content,
    };
    let content = match &request.certificate.problem {
        TrustProblem::Unknown { reason } => with_sign_in(column![
            WindowHeader::new(strings::RDP_CERT_UNKNOWN_TITLE),
            text(strings::rdp_cert_unknown_intro(
                &clean(&info.endpoint),
                &clean(reason)
            )),
            details,
            text(strings::rdp_cert_fingerprint(&info.fingerprint.colon_hex()))
                .font(Font::MONOSPACE)
                .size(12),
        ])
        .push(text(strings::RDP_CERT_VERIFY_ADVICE).size(13)),
        TrustProblem::Changed { pinned } => {
            let fingerprint = |label: &'static str, value: String| {
                column![
                    text(label).size(13),
                    text(value).font(Font::MONOSPACE).size(12),
                ]
                .spacing(4)
                .width(Length::FillPortion(1))
            };
            let mut changed = with_sign_in(column![
                WindowHeader::new(strings::rdp_cert_changed_title(&clean(&info.endpoint))).danger(),
                text(strings::IDENTITY_CHANGED_WARNING)
                    .size(13)
                    .style(text::danger),
                row![
                    fingerprint(strings::IDENTITY_CHANGED_PREVIOUS, pinned.colon_hex()),
                    fingerprint(
                        strings::IDENTITY_CHANGED_CURRENT,
                        info.fingerprint.colon_hex()
                    ),
                ]
                .spacing(16),
                details,
            ]);
            if forbidden {
                changed = changed.push(text(strings::CHANGED_IDENTITY_FORBIDDEN).size(13));
            }
            changed
        }
    };
    content.push(buttons(request, forbidden)).spacing(8).into()
}

/// The buttons, safest first: it has focus and is the emphasised one; trusting means moving
/// focus to another button and pressing it.
fn buttons(request: &CertificateRequest, forbidden: bool) -> Element<'_, Message> {
    let choices: &[(&str, TrustDecision)] = match (request.changed(), forbidden) {
        (false, _) => &[
            (strings::RDP_CERT_REJECT, TrustDecision::Reject),
            (strings::RDP_CERT_ACCEPT_ONCE, TrustDecision::AcceptOnce),
            (strings::RDP_CERT_REMEMBER, TrustDecision::AcceptAndRemember),
        ],
        (true, false) => &[
            (strings::IDENTITY_CHANGED_CLOSE, TrustDecision::Reject),
            (
                strings::IDENTITY_CHANGED_UPDATE,
                TrustDecision::AcceptAndRemember,
            ),
        ],
        (true, true) => &[(strings::IDENTITY_CHANGED_CLOSE, TrustDecision::Reject)],
    };
    let mut buttons = ButtonRow::new();
    for (index, (label, decision)) in choices.iter().copied().enumerate() {
        let kind = match (index, request.changed()) {
            (0, _) => ButtonKind::Primary,
            (_, true) => ButtonKind::Danger,
            (_, false) => ButtonKind::Secondary,
        };
        let button = kind.button(label).on_press(Message::Certificate(decision));
        buttons = buttons.push(if index == 0 {
            button.id(PROMPT_INPUT_ID)
        } else {
            button
        });
    }
    buttons.into()
}

#[cfg(test)]
mod tests {
    use transitus_ftp::{CertificateInfo, Fingerprint};

    use super::super::{HubEvent, Outcome, PromptHub, PromptQueue, Showing};
    use super::*;
    use crate::session::test_support::bounded;

    fn request(problem: TrustProblem) -> CertificateRequest {
        CertificateRequest {
            host: "files.example".into(),
            port: 21,
            certificate: UntrustedCertificate {
                info: CertificateInfo {
                    endpoint: "files.example:21".into(),
                    fingerprint: Fingerprint::of(b"presented"),
                    subject: "CN=files\u{1b}[31m.example".into(),
                    issuer: "CN=files.example".into(),
                    not_after: "2030-01-01".into(),
                },
                problem,
            },
            sign_in: None,
        }
    }

    fn unknown() -> CertificateRequest {
        request(TrustProblem::Unknown {
            reason: "self-signed".into(),
        })
    }

    fn changed() -> CertificateRequest {
        request(TrustProblem::Changed {
            pinned: Fingerprint::of(b"pinned"),
        })
    }

    /// Asks `request` through a hub, answers the dialog with `message` and returns what the
    /// asking connection got.
    async fn answer(
        request: CertificateRequest,
        forbid: bool,
        message: Message,
    ) -> (TrustDecision, PromptQueue) {
        let (hub, mut rx) = PromptHub::new();
        let mut queue = PromptQueue::default();
        queue.set_forbid_changed_update(forbid);
        let asking = tokio::spawn(async move { hub.ask_certificate(request).await });
        let event = bounded(rx.recv()).await.expect("event");
        assert!(matches!(event, HubEvent::Certificate { .. }));
        assert_eq!(queue.on_hub(event), Outcome::Focus);
        assert_eq!(queue.showing(), Some(Showing::Certificate));
        drop(queue.view().expect("dialog shown"));
        queue.update(message);
        (bounded(asking).await.expect("task"), queue)
    }

    #[tokio::test]
    async fn the_answer_to_an_unknown_certificate_reaches_the_connection() {
        for decision in [
            TrustDecision::Reject,
            TrustDecision::AcceptOnce,
            TrustDecision::AcceptAndRemember,
        ] {
            let (got, queue) = answer(unknown(), false, Message::Certificate(decision)).await;
            assert_eq!(got, decision);
            assert!(queue.is_empty());
        }
        let (got, _) = answer(unknown(), false, Message::Cancel).await;
        assert_eq!(got, TrustDecision::Reject, "Escape and Cancel reject");
    }

    #[tokio::test]
    async fn a_changed_certificate_is_never_trusted_once_nor_updated_against_the_policy() {
        let once = Message::Certificate(TrustDecision::AcceptOnce);
        assert_eq!(
            answer(changed(), false, once).await.0,
            TrustDecision::Reject
        );
        let update = || Message::Certificate(TrustDecision::AcceptAndRemember);
        assert_eq!(
            answer(changed(), false, update()).await.0,
            TrustDecision::AcceptAndRemember
        );
        assert_eq!(
            answer(changed(), true, update()).await.0,
            TrustDecision::Reject
        );
        assert_eq!(
            answer(unknown(), true, update()).await.0,
            TrustDecision::AcceptAndRemember,
            "the policy is about changed identities only"
        );
    }

    #[tokio::test]
    async fn a_closed_dialog_rejects_and_a_withdrawn_question_goes_away() {
        let (hub, mut rx) = PromptHub::new();
        let mut queue = PromptQueue::default();
        let asking = tokio::spawn({
            let hub = hub.clone();
            async move { hub.ask_certificate(unknown()).await }
        });
        queue.on_hub(bounded(rx.recv()).await.expect("event"));
        drop(queue);
        assert_eq!(bounded(asking).await.expect("task"), TrustDecision::Reject);

        let mut queue = PromptQueue::default();
        let asking = tokio::spawn(async move { hub.ask_certificate(unknown()).await });
        queue.on_hub(bounded(rx.recv()).await.expect("event"));
        asking.abort();
        queue.on_hub(bounded(rx.recv()).await.expect("withdrawn"));
        assert!(queue.is_empty());
    }

    #[test]
    fn the_question_is_headed_by_a_window_title() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::ui::Part;

        assert_eq!(
            collect::<Part, _>(view(&unknown(), false)),
            [Part::WindowTitle(
                strings::RDP_CERT_UNKNOWN_TITLE.to_owned()
            )]
        );
        assert_eq!(
            collect::<Part, _>(view(&changed(), false)),
            [Part::WindowTitle(strings::rdp_cert_changed_title(
                "files.example:21"
            ))]
        );
    }

    #[test]
    fn the_question_names_an_inherited_login_and_only_then() {
        let texts = |request: &CertificateRequest| {
            crate::credential_origin::probe::texts(view(request, false))
        };
        let note = "This connection will sign in with a stored credential inherited from Ops";
        for plain in [unknown(), changed()] {
            assert!(!texts(&plain).iter().any(|line| line.contains("inherited")));
            let noted = CertificateRequest {
                sign_in: Some(note.to_owned()),
                ..plain
            };
            assert!(texts(&noted).iter().any(|line| line == note));
        }
    }

    #[test]
    fn the_question_waits_on_its_server_and_names_its_keyboard_scope() {
        let mut queue = PromptQueue::default();
        let (sender, _receiver) = tokio::sync::oneshot::channel();
        queue.on_hub(HubEvent::Certificate {
            id: 7,
            request: Box::new(unknown()),
            reply: super::super::Reply::new(sender),
        });
        assert_eq!(
            queue.askers().collect::<Vec<_>>(),
            [super::super::Asker::Host {
                host: "files.example",
                port: Some(21)
            }]
        );
        assert_eq!(unknown().scope(), "certificate");
        assert_eq!(changed().scope(), "changed-certificate");
    }
}
