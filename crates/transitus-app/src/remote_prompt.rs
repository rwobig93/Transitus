//! What the remote desktop connect questions of RDP (`rdp_session::prompt`) and VNC
//! (`vnc::prompt`) share, so both ask the same way: a modal dialog in the window of the tab that
//! asks, queued behind the questions before it.
//!
//! - [`Reply`] is the one-shot answer a session waits on, closed once nobody waits any more;
//! - [`IdentityQuestion`] is an unknown or changed server identity question, built by each
//!   protocol from what its server presented, with its buttons, its answers and its keys;
//! - [`dialog`] is the card a queued question is drawn in.
//!
//! # Security
//!
//! A server identity is the user's decision alone: nothing answers it on their behalf, and a
//! question whose session went away is withdrawn (its [`Reply`] is closed). A *changed* identity
//! shows the previous and the presented fingerprint side by side, "Close" first and "Update and
//! connect" never the default, and offers no trust-once; [`IdentityQuestion::answer`] turns a
//! stray trust-once into a rejection, and an update too under the admin policy that forbids it
//! (7-16), when the question then offers Close only. Server text is shown as plain text.
//!
//! # Keyboard
//!
//! The question starts with focus on Reject (Close for a changed identity). Escape rejects from
//! any focus and Enter presses only the focused button (nothing focused, nothing happens): there
//! is no Enter default, so accepting means moving focus to an accept button and pressing it.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use iced::widget::{Column, column, container, row, space, text};
use iced::{Element, Font, Length};
use tokio::sync::oneshot;

use crate::dialogs::ModalKeys;
use crate::strings;
use crate::style;
use crate::widgets::key_button::key_button;

/// The width of a connect dialog.
const DIALOG_WIDTH: f32 = 640.0;

/// A one-shot answer that can travel inside a (cloneable) message.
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
    pub fn new(sender: oneshot::Sender<T>) -> Self {
        Self(Arc::new(Mutex::new(Some(sender))))
    }

    /// Answers; false when already answered or nobody waits any more.
    pub fn send(&self, value: T) -> bool {
        let sender = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        sender.is_some_and(|sender| sender.send(value).is_ok())
    }

    /// Whether nobody waits for the answer any more (answered, or the session gave up).
    pub fn is_closed(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_none_or(oneshot::Sender::is_closed)
    }
}

/// The answers of a server identity question, in the decision type of each protocol.
pub trait Decision: Copy + PartialEq + fmt::Debug + Send + 'static {
    const REJECT: Self;
    /// Trust for this connection only; never for a changed identity.
    const ACCEPT_ONCE: Self;
    /// Trust and remember (pin); for a changed identity this replaces the old pin.
    const ACCEPT_AND_REMEMBER: Self;
}

impl Decision for transitus_rdp::TrustDecision {
    const REJECT: Self = Self::Reject;
    const ACCEPT_ONCE: Self = Self::AcceptOnce;
    const ACCEPT_AND_REMEMBER: Self = Self::AcceptAndRemember;
}

impl Decision for transitus_rfb::security::TrustDecision {
    const REJECT: Self = Self::Reject;
    const ACCEPT_ONCE: Self = Self::AcceptOnce;
    const ACCEPT_AND_REMEMBER: Self = Self::AcceptAndStore;
}

/// The buttons of an unknown identity question, in display order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Labels {
    pub reject: &'static str,
    pub once: &'static str,
    pub remember: &'static str,
}

/// What an unknown identity question shows: the title, lines under it, the fingerprint
/// (monospace) and notes under that, all plain text cleaned by the protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownIdentity {
    pub title: String,
    pub lines: Vec<String>,
    pub fingerprint: String,
    pub notes: Vec<String>,
    pub labels: Labels,
}

/// What a changed identity question shows: the previously trusted and the presented
/// fingerprint side by side (with what the server showed for the previous one, when known),
/// then details of the presented identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangedIdentity {
    pub title: String,
    pub previous: String,
    pub previous_note: Option<String>,
    pub current: String,
    pub details: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Presented {
    Unknown(UnknownIdentity),
    Changed(ChangedIdentity),
}

/// A server identity question. See the module docs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityQuestion {
    pub presented: Presented,
    /// Admin policy (7-16): a changed identity cannot be accepted.
    pub forbid_update: bool,
}

impl IdentityQuestion {
    pub fn new(presented: Presented, forbid_update: bool) -> Self {
        Self {
            presented,
            forbid_update,
        }
    }

    pub fn is_changed(&self) -> bool {
        matches!(self.presented, Presented::Changed(_))
    }

    /// What `decision` counts as: trust-once is not allowed for a changed identity, and
    /// neither is an update under the admin policy, so either is a rejection there.
    pub fn answer<D: Decision>(&self, decision: D) -> D {
        let refused = decision == D::ACCEPT_ONCE
            || (self.forbid_update && decision == D::ACCEPT_AND_REMEMBER);
        if self.is_changed() && refused {
            D::REJECT
        } else {
            decision
        }
    }

    /// The buttons in display order with what each answers. Reject (Close) comes first, is the
    /// primary button and has focus; a changed identity offers Close and Update, or Close only
    /// under the admin policy.
    pub fn choices<D: Decision>(&self) -> Vec<(&'static str, D)> {
        match &self.presented {
            Presented::Unknown(shown) => vec![
                (shown.labels.reject, D::REJECT),
                (shown.labels.once, D::ACCEPT_ONCE),
                (shown.labels.remember, D::ACCEPT_AND_REMEMBER),
            ],
            Presented::Changed(_) if self.forbid_update => {
                vec![(strings::IDENTITY_CHANGED_CLOSE, D::REJECT)]
            }
            Presented::Changed(_) => vec![
                (strings::IDENTITY_CHANGED_CLOSE, D::REJECT),
                (strings::IDENTITY_CHANGED_UPDATE, D::ACCEPT_AND_REMEMBER),
            ],
        }
    }

    /// The question's keys: Escape rejects (Close on a changed identity is a rejection too) and
    /// there is no Enter default.
    pub fn keys<M, D: Decision>(&self, answer: impl Fn(D) -> M) -> ModalKeys<M> {
        let scope = if self.is_changed() {
            "changed-identity"
        } else {
            "identity"
        };
        ModalKeys::new(scope).cancel(answer(D::REJECT))
    }

    /// The question's content; its first button has `focus_id`, and each button sends what
    /// `answer` makes of its decision.
    pub fn view<'a, M: Clone + 'a, D: Decision>(
        self,
        focus_id: &'static str,
        answer: impl Fn(D) -> M,
    ) -> Element<'a, M> {
        let changed = self.is_changed();
        let mut buttons = row![space::horizontal()].spacing(8);
        for (index, (label, decision)) in self.choices::<D>().into_iter().enumerate() {
            let style = match (index, changed) {
                (0, _) => style::button_primary,
                (_, true) => style::button_danger,
                (_, false) => style::button_secondary,
            };
            let choice = key_button(text(label))
                .style(style)
                .on_press(answer(decision));
            buttons = buttons.push(if index == 0 {
                choice.id(focus_id)
            } else {
                choice
            });
        }
        let mut content = match self.presented {
            Presented::Unknown(shown) => unknown_view(shown),
            Presented::Changed(shown) => changed_view(shown),
        };
        if changed && self.forbid_update {
            content = content.push(text(strings::CHANGED_IDENTITY_FORBIDDEN).size(13));
        }
        content.push(buttons).into()
    }
}

fn unknown_view<'a, M: 'a>(shown: UnknownIdentity) -> Column<'a, M> {
    let mut content = column![text(shown.title).size(18)].spacing(8);
    for line in shown.lines {
        content = content.push(text(line));
    }
    content = content.push(text(shown.fingerprint).font(Font::MONOSPACE).size(12));
    for note in shown.notes {
        content = content.push(text(note).size(13));
    }
    content
}

fn changed_view<'a, M: 'a>(shown: ChangedIdentity) -> Column<'a, M> {
    let fingerprint = |label: &'static str, value: String, note: Option<String>| {
        let mut lines = column![
            text(label).size(13),
            text(value).font(Font::MONOSPACE).size(12),
        ]
        .spacing(4)
        .width(Length::FillPortion(1));
        if let Some(note) = note {
            lines = lines.push(text(note).font(Font::MONOSPACE).size(12));
        }
        lines
    };
    let mut content = column![
        text(shown.title).size(18).style(text::danger),
        text(strings::IDENTITY_CHANGED_WARNING)
            .size(13)
            .style(text::danger),
        row![
            fingerprint(
                strings::IDENTITY_CHANGED_PREVIOUS,
                shown.previous,
                shown.previous_note
            ),
            fingerprint(strings::IDENTITY_CHANGED_CURRENT, shown.current, None),
        ]
        .spacing(16),
    ]
    .spacing(8);
    for detail in shown.details {
        content = content.push(text(detail).size(13));
    }
    content
}

/// The card a connect question is drawn in, under `keys`, with how many more questions wait
/// behind it.
pub fn dialog<'a, M: Clone + 'a>(
    body: Element<'a, M>,
    behind: usize,
    keys: ModalKeys<M>,
) -> Element<'a, M> {
    let mut content = column![body].spacing(8);
    if behind > 0 {
        content = content.push(text(strings::prompt_more_waiting(behind)).size(12));
    }
    let card: Element<'a, M> = container(style::scroll(content))
        .padding(16)
        .max_width(DIALOG_WIDTH)
        .max_height(640)
        .style(style::card)
        .into();
    keys.wrap(card)
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;

    use super::*;
    use crate::dialogs::keys::harness::{Ui, press, release};

    const FOCUS: &str = "remote-prompt-test";

    fn unknown(forbid_update: bool) -> IdentityQuestion {
        IdentityQuestion::new(
            Presented::Unknown(UnknownIdentity {
                title: "unknown".into(),
                lines: vec!["line".into()],
                fingerprint: "aa:bb".into(),
                notes: vec!["check it".into()],
                labels: Labels {
                    reject: "Reject",
                    once: "Once",
                    remember: "Remember",
                },
            }),
            forbid_update,
        )
    }

    fn changed(forbid_update: bool) -> IdentityQuestion {
        IdentityQuestion::new(
            Presented::Changed(ChangedIdentity {
                title: "changed".into(),
                previous: "aa:aa".into(),
                previous_note: Some("shown before".into()),
                current: "bb:bb".into(),
                details: vec!["detail".into()],
            }),
            forbid_update,
        )
    }

    /// The keys of `question` around its content, as a queue draws it.
    fn drawn<D: Decision>(question: &IdentityQuestion) -> Element<'static, D> {
        let keys = question.keys(|decision: D| decision);
        dialog(
            question.clone().view(FOCUS, |decision: D| decision),
            0,
            keys,
        )
    }

    /// Runs `check` for the decision types of both protocols.
    fn for_both(check: impl Fn(&dyn Fn(&IdentityQuestion) -> Vec<String>, Probe)) {
        check(
            &|q| names(q.choices::<transitus_rdp::TrustDecision>()),
            Probe::Rdp,
        );
        check(
            &|q| names(q.choices::<transitus_rfb::security::TrustDecision>()),
            Probe::Vnc,
        );
    }

    #[derive(Clone, Copy, Debug)]
    enum Probe {
        Rdp,
        Vnc,
    }

    fn names<D: Decision>(choices: Vec<(&'static str, D)>) -> Vec<String> {
        choices
            .into_iter()
            .map(|(label, decision)| format!("{label}={decision:?}"))
            .collect()
    }

    /// What pressing the keys of `run` on `question`'s dialog sent, for both decision types,
    /// as the decisions' debug names with the accept one of each protocol called "Remember".
    fn keyed(question: &IdentityQuestion, run: impl Fn(&mut dyn KeyRun)) -> [Vec<String>; 2] {
        fn one<D: Decision>(
            question: &IdentityQuestion,
            run: &impl Fn(&mut dyn KeyRun),
        ) -> Vec<String> {
            let mut ui = Ui::new(drawn::<D>(question));
            let mut runner = Runner::<D> {
                ui: &mut ui,
                sent: Vec::new(),
            };
            run(&mut runner);
            runner
                .sent
                .iter()
                .map(|decision| canonical(*decision))
                .collect()
        }
        [
            one::<transitus_rdp::TrustDecision>(question, &run),
            one::<transitus_rfb::security::TrustDecision>(question, &run),
        ]
    }

    /// The decision as one name for both protocols.
    fn canonical<D: Decision>(decision: D) -> String {
        if decision == D::REJECT {
            "Reject".into()
        } else if decision == D::ACCEPT_ONCE {
            "Once".into()
        } else if decision == D::ACCEPT_AND_REMEMBER {
            "Remember".into()
        } else {
            format!("{decision:?}")
        }
    }

    /// Key presses on a built dialog, whatever its decision type.
    trait KeyRun {
        fn focus_first(&mut self);
        fn tab(&mut self);
        fn tap(&mut self, key: Named);
        fn send(&mut self, events: &[iced::Event]);
        fn focused_position(&mut self) -> Option<usize>;
        fn focusables(&mut self) -> usize;
    }

    struct Runner<'u, 'a, D> {
        ui: &'u mut Ui<'a, D>,
        sent: Vec<D>,
    }

    impl<D: Decision> KeyRun for Runner<'_, '_, D> {
        fn focus_first(&mut self) {
            self.ui.focus(FOCUS);
        }
        fn tab(&mut self) {
            self.ui.tab();
        }
        fn tap(&mut self, key: Named) {
            let sent = self.ui.tap(key);
            self.sent.extend(sent);
        }
        fn send(&mut self, events: &[iced::Event]) {
            let sent = self.ui.send(events, None);
            self.sent.extend(sent);
        }
        fn focused_position(&mut self) -> Option<usize> {
            self.ui.focused_position()
        }
        fn focusables(&mut self) -> usize {
            self.ui.focusables().len()
        }
    }

    fn escape() -> iced::Event {
        press(Named::Escape, false)
    }

    #[test]
    fn an_unknown_identity_offers_reject_first_then_both_accepts_for_both_protocols() {
        for_both(|choices, probe| {
            let shown = choices(&unknown(false));
            assert_eq!(shown.len(), 3, "{probe:?}");
            assert!(shown[0].starts_with("Reject="), "{probe:?} {shown:?}");
            assert!(shown[0].ends_with("Reject"), "{probe:?} {shown:?}");
            assert!(shown[1].starts_with("Once=AcceptOnce"), "{probe:?}");
            assert!(shown[2].starts_with("Remember=Accept"), "{probe:?}");
            // The admin policy is about changed identities only.
            assert_eq!(choices(&unknown(true)), shown, "{probe:?}");
        });
    }

    #[test]
    fn a_changed_identity_offers_close_and_update_or_close_only_under_the_policy() {
        assert_eq!(strings::IDENTITY_CHANGED_UPDATE, "Update and connect");
        assert_eq!(strings::IDENTITY_CHANGED_CLOSE, "Close");
        for_both(|choices, probe| {
            let shown = choices(&changed(false));
            assert_eq!(shown.len(), 2, "no trust-once: {probe:?} {shown:?}");
            assert_eq!(shown[0], "Close=Reject", "{probe:?}");
            assert!(
                shown[1].starts_with("Update and connect=Accept"),
                "{probe:?}"
            );
            assert_eq!(choices(&changed(true)), ["Close=Reject"], "{probe:?}");
        });
    }

    #[test]
    fn a_stray_trust_once_or_a_forbidden_update_of_a_changed_identity_is_a_rejection() {
        fn check<D: Decision>() {
            for (question, given, expected) in [
                (changed(false), D::ACCEPT_ONCE, D::REJECT),
                (
                    changed(false),
                    D::ACCEPT_AND_REMEMBER,
                    D::ACCEPT_AND_REMEMBER,
                ),
                (changed(false), D::REJECT, D::REJECT),
                (changed(true), D::ACCEPT_AND_REMEMBER, D::REJECT),
                (changed(true), D::ACCEPT_ONCE, D::REJECT),
                (unknown(false), D::ACCEPT_ONCE, D::ACCEPT_ONCE),
                (
                    unknown(true),
                    D::ACCEPT_AND_REMEMBER,
                    D::ACCEPT_AND_REMEMBER,
                ),
            ] {
                assert_eq!(
                    question.answer(given),
                    expected,
                    "{given:?} on {question:?}"
                );
            }
        }
        check::<transitus_rdp::TrustDecision>();
        check::<transitus_rfb::security::TrustDecision>();
        assert_eq!(
            changed(false).answer(transitus_rfb::security::TrustDecision::Unavailable),
            transitus_rfb::security::TrustDecision::Unavailable
        );
    }

    #[test]
    fn the_policy_message_adds_a_line_to_the_changed_question() {
        use crate::dialogs::keys::harness::natural_height;

        let height = |question: IdentityQuestion| {
            natural_height(question.view(FOCUS, |decision: transitus_rdp::TrustDecision| decision))
        };
        assert!(height(changed(true)) > height(changed(false)));
        assert!(height(unknown(false)) > 0.0);
    }

    #[test]
    fn reject_is_pressed_by_enter_or_space_on_its_focus_and_escape_rejects_from_any_focus() {
        for question in [unknown(false), changed(false), changed(true)] {
            for keys in ["enter", "space"] {
                let sent = keyed(&question, |ui| {
                    ui.focus_first();
                    assert_eq!(ui.focused_position(), Some(0), "Reject or Close first");
                    ui.tap(if keys == "enter" {
                        Named::Enter
                    } else {
                        Named::Space
                    });
                });
                assert_eq!(sent, [["Reject"], ["Reject"]], "{keys} on {question:?}");
            }
            for tabs in [None, Some(0), Some(1), Some(2)] {
                let sent = keyed(&question, |ui| {
                    if let Some(tabs) = tabs {
                        ui.focus_first();
                        for _ in 0..tabs {
                            ui.tab();
                        }
                    }
                    ui.send(&[escape()]);
                });
                assert_eq!(sent, [["Reject"], ["Reject"]], "after {tabs:?} tabs");
            }
        }
    }

    #[test]
    fn enter_with_nothing_focused_does_nothing_and_there_is_no_enter_default() {
        for question in [unknown(false), changed(false)] {
            let sent = keyed(&question, |ui| {
                assert_eq!(ui.focused_position(), None, "nothing focused yet");
                ui.tap(Named::Enter);
            });
            assert_eq!(sent, [Vec::<String>::new(), Vec::new()]);
            let keys = question.keys(|decision: transitus_rdp::TrustDecision| decision);
            assert!(keys.default_message().is_none());
            assert_eq!(
                keys.cancel_message(),
                Some(&transitus_rdp::TrustDecision::Reject)
            );
        }
    }

    #[test]
    fn accepting_needs_focus_on_an_accept_button_and_a_press() {
        for (tabs, expected) in [(1, "Once"), (2, "Remember")] {
            let sent = keyed(&unknown(false), |ui| {
                ui.focus_first();
                for _ in 0..tabs {
                    ui.tab();
                }
                assert_eq!(ui.focused_position(), Some(tabs));
                ui.tap(Named::Enter);
            });
            assert_eq!(sent, [[expected], [expected]]);
        }
        let sent = keyed(&changed(false), |ui| {
            ui.focus_first();
            ui.tab();
            ui.tap(Named::Enter);
        });
        assert_eq!(
            sent,
            [["Remember"], ["Remember"]],
            "Update, pressed on purpose"
        );
    }

    #[test]
    fn no_amount_of_enter_or_escape_accepts() {
        for question in [unknown(false), changed(false)] {
            let sent = keyed(&question, |ui| {
                ui.tap(Named::Enter);
                ui.focus_first();
                ui.tap(Named::Enter);
                ui.tap(Named::Enter);
                ui.send(&[escape()]);
            });
            for sent in sent {
                assert!(!sent.is_empty());
                assert!(sent.iter().all(|answer| answer == "Reject"), "{sent:?}");
            }
        }
    }

    #[test]
    fn under_the_policy_close_is_the_only_button() {
        let sent = keyed(&changed(true), |ui| {
            assert_eq!(ui.focusables(), 1, "Close only");
            ui.focus_first();
            ui.tap(Named::Enter);
        });
        assert_eq!(sent, [["Reject"], ["Reject"]]);
    }

    #[test]
    fn an_enter_held_down_from_before_the_question_cannot_answer_it() {
        let sent = keyed(&unknown(false), |ui| {
            ui.focus_first();
            let mut events: Vec<iced::Event> = (0..20).map(|_| press(Named::Enter, true)).collect();
            events.push(release(Named::Enter));
            ui.send(&events);
        });
        assert_eq!(sent, [Vec::<String>::new(), Vec::new()]);
    }

    #[test]
    fn the_dialog_says_when_more_questions_wait() {
        use crate::dialogs::keys::harness::natural_height;

        let question = unknown(false);
        let height = |behind| {
            let keys = question.keys(|decision: transitus_rdp::TrustDecision| decision);
            natural_height(dialog(
                question.clone().view(FOCUS, |decision| decision),
                behind,
                keys,
            ))
        };
        assert!(height(2) > height(0), "the footer line");
    }
}
