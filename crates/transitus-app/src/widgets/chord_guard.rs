//! A transparent wrapper that keeps Alt chords out of the widgets under it.
//!
//! An Alt chord (`chords::chrome::Chord::uses_alt`: the connect bar's Alt+R while that is its chord)
//! is acted on by a subscription, but a key press with Alt still carries its character as
//! `text`, and iced inputs insert any printable `text` whatever the modifiers. [`ChordGuard`]
//! wraps a window's root element and captures such a press before the widgets under it see it,
//! so no input types the letter and no terminal or editor sends it. With the connect bar chord
//! set to Ctrl+Shift or off there is no Alt chord, and Alt+R passes through like any Alt key.
//! The subscription still sees the event, because subscriptions get every event with its status.
//! Every other event passes through untouched; the guard draws nothing and takes no focus.

use iced::advanced::Shell;
use iced::advanced::layout::Layout;
use iced::{Element, Event, Theme, keyboard, mouse};

use super::delegate::{Delegate, DelegateBehavior};
use crate::chords::chrome::Chord;

/// Wraps `content` so the app's Alt chord never reaches it.
pub fn chord_guard<'a, Message, Renderer>(
    content: impl Into<Element<'a, Message, Theme, Renderer>>,
) -> Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    Delegate::new(content.into(), AltChords).into()
}

/// Captures a press of the app's Alt chord before the child sees it. See the module docs.
struct AltChords;

impl<Message, Renderer> DelegateBehavior<Message, Renderer> for AltChords {
    type State = ();

    fn update(
        &mut self,
        _state: &mut Self::State,
        event: &Event,
        _layout: Layout<'_>,
        _cursor: mouse::Cursor,
        shell: &mut Shell<'_, Message>,
    ) -> bool {
        let captured = matches!(
            event,
            Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. })
                if Chord::of(key, *modifiers).is_some_and(Chord::uses_alt)
        );
        if captured {
            shell.capture_event();
        }
        captured
    }
}

#[cfg(test)]
mod tests {
    use iced::advanced::widget::{Id, operation::focusable};
    use iced::keyboard::{Key, Location, Modifiers, key};
    use iced::widget::text_input;

    use transitus_core::settings::ConnectBarChord;

    use super::*;
    use crate::chords::chrome::ConnectBarChordSetting;
    use crate::widgets::key_button::test_support::{Recorder, Ui, build, run, send};

    #[derive(Clone, Debug, PartialEq)]
    enum Msg {
        Typed(String),
    }

    fn press(letter: &str, modifiers: Modifiers) -> Event {
        let key = Key::Character(letter.into());
        Event::Keyboard(keyboard::Event::KeyPressed {
            key: key.clone(),
            modified_key: key,
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: Location::Standard,
            modifiers,
            text: Some(letter.into()),
            repeat: false,
        })
    }

    fn view(guarded: bool) -> Ui<Msg> {
        let input = text_input::<Msg, Theme, Recorder>("", "")
            .id("guarded")
            .on_input(Msg::Typed);
        let mut ui = build(if guarded {
            chord_guard(input)
        } else {
            input.into()
        });
        run(
            &mut ui,
            Box::new(focusable::focus::<()>(Id::new("guarded"))),
        );
        ui
    }

    #[test]
    fn without_the_guard_alt_r_types_a_letter() {
        let mut ui = view(false);
        assert_eq!(
            send(&mut ui, &[press("r", Modifiers::ALT)], None),
            [Msg::Typed("r".into())],
            "the premise: an input inserts the text of an Alt press"
        );
    }

    #[test]
    fn the_guard_keeps_alt_r_from_a_focused_input() {
        let _setting = ConnectBarChordSetting::scoped(ConnectBarChord::AltR);
        let mut ui = view(true);
        assert!(send(&mut ui, &[press("r", Modifiers::ALT)], None).is_empty());
        assert!(send(&mut ui, &[press("R", Modifiers::ALT)], None).is_empty());
    }

    #[test]
    fn the_guard_lets_alt_r_through_when_the_connect_bar_has_another_chord_or_none() {
        for connect in [ConnectBarChord::CtrlShift, ConnectBarChord::Off] {
            let _setting = ConnectBarChordSetting::scoped(connect);
            let mut ui = view(true);
            assert_eq!(
                send(&mut ui, &[press("r", Modifiers::ALT)], None),
                [Msg::Typed("r".into())],
                "{connect:?}"
            );
        }
    }

    #[test]
    fn the_guard_leaves_every_other_key_alone() {
        for (letter, modifiers) in [
            ("r", Modifiers::empty()),
            ("r", Modifiers::SHIFT),
            ("r", Modifiers::CTRL | Modifiers::ALT),
            ("r", Modifiers::ALT | Modifiers::SHIFT),
            ("q", Modifiers::ALT),
        ] {
            let mut ui = view(true);
            assert_eq!(
                send(&mut ui, &[press(letter, modifiers)], None),
                [Msg::Typed(letter.into())],
                "{letter} with {modifiers:?}"
            );
        }
    }
}
