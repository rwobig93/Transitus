//! A transparent wrapper that keeps Alt chords out of the widgets under it.
//!
//! An Alt chord (`chrome_keys::Chord::uses_alt`: the connect bar's Alt+R while that is its chord)
//! is acted on by a subscription, but a key press with Alt still carries its character as
//! `text`, and iced inputs insert any printable `text` whatever the modifiers. [`ChordGuard`]
//! wraps a window's root element and captures such a press before the widgets under it see it,
//! so no input types the letter and no terminal or editor sends it. With the connect bar chord
//! set to Ctrl+Shift or off there is no Alt chord, and Alt+R passes through like any Alt key.
//! The subscription still sees the event, because subscriptions get every event with its status.
//! Every other event passes through untouched; the guard draws nothing and takes no focus.

use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::widget::{Operation, Tree, Widget};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::{Element, Event, Length, Rectangle, Size, Theme, Vector, keyboard, mouse};

use crate::chrome_keys::Chord;

/// Wraps `content` so the app's Alt chord never reaches it.
pub fn chord_guard<'a, Message, Renderer>(
    content: impl Into<Element<'a, Message, Theme, Renderer>>,
) -> Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    Element::new(ChordGuard {
        inner: content.into(),
    })
}

/// The wrapper. See the module docs.
struct ChordGuard<'a, Message, Renderer = iced::Renderer> {
    inner: Element<'a, Message, Theme, Renderer>,
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for ChordGuard<'_, Message, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.inner)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(slice::from_ref(&self.inner));
    }

    fn size(&self) -> Size<Length> {
        self.inner.as_widget().size()
    }

    fn size_hint(&self) -> Size<Length> {
        self.inner.as_widget().size_hint()
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.inner
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits)
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
        self.inner
            .as_widget_mut()
            .operate(&mut tree.children[0], layout, renderer, operation);
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        if let Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. }) = event
            && Chord::of(key, *modifiers).is_some_and(Chord::uses_alt)
        {
            shell.capture_event();
            return;
        }

        self.inner.as_widget_mut().update(
            &mut tree.children[0],
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        );
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        self.inner.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.inner.as_widget().mouse_interaction(
            &tree.children[0],
            layout,
            cursor,
            viewport,
            renderer,
        )
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        self.inner.as_widget_mut().overlay(
            &mut tree.children[0],
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

#[cfg(test)]
mod tests {
    use iced::advanced::widget::{Id, operation::focusable};
    use iced::keyboard::{Key, Location, Modifiers, key};
    use iced::widget::text_input;

    use transitus_core::settings::ConnectBarChord;

    use super::*;
    use crate::chrome_keys::ConnectBarChordSetting;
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
