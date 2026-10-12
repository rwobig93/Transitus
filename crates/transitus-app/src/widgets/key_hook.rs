//! A transparent wrapper that sees Up and Down before a focused input does (plan item 17-43).
//!
//! iced 0.14's `text_input` has no key hook, so a history recall on Up and Down cannot be
//! observed from it. [`key_hook`] wraps the input and, while something inside it has keyboard
//! focus, turns a plain Up or Down key press into an [`ArrowKey`] message and captures the event
//! so the input never sees it. With [`KeyHook::on_escape`] a plain Escape is taken the same way
//! (an iced input would otherwise drop its focus on it). It draws nothing, takes no focus of its
//! own and leaves every other event, and every press while the input is unfocused, to the
//! wrapped widget.
//!
//! Alt, Ctrl, Shift and Logo chords are never taken: they belong to shortcuts and selection.

use std::rc::Rc;
use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::widget::operation::Focusable;
use iced::advanced::widget::{Id, Operation, Tree, Widget};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::keyboard::key::Named;
use iced::{Element, Event, Length, Rectangle, Size, Theme, Vector, keyboard, mouse};

/// The keys a [`KeyHook`] reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArrowKey {
    Up,
    Down,
}

impl ArrowKey {
    /// The hooked key a press stands for: Up or Down with no modifier.
    pub fn from_key(key: &keyboard::Key, modifiers: keyboard::Modifiers) -> Option<Self> {
        if !modifiers.is_empty() {
            return None;
        }
        match key {
            keyboard::Key::Named(Named::ArrowUp) => Some(Self::Up),
            keyboard::Key::Named(Named::ArrowDown) => Some(Self::Down),
            _ => None,
        }
    }
}

/// Wraps `content` so Up and Down presses are published through `on_key` while it has focus.
pub fn key_hook<'a, Message, Renderer>(
    content: impl Into<Element<'a, Message, Theme, Renderer>>,
    on_key: impl Fn(ArrowKey) -> Message + 'a,
) -> KeyHook<'a, Message, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    KeyHook {
        inner: content.into(),
        on_key: Rc::new(on_key),
        on_escape: None,
    }
}

/// Builder for the wrapper. See the module docs.
pub struct KeyHook<'a, Message, Renderer = iced::Renderer> {
    inner: Element<'a, Message, Theme, Renderer>,
    on_key: Rc<dyn Fn(ArrowKey) -> Message + 'a>,
    on_escape: Option<Rc<dyn Fn() -> Message + 'a>>,
}

impl<'a, Message, Renderer> KeyHook<'a, Message, Renderer> {
    /// Also publishes `on_escape` for a plain Escape while the content has focus; the input
    /// never sees it, so it keeps its focus until the host decides otherwise.
    #[must_use]
    pub fn on_escape(mut self, on_escape: impl Fn() -> Message + 'a) -> Self {
        self.on_escape = Some(Rc::new(on_escape));
        self
    }
}

/// Whether a focusable widget inside `content` has keyboard focus.
pub(crate) fn has_focus<Message, Renderer>(
    content: &mut Element<'_, Message, Theme, Renderer>,
    tree: &mut Tree,
    layout: Layout<'_>,
    renderer: &Renderer,
) -> bool
where
    Renderer: iced::advanced::Renderer,
{
    let mut focus = HasFocus::default();
    content
        .as_widget_mut()
        .operate(tree, layout, renderer, &mut focus);
    focus.0
}

impl<'a, Message, Renderer> From<KeyHook<'a, Message, Renderer>>
    for Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    fn from(hook: KeyHook<'a, Message, Renderer>) -> Self {
        Element::new(hook)
    }
}

/// Whether any focusable under the operated widget has focus.
#[derive(Default)]
struct HasFocus(bool);

impl Operation for HasFocus {
    fn focusable(&mut self, _id: Option<&Id>, _bounds: Rectangle, state: &mut dyn Focusable) {
        self.0 |= state.is_focused();
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for KeyHook<'_, Message, Renderer>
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
            && !shell.is_event_captured()
        {
            let message = match ArrowKey::from_key(key, *modifiers) {
                Some(arrow) => Some((self.on_key)(arrow)),
                None => self
                    .on_escape
                    .as_ref()
                    .filter(|_| modifiers.is_empty() && *key == keyboard::Key::Named(Named::Escape))
                    .map(|on_escape| on_escape()),
            };
            if let Some(message) = message
                && has_focus(&mut self.inner, &mut tree.children[0], layout, renderer)
            {
                shell.publish(message);
                shell.capture_event();
                return;
            }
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
    use iced::advanced::widget::operation::focusable;
    use iced::keyboard::{Key, Modifiers};
    use iced::widget::{column, text_input};

    use super::*;
    use crate::widgets::key_button::test_support::{
        Recorder, Ui, build, key_event, key_event_with, run, send,
    };

    #[derive(Clone, Debug, PartialEq)]
    enum Msg {
        Hooked(ArrowKey),
        Typed(String),
    }

    fn view() -> Element<'static, Msg, Theme, Recorder> {
        let hooked = key_hook(
            text_input::<Msg, Theme, Recorder>("", "line")
                .id("hooked")
                .on_input(Msg::Typed),
            Msg::Hooked,
        );
        let other = text_input::<Msg, Theme, Recorder>("", "other")
            .id("other")
            .on_input(Msg::Typed);
        column![hooked, other].into()
    }

    fn focused_ui(id: &'static str) -> Ui<Msg> {
        let mut ui = build(view());
        run(&mut ui, Box::new(focusable::focus::<()>(Id::new(id))));
        ui
    }

    #[test]
    fn only_plain_up_and_down_are_hooked() {
        let plain = Modifiers::empty();
        assert_eq!(
            ArrowKey::from_key(&Key::Named(Named::ArrowUp), plain),
            Some(ArrowKey::Up)
        );
        assert_eq!(
            ArrowKey::from_key(&Key::Named(Named::ArrowDown), plain),
            Some(ArrowKey::Down)
        );
        for modifiers in [
            Modifiers::SHIFT,
            Modifiers::CTRL,
            Modifiers::ALT,
            Modifiers::LOGO,
        ] {
            assert_eq!(
                ArrowKey::from_key(&Key::Named(Named::ArrowUp), modifiers),
                None
            );
        }
        for key in [Named::ArrowLeft, Named::Home, Named::Enter, Named::Tab] {
            assert_eq!(ArrowKey::from_key(&Key::Named(key), plain), None);
        }
    }

    #[test]
    fn a_focused_input_reports_up_and_down_and_does_not_see_them() {
        let mut ui = focused_ui("hooked");

        let up = send(&mut ui, &[key_event(true, Named::ArrowUp, false)], None);
        let down = send(&mut ui, &[key_event(true, Named::ArrowDown, true)], None);

        assert_eq!(up, [Msg::Hooked(ArrowKey::Up)]);
        assert_eq!(down, [Msg::Hooked(ArrowKey::Down)], "a held key repeats");
    }

    #[test]
    fn an_unfocused_hook_leaves_the_keys_alone() {
        let mut ui = build(view());
        assert!(send(&mut ui, &[key_event(true, Named::ArrowUp, false)], None).is_empty());

        let mut other = focused_ui("other");
        assert!(
            send(&mut other, &[key_event(true, Named::ArrowUp, false)], None).is_empty(),
            "focus on a different input is not focus in the hook"
        );
    }

    #[test]
    fn escape_is_taken_only_when_asked_for_and_focused() {
        let view = |escape: bool| {
            let hook = key_hook(
                text_input::<Msg, Theme, Recorder>("", "line")
                    .id("hooked")
                    .on_input(Msg::Typed),
                Msg::Hooked,
            );
            let hook = if escape {
                hook.on_escape(|| Msg::Typed("escape".into()))
            } else {
                hook
            };
            Element::from(hook)
        };
        let escape = [key_event(true, Named::Escape, false)];

        let mut ui = build(view(true));
        assert!(send(&mut ui, &escape, None).is_empty(), "not focused");
        run(&mut ui, Box::new(focusable::focus::<()>(Id::new("hooked"))));
        assert_eq!(send(&mut ui, &escape, None), [Msg::Typed("escape".into())]);
        let shifted = [key_event_with(true, Named::Escape, false, Modifiers::SHIFT)];
        assert!(send(&mut ui, &shifted, None).is_empty());

        let mut plain = build(view(false));
        run(
            &mut plain,
            Box::new(focusable::focus::<()>(Id::new("hooked"))),
        );
        assert!(send(&mut plain, &escape, None).is_empty());
    }

    #[test]
    fn chords_and_other_keys_pass_through_to_the_input() {
        let mut ui = focused_ui("hooked");
        let events = [
            key_event_with(true, Named::ArrowUp, false, Modifiers::SHIFT),
            key_event_with(true, Named::ArrowDown, false, Modifiers::CTRL),
            key_event(true, Named::ArrowLeft, false),
            key_event(true, Named::Home, false),
            key_event(false, Named::ArrowUp, false),
        ];

        assert!(send(&mut ui, &events, None).is_empty());
    }
}
