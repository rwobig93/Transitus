//! The "Show" control of a secret field: the secret is shown only while the control is held.
//!
//! [`HoldReveal`] draws like a [`super::key_check::KeyCheck`] labelled
//! [`strings::VAULT_SHOW_SECRETS`] (the box is checked while the secret is shown) and publishes
//! `on_hold(true)` when the hold starts and `on_hold(false)` when it ends:
//!
//! - a left press or touch on the control starts a hold; releasing the button or finger, moving
//!   the pointer off the control, the pointer leaving the window or the window losing focus ends it
//! - Space or Enter on the focused control starts a hold and releasing the key ends it; losing
//!   focus ends it too
//!
//! The control takes part in focus traversal and draws the shared focus ring; without an `on_hold`
//! it is disabled, drawn with a dashed outline and skipped by traversal.

use std::rc::Rc;
use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::text;
use iced::advanced::widget::{Id, Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::widget::checkbox::Checkbox;
use iced::{
    Element, Event, Length, Rectangle, Renderer as IcedRenderer, Size, Theme, Vector, keyboard,
    mouse, touch, window,
};

use super::key_button::{
    ActivationKey, KeyOutcome, KeyState, draw_disabled_outline, draw_focus_ring, is_pointer_press,
    not_allowed,
};
use crate::strings;

/// Creates a [`HoldReveal`] for the given shown state.
pub fn hold_reveal<'a, Message, Renderer>(shown: bool) -> HoldReveal<'a, Message, Renderer>
where
    Message: 'a,
    Renderer: text::Renderer + 'a,
{
    HoldReveal {
        checkbox: Checkbox::new(shown)
            .style(crate::style::check)
            .label(strings::VAULT_SHOW_SECRETS),
        on_hold: None,
        id: None,
    }
}

/// Builder for the hold-to-show control. See the module docs.
pub struct HoldReveal<'a, Message, Renderer = IcedRenderer>
where
    Renderer: text::Renderer,
{
    checkbox: Checkbox<'a, Message, Theme, Renderer>,
    on_hold: Option<Rc<dyn Fn(bool) -> Message + 'a>>,
    id: Option<Id>,
}

impl<'a, Message, Renderer> HoldReveal<'a, Message, Renderer>
where
    Message: 'a,
    Renderer: text::Renderer + 'a,
{
    /// Sets the message constructor called with `true` when a hold starts and `false` when it
    /// ends.
    pub fn on_hold(self, on_hold: impl Fn(bool) -> Message + 'a) -> Self {
        self.on_hold_maybe(Some(on_hold))
    }

    /// Like [`Self::on_hold`]; `None` disables the control.
    pub fn on_hold_maybe(mut self, on_hold: Option<impl Fn(bool) -> Message + 'a>) -> Self {
        let on_hold = on_hold.map(|f| Rc::new(f) as Rc<dyn Fn(bool) -> Message + 'a>);
        // The checkbox only supplies the enabled look: presses are consumed by the hold control
        // before they reach it, so it never publishes.
        self.checkbox = self
            .checkbox
            .on_toggle_maybe(on_hold.clone().map(|f| move |_| f(true)));
        self.on_hold = on_hold;
        self
    }

    /// Sets the widget id used by `focusable` operations such as `operation::focus(id)`.
    pub fn id(mut self, id: impl Into<Id>) -> Self {
        self.id = Some(id.into());
        self
    }
}

impl<'a, Message, Renderer> From<HoldReveal<'a, Message, Renderer>>
    for Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: text::Renderer + 'a,
{
    fn from(reveal: HoldReveal<'a, Message, Renderer>) -> Self {
        Element::new(Hold {
            inner: reveal.checkbox.into(),
            on_hold: reveal.on_hold,
            id: reveal.id,
        })
    }
}

/// What is holding the control down.
#[derive(Debug, Default)]
struct HoldState {
    key: KeyState,
    pointer: bool,
    /// Whether `on_hold(true)` was published and not yet undone.
    held: bool,
}

impl HoldState {
    fn active(&self) -> bool {
        self.pointer || self.key.armed().is_some()
    }
}

struct Hold<'a, Message, Renderer> {
    inner: Element<'a, Message, Theme, Renderer>,
    on_hold: Option<Rc<dyn Fn(bool) -> Message + 'a>>,
    id: Option<Id>,
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for Hold<'_, Message, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<HoldState>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(HoldState::default())
    }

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
        let state = tree.state.downcast_mut::<HoldState>();
        if self.on_hold.is_some() {
            operation.focusable(self.id.as_ref(), layout.bounds(), &mut state.key);
        } else {
            state.key.set_focused(false);
        }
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
        let enabled = self.on_hold.is_some();
        let bounds = layout.bounds();

        if is_pointer_press(event) {
            let state = tree.state.downcast_mut::<HoldState>();
            let over = enabled && !shell.is_event_captured() && cursor.is_over(bounds);
            if state.key.set_focused(over) {
                shell.request_redraw();
            }
            state.pointer = over;
            if over {
                shell.capture_event();
            }
        } else {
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

        let state = tree.state.downcast_mut::<HoldState>();
        match event {
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))
            | Event::Mouse(mouse::Event::CursorLeft)
            | Event::Touch(touch::Event::FingerLifted { .. } | touch::Event::FingerLost { .. }) => {
                state.pointer = false;
            }
            Event::Mouse(mouse::Event::CursorMoved { .. }) if !cursor.is_over(bounds) => {
                state.pointer = false;
            }
            Event::Window(window::Event::Unfocused) => {
                state.pointer = false;
                state.key.disarm();
            }
            Event::Keyboard(keyboard::Event::KeyPressed {
                key,
                modifiers,
                repeat,
                ..
            }) if !shell.is_event_captured() => {
                if let Some(key) = ActivationKey::from_event(key, *modifiers)
                    && state.key.key_pressed(key, *repeat, enabled) == KeyOutcome::Captured
                {
                    shell.capture_event();
                }
            }
            Event::Keyboard(keyboard::Event::KeyReleased { key, .. })
                if !shell.is_event_captured() =>
            {
                if let Some(key) = ActivationKey::from_key(key)
                    && state.key.key_released(key, enabled) != KeyOutcome::Ignored
                {
                    shell.capture_event();
                }
            }
            _ => {}
        }

        if !enabled {
            state.pointer = false;
            state.key.disarm();
        }
        let active = state.active();
        if active != state.held {
            state.held = active;
            if let Some(on_hold) = &self.on_hold {
                shell.publish(on_hold(active));
            }
            shell.request_redraw();
        }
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

        if self.on_hold.is_none() {
            draw_disabled_outline(renderer, layout.bounds(), viewport, theme);
        } else if tree.state.downcast_ref::<HoldState>().key.is_focused() {
            draw_focus_ring(renderer, layout.bounds(), viewport, theme);
        }
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        not_allowed(self.on_hold.is_none(), layout.bounds(), cursor).unwrap_or_else(|| {
            self.inner.as_widget().mouse_interaction(
                &tree.children[0],
                layout,
                cursor,
                viewport,
                renderer,
            )
        })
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
    use super::super::key_button::test_support::{
        Recorder, Ui, build, focus_next, key_event, named, send, snapshot,
    };
    use super::*;
    use iced::Point;
    use iced::keyboard::key::Named;
    use iced::widget::{column, text_input};

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Msg {
        Hold(bool),
        Input(String),
    }

    fn view(enabled: bool) -> Element<'static, Msg, Theme, Recorder> {
        let input = text_input::<Msg, Theme, Recorder>("", "")
            .id("input")
            .on_input(Msg::Input);
        let show = hold_reveal::<Msg, Recorder>(false)
            .id("show")
            .on_hold_maybe(enabled.then_some(Msg::Hold));
        column![input, show].spacing(10.0).into()
    }

    fn ui(enabled: bool) -> Ui<Msg> {
        build(view(enabled))
    }

    const PRESS: fn() -> Event = || Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
    const RELEASE: fn() -> Event =
        || Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left));

    /// A point on the control, found as the centre of the focusable the traversal reports last.
    fn on_show(ui: &mut Ui<Msg>) -> Point {
        let _ = snapshot(ui);
        let y = {
            // The input is one line high plus padding; the control sits below it.
            let probe = send(ui, &[], None);
            assert!(probe.is_empty());
            45.0
        };
        Point::new(8.0, y)
    }

    #[test]
    fn a_press_shows_and_the_release_hides() {
        let mut ui = ui(true);
        let at = on_show(&mut ui);
        assert_eq!(send(&mut ui, &[PRESS()], Some(at)), [Msg::Hold(true)]);
        assert_eq!(send(&mut ui, &[RELEASE()], Some(at)), [Msg::Hold(false)]);
        assert_eq!(
            send(&mut ui, &[PRESS()], Some(at)),
            [Msg::Hold(true)],
            "a second hold shows again"
        );
    }

    #[test]
    fn moving_off_the_control_while_held_hides() {
        let mut ui = ui(true);
        let at = on_show(&mut ui);
        assert_eq!(send(&mut ui, &[PRESS()], Some(at)), [Msg::Hold(true)]);
        let away = Point::new(250.0, 250.0);
        let moved = Event::Mouse(mouse::Event::CursorMoved { position: away });
        assert_eq!(send(&mut ui, &[moved], Some(away)), [Msg::Hold(false)]);
        assert!(
            send(&mut ui, &[RELEASE()], Some(away)).is_empty(),
            "the release after leaving adds nothing"
        );
    }

    #[test]
    fn the_pointer_leaving_the_window_or_the_window_blurring_hides() {
        for end in [
            Event::Mouse(mouse::Event::CursorLeft),
            Event::Window(window::Event::Unfocused),
        ] {
            let mut ui = ui(true);
            let at = on_show(&mut ui);
            assert_eq!(send(&mut ui, &[PRESS()], Some(at)), [Msg::Hold(true)]);
            assert_eq!(send(&mut ui, &[end], Some(at)), [Msg::Hold(false)]);
        }
    }

    #[test]
    fn space_and_enter_show_while_down_and_hide_on_release() {
        for key in [Named::Space, Named::Enter] {
            let mut ui = ui(true);
            focus_next(&mut ui);
            focus_next(&mut ui);
            assert_eq!(snapshot(&mut ui).1, Some(named("show")));
            assert_eq!(
                send(&mut ui, &[key_event(true, key, false)], None),
                [Msg::Hold(true)]
            );
            assert!(
                send(&mut ui, &[key_event(true, key, true)], None).is_empty(),
                "a key repeat changes nothing"
            );
            assert_eq!(
                send(&mut ui, &[key_event(false, key, false)], None),
                [Msg::Hold(false)]
            );
        }
    }

    #[test]
    fn a_key_pressed_elsewhere_does_not_show() {
        let mut ui = ui(true);
        focus_next(&mut ui);
        assert_eq!(snapshot(&mut ui).1, Some(named("input")));
        assert!(send(&mut ui, &[key_event(true, Named::Space, false)], None).is_empty());
    }

    #[test]
    fn losing_focus_while_a_key_is_held_hides() {
        let mut ui = ui(true);
        focus_next(&mut ui);
        focus_next(&mut ui);
        assert_eq!(
            send(&mut ui, &[key_event(true, Named::Space, false)], None),
            [Msg::Hold(true)]
        );
        // A press on empty space takes focus away.
        let away = Point::new(250.0, 250.0);
        assert_eq!(send(&mut ui, &[PRESS()], Some(away)), [Msg::Hold(false)]);
    }

    #[test]
    fn a_disabled_control_publishes_nothing_and_is_skipped() {
        let mut ui = ui(false);
        let at = on_show(&mut ui);
        assert!(send(&mut ui, &[PRESS(), RELEASE()], Some(at)).is_empty());
        assert_eq!(snapshot(&mut ui).0, [named("input")]);
        focus_next(&mut ui);
        focus_next(&mut ui);
        assert!(send(&mut ui, &[key_event(true, Named::Space, false)], None).is_empty());
    }
}
