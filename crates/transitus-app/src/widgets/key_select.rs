//! A keyboard-focusable drop-down list with a visible focus indicator.
//!
//! iced 0.14's `pick_list` is mouse-only: it does not implement `Focusable`, its only keyboard
//! awareness is tracking modifiers for Ctrl+wheel, and its open state is private
//! (`iced_widget-0.14.2/src/pick_list.rs`). [`KeySelect`] wraps an iced [`PickList`] and adds the
//! same focus behavior as [`super::key_button::KeyButton`]:
//!
//! - focus participation: `operate` reports the list to `operation.focusable`, so `focus_next`,
//!   `focus_previous` and `focus(id)` reach it in visual order; a list with no options is not
//!   reported
//! - the shared focus ring (a thin outline, 2 px in high-contrast themes, with an equal gap in the
//!   theme's `primary.strong`)
//! - a dashed outline and a `NotAllowed` pointer on a list with no options, so it does not read
//!   as available by its muted color alone
//! - a left click or touch focuses it; a press anywhere else unfocuses it
//!
//! # Design choice: wrap `pick_list`, do not use `combo_box`
//!
//! `combo_box` is built on `text_input`, so it is focusable for free, but typing filters the
//! options, a different interaction from the drop-down the app's call sites present (fixed
//! enumerations such as the OSC 52 policy or the window mode, where the value is never typed).
//! Wrapping keeps the look, the `Fn(T) -> Message` call shape and every message type unchanged.
//! See `super::filter_select` for a list narrowed by typing.
//!
//! # Keys (when focused)
//!
//! - Up and Down select the previous and next option, Home and End the first and last, each
//!   publishing the same `on_select` message a click on that option would. The selection stops
//!   at the ends (no wrap); with nothing selected Down picks the first option and Up the last.
//!   The current value is the list's own text (or its placeholder), so it stays visible
//!   without a color cue; keys repeat, so holding Up or Down walks the list
//! - Enter or Space toggles the drop-down: armed by a non-repeat press and fired on the
//!   matching release, like a button, so a held key cannot open and close it repeatedly
//! - Escape closes an open drop-down; Tab closes it and moves focus on. iced's menu is
//!   mouse-only, so while it is open the arrow keys are swallowed and do not change the value
//!   (pick an option with the mouse, or close it and use the arrows)
//! - the window losing focus closes an open drop-down
//!
//! Ctrl, Alt and Logo chords are never handled (they belong to shortcuts). Opening and closing
//! the drop-down is done by replaying a left click on the inner `pick_list` (its only entry
//! point) and asking the widget whether its overlay exists, so the real open state is never
//! mirrored or guessed.
//!
//! # Use
//!
//! `key_select(options, selected, on_select)` replaces `pick_list(..)` with the same builder
//! calls:
//!
//! ```ignore
//! key_select(options, Some(selected), |c| Message::ThemeSelected(c.value))
//!     .placeholder(strings::EDITOR_CHOOSE)
//!     .width(Length::Fill)
//!     .id("theme")
//! ```

use std::borrow::Borrow;
use std::rc::Rc;
use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::text;
use iced::advanced::widget::{Id, Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::keyboard::key::Named;
use iced::widget::pick_list::{PickList, Status, Style};
use iced::{
    Element, Event, Length, Padding, Pixels, Rectangle, Renderer as IcedRenderer, Size, Theme,
    Vector, keyboard, mouse, window,
};

use crate::style;

use super::key_button::{
    ActivationKey, KeyOutcome, KeyState, draw_disabled_outline, draw_focus_ring, is_plain,
    is_pointer_press, not_allowed,
};

/// A selection step requested from the keyboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectMove {
    Previous,
    Next,
    First,
    Last,
}

impl SelectMove {
    /// The option the step lands on, or `None` when it would not change the selection (at an end
    /// of the list, an empty list, or already on the first or last option).
    ///
    /// With no selection (or a selection that is not among the options) `Next` and `First` land
    /// on the first option and `Previous` and `Last` on the last.
    pub fn target<'t, T: PartialEq>(self, options: &'t [T], selected: Option<&T>) -> Option<&'t T> {
        let position = selected.and_then(|selected| options.iter().position(|o| o == selected));
        let index = match (self, position) {
            (Self::First, _) | (Self::Next, None) => 0,
            (Self::Last, _) | (Self::Previous, None) => options.len().checked_sub(1)?,
            (Self::Next, Some(at)) => at + 1,
            (Self::Previous, Some(at)) => at.checked_sub(1)?,
        };
        let target = options.get(index)?;
        (Some(target) != selected).then_some(target)
    }

    /// The step a key asks for, if it is a selection key.
    pub fn from_key(key: &keyboard::Key) -> Option<Self> {
        match key {
            keyboard::Key::Named(Named::ArrowUp) => Some(Self::Previous),
            keyboard::Key::Named(Named::ArrowDown) => Some(Self::Next),
            keyboard::Key::Named(Named::Home) => Some(Self::First),
            keyboard::Key::Named(Named::End) => Some(Self::Last),
            _ => None,
        }
    }
}

/// What a key event asks a [`KeySelect`] to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectAction {
    /// Not for this list: let the event travel on.
    Ignored,
    /// Consumed without effect (armed, a swallowed repeat, an arrow while the list is open).
    Captured,
    /// Select another option and consume the event.
    Move(SelectMove),
    /// Open the list if closed, close it if open; consume the event.
    Toggle,
    /// Close the open list and consume the event (Escape).
    Close,
    /// Close the open list but let the event travel on (Tab moves focus).
    Dismiss,
}

/// What a key press does to a focused list, using (and updating) its [`KeyState`].
///
/// `open` is whether the drop-down is currently open; `enabled` whether the list has options.
pub fn press(
    state: &mut KeyState,
    key: &keyboard::Key,
    modifiers: keyboard::Modifiers,
    repeat: bool,
    open: bool,
    enabled: bool,
) -> SelectAction {
    if !is_plain(modifiers) {
        return SelectAction::Ignored;
    }
    if !state.is_focused() || !enabled {
        state.disarm();
        return SelectAction::Ignored;
    }
    if let Some(key) = ActivationKey::from_key(key) {
        return match state.key_pressed(key, repeat, enabled) {
            KeyOutcome::Ignored => SelectAction::Ignored,
            KeyOutcome::Captured | KeyOutcome::Activate => SelectAction::Captured,
        };
    }
    if let Some(step) = SelectMove::from_key(key) {
        // The open menu is mouse-driven: a value change under it would leave its highlight stale.
        return if open {
            SelectAction::Captured
        } else {
            SelectAction::Move(step)
        };
    }
    match (key, open) {
        (keyboard::Key::Named(Named::Escape), true) => SelectAction::Close,
        (keyboard::Key::Named(Named::Tab), true) => SelectAction::Dismiss,
        _ => SelectAction::Ignored,
    }
}

/// What a key release does: toggles the list when it matches the armed Enter or Space.
pub fn release(state: &mut KeyState, key: &keyboard::Key, enabled: bool) -> SelectAction {
    match ActivationKey::from_key(key).map(|key| state.key_released(key, enabled)) {
        Some(KeyOutcome::Activate) => SelectAction::Toggle,
        Some(KeyOutcome::Captured) => SelectAction::Captured,
        Some(KeyOutcome::Ignored) | None => SelectAction::Ignored,
    }
}

/// The option each [`SelectMove`] lands on for the current options and selection, computed when
/// the view is built (cheap: at most four clones) so the widget needs neither the option list
/// nor `T: Clone` bounds beyond what `pick_list` already has.
struct Targets<T> {
    previous: Option<T>,
    next: Option<T>,
    first: Option<T>,
    last: Option<T>,
}

impl<T: PartialEq + Clone> Targets<T> {
    fn new(options: &[T], selected: Option<&T>) -> Self {
        let target = |step: SelectMove| step.target(options, selected).cloned();
        Self {
            previous: target(SelectMove::Previous),
            next: target(SelectMove::Next),
            first: target(SelectMove::First),
            last: target(SelectMove::Last),
        }
    }
}

impl<T> Targets<T> {
    fn get(&self, step: SelectMove) -> Option<&T> {
        match step {
            SelectMove::Previous => self.previous.as_ref(),
            SelectMove::Next => self.next.as_ref(),
            SelectMove::First => self.first.as_ref(),
            SelectMove::Last => self.last.as_ref(),
        }
    }
}

/// Creates a [`KeySelect`] with the given options, selection and selection message.
pub fn key_select<'a, T, L, V, Message, Renderer>(
    options: L,
    selected: Option<V>,
    on_select: impl Fn(T) -> Message + 'a,
) -> KeySelect<'a, T, L, V, Message, Renderer>
where
    T: ToString + PartialEq + Clone + 'a,
    L: Borrow<[T]> + 'a,
    V: Borrow<T> + 'a,
    Message: Clone + 'a,
    Renderer: text::Renderer + 'a,
{
    KeySelect::new(options, selected, on_select)
}

/// Builder for a focusable, keyboard-operable drop-down list. See the module docs.
pub struct KeySelect<'a, T, L, V, Message, Renderer = IcedRenderer>
where
    T: ToString + PartialEq + Clone,
    L: Borrow<[T]> + 'a,
    V: Borrow<T> + 'a,
    Renderer: text::Renderer,
{
    pick_list: PickList<'a, T, L, V, Message, Theme, Renderer>,
    on_select: Rc<dyn Fn(T) -> Message + 'a>,
    targets: Targets<T>,
    enabled: bool,
    id: Option<Id>,
}

impl<'a, T, L, V, Message, Renderer> KeySelect<'a, T, L, V, Message, Renderer>
where
    T: ToString + PartialEq + Clone + 'a,
    L: Borrow<[T]> + 'a,
    V: Borrow<T> + 'a,
    Message: Clone + 'a,
    Renderer: text::Renderer + 'a,
{
    pub fn new(options: L, selected: Option<V>, on_select: impl Fn(T) -> Message + 'a) -> Self {
        let on_select: Rc<dyn Fn(T) -> Message + 'a> = Rc::new(on_select);
        let (targets, enabled) = {
            let options: &[T] = options.borrow();
            let current: Option<&T> = selected.as_ref().map(Borrow::borrow);
            (Targets::new(options, current), !options.is_empty())
        };
        let forward = Rc::clone(&on_select);
        Self {
            pick_list: PickList::new(options, selected, move |choice| forward(choice))
                .style(style::pick_list)
                .menu_style(style::menu),
            on_select,
            targets,
            enabled,
            id: None,
        }
    }

    pub fn placeholder(mut self, placeholder: impl Into<String>) -> Self {
        self.pick_list = self.pick_list.placeholder(placeholder);
        self
    }

    pub fn width(mut self, width: impl Into<Length>) -> Self {
        self.pick_list = self.pick_list.width(width);
        self
    }

    pub fn menu_height(mut self, menu_height: impl Into<Length>) -> Self {
        self.pick_list = self.pick_list.menu_height(menu_height);
        self
    }

    pub fn padding<P: Into<Padding>>(mut self, padding: P) -> Self {
        self.pick_list = self.pick_list.padding(padding);
        self
    }

    pub fn text_size(mut self, size: impl Into<Pixels>) -> Self {
        self.pick_list = self.pick_list.text_size(size);
        self
    }

    pub fn font(mut self, font: impl Into<Renderer::Font>) -> Self {
        self.pick_list = self.pick_list.font(font);
        self
    }

    /// Any iced pick list style function or a closure.
    #[must_use]
    pub fn style(mut self, style: impl Fn(&Theme, Status) -> Style + 'a) -> Self {
        self.pick_list = self.pick_list.style(style);
        self
    }

    /// Sets the widget id used by `focusable` operations such as `operation::focus(id)`.
    pub fn id(mut self, id: impl Into<Id>) -> Self {
        self.id = Some(id.into());
        self
    }
}

impl<'a, T, L, V, Message, Renderer> From<KeySelect<'a, T, L, V, Message, Renderer>>
    for Element<'a, Message, Theme, Renderer>
where
    T: ToString + PartialEq + Clone + 'a,
    L: Borrow<[T]> + 'a,
    V: Borrow<T> + 'a,
    Message: Clone + 'a,
    Renderer: text::Renderer + 'a,
{
    fn from(select: KeySelect<'a, T, L, V, Message, Renderer>) -> Self {
        Element::new(Focusable {
            inner: select.pick_list.into(),
            on_select: select.on_select,
            targets: select.targets,
            enabled: select.enabled,
            id: select.id,
        })
    }
}

/// The widget behind [`KeySelect`]: delegates layout, mouse handling, drawing and the drop-down
/// overlay to the inner iced pick list and adds focus, key handling and the focus ring.
struct Focusable<'a, T, Message, Renderer> {
    inner: Element<'a, Message, Theme, Renderer>,
    on_select: Rc<dyn Fn(T) -> Message + 'a>,
    targets: Targets<T>,
    enabled: bool,
    id: Option<Id>,
}

impl<T, Message, Renderer> Focusable<'_, T, Message, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    /// Whether the drop-down is open: the inner pick list builds its overlay exactly then.
    fn is_open(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        viewport: &Rectangle,
    ) -> bool {
        self.inner
            .as_widget_mut()
            .overlay(
                &mut tree.children[0],
                layout,
                renderer,
                viewport,
                Vector::ZERO,
            )
            .is_some()
    }

    /// Replays a left click on the list: opens it when closed and closes it when open (the
    /// click's position only matters for opening, and is on the list). Runs on a private shell so
    /// the inner list's capture of the click does not mark the real key event as captured.
    fn click(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        let click = Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
        let at = mouse::Cursor::Available(layout.bounds().center());
        let mut messages = Vec::new();
        self.inner.as_widget_mut().update(
            &mut tree.children[0],
            &click,
            layout,
            at,
            renderer,
            clipboard,
            &mut Shell::new(&mut messages),
            viewport,
        );
        for message in messages {
            shell.publish(message);
        }
        shell.request_redraw();
    }
}

impl<T, Message, Renderer> Widget<Message, Theme, Renderer> for Focusable<'_, T, Message, Renderer>
where
    T: Clone,
    Renderer: iced::advanced::Renderer,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<KeyState>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(KeyState::default())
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
        let state = tree.state.downcast_mut::<KeyState>();
        if self.enabled {
            operation.focusable(self.id.as_ref(), layout.bounds(), state);
        } else {
            // A list that lost all its options while focused must not keep a stale focus.
            state.set_focused(false);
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
        // A press focuses the list when it lands on it and takes focus away otherwise, before
        // the inner list captures the press. A press inside the open menu is captured by the
        // overlay first and never gets here, which leaves the focus where it was.
        if is_pointer_press(event) {
            let focus =
                self.enabled && !shell.is_event_captured() && cursor.is_over(layout.bounds());
            if tree.state.downcast_mut::<KeyState>().set_focused(focus) {
                shell.request_redraw();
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

        if shell.is_event_captured() {
            return;
        }

        let enabled = self.enabled;
        let action = match event {
            Event::Keyboard(keyboard::Event::KeyPressed {
                key,
                modifiers,
                repeat,
                ..
            }) => {
                let focused = tree.state.downcast_ref::<KeyState>().is_focused();
                let open = enabled && focused && self.is_open(tree, layout, renderer, viewport);
                let state = tree.state.downcast_mut::<KeyState>();
                press(state, key, *modifiers, *repeat, open, enabled)
            }
            Event::Keyboard(keyboard::Event::KeyReleased { key, .. }) => {
                release(tree.state.downcast_mut::<KeyState>(), key, enabled)
            }
            Event::Window(window::Event::Unfocused) => {
                tree.state.downcast_mut::<KeyState>().disarm();
                // A drop-down does not stay open behind the window the user went to.
                if self.is_open(tree, layout, renderer, viewport) {
                    SelectAction::Dismiss
                } else {
                    SelectAction::Ignored
                }
            }
            _ => SelectAction::Ignored,
        };

        match action {
            SelectAction::Ignored => {}
            SelectAction::Captured => shell.capture_event(),
            SelectAction::Move(step) => {
                if let Some(target) = self.targets.get(step) {
                    shell.publish((self.on_select)(target.clone()));
                }
                shell.capture_event();
            }
            SelectAction::Toggle | SelectAction::Close => {
                self.click(tree, layout, renderer, clipboard, shell, viewport);
                shell.capture_event();
            }
            SelectAction::Dismiss => {
                self.click(tree, layout, renderer, clipboard, shell, viewport);
            }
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

        if !self.enabled {
            draw_disabled_outline(renderer, layout.bounds(), viewport, theme);
        } else if tree.state.downcast_ref::<KeyState>().is_focused() {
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
        not_allowed(!self.enabled, layout.bounds(), cursor).unwrap_or_else(|| {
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
    use super::super::key_button::disabled_outline;
    use super::super::key_button::test_support::{
        Recorder, Ui, assert_outline_added, build, draw_quads, focus_next, focus_previous,
        interaction_at, key_event, key_event_with, named, send, snapshot, tap,
    };
    use super::*;
    use crate::theme::ThemeCatalog;
    use SelectMove::{First, Last, Next, Previous};
    use iced::Point;
    use iced::advanced::clipboard;
    use iced::advanced::renderer::Quad;
    use iced::event::Status;
    use iced::widget::{column, text_input};
    use iced_runtime::user_interface::UserInterface;

    const ITEMS: [&str; 4] = ["a", "b", "c", "d"];

    // ---- the selection steps ----

    fn step(mv: SelectMove, selected: Option<&'static str>) -> Option<&'static str> {
        mv.target(&ITEMS, selected.as_ref()).copied()
    }

    #[test]
    fn steps_move_one_option_and_stop_at_the_ends() {
        assert_eq!(step(Next, Some("a")), Some("b"));
        assert_eq!(step(Next, Some("c")), Some("d"));
        assert_eq!(step(Next, Some("d")), None, "no wrap past the last");
        assert_eq!(step(Previous, Some("d")), Some("c"));
        assert_eq!(step(Previous, Some("b")), Some("a"));
        assert_eq!(step(Previous, Some("a")), None, "no wrap before the first");
    }

    #[test]
    fn home_and_end_jump_and_do_nothing_when_already_there() {
        assert_eq!(step(First, Some("c")), Some("a"));
        assert_eq!(step(Last, Some("b")), Some("d"));
        assert_eq!(step(First, Some("a")), None);
        assert_eq!(step(Last, Some("d")), None);
    }

    #[test]
    fn without_a_selection_the_steps_start_from_the_ends() {
        assert_eq!(step(Next, None), Some("a"));
        assert_eq!(step(Previous, None), Some("d"));
        assert_eq!(step(First, None), Some("a"));
        assert_eq!(step(Last, None), Some("d"));
        // A selection that is not in the list is treated as no selection.
        assert_eq!(step(Next, Some("zzz")), Some("a"));
        assert_eq!(step(Previous, Some("zzz")), Some("d"));
    }

    #[test]
    fn an_empty_list_has_no_target() {
        let none: [&str; 0] = [];
        for mv in [Previous, Next, First, Last] {
            assert_eq!(mv.target(&none, None), None);
        }
    }

    #[test]
    fn a_single_option_that_is_selected_has_no_target() {
        let one = ["only"];
        for mv in [Previous, Next, First, Last] {
            assert_eq!(mv.target(&one, Some(&"only")), None, "{mv:?}");
        }
        assert_eq!(Next.target(&one, None), Some(&"only"));
    }

    #[test]
    fn only_the_four_navigation_keys_are_steps() {
        use keyboard::Key::{Character, Named as N};
        assert_eq!(SelectMove::from_key(&N(Named::ArrowUp)), Some(Previous));
        assert_eq!(SelectMove::from_key(&N(Named::ArrowDown)), Some(Next));
        assert_eq!(SelectMove::from_key(&N(Named::Home)), Some(First));
        assert_eq!(SelectMove::from_key(&N(Named::End)), Some(Last));
        assert_eq!(SelectMove::from_key(&N(Named::ArrowLeft)), None);
        assert_eq!(SelectMove::from_key(&N(Named::PageDown)), None);
        assert_eq!(SelectMove::from_key(&Character("j".into())), None);
    }

    // ---- the key state machine ----

    fn focused() -> KeyState {
        let mut state = KeyState::default();
        state.set_focused(true);
        state
    }

    fn named_key(key: Named) -> keyboard::Key {
        keyboard::Key::Named(key)
    }

    fn pressed(state: &mut KeyState, key: Named, open: bool) -> SelectAction {
        press(
            state,
            &named_key(key),
            keyboard::Modifiers::empty(),
            false,
            open,
            true,
        )
    }

    #[test]
    fn arrows_step_when_closed_and_are_swallowed_when_open() {
        let mut state = focused();
        assert_eq!(
            pressed(&mut state, Named::ArrowDown, false),
            SelectAction::Move(Next)
        );
        assert_eq!(
            pressed(&mut state, Named::ArrowUp, false),
            SelectAction::Move(Previous)
        );
        assert_eq!(
            pressed(&mut state, Named::Home, false),
            SelectAction::Move(First)
        );
        assert_eq!(
            pressed(&mut state, Named::End, false),
            SelectAction::Move(Last)
        );
        for key in [Named::ArrowDown, Named::ArrowUp, Named::Home, Named::End] {
            assert_eq!(
                pressed(&mut state, key, true),
                SelectAction::Captured,
                "{key:?} must not change the value under an open menu"
            );
        }
    }

    #[test]
    fn a_repeated_arrow_keeps_stepping() {
        let mut state = focused();
        let down = named_key(Named::ArrowDown);
        for _ in 0..5 {
            assert_eq!(
                press(
                    &mut state,
                    &down,
                    keyboard::Modifiers::empty(),
                    true,
                    false,
                    true
                ),
                SelectAction::Move(Next)
            );
        }
    }

    #[test]
    fn enter_and_space_toggle_once_on_release() {
        for key in [Named::Enter, Named::Space] {
            let mut state = focused();
            assert_eq!(
                pressed(&mut state, key, false),
                SelectAction::Captured,
                "{key:?} arms"
            );
            for _ in 0..30 {
                assert_eq!(
                    press(
                        &mut state,
                        &named_key(key),
                        keyboard::Modifiers::empty(),
                        true,
                        false,
                        true
                    ),
                    SelectAction::Captured,
                    "{key:?} repeat is swallowed"
                );
            }
            assert_eq!(
                release(&mut state, &named_key(key), true),
                SelectAction::Toggle
            );
            assert_eq!(
                release(&mut state, &named_key(key), true),
                SelectAction::Ignored,
                "{key:?} cannot toggle twice"
            );
        }
    }

    #[test]
    fn a_key_held_before_focus_arrived_never_toggles() {
        let mut state = focused();
        let repeat = press(
            &mut state,
            &named_key(Named::Enter),
            keyboard::Modifiers::empty(),
            true,
            false,
            true,
        );
        assert_eq!(repeat, SelectAction::Ignored);
        assert_eq!(
            release(&mut state, &named_key(Named::Enter), true),
            SelectAction::Ignored
        );
    }

    #[test]
    fn escape_and_tab_matter_only_while_the_list_is_open() {
        let mut state = focused();
        assert_eq!(
            pressed(&mut state, Named::Escape, false),
            SelectAction::Ignored
        );
        assert_eq!(
            pressed(&mut state, Named::Tab, false),
            SelectAction::Ignored
        );
        assert_eq!(
            pressed(&mut state, Named::Escape, true),
            SelectAction::Close
        );
        assert_eq!(pressed(&mut state, Named::Tab, true), SelectAction::Dismiss);
    }

    #[test]
    fn unfocused_or_empty_lists_and_chords_ignore_the_keyboard() {
        let mut unfocused = KeyState::default();
        assert_eq!(
            pressed(&mut unfocused, Named::ArrowDown, false),
            SelectAction::Ignored
        );
        assert_eq!(
            pressed(&mut unfocused, Named::Enter, false),
            SelectAction::Ignored
        );
        assert_eq!(unfocused.armed(), None);

        let mut empty = focused();
        let down = named_key(Named::ArrowDown);
        let none = keyboard::Modifiers::empty();
        assert_eq!(
            press(&mut empty, &down, none, false, false, false),
            SelectAction::Ignored
        );

        let mut state = focused();
        for chord in [
            keyboard::Modifiers::CTRL,
            keyboard::Modifiers::ALT,
            keyboard::Modifiers::LOGO,
        ] {
            for key in [Named::ArrowDown, Named::Enter, Named::Escape] {
                assert_eq!(
                    press(&mut state, &named_key(key), chord, false, true, true),
                    SelectAction::Ignored,
                    "{key:?} with {chord:?}"
                );
            }
        }
        assert_eq!(state.armed(), None);
        // Shift alone is not a chord.
        assert_eq!(
            press(
                &mut state,
                &named_key(Named::ArrowDown),
                keyboard::Modifiers::SHIFT,
                false,
                false,
                true
            ),
            SelectAction::Move(Next)
        );
    }

    #[test]
    fn losing_focus_mid_press_cancels_the_toggle() {
        let mut state = focused();
        pressed(&mut state, Named::Space, false);
        state.set_focused(false);
        state.set_focused(true);
        assert_eq!(
            release(&mut state, &named_key(Named::Space), true),
            SelectAction::Ignored
        );
    }

    // ---- widget tree ----

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Msg {
        Theme(&'static str),
        Mode(&'static str),
        Input(String),
    }

    /// A theme list with "b" selected, a text input and a mode list with nothing selected, ids
    /// set. `empty_first` gives the first list no options.
    fn view(empty_first: bool) -> Element<'static, Msg, Theme, Recorder> {
        let options: &'static [&'static str] = if empty_first { &[] } else { &ITEMS };
        let first = key_select::<&'static str, _, _, Msg, Recorder>(options, Some("b"), Msg::Theme)
            .id("theme");
        let input = text_input::<Msg, Theme, Recorder>("", "")
            .id("input")
            .on_input(Msg::Input);
        let second =
            key_select::<&'static str, _, &'static str, Msg, Recorder>(&ITEMS[..], None, Msg::Mode)
                .placeholder("Choose")
                .id("mode");
        column![first, input, second].spacing(10.0).into()
    }

    fn ui(empty_first: bool) -> Ui<Msg> {
        build(view(empty_first))
    }

    #[test]
    fn traversal_visits_lists_and_inputs_in_visual_order() {
        let mut ui = ui(false);
        let (order, focused) = snapshot(&mut ui);
        assert_eq!(order, [named("theme"), named("input"), named("mode")]);
        assert_eq!(focused, None);

        let mut visited = Vec::new();
        for _ in 0..3 {
            focus_next(&mut ui);
            visited.push(snapshot(&mut ui).1);
        }
        assert_eq!(
            visited,
            [
                Some(named("theme")),
                Some(named("input")),
                Some(named("mode"))
            ]
        );
        focus_next(&mut ui);
        focus_next(&mut ui);
        assert_eq!(snapshot(&mut ui).1, Some(named("theme")), "wraps");
        focus_previous(&mut ui);
        focus_previous(&mut ui);
        assert_eq!(snapshot(&mut ui).1, Some(named("mode")));
    }

    #[test]
    fn a_list_without_options_is_skipped_by_traversal() {
        let mut ui = ui(true);
        assert_eq!(snapshot(&mut ui).0, [named("input"), named("mode")]);
    }

    fn key(ui: &mut Ui<Msg>, key: Named) -> Vec<Msg> {
        send(ui, &[key_event(true, key, false)], None)
    }

    #[test]
    fn arrows_publish_the_same_message_a_click_would_and_only_when_focused() {
        let mut ui = ui(false);
        assert!(key(&mut ui, Named::ArrowDown).is_empty(), "nothing focused");

        focus_next(&mut ui);
        assert_eq!(key(&mut ui, Named::ArrowDown), [Msg::Theme("c")]);
        assert_eq!(key(&mut ui, Named::ArrowUp), [Msg::Theme("a")]);
        assert_eq!(key(&mut ui, Named::End), [Msg::Theme("d")]);
        assert_eq!(key(&mut ui, Named::Home), [Msg::Theme("a")]);

        // The second list has no selection: Down picks the first option, Up the last.
        focus_next(&mut ui);
        focus_next(&mut ui);
        assert_eq!(snapshot(&mut ui).1, Some(named("mode")));
        assert_eq!(key(&mut ui, Named::ArrowDown), [Msg::Mode("a")]);
        assert_eq!(key(&mut ui, Named::ArrowUp), [Msg::Mode("d")]);
    }

    #[test]
    fn a_text_input_keeps_its_arrow_keys() {
        let mut ui = ui(false);
        focus_next(&mut ui);
        focus_next(&mut ui);
        assert_eq!(snapshot(&mut ui).1, Some(named("input")));
        assert!(key(&mut ui, Named::ArrowDown).is_empty());
        assert!(send(&mut ui, &tap(Named::Space), None).is_empty());
    }

    #[test]
    fn chords_do_not_step() {
        let mut ui = ui(false);
        focus_next(&mut ui);
        let chord = key_event_with(true, Named::ArrowDown, false, keyboard::Modifiers::CTRL);
        assert!(send(&mut ui, &[chord], None).is_empty());
    }

    // ---- the drop-down ----

    fn rebuild(ui: Ui<Msg>) -> Ui<Msg> {
        let cache = ui.into_cache();
        UserInterface::build(
            view(false),
            Size::new(300.0, 300.0),
            cache,
            &mut Recorder::default(),
        )
    }

    fn statuses(ui: &mut Ui<Msg>, event: Event) -> Status {
        let (_, statuses) = ui.update(
            &[event],
            mouse::Cursor::Unavailable,
            &mut Recorder::default(),
            &mut clipboard::Null,
            &mut Vec::new(),
        );
        statuses[0]
    }

    /// Focuses the first list, sends `events` one update at a time (rebuilding the interface
    /// between them as the runtime does), then clicks every 2 px down the left edge, each on a
    /// fresh copy of that state, and returns the options a click selected, top to bottom. Only an
    /// open menu selects anything, so this is the list of rows of the open drop-down (empty
    /// when it is closed).
    fn menu_after(events: &[Event]) -> Vec<&'static str> {
        let press = Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
        let release = Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left));
        let mut rows = Vec::new();
        for y in (0..160).step_by(2) {
            let mut ui = ui(false);
            focus_next(&mut ui);
            for event in events {
                send(&mut ui, slice::from_ref(event), None);
                ui = rebuild(ui);
            }
            let at = Point::new(20.0, y as f32);
            // The menu tracks the hovered row from cursor moves, so move before clicking.
            let moved = Event::Mouse(mouse::Event::CursorMoved { position: at });
            let click = [moved, press.clone(), release.clone()];
            for message in send(&mut ui, &click, Some(at)) {
                if let Msg::Theme(option) = message
                    && rows.last() != Some(&option)
                {
                    rows.push(option);
                }
            }
        }
        rows
    }

    #[test]
    fn enter_or_space_opens_the_drop_down_showing_every_option_in_order() {
        assert!(
            menu_after(&[]).is_empty(),
            "baseline: a closed list offers no rows"
        );
        for key in [Named::Enter, Named::Space] {
            assert_eq!(menu_after(&tap(key)), ["a", "b", "c", "d"], "{key:?}");
        }
    }

    #[test]
    fn a_held_enter_opens_the_drop_down_once() {
        let mut events = vec![key_event(true, Named::Enter, false)];
        events.extend((0..9).map(|_| key_event(true, Named::Enter, true)));
        events.push(key_event(false, Named::Enter, false));
        assert_eq!(menu_after(&events), ["a", "b", "c", "d"]);
    }

    #[test]
    fn enter_again_or_escape_closes_the_drop_down() {
        let twice: Vec<Event> = tap(Named::Enter)
            .into_iter()
            .chain(tap(Named::Enter))
            .collect();
        assert!(menu_after(&twice).is_empty(), "Enter toggles it shut");
        let escaped: Vec<Event> = tap(Named::Enter)
            .into_iter()
            .chain(tap(Named::Escape))
            .collect();
        assert!(menu_after(&escaped).is_empty(), "Escape closes it");
        let thrice: Vec<Event> = twice.into_iter().chain(tap(Named::Space)).collect();
        assert_eq!(
            menu_after(&thrice),
            ["a", "b", "c", "d"],
            "and it opens again"
        );
    }

    #[test]
    fn escape_is_only_consumed_while_the_drop_down_is_open() {
        let mut ui = ui(false);
        focus_next(&mut ui);
        assert_eq!(
            statuses(&mut ui, key_event(true, Named::Escape, false)),
            Status::Ignored,
            "a closed list leaves Escape to the dialog"
        );
        for event in tap(Named::Enter) {
            statuses(&mut ui, event);
            ui = rebuild(ui);
        }
        assert_eq!(
            statuses(&mut ui, key_event(true, Named::Escape, false)),
            Status::Captured
        );
    }

    #[test]
    fn the_window_losing_focus_closes_the_open_drop_down() {
        let unfocused = Event::Window(window::Event::Unfocused);
        let mut events = tap(Named::Enter).to_vec();
        assert!(!menu_after(&events).is_empty(), "baseline: open");

        events.push(unfocused);
        assert!(menu_after(&events).is_empty());
    }

    #[test]
    fn tab_closes_the_open_drop_down_and_still_reaches_focus_traversal() {
        let mut ui = ui(false);
        focus_next(&mut ui);
        for event in tap(Named::Enter) {
            statuses(&mut ui, event);
            ui = rebuild(ui);
        }
        assert_eq!(
            statuses(&mut ui, key_event(true, Named::Tab, false)),
            Status::Ignored,
            "the Tab event must travel on to the focus handler"
        );
        let mut events = tap(Named::Enter).to_vec();
        events.push(key_event(true, Named::Tab, false));
        assert!(menu_after(&events).is_empty(), "and the menu is closed");
    }

    #[test]
    fn arrows_do_not_change_the_value_under_an_open_drop_down() {
        let mut ui = ui(false);
        focus_next(&mut ui);
        for event in tap(Named::Enter) {
            send(&mut ui, &[event], None);
            ui = rebuild(ui);
        }
        assert!(key(&mut ui, Named::ArrowDown).is_empty());
        assert_eq!(
            statuses(&mut ui, key_event(true, Named::ArrowDown, false)),
            Status::Captured
        );
    }

    // ---- drawing ----

    fn draw_with(
        options: &'static [&'static str],
        focus: bool,
        theme: &Theme,
    ) -> (Vec<Quad>, usize) {
        let view: Element<'static, Msg, Theme, Recorder> =
            key_select::<&'static str, _, _, Msg, Recorder>(options, Some("b"), Msg::Theme).into();
        draw_quads(view, focus, theme)
    }

    fn draw(focus: bool, theme: &Theme) -> (Vec<Quad>, usize) {
        draw_with(&ITEMS[..], focus, theme)
    }

    fn list(options: &'static [&'static str]) -> Element<'static, Msg, Theme, Recorder> {
        key_select::<&'static str, _, _, Msg, Recorder>(options, Some("b"), Msg::Theme).into()
    }

    #[test]
    fn a_list_without_options_has_a_dashed_outline_and_never_rings() {
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let enabled = draw(false, &theme);
            let disabled = draw_with(&[], false, &theme);

            let dashes = assert_outline_added(&enabled, &disabled, &app_theme.id);
            assert_eq!(
                dashes,
                disabled_outline(enabled.0[0].bounds),
                "{}",
                app_theme.id
            );
            assert_eq!(
                draw_with(&[], true, &theme),
                disabled,
                "{}: a disabled list has no ring",
                app_theme.id
            );
        }
    }

    #[test]
    fn the_pointer_is_not_allowed_over_a_list_without_options_only() {
        let over = Point::new(10.0, 10.0);

        assert_eq!(
            interaction_at(list(&[]), over),
            mouse::Interaction::NotAllowed
        );
        assert_ne!(
            interaction_at(list(&[]), Point::new(250.0, 250.0)),
            mouse::Interaction::NotAllowed
        );
        assert_ne!(
            interaction_at(list(&ITEMS[..]), over),
            mouse::Interaction::NotAllowed
        );
    }

    #[test]
    fn only_a_focused_list_draws_the_ring_around_its_bounds() {
        let catalog = ThemeCatalog::builtin();
        for app_theme in catalog.themes() {
            let theme = app_theme.iced();
            let (plain, layers) = draw(false, &theme);
            assert_eq!(layers, 0, "{}", app_theme.id);
            assert!(!plain.is_empty());

            let (focused, layers) = draw(true, &theme);
            assert_eq!(layers, 1, "{}: the ring has its own layer", app_theme.id);
            assert_eq!(focused.len(), plain.len() + 1);
            let ring = *focused.last().expect("ring is drawn last");
            let inner = plain[0].bounds;
            assert_eq!(ring, super::super::key_button::focus_ring(inner, &theme));
        }
    }
}
