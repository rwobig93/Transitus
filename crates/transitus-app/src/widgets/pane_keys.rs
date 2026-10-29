//! The keyboard side of a file pane (plan item 12-47): a focusable region around a pane's list
//! that turns keys into [`PaneCommand`]s.
//!
//! iced's `scrollable` and `mouse_area` take no keyboard focus, so the file rows could only be
//! reached with a mouse. [`pane_keys`] wraps the list and adds what [`KeyButton`] adds to a
//! button:
//!
//! - focus participation: `operate` reports the region to `operation.focusable`, so Tab
//!   (`focus_next`/`focus_previous`) and `focus(id)` reach it between the path box and the
//!   transfer buttons
//! - the shared focus ring (a thin outline, 2 px in high-contrast themes, with an equal gap in
//!   `primary.strong`) around the whole
//!   list, so the focused pane is marked by a shape and not by color alone
//! - a left press on the list focuses it and a press anywhere else unfocuses it
//!
//! # Keys (when the list has focus)
//!
//! | Key | Command |
//! | --- | --- |
//! | Up, Down, Home, End | [`PaneCommand::Step`]: move the selection (stops at the ends) |
//! | Shift+Up, Down, Home, End | [`PaneCommand::Extend`]: extend the selection from its anchor |
//! | Ctrl+A | [`PaneCommand::SelectAll`]: select every row |
//! | Escape | [`PaneCommand::Collapse`]: reduce several selected rows to one (only while several are selected, see [`PaneKeys::collapses`]) |
//! | Enter (on release) | [`PaneCommand::Open`]: open the selected folder or file |
//! | F3 | [`PaneCommand::View`]: show the selected file in the viewer |
//! | Backspace | [`PaneCommand::Parent`]: go up one folder |
//! | F5 or Ctrl+Enter | [`PaneCommand::Transfer`]: send the selection to the other pane |
//! | Left, Right | [`PaneCommand::ToPane`]: move focus to the local or the server list |
//! | F2 | [`PaneCommand::Rename`]: rename the selected entry (the server list only) |
//! | F7 | [`PaneCommand::NewFolder`]: create a folder (the server list only) |
//! | Delete | [`PaneCommand::Delete`]: ask to delete the selected entry (the server list only) |
//! | Menu key, Shift+F10 | [`PaneCommand::Menu`]: open the context menu of the selected entry |
//!
//! Only the selection steps and extensions repeat while a key is held. Open, View, Parent, Transfer, Rename,
//! NewFolder and Delete act once per physical press, so a held key cannot queue the same
//! transfer twice or walk up the tree; Enter
//! is armed by a fresh press and acts on the matching release, like a button. Alt and Logo
//! chords are never handled, and Ctrl only with Enter and A (the other chords belong to
//! shortcuts).
//!
//! The widget only publishes the command. What a command does (the selection, the scroll, the
//! transfer plan and its checks) lives in the panel, so the keyboard goes through exactly the
//! code that the mouse and drag and drop use.
//!
//! [`KeyButton`]: crate::widgets::key_button::KeyButton

use std::rc::Rc;
use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::widget::{Id, Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::keyboard::key::Named;
use iced::{Element, Event, Length, Rectangle, Size, Theme, Vector, keyboard, mouse, window};

use crate::panels::sftp_panel::Side;
use crate::widgets::context_menu::ContextMenuState;
use crate::widgets::key_button::{
    ActivationKey, KeyOutcome, KeyState, draw_focus_ring, is_pointer_press,
};
use crate::widgets::key_select::SelectMove;

/// What a key asks of a focused pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaneCommand {
    /// Move the selection to one row.
    Step(SelectMove),
    /// Move the cursor and select from the anchor to it.
    Extend(SelectMove),
    /// Select every row.
    SelectAll,
    /// Reduce several selected rows to one.
    Collapse,
    /// Open the selected folder or file.
    Open,
    /// Show the selected file in the viewer.
    View,
    /// Go to the folder above.
    Parent,
    /// Send the selection to the other pane.
    Transfer,
    /// Move keyboard focus to the list of this pane.
    ToPane(Side),
    /// Rename the selected entry.
    Rename,
    /// Create a folder in the folder shown.
    NewFolder,
    /// Delete the selected entry (after a confirmation).
    Delete,
    /// Open the context menu of the selected entry.
    Menu,
}

impl PaneCommand {
    /// The command a key press stands for, if any.
    pub fn from_key(key: &keyboard::Key, modifiers: keyboard::Modifiers) -> Option<Self> {
        if modifiers.alt() || modifiers.logo() {
            return None;
        }
        if modifiers.control()
            && !modifiers.shift()
            && matches!(key, keyboard::Key::Character(c) if c.eq_ignore_ascii_case("a"))
        {
            return Some(Self::SelectAll);
        }
        let keyboard::Key::Named(named) = key else {
            return None;
        };
        if ContextMenuState::is_open_key(key, modifiers) {
            return Some(Self::Menu);
        }
        if modifiers.control() {
            return (*named == Named::Enter).then_some(Self::Transfer);
        }
        if let Some(step) = SelectMove::from_key(key) {
            return Some(if modifiers.shift() {
                Self::Extend(step)
            } else {
                Self::Step(step)
            });
        }
        match named {
            Named::Escape => Some(Self::Collapse),
            Named::Enter => Some(Self::Open),
            Named::F3 => Some(Self::View),
            Named::Backspace => Some(Self::Parent),
            Named::F5 => Some(Self::Transfer),
            Named::ArrowLeft => Some(Self::ToPane(Side::Local)),
            Named::ArrowRight => Some(Self::ToPane(Side::Remote)),
            Named::F2 => Some(Self::Rename),
            Named::F7 => Some(Self::NewFolder),
            Named::Delete => Some(Self::Delete),
            _ => None,
        }
    }

    /// Whether holding the key keeps repeating the command.
    fn repeats(self) -> bool {
        matches!(self, Self::Step(_) | Self::Extend(_))
    }
}

/// What a key event did to a pane's list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAction {
    /// Not for the list: let the event travel on.
    Ignored,
    /// Consumed without a command (armed Enter, a swallowed repeat).
    Captured,
    /// Consumed; publish the command.
    Command(PaneCommand),
}

/// What a key press does to the list, using (and updating) its focus and Enter state.
pub fn press(
    state: &mut KeyState,
    key: &keyboard::Key,
    modifiers: keyboard::Modifiers,
    repeat: bool,
) -> KeyAction {
    if !state.is_focused() {
        state.disarm();
        return KeyAction::Ignored;
    }
    let Some(command) = PaneCommand::from_key(key, modifiers) else {
        return KeyAction::Ignored;
    };
    match command {
        // Enter acts when it is released, after a fresh press armed it.
        PaneCommand::Open => match state.key_pressed(ActivationKey::Enter, repeat, true) {
            KeyOutcome::Ignored => KeyAction::Ignored,
            KeyOutcome::Captured | KeyOutcome::Activate => KeyAction::Captured,
        },
        command if repeat && !command.repeats() => KeyAction::Captured,
        command => KeyAction::Command(command),
    }
}

/// What a key release does to the list: opens when it matches the armed Enter.
pub fn release(state: &mut KeyState, key: &keyboard::Key) -> KeyAction {
    match ActivationKey::from_key(key) {
        Some(ActivationKey::Enter) => match state.key_released(ActivationKey::Enter, true) {
            KeyOutcome::Activate => KeyAction::Command(PaneCommand::Open),
            KeyOutcome::Captured => KeyAction::Captured,
            KeyOutcome::Ignored => KeyAction::Ignored,
        },
        _ => KeyAction::Ignored,
    }
}

/// Wraps a pane's list so it can take keyboard focus and publish [`PaneCommand`]s through
/// `on_command`.
pub fn pane_keys<'a, Message, Renderer>(
    content: impl Into<Element<'a, Message, Theme, Renderer>>,
    on_command: impl Fn(PaneCommand) -> Message + 'a,
) -> PaneKeys<'a, Message, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    PaneKeys {
        inner: content.into(),
        on_command: Rc::new(on_command),
        id: None,
        collapses: false,
    }
}

/// Builder for the focusable list region. See the module docs.
pub struct PaneKeys<'a, Message, Renderer = iced::Renderer> {
    inner: Element<'a, Message, Theme, Renderer>,
    on_command: Rc<dyn Fn(PaneCommand) -> Message + 'a>,
    id: Option<Id>,
    collapses: bool,
}

impl<Message, Renderer> PaneKeys<'_, Message, Renderer> {
    /// Sets the widget id used by `focusable` operations such as `operation::focus(id)`.
    #[must_use]
    pub fn id(mut self, id: impl Into<Id>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Whether Escape is a [`PaneCommand::Collapse`] (several rows are selected). Otherwise the
    /// key is left alone for whatever else listens to it.
    #[must_use]
    pub fn collapses(mut self, collapses: bool) -> Self {
        self.collapses = collapses;
        self
    }
}

impl<'a, Message, Renderer> From<PaneKeys<'a, Message, Renderer>>
    for Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    fn from(keys: PaneKeys<'a, Message, Renderer>) -> Self {
        Element::new(keys)
    }
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for PaneKeys<'_, Message, Renderer>
where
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
        operation.focusable(
            self.id.as_ref(),
            layout.bounds(),
            tree.state.downcast_mut::<KeyState>(),
        );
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
        // the rows inside capture the press.
        if is_pointer_press(event) {
            let focus = !shell.is_event_captured() && cursor.is_over(layout.bounds());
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

        let state = tree.state.downcast_mut::<KeyState>();
        let action = match event {
            Event::Keyboard(keyboard::Event::KeyPressed {
                key,
                modifiers,
                repeat,
                ..
            }) if !self.collapses
                && PaneCommand::from_key(key, *modifiers) == Some(PaneCommand::Collapse) =>
            {
                KeyAction::Ignored
            }
            Event::Keyboard(keyboard::Event::KeyPressed {
                key,
                modifiers,
                repeat,
                ..
            }) => press(state, key, *modifiers, *repeat),
            Event::Keyboard(keyboard::Event::KeyReleased { key, .. }) => release(state, key),
            Event::Window(window::Event::Unfocused) => {
                state.disarm();
                KeyAction::Ignored
            }
            _ => KeyAction::Ignored,
        };

        match action {
            KeyAction::Ignored => {}
            KeyAction::Captured => shell.capture_event(),
            KeyAction::Command(command) => {
                shell.publish((self.on_command)(command));
                shell.capture_event();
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

        if tree.state.downcast_ref::<KeyState>().is_focused() {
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
    use iced::keyboard::{Key, Modifiers};

    use super::*;

    fn named(key: Named) -> Key {
        Key::Named(key)
    }

    fn focused() -> KeyState {
        let mut state = KeyState::default();
        state.set_focused(true);
        state
    }

    #[test]
    fn keys_map_to_commands() {
        let none = Modifiers::empty();
        let cases = [
            (Named::ArrowUp, SelectMove::Previous),
            (Named::ArrowDown, SelectMove::Next),
            (Named::Home, SelectMove::First),
            (Named::End, SelectMove::Last),
        ];
        for (key, step) in cases {
            assert_eq!(
                PaneCommand::from_key(&named(key), none),
                Some(PaneCommand::Step(step)),
                "{key:?}"
            );
        }
        let rest = [
            (Named::Enter, none, PaneCommand::Open),
            (Named::Backspace, none, PaneCommand::Parent),
            (Named::F5, none, PaneCommand::Transfer),
            (Named::Enter, Modifiers::CTRL, PaneCommand::Transfer),
            (Named::ArrowLeft, none, PaneCommand::ToPane(Side::Local)),
            (Named::ArrowRight, none, PaneCommand::ToPane(Side::Remote)),
            (Named::F2, none, PaneCommand::Rename),
            (Named::F7, none, PaneCommand::NewFolder),
            (Named::F3, none, PaneCommand::View),
            (Named::Delete, none, PaneCommand::Delete),
            (Named::Escape, none, PaneCommand::Collapse),
        ];
        let shifted = [
            (Named::ArrowUp, SelectMove::Previous),
            (Named::ArrowDown, SelectMove::Next),
            (Named::Home, SelectMove::First),
            (Named::End, SelectMove::Last),
        ];
        for (key, step) in shifted {
            assert_eq!(
                PaneCommand::from_key(&named(key), Modifiers::SHIFT),
                Some(PaneCommand::Extend(step)),
                "Shift+{key:?}"
            );
        }
        for (key, modifiers, command) in rest {
            assert_eq!(
                PaneCommand::from_key(&named(key), modifiers),
                Some(command),
                "{key:?} {modifiers:?}"
            );
        }
    }

    #[test]
    fn ctrl_a_selects_all_and_other_a_chords_are_left_alone() {
        for letter in ["a", "A"] {
            assert_eq!(
                PaneCommand::from_key(&Key::Character(letter.into()), Modifiers::CTRL),
                Some(PaneCommand::SelectAll),
                "{letter}"
            );
        }
        for (key, modifiers) in [
            ("a", Modifiers::empty()),
            ("a", Modifiers::CTRL | Modifiers::SHIFT),
            ("a", Modifiers::CTRL | Modifiers::ALT),
            ("a", Modifiers::LOGO),
            ("b", Modifiers::CTRL),
        ] {
            assert_eq!(
                PaneCommand::from_key(&Key::Character(key.into()), modifiers),
                None,
                "{key} {modifiers:?}"
            );
        }
    }

    #[test]
    fn extending_repeats_while_held_but_select_all_and_collapse_act_once() {
        let mut state = focused();
        let shift = Modifiers::SHIFT;

        assert_eq!(
            press(&mut state, &named(Named::ArrowDown), shift, true),
            KeyAction::Command(PaneCommand::Extend(SelectMove::Next))
        );
        let a = Key::Character("a".into());
        assert_eq!(
            press(&mut state, &a, Modifiers::CTRL, false),
            KeyAction::Command(PaneCommand::SelectAll)
        );
        assert_eq!(
            press(&mut state, &a, Modifiers::CTRL, true),
            KeyAction::Captured
        );
        let escape = named(Named::Escape);
        assert_eq!(
            press(&mut state, &escape, Modifiers::empty(), false),
            KeyAction::Command(PaneCommand::Collapse)
        );
        assert_eq!(
            press(&mut state, &escape, Modifiers::empty(), true),
            KeyAction::Captured
        );
    }

    #[test]
    fn the_menu_key_and_shift_f10_open_the_context_menu_once_per_press() {
        let none = Modifiers::empty();
        for (key, modifiers) in [(Named::ContextMenu, none), (Named::F10, Modifiers::SHIFT)] {
            assert_eq!(
                PaneCommand::from_key(&named(key), modifiers),
                Some(PaneCommand::Menu),
                "{key:?}"
            );
            let mut state = focused();
            assert_eq!(
                press(&mut state, &named(key), modifiers, false),
                KeyAction::Command(PaneCommand::Menu)
            );
            assert_eq!(
                press(&mut state, &named(key), modifiers, true),
                KeyAction::Captured,
                "a held {key:?} must not reopen it"
            );
        }
        for (key, modifiers) in [
            (Named::F10, none),
            (Named::ContextMenu, Modifiers::CTRL),
            (Named::F10, Modifiers::SHIFT | Modifiers::CTRL),
            (Named::ContextMenu, Modifiers::ALT),
        ] {
            assert_eq!(
                PaneCommand::from_key(&named(key), modifiers),
                None,
                "{key:?} {modifiers:?}"
            );
        }
    }

    #[test]
    fn chords_and_other_keys_are_left_to_the_shortcuts() {
        for modifiers in [
            Modifiers::ALT,
            Modifiers::LOGO,
            Modifiers::CTRL | Modifiers::ALT,
        ] {
            for key in [
                Named::ArrowUp,
                Named::Enter,
                Named::F5,
                Named::Backspace,
                Named::F2,
                Named::F7,
                Named::F3,
                Named::Delete,
            ] {
                assert_eq!(PaneCommand::from_key(&named(key), modifiers), None);
            }
        }
        for key in [
            Named::ArrowUp,
            Named::F5,
            Named::Backspace,
            Named::Home,
            Named::F2,
            Named::F7,
            Named::F3,
            Named::Delete,
        ] {
            assert_eq!(
                PaneCommand::from_key(&named(key), Modifiers::CTRL),
                None,
                "Ctrl only works with Enter"
            );
        }
        for key in [Named::Tab, Named::Space, Named::F6, Named::F8] {
            assert_eq!(PaneCommand::from_key(&named(key), Modifiers::empty()), None);
        }
        assert_eq!(
            PaneCommand::from_key(&Key::Character("a".into()), Modifiers::empty()),
            None
        );
    }

    #[test]
    fn an_unfocused_list_ignores_every_key() {
        let mut state = KeyState::default();
        for key in [Named::ArrowDown, Named::Enter, Named::F5] {
            assert_eq!(
                press(&mut state, &named(key), Modifiers::empty(), false),
                KeyAction::Ignored
            );
        }
        assert_eq!(
            release(&mut state, &named(Named::Enter)),
            KeyAction::Ignored
        );
    }

    #[test]
    fn only_the_selection_steps_repeat() {
        let mut state = focused();
        let none = Modifiers::empty();

        assert_eq!(
            press(&mut state, &named(Named::ArrowDown), none, true),
            KeyAction::Command(PaneCommand::Step(SelectMove::Next))
        );
        for key in [
            Named::F5,
            Named::Backspace,
            Named::ArrowLeft,
            Named::F2,
            Named::F7,
            Named::F3,
            Named::Delete,
        ] {
            assert!(matches!(
                press(&mut state, &named(key), none, false),
                KeyAction::Command(_)
            ));
            assert_eq!(
                press(&mut state, &named(key), none, true),
                KeyAction::Captured,
                "a held {key:?} must not act again"
            );
        }
        assert_eq!(
            press(&mut state, &named(Named::Enter), Modifiers::CTRL, true),
            KeyAction::Captured,
            "a held Ctrl+Enter must not queue the transfer again"
        );
    }

    #[test]
    fn enter_opens_once_on_release_after_a_fresh_press() {
        let mut state = focused();
        let none = Modifiers::empty();

        assert_eq!(
            press(&mut state, &named(Named::Enter), none, false),
            KeyAction::Captured
        );
        assert_eq!(
            press(&mut state, &named(Named::Enter), none, true),
            KeyAction::Captured,
            "repeats are swallowed"
        );
        assert_eq!(
            release(&mut state, &named(Named::Enter)),
            KeyAction::Command(PaneCommand::Open)
        );
        assert_eq!(
            release(&mut state, &named(Named::Enter)),
            KeyAction::Ignored,
            "one press opens once"
        );
    }

    #[test]
    fn an_enter_that_went_down_before_the_list_had_focus_never_opens() {
        let mut state = focused();

        // The key went down elsewhere: only a repeat or a release reaches the list.
        assert_eq!(
            press(&mut state, &named(Named::Enter), Modifiers::empty(), true),
            KeyAction::Ignored
        );
        assert_eq!(
            release(&mut state, &named(Named::Enter)),
            KeyAction::Ignored
        );
    }

    #[test]
    fn losing_focus_while_enter_is_down_cancels_the_open() {
        let mut state = focused();
        press(&mut state, &named(Named::Enter), Modifiers::empty(), false);

        state.set_focused(false);

        assert_eq!(
            release(&mut state, &named(Named::Enter)),
            KeyAction::Ignored
        );
    }

    #[test]
    fn ctrl_enter_transfers_and_does_not_arm_the_open() {
        let mut state = focused();

        assert_eq!(
            press(&mut state, &named(Named::Enter), Modifiers::CTRL, false),
            KeyAction::Command(PaneCommand::Transfer)
        );
        assert_eq!(
            release(&mut state, &named(Named::Enter)),
            KeyAction::Ignored
        );
    }
}
