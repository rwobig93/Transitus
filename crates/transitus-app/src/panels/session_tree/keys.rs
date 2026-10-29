//! Keyboard control of the session tree rows (plan item 12-46).
//!
//! The rows are `mouse_area` elements, so nothing in them can take keyboard focus. [`KeyRows`]
//! wraps the column of rows (inside the scrollable) and makes the whole list one tab stop:
//!
//! - focus participation: it reports itself to `operation.focusable`, so `focus_next`,
//!   `focus_previous` and `focus(id)` reach it between the search box and the quick-connect bar;
//!   Tab is never consumed, so the keyboard cannot get stuck in the list
//! - a left click inside the list focuses it, a press anywhere else unfocuses it
//! - while focused it turns key presses into [`TreeKey`]s (see [`TreeKey::from_press`]) and
//!   publishes them with the list's current scroll [`Span`], so the panel can scroll the current
//!   row into view even before the scrollable has reported its size
//! - while focused it outlines the *current row* (the one the keys act on) with a thin frame
//!   ([`row_outline`]); the shape is the cue, not a color
//!
//! # Keys
//!
//! | Key | Action |
//! |-----|--------|
//! | Up, Down, Home, End | move the current row and select only it |
//! | Shift + the above | move the current row and extend the selection from the anchor |
//! | Ctrl + the above | move the current row, leave the selection alone |
//! | Alt + Up, Alt + Down | move the current row up or down among its siblings (stored; no repeat) |
//! | Left | collapse an expanded folder, otherwise go to the parent folder |
//! | Right | expand a collapsed folder, otherwise go to its first child |
//! | Space | toggle the current row in the selection |
//! | Enter | connect a session, open or close a folder (like a double click) |
//! | F2 | rename |
//! | Delete | delete, after the usual confirmation |
//! | Menu key, Shift+F10 | open the context menu below the current row |
//! | Ctrl+X, Ctrl+C, Ctrl+V | cut or copy the selected rows (the current row when it is not selected), paste into the current folder (or next to the current session): a cut moves, a copy makes copies |
//! | Ctrl+Shift+V | paste at the top level |
//! | Escape | closes the menu, the delete prompt, the rename or the cut or copy (see `SessionTree::subscription`) |
//!
//! Enter is armed by a fresh press and fires on the release, like [`KeyButton`], so a key held
//! down before the list got focus (for example the Enter that closed a dialog) cannot connect
//! anything. The other actions only react to a fresh press, never to key repeat; moving the
//! current row, expanding and collapsing do repeat.
//!
//! [`KeyButton`]: crate::widgets::key_button::KeyButton

use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer::{self, Quad};
use iced::advanced::widget::{Id, Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::keyboard::key::Named;
use iced::{
    Background, Border, Color, Element, Event, Length, Rectangle, Size, Theme, Vector, keyboard,
    mouse, window,
};

use super::model::{Direction, Step};
use crate::style::FocusRing;
use crate::widgets::key_button::{ActivationKey, KeyOutcome, KeyState, is_pointer_press};

/// Marks a row that waits to be pasted. Text, so it does not depend on color.
pub const CUT_MARK: &str = " (cut)";

/// Marks a row that waits to be copied by a paste.
pub const COPY_MARK: &str = " (copied)";

/// What moving the current row does to the selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// Select only the new current row (plain arrows).
    Select,
    /// Select every row from the anchor to the new current row (Shift).
    Extend,
    /// Leave the selection as it is (Ctrl).
    Focus,
}

/// What a key press asks the tree to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeKey {
    Move(Step, Reach),
    /// Alt+Up, Alt+Down: swap the current row with its neighbour.
    MoveSibling(Direction),
    /// Left.
    Collapse,
    /// Right.
    Expand,
    ToggleSelect,
    /// Enter.
    Open,
    Rename,
    Delete,
    Menu,
    Cut,
    Copy,
    Paste,
    PasteTopLevel,
}

impl TreeKey {
    /// The action a key press stands for, if any. Alt and (off macOS) Logo chords belong to
    /// shortcuts and are never ours; Ctrl is the "primary" modifier (`Modifiers::command`).
    pub fn from_press(key: &keyboard::Key, modifiers: keyboard::Modifiers) -> Option<Self> {
        use keyboard::Key::{Character, Named as N};
        // Alt alone with Up or Down reorders; every other Alt chord belongs to the shortcuts.
        if modifiers == keyboard::Modifiers::ALT {
            return match key {
                N(Named::ArrowUp) => Some(Self::MoveSibling(Direction::Up)),
                N(Named::ArrowDown) => Some(Self::MoveSibling(Direction::Down)),
                _ => None,
            };
        }
        if modifiers.alt() || (modifiers.logo() && !modifiers.command()) {
            return None;
        }
        let shift = modifiers.shift();
        let primary = modifiers.command();
        let reach = if shift {
            Reach::Extend
        } else if primary {
            Reach::Focus
        } else {
            Reach::Select
        };
        match key {
            N(Named::ArrowUp) => Some(Self::Move(Step::Up, reach)),
            N(Named::ArrowDown) => Some(Self::Move(Step::Down, reach)),
            N(Named::Home) => Some(Self::Move(Step::First, reach)),
            N(Named::End) => Some(Self::Move(Step::Last, reach)),
            N(Named::ArrowLeft) if !primary => Some(Self::Collapse),
            N(Named::ArrowRight) if !primary => Some(Self::Expand),
            N(Named::Space) => Some(Self::ToggleSelect),
            N(Named::Enter) if !primary => Some(Self::Open),
            N(Named::F2) if !primary && !shift => Some(Self::Rename),
            N(Named::Delete) if !primary && !shift => Some(Self::Delete),
            N(Named::ContextMenu) if !primary => Some(Self::Menu),
            N(Named::F10) if shift && !primary => Some(Self::Menu),
            Character(c) if primary && !shift && c.eq_ignore_ascii_case("x") => Some(Self::Cut),
            Character(c) if primary && !shift && c.eq_ignore_ascii_case("c") => Some(Self::Copy),
            Character(c) if primary && c.eq_ignore_ascii_case("v") => Some(if shift {
                Self::PasteTopLevel
            } else {
                Self::Paste
            }),
            _ => None,
        }
    }

    /// Whether holding the key keeps repeating the action.
    pub fn repeats(self) -> bool {
        matches!(self, Self::Move(..) | Self::Collapse | Self::Expand)
    }
}

/// The visible part of the list when a key was pressed, in pixels of the list's content.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Span {
    /// How far the list is scrolled.
    pub offset_y: f32,
    /// The height of the visible part.
    pub height: f32,
}

/// The frame drawn around the current row: `row_height` tall, `index` rows below the top of the
/// list at `bounds`, [`FocusRing::width`] wide, in the theme's `primary.strong`.
pub fn row_outline(bounds: Rectangle, index: usize, row_height: f32, theme: &Theme) -> Quad {
    Quad {
        bounds: Rectangle {
            x: bounds.x,
            y: bounds.y + index as f32 * row_height,
            width: bounds.width,
            height: row_height,
        },
        border: Border {
            color: theme.extended_palette().primary.strong.color,
            width: FocusRing::of(theme).width,
            radius: 2.0.into(),
        },
        ..Quad::default()
    }
}

/// Makes `content`, the column of rows, one keyboard stop. `on_key` builds the message for a
/// key; `current` is the index of the current row, drawn framed while the list has focus.
pub fn key_rows<'a, Message, Renderer>(
    content: impl Into<Element<'a, Message, Theme, Renderer>>,
    id: impl Into<Id>,
    row_height: f32,
    current: Option<usize>,
    on_key: impl Fn(TreeKey, Span) -> Message + 'a,
) -> Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    Element::new(KeyRows {
        content: content.into(),
        id: id.into(),
        row_height,
        current,
        on_key: Box::new(on_key),
    })
}

struct KeyRows<'a, Message, Renderer> {
    content: Element<'a, Message, Theme, Renderer>,
    id: Id,
    row_height: f32,
    current: Option<usize>,
    on_key: Box<dyn Fn(TreeKey, Span) -> Message + 'a>,
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for KeyRows<'_, Message, Renderer>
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
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(slice::from_ref(&self.content));
    }

    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
    }

    fn size_hint(&self) -> Size<Length> {
        self.content.as_widget().size_hint()
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.content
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
            Some(&self.id),
            layout.bounds(),
            tree.state.downcast_mut::<KeyState>(),
        );
        self.content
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
        // A press focuses the list when it lands on it and takes focus away otherwise, before a
        // row captures the press (a text input does the same).
        if is_pointer_press(event) {
            let focus = !shell.is_event_captured() && cursor.is_over(layout.bounds());
            if tree.state.downcast_mut::<KeyState>().set_focused(focus) {
                shell.request_redraw();
            }
        }

        self.content.as_widget_mut().update(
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
        let span = Span {
            offset_y: (viewport.y - layout.bounds().y).max(0.0),
            height: viewport.height,
        };
        match event {
            Event::Keyboard(keyboard::Event::KeyPressed {
                key,
                modifiers,
                repeat,
                ..
            }) if state.is_focused() => {
                let Some(action) = TreeKey::from_press(key, *modifiers) else {
                    return;
                };
                if action == TreeKey::Open {
                    // Armed here, fired on the release below.
                    if state.key_pressed(ActivationKey::Enter, *repeat, true) != KeyOutcome::Ignored
                    {
                        shell.capture_event();
                    }
                } else {
                    // A repeat of a one-shot action is swallowed so it cannot fire again.
                    if action.repeats() || !*repeat {
                        shell.publish((self.on_key)(action, span));
                    }
                    shell.capture_event();
                }
            }
            Event::Keyboard(keyboard::Event::KeyReleased {
                key: keyboard::Key::Named(Named::Enter),
                ..
            }) => match state.key_released(ActivationKey::Enter, true) {
                KeyOutcome::Activate => {
                    shell.publish((self.on_key)(TreeKey::Open, span));
                    shell.capture_event();
                }
                KeyOutcome::Captured => shell.capture_event(),
                KeyOutcome::Ignored => {}
            },
            Event::Window(window::Event::Unfocused) => state.disarm(),
            _ => {}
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
        self.content.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );
        if let Some(index) = self.current
            && tree.state.downcast_ref::<KeyState>().is_focused()
        {
            // Its own layer, so the rows drawn above cannot hide the frame.
            renderer.with_layer(*viewport, |renderer| {
                renderer.fill_quad(
                    row_outline(layout.bounds(), index, self.row_height, theme),
                    Background::Color(Color::TRANSPARENT),
                );
            });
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
        self.content.as_widget().mouse_interaction(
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
        self.content.as_widget_mut().overlay(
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
    use iced::advanced::clipboard;
    use iced::advanced::widget::operation::{Outcome, focusable};
    use iced::keyboard::{Key, Modifiers};
    use iced::widget::{Space, column, scrollable, text_input};
    use iced::{Point, event};
    use iced_runtime::user_interface::{Cache, UserInterface};

    use super::*;
    use crate::theme::ThemeCatalog;
    use crate::widgets::key_button::test_support::Recorder;

    type Ui = UserInterface<'static, Msg, Theme, Recorder>;

    #[derive(Clone, Debug, PartialEq)]
    enum Msg {
        Key(TreeKey, Span),
        Input(String),
    }

    const ROW: f32 = 24.0;
    const ROWS: usize = 40;

    fn rows() -> Element<'static, Msg, Theme, Recorder> {
        let mut list = column![];
        for _ in 0..ROWS {
            list = list.push(Space::new().width(Length::Fill).height(Length::Fixed(ROW)));
        }
        list.into()
    }

    /// The rows in a scrollable of known height, then a text input below it, so Tab has
    /// somewhere to go and the span has a real offset to report.
    fn view(current: Option<usize>) -> Element<'static, Msg, Theme, Recorder> {
        let list = scrollable(key_rows(rows(), "rows", ROW, current, Msg::Key))
            .id("scroll")
            .height(Length::Fixed(120.0));
        let input = text_input::<Msg, Theme, Recorder>("", "")
            .id("after")
            .on_input(Msg::Input);
        column![list, input].into()
    }

    fn build(view: Element<'static, Msg, Theme, Recorder>) -> Ui {
        UserInterface::build(
            view,
            Size::new(300.0, 400.0),
            Cache::default(),
            &mut Recorder::default(),
        )
    }

    fn run(ui: &mut Ui, mut op: Box<dyn Operation>) {
        loop {
            ui.operate(&Recorder::default(), op.as_mut());
            match op.finish() {
                Outcome::Chain(next) => op = next,
                _ => break,
            }
        }
    }

    fn focus_next(ui: &mut Ui) {
        run(ui, Box::new(focusable::focus_next::<()>()));
    }

    fn focus_previous(ui: &mut Ui) {
        run(ui, Box::new(focusable::focus_previous::<()>()));
    }

    #[derive(Default)]
    struct Seen(Vec<(String, bool)>);

    impl Operation for Seen {
        fn focusable(
            &mut self,
            id: Option<&Id>,
            _: Rectangle,
            state: &mut dyn focusable::Focusable,
        ) {
            self.0
                .push((format!("{:?}", id.expect("an id")), state.is_focused()));
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    /// The ids of the focusables in order, and which one has focus.
    fn focus_state(ui: &mut Ui) -> (Vec<String>, Option<String>) {
        let mut seen = Seen::default();
        ui.operate(&Recorder::default(), &mut seen);
        let focused = seen.0.iter().find(|(_, f)| *f).map(|(id, _)| id.clone());
        (seen.0.into_iter().map(|(id, _)| id).collect(), focused)
    }

    fn named(id: &'static str) -> String {
        format!("{:?}", Id::new(id))
    }

    fn press(key: Key, modifiers: Modifiers, repeat: bool) -> Event {
        Event::Keyboard(keyboard::Event::KeyPressed {
            key: key.clone(),
            modified_key: key,
            physical_key: keyboard::key::Physical::Unidentified(
                keyboard::key::NativeCode::Unidentified,
            ),
            location: keyboard::Location::Standard,
            modifiers,
            text: None,
            repeat,
        })
    }

    fn release(key: Key) -> Event {
        Event::Keyboard(keyboard::Event::KeyReleased {
            key: key.clone(),
            modified_key: key,
            physical_key: keyboard::key::Physical::Unidentified(
                keyboard::key::NativeCode::Unidentified,
            ),
            location: keyboard::Location::Standard,
            modifiers: Modifiers::empty(),
        })
    }

    fn named_key(key: Named) -> Key {
        Key::Named(key)
    }

    fn tap(ui: &mut Ui, key: Named) -> (Vec<Msg>, Vec<event::Status>) {
        send(
            ui,
            &[
                press(named_key(key), Modifiers::empty(), false),
                release(named_key(key)),
            ],
            None,
        )
    }

    fn send(ui: &mut Ui, events: &[Event], at: Option<Point>) -> (Vec<Msg>, Vec<event::Status>) {
        let cursor = at.map_or(mouse::Cursor::Unavailable, mouse::Cursor::Available);
        let mut messages = Vec::new();
        let (_, statuses) = ui.update(
            events,
            cursor,
            &mut Recorder::default(),
            &mut clipboard::Null,
            &mut messages,
        );
        (messages, statuses)
    }

    // ---- key mapping ----

    #[test]
    fn keys_map_to_tree_actions() {
        let none = Modifiers::empty();
        let map = |key: Key, modifiers| TreeKey::from_press(&key, modifiers);
        let ch = |c: &str| Key::Character(c.into());
        let step = |s, r| Some(TreeKey::Move(s, r));

        assert_eq!(
            map(named_key(Named::ArrowUp), none),
            step(Step::Up, Reach::Select)
        );
        assert_eq!(
            map(named_key(Named::ArrowDown), none),
            step(Step::Down, Reach::Select)
        );
        assert_eq!(
            map(named_key(Named::Home), none),
            step(Step::First, Reach::Select)
        );
        assert_eq!(
            map(named_key(Named::End), none),
            step(Step::Last, Reach::Select)
        );
        assert_eq!(
            map(named_key(Named::ArrowDown), Modifiers::SHIFT),
            step(Step::Down, Reach::Extend)
        );
        assert_eq!(
            map(named_key(Named::End), Modifiers::SHIFT),
            step(Step::Last, Reach::Extend)
        );
        assert_eq!(
            map(named_key(Named::ArrowUp), Modifiers::COMMAND),
            step(Step::Up, Reach::Focus)
        );
        assert_eq!(
            map(named_key(Named::ArrowUp), Modifiers::ALT),
            Some(TreeKey::MoveSibling(Direction::Up))
        );
        assert_eq!(
            map(named_key(Named::ArrowDown), Modifiers::ALT),
            Some(TreeKey::MoveSibling(Direction::Down))
        );
        assert_eq!(
            map(named_key(Named::ArrowLeft), none),
            Some(TreeKey::Collapse)
        );
        assert_eq!(
            map(named_key(Named::ArrowRight), none),
            Some(TreeKey::Expand)
        );
        assert_eq!(
            map(named_key(Named::Space), none),
            Some(TreeKey::ToggleSelect)
        );
        assert_eq!(
            map(named_key(Named::Space), Modifiers::COMMAND),
            Some(TreeKey::ToggleSelect)
        );
        assert_eq!(map(named_key(Named::Enter), none), Some(TreeKey::Open));
        assert_eq!(map(named_key(Named::F2), none), Some(TreeKey::Rename));
        assert_eq!(map(named_key(Named::Delete), none), Some(TreeKey::Delete));
        assert_eq!(
            map(named_key(Named::ContextMenu), none),
            Some(TreeKey::Menu)
        );
        assert_eq!(
            map(named_key(Named::F10), Modifiers::SHIFT),
            Some(TreeKey::Menu)
        );
        assert_eq!(map(ch("x"), Modifiers::COMMAND), Some(TreeKey::Cut));
        assert_eq!(map(ch("X"), Modifiers::COMMAND), Some(TreeKey::Cut));
        assert_eq!(map(ch("c"), Modifiers::COMMAND), Some(TreeKey::Copy));
        assert_eq!(map(ch("C"), Modifiers::COMMAND), Some(TreeKey::Copy));
        assert_eq!(
            map(ch("c"), Modifiers::COMMAND | Modifiers::SHIFT),
            None,
            "Ctrl+Shift+C is not a copy"
        );
        assert_eq!(map(ch("c"), none), None);
        assert_eq!(map(ch("v"), Modifiers::COMMAND), Some(TreeKey::Paste));
        assert_eq!(
            map(ch("v"), Modifiers::COMMAND | Modifiers::SHIFT),
            Some(TreeKey::PasteTopLevel)
        );
    }

    #[test]
    fn keys_that_are_not_the_trees_map_to_nothing() {
        let none = Modifiers::empty();
        let map = |key: Key, modifiers| TreeKey::from_press(&key, modifiers);
        // Tab, Escape and plain letters are left to focus traversal, the panel framework and
        // the text inputs.
        for key in [Named::Tab, Named::Escape, Named::PageUp, Named::Backspace] {
            assert_eq!(map(named_key(key), none), None, "{key:?}");
        }
        assert_eq!(map(Key::Character("x".into()), none), None, "a plain x");
        assert_eq!(map(Key::Character("v".into()), none), None, "a plain v");
        assert_eq!(map(Key::Character("a".into()), Modifiers::COMMAND), None);
        // Alt chords (Ctrl+Alt+arrows move panel focus, Alt+Shift+arrows move tile focus) and
        // unrelated modified keys. Only Alt+Up and Alt+Down are the tree's.
        for key in [Named::ArrowLeft, Named::Enter, Named::F2] {
            assert_eq!(
                map(named_key(key), Modifiers::ALT),
                None,
                "Alt+{key:?} is a shortcut"
            );
        }
        for key in [
            Named::ArrowUp,
            Named::ArrowDown,
            Named::ArrowLeft,
            Named::Enter,
            Named::F2,
        ] {
            assert_eq!(
                map(named_key(key), Modifiers::COMMAND | Modifiers::ALT),
                None,
                "Ctrl+Alt+{key:?} is a shortcut"
            );
            assert_eq!(
                map(named_key(key), Modifiers::SHIFT | Modifiers::ALT),
                None,
                "Alt+Shift+{key:?} is a shortcut"
            );
        }
        assert_eq!(map(named_key(Named::Delete), Modifiers::SHIFT), None);
        assert_eq!(map(named_key(Named::F2), Modifiers::COMMAND), None);
        assert_eq!(map(named_key(Named::F10), none), None, "F10 needs Shift");
        assert_eq!(map(named_key(Named::ArrowLeft), Modifiers::COMMAND), None);
        assert_eq!(
            map(
                Key::Character("x".into()),
                Modifiers::COMMAND | Modifiers::SHIFT
            ),
            None
        );
    }

    #[test]
    fn only_moves_expand_and_collapse_repeat() {
        assert!(TreeKey::Move(Step::Down, Reach::Select).repeats());
        assert!(TreeKey::Collapse.repeats());
        assert!(TreeKey::Expand.repeats());
        for key in [
            TreeKey::MoveSibling(Direction::Down),
            TreeKey::ToggleSelect,
            TreeKey::Open,
            TreeKey::Rename,
            TreeKey::Delete,
            TreeKey::Menu,
            TreeKey::Cut,
            TreeKey::Copy,
            TreeKey::Paste,
            TreeKey::PasteTopLevel,
        ] {
            assert!(!key.repeats(), "{key:?} fires once per press");
        }
    }

    // ---- focus and traversal ----

    #[test]
    fn the_list_is_one_tab_stop_between_the_controls_around_it() {
        let mut ui = build(view(None));
        let (order, focused) = focus_state(&mut ui);
        assert_eq!(order, [named("rows"), named("after")]);
        assert_eq!(focused, None);

        focus_next(&mut ui);
        assert_eq!(focus_state(&mut ui).1, Some(named("rows")));
        focus_next(&mut ui);
        assert_eq!(focus_state(&mut ui).1, Some(named("after")));
        focus_previous(&mut ui);
        assert_eq!(
            focus_state(&mut ui).1,
            Some(named("rows")),
            "Shift+Tab comes back"
        );
    }

    #[test]
    fn tab_is_never_consumed_so_the_list_cannot_trap_the_keyboard() {
        let mut ui = build(view(Some(0)));
        focus_next(&mut ui);

        for modifiers in [Modifiers::empty(), Modifiers::SHIFT] {
            let (messages, statuses) = send(
                &mut ui,
                &[press(named_key(Named::Tab), modifiers, false)],
                None,
            );
            assert!(messages.is_empty());
            assert_eq!(statuses, [event::Status::Ignored], "Tab travels on");
        }
        // And the traversal that Tab starts does leave the list.
        focus_next(&mut ui);
        assert_eq!(focus_state(&mut ui).1, Some(named("after")));
    }

    #[test]
    fn a_click_in_the_list_focuses_it_and_a_click_elsewhere_releases_it() {
        let mut ui = build(view(None));
        let down = Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));

        let _ = send(
            &mut ui,
            std::slice::from_ref(&down),
            Some(Point::new(50.0, 30.0)),
        );
        assert_eq!(focus_state(&mut ui).1, Some(named("rows")));

        let _ = send(
            &mut ui,
            std::slice::from_ref(&down),
            Some(Point::new(50.0, 250.0)),
        );
        assert_eq!(
            focus_state(&mut ui).1,
            None,
            "a press outside the list unfocuses it"
        );
    }

    // ---- keys through the widget ----

    #[test]
    fn an_unfocused_list_ignores_every_key() {
        let mut ui = build(view(Some(0)));
        for key in [Named::ArrowDown, Named::Enter, Named::Delete, Named::F2] {
            let (messages, statuses) = tap(&mut ui, key);
            assert!(messages.is_empty(), "{key:?} before focus");
            assert!(
                statuses.iter().all(|s| *s == event::Status::Ignored),
                "{key:?} stays free for others"
            );
        }
    }

    #[test]
    fn a_focused_list_publishes_its_keys_and_captures_them() {
        let mut ui = build(view(Some(0)));
        focus_next(&mut ui);
        let span = Span {
            offset_y: 0.0,
            height: 120.0,
        };

        for (key, modifiers, expected) in [
            (
                Named::ArrowDown,
                Modifiers::empty(),
                TreeKey::Move(Step::Down, Reach::Select),
            ),
            (
                Named::ArrowUp,
                Modifiers::SHIFT,
                TreeKey::Move(Step::Up, Reach::Extend),
            ),
            (Named::ArrowRight, Modifiers::empty(), TreeKey::Expand),
            (Named::ArrowLeft, Modifiers::empty(), TreeKey::Collapse),
            (Named::Space, Modifiers::empty(), TreeKey::ToggleSelect),
            (Named::F2, Modifiers::empty(), TreeKey::Rename),
            (Named::Delete, Modifiers::empty(), TreeKey::Delete),
            (Named::ContextMenu, Modifiers::empty(), TreeKey::Menu),
        ] {
            let (messages, statuses) =
                send(&mut ui, &[press(named_key(key), modifiers, false)], None);
            assert_eq!(messages, [Msg::Key(expected, span)], "{key:?}");
            assert_eq!(statuses, [event::Status::Captured], "{key:?} is consumed");
        }
    }

    #[test]
    fn key_repeat_moves_but_never_repeats_a_one_shot_action() {
        let mut ui = build(view(Some(0)));
        focus_next(&mut ui);

        let down = press(named_key(Named::ArrowDown), Modifiers::empty(), true);
        let (moved, _) = send(&mut ui, &[down.clone(), down], None);
        assert_eq!(moved.len(), 2, "a held arrow keeps moving");

        for key in [Named::Delete, Named::F2, Named::Space, Named::ContextMenu] {
            let (messages, statuses) = send(
                &mut ui,
                &[press(named_key(key), Modifiers::empty(), true)],
                None,
            );
            assert!(messages.is_empty(), "a repeating {key:?} does nothing");
            assert_eq!(statuses, [event::Status::Captured], "{key:?} is swallowed");
        }
    }

    #[test]
    fn enter_opens_once_on_release_and_a_held_enter_cannot_repeat_it() {
        let mut ui = build(view(Some(0)));
        focus_next(&mut ui);
        let enter = || named_key(Named::Enter);

        let (on_press, _) = send(&mut ui, &[press(enter(), Modifiers::empty(), false)], None);
        assert!(on_press.is_empty(), "the press only arms");
        let (held, _) = send(
            &mut ui,
            &[
                press(enter(), Modifiers::empty(), true),
                press(enter(), Modifiers::empty(), true),
            ],
            None,
        );
        assert!(held.is_empty(), "repeats never fire");
        let (on_release, _) = send(&mut ui, &[release(enter())], None);
        assert_eq!(
            on_release,
            [Msg::Key(
                TreeKey::Open,
                Span {
                    offset_y: 0.0,
                    height: 120.0
                }
            )]
        );
        let (again, _) = send(&mut ui, &[release(enter())], None);
        assert!(again.is_empty(), "one press opens once");
    }

    #[test]
    fn an_enter_held_down_before_the_list_had_focus_opens_nothing() {
        // The Enter that closed a dialog or submitted a field is still down, and repeating,
        // when focus lands here; its release must not connect anything.
        let mut ui = build(view(Some(0)));
        focus_next(&mut ui);
        let enter = || named_key(Named::Enter);

        let (messages, _) = send(
            &mut ui,
            &[press(enter(), Modifiers::empty(), true), release(enter())],
            None,
        );

        assert!(messages.is_empty());
    }

    #[test]
    fn losing_the_window_focus_cancels_a_pending_enter() {
        let mut ui = build(view(Some(0)));
        focus_next(&mut ui);
        let enter = || named_key(Named::Enter);
        let _ = send(&mut ui, &[press(enter(), Modifiers::empty(), false)], None);
        let _ = send(&mut ui, &[Event::Window(window::Event::Unfocused)], None);

        let (messages, _) = send(&mut ui, &[release(enter())], None);

        assert!(messages.is_empty());
    }

    #[test]
    fn the_published_span_follows_the_scroll_position() {
        let mut ui = build(view(Some(0)));
        focus_next(&mut ui);
        run(
            &mut ui,
            Box::new(iced::advanced::widget::operation::scrollable::scroll_to(
                Id::new("scroll"),
                scrollable::AbsoluteOffset {
                    x: Some(0.0),
                    y: Some(96.0),
                },
            )),
        );

        let (messages, _) = send(
            &mut ui,
            &[press(
                named_key(Named::ArrowDown),
                Modifiers::empty(),
                false,
            )],
            None,
        );

        assert_eq!(
            messages,
            [Msg::Key(
                TreeKey::Move(Step::Down, Reach::Select),
                Span {
                    offset_y: 96.0,
                    height: 120.0
                }
            )]
        );
    }

    // ---- the current-row frame ----

    #[test]
    fn the_current_row_frame_is_the_focus_ring_width_on_that_row_in_every_theme() {
        let catalog = ThemeCatalog::builtin();
        let list = Rectangle::new(Point::new(10.0, 20.0), Size::new(200.0, 960.0));
        for app_theme in catalog.themes() {
            let theme = app_theme.iced();

            let quad = row_outline(list, 3, ROW, &theme);

            assert_eq!(quad.bounds.y, 20.0 + 3.0 * ROW, "{}: row 3", app_theme.id);
            assert_eq!(quad.bounds.height, ROW);
            assert_eq!(quad.bounds.x, list.x);
            assert_eq!(quad.bounds.width, list.width);
            assert_eq!(
                quad.border.width,
                FocusRing::of(&theme).width,
                "{}",
                app_theme.id
            );
            let ratio = quad
                .border
                .color
                .relative_contrast(theme.extended_palette().background.base.color);
            assert!(ratio >= 3.0, "{}: frame contrast {ratio:.2}", app_theme.id);
        }
    }
}
