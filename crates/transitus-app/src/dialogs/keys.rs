//! The keyboard contract every modal dialog shares: [`ModalKeys`] wraps a
//! dialog's content so Escape cancels it and Enter runs its default action.
//!
//! # The two keys
//!
//! - **Escape** sends the dialog's *cancel* message. It is taken before the content sees it, so
//!   it works from inside a text field too (a bare `text_input` only unfocuses on Escape, which
//!   would leave the dialog needing a second press). Key repeat never cancels: a held Escape
//!   cannot walk through a queue of dialogs and reject each of them.
//! - **Enter** sends the dialog's *default* message, but only when nothing in the dialog took
//!   the key: a focused button activates itself, a text field with `on_submit` submits, and a
//!   multi-line editor inserts a line break. Like [`crate::widgets::key_button`], the key is
//!   armed by a fresh press and fires on release, so a press that started before the dialog
//!   existed (Enter in the previous dialog) and key repeat can never fire it.
//!
//! The wrapper never decides what the messages are. Each dialog names them. A decision dialog
//! (a host key, a certificate) names its rejecting answer for Escape only and sets no Enter
//! default: Enter presses the focused button and does nothing with nothing focused, so neither
//! key ever accepts (see the security notes in `session::prompt` and `rdp_session::prompt`).
//!
//! - **Left and Right** are not the wrapper's: a [`ButtonRow`](crate::widgets::ui::ButtonRow)
//!   with a focused button moves focus to the previous or next enabled button of that row and
//!   stops at its ends. They never act while a text field has focus, never press anything, and
//!   an Enter armed on the button focus left does not fire on the one it reached.
//!
//! - **PageUp, PageDown, Home and End** send the dialog's *scroll* message when it names one
//!   ([`ModalKeys::scroll`]) and nothing in the dialog took the key.
//!
//! # Fresh state per dialog
//!
//! iced keeps widget state by position in the tree, so a button focused in one dialog would be
//! focused in the next dialog that has a button at the same position, and Enter would press
//! whatever sits there. [`ModalKeys::new`] takes a `scope` naming the kind of dialog; when the
//! scope changes, the content's widget state is dropped and the new dialog starts with nothing
//! focused (initial focus is then requested by id, see `dialogs`).
//!
//! # Tab inside the content
//!
//! Dialogs drawn through `dialogs::modal` get Tab and Shift+Tab from the app (`dialogs::focus`).
//! Content that is not a modal (the Settings and editor windows) gets no Tab from the app;
//! [`ModalKeys::with_tab_traversal`] makes the wrapper move focus between the focusable widgets
//! of its own content instead.

use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::widget::operation::scrollable::{AbsoluteOffset, RelativeOffset};
use iced::advanced::widget::operation::{Outcome, Scrollable, focusable};
use iced::advanced::widget::{Id, Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::keyboard::key::Named;
use iced::{Element, Event, Length, Rectangle, Size, Task, Theme, Vector, keyboard, mouse, window};

use super::focus::{FocusKeys, FocusMove};
use crate::widgets::reveal_focused::RevealFocused;

/// What a dialog key asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModalAction {
    /// Escape.
    Cancel,
    /// Enter, when nothing in the dialog took it.
    Default,
}

/// What a key event did to a [`KeyGate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyOutcome {
    /// Not for the dialog: let the event travel on.
    Ignored,
    /// Consumed (armed, or swallowed a repeat) without acting.
    Captured,
    /// The dialog acts now (and the event is consumed).
    Fire(ModalAction),
}

/// The press and release rules of the dialog keys, free of iced widgets so they test directly.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyGate {
    enter_armed: bool,
}

impl KeyGate {
    /// Whether a fresh Enter press is waiting for its release.
    #[cfg(test)]
    pub fn is_armed(&self) -> bool {
        self.enter_armed
    }

    /// Drops a pending Enter (the window lost focus).
    pub fn disarm(&mut self) {
        self.enter_armed = false;
    }

    /// Escape: acts on a fresh press, swallows its repeats. Ctrl, Alt and Logo chords belong to
    /// shortcuts. Meant to run before the dialog's content sees the event.
    pub fn escape(&mut self, event: &keyboard::Event) -> KeyOutcome {
        let keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(Named::Escape),
            modifiers,
            repeat,
            ..
        } = event
        else {
            return KeyOutcome::Ignored;
        };
        if is_chord(*modifiers) {
            KeyOutcome::Ignored
        } else if *repeat {
            KeyOutcome::Captured
        } else {
            KeyOutcome::Fire(ModalAction::Cancel)
        }
    }

    /// Enter: a fresh press arms, the matching release acts, repeats and a release that has no
    /// armed press (the key went down elsewhere) are not the dialog's. Meant to run only for
    /// events the dialog's content left uncaptured.
    pub fn enter(&mut self, event: &keyboard::Event) -> KeyOutcome {
        match event {
            keyboard::Event::KeyPressed {
                key: keyboard::Key::Named(Named::Enter),
                modifiers,
                repeat,
                ..
            } if !is_chord(*modifiers) => {
                if !*repeat {
                    self.enter_armed = true;
                    KeyOutcome::Captured
                } else if self.enter_armed {
                    KeyOutcome::Captured
                } else {
                    KeyOutcome::Ignored
                }
            }
            keyboard::Event::KeyReleased {
                key: keyboard::Key::Named(Named::Enter),
                ..
            } if self.enter_armed => {
                self.enter_armed = false;
                KeyOutcome::Fire(ModalAction::Default)
            }
            _ => KeyOutcome::Ignored,
        }
    }
}

fn is_chord(modifiers: keyboard::Modifiers) -> bool {
    modifiers.control() || modifiers.alt() || modifiers.logo()
}

/// Ctrl+F (Cmd+F on macOS) with no other modifier.
fn is_find_chord(event: &keyboard::Event) -> bool {
    matches!(
        event,
        keyboard::Event::KeyPressed {
            key: keyboard::Key::Character(key),
            modifiers,
            ..
        } if modifiers.command() && !modifiers.shift() && !modifiers.alt()
            && key.eq_ignore_ascii_case("f")
    )
}

/// A key that scrolls a dialog's scroll area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrollKey {
    PageUp,
    PageDown,
    Home,
    End,
}

impl ScrollKey {
    /// The part of the visible height a page key moves, keeping a little of the last page.
    const PAGE: f32 = 0.9;

    /// The key `event` presses, without a modifier.
    pub fn of(event: &keyboard::Event) -> Option<Self> {
        let keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(key),
            modifiers,
            ..
        } = event
        else {
            return None;
        };
        if is_chord(*modifiers) || modifiers.shift() {
            return None;
        }
        match key {
            Named::PageUp => Some(Self::PageUp),
            Named::PageDown => Some(Self::PageDown),
            Named::Home => Some(Self::Home),
            Named::End => Some(Self::End),
            _ => None,
        }
    }

    /// Scrolls the area with id `target` as the key asks.
    pub fn task<M: Send + 'static>(self, target: impl Into<Id>) -> Task<M> {
        iced::advanced::widget::operate(self.operation(target.into()))
    }

    /// The widget operation behind [`Self::task`].
    pub fn operation<T>(self, target: Id) -> impl Operation<T> {
        KeyScroll { key: self, target }
    }
}

struct KeyScroll {
    key: ScrollKey,
    target: Id,
}

impl<T> Operation<T> for KeyScroll {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation<T>)) {
        operate(self);
    }

    fn scrollable(
        &mut self,
        id: Option<&Id>,
        bounds: Rectangle,
        content_bounds: Rectangle,
        _: Vector,
        state: &mut dyn Scrollable,
    ) {
        if id != Some(&self.target) {
            return;
        }
        let page = bounds.height * ScrollKey::PAGE;
        let by = |y| AbsoluteOffset { x: 0.0, y };
        match self.key {
            ScrollKey::PageUp => state.scroll_by(by(-page), bounds, content_bounds),
            ScrollKey::PageDown => state.scroll_by(by(page), bounds, content_bounds),
            ScrollKey::Home => state.scroll_to(AbsoluteOffset {
                x: None,
                y: Some(0.0),
            }),
            ScrollKey::End => state.snap_to(RelativeOffset {
                x: None,
                y: Some(1.0),
            }),
        }
    }
}

/// The messages a dialog answers its keys with. See the module docs.
#[derive(Clone, Debug)]
pub struct ModalKeys<M> {
    scope: &'static str,
    cancel: Option<M>,
    default: Option<M>,
    find: Option<M>,
    scroll: Option<fn(ScrollKey) -> M>,
    tabs: bool,
    cancel_when_focused: bool,
}

impl<M> ModalKeys<M> {
    /// Keys for the dialog kind `scope` (state is reset when the scope changes). With no
    /// messages set they do nothing.
    pub fn new(scope: &'static str) -> Self {
        Self {
            scope,
            cancel: None,
            default: None,
            find: None,
            scroll: None,
            tabs: false,
            cancel_when_focused: false,
        }
    }

    /// What Escape sends.
    #[must_use]
    pub fn cancel(mut self, message: M) -> Self {
        self.cancel = Some(message);
        self
    }

    /// What Enter sends when nothing in the dialog took it. A decision dialog (a host key, a
    /// certificate) sets none: with nothing focused Enter does nothing.
    #[must_use]
    pub fn default_action(mut self, message: M) -> Self {
        self.default = Some(message);
        self
    }

    /// Like [`Self::default_action`]; `None` leaves Enter alone.
    #[must_use]
    pub fn default_action_maybe(mut self, message: Option<M>) -> Self {
        self.default = message;
        self
    }

    /// Moves focus with Tab and Shift+Tab inside the wrapped content (for questions that are
    /// not drawn as a modal).
    #[must_use]
    pub fn with_tab_traversal(mut self) -> Self {
        self.tabs = true;
        self
    }

    /// Escape cancels only while a widget inside the wrapped content has focus, for content that
    /// shares the window with others of its kind (a file browser's name row: with two browsers
    /// open only the one being typed in may take the key). Clicking elsewhere ends it, and the
    /// row's own Cancel button is then the way out.
    #[must_use]
    pub fn cancel_when_focused(mut self) -> Self {
        self.cancel_when_focused = true;
        self
    }

    /// What Ctrl+F sends (Cmd+F on macOS), when nothing in the dialog took it.
    #[must_use]
    pub fn find(mut self, message: M) -> Self {
        self.find = Some(message);
        self
    }

    /// What PageUp, PageDown, Home and End send, when nothing in the dialog took the key.
    #[must_use]
    pub fn scroll(mut self, message: fn(ScrollKey) -> M) -> Self {
        self.scroll = Some(message);
        self
    }

    /// What Escape sends.
    #[cfg(test)]
    pub fn cancel_message(&self) -> Option<&M> {
        self.cancel.as_ref()
    }

    /// What Enter sends when nothing took it.
    #[cfg(test)]
    pub fn default_message(&self) -> Option<&M> {
        self.default.as_ref()
    }

    /// Wraps `content` so these keys apply to it.
    pub fn wrap<'a, R>(self, content: Element<'a, M, Theme, R>) -> Element<'a, M, Theme, R>
    where
        M: Clone + 'a,
        R: iced::advanced::Renderer + 'a,
    {
        Element::new(Keyed {
            keys: self,
            content,
        })
    }
}

/// The widget behind [`ModalKeys::wrap`].
struct Keyed<'a, M, R> {
    keys: ModalKeys<M>,
    content: Element<'a, M, Theme, R>,
}

struct KeyedState {
    scope: &'static str,
    gate: KeyGate,
}

/// Finds out whether any focusable widget it visits has focus.
#[derive(Default)]
struct FocusProbe {
    found: bool,
}

impl FocusProbe {
    /// Whether a focusable widget inside `content` has focus.
    fn inside<M, R: iced::advanced::Renderer>(
        content: &mut Element<'_, M, Theme, R>,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &R,
    ) -> bool {
        let mut probe = Self::default();
        content
            .as_widget_mut()
            .operate(&mut tree.children[0], layout, renderer, &mut probe);
        probe.found
    }
}

impl Operation for FocusProbe {
    fn focusable(&mut self, _: Option<&Id>, _: Rectangle, state: &mut dyn focusable::Focusable) {
        self.found |= state.is_focused();
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

impl<M, R> Keyed<'_, M, R>
where
    R: iced::advanced::Renderer,
{
    /// Moves focus inside the content like the app-level Tab handling does for a modal.
    fn move_focus(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &R,
        direction: FocusMove,
    ) {
        let mut operation: Box<dyn Operation> = match direction {
            FocusMove::Next => Box::new(focusable::focus_next::<()>()),
            FocusMove::Previous => Box::new(focusable::focus_previous::<()>()),
        };
        // The newly focused widget is then scrolled into view.
        let mut reveal = Some(Box::new(RevealFocused::default()) as Box<dyn Operation>);
        loop {
            self.content.as_widget_mut().operate(
                &mut tree.children[0],
                layout,
                renderer,
                operation.as_mut(),
            );
            match operation.finish() {
                Outcome::Chain(next) => operation = next,
                _ => match reveal.take() {
                    Some(next) => operation = next,
                    None => break,
                },
            }
        }
    }
}

impl<M, R> Widget<M, Theme, R> for Keyed<'_, M, R>
where
    M: Clone,
    R: iced::advanced::Renderer,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<KeyedState>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(KeyedState {
            scope: self.keys.scope,
            gate: KeyGate::default(),
        })
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        let state = tree.state.downcast_mut::<KeyedState>();
        if state.scope != self.keys.scope {
            // Another kind of dialog: nothing it holds (focus, armed keys) carries over.
            state.scope = self.keys.scope;
            state.gate = KeyGate::default();
            tree.children = vec![Tree::new(&self.content)];
        }
        tree.diff_children(slice::from_ref(&self.content));
    }

    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
    }

    fn size_hint(&self) -> Size<Length> {
        self.content.as_widget().size_hint()
    }

    fn layout(&mut self, tree: &mut Tree, renderer: &R, limits: &layout::Limits) -> layout::Node {
        self.content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits)
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &R,
        operation: &mut dyn Operation,
    ) {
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
        renderer: &R,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, M>,
        viewport: &Rectangle,
    ) {
        // Escape first: it has to work from inside a text field, which would otherwise take it.
        if let (Event::Keyboard(key), Some(cancel), false) =
            (event, &self.keys.cancel, shell.is_event_captured())
            && (!self.keys.cancel_when_focused
                || FocusProbe::inside(&mut self.content, tree, layout, renderer))
        {
            let gate = &mut tree.state.downcast_mut::<KeyedState>().gate;
            match gate.escape(key) {
                KeyOutcome::Fire(_) => {
                    shell.publish(cancel.clone());
                    shell.capture_event();
                    return;
                }
                KeyOutcome::Captured => {
                    shell.capture_event();
                    return;
                }
                KeyOutcome::Ignored => {}
            }
        }
        if matches!(event, Event::Window(window::Event::Unfocused)) {
            tree.state.downcast_mut::<KeyedState>().gate.disarm();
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

        let Event::Keyboard(key) = event else {
            return;
        };
        if shell.is_event_captured() {
            return;
        }
        if self.keys.tabs
            && let Some(direction) = FocusKeys::shortcut(key, iced::event::Status::Ignored)
        {
            self.move_focus(tree, layout, renderer, direction);
            shell.request_redraw();
            shell.capture_event();
            return;
        }
        if let Some(scroll) = self.keys.scroll
            && let Some(pressed) = ScrollKey::of(key)
        {
            shell.publish(scroll(pressed));
            shell.capture_event();
            return;
        }
        if let Some(find) = &self.keys.find
            && is_find_chord(key)
        {
            shell.publish(find.clone());
            shell.capture_event();
            return;
        }
        let Some(default) = &self.keys.default else {
            return;
        };
        let gate = &mut tree.state.downcast_mut::<KeyedState>().gate;
        match gate.enter(key) {
            KeyOutcome::Fire(_) => {
                shell.publish(default.clone());
                shell.capture_event();
            }
            KeyOutcome::Captured => shell.capture_event(),
            KeyOutcome::Ignored => {}
        }
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut R,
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
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &R,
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
        renderer: &R,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, M, Theme, R>> {
        self.content.as_widget_mut().overlay(
            &mut tree.children[0],
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

/// Test helpers shared by the dialogs' keyboard tests: a real (headless, software) renderer so
/// a dialog's own `view()` can be built, focused and sent key events.
#[cfg(test)]
pub(crate) mod harness {
    use iced::advanced::clipboard;
    use iced::advanced::renderer::Headless;
    use iced::advanced::widget::operation::{Outcome, focusable};
    use iced::advanced::widget::{Id, Operation};
    use iced::keyboard::{Location, Modifiers, key};
    use iced::{Element, Event, Font, Pixels, Point, Rectangle, Size, Theme, keyboard, mouse};
    use iced_runtime::user_interface::{Cache, UserInterface};
    use std::slice;

    use super::{FocusKeys, FocusMove};

    /// A built dialog and the renderer it was built with.
    pub struct Ui<'a, M> {
        ui: Option<UserInterface<'a, M, Theme, iced::Renderer>>,
        renderer: iced::Renderer,
    }

    #[derive(Default)]
    struct Probe {
        seen: Vec<(Option<Id>, bool)>,
    }

    impl Operation for Probe {
        fn focusable(
            &mut self,
            id: Option<&Id>,
            _: Rectangle,
            state: &mut dyn focusable::Focusable,
        ) {
            self.seen.push((id.cloned(), state.is_focused()));
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    /// Finds the laid-out bounds of the container or focusable widget with id `wanted`.
    struct BoundsOf {
        wanted: Id,
        found: Option<Rectangle>,
    }

    impl Operation for BoundsOf {
        fn container(&mut self, id: Option<&Id>, bounds: Rectangle) {
            if id == Some(&self.wanted) {
                self.found = Some(bounds);
            }
        }

        fn focusable(
            &mut self,
            id: Option<&Id>,
            bounds: Rectangle,
            _: &mut dyn focusable::Focusable,
        ) {
            if id == Some(&self.wanted) {
                self.found = Some(bounds);
            }
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    pub fn renderer() -> iced::Renderer {
        // Asking for the software backend finishes without waiting on anything (the GPU one
        // declines at once), so one poll is enough and this also works inside a tokio test.
        let creating = std::pin::pin!(<iced::Renderer as Headless>::new(
            Font::default(),
            Pixels(16.0),
            Some("tiny-skia"),
        ));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        match creating.poll(&mut context) {
            std::task::Poll::Ready(renderer) => renderer.expect("the software renderer"),
            std::task::Poll::Pending => panic!("the software renderer waited on something"),
        }
    }

    /// A key press of a named key, no modifiers.
    pub fn press(key: key::Named, repeat: bool) -> Event {
        let key = keyboard::Key::Named(key);
        Event::Keyboard(keyboard::Event::KeyPressed {
            modified_key: key.clone(),
            key,
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: Location::Standard,
            modifiers: Modifiers::empty(),
            text: None,
            repeat,
        })
    }

    /// A fresh press of a named key with `modifiers` held.
    pub fn press_with(key: key::Named, modifiers: Modifiers) -> Event {
        let key = keyboard::Key::Named(key);
        Event::Keyboard(keyboard::Event::KeyPressed {
            modified_key: key.clone(),
            key,
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: Location::Standard,
            modifiers,
            text: None,
            repeat: false,
        })
    }

    /// A fresh press of the character key `character` with `modifiers` held.
    pub fn letter(character: &str, modifiers: Modifiers) -> Event {
        let key = keyboard::Key::Character(character.into());
        Event::Keyboard(keyboard::Event::KeyPressed {
            modified_key: key.clone(),
            key,
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: Location::Standard,
            modifiers,
            text: None,
            repeat: false,
        })
    }

    /// A key release of a named key, no modifiers.
    pub fn release(key: key::Named) -> Event {
        let key = keyboard::Key::Named(key);
        Event::Keyboard(keyboard::Event::KeyReleased {
            modified_key: key.clone(),
            key,
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: Location::Standard,
            modifiers: Modifiers::empty(),
        })
    }

    /// The height `view` takes at the top of a 900-wide window tall enough for any content, with
    /// all the width and its own height as its content wants.
    pub fn natural_height<M>(view: Element<'_, M, Theme, iced::Renderer>) -> f32 {
        let view = iced::widget::column![
            iced::widget::container(view).id("natural-height"),
            iced::widget::space::vertical()
        ]
        .into();
        Ui::build(view, Cache::default(), Size::new(900.0, 4000.0))
            .bounds_of("natural-height")
            .expect("laid out")
            .height
    }

    impl<'a, M> Ui<'a, M> {
        pub fn new(view: Element<'a, M, Theme, iced::Renderer>) -> Self {
            Self::rebuild(view, Cache::default())
        }

        /// Builds `view` on the widget state `cache` kept from an earlier [`Self::into_cache`],
        /// as iced does between two frames.
        pub fn rebuild(view: Element<'a, M, Theme, iced::Renderer>, cache: Cache) -> Self {
            Self::build(view, cache, Size::new(900.0, 700.0))
        }

        /// Builds `view` in a window of `size`.
        pub fn sized(view: Element<'a, M, Theme, iced::Renderer>, size: Size) -> Self {
            Self::build(view, Cache::default(), size)
        }

        /// Runs an operation that reports through a borrow, once, over the widgets.
        pub fn operate(&mut self, operation: &mut dyn Operation) {
            let ui = self.ui.as_mut().expect("built");
            ui.operate(&self.renderer, operation);
        }

        /// Builds `view` in a window of `size`.
        fn build(view: Element<'a, M, Theme, iced::Renderer>, cache: Cache, size: Size) -> Self {
            let mut renderer = renderer();
            let ui = UserInterface::build(view, size, cache, &mut renderer);
            Self {
                ui: Some(ui),
                renderer,
            }
        }

        /// The widget state, to carry into the next [`Self::rebuild`].
        pub fn into_cache(mut self) -> Cache {
            self.ui.take().expect("built").into_cache()
        }

        /// Runs `operation` on the widgets, with what it chains, as the runtime does.
        pub fn run(&mut self, mut operation: Box<dyn Operation>) {
            let ui = self.ui.as_mut().expect("built");
            loop {
                ui.operate(&self.renderer, operation.as_mut());
                match operation.finish() {
                    Outcome::Chain(next) => operation = next,
                    _ => break,
                }
            }
        }

        /// Runs the widget operations of `task`, as the runtime does.
        pub fn run_task<T: 'static>(&mut self, task: iced::Task<T>) {
            use iced::futures::{FutureExt, StreamExt};

            let Some(mut actions) = iced_runtime::task::into_stream(task) else {
                return;
            };
            while let Some(Some(action)) = actions.next().now_or_never() {
                if let iced_runtime::Action::Widget(operation) = action {
                    self.run(operation);
                }
            }
        }

        /// Focuses the widget with `id`, as the app's initial-focus task does.
        pub fn focus(&mut self, id: impl Into<Id>) {
            self.run(Box::new(focusable::focus::<()>(id.into())));
        }

        /// Tab: the same operation the app runs.
        pub fn tab(&mut self) {
            self.run(Box::new(focusable::focus_next::<()>()));
        }

        /// Shift+Tab: the same operation the app runs.
        pub fn shift_tab(&mut self) {
            self.run(Box::new(focusable::focus_previous::<()>()));
        }

        /// Types `text` into the focused text field, one character at a time, and returns what
        /// the dialog published.
        pub fn type_text(&mut self, text: &str) -> Vec<M> {
            let mut messages = Vec::new();
            for character in text.chars() {
                let key = keyboard::Key::Character(character.to_string().into());
                let event = Event::Keyboard(keyboard::Event::KeyPressed {
                    modified_key: key.clone(),
                    key,
                    physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
                    location: Location::Standard,
                    modifiers: Modifiers::empty(),
                    text: Some(character.to_string().into()),
                    repeat: false,
                });
                messages.extend(self.send(&[event], None));
            }
            messages
        }

        /// Where the container with `id` was laid out (the view is built at 900x700).
        pub fn bounds_of(&mut self, id: &'static str) -> Option<Rectangle> {
            let mut probe = BoundsOf {
                wanted: Id::new(id),
                found: None,
            };
            self.ui
                .as_mut()
                .expect("built")
                .operate(&self.renderer, &mut probe);
            probe.found
        }

        /// Where the focusable widget with `id` was laid out (the view is built at 900x700).
        pub fn focusable_bounds(&mut self, id: Id) -> Option<Rectangle> {
            let mut probe = BoundsOf {
                wanted: id,
                found: None,
            };
            self.ui
                .as_mut()
                .expect("built")
                .operate(&self.renderer, &mut probe);
            probe.found
        }

        /// The ids of the focusable widgets in traversal order, and which has focus.
        pub fn focusables(&mut self) -> Vec<(Option<String>, bool)> {
            let mut probe = Probe::default();
            self.ui
                .as_mut()
                .expect("built")
                .operate(&self.renderer, &mut probe);
            probe
                .seen
                .into_iter()
                .map(|(id, focused)| (id.map(|id| format!("{id:?}")), focused))
                .collect()
        }

        /// The position, in traversal order, of the focused widget (ids or not).
        pub fn focused_position(&mut self) -> Option<usize> {
            self.focusables().iter().position(|(_, focused)| *focused)
        }

        /// The id (as `Id::new(..)` prints it) of the focused widget.
        pub fn focused(&mut self) -> Option<String> {
            self.focusables()
                .into_iter()
                .find(|(_, focused)| *focused)
                .and_then(|(id, _)| id)
        }

        /// How `Id::new(id)` prints, to compare with [`Self::focused`].
        pub fn named(id: &'static str) -> String {
            format!("{:?}", Id::new(id))
        }

        /// Sends `events` with the pointer at `at` (or none) and returns what was published.
        pub fn send(&mut self, events: &[Event], at: Option<Point>) -> Vec<M> {
            let cursor = at.map_or(mouse::Cursor::Unavailable, mouse::Cursor::Available);
            let mut messages = Vec::new();
            self.ui.as_mut().expect("built").update(
                events,
                cursor,
                &mut self.renderer,
                &mut clipboard::Null,
                &mut messages,
            );
            messages
        }

        /// Whether a widget took `event`.
        pub fn captures(&mut self, event: Event) -> bool {
            let (_, statuses) = self.ui.as_mut().expect("built").update(
                slice::from_ref(&event),
                mouse::Cursor::Unavailable,
                &mut self.renderer,
                &mut clipboard::Null,
                &mut Vec::new(),
            );
            statuses.contains(&iced::event::Status::Captured)
        }

        /// Sends `events` one by one the way the app routes keys: the dialog sees each event
        /// first, and a Tab it left uncaptured then moves focus as the app-level listener does.
        pub fn send_routed(&mut self, events: &[Event]) -> Vec<M> {
            let mut messages = Vec::new();
            for event in events {
                let (_, statuses) = self.ui.as_mut().expect("built").update(
                    slice::from_ref(event),
                    mouse::Cursor::Unavailable,
                    &mut self.renderer,
                    &mut clipboard::Null,
                    &mut messages,
                );
                let status = statuses
                    .first()
                    .copied()
                    .unwrap_or(iced::event::Status::Ignored);
                if let Event::Keyboard(key) = event
                    && let Some(direction) = FocusKeys::shortcut(key, status)
                {
                    self.run(match direction {
                        FocusMove::Next => Box::new(focusable::focus_next::<()>()),
                        FocusMove::Previous => Box::new(focusable::focus_previous::<()>()),
                    });
                }
            }
            messages
        }

        /// A left click (press and release) with the pointer at `at`.
        pub fn click(&mut self, at: Point) -> Vec<M> {
            self.send(
                &[
                    Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
                    Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
                ],
                Some(at),
            )
        }

        /// A key pressed and released once.
        pub fn tap(&mut self, key: key::Named) -> Vec<M> {
            self.send(&[press(key, false), release(key)], None)
        }
    }
}

#[cfg(test)]
mod tests {
    use iced::advanced::widget::Id;
    use iced::widget::{column, text_input};
    use iced::{Alignment, Event};

    use iced::keyboard::Modifiers;

    use super::harness::{Ui, letter, press, release};
    use super::*;
    use crate::widgets::key_button::key_button;

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Msg {
        Cancel,
        Other,
        Find,
        Default,
        Accept,
        Input(String),
        Submit,
    }

    fn input(id: &'static str, submit: bool) -> Element<'static, Msg> {
        let field = text_input("", "").id(id).on_input(Msg::Input);
        if submit {
            field.on_submit(Msg::Submit).into()
        } else {
            field.into()
        }
    }

    fn accept_button() -> Element<'static, Msg> {
        key_button(iced::widget::text("Accept"))
            .id("accept")
            .on_press(Msg::Accept)
            .into()
    }

    fn dialog(keys: ModalKeys<Msg>, submit: bool) -> Element<'static, Msg> {
        keys.wrap(
            column![input("name", submit), accept_button()]
                .align_x(Alignment::Start)
                .into(),
        )
    }

    fn keys() -> ModalKeys<Msg> {
        ModalKeys::new("test")
            .cancel(Msg::Cancel)
            .default_action(Msg::Default)
    }

    fn event_press(key: Named, repeat: bool) -> keyboard::Event {
        let Event::Keyboard(event) = press(key, repeat) else {
            unreachable!()
        };
        event
    }

    fn event_release(key: Named) -> keyboard::Event {
        let Event::Keyboard(event) = release(key) else {
            unreachable!()
        };
        event
    }

    #[test]
    fn escape_acts_on_a_fresh_press_and_swallows_repeats() {
        let mut gate = KeyGate::default();
        assert_eq!(
            gate.escape(&event_press(Named::Escape, false)),
            KeyOutcome::Fire(ModalAction::Cancel)
        );
        for _ in 0..30 {
            assert_eq!(
                gate.escape(&event_press(Named::Escape, true)),
                KeyOutcome::Captured,
                "a held Escape never cancels the next dialog in the queue"
            );
        }
        assert_eq!(
            gate.escape(&event_release(Named::Escape)),
            KeyOutcome::Ignored
        );
        assert_eq!(
            gate.escape(&event_press(Named::Enter, false)),
            KeyOutcome::Ignored
        );
    }

    #[test]
    fn enter_arms_on_press_and_acts_once_on_release() {
        let mut gate = KeyGate::default();
        assert_eq!(
            gate.enter(&event_press(Named::Enter, false)),
            KeyOutcome::Captured
        );
        assert!(gate.is_armed());
        for _ in 0..30 {
            assert_eq!(
                gate.enter(&event_press(Named::Enter, true)),
                KeyOutcome::Captured,
                "a held Enter does not act"
            );
        }
        assert_eq!(
            gate.enter(&event_release(Named::Enter)),
            KeyOutcome::Fire(ModalAction::Default)
        );
        assert!(!gate.is_armed());
        assert_eq!(
            gate.enter(&event_release(Named::Enter)),
            KeyOutcome::Ignored,
            "a second release does nothing"
        );
    }

    #[test]
    fn an_enter_that_went_down_before_the_dialog_existed_never_acts() {
        // The previous dialog was answered with Enter; this one sees only the held key's
        // repeats and the release.
        let mut gate = KeyGate::default();
        assert_eq!(
            gate.enter(&event_press(Named::Enter, true)),
            KeyOutcome::Ignored
        );
        assert!(!gate.is_armed(), "a repeat never arms");
        assert_eq!(
            gate.enter(&event_release(Named::Enter)),
            KeyOutcome::Ignored
        );
    }

    #[test]
    fn losing_the_window_mid_press_cancels_the_enter() {
        let mut gate = KeyGate::default();
        gate.enter(&event_press(Named::Enter, false));
        gate.disarm();
        assert_eq!(
            gate.enter(&event_release(Named::Enter)),
            KeyOutcome::Ignored
        );
    }

    #[test]
    fn chords_are_left_to_shortcuts() {
        let chord = |key, modifiers| {
            let key = keyboard::Key::Named(key);
            keyboard::Event::KeyPressed {
                modified_key: key.clone(),
                key,
                physical_key: keyboard::key::Physical::Unidentified(
                    keyboard::key::NativeCode::Unidentified,
                ),
                location: keyboard::Location::Standard,
                modifiers,
                text: None,
                repeat: false,
            }
        };
        for modifiers in [
            keyboard::Modifiers::CTRL,
            keyboard::Modifiers::ALT,
            keyboard::Modifiers::LOGO,
        ] {
            let mut gate = KeyGate::default();
            assert_eq!(
                gate.escape(&chord(Named::Escape, modifiers)),
                KeyOutcome::Ignored
            );
            assert_eq!(
                gate.enter(&chord(Named::Enter, modifiers)),
                KeyOutcome::Ignored
            );
            assert!(!gate.is_armed());
        }
    }

    #[test]
    fn escape_cancels_even_from_inside_a_focused_text_field() {
        let mut ui = Ui::new(dialog(keys(), true));
        ui.focus("name");
        assert_eq!(ui.focused(), Some(Ui::<Msg>::named("name")));

        let sent = ui.send(&[press(Named::Escape, false)], None);

        assert_eq!(sent, [Msg::Cancel]);
    }

    #[test]
    fn cancel_when_focused_needs_focus_inside_the_content() {
        let scoped = || keys().cancel_when_focused();
        let mut unscoped = Ui::new(dialog(keys(), true));
        assert_eq!(
            unscoped.send(&[press(Named::Escape, false)], None),
            [Msg::Cancel],
            "without the option focus does not matter"
        );
        let mut ui = Ui::new(dialog(scoped(), true));

        assert!(
            ui.send(&[press(Named::Escape, false)], None).is_empty(),
            "nothing focused: not for this dialog"
        );

        ui.focus("name");
        assert_eq!(ui.send(&[press(Named::Escape, false)], None), [Msg::Cancel]);

        ui.focus("accept");
        assert_eq!(ui.send(&[press(Named::Escape, false)], None), [Msg::Cancel]);
    }

    #[test]
    fn cancel_when_focused_leaves_escape_to_the_dialog_that_has_focus() {
        let other = ModalKeys::new("other")
            .cancel(Msg::Other)
            .cancel_when_focused();
        let both = iced::widget::row![
            keys().cancel_when_focused().wrap(input("first", true)),
            other.wrap(input("second", true)),
        ]
        .into();
        let mut ui = Ui::new(both);
        ui.focus("second");

        let sent = ui.send(&[press(Named::Escape, false)], None);

        assert_eq!(
            sent,
            [Msg::Other],
            "the first dialog in tree order did not take it"
        );
    }

    #[test]
    fn ctrl_f_sends_the_find_message_only_when_asked_for() {
        let mut ui = Ui::new(dialog(keys().find(Msg::Find), true));
        ui.focus("name");
        assert_eq!(
            ui.send(&[letter("f", Modifiers::CTRL)], None),
            [Msg::Find],
            "also from inside a focused text field"
        );
        for modifiers in [
            Modifiers::empty(),
            Modifiers::CTRL | Modifiers::SHIFT,
            Modifiers::CTRL | Modifiers::ALT,
        ] {
            assert!(ui.send(&[letter("f", modifiers)], None).is_empty());
        }
        assert!(ui.send(&[letter("g", Modifiers::CTRL)], None).is_empty());

        let mut plain = Ui::new(dialog(keys(), true));
        assert!(plain.send(&[letter("f", Modifiers::CTRL)], None).is_empty());
    }

    #[test]
    fn enter_in_a_field_with_on_submit_submits_instead_of_the_default() {
        let mut ui = Ui::new(dialog(keys(), true));
        ui.focus("name");

        let sent = ui.tap(Named::Enter);

        assert_eq!(sent, [Msg::Submit], "the field took the key");
    }

    #[test]
    fn enter_in_a_field_without_on_submit_runs_the_default_on_release() {
        let mut ui = Ui::new(dialog(keys(), false));
        ui.focus("name");

        assert!(ui.send(&[press(Named::Enter, false)], None).is_empty());
        let sent = ui.send(&[release(Named::Enter)], None);

        assert_eq!(sent, [Msg::Default]);
    }

    #[test]
    fn enter_on_a_focused_button_activates_the_button_not_the_default() {
        let mut ui = Ui::new(dialog(keys(), false));
        ui.focus("accept");

        let sent = ui.tap(Named::Enter);

        assert_eq!(sent, [Msg::Accept], "the focused button took the key");
    }

    #[test]
    fn a_held_enter_runs_the_default_once() {
        let mut ui = Ui::new(dialog(keys(), false));
        let mut events = vec![press(Named::Enter, false)];
        events.extend((0..40).map(|_| press(Named::Enter, true)));
        events.push(release(Named::Enter));

        assert_eq!(ui.send(&events, None), [Msg::Default]);
    }

    #[test]
    fn an_enter_held_from_before_the_dialog_cannot_run_the_default() {
        let mut ui = Ui::new(dialog(keys(), false));
        let mut events: Vec<Event> = (0..10).map(|_| press(Named::Enter, true)).collect();
        events.push(release(Named::Enter));

        assert!(ui.send(&events, None).is_empty());
    }

    #[test]
    fn without_messages_the_keys_leave_everything_alone() {
        let mut ui = Ui::new(dialog(ModalKeys::new("none"), false));
        ui.focus("name");

        assert!(ui.send(&[press(Named::Escape, false)], None).is_empty());
        assert!(ui.tap(Named::Enter).is_empty());
    }

    #[test]
    fn a_default_alone_does_not_take_escape() {
        let keys = ModalKeys::new("default-only").default_action(Msg::Default);
        let mut ui = Ui::new(dialog(keys, false));

        assert!(ui.send(&[press(Named::Escape, false)], None).is_empty());
    }

    #[test]
    fn tab_traversal_moves_inside_the_content_only_when_asked() {
        let mut plain = Ui::new(dialog(keys(), false));
        assert!(plain.send(&[press(Named::Tab, false)], None).is_empty());
        assert_eq!(plain.focused(), None, "no traversal unless asked for");

        let mut tabbed = Ui::new(dialog(keys().with_tab_traversal(), false));
        tabbed.send(&[press(Named::Tab, false)], None);
        assert_eq!(tabbed.focused(), Some(Ui::<Msg>::named("name")));
        tabbed.send(&[press(Named::Tab, false)], None);
        assert_eq!(tabbed.focused(), Some(Ui::<Msg>::named("accept")));
        tabbed.send(&[press(Named::Tab, false)], None);
        assert_eq!(tabbed.focused(), None, "past the last control");
    }

    #[test]
    fn the_scope_resets_what_the_next_dialog_inherits() {
        // Dialog one has a focused button; dialog two (another scope) has a button at the same
        // position. Without the reset it would arrive focused and Enter would press it.
        let first = ModalKeys::new("one")
            .wrap(column![key_button(iced::widget::text("A")).on_press(Msg::Accept)].into());
        let mut ui = Ui::new(first);
        ui.tab();
        assert!(ui.focused().is_none(), "the button has no id");
        assert_eq!(ui.focusables(), [(None, true)], "but it is focused");
        let cache = ui.into_cache();

        let same_scope = ModalKeys::new("one")
            .wrap(column![key_button(iced::widget::text("B")).on_press(Msg::Default)].into());
        let mut ui = Ui::rebuild(same_scope, cache);
        assert_eq!(ui.focusables(), [(None, true)], "same dialog kind: kept");
        let cache = ui.into_cache();

        let other_scope = ModalKeys::new("two")
            .wrap(column![key_button(iced::widget::text("B")).on_press(Msg::Default)].into());
        let mut ui = Ui::rebuild(other_scope, cache);
        assert_eq!(ui.focusables(), [(None, false)], "another kind: reset");
        assert!(ui.tap(Named::Enter).is_empty());
    }

    #[test]
    fn the_messages_are_what_the_dialog_named() {
        let keys = keys();
        assert_eq!(keys.cancel_message(), Some(&Msg::Cancel));
        assert_eq!(keys.default_message(), Some(&Msg::Default));
        let cleared = keys.default_action_maybe(None);
        assert_eq!(cleared.default_message(), None);
        assert_eq!(cleared.cancel_message(), Some(&Msg::Cancel));
    }

    #[test]
    fn ids_are_usable_for_initial_focus() {
        // Guards the harness itself: an unknown id focuses nothing and breaks nothing.
        let mut ui = Ui::new(dialog(keys(), false));
        ui.focus("missing");
        assert_eq!(ui.focused(), None);
        let _ = Id::new("name");
    }

    #[test]
    fn arrows_never_reach_a_focused_button_under_a_modal() {
        use crate::dialogs::focus::inert_when;
        use crate::dialogs::modal;
        use crate::widgets::ui::{ButtonKind, ButtonRow};
        use iced::widget::Space;

        let base = || {
            ButtonRow::new()
                .push(ButtonKind::Secondary.button("One").on_press(Msg::Other))
                .push(ButtonKind::Secondary.button("Two").on_press(Msg::Other))
                .into()
        };
        let dialog = || -> Element<'static, Msg> {
            ButtonRow::new()
                .push(ButtonKind::Secondary.button("Yes").on_press(Msg::Accept))
                .push(ButtonKind::Secondary.button("No").on_press(Msg::Cancel))
                .into()
        };
        let mut before =
            Ui::new(iced::widget::stack![inert_when(base(), false), Space::new()].into());
        before.tab();
        assert_eq!(
            before.focused_position(),
            Some(0),
            "the first base button has focus"
        );
        let mut covered = Ui::rebuild(modal(base(), dialog()), before.into_cache());
        covered.send_routed(&[press(Named::ArrowRight, false)]);
        let after = Ui::rebuild(
            iced::widget::stack![inert_when(base(), false), Space::new()].into(),
            covered.into_cache(),
        );
        let mut after = after;
        assert_eq!(
            after.focused_position(),
            Some(0),
            "the arrow did not move it"
        );
    }
}
