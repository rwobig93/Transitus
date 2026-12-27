//! A real (headless, software) renderer under a dialog's own `view()`, so it can be built,
//! focused and sent key events.

use iced::advanced::clipboard;
use iced::advanced::widget::operation::{Outcome, focusable};
use iced::advanced::widget::{Id, Operation};
use iced::keyboard::{Location, Modifiers, key};
use iced::{Element, Event, Point, Rectangle, Size, Theme, keyboard, mouse};
use iced_runtime::user_interface::{Cache, UserInterface};
use std::slice;

use super::renderer;
use crate::dialogs::focus::{FocusKeys, FocusMove};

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
    fn focusable(&mut self, id: Option<&Id>, _: Rectangle, state: &mut dyn focusable::Focusable) {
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

    fn focusable(&mut self, id: Option<&Id>, bounds: Rectangle, _: &mut dyn focusable::Focusable) {
        if id == Some(&self.wanted) {
            self.found = Some(bounds);
        }
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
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
