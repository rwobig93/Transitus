//! Test helper: builds a panel's real `view()` on a headless renderer, runs the widget
//! operations of a hook's [`Task`] against it (as the iced runtime would) and reports which
//! widget ended up with keyboard focus. Lets a test prove that `focus_changed(true)` really
//! lands on a control of the panel, not only that some task was returned.

use std::future::Future;
use std::task::{Context, Poll, Waker};

use iced::advanced::renderer::Headless;
use iced::advanced::widget::operation::{Outcome, focusable};
use iced::advanced::widget::{Id, Operation};
use iced::futures::StreamExt;
use iced::{Element, Font, Pixels, Rectangle, Size, Task, Theme};
use iced_runtime::Action;
use iced_runtime::task::into_stream;
use iced_runtime::user_interface::{Cache, UserInterface};

use super::{BlurCause, Message, PanelHost, Panels, Slot};

const WINDOW: Size = Size::new(900.0, 700.0);

/// A built panel view and the renderer it was built with.
pub struct Probe<'a, M> {
    ui: UserInterface<'a, M, Theme, iced::Renderer>,
    renderer: iced::Renderer,
}

#[derive(Default)]
struct Seen {
    seen: Vec<(Option<Id>, bool)>,
}

impl Operation for Seen {
    fn focusable(&mut self, id: Option<&Id>, _: Rectangle, state: &mut dyn focusable::Focusable) {
        self.seen.push((id.cloned(), state.is_focused()));
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

fn renderer() -> iced::Renderer {
    let creating = std::pin::pin!(<iced::Renderer as Headless>::new(
        Font::default(),
        Pixels(16.0),
        Some("tiny-skia"),
    ));
    let mut context = Context::from_waker(Waker::noop());
    match creating.poll(&mut context) {
        Poll::Ready(renderer) => renderer.expect("the software renderer"),
        Poll::Pending => panic!("the software renderer waited on something"),
    }
}

impl<'a, M: 'a> Probe<'a, M> {
    pub fn new(view: Element<'a, M, Theme, iced::Renderer>) -> Self {
        Self::sized(view, WINDOW)
    }

    /// A probe of `view` in a window of `size`, for layout in a small window.
    pub fn sized(view: Element<'a, M, Theme, iced::Renderer>, size: Size) -> Self {
        let mut renderer = renderer();
        let ui = UserInterface::build(view, size, Cache::default(), &mut renderer);
        Self { ui, renderer }
    }

    /// The same window drawing `view` next, with the widget state kept the way the iced
    /// runtime keeps it between two views.
    pub fn rebuilt(self, view: Element<'a, M, Theme, iced::Renderer>) -> Self {
        let Self { ui, mut renderer } = self;
        let ui = UserInterface::build(view, WINDOW, ui.into_cache(), &mut renderer);
        Self { ui, renderer }
    }

    /// The widget state to give [`Probe::with_cache`] after the model that built the view was
    /// updated, which a live `Probe` borrowing it would not allow.
    pub fn into_cache(self) -> Cache {
        self.ui.into_cache()
    }

    /// A probe of `view` that continues from the widget state of an earlier one.
    pub fn with_cache(view: Element<'a, M, Theme, iced::Renderer>, cache: Cache) -> Self {
        let mut renderer = renderer();
        let ui = UserInterface::build(view, WINDOW, cache, &mut renderer);
        Self { ui, renderer }
    }

    /// Runs every widget operation `task` starts that is ready at once; other effects are
    /// ignored. Returns how many operations ran.
    pub fn apply<T: Send + 'static>(&mut self, task: Task<T>) -> usize {
        let Some(mut stream) = into_stream(task) else {
            return 0;
        };
        let mut context = Context::from_waker(Waker::noop());
        let mut ran = 0;
        loop {
            let next = std::pin::pin!(stream.next());
            match next.poll(&mut context) {
                Poll::Ready(Some(Action::Widget(mut operation))) => {
                    loop {
                        self.ui.operate(&self.renderer, operation.as_mut());
                        match operation.finish() {
                            Outcome::Chain(next) => operation = next,
                            _ => break,
                        }
                    }
                    ran += 1;
                }
                Poll::Ready(Some(_)) => {}
                Poll::Ready(None) | Poll::Pending => return ran,
            }
        }
    }

    /// Draws the view in `theme` on the page color and returns its pixels as RGBA, row by row.
    pub fn pixels(&mut self, theme: &Theme) -> Vec<u8> {
        let style = iced::advanced::renderer::Style {
            text_color: theme.palette().text,
        };
        self.ui.draw(
            &mut self.renderer,
            theme,
            &style,
            iced::mouse::Cursor::Unavailable,
        );
        let size = Size::new(WINDOW.width as u32, WINDOW.height as u32);
        Headless::screenshot(&mut self.renderer, size, 1.0, theme.palette().background)
    }

    /// Runs `operation` over the built view, for tests that read what widgets report.
    pub fn operate(&mut self, operation: &mut dyn Operation) {
        self.ui.operate(&self.renderer, operation);
    }

    /// Every text the view shows, in tree order.
    pub fn texts(&mut self) -> Vec<String> {
        struct Texts(Vec<String>);

        impl Operation for Texts {
            fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
                self.0.push(text.to_owned());
            }

            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
        }

        let mut texts = Texts(Vec::new());
        self.ui.operate(&self.renderer, &mut texts);
        texts.0
    }

    /// The id (as [`named`] prints it) of the focused widget.
    pub fn focused(&mut self) -> Option<String> {
        let mut seen = Seen::default();
        self.ui.operate(&self.renderer, &mut seen);
        seen.seen
            .into_iter()
            .find(|(_, focused)| *focused)
            .and_then(|(id, _)| id)
            .map(|id| format!("{id:?}"))
    }
}

impl<'a, M: 'a> Probe<'a, M> {
    /// How many widgets take keyboard focus.
    pub fn focusable_count(&mut self) -> usize {
        let mut seen = Seen::default();
        self.ui.operate(&self.renderer, &mut seen);
        seen.seen.len()
    }

    /// The position, in focus order, of the focused widget.
    pub fn focused_position(&mut self) -> Option<usize> {
        let mut seen = Seen::default();
        self.ui.operate(&self.renderer, &mut seen);
        seen.seen.iter().position(|(_, focused)| *focused)
    }

    /// Feeds `events` to the view and returns the messages they produced.
    pub fn send(&mut self, events: &[iced::Event]) -> Vec<M> {
        let mut messages = Vec::new();
        self.ui.update(
            events,
            iced::mouse::Cursor::Unavailable,
            &mut self.renderer,
            &mut iced::advanced::clipboard::Null,
            &mut messages,
        );
        messages
    }

    /// Like [`send`](Self::send) with the pointer at `at`.
    pub fn send_at(&mut self, events: &[iced::Event], at: iced::Point) -> Vec<M> {
        let mut messages = Vec::new();
        self.ui.update(
            events,
            iced::mouse::Cursor::Available(at),
            &mut self.renderer,
            &mut iced::advanced::clipboard::Null,
            &mut messages,
        );
        messages
    }

    /// The pointer shape the view asks for with the pointer moved to `at`.
    pub fn interaction_at(&mut self, at: iced::Point) -> iced::mouse::Interaction {
        let (state, _) = self.ui.update(
            &[iced::Event::Mouse(iced::mouse::Event::CursorMoved {
                position: at,
            })],
            iced::mouse::Cursor::Available(at),
            &mut self.renderer,
            &mut iced::advanced::clipboard::Null,
            &mut Vec::new(),
        );
        match state {
            iced_runtime::user_interface::State::Updated {
                mouse_interaction, ..
            } => mouse_interaction,
            iced_runtime::user_interface::State::Outdated => {
                panic!("the view went out of date while the pointer moved")
            }
        }
    }

    /// Tabs to each focusable widget in turn (`focus_next`, as the Tab key does) and taps `key`
    /// on it (a press then a release); returns the messages each tap produced, in focus order.
    /// Panics when `focus_next` does not land on the next widget in order, so a control the
    /// keyboard cannot reach fails the test instead of being skipped.
    pub fn activate_each(&mut self, key: iced::keyboard::key::Named) -> Vec<Vec<M>> {
        let count = self.focusable_count();
        (0..count)
            .map(|index| {
                self.apply(iced::widget::operation::focus_next::<()>());
                assert_eq!(
                    self.focused_position(),
                    Some(index),
                    "focus_next reaches focusable {index} of {count}"
                );
                self.tap(key)
            })
            .collect()
    }

    /// Presses and releases `key` on the focused widget; the messages that produced.
    pub fn tap(&mut self, key: iced::keyboard::key::Named) -> Vec<M> {
        self.send(&[key_event(true, key), key_event(false, key)])
    }
}

fn key_event(pressed: bool, key: iced::keyboard::key::Named) -> iced::Event {
    use iced::keyboard;
    let key = keyboard::Key::Named(key);
    let physical_key =
        keyboard::key::Physical::Unidentified(keyboard::key::NativeCode::Unidentified);
    iced::Event::Keyboard(if pressed {
        keyboard::Event::KeyPressed {
            key: key.clone(),
            modified_key: key,
            physical_key,
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::empty(),
            text: None,
            repeat: false,
        }
    } else {
        keyboard::Event::KeyReleased {
            key: key.clone(),
            modified_key: key,
            physical_key,
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::empty(),
        }
    })
}

/// How an id prints, to compare with [`Probe::focused`].
pub fn named(id: impl Into<Id>) -> String {
    format!("{:?}", id.into())
}

/// Registers `panel` in `slot` (a bottom panel opened as the drawer), moves keyboard focus to it
/// (F6) and then back to the workspace, running the tasks the framework returns against the
/// panel's real view. Returns the widget that had focus after each step.
pub fn focus_round_trip<M, H>(panel: H, slot: Slot) -> (Option<String>, Option<String>)
where
    M: Send + 'static,
    H: PanelHost<M> + 'static,
{
    round_trip(panel, slot, Panels::focus_workspace)
}

/// Like [`focus_round_trip`], with the main window losing focus to another application
/// ([`Panels::blur`]) instead of focus moving to the workspace.
pub fn blur_round_trip<M, H>(panel: H, slot: Slot) -> (Option<String>, Option<String>)
where
    M: Send + 'static,
    H: PanelHost<M> + 'static,
{
    round_trip(panel, slot, |panels| {
        panels.blur(BlurCause::WindowUnfocus, None)
    })
}

fn round_trip<M, H>(
    panel: H,
    slot: Slot,
    leave: impl FnOnce(&mut Panels<M>) -> Task<M>,
) -> (Option<String>, Option<String>)
where
    M: Send + 'static,
    H: PanelHost<M> + 'static,
{
    let id = panel.id();
    let mut panels = Panels::<M>::default();
    panels.register(panel, slot).expect("register");
    let _ = panels.open_drawer(&id);
    let gained = panels.update(Message::FocusNext);
    let lost = leave(&mut panels);
    let mut probe = Probe::new(panels.host::<H>(&id).expect("the panel").view());
    probe.apply(gained);
    let held = probe.focused();
    probe.apply(lost);
    (held, probe.focused())
}
