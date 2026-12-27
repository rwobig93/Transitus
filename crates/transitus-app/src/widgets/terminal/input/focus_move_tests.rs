use std::time::{Duration, Instant};

use iced::advanced::clipboard;
use iced::advanced::input_method::{self as input_method, InputMethod};
use iced::widget::Row;
use iced::{Event, Size, mouse, window};
use iced_runtime::user_interface::{Cache, State, UserInterface};
use transitus_term::security_gate::{EscapePolicy, SharedEscapePolicy};

use super::super::{Terminal, TerminalTheme};
use super::modal_tests::renderer;
use crate::widgets::test_support::key_events::{ime_commit, typed_x};

/// What one update pass did to the window.
struct Pass {
    ime: InputMethod,
    redraw: window::RedrawRequest,
    typed: usize,
}

/// Terminal A (left half) and B (right half) of one window whose widget state persists
/// across passes, as in the app.
struct Window {
    a: Terminal,
    b: Terminal,
    cache: Option<Cache>,
    renderer: iced::Renderer,
    clock: Instant,
}

impl Window {
    fn new() -> Self {
        let terminal = || Terminal::interim(SharedEscapePolicy::new(EscapePolicy::default()));
        let mut window = Self {
            a: terminal(),
            b: terminal(),
            cache: None,
            renderer: renderer(),
            clock: Instant::now(),
        };
        window.focus_a(true);
        window
    }

    /// Runs `events` like one iced update; the published messages go to their terminals.
    fn pass(&mut self, events: &[Event]) -> Pass {
        let Self {
            a,
            b,
            cache,
            renderer,
            ..
        } = self;
        let theme = TerminalTheme::default();
        let view = Row::with_children([a.view(theme), b.view(theme)]);
        let mut ui = UserInterface::build(
            view,
            Size::new(800.0, 600.0),
            cache.take().unwrap_or_default(),
            renderer,
        );
        let mut messages = Vec::new();
        let (state, _) = ui.update(
            events,
            mouse::Cursor::Unavailable,
            renderer,
            &mut clipboard::Null,
            &mut messages,
        );
        *cache = Some(ui.into_cache());
        let State::Updated {
            input_method,
            redraw_request,
            ..
        } = state
        else {
            panic!("the interface went out of date");
        };
        let typed = messages.iter().filter(|m| m.carries_user_input()).count();
        for message in messages {
            let terminal = if message.id() == a.id() {
                &mut *a
            } else {
                &mut *b
            };
            let _ = terminal.update(message);
        }
        Pass {
            ime: input_method,
            redraw: redraw_request,
            typed,
        }
    }

    /// A redraw stamped with the next frame's instant.
    fn redraw(&mut self) -> Event {
        self.clock += Duration::from_millis(16);
        Event::Window(window::Event::RedrawRequested(self.clock))
    }

    /// What the workspace does when the user moves focus between the panes (`settle`).
    fn focus_a(&mut self, a: bool) {
        self.a.set_focused(a);
        self.b.set_focused(!a);
        Terminal::hand_over_ime([&mut self.a, &mut self.b]);
    }
}

fn preedit(text: &str) -> Event {
    Event::InputMethod(input_method::Event::Preedit(text.to_owned(), None))
}

fn closed() -> Event {
    Event::InputMethod(input_method::Event::Closed)
}

/// Left edge of the requested IME area, in window coordinates (B starts at x = 400).
fn area_x(ime: &InputMethod) -> f32 {
    match ime {
        InputMethod::Enabled { cursor, .. } => cursor.x,
        InputMethod::Disabled => panic!("no IME request"),
    }
}

#[test]
fn a_composition_never_follows_the_focus_into_another_pane() {
    let mut window = Window::new();
    let redraw = window.redraw();
    let pass = window.pass(&[preedit("\u{65e5}\u{672c}"), redraw]);
    assert!(area_x(&pass.ime) < 400.0, "A has the IME");
    assert!(window.a.ime.is_composing());

    window.focus_a(false);
    // The first redraw after the move asks for nothing, so iced turns the platform IME off
    // (`set_ime_allowed(false)`). iced runs a redraw again, with the same instant, when it
    // published messages, and only the last run counts: every run must skip.
    let redraw = window.redraw();
    for _ in 0..2 {
        let pass = window.pass(std::slice::from_ref(&redraw));
        assert_eq!(pass.ime, InputMethod::Disabled, "the IME is reset");
        assert_eq!(
            pass.redraw,
            window::RedrawRequest::NextFrame,
            "another redraw finishes the reset"
        );
    }
    // Turning the IME off ends the composition; Windows may report its text as a commit
    // (winit, WM_IME_ENDCOMPOSITION). It is dropped, not typed into B's session.
    let pass = window.pass(&[preedit(""), ime_commit("\u{65e5}\u{672c}"), closed()]);
    assert_eq!(pass.typed, 0, "nothing reaches B");
    assert!(!window.a.ime.is_composing() && !window.b.ime.is_composing());

    // The next redraw turns the IME back on, for B, and B composes normally.
    let redraw = window.redraw();
    let pass = window.pass(&[redraw]);
    assert!(area_x(&pass.ime) >= 400.0, "B has the IME");
    let pass = window.pass(&[preedit("\u{3042}"), ime_commit("\u{3042}")]);
    assert_eq!(pass.typed, 2, "B's own composition is B's");

    // Back in A, keys are not swallowed by the composition A abandoned.
    window.focus_a(true);
    let pass = window.pass(&[typed_x()]);
    assert_eq!(pass.typed, 1);
}

#[test]
fn a_window_focus_out_and_in_keeps_the_ime_without_a_reset() {
    let mut window = Window::new();
    let redraw = window.redraw();
    window.pass(&[preedit("\u{65e5}"), redraw]);
    window.pass(&[Event::Window(window::Event::Unfocused)]);
    assert!(!window.a.ime.is_composing());
    let redraw = window.redraw();
    let pass = window.pass(&[redraw]);
    assert_eq!(
        pass.ime,
        InputMethod::Disabled,
        "an unfocused window asks for nothing"
    );

    window.pass(&[Event::Window(window::Event::Focused)]);
    let redraw = window.redraw();
    let pass = window.pass(&[redraw]);
    assert!(area_x(&pass.ime) < 400.0, "A asks again at once");
    let pass = window.pass(&[typed_x()]);
    assert_eq!(pass.typed, 1, "and types");
}
