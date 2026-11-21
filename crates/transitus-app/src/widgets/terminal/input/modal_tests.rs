use std::time::Instant;

use iced::advanced::clipboard;
use iced::advanced::input_method::{InputMethod, Purpose};
use iced::advanced::renderer::Headless;
use iced::keyboard::Modifiers;
use iced::keyboard::key::Named;
use iced::widget::text;
use iced::{Element, Event, Font, Pixels, Size, event, mouse, window};
use iced_runtime::user_interface::{Cache, State, UserInterface};
use transitus_term::security_gate::{EscapePolicy, SharedEscapePolicy};

use super::super::ime::ImeEvent;
use super::super::{Kind, Message, Terminal, TerminalTheme};
use crate::dialogs;
use crate::workspace::test_support::{enter, ime_commit, key_press, typed_x};

/// What one batch of events did to the window.
struct Outcome {
    typed: usize,
    statuses: Vec<event::Status>,
    ime: InputMethod,
}

pub(in crate::widgets::terminal) fn renderer() -> iced::Renderer {
    // The software backend is ready at once, so one poll is enough.
    let creating = std::pin::pin!(<iced::Renderer as Headless>::new(
        Font::default(),
        Pixels(16.0),
        Some("tiny-skia"),
    ));
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match std::future::Future::poll(creating, &mut context) {
        std::task::Poll::Ready(renderer) => renderer.expect("the software renderer"),
        std::task::Poll::Pending => panic!("the software renderer waited on something"),
    }
}

/// Builds `terminal`'s view (under a dialog with no focused field when `modal`), sends
/// `events` and reports the typed-input messages, the event statuses and the IME request.
fn run(terminal: &Terminal, modal: bool, events: &[Event]) -> Outcome {
    let view = terminal.view(TerminalTheme::default());
    let view: Element<'_, Message> = if modal {
        dialogs::modal(view, text("Trust this host key?").into())
    } else {
        view
    };
    let mut renderer = renderer();
    let mut ui = UserInterface::build(
        view,
        Size::new(800.0, 600.0),
        Cache::default(),
        &mut renderer,
    );
    let mut messages = Vec::new();
    let (state, statuses) = ui.update(
        events,
        mouse::Cursor::Unavailable,
        &mut renderer,
        &mut clipboard::Null,
        &mut messages,
    );
    let ime = match state {
        State::Updated { input_method, .. } => input_method,
        State::Outdated => panic!("the interface went out of date"),
    };
    Outcome {
        typed: messages.iter().filter(|m| m.carries_user_input()).count(),
        statuses,
        ime,
    }
}

fn tab() -> Event {
    key_press(
        iced::keyboard::Key::Named(Named::Tab),
        Modifiers::empty(),
        None,
    )
}

fn redraw() -> Event {
    Event::Window(window::Event::RedrawRequested(Instant::now()))
}

fn terminal(focused: bool) -> Terminal {
    let mut terminal = Terminal::interim(SharedEscapePolicy::new(EscapePolicy::default()));
    terminal.set_focused(focused);
    terminal
}

fn asks_for_terminal_ime(ime: &InputMethod) -> bool {
    matches!(
        ime,
        InputMethod::Enabled {
            purpose: Purpose::Terminal,
            ..
        }
    )
}

#[test]
fn a_focused_terminal_types_takes_tab_and_asks_for_the_ime() {
    let terminal = terminal(true);
    let outcome = run(
        &terminal,
        false,
        &[typed_x(), enter(), ime_commit("x"), tab(), redraw()],
    );
    assert_eq!(
        outcome.typed, 4,
        "x, Enter, the commit and Tab go to the host"
    );
    assert_eq!(outcome.statuses[3], event::Status::Captured, "Tab");
    assert!(asks_for_terminal_ime(&outcome.ime));
}

#[test]
fn a_modal_withholds_keys_from_a_focused_terminal_but_not_its_ime_request() {
    // Why the host still unfocuses terminals: a modal keeps typed keys, Tab and IME text
    // away from a terminal that kept its focus, but that terminal still asks for the IME.
    let terminal = terminal(true);
    let outcome = run(
        &terminal,
        true,
        &[typed_x(), ime_commit("x"), tab(), redraw()],
    );
    assert_eq!(outcome.typed, 0);
    assert_eq!(outcome.statuses[2], event::Status::Ignored);
    assert!(asks_for_terminal_ime(&outcome.ime));
}

#[test]
fn an_unfocused_terminal_under_a_modal_takes_no_keys_ime_or_tab() {
    let terminal = terminal(false);
    let outcome = run(
        &terminal,
        true,
        &[typed_x(), enter(), ime_commit("x"), tab(), redraw()],
    );
    assert_eq!(outcome.typed, 0);
    assert_eq!(
        outcome.statuses[3],
        event::Status::Ignored,
        "Tab is left for focus traversal in the dialog"
    );
    assert_eq!(outcome.ime, InputMethod::Disabled, "no IME request");
}

#[test]
fn without_the_ime_trace_its_dump_key_goes_to_the_host() {
    if super::super::ime::ImeTrace::global().is_some() {
        // TRANSITUS_DEBUG_IME=1 in this test environment: the key dumps instead.
        return;
    }
    let terminal = terminal(true);
    let dump_key = key_press(
        iced::keyboard::Key::Named(Named::F12),
        Modifiers::CTRL | Modifiers::SHIFT,
        None,
    );
    let outcome = run(&terminal, false, &[dump_key]);
    assert_eq!(outcome.typed, 1, "Ctrl+Shift+F12 is sent to the session");
}

#[test]
fn typed_input_is_keys_ime_and_paste_only() {
    let terminal = terminal(true);
    let message = |kind| Message {
        id: terminal.id,
        kind,
    };
    for kind in [
        Kind::Input(b"x".to_vec()),
        Kind::Ime(ImeEvent::Commit("x".to_owned())),
        Kind::Ime(ImeEvent::Preedit("x".to_owned(), None)),
        Kind::Paste("x".to_owned()),
    ] {
        assert!(message(kind).carries_user_input());
    }
    for kind in [
        Kind::Focus(true),
        Kind::PasteTick,
        Kind::CancelPaste,
        Kind::Copy,
        Kind::ScrollPage(1),
    ] {
        assert!(!message(kind).carries_user_input());
    }
}
