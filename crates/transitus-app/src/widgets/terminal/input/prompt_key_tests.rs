use std::time::{Duration, Instant};

use iced::advanced::clipboard;
use iced::keyboard::Modifiers;
use iced::keyboard::key::Named;
use iced::{Event, Size, mouse, window};
use iced_runtime::user_interface::{Cache, UserInterface};
use transitus_core::settings::Osc52Policy;
use transitus_term::security_gate::{EscapePolicy, SharedEscapePolicy};

use super::super::clipboard::{PROMPT_ARM_DELAY, Prompt};
use super::super::ime::ImeEvent;
use super::super::{Kind, Message, Terminal, TerminalTheme};
use super::modal_tests::renderer;
use crate::widgets::key_button::test_support::key_event_with;
use crate::widgets::test_support::key_events::{enter, ime_commit, typed_x};

/// One focused terminal whose widget state persists across passes, as in the app.
struct Window {
    terminal: Terminal,
    cache: Option<Cache>,
    renderer: iced::Renderer,
}

impl Window {
    /// A focused terminal that asks before OSC 52 writes, with one write waiting.
    fn with_clipboard_prompt() -> Self {
        let mut terminal = Terminal::interim(SharedEscapePolicy::new(EscapePolicy::new(
            Osc52Policy::Prompt,
        )));
        terminal.set_focused(true);
        let mut window = Self {
            terminal,
            cache: None,
            renderer: renderer(),
        };
        window.remote_write();
        window
    }

    /// The host asks to write "hello" to the clipboard.
    fn remote_write(&mut self) {
        self.terminal.feed(b"\x1b]52;c;aGVsbG8=\x07");
        assert!(self.terminal.prompt().is_some());
    }

    /// Runs `events` like one iced update, applies the messages and returns the prompt
    /// answers among them.
    fn pass(&mut self, events: &[Event]) -> Vec<bool> {
        let Self {
            terminal,
            cache,
            renderer,
        } = self;
        let mut ui = UserInterface::build(
            terminal.view(TerminalTheme::default()),
            Size::new(800.0, 600.0),
            cache.take().unwrap_or_default(),
            renderer,
        );
        let mut messages = Vec::new();
        let _ = ui.update(
            events,
            mouse::Cursor::Unavailable,
            renderer,
            &mut clipboard::Null,
            &mut messages,
        );
        *cache = Some(ui.into_cache());
        let mut answers = Vec::new();
        for message in messages {
            if let Kind::Prompt(accept) = message.kind {
                answers.push(accept);
            }
            let _ = terminal.update(message);
        }
        answers
    }

    /// Draws the prompt in a frame stamped `ago` before now.
    fn shown(&mut self, ago: Duration) {
        let stamp = Instant::now()
            .checked_sub(ago)
            .expect("the clock is past the delay");
        let answers = self.pass(&[Event::Window(window::Event::RedrawRequested(stamp))]);
        assert!(answers.is_empty());
    }

    fn clipboard_written(&self) -> bool {
        !self.terminal.take_clipboard_writes().is_empty()
    }
}

fn chord() -> Modifiers {
    Modifiers::CTRL | Modifiers::SHIFT
}

fn press(modifiers: Modifiers, repeat: bool) -> Event {
    key_event_with(true, Named::Enter, repeat, modifiers)
}

fn release(modifiers: Modifiers) -> Event {
    key_event_with(false, Named::Enter, false, modifiers)
}

fn escape() -> Event {
    key_event_with(true, Named::Escape, false, Modifiers::empty())
}

/// Long enough ago that the delay is over.
fn long_ago() -> Duration {
    PROMPT_ARM_DELAY * 3
}

#[test]
fn a_fresh_chord_after_the_delay_accepts_on_release() {
    let mut window = Window::with_clipboard_prompt();
    window.shown(long_ago());
    assert!(window.pass(&[press(chord(), false)]).is_empty(), "armed");
    assert_eq!(window.pass(&[release(chord())]), [true]);
    assert!(window.terminal.prompt().is_none());
    assert!(window.clipboard_written(), "the write went through");
}

#[test]
fn a_second_prompt_is_accepted_by_the_chord_only() {
    let mut window = Window::with_clipboard_prompt();
    window.shown(long_ago());
    assert_eq!(
        window.pass(&[escape()]),
        [false],
        "the first OSC 52 write is declined"
    );
    window.remote_write();
    window.shown(long_ago());
    for modifiers in [
        Modifiers::empty(),
        Modifiers::SHIFT,
        Modifiers::CTRL,
        Modifiers::CTRL | Modifiers::ALT | Modifiers::SHIFT,
    ] {
        assert!(
            window
                .pass(&[press(modifiers, false), release(modifiers)])
                .is_empty(),
            "{modifiers:?}+Enter does nothing"
        );
    }
    assert!(window.pass(&[enter()]).is_empty());
    window.pass(&[release(Modifiers::empty())]);
    window.pass(&[press(chord(), false)]);
    assert_eq!(window.pass(&[release(chord())]), [true]);
    assert!(window.terminal.prompt().is_none());
}

#[test]
fn keys_within_the_delay_held_keys_and_repeats_never_accept() {
    let mut window = Window::with_clipboard_prompt();
    // A key held from before the prompt: only repeats and its release arrive.
    window.shown(long_ago());
    let repeats = vec![press(chord(), true); 20];
    assert!(window.pass(&repeats).is_empty());
    assert!(window.pass(&[release(chord())]).is_empty());
    // Typed before the first frame, then during the delay.
    let mut window = Window::with_clipboard_prompt();
    assert!(window.pass(&[press(chord(), false)]).is_empty());
    window.shown(Duration::ZERO);
    assert!(
        window
            .pass(&[release(chord()), press(chord(), false), release(chord())])
            .is_empty()
    );
    assert!(window.terminal.prompt().is_some() && !window.clipboard_written());
}

#[test]
fn one_chord_answers_one_prompt_and_the_next_needs_its_own_delay() {
    let mut window = Window::with_clipboard_prompt();
    window.remote_write();
    window.shown(long_ago());
    // Two accepts in one batch: the second must not reach the prompt behind the first.
    let twice = [
        press(chord(), false),
        release(chord()),
        press(chord(), false),
        release(chord()),
    ];
    assert_eq!(window.pass(&twice), [true]);
    assert!(window.terminal.prompt().is_some(), "the second write waits");
    // Its first frame starts a new delay.
    window.shown(Duration::ZERO);
    assert!(
        window
            .pass(&[press(chord(), false), release(chord())])
            .is_empty()
    );
}

#[test]
fn losing_window_focus_restarts_the_delay() {
    let mut window = Window::with_clipboard_prompt();
    window.shown(long_ago());
    window.pass(&[press(chord(), false)]);
    window.pass(&[Event::Window(window::Event::Unfocused)]);
    window.pass(&[Event::Window(window::Event::Focused)]);
    assert!(window.pass(&[release(chord())]).is_empty(), "disarmed");
    window.shown(Duration::ZERO);
    assert!(
        window
            .pass(&[press(chord(), false), release(chord())])
            .is_empty(),
        "a new delay"
    );
    assert!(window.terminal.prompt().is_some());
}

#[test]
fn host_output_and_local_senders_cannot_answer_a_prompt() {
    let mut window = Window::with_clipboard_prompt();
    window.shown(long_ago());
    // Whatever the host writes is parsed, never turned into a key event: CR, Enter
    // encoded with Ctrl+Shift by CSI u and by modifyOtherKeys, and bracketed paste.
    window
        .terminal
        .feed(b"\r\n\x1b[13;6u\x1b[27;6;13~\x1b[200~\r\x1b[201~");
    // Local senders (broadcast, automation, the local API) only send bytes to the host.
    window.terminal.send_input(b"\r\x1b[13;6u");
    window.terminal.paste("\r");
    // Typed text, Enter and an IME commit while the prompt is open.
    assert!(
        window
            .pass(&[typed_x(), enter(), ime_commit("\n")])
            .is_empty()
    );
    let frame = Event::Window(window::Event::RedrawRequested(Instant::now()));
    assert!(window.pass(&[frame]).is_empty());
    let ime = Message {
        id: window.terminal.id,
        kind: Kind::Ime(ImeEvent::Commit("\r".to_owned())),
    };
    let _ = window.terminal.update(ime);
    assert_eq!(
        window.terminal.prompt().map(Prompt::is_question),
        Some(true),
        "the OSC 52 prompt still waits"
    );
    assert!(!window.clipboard_written());
}
