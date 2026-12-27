use std::sync::{Arc, Mutex};

use iced::advanced::clipboard::{self, Clipboard};
use iced::keyboard::key::Named;
use iced::keyboard::{self, Modifiers};
use iced::{Event, Point, Size, mouse, window};
use iced_runtime::user_interface::{Cache, UserInterface};
use transitus_term::reply::NullReply;
use transitus_term::security_gate::EscapePolicy;

use super::super::{Kind, Message, Terminal, TerminalConfig, TerminalTheme};
use super::InputSink;
use super::modal_tests::renderer;
use crate::widgets::test_support::key_events::key_press;

#[derive(Clone, Default)]
struct Sent(Arc<Mutex<Vec<u8>>>);

impl Sent {
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.0.lock().expect("lock"))
    }
}

impl InputSink for Sent {
    fn send(&mut self, bytes: &[u8]) {
        self.0.lock().expect("lock").extend_from_slice(bytes);
    }
}

/// A clipboard holding text for every kind.
struct Holding(Option<String>);

impl Clipboard for Holding {
    fn read(&self, _: clipboard::Kind) -> Option<String> {
        self.0.clone()
    }

    fn write(&mut self, _: clipboard::Kind, _: String) {}
}

/// One terminal filling an 800 x 600 window, its widget state kept across passes.
struct Window {
    terminal: Terminal,
    sent: Sent,
    cache: Option<Cache>,
    renderer: iced::Renderer,
    clipboard: Holding,
}

impl Window {
    fn new() -> Self {
        let mut terminal = Terminal::new(
            TerminalConfig {
                rows: 6,
                cols: 20,
                ..TerminalConfig::default()
            },
            Box::new(EscapePolicy::default()),
            Box::new(NullReply),
        );
        let sent = Sent::default();
        terminal.set_input_sink(Box::new(sent.clone()));
        terminal.feed(b"hello world\r\n");
        terminal.set_focused(true);
        terminal.ensure_frame();
        Self {
            terminal,
            sent,
            cache: None,
            renderer: renderer(),
            clipboard: Holding(None),
        }
    }

    /// The middle of a cell.
    fn at(&self, row: usize, col: usize) -> Point {
        let geometry = self.terminal.geometry().expect("built");
        geometry.cell_rect(row, col, 1).center()
    }

    /// Runs `events` with the pointer at `at` like one iced update and feeds what the
    /// widgets published to the terminal. Returns the published kinds (grid resizes
    /// excepted, the window is not the grid's size).
    fn pass(&mut self, events: &[Event], at: Point) -> Vec<String> {
        let view = self.terminal.view(TerminalTheme::default());
        let mut ui = UserInterface::build(
            view,
            Size::new(800.0, 600.0),
            self.cache.take().unwrap_or_default(),
            &mut self.renderer,
        );
        let mut messages = Vec::new();
        ui.update(
            events,
            mouse::Cursor::Available(at),
            &mut self.renderer,
            &mut self.clipboard,
            &mut messages,
        );
        self.cache = Some(ui.into_cache());
        let mut published = Vec::new();
        for message in messages {
            if matches!(message.kind, Kind::Sync(_)) {
                continue;
            }
            published.push(format!("{:?}", message.kind));
            let _ = self.terminal.update(message);
        }
        published
    }

    fn close_menu(&mut self) {
        let id = self.terminal.id;
        let _ = self.terminal.update(Message {
            id,
            kind: Kind::MenuClose,
        });
    }
}

fn right_press() -> Event {
    Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right))
}

fn modifiers(modifiers: Modifiers) -> Event {
    Event::Keyboard(keyboard::Event::ModifiersChanged(modifiers))
}

fn key(named: Named, modifiers: Modifiers) -> Event {
    key_press(keyboard::Key::Named(named), modifiers, None)
}

#[test]
fn a_right_press_opens_the_menu_and_the_host_hears_nothing() {
    let mut window = Window::new();
    let at = window.at(1, 3);

    let published = window.pass(&[right_press()], at);

    assert!(window.terminal.menu.is_open());
    assert!(
        published.iter().any(|kind| kind.starts_with("MenuOpen")),
        "{published:?}"
    );
    assert!(
        !published.iter().any(|kind| kind.starts_with("Pointer")),
        "the press is not a pointer event for the host: {published:?}"
    );
    assert!(window.sent.take().is_empty());
}

#[test]
fn with_mouse_tracking_the_host_gets_the_right_press_and_shift_opens_the_menu() {
    let mut window = Window::new();
    window.terminal.feed(b"\x1b[?1000h\x1b[?1006h");
    let at = window.at(1, 3);

    let published = window.pass(&[right_press()], at);

    assert!(!window.terminal.menu.is_open());
    assert!(
        !published.iter().any(|kind| kind.starts_with("MenuOpen")),
        "{published:?}"
    );
    assert_eq!(
        window.sent.take(),
        b"\x1b[<2;4;2M",
        "the host gets the press"
    );

    let published = window.pass(&[modifiers(Modifiers::SHIFT), right_press()], at);

    assert!(window.terminal.menu.is_open(), "{published:?}");
    assert!(window.sent.take().is_empty(), "Shift keeps the press local");
}

#[test]
fn the_menu_key_opens_the_menu_and_shift_f10_stays_the_hosts() {
    let mut window = Window::new();
    let at = window.at(1, 3);

    let published = window.pass(&[key(Named::ContextMenu, Modifiers::empty())], at);
    assert_eq!(published, ["MenuOpenAtCursor"]);
    assert!(window.terminal.menu.is_open());
    assert!(window.sent.take().is_empty());
    window.close_menu();

    let published = window.pass(&[key(Named::F10, Modifiers::SHIFT)], at);
    assert!(!window.terminal.menu.is_open(), "{published:?}");
    assert_eq!(window.sent.take(), b"\x1b[21;2~", "sent to the host as F10");
}

#[test]
fn paste_in_the_menu_reads_the_clipboard_and_holds_a_multi_line_paste_for_review() {
    let mut window = Window::new();
    let at = window.at(1, 3);
    window.pass(&[right_press()], at);

    // Copy has nothing to copy, so Down lands on Paste.
    let chosen = window.pass(
        &[
            key(Named::ArrowDown, Modifiers::empty()),
            key(Named::Enter, Modifiers::empty()),
        ],
        at,
    );
    assert_eq!(chosen, ["MenuPaste", "MenuClose"]);
    assert!(!window.terminal.menu.is_open());
    assert!(
        window.sent.take().is_empty(),
        "the menu's keys never reach the host"
    );

    window.clipboard = Holding(Some("one\ntwo".to_owned()));
    let redraw = Event::Window(window::Event::RedrawRequested(std::time::Instant::now()));
    let published = window.pass(&[redraw], at);

    assert!(
        published.iter().any(|kind| kind.starts_with("Paste(")),
        "{published:?}"
    );
    assert!(
        window.terminal.pending_paste().is_some(),
        "a multi-line paste is reviewed first"
    );
    assert!(
        window.sent.take().is_empty(),
        "nothing is sent before the answer"
    );
}
