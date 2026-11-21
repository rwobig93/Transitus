use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iced::advanced::clipboard;
use iced::{Event, Size, mouse, window};
use iced_runtime::user_interface::{Cache, State, UserInterface};
use transitus_term::security_gate::{EscapePolicy, SharedEscapePolicy};

use super::super::clipboard::PASTE_CHUNK_BYTES;
use super::super::{Kind, Message, Terminal, TerminalTheme};
use super::InputSink;
use super::modal_tests::renderer;

/// A session that takes one paste chunk per tick.
#[derive(Clone, Default)]
struct OneChunk(Arc<Mutex<Vec<u8>>>);

impl OneChunk {
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.0.lock().expect("lock"))
    }
}

impl InputSink for OneChunk {
    fn send(&mut self, bytes: &[u8]) {
        self.0.lock().expect("lock").extend_from_slice(bytes);
    }

    fn room(&self) -> usize {
        PASTE_CHUNK_BYTES
    }
}

/// One terminal in a window whose widget state persists across frames, as in the app.
struct Frames {
    terminal: Terminal,
    cache: Option<Cache>,
    renderer: iced::Renderer,
    clock: Instant,
}

/// A frame comes this long after the last; less than [`super::PASTE_TICK`] lands between
/// two paste ticks.
const FRAME: Duration = Duration::from_millis(16);
const EARLY: Duration = Duration::from_millis(2);

impl Frames {
    /// Draws a frame `after` the last one and hands the published messages to the
    /// terminal; returns how many were paste ticks and the next frame the window asked for.
    fn frame(&mut self, after: Duration) -> (usize, window::RedrawRequest) {
        self.clock += after;
        let mut ui = UserInterface::build(
            self.terminal.view(TerminalTheme::default()),
            Size::new(800.0, 600.0),
            self.cache.take().unwrap_or_default(),
            &mut self.renderer,
        );
        let mut messages: Vec<Message> = Vec::new();
        let (state, _) = ui.update(
            &[Event::Window(window::Event::RedrawRequested(self.clock))],
            mouse::Cursor::Unavailable,
            &mut self.renderer,
            &mut clipboard::Null,
            &mut messages,
        );
        self.cache = Some(ui.into_cache());
        let State::Updated { redraw_request, .. } = state else {
            panic!("the interface went out of date");
        };
        let ticks = messages
            .iter()
            .filter(|message| matches!(message.kind, Kind::PasteTick))
            .count();
        for message in messages {
            let _ = self.terminal.update(message);
        }
        (ticks, redraw_request)
    }
}

#[test]
fn a_paste_behind_a_modal_publishes_no_ticks_and_asks_for_no_frames() {
    let sink = OneChunk::default();
    let mut terminal = Terminal::interim(SharedEscapePolicy::new(EscapePolicy::default()));
    terminal.set_input_sink(Box::new(sink.clone()));
    let mut frames = Frames {
        terminal,
        cache: None,
        renderer: renderer(),
        clock: Instant::now(),
    };
    // The first frames probe the display scale, which a headless window never reports.
    let idle = (0..8).map(|_| frames.frame(FRAME).1).last();
    assert_eq!(
        idle,
        Some(window::RedrawRequest::Wait),
        "an idle terminal asks for nothing"
    );

    let text = "x".repeat(6 * PASTE_CHUNK_BYTES);
    let id = frames.terminal.id;
    let _ = frames.terminal.update(Message {
        id,
        kind: Kind::Paste(text.clone()),
    });
    let mut all = sink.take();
    assert_eq!(all.len(), PASTE_CHUNK_BYTES, "one chunk right away");
    assert_eq!(frames.frame(FRAME).0, 1, "a paste in flight ticks");
    let (ticks, redraw) = frames.frame(EARLY);
    assert_eq!(ticks, 0, "not before the tick is due");
    assert!(
        matches!(redraw, window::RedrawRequest::At(_)),
        "a frame for the next tick: {redraw:?}"
    );
    all.extend(sink.take());

    frames.terminal.set_modal(true);
    for after in [FRAME, EARLY, FRAME] {
        let (ticks, redraw) = frames.frame(after);
        assert_eq!(ticks, 0, "no tick behind the modal");
        assert_eq!(redraw, window::RedrawRequest::Wait, "no frame asked for");
    }
    assert!(sink.take().is_empty(), "nothing is typed behind the modal");

    frames.terminal.set_modal(false);
    all.extend(sink.take());
    for _ in 0..16 {
        if frames.terminal.paste_progress().is_none() {
            break;
        }
        assert_eq!(frames.frame(FRAME).0, 1, "ticking again after the modal");
        all.extend(sink.take());
    }
    assert_eq!(
        frames.terminal.paste_progress(),
        None,
        "the paste completed"
    );
    assert_eq!(all, text.as_bytes(), "every byte once, in order");
}
