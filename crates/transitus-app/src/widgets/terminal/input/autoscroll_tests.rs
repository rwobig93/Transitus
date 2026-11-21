use std::time::{Duration, Instant};

use iced::advanced::clipboard;
use iced::{Event, Point, Size, mouse, window};
use iced_runtime::user_interface::{Cache, State, UserInterface};
use transitus_term::reply::NullReply;
use transitus_term::security_gate::EscapePolicy;

use super::super::{Kind, Terminal, TerminalConfig, TerminalTheme};
use super::modal_tests::renderer;
use super::{AUTOSCROLL_TICK, autoscroll_rows};

/// One terminal filling an 800 x 600 window, its widget state kept across passes.
struct Window {
    terminal: Terminal,
    cache: Option<Cache>,
    renderer: iced::Renderer,
    clock: Instant,
}

/// What one pass published and when the window wants its next redraw.
struct Pass {
    published: Vec<String>,
    redraw: window::RedrawRequest,
}

impl Window {
    /// A 6 x 20 grid with 40 numbered lines of history, scrolled 10 rows back.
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
        for line in 0..40 {
            terminal.feed(format!("line {line}\r\n").as_bytes());
        }
        terminal.set_focused(true);
        terminal.scroll_display(-10);
        terminal.ensure_frame();
        Self {
            terminal,
            cache: None,
            renderer: renderer(),
            clock: Instant::now(),
        }
    }

    /// Runs `events` with the pointer at `at` like one iced update and feeds what the
    /// widgets published to the terminal (grid resizes excepted, the window is not the
    /// grid's size).
    fn pass(&mut self, events: &[Event], at: Point) -> Pass {
        let view = self.terminal.view(TerminalTheme::default());
        let mut ui = UserInterface::build(
            view,
            Size::new(800.0, 600.0),
            self.cache.take().unwrap_or_default(),
            &mut self.renderer,
        );
        let mut messages = Vec::new();
        let (state, _) = ui.update(
            events,
            mouse::Cursor::Available(at),
            &mut self.renderer,
            &mut clipboard::Null,
            &mut messages,
        );
        self.cache = Some(ui.into_cache());
        let State::Updated { redraw_request, .. } = state else {
            panic!("the interface went out of date");
        };
        let mut published = Vec::new();
        for message in messages {
            if matches!(message.kind, Kind::Sync(_)) {
                continue;
            }
            published.push(format!("{:?}", message.kind));
            let _ = self.terminal.update(message);
        }
        Pass {
            published,
            redraw: redraw_request,
        }
    }

    /// A redraw `after` the previous one.
    fn redraw(&mut self, after: Duration) -> Event {
        self.clock += after;
        Event::Window(window::Event::RedrawRequested(self.clock))
    }

    fn cell_height(&self) -> f32 {
        let geometry = self.terminal.geometry().expect("built");
        geometry.cell_height / geometry.scale
    }

    fn top(&self) -> u64 {
        self.terminal.top_abs()
    }

    /// Presses in the second row and drags to `to`.
    fn start_drag(&mut self, to: Point) {
        let press = Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
        self.pass(&[press], Point::new(30.0, 30.0));
        let moved = Event::Mouse(mouse::Event::CursorMoved { position: to });
        self.pass(&[moved], to);
    }
}

fn ticks(pass: &Pass) -> usize {
    pass.published
        .iter()
        .filter(|kind| kind.starts_with("Autoscroll"))
        .count()
}

#[test]
fn dragging_below_the_widget_scrolls_toward_newer_lines() {
    let mut window = Window::new();
    let below = Point::new(30.0, 650.0);
    window.start_drag(below);
    let before = window.top();

    let redraw = window.redraw(Duration::from_millis(16));
    let pass = window.pass(&[redraw], below);
    let rows = autoscroll_rows(50.0, window.cell_height());
    assert!(rows > 1, "50 px past the edge is more than one row");
    assert_eq!(ticks(&pass), 1);
    assert_eq!(window.top(), before + rows as u64, "newer lines");
    assert_eq!(
        pass.redraw,
        window::RedrawRequest::At(window.clock + AUTOSCROLL_TICK),
        "the next tick is scheduled without a subscription"
    );
    // The selection follows the pointer to the newly visible bottom edge.
    let text = window.terminal.selection_text().expect("a selection");
    assert!(
        text.contains(&format!("line {}", window.top() + 4)),
        "{text}"
    );
}

#[test]
fn dragging_above_the_widget_scrolls_toward_older_lines() {
    let mut window = Window::new();
    let above = Point::new(30.0, -50.0);
    window.start_drag(above);
    let before = window.top();

    let redraw = window.redraw(Duration::from_millis(16));
    let pass = window.pass(&[redraw], above);
    let rows = autoscroll_rows(-50.0, window.cell_height());
    assert!(rows < -1);
    assert_eq!(ticks(&pass), 1);
    assert_eq!(
        window.top(),
        before - u64::from(rows.unsigned_abs()),
        "older lines"
    );
    let text = window.terminal.selection_text().expect("a selection");
    assert!(
        text.contains(&format!("line {}", window.top() + 1)),
        "{text}"
    );
}

#[test]
fn autoscroll_ticks_every_interval_and_stops_inside_or_on_release() {
    let mut window = Window::new();
    let below = Point::new(30.0, 650.0);
    window.start_drag(below);

    let first = window.redraw(Duration::from_millis(16));
    assert_eq!(ticks(&window.pass(&[first], below)), 1);
    let early = window.redraw(Duration::from_millis(10));
    let pass = window.pass(&[early], below);
    assert_eq!(ticks(&pass), 0, "not due yet");
    assert_eq!(
        pass.redraw,
        window::RedrawRequest::At(window.clock + Duration::from_millis(40)),
        "asks for the due time"
    );
    let due = window.redraw(Duration::from_millis(40));
    assert_eq!(ticks(&window.pass(&[due], below)), 1, "due");

    // Back inside the widget: no more scrolling.
    let inside = Point::new(30.0, 300.0);
    let top = window.top();
    let moved = Event::Mouse(mouse::Event::CursorMoved { position: inside });
    window.pass(&[moved], inside);
    let redraw = window.redraw(AUTOSCROLL_TICK * 2);
    assert_eq!(ticks(&window.pass(&[redraw], inside)), 0);
    assert_eq!(window.top(), top);

    // Out again, then released: no more scrolling.
    let moved = Event::Mouse(mouse::Event::CursorMoved { position: below });
    window.pass(&[moved], below);
    let release = Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left));
    window.pass(&[release], below);
    let redraw = window.redraw(AUTOSCROLL_TICK * 2);
    assert_eq!(ticks(&window.pass(&[redraw], below)), 0);
    assert_eq!(window.top(), top);
}

#[test]
fn no_autoscroll_without_a_selection_drag() {
    let mut window = Window::new();
    let below = Point::new(30.0, 650.0);
    let moved = Event::Mouse(mouse::Event::CursorMoved { position: below });
    window.pass(&[moved], below);
    let redraw = window.redraw(AUTOSCROLL_TICK * 2);
    let pass = window.pass(&[redraw], below);
    assert_eq!(ticks(&pass), 0);
}

#[test]
fn a_horizontal_wheel_delta_is_published_with_its_direction() {
    let mut window = Window::new();
    let inside = Point::new(30.0, 30.0);
    let wheel = |x, y| {
        Event::Mouse(mouse::Event::WheelScrolled {
            delta: mouse::ScrollDelta::Lines { x, y },
        })
    };
    let pass = window.pass(&[wheel(1.0, 0.0)], inside);
    assert_eq!(pass.published, ["SideWheel { columns: 3 }"], "left");
    let pass = window.pass(&[wheel(-1.0, 0.0)], inside);
    assert_eq!(pass.published, ["SideWheel { columns: -3 }"], "right");
    let pass = window.pass(&[wheel(0.0, 1.0)], inside);
    assert_eq!(pass.published, ["Wheel { rows: 3 }"], "vertical only");
}
