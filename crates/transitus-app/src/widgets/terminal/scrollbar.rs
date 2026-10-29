//! The terminal's scrollbar: a thumb in the right gutter ([`SCROLLBAR_GUTTER`]) that shows where
//! the viewport sits in the history. Drag the thumb to scroll, press the track to jump the
//! thumb's centre to the pointer.
//!
//! [`Scrollbar`] is the topmost layer under the prompts (see `Terminal::view`). It captures only
//! the left press that starts a gesture, the moves of that gesture and its release; the wheel,
//! other buttons, plain moves and releases that are not its own go on to the layers below, so
//! selection, the context menu and mouse reports are unaffected. Without history (or on the
//! alternate screen) it draws and captures nothing.

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::widget::{Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell};
use iced::{Background, Border, Color, Element, Length, Point, Rectangle, Size, mouse};
use transitus_term::osc::Rgb;

use super::{Kind, Message, SCROLLBAR_GUTTER, ScrollMetrics, TerminalId, TerminalTheme};

/// Width of the drawn thumb in logical pixels, centred in the gutter.
const THUMB_WIDTH: f32 = 6.0;
/// Shortest thumb, so a long history keeps something to grab.
const MIN_THUMB: f32 = 24.0;
/// Share of the foreground over the background for the idle thumb, the hovered or dragged
/// thumb and the track behind it.
const IDLE_ALPHA: f32 = 0.55;
const ACTIVE_ALPHA: f32 = 0.85;
const TRACK_ALPHA: f32 = 0.08;

/// What a point in the gutter is over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Hit {
    Thumb,
    /// The track above or below the thumb.
    Track,
}

/// The gutter of one frame and the thumb inside it: the geometry and the row arithmetic,
/// apart from any event.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Track {
    gutter: Rectangle,
    metrics: ScrollMetrics,
}

impl Track {
    /// The track in the right edge of `bounds`, the full height of the terminal.
    pub(super) fn new(bounds: Rectangle, metrics: ScrollMetrics) -> Self {
        Self {
            gutter: Rectangle {
                x: bounds.x + (bounds.width - SCROLLBAR_GUTTER).max(0.0),
                y: bounds.y,
                width: SCROLLBAR_GUTTER.min(bounds.width),
                height: bounds.height,
            },
            metrics,
        }
    }

    /// The thumb's (offset from the track top, length) in logical pixels.
    fn thumb(&self) -> (f32, f32) {
        self.metrics.thumb(self.gutter.height, MIN_THUMB)
    }

    /// The strip the thumb is drawn in: narrower than the gutter, centred in it.
    fn lane_rect(&self) -> Rectangle {
        let width = THUMB_WIDTH.min(self.gutter.width);
        Rectangle {
            x: self.gutter.x + (self.gutter.width - width) / 2.0,
            width,
            ..self.gutter
        }
    }

    /// The thumb as drawn.
    pub(super) fn thumb_rect(&self) -> Rectangle {
        let (offset, len) = self.thumb();
        Rectangle {
            y: self.gutter.y + offset,
            height: len,
            ..self.lane_rect()
        }
    }

    /// What `at` is over; the whole gutter strip counts, not only the drawn thumb.
    pub(super) fn hit(&self, at: Point) -> Option<Hit> {
        if !self.gutter.contains(at) {
            return None;
        }
        let (offset, len) = self.thumb();
        let y = at.y - self.gutter.y;
        Some(if y >= offset && y < offset + len {
            Hit::Thumb
        } else {
            Hit::Track
        })
    }

    /// How far below the thumb top the pointer at height `y` is.
    fn grab(&self, y: f32) -> f32 {
        y - self.gutter.y - self.thumb().0
    }

    /// The `top` row of the thumb whose top edge is `grab` px above the pointer at height `y`,
    /// clamped so the thumb stays inside the track.
    pub(super) fn top_at(&self, grab: f32, y: f32) -> u64 {
        self.metrics
            .top_for(y - self.gutter.y - grab, self.gutter.height, MIN_THUMB)
    }

    /// The `top` row for a thumb whose centre sits at height `y`.
    pub(super) fn centre_on(&self, y: f32) -> u64 {
        self.top_at(self.thumb().1 / 2.0, y)
    }
}

/// What the scrollbar made of one mouse event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Handled {
    /// Not the scrollbar's: the layers below see it.
    Ignored,
    /// The scrollbar's, with nothing to scroll.
    Captured,
    /// The scrollbar's, and the viewport top moves to this row.
    Scroll(u64),
}

/// A drag in progress.
#[derive(Clone, Copy, Debug)]
struct Drag {
    /// How far below the thumb top the pointer is held.
    grab: f32,
    /// The row last asked for, so a move within the same row asks for nothing.
    top: u64,
}

/// The gesture kept in the widget tree between events.
#[derive(Debug, Default)]
struct State {
    drag: Option<Drag>,
}

impl State {
    /// A left press at `at`: on the thumb it starts a drag, on the track it jumps the thumb's
    /// centre to the pointer and starts a drag from there.
    fn press(&mut self, track: &Track, at: Point) -> Handled {
        // A release lost outside the window leaves a stale drag behind.
        self.drag = None;
        let Some(hit) = track.hit(at) else {
            return Handled::Ignored;
        };
        match hit {
            Hit::Thumb => {
                self.drag = Some(Drag {
                    grab: track.grab(at.y),
                    top: track.metrics.top,
                });
                Handled::Captured
            }
            Hit::Track => {
                let top = track.centre_on(at.y);
                self.drag = Some(Drag {
                    grab: track.thumb().1 / 2.0,
                    top,
                });
                Handled::Scroll(top)
            }
        }
    }

    /// The pointer moved to `at`: a drag follows it, one row at a time.
    fn moved(&mut self, track: &Track, at: Point) -> Handled {
        let Some(drag) = &mut self.drag else {
            return Handled::Ignored;
        };
        let top = track.top_at(drag.grab, at.y);
        if top == drag.top {
            return Handled::Captured;
        }
        drag.top = top;
        Handled::Scroll(top)
    }

    /// The left button went up: it ends a drag, and is nobody else's when there was one.
    fn release(&mut self) -> Handled {
        match self.drag.take() {
            Some(_) => Handled::Captured,
            None => Handled::Ignored,
        }
    }
}

/// The colors of the thumb, from the terminal's own foreground and background (a color
/// profile can differ from the app theme).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Colors {
    track: Color,
    idle: Color,
    active: Color,
}

impl Colors {
    pub(super) fn of(theme: &TerminalTheme) -> Self {
        let mix = |alpha| Self::mix(theme.background, theme.foreground, alpha);
        Self {
            track: mix(TRACK_ALPHA),
            idle: mix(IDLE_ALPHA),
            active: mix(ACTIVE_ALPHA),
        }
    }

    /// `foreground` over `background` at `alpha`, as an opaque color.
    fn mix(background: Rgb, foreground: Rgb, alpha: f32) -> Color {
        let channel =
            |bg: u8, fg: u8| (f32::from(bg) + (f32::from(fg) - f32::from(bg)) * alpha) / 255.0;
        Color::from_rgb(
            channel(background.r, foreground.r),
            channel(background.g, foreground.g),
            channel(background.b, foreground.b),
        )
    }
}

/// The scrollbar layer of one terminal.
pub(super) struct Scrollbar {
    id: TerminalId,
    metrics: Option<ScrollMetrics>,
    colors: Colors,
}

impl Scrollbar {
    pub(super) fn new(
        id: TerminalId,
        metrics: Option<ScrollMetrics>,
        theme: &TerminalTheme,
    ) -> Self {
        Self {
            id,
            metrics,
            colors: Colors::of(theme),
        }
    }

    fn track(&self, bounds: Rectangle) -> Option<Track> {
        self.metrics.map(|metrics| Track::new(bounds, metrics))
    }

    fn message(&self, kind: Kind) -> Message {
        Message { id: self.id, kind }
    }
}

impl Widget<Message, iced::Theme, iced::Renderer> for Scrollbar {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<State>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(State::default())
    }

    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Fill)
    }

    fn layout(
        &mut self,
        _tree: &mut Tree,
        _renderer: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        layout::atomic(limits, Length::Fill, Length::Fill)
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut iced::Renderer,
        _theme: &iced::Theme,
        _style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _viewport: &Rectangle,
    ) {
        use iced::advanced::Renderer as _;

        let Some(track) = self.track(layout.bounds()) else {
            return;
        };
        let state = tree.state.downcast_ref::<State>();
        let hovered = cursor.position().and_then(|at| track.hit(at)).is_some();
        let thumb = if hovered || state.drag.is_some() {
            self.colors.active
        } else {
            self.colors.idle
        };
        let round = |bounds| renderer::Quad {
            bounds,
            border: Border {
                radius: (THUMB_WIDTH / 2.0).into(),
                ..Border::default()
            },
            snap: true,
            ..renderer::Quad::default()
        };
        renderer.fill_quad(
            round(track.lane_rect()),
            Background::Color(self.colors.track),
        );
        renderer.fill_quad(round(track.thumb_rect()), Background::Color(thumb));
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &iced::Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _renderer: &iced::Renderer,
        _clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        _viewport: &Rectangle,
    ) {
        let state = tree.state.downcast_mut::<State>();
        let Some(track) = self.track(layout.bounds()) else {
            // The history is gone (cleared, or the alternate screen): so is the gesture.
            state.drag = None;
            return;
        };
        let iced::Event::Mouse(event) = event else {
            return;
        };
        let pressed = matches!(event, mouse::Event::ButtonPressed(mouse::Button::Left));
        let handled = match event {
            mouse::Event::ButtonPressed(mouse::Button::Left) => cursor
                .position()
                .map_or(Handled::Ignored, |at| state.press(&track, at)),
            mouse::Event::CursorMoved { position } => state.moved(&track, *position),
            mouse::Event::ButtonReleased(mouse::Button::Left) => state.release(),
            _ => Handled::Ignored,
        };
        if handled == Handled::Ignored {
            return;
        }
        if pressed {
            // The capture keeps the press from the layer that focuses the terminal.
            shell.publish(self.message(Kind::Focus(true)));
        }
        if let Handled::Scroll(top) = handled {
            shell.publish(self.message(Kind::ScrollTo(top)));
        }
        shell.capture_event();
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _viewport: &Rectangle,
        _renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        let state = tree.state.downcast_ref::<State>();
        let over = self
            .track(layout.bounds())
            .zip(cursor.position())
            .is_some_and(|(track, at)| track.hit(at).is_some());
        if over || state.drag.is_some() {
            mouse::Interaction::Idle
        } else {
            mouse::Interaction::None
        }
    }
}

impl<'a> From<Scrollbar> for Element<'a, Message> {
    fn from(bar: Scrollbar) -> Self {
        Element::new(bar)
    }
}

#[cfg(test)]
mod tests {
    use iced::advanced::clipboard;
    use iced::{Event, event};
    use iced_runtime::user_interface::{Cache, State as UiState, UserInterface};
    use transitus_term::security_gate::{EscapePolicy, SharedEscapePolicy};

    use super::super::input::modal_tests::renderer;
    use super::super::{Terminal, TerminalTheme};
    use super::*;
    use crate::theme::ThemeCatalog;

    const WINDOW: Size = Size::new(800.0, 600.0);
    /// A point in the middle of the gutter.
    const GUTTER_X: f32 = 795.0;

    fn track(history: u64, top: u64) -> Track {
        Track::new(
            Rectangle::with_size(WINDOW),
            ScrollMetrics {
                history,
                rows: 24,
                top,
            },
        )
    }

    #[test]
    fn the_gutter_is_the_right_strip_and_the_thumb_a_narrower_centred_bar() {
        let track = track(76, 38);
        assert_eq!(track.gutter.x, 800.0 - SCROLLBAR_GUTTER);
        assert_eq!(track.gutter.width, SCROLLBAR_GUTTER);
        assert_eq!(track.gutter.height, 600.0);
        let thumb = track.thumb_rect();
        assert_eq!(thumb.width, THUMB_WIDTH);
        assert_eq!(thumb.x + thumb.width / 2.0, 800.0 - SCROLLBAR_GUTTER / 2.0);

        let at = |top| self::track(76, top).thumb_rect();
        assert_eq!(at(0).y, 0.0, "the oldest row has the thumb at the top");
        assert_eq!(at(76).y + at(76).height, 600.0, "live has it at the bottom");
        assert!(at(38).y > 0.0 && at(38).y + at(38).height < 600.0);

        let long = Track::new(
            Rectangle::with_size(Size::new(400.0, 300.0)),
            ScrollMetrics {
                history: 100_000,
                rows: 24,
                top: 0,
            },
        );
        assert_eq!(
            long.thumb_rect().height,
            MIN_THUMB,
            "a long history keeps a grip"
        );
    }

    #[test]
    fn hit_tells_the_thumb_from_the_track_and_ignores_everything_outside_the_gutter() {
        let track = track(76, 38);
        let thumb = track.thumb_rect();
        let x = GUTTER_X;
        let middle = thumb.y + thumb.height / 2.0;
        assert_eq!(track.hit(Point::new(x, middle)), Some(Hit::Thumb));
        assert_eq!(track.hit(Point::new(x, thumb.y)), Some(Hit::Thumb));
        assert_eq!(track.hit(Point::new(x, thumb.y - 1.0)), Some(Hit::Track));
        assert_eq!(
            track.hit(Point::new(x, thumb.y + thumb.height)),
            Some(Hit::Track)
        );
        assert_eq!(track.hit(Point::new(x, 0.0)), Some(Hit::Track));
        assert_eq!(
            track.hit(Point::new(790.0 - 0.5, middle)),
            None,
            "left of the gutter"
        );
        assert_eq!(
            track.hit(Point::new(790.0, middle)),
            Some(Hit::Thumb),
            "its left edge"
        );
        assert_eq!(track.hit(Point::new(x, 600.5)), None, "below the terminal");
        assert_eq!(track.hit(Point::new(x, -1.0)), None, "above the terminal");
    }

    #[test]
    fn centre_on_puts_the_thumb_centre_under_the_pointer_and_clamps_at_the_ends() {
        let track = track(76, 10);
        let (_, len) = track.thumb();
        let thumb = track.thumb_rect();

        assert_eq!(
            track.centre_on(thumb.y + len / 2.0),
            10,
            "a click at the thumb centre keeps the top"
        );
        assert_eq!(track.centre_on(0.0), 0);
        assert_eq!(
            track.centre_on(len / 2.0),
            0,
            "half a thumb from the top reaches it"
        );
        assert_eq!(track.centre_on(600.0), 76);
        assert_eq!(
            track.centre_on(600.0 - len / 2.0),
            76,
            "half a thumb from the end reaches live"
        );

        for y in [80.0, 140.0, 333.0, 480.0, 520.0] {
            let jumped = self::track(76, track.centre_on(y));
            let rect = jumped.thumb_rect();
            assert!(
                (rect.y + rect.height / 2.0 - y).abs() <= 6.0,
                "{y}: the centre is at {}",
                rect.y + rect.height / 2.0
            );
            assert_eq!(jumped.hit(Point::new(GUTTER_X, y)), Some(Hit::Thumb));
        }
    }

    #[test]
    fn top_at_keeps_the_grab_offset_and_a_tiny_track_does_not_divide_by_zero() {
        let track = track(76, 38);
        let (offset, len) = track.thumb();
        let grab = len / 4.0;
        assert_eq!(track.grab(offset + grab), grab);
        assert_eq!(
            track.top_at(grab, offset + grab),
            38,
            "no movement, no change"
        );
        assert!(track.top_at(grab, offset + grab + 60.0) > 38);
        assert!(track.top_at(grab, offset + grab - 60.0) < 38);
        assert_eq!(track.top_at(grab, -5000.0), 0);
        assert_eq!(track.top_at(grab, 5000.0), 76);

        let tiny = Track::new(
            Rectangle::with_size(Size::new(40.0, 0.0)),
            ScrollMetrics {
                history: 76,
                rows: 24,
                top: 10,
            },
        );
        assert_eq!(tiny.centre_on(5.0), 0);
        assert_eq!(tiny.top_at(0.0, 5.0), 0);
        assert_eq!(tiny.hit(Point::new(35.0, 0.0)), None);
        let narrow = Track::new(
            Rectangle::with_size(Size::new(4.0, 100.0)),
            ScrollMetrics {
                history: 76,
                rows: 24,
                top: 10,
            },
        );
        assert!(narrow.thumb_rect().width <= 4.0);
    }

    #[test]
    fn a_press_on_the_thumb_drags_it_one_row_at_a_time() {
        let track = track(76, 38);
        let press_y = track.thumb_rect().y + 10.0;
        let step = (600.0 - track.thumb().1) / 76.0;
        let mut state = State::default();

        assert_eq!(
            state.press(&track, Point::new(GUTTER_X, press_y)),
            Handled::Captured,
            "nothing to scroll yet"
        );
        assert_eq!(
            state.moved(&track, Point::new(GUTTER_X, press_y + step * 1.1)),
            Handled::Scroll(39)
        );
        assert_eq!(
            state.moved(&track, Point::new(GUTTER_X, press_y + step * 1.2)),
            Handled::Captured,
            "the same row"
        );
        assert_eq!(
            state.moved(&track, Point::new(GUTTER_X - 200.0, press_y + step * 4.1)),
            Handled::Scroll(42),
            "the drag follows the pointer off the gutter"
        );
        assert_eq!(state.release(), Handled::Captured);
        assert_eq!(state.release(), Handled::Ignored);
        assert_eq!(
            state.moved(&track, Point::new(GUTTER_X, 300.0)),
            Handled::Ignored
        );
    }

    #[test]
    fn a_press_on_the_track_jumps_and_keeps_the_thumb_under_the_pointer() {
        let track = track(76, 38);
        let mut state = State::default();

        assert_eq!(
            state.press(&track, Point::new(GUTTER_X, 20.0)),
            Handled::Scroll(0),
            "a click above the first thumb position reaches the oldest row"
        );
        assert_eq!(
            state.moved(&track, Point::new(GUTTER_X, 300.0)),
            Handled::Scroll(track.centre_on(300.0))
        );
        assert_eq!(
            state.press(&track, Point::new(GUTTER_X, 599.0)),
            Handled::Scroll(76),
            "below the last position follows output"
        );
        assert_eq!(
            state.press(&track, Point::new(100.0, 300.0)),
            Handled::Ignored,
            "a press outside the gutter is not the scrollbar's"
        );
        assert_eq!(
            state.release(),
            Handled::Ignored,
            "and it ended the old drag"
        );
    }

    #[test]
    fn the_thumb_colors_keep_their_contrast_in_every_built_in_theme() {
        use iced::Color;

        let catalog = ThemeCatalog::builtin();
        assert!(!catalog.themes().is_empty());
        for theme in catalog.themes() {
            let terminal = theme.terminal_theme();
            let colors = Colors::of(&terminal);
            let background = Color::from_rgb8(
                terminal.background.r,
                terminal.background.g,
                terminal.background.b,
            );
            let idle = colors.idle.relative_contrast(background);
            let active = colors.active.relative_contrast(background);
            assert!(idle >= 3.0, "{}: idle thumb {idle:.2}:1", theme.id);
            assert!(
                active >= idle,
                "{}: hovered {active:.2} < idle {idle:.2}",
                theme.id
            );
            assert!(
                colors.track.relative_contrast(background) < idle,
                "{}: the track stays fainter than the thumb",
                theme.id
            );
        }
    }

    /// What one pass of events did.
    struct Pass {
        messages: Vec<Message>,
        statuses: Vec<event::Status>,
    }

    impl Pass {
        fn scrolls(&self) -> Vec<u64> {
            self.messages
                .iter()
                .filter_map(|m| match m.kind {
                    Kind::ScrollTo(top) => Some(top),
                    _ => None,
                })
                .collect()
        }

        fn focuses(&self) -> usize {
            self.messages
                .iter()
                .filter(|m| matches!(m.kind, Kind::Focus(true)))
                .count()
        }

        fn pointers(&self) -> usize {
            self.messages
                .iter()
                .filter(|m| matches!(m.kind, Kind::Pointer(_)))
                .count()
        }

        fn captured(&self) -> bool {
            self.statuses.iter().all(|s| *s == event::Status::Captured)
        }

        fn ignored(&self) -> bool {
            self.statuses.iter().all(|s| *s == event::Status::Ignored)
        }
    }

    /// A terminal with `lines` rows of output in an 800 x 600 window, driven by single events;
    /// the messages of each pass go back to the terminal and the widget state persists.
    struct Bench {
        terminal: Terminal,
        cache: Option<Cache>,
        renderer: iced::Renderer,
        /// Only the scrollbar layer, not the whole terminal view.
        bare: bool,
    }

    impl Bench {
        fn new(lines: usize, bare: bool) -> Self {
            let mut terminal = Terminal::interim(SharedEscapePolicy::new(EscapePolicy::default()));
            let text: Vec<u8> = (0..lines)
                .flat_map(|n| format!("line {n}\r\n").into_bytes())
                .collect();
            terminal.feed(&text);
            terminal.apply_theme(TerminalTheme::default());
            terminal.ensure_frame();
            Self {
                terminal,
                cache: None,
                renderer: renderer(),
                bare,
            }
        }

        fn metrics(&self) -> ScrollMetrics {
            self.terminal.scroll_metrics().expect("history")
        }

        fn track(&self) -> Track {
            Track::new(Rectangle::with_size(WINDOW), self.metrics())
        }

        /// Pixels the thumb moves for one row.
        fn step(&self) -> f32 {
            (600.0 - self.track().thumb().1) / self.metrics().history as f32
        }

        fn send(&mut self, at: Point, event: Event) -> Pass {
            let Self {
                terminal,
                cache,
                renderer,
                bare,
            } = self;
            let theme = TerminalTheme::default();
            let view: Element<'_, Message> = if *bare {
                Scrollbar::new(terminal.id, terminal.scroll_metrics(), &theme).into()
            } else {
                terminal.view(theme)
            };
            let mut ui =
                UserInterface::build(view, WINDOW, cache.take().unwrap_or_default(), renderer);
            let mut messages = Vec::new();
            let (state, statuses) = ui.update(
                &[event],
                mouse::Cursor::Available(at),
                renderer,
                &mut clipboard::Null,
                &mut messages,
            );
            assert!(matches!(state, UiState::Updated { .. }));
            *cache = Some(ui.into_cache());
            for message in &messages {
                let _ = terminal.update(message.clone());
            }
            Pass { messages, statuses }
        }

        fn press(&mut self, at: Point) -> Pass {
            let press = mouse::Event::ButtonPressed(mouse::Button::Left);
            self.send(at, Event::Mouse(press))
        }

        fn move_to(&mut self, at: Point) -> Pass {
            self.send(at, Event::Mouse(mouse::Event::CursorMoved { position: at }))
        }

        fn release(&mut self, at: Point) -> Pass {
            let release = mouse::Event::ButtonReleased(mouse::Button::Left);
            self.send(at, Event::Mouse(release))
        }
    }

    #[test]
    fn dragging_the_thumb_scrolls_the_terminal_once_per_row_and_captures_the_gesture() {
        let mut bench = Bench::new(100, false);
        bench.terminal.scroll_to(bench.metrics().history / 2);
        let before = bench.metrics();
        let step = bench.step();
        let thumb = bench.track().thumb_rect();
        let start = Point::new(GUTTER_X, thumb.y + thumb.height / 2.0);

        let press = bench.press(start);
        assert!(press.captured());
        assert_eq!(
            press.focuses(),
            1,
            "a captured press still focuses the terminal"
        );
        assert!(press.scrolls().is_empty(), "the thumb stays where it is");
        assert_eq!(press.pointers(), 0, "no mouse report, no selection");

        let down = bench.move_to(Point::new(GUTTER_X - 300.0, start.y + step * 3.2));
        assert!(down.captured());
        assert_eq!(down.scrolls(), vec![before.top + 3]);
        assert_eq!(bench.metrics().top, before.top + 3);

        let same = bench.move_to(Point::new(GUTTER_X, start.y + step * 3.3));
        assert!(same.captured());
        assert!(same.scrolls().is_empty(), "one message per row change");

        let up = bench.move_to(Point::new(GUTTER_X, start.y - step * 2.2));
        assert_eq!(up.scrolls(), vec![before.top - 2]);

        assert!(bench.release(Point::new(GUTTER_X, start.y)).captured());
        let after = bench.move_to(Point::new(GUTTER_X, start.y + 80.0));
        assert!(after.scrolls().is_empty(), "a plain move scrolls nothing");
        assert!(
            after
                .messages
                .iter()
                .all(|m| !matches!(m.kind, Kind::ScrollTo(_)))
        );
    }

    #[test]
    fn dragging_to_the_bottom_follows_the_output_again() {
        let mut bench = Bench::new(100, false);
        bench.terminal.scroll_to(bench.metrics().history / 2);
        let thumb = bench.track().thumb_rect();
        bench.press(Point::new(GUTTER_X, thumb.y + 2.0));

        let pass = bench.move_to(Point::new(GUTTER_X, 900.0));

        assert_eq!(pass.scrolls(), vec![bench.metrics().history]);
        assert_eq!(bench.terminal.scroll_anchor, None);
    }

    #[test]
    fn a_track_press_jumps_the_thumb_centre_to_the_click_and_never_pages() {
        let mut bench = Bench::new(100, false);
        let history = bench.metrics().history;
        bench.terminal.scroll_to(history / 2);
        let track = bench.track();
        let y = track.thumb_rect().y - 60.0;
        assert!(y > 0.0);

        let press = bench.press(Point::new(GUTTER_X, y));
        assert!(press.captured());
        assert_eq!(press.focuses(), 1);
        assert_eq!(press.scrolls(), vec![track.centre_on(y)]);
        assert!(
            press
                .messages
                .iter()
                .all(|m| matches!(m.kind, Kind::Focus(true) | Kind::ScrollTo(_))),
            "a track click does not page: {:?}",
            press.messages
        );
        let jumped = bench.track().thumb_rect();
        assert!(
            (jumped.y + jumped.height / 2.0 - y).abs() <= bench.step(),
            "the thumb centre lands on the click"
        );

        let held = bench.move_to(Point::new(GUTTER_X, y + 150.0));
        assert_eq!(held.scrolls(), vec![track.centre_on(y + 150.0)]);
        let again = bench.move_to(Point::new(GUTTER_X, y + 150.0));
        assert!(again.scrolls().is_empty());
        assert!(bench.release(Point::new(GUTTER_X, y + 150.0)).captured());

        let top = bench.press(Point::new(GUTTER_X, 1.0));
        assert_eq!(
            top.scrolls(),
            vec![0],
            "above the first thumb position: the oldest row"
        );
        bench.release(Point::new(GUTTER_X, 1.0));
        let bottom = bench.press(Point::new(GUTTER_X, 599.0));
        assert_eq!(bottom.scrolls(), vec![history], "below the last: live");
        assert_eq!(bench.terminal.scroll_anchor, None);
    }

    #[test]
    fn the_scrollbar_leaves_the_wheel_other_buttons_and_foreign_events_to_the_layers_below() {
        let mut bench = Bench::new(100, true);
        let gutter = Point::new(GUTTER_X, 300.0);

        let wheel = mouse::Event::WheelScrolled {
            delta: mouse::ScrollDelta::Lines { x: 0.0, y: 1.0 },
        };
        assert!(bench.send(gutter, Event::Mouse(wheel)).ignored());
        for button in [mouse::Button::Right, mouse::Button::Middle] {
            let pressed = bench.send(gutter, Event::Mouse(mouse::Event::ButtonPressed(button)));
            assert!(pressed.ignored(), "{button:?}");
            assert!(pressed.messages.is_empty());
            let released = bench.send(gutter, Event::Mouse(mouse::Event::ButtonReleased(button)));
            assert!(released.ignored(), "{button:?} release");
        }
        assert!(bench.move_to(gutter).ignored(), "a plain move");
        assert!(bench.release(gutter).ignored(), "a release it does not own");
        assert!(
            bench.press(Point::new(100.0, 300.0)).ignored(),
            "a press outside the gutter"
        );
    }

    #[test]
    fn without_history_the_gutter_is_plain_terminal_and_presses_still_reach_the_input_layer() {
        let mut bench = Bench::new(0, false);
        assert_eq!(bench.terminal.scroll_metrics(), None);

        for x in [GUTTER_X, 789.0, 400.0] {
            let press = bench.press(Point::new(x, 100.0));
            assert_eq!(press.pointers(), 1, "x = {x}: the press is a pointer press");
            assert!(press.scrolls().is_empty());
            bench.release(Point::new(x, 100.0));
        }

        let mut bare = Bench::new(0, true);
        assert!(bare.press(Point::new(GUTTER_X, 100.0)).ignored());
    }

    #[test]
    fn with_history_a_press_outside_the_gutter_is_still_a_pointer_press() {
        let mut bench = Bench::new(100, false);
        let press = bench.press(Point::new(300.0, 100.0));
        assert_eq!(press.pointers(), 1);
        assert!(press.scrolls().is_empty());
    }

    #[test]
    fn the_pointer_is_an_arrow_over_the_bar_and_the_view_builds_in_every_state() {
        let mut bench = Bench::new(100, false);
        let theme = TerminalTheme::default();
        let element: Element<'_, Message> =
            Scrollbar::new(bench.terminal.id, bench.terminal.scroll_metrics(), &theme).into();
        let tree = Tree::new(&element);
        let node = layout::Node::new(WINDOW);
        let viewport = Rectangle::with_size(WINDOW);
        let renderer = renderer();
        let looks = |at: Option<Point>| {
            let cursor = at.map_or(mouse::Cursor::Unavailable, mouse::Cursor::Available);
            element.as_widget().mouse_interaction(
                &tree,
                Layout::new(&node),
                cursor,
                &viewport,
                &renderer,
            )
        };
        assert_eq!(
            looks(Some(Point::new(GUTTER_X, 300.0))),
            mouse::Interaction::Idle
        );
        assert_eq!(
            looks(Some(Point::new(100.0, 300.0))),
            mouse::Interaction::None
        );
        assert_eq!(looks(None), mouse::Interaction::None);

        // Hovered link, then the bar's own hover, with the widget tree kept across the passes.
        bench
            .terminal
            .feed(b"\x1b]8;;https://example.com/\x1b\\link\x1b]8;;\x1b\\");
        for at in [Point::new(100.0, 100.0), Point::new(GUTTER_X, 300.0)] {
            assert!(bench.move_to(at).scrolls().is_empty());
        }
        drop(bench.terminal.view(theme));

        let empty = Terminal::interim(SharedEscapePolicy::new(EscapePolicy::default()));
        let bare: Element<'_, Message> = Scrollbar::new(empty.id, None, &theme).into();
        let tree = Tree::new(&bare);
        let none = bare.as_widget().mouse_interaction(
            &tree,
            Layout::new(&node),
            mouse::Cursor::Available(Point::new(GUTTER_X, 300.0)),
            &viewport,
            &renderer,
        );
        assert_eq!(none, mouse::Interaction::None, "no history, no arrow");
    }
}
