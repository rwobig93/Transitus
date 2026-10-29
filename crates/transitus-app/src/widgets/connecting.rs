//! The connecting view of a session tab: a spinner, what is going on and how long the connect
//! has taken against the protocol's connect timeout (the limit is left out once the time has
//! reached it).
//!
//! [`ConnectClock`] is the model: started when a connect begins, paused while a prompt (host
//! key, password, certificate, vault unlock) waits on the user, so it shows what the enforced
//! timeout counts. [`ConnectingView`] draws it in a centred card; the app redraws every
//! [`TICK`] only while a tab is connecting.

use std::f32::consts::{FRAC_PI_2, TAU};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer::{self, Quad};
use iced::advanced::widget::{Tree, Widget};
use iced::widget::{Column, column, container, mouse_area, text};
use iced::{Alignment, Border, Color, Element, Length, Point, Rectangle, Size, Theme, mouse};

use super::annotated::annotate;
use super::ui::WindowHeader;
use crate::strings;
use crate::style;

/// How often a connecting tab redraws its spinner and clock.
pub const TICK: Duration = Duration::from_millis(100);
/// Widest a connecting or failure card grows.
pub const CARD_WIDTH: f32 = 520.0;
const SPINNER_SIZE: f32 = 28.0;
const DOT_SIZE: f32 = 5.0;
const DOTS: usize = 8;

/// How long a connect has taken, leaving out the time prompts waited on the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectClock {
    started: Instant,
    /// Paused time before the current pause.
    paused: Duration,
    paused_since: Option<Instant>,
    timeout: Option<Duration>,
}

impl ConnectClock {
    /// A clock started at `now`; `timeout` is what the protocol enforces, `None` where it does
    /// not (serial, a reconnect's several attempts).
    pub fn start(now: Instant, timeout: Option<Duration>) -> Self {
        Self {
            started: now,
            paused: Duration::ZERO,
            paused_since: None,
            timeout,
        }
    }

    /// Pauses or resumes at `now`; whether that changed anything.
    pub fn set_paused(&mut self, paused: bool, now: Instant) -> bool {
        match (paused, self.paused_since) {
            (true, None) => self.paused_since = Some(now),
            (false, Some(since)) => {
                self.paused += now.saturating_duration_since(since);
                self.paused_since = None;
            }
            _ => return false,
        }
        true
    }

    pub fn is_paused(&self) -> bool {
        self.paused_since.is_some()
    }

    #[cfg(test)]
    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// The connect time up to `now`, paused time left out.
    pub fn elapsed(&self, now: Instant) -> Duration {
        let until = self.paused_since.unwrap_or(now);
        until
            .saturating_duration_since(self.started)
            .saturating_sub(self.paused)
    }

    /// `0.8s / 30s`, or `0.8s` without a timeout or once the time has reached it (waits the
    /// clock cannot see, like an agent confirmation, and the budgets of jump hops would
    /// otherwise show a limit that is already passed).
    pub fn label(&self, now: Instant) -> String {
        let elapsed = self.elapsed(now);
        let timeout = self.timeout.filter(|timeout| elapsed < *timeout);
        strings::connect_elapsed(elapsed, timeout)
    }
}

/// What a connecting view shows, for widget operations (tests).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    pub heading: String,
    /// The clock's label, when there is a clock.
    pub elapsed: Option<String>,
    pub paused: bool,
}

/// The centred connecting card: spinner, heading, the clock, a note while a prompt waits, then
/// any further lines and controls.
pub struct ConnectingView<'a, M> {
    heading: String,
    clock: Option<ConnectClock>,
    now: Instant,
    lines: Vec<String>,
    controls: Option<Element<'a, M>>,
}

impl<'a, M: Clone + 'a> ConnectingView<'a, M> {
    pub fn new(heading: impl Into<String>, clock: Option<&ConnectClock>, now: Instant) -> Self {
        Self {
            heading: heading.into(),
            clock: clock.copied(),
            now,
            lines: Vec::new(),
            controls: None,
        }
    }

    /// A line under the clock.
    pub fn line(mut self, line: impl Into<String>) -> Self {
        self.lines.push(line.into());
        self
    }

    /// Buttons under the lines.
    pub fn controls(mut self, controls: impl Into<Element<'a, M>>) -> Self {
        self.controls = Some(controls.into());
        self
    }

    pub fn view(self) -> Element<'a, M> {
        let shown = Shown {
            heading: self.heading.clone(),
            elapsed: self.clock.map(|clock| clock.label(self.now)),
            paused: self.clock.is_some_and(|clock| clock.is_paused()),
        };
        let mut lines = column![
            Element::new(Spinner {
                frame: spinner_frame(self.now)
            }),
            WindowHeader::new(self.heading).view(),
        ]
        .spacing(style::SPACE_SM)
        .align_x(Alignment::Center);
        if let Some(elapsed) = shown.elapsed.clone() {
            lines = lines.push(text(elapsed).font(iced::Font::MONOSPACE));
        }
        if shown.paused {
            lines = lines
                .push(text(strings::CONNECT_WAITING_FOR_YOU).style(crate::theme::secondary_text));
        }
        for line in self.lines {
            lines = lines.push(text(line).style(crate::theme::secondary_text));
        }
        if let Some(controls) = self.controls {
            lines = lines.push(controls);
        }
        annotate(centred_card(lines), shown)
    }
}

/// `content` in a raised card in the middle of the available space. The card keeps the pointer
/// from what lies under it (a terminal), the space around it does not.
pub fn centred_card<'a, M: Clone + 'a>(content: Column<'a, M>) -> Element<'a, M> {
    let card = container(content.align_x(Alignment::Center))
        .padding(style::SPACE_MD * 1.5)
        .max_width(CARD_WIDTH)
        .style(style::card);
    container(mouse_area(card).interaction(mouse::Interaction::Idle))
        .center(Length::Fill)
        .into()
}

/// The spinner's frame at `now`; every spinner turns in step.
fn spinner_frame(now: Instant) -> usize {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let since = now.saturating_duration_since(*EPOCH.get_or_init(|| now));
    let steps = since.as_millis() / TICK.as_millis();
    usize::try_from(steps % DOTS as u128).unwrap_or_default()
}

/// A ring of dots whose brightest one moves on with every frame.
struct Spinner {
    frame: usize,
}

impl Spinner {
    /// How bright dot `dot` is at this frame: the head is solid, the tail fades.
    fn alpha(&self, dot: usize) -> f32 {
        let behind = (self.frame + DOTS - dot % DOTS) % DOTS;
        1.0 - behind as f32 / DOTS as f32 * 0.85
    }
}

impl<Message, Renderer: renderer::Renderer> Widget<Message, Theme, Renderer> for Spinner {
    fn size(&self) -> Size<Length> {
        Size::new(Length::Fixed(SPINNER_SIZE), Length::Fixed(SPINNER_SIZE))
    }

    fn layout(
        &mut self,
        _tree: &mut Tree,
        _renderer: &Renderer,
        _limits: &layout::Limits,
    ) -> layout::Node {
        layout::Node::new(Size::new(SPINNER_SIZE, SPINNER_SIZE))
    }

    fn draw(
        &self,
        _tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        _style: &renderer::Style,
        layout: Layout<'_>,
        _cursor: mouse::Cursor,
        _viewport: &Rectangle,
    ) {
        let center = layout.bounds().center();
        let radius = (SPINNER_SIZE - DOT_SIZE) / 2.0;
        let base = theme.extended_palette().primary.strong.color;
        for dot in 0..DOTS {
            let angle = dot as f32 / DOTS as f32 * TAU - FRAC_PI_2;
            let at = Point::new(
                center.x + radius * angle.cos() - DOT_SIZE / 2.0,
                center.y + radius * angle.sin() - DOT_SIZE / 2.0,
            );
            renderer.fill_quad(
                Quad {
                    bounds: Rectangle::new(at, Size::new(DOT_SIZE, DOT_SIZE)),
                    border: Border {
                        radius: (DOT_SIZE / 2.0).into(),
                        ..Border::default()
                    },
                    ..Quad::default()
                },
                Color {
                    a: self.alpha(dot),
                    ..base
                },
            );
        }
    }
}

#[cfg(test)]
pub(crate) mod probe {
    use iced::Element;

    use super::Shown;
    use crate::widgets::annotated::probe::collect;

    /// The connecting views `view` shows.
    pub fn connecting<M: 'static>(view: Element<'_, M>) -> Vec<Shown> {
        collect::<Shown, M>(view)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::ui::Part;

    fn secs(n: f64) -> Duration {
        Duration::from_secs_f64(n)
    }

    #[test]
    fn the_clock_counts_against_the_timeout_and_leaves_out_paused_time() {
        let t0 = Instant::now();
        let mut clock = ConnectClock::start(t0, Some(secs(30.0)));
        assert_eq!(clock.label(t0 + secs(0.85)), "0.8s / 30s");

        assert!(clock.set_paused(true, t0 + secs(2.0)));
        assert!(!clock.set_paused(true, t0 + secs(3.0)), "already paused");
        assert_eq!(
            clock.elapsed(t0 + secs(60.0)),
            secs(2.0),
            "frozen while paused"
        );
        assert!(clock.is_paused());

        assert!(clock.set_paused(false, t0 + secs(62.0)));
        assert_eq!(clock.elapsed(t0 + secs(63.5)), secs(3.5));
        assert_eq!(clock.label(t0 + secs(63.5)), "3.5s / 30s");
    }

    #[test]
    fn a_clock_drops_the_limit_once_the_time_has_reached_it() {
        let t0 = Instant::now();
        let mut clock = ConnectClock::start(t0, Some(secs(30.0)));
        assert_eq!(clock.label(t0 + secs(29.9)), "29.9s / 30s");
        assert_eq!(clock.label(t0 + secs(30.0)), "30.0s");
        assert_eq!(clock.label(t0 + secs(31.0)), "31.0s");

        // Paused time does not count towards the limit.
        clock.set_paused(true, t0 + secs(10.0));
        clock.set_paused(false, t0 + secs(50.0));
        assert_eq!(clock.label(t0 + secs(60.0)), "20.0s / 30s");
        assert_eq!(clock.label(t0 + secs(75.0)), "35.0s");
    }

    #[test]
    fn a_clock_without_a_timeout_shows_only_the_elapsed_time() {
        let t0 = Instant::now();
        let clock = ConnectClock::start(t0, None);
        assert_eq!(clock.label(t0 + secs(75.29)), "75.2s");
        assert_eq!(clock.timeout(), None);
    }

    #[test]
    fn the_spinner_head_moves_on_with_each_frame_and_the_tail_fades() {
        let spinner = Spinner { frame: 3 };
        assert!((spinner.alpha(3) - 1.0).abs() < f32::EPSILON, "the head");
        assert!(
            spinner.alpha(2) > spinner.alpha(1),
            "fading behind the head"
        );
        assert!(
            spinner.alpha(4) < spinner.alpha(1),
            "the far end of the tail"
        );
        // Later than any epoch another test may have set.
        let now = Instant::now() + Duration::from_secs(3600);
        let first = spinner_frame(now);
        assert_eq!(spinner_frame(now + TICK), (first + 1) % DOTS);
    }

    #[test]
    fn the_view_shows_the_heading_the_clock_and_the_waiting_note() {
        let t0 = Instant::now();
        let mut clock = ConnectClock::start(t0, Some(secs(20.0)));
        let view: Element<'_, ()> =
            ConnectingView::new("Connecting", Some(&clock), t0 + secs(1.25)).view();
        assert_eq!(
            probe::connecting(view),
            [Shown {
                heading: "Connecting".into(),
                elapsed: Some("1.2s / 20s".into()),
                paused: false,
            }]
        );

        clock.set_paused(true, t0 + secs(2.0));
        let view: Element<'_, ()> = ConnectingView::new("Connecting", Some(&clock), t0).view();
        assert!(probe::connecting(view)[0].paused);
    }

    #[test]
    fn the_heading_is_a_window_title() {
        let view: Element<'_, ()> = ConnectingView::new("Connecting", None, Instant::now()).view();
        assert_eq!(
            collect::<Part, ()>(view),
            [Part::WindowTitle("Connecting".into())]
        );
    }
}
