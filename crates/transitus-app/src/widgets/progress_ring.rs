//! A ring of dots for progress: filled to a fraction, turning while the wait has no end, or
//! calm and still where motion is reduced.
//!
//! The ring holds no clock. An animated ring is told its frame, which a view works out from the
//! time it was given with [`frame_at`], so a test sets any frame it likes. It wraps itself with
//! [`RingShown`], so a test reads what a real view shows with `annotated::probe::collect`.
#![allow(
    dead_code,
    reason = "the hold overlay uses the determinate and still forms"
)]

use std::f32::consts::{FRAC_PI_2, PI, TAU};
use std::time::Duration;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer::{self, Quad};
use iced::advanced::widget::{Tree, Widget};
use iced::{Border, Color, Element, Length, Point, Rectangle, Size, Theme, mouse};

use super::annotated::annotate;

/// How long an animated ring stays on one frame.
pub const FRAME: Duration = Duration::from_millis(100);
const DEFAULT_SIZE: f32 = 48.0;
/// How many dots a ring has unless told otherwise.
pub const DEFAULT_DOTS: usize = 24;
/// How much of the gap between two neighbouring dot centres a dot fills; below 1, so dots never
/// touch.
const DOT_FILL: f32 = 0.57;
/// Strength of the dots a fraction has not reached.
const TRACK_ALPHA: f32 = 0.2;
/// Strength of every dot of a still ring.
const STILL_ALPHA: f32 = 0.45;
/// How much of its strength the last dot of an animated ring's tail keeps.
const TAIL_FADE: f32 = 0.85;

/// The frame of an animated ring `elapsed` after its clock started, for a ring of `dots` dots.
pub fn frame_at(elapsed: Duration, dots: usize) -> usize {
    let steps = elapsed.as_millis() / FRAME.as_millis();
    usize::try_from(steps % dots.max(1) as u128).unwrap_or_default()
}

/// What a ring shows.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RingMode {
    /// Filled to this fraction, 0 to 1.
    Determinate(f32),
    /// A bright head with a fading tail, at this frame.
    Indeterminate { frame: usize },
    /// Every dot the same, for a wait that must not move.
    Still,
}

/// What a ring reports to a test.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RingShown {
    /// The fraction a determinate ring is filled to.
    pub fraction: Option<f32>,
    /// Whether the ring changes from frame to frame.
    pub moving: bool,
}

/// A circle of dots, the first at twelve o'clock and the rest clockwise.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ProgressRing {
    mode: RingMode,
    size: f32,
    dots: usize,
}

impl ProgressRing {
    fn new(mode: RingMode) -> Self {
        Self {
            mode,
            size: DEFAULT_SIZE,
            dots: DEFAULT_DOTS,
        }
    }

    /// A ring filled to `fraction`, held between 0 and 1; not a number counts as 0.
    pub fn determinate(fraction: f32) -> Self {
        let fraction = if fraction.is_nan() {
            0.0
        } else {
            fraction.clamp(0.0, 1.0)
        };
        Self::new(RingMode::Determinate(fraction))
    }

    /// A turning ring at `frame`.
    pub fn indeterminate(frame: usize) -> Self {
        Self::new(RingMode::Indeterminate { frame })
    }

    /// A ring that does not move.
    pub fn still() -> Self {
        Self::new(RingMode::Still)
    }

    /// The width and height of the ring.
    #[must_use]
    pub fn size(mut self, size: f32) -> Self {
        self.size = size;
        self
    }

    /// How many dots make the ring.
    #[must_use]
    pub fn dots(mut self, dots: usize) -> Self {
        self.dots = dots.max(1);
        self
    }

    /// The strength of dot `dot`, 0 to 1.
    fn alpha(&self, dot: usize) -> f32 {
        match self.mode {
            RingMode::Determinate(fraction) => {
                let filled = (fraction * self.dots as f32).round() as usize;
                if dot < filled { 1.0 } else { TRACK_ALPHA }
            }
            RingMode::Indeterminate { frame } => {
                let behind = (frame + self.dots - dot % self.dots) % self.dots;
                1.0 - behind as f32 / self.dots as f32 * TAIL_FADE
            }
            RingMode::Still => STILL_ALPHA,
        }
    }

    /// The side of a dot: the room between two neighbouring dot centres, less a gap.
    fn dot_size(&self) -> f32 {
        let gap = (PI / self.dots as f32).sin();
        let fill = DOT_FILL * gap;
        self.size * fill / (1.0 + fill)
    }

    /// Where dot `dot` is drawn in a ring centred on `center`.
    fn dot_bounds(&self, dot: usize, center: Point) -> Rectangle {
        let side = self.dot_size();
        let radius = (self.size - side) / 2.0;
        let angle = dot as f32 / self.dots as f32 * TAU - FRAC_PI_2;
        Rectangle::new(
            Point::new(
                center.x + radius * angle.cos() - side / 2.0,
                center.y + radius * angle.sin() - side / 2.0,
            ),
            Size::new(side, side),
        )
    }

    fn shown(&self) -> RingShown {
        RingShown {
            fraction: match self.mode {
                RingMode::Determinate(fraction) => Some(fraction),
                _ => None,
            },
            moving: matches!(self.mode, RingMode::Indeterminate { .. }),
        }
    }
}

impl<'a, Message: 'a> From<ProgressRing> for Element<'a, Message> {
    fn from(ring: ProgressRing) -> Self {
        annotate(Element::new(ring), ring.shown())
    }
}

impl<Message, Renderer: renderer::Renderer> Widget<Message, Theme, Renderer> for ProgressRing {
    fn size(&self) -> Size<Length> {
        Size::new(Length::Fixed(self.size), Length::Fixed(self.size))
    }

    fn layout(
        &mut self,
        _tree: &mut Tree,
        _renderer: &Renderer,
        _limits: &layout::Limits,
    ) -> layout::Node {
        layout::Node::new(Size::new(self.size, self.size))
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
        let base = theme.extended_palette().primary.strong.color;
        for dot in 0..self.dots {
            let bounds = self.dot_bounds(dot, center);
            renderer.fill_quad(
                Quad {
                    bounds,
                    border: Border {
                        radius: (bounds.width / 2.0).into(),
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
mod tests {
    use std::any::Any;

    use iced::advanced::widget::{Id, Operation};

    use super::*;
    use crate::panels::focus_probe::Probe;
    use crate::widgets::annotated::probe::collect;

    fn alphas(ring: ProgressRing) -> Vec<f32> {
        (0..ring.dots).map(|dot| ring.alpha(dot)).collect()
    }

    fn full(ring: ProgressRing) -> Vec<usize> {
        (0..ring.dots)
            .filter(|dot| ring.alpha(*dot) == 1.0)
            .collect()
    }

    fn shown(ring: ProgressRing) -> RingShown {
        let view: Element<'_, ()> = ring.into();
        collect::<RingShown, ()>(view)[0]
    }

    #[test]
    fn a_determinate_ring_fills_its_dots_clockwise_from_the_top() {
        assert!(full(ProgressRing::determinate(0.0)).is_empty());
        assert_eq!(
            full(ProgressRing::determinate(0.5)),
            (0..12).collect::<Vec<_>>()
        );
        assert_eq!(full(ProgressRing::determinate(1.0)).len(), 24);
        let track = alphas(ProgressRing::determinate(0.5))[12];
        assert!(
            track > 0.0 && track < 1.0,
            "the rest shows as a quiet track"
        );
    }

    #[test]
    fn a_fraction_outside_zero_to_one_or_not_a_number_is_held_in_range() {
        assert_eq!(full(ProgressRing::determinate(1.7)).len(), 24);
        assert!(full(ProgressRing::determinate(-3.0)).is_empty());
        assert!(full(ProgressRing::determinate(f32::NAN)).is_empty());
        assert_eq!(shown(ProgressRing::determinate(1.7)).fraction, Some(1.0));
        assert_eq!(
            shown(ProgressRing::determinate(f32::NAN)).fraction,
            Some(0.0)
        );
    }

    #[test]
    fn the_shown_fraction_follows_the_ring() {
        let at = |fraction| shown(ProgressRing::determinate(fraction));

        assert_eq!(at(0.25).fraction, Some(0.25));
        assert_eq!(at(0.75).fraction, Some(0.75));
        assert!(!at(0.25).moving);
    }

    #[test]
    fn the_frame_comes_from_the_elapsed_time_alone() {
        assert_eq!(frame_at(Duration::ZERO, 24), 0);
        assert_eq!(frame_at(FRAME * 25, 24), 1);
        assert_eq!(frame_at(FRAME - Duration::from_millis(1), 24), 0);
        assert_eq!(frame_at(FRAME * 7, 0), 0, "no dots, no division by zero");
    }

    #[test]
    fn an_indeterminate_head_is_solid_and_the_tail_fades_behind_it() {
        let ring = ProgressRing::indeterminate(3).dots(8);

        assert!((ring.alpha(3) - 1.0).abs() < f32::EPSILON, "the head");
        let behind: Vec<f32> = (0..8).map(|step| ring.alpha((3 + 8 - step) % 8)).collect();
        assert!(
            behind.windows(2).all(|pair| pair[0] > pair[1]),
            "strictly fading behind the head: {behind:?}"
        );
        let next = ProgressRing::indeterminate(4).dots(8);
        assert!(
            (next.alpha(4) - 1.0).abs() < f32::EPSILON,
            "the head moved on"
        );
        assert!(shown(ring).moving);
    }

    #[test]
    fn a_still_ring_is_calm_whatever_the_frame_and_does_not_move() {
        let still = alphas(ProgressRing::still());

        assert!(still.iter().all(|alpha| *alpha == still[0]));
        assert!(still[0] > 0.0 && still[0] < 1.0);
        assert_eq!(
            shown(ProgressRing::still()),
            RingShown {
                fraction: None,
                moving: false
            }
        );
    }

    /// The bounds of the ring a view holds.
    #[derive(Default)]
    struct RingBounds(Vec<Rectangle>);

    impl Operation for RingBounds {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }

        fn custom(&mut self, _: Option<&Id>, bounds: Rectangle, state: &mut dyn Any) {
            if state.downcast_ref::<RingShown>().is_some() {
                self.0.push(bounds);
            }
        }
    }

    #[test]
    fn the_ring_is_exactly_its_size() {
        for size in [28.0, 48.0, 96.0] {
            let view: Element<'_, ()> = ProgressRing::indeterminate(0).size(size).into();
            let mut bounds = RingBounds::default();

            Probe::new(view).operate(&mut bounds);

            let [ring] = bounds.0[..] else {
                panic!("one ring");
            };
            assert_eq!((ring.width, ring.height), (size, size));
        }
    }

    #[test]
    fn dots_start_at_the_top_go_clockwise_and_never_touch() {
        for (size, dots) in [(48.0, 24), (28.0, 8), (96.0, 40)] {
            let ring = ProgressRing::still().size(size).dots(dots);
            let center = Point::new(100.0, 100.0);
            let bounds: Vec<Rectangle> =
                (0..dots).map(|dot| ring.dot_bounds(dot, center)).collect();

            let first = bounds[0].center();
            assert!(
                (first.x - center.x).abs() < 0.01 && first.y < center.y,
                "the top"
            );
            let quarter = bounds[dots / 4].center();
            assert!(quarter.x > center.x, "then clockwise, to the right");
            for pair in bounds
                .windows(2)
                .chain([&[bounds[dots - 1], bounds[0]][..]])
            {
                assert!(
                    pair[0].intersection(&pair[1]).is_none(),
                    "{size} {dots}: {pair:?}"
                );
            }
            for dot in &bounds {
                assert!(
                    dot.x >= center.x - size / 2.0 && dot.x + dot.width <= center.x + size / 2.0,
                    "inside the ring's size"
                );
            }
        }
    }
}
