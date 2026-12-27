//! A widget operation that scrolls the focused widget into view: moving the focus with Tab does
//! not scroll by itself.

use iced::advanced::widget::operation::scrollable::AbsoluteOffset;
use iced::advanced::widget::operation::{Focusable, Outcome, Scrollable};
use iced::advanced::widget::{Id, Operation};
use iced::{Rectangle, Task, Vector};

/// The space kept around the focused widget, room for its focus ring.
const MARGIN: f32 = 4.0;

/// Scrolls the scroll area around the focused widget until the widget is visible. Run it after
/// the operation that moved the focus.
pub fn task<M: Send + 'static>() -> Task<M> {
    iced::advanced::widget::operate(RevealFocused::default())
}

/// Focuses the widget with `id` like `operation::focus`, then scrolls it into view, as one task.
pub fn focus_task<M: Send + 'static>(id: Id) -> Task<M> {
    iced::advanced::widget::operate(FocusAndReveal(id))
}

/// Moves the focus to one widget and hands over to [`RevealFocused`].
struct FocusAndReveal(Id);

impl<T> Operation<T> for FocusAndReveal {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation<T>)) {
        operate(self);
    }

    fn focusable(&mut self, id: Option<&Id>, _: Rectangle, state: &mut dyn Focusable) {
        if id == Some(&self.0) {
            state.focus();
        } else {
            state.unfocus();
        }
    }

    fn finish(&self) -> Outcome<T> {
        Outcome::Chain(Box::new(RevealFocused::default()))
    }
}

/// The first pass: finds the focused widgets and how far their scroll areas have to move.
#[derive(Default)]
pub struct RevealFocused {
    /// The bounds and scroll translation of every scroll area met, in order.
    areas: Vec<(Rectangle, Vector)>,
    /// The area whose content is traversed next.
    entering: Option<usize>,
    /// The innermost area around what is visited now.
    inside: Option<usize>,
    moves: Vec<(usize, f32)>,
}

impl RevealFocused {
    /// How far `area` has to scroll to show `widget`, which is in layout coordinates.
    fn distance((bounds, translation): (Rectangle, Vector), widget: Rectangle) -> f32 {
        let top = bounds.y + translation.y;
        let above = widget.y - MARGIN - top;
        if above < 0.0 {
            above
        } else {
            // A widget taller than the area shows its top.
            let below = widget.y + widget.height + MARGIN - (top + bounds.height);
            below.clamp(0.0, above)
        }
    }
}

impl<T> Operation<T> for RevealFocused {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation<T>)) {
        let outer = self.inside;
        self.inside = self.entering.take().or(outer);
        operate(self);
        self.inside = outer;
    }

    fn scrollable(
        &mut self,
        _: Option<&Id>,
        bounds: Rectangle,
        _: Rectangle,
        translation: Vector,
        _: &mut dyn Scrollable,
    ) {
        // A scroll area traverses its content right after reporting itself.
        self.entering = Some(self.areas.len());
        self.areas.push((bounds, translation));
    }

    fn focusable(&mut self, _: Option<&Id>, bounds: Rectangle, state: &mut dyn Focusable) {
        if let Some(area) = self.inside
            && state.is_focused()
        {
            let distance = Self::distance(self.areas[area], bounds);
            if distance != 0.0 {
                self.moves.push((area, distance));
            }
        }
    }

    fn finish(&self) -> Outcome<T> {
        if self.moves.is_empty() {
            Outcome::None
        } else {
            Outcome::Chain(Box::new(ScrollAreas {
                moves: self.moves.clone(),
                seen: 0,
            }))
        }
    }
}

/// The second pass: scrolls the areas the first one named, counted in the same order.
struct ScrollAreas {
    moves: Vec<(usize, f32)>,
    seen: usize,
}

impl<T> Operation<T> for ScrollAreas {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation<T>)) {
        operate(self);
    }

    fn scrollable(
        &mut self,
        _: Option<&Id>,
        bounds: Rectangle,
        content_bounds: Rectangle,
        _: Vector,
        state: &mut dyn Scrollable,
    ) {
        if let Some(&(_, y)) = self.moves.iter().find(|(area, _)| *area == self.seen) {
            state.scroll_by(AbsoluteOffset { x: 0.0, y }, bounds, content_bounds);
        }
        self.seen += 1;
    }
}
