//! Finding a row of the page and scrolling it into view.

use super::*;

/// Finds a row of the page, then hands over to [`ScrollToRow`].
pub(super) struct FindRow {
    row: Id,
    content_top: Option<f32>,
    row_top: Option<f32>,
}

impl FindRow {
    pub(super) fn new(row: Id) -> Self {
        Self {
            row,
            content_top: None,
            row_top: None,
        }
    }
}

impl<T: 'static> Operation<T> for FindRow {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation<T>)) {
        operate(self);
    }

    fn scrollable(
        &mut self,
        id: Option<&Id>,
        _: Rectangle,
        content_bounds: Rectangle,
        _: Vector,
        _: &mut dyn Scrollable,
    ) {
        if id == Some(&SCROLL_ID) {
            self.content_top = Some(content_bounds.y);
        }
    }

    fn container(&mut self, id: Option<&Id>, bounds: Rectangle) {
        if id == Some(&self.row) {
            self.row_top = Some(bounds.y);
        }
    }

    fn finish(&self) -> Outcome<T> {
        match (self.content_top, self.row_top) {
            (Some(content), Some(row)) => Outcome::Chain(Box::new(ScrollToRow {
                row: self.row.clone(),
                offset: (row - content - style::SPACE_MD).max(0.0),
                inside: false,
                entering: false,
                focused: false,
            })),
            _ => Outcome::None,
        }
    }
}

/// Scrolls the page to `offset` and moves the keyboard focus to the first control of a row.
pub(super) struct ScrollToRow {
    row: Id,
    offset: f32,
    inside: bool,
    /// Set by the row's container, whose children are visited next.
    entering: bool,
    focused: bool,
}

impl<T: 'static> Operation<T> for ScrollToRow {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation<T>)) {
        if std::mem::take(&mut self.entering) {
            let outer = std::mem::replace(&mut self.inside, true);
            operate(self);
            self.inside = outer;
        } else {
            operate(self);
        }
    }

    fn scrollable(
        &mut self,
        id: Option<&Id>,
        _: Rectangle,
        _: Rectangle,
        _: Vector,
        state: &mut dyn Scrollable,
    ) {
        if id == Some(&SCROLL_ID) {
            state.scroll_to(AbsoluteOffset {
                x: None,
                y: Some(self.offset),
            });
        }
    }

    fn container(&mut self, id: Option<&Id>, _: Rectangle) {
        self.entering = id == Some(&self.row);
    }

    fn focusable(&mut self, _: Option<&Id>, _: Rectangle, state: &mut dyn Focusable) {
        if self.inside && !self.focused {
            state.focus();
            self.focused = true;
        } else {
            state.unfocus();
        }
    }
}
