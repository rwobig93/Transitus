//! Line numbers of the text view: the gutter and the scroll model that goes with it.
//!
//! The text editor scrolls itself and does not tell anyone where it is, so a gutter beside it
//! cannot follow. With numbers on, the editor is instead given the height of the whole document
//! and sits next to the gutter in one scrollable, which then does all the scrolling. That needs
//! every row to be one line high, so the numbered view never wraps. Like the hex view, the
//! gutter draws only the rows in view and uses spacers for the rest. The gutter is laid over the
//! text and shifted by the horizontal offset, so it stays at the left edge of the view while the
//! text scrolls sideways under it.

use std::ops::Range;

use iced::widget::scrollable::{AbsoluteOffset, Viewport};
use iced::widget::text::{Alignment as TextAlignment, LineHeight, Wrapping};
use iced::widget::text_editor::{Action, Content, Motion};
use iced::widget::{column, container, space, stack, text};
use iced::{Element, Font, Length, Padding, Pixels};

use super::CHAR_WIDTH;
use crate::style;
use crate::theme;

/// Rows drawn beyond each edge of the viewport, so a scroll step shows no gap.
const OVERSCAN: usize = 24;
/// The viewport height assumed until the scrollable reports one, and the least ever assumed
/// (the window may have grown since the last scroll event).
const MIN_VIEWPORT: f32 = 1600.0;
/// The editor's padding above its first row and below its last.
const PADDING: f32 = style::SPACE_SM;
/// The most lines that get numbers. Scroll offsets and row positions are `f32`, which counts whole
/// pixels only up to 2^24; at this many rows the text is about 9.5 million pixels high.
pub const MAX_NUMBERED_LINES: usize = 500_000;

/// Height of one row of the text: the editor's own line height.
pub fn row_height() -> f32 {
    LineHeight::default()
        .to_absolute(Pixels(style::TEXT_BASE))
        .0
}

/// Where the numbered text view is scrolled to, as last reported.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct TextScroll {
    top: f32,
    height: f32,
    /// How far the view is scrolled to the right.
    x: f32,
}

impl TextScroll {
    pub fn new(top: f32, height: f32) -> Self {
        Self {
            top,
            height,
            x: 0.0,
        }
    }

    pub fn of(viewport: Viewport) -> Self {
        let offset = viewport.absolute_offset();
        Self::new(offset.y, viewport.bounds().height).scrolled_right(offset.x)
    }

    /// The same view after scrolling `x` to the right.
    pub fn scrolled_right(self, x: f32) -> Self {
        Self { x, ..self }
    }

    /// The rows to draw out of `total`: those in view plus the overscan.
    pub fn visible(self, total: usize) -> Range<usize> {
        let row = row_height();
        let top = self.top.max(0.0);
        let first = (top / row) as usize;
        let last = ((top + self.height.max(MIN_VIEWPORT)) / row).ceil() as usize;
        first.saturating_sub(OVERSCAN).min(total)..last.saturating_add(OVERSCAN).min(total)
    }

    /// The whole rows that fit in the view, the step of Page Up and Page Down.
    pub fn page_rows(self) -> usize {
        ((self.height / row_height()) as usize)
            .saturating_sub(1)
            .max(1)
    }

    /// The first row that is scrolled out of view above.
    pub fn rows_above(self) -> usize {
        (self.top.max(0.0) / row_height()) as usize
    }

    /// The offset to scroll to so that row `line` is in view, `None` when it already is. Before
    /// the view reports its size the row is put at the top.
    pub fn follow(self, line: usize) -> Option<f32> {
        let row = row_height();
        let start = PADDING + line as f32 * row;
        let end = start + row;
        if self.height <= 0.0 || start < self.top {
            Some((start - PADDING).max(0.0))
        } else if end + PADDING > self.top + self.height {
            Some((end + PADDING - self.height).max(0.0))
        } else {
            None
        }
    }

    /// The same view after scrolling to `top`.
    pub fn scrolled_to(self, top: f32) -> Self {
        Self { top, ..self }
    }

    /// Performs `action` on `content` for a view that does not scroll by itself: Page Up and
    /// Page Down move by the rows in view, not by the whole document.
    pub fn perform(self, content: &mut Content, action: Action) {
        let (motion, select) = match action {
            Action::Move(motion) => (motion, false),
            Action::Select(motion) => (motion, true),
            other => return content.perform(other),
        };
        let step = match motion {
            Motion::PageUp => Motion::Up,
            Motion::PageDown => Motion::Down,
            _ => return content.perform(action),
        };
        for _ in 0..self.page_rows() {
            content.perform(if select {
                Action::Select(step)
            } else {
                Action::Move(step)
            });
        }
    }

    /// The offset a wheel step of `lines` rows moves the view by.
    pub fn wheel(lines: i32) -> AbsoluteOffset {
        AbsoluteOffset {
            x: 0.0,
            y: lines as f32 * row_height(),
        }
    }
}

/// The numbers of a document of `lines` lines.
pub struct Gutter {
    lines: usize,
}

impl Gutter {
    pub fn new(lines: usize) -> Self {
        Self { lines }
    }

    /// Digits of the last line number.
    pub fn digits(&self) -> usize {
        self.lines.max(1).ilog10() as usize + 1
    }

    pub fn width(&self) -> f32 {
        self.digits() as f32 * style::TEXT_BASE * CHAR_WIDTH + 2.0 * style::SPACE_SM
    }

    /// The height of the whole text, which the editor is given so that it never scrolls itself.
    pub fn content_height(&self) -> f32 {
        self.lines as f32 * row_height() + 2.0 * PADDING
    }

    /// The numbers of `rows` (counted from 0), one per line, right-aligned to the last number.
    pub fn text(&self, rows: Range<usize>) -> String {
        let digits = self.digits();
        let mut out = String::with_capacity(rows.len() * (digits + 1));
        for row in rows {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&format!("{:>digits$}", row + 1));
        }
        out
    }

    /// `editor` with the gutter laid over its left edge, held at the left edge of the view
    /// whatever `scroll` has moved sideways. The editor leaves room for the gutter at its left.
    pub fn beside<'a, M: 'a>(
        &self,
        editor: impl Into<Element<'a, M>>,
        scroll: TextScroll,
    ) -> Element<'a, M> {
        let pinned = container(self.view(scroll))
            .padding(Padding {
                left: scroll.x.max(0.0),
                ..Padding::ZERO
            })
            .style(|theme: &iced::Theme| {
                container::Style::default().background(theme.palette().background)
            });
        stack![
            container(editor).padding(Padding {
                left: self.width(),
                ..Padding::ZERO
            }),
            pinned
        ]
        .into()
    }

    /// The gutter for the rows `scroll` has in view, as tall as the whole text.
    fn view<'a, M: 'a>(&self, scroll: TextScroll) -> Element<'a, M> {
        let row = row_height();
        let rows = scroll.visible(self.lines);
        column![
            space().height(PADDING + rows.start as f32 * row),
            text(self.text(rows.clone()))
                .font(Font::MONOSPACE)
                .size(style::TEXT_BASE)
                .line_height(LineHeight::Absolute(Pixels(row)))
                .wrapping(Wrapping::None)
                .align_x(TextAlignment::Right)
                .width(self.width() - style::SPACE_SM)
                .height(rows.len() as f32 * row)
                .style(theme::secondary_text),
            space().height((self.lines - rows.end) as f32 * row + PADDING),
        ]
        .width(Length::Fixed(self.width()))
        .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_right_aligned_to_the_widest() {
        let three = Gutter::new(3);
        assert_eq!(three.digits(), 1);
        assert_eq!(three.text(0..3), "1\n2\n3");

        let thousand = Gutter::new(1000);
        assert_eq!(thousand.digits(), 4);
        assert_eq!(thousand.text(0..2), "   1\n   2");
        assert_eq!(thousand.text(998..1000), " 999\n1000");
        assert!(thousand.width() > three.width());
        assert_eq!(Gutter::new(0).digits(), 1);
        assert_eq!(Gutter::new(9).digits(), 1);
        assert_eq!(Gutter::new(10).digits(), 2);
    }

    #[test]
    fn the_gutter_is_as_tall_as_the_text_whatever_is_drawn() {
        let gutter = Gutter::new(100_000);
        let row = row_height();
        for top in [0.0, row * 50_000.0, row * 1.0e9] {
            let rows = TextScroll::new(top, 700.0).visible(100_000);
            let drawn = PADDING * 2.0
                + rows.start as f32 * row
                + rows.len() as f32 * row
                + (100_000 - rows.end) as f32 * row;
            assert!((drawn - gutter.content_height()).abs() < 1.0, "{top}");
        }
        assert_eq!(TextScroll::default().visible(3), 0..3);
    }

    #[test]
    fn only_the_rows_in_view_and_the_overscan_are_drawn() {
        let row = row_height();
        let middle = TextScroll::new(row * 10_000.0, 700.0).visible(100_000);
        assert!(middle.start <= 10_000 && 10_000 - middle.start <= OVERSCAN);
        assert!(middle.end >= 10_000 + (MIN_VIEWPORT / row) as usize);
        assert_eq!(
            TextScroll::new(row * 1.0e9, 700.0).visible(100_000),
            100_000..100_000
        );
    }

    #[test]
    fn a_row_out_of_view_is_scrolled_to_and_one_in_view_is_left_alone() {
        let row = row_height();
        let view = TextScroll::new(row * 100.0, row * 20.0);
        assert_eq!(view.follow(105), None);
        let above = view.follow(50).expect("above");
        assert!((above - row * 50.0).abs() < 0.01);
        let below = view.follow(150).expect("below");
        assert!(below > view.top);
        assert!(
            view.scrolled_to(below)
                .follow(150)
                .is_none_or(|y| (y - below).abs() < 0.01)
        );
        assert_eq!(TextScroll::default().follow(0), Some(0.0));
        assert!(TextScroll::default().follow(9).is_some_and(|y| y > 0.0));
    }

    #[test]
    fn every_numbered_row_has_an_exact_position() {
        let tallest = row_height() * MAX_NUMBERED_LINES as f32 + 2.0 * PADDING;
        assert!(tallest < 16_777_216.0, "{tallest}");
        assert_eq!(Gutter::new(MAX_NUMBERED_LINES).content_height(), tallest);
    }

    #[test]
    fn the_sideways_offset_survives_following_a_row() {
        let view = TextScroll::new(10.0, 700.0).scrolled_right(120.0);
        assert_eq!(view.x, 120.0);
        assert_eq!(view.scrolled_to(50.0).x, 120.0);
        assert_eq!(view.scrolled_to(50.0).top, 50.0);
        assert_eq!(TextScroll::new(10.0, 700.0).x, 0.0);
    }

    #[test]
    fn a_page_is_the_rows_in_view_less_one() {
        assert_eq!(TextScroll::new(0.0, row_height() * 21.0).page_rows(), 20);
        assert_eq!(TextScroll::default().page_rows(), 1);
    }
}
