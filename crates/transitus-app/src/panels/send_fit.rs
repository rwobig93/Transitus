//! The height rules of the Send to sessions text box: its default and limits in text lines, the
//! height a drag may give it, and the shrink that keeps the session rows below it on screen.
//!
//! [`EditorHeight`] is pure: the panel measures the room its drawer leaves and asks what to draw.
//! The height the user chose is never changed by a shrink, so it returns when the room does.

/// The text box's sizes for one font size and padding.
#[derive(Clone, Copy, Debug)]
pub struct EditorHeight {
    line: f32,
    padding: f32,
}

impl EditorHeight {
    /// Lines of text the box shows until the user resizes it.
    pub const DEFAULT_LINES: f32 = 3.0;
    /// Fewest lines a drag or a shrink leaves.
    pub const MIN_LINES: f32 = 1.0;
    /// Most lines a drag gives the box.
    pub const MAX_LINES: f32 = 20.0;
    /// iced's default line height, relative to the font size.
    pub const LINE_HEIGHT: f32 = 1.3;

    /// Sizes for text of `text_size` with `padding` around it inside the box.
    pub const fn new(text_size: f32, padding: f32) -> Self {
        Self {
            line: text_size * Self::LINE_HEIGHT,
            padding,
        }
    }

    /// The height of a box showing `lines` lines.
    pub fn for_lines(&self, lines: f32) -> f32 {
        lines * self.line + 2.0 * self.padding
    }

    pub fn min(&self) -> f32 {
        self.for_lines(Self::MIN_LINES)
    }

    pub fn max(&self) -> f32 {
        self.for_lines(Self::MAX_LINES)
    }

    /// `height` held between the fewest and the most lines.
    pub fn clamp(&self, height: f32) -> f32 {
        height.clamp(self.min(), self.max())
    }

    /// The height the user asked for: the saved one, else the default.
    pub fn wanted(&self, saved: Option<f32>) -> f32 {
        self.clamp(saved.unwrap_or_else(|| self.for_lines(Self::DEFAULT_LINES)))
    }

    /// The height to draw when only `room` is left for the box: the wanted height, shrunk to the
    /// room but never below one line.
    pub fn fit(&self, wanted: f32, room: f32) -> f32 {
        wanted.min(room).max(self.min())
    }

    /// The height a drag of `distance` (down is positive) gives a box that was `start` high when
    /// it began, kept within the fewest and most lines and within `room`.
    pub fn dragged(&self, start: f32, distance: f32, room: f32) -> f32 {
        self.fit(self.clamp(start + distance), room)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEIGHT: EditorHeight = EditorHeight::new(10.0, 2.0);

    /// One 13 px line and 4 px of padding.
    const LINE: f32 = 13.0 + 4.0;

    #[test]
    fn heights_count_lines_of_text_plus_the_padding_either_side() {
        assert_eq!(HEIGHT.min(), LINE);
        assert_eq!(HEIGHT.for_lines(3.0), 3.0 * 13.0 + 4.0);
        assert_eq!(HEIGHT.max(), 20.0 * 13.0 + 4.0);
    }

    #[test]
    fn nothing_saved_wants_three_lines_and_a_saved_height_is_kept_within_the_limits() {
        assert_eq!(HEIGHT.wanted(None), HEIGHT.for_lines(3.0));
        assert_eq!(HEIGHT.wanted(Some(100.0)), 100.0);
        assert_eq!(HEIGHT.wanted(Some(1.0)), HEIGHT.min());
        assert_eq!(HEIGHT.wanted(Some(1.0e6)), HEIGHT.max());
    }

    #[test]
    fn the_box_keeps_its_wanted_height_when_there_is_room() {
        let wanted = HEIGHT.wanted(Some(100.0));

        assert_eq!(HEIGHT.fit(wanted, 100.0), 100.0);
        assert_eq!(HEIGHT.fit(wanted, 500.0), 100.0);
    }

    #[test]
    fn the_box_shrinks_to_the_room_but_never_below_one_line() {
        let wanted = HEIGHT.wanted(Some(100.0));

        assert_eq!(HEIGHT.fit(wanted, 60.0), 60.0);
        assert_eq!(HEIGHT.fit(wanted, 5.0), HEIGHT.min());
        assert_eq!(HEIGHT.fit(wanted, -40.0), HEIGHT.min());
    }

    #[test]
    fn the_box_grows_back_to_the_wanted_height_as_the_room_grows() {
        let wanted = HEIGHT.wanted(Some(100.0));

        let heights = [40.0, 70.0, 100.0, 300.0].map(|room| HEIGHT.fit(wanted, room));

        assert_eq!(heights, [40.0, 70.0, 100.0, 100.0]);
    }

    #[test]
    fn a_drag_adds_its_distance_within_the_limits_and_the_room() {
        assert_eq!(HEIGHT.dragged(60.0, 30.0, 500.0), 90.0);
        assert_eq!(HEIGHT.dragged(60.0, -30.0, 500.0), 30.0);
        assert_eq!(
            HEIGHT.dragged(60.0, -500.0, 500.0),
            HEIGHT.min(),
            "below a line"
        );
        assert_eq!(
            HEIGHT.dragged(60.0, 1.0e6, 1.0e7),
            HEIGHT.max(),
            "past the most lines"
        );
        assert_eq!(
            HEIGHT.dragged(60.0, 100.0, 120.0),
            120.0,
            "no taller than the room"
        );
    }
}
