//! A read-only text box with a scroll bar and a grip under it that resizes its height.
//!
//! iced's `text_editor` scrolls on the wheel but draws no bar, so the text is laid out at its full
//! height inside a scrollable instead. An editor given unbounded height neither scrolls itself nor
//! swallows the wheel, so the scrollable gets it, while selecting and copying keep working. The
//! height lives in a [`ResizableHeight`] the owner keeps with its window state; it is not saved.

use iced::widget::{column, container, text_editor};
use iced::{Element, Font, Length};

use super::readonly_text::ReadonlyText;
use super::resize_grip::resize_grip;
use crate::style;

/// A resizable box shows at least this many lines.
const MIN_LINES: f32 = 3.0;
/// The height of a line of text, as the editor lays it out.
const LINE_HEIGHT: f32 = style::TEXT_BASE * 1.4;

/// The height the user dragged a [`resizable_text`] box to.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct ResizableHeight {
    dragged: Option<f32>,
    /// The height when the running drag began.
    origin: Option<f32>,
}

impl ResizableHeight {
    /// The shortest a box gets: about three lines.
    pub const MIN: f32 = MIN_LINES * LINE_HEIGHT + 2.0 * style::SPACE_SM;
    /// The tallest a box gets, beyond any window.
    pub const MAX: f32 = 2000.0;

    /// The height to draw: the dragged one, else `default`, kept within the bounds.
    pub fn shown(&self, default: f32) -> f32 {
        self.dragged.unwrap_or(default).clamp(Self::MIN, Self::MAX)
    }

    /// The grip has moved `delta` pixels since the press; `default` is the height shown while
    /// the box was never dragged.
    pub fn drag(&mut self, delta: f32, default: f32) {
        let origin = *self.origin.get_or_insert(self.shown(default));
        self.dragged = Some((origin + delta).clamp(Self::MIN, Self::MAX));
    }

    /// The drag is over.
    pub fn end(&mut self) {
        self.origin = None;
    }
}

/// `shown` in a scrollable box `height` tall with a resize grip under it. `on_resizing` makes the
/// message of a drag by so many pixels since the press, `on_resized` the one of its end.
pub fn resizable_text<'a, M: Clone + 'a>(
    shown: &'a ReadonlyText,
    height: f32,
    font: Font,
    on_action: impl Fn(text_editor::Action) -> M + 'a,
    on_resizing: impl Fn(f32) -> M + 'a,
    on_resized: M,
) -> Element<'a, M> {
    // The container drops the scrollable's minimum height, so a short text is not taller than its box.
    let text = container(shown.view_with(on_action, Length::Shrink, font)).width(Length::Fill);
    let body = style::scroll(text)
        .width(Length::Fill)
        .height(Length::Fixed(height));
    column![body, resize_grip(on_resizing, on_resized)].into()
}

#[cfg(test)]
mod tests {
    use iced::advanced::widget::Operation;
    use iced::{Rectangle, Size, Vector};

    use super::*;
    use crate::widgets::test_support::focus_probe::Probe;

    #[derive(Clone, Debug, PartialEq)]
    enum Seen {
        Action,
        Resizing(f32),
        Resized,
    }

    /// The bounds of the visible part and of the whole content of the first scrollable.
    #[derive(Default)]
    struct Scrolls(Option<(Rectangle, Rectangle)>);

    impl Operation for Scrolls {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }

        fn scrollable(
            &mut self,
            _: Option<&iced::advanced::widget::Id>,
            bounds: Rectangle,
            content: Rectangle,
            _: Vector,
            _: &mut dyn iced::advanced::widget::operation::Scrollable,
        ) {
            self.0.get_or_insert((bounds, content));
        }
    }

    fn scrolls(text: &str, height: f32) -> (Rectangle, Rectangle) {
        let mut shown = ReadonlyText::default();
        shown.set_text(text.to_owned());
        let view = resizable_text(
            &shown,
            height,
            Font::MONOSPACE,
            |_| Seen::Action,
            Seen::Resizing,
            Seen::Resized,
        );
        let mut probe = Probe::sized(view, Size::new(300.0, 600.0));
        let mut found = Scrolls::default();
        probe.operate(&mut found);
        found.0.expect("the text sits in a scrollable")
    }

    #[test]
    fn long_text_overflows_its_box_so_the_scroll_bar_shows() {
        let text = (0..100).map(|n| format!("line {n}\n")).collect::<String>();

        let (visible, content) = scrolls(&text, 150.0);

        assert_eq!(visible.height, 150.0);
        assert!(content.height > visible.height * 4.0);
    }

    #[test]
    fn short_text_fits_its_box() {
        let (visible, content) = scrolls("one line", 150.0);

        assert!(
            content.height <= visible.height,
            "{content:?} in {visible:?}"
        );
    }

    #[test]
    fn a_drag_changes_the_height_within_the_bounds() {
        let mut height = ResizableHeight::default();
        assert_eq!(height.shown(200.0), 200.0);

        height.drag(50.0, 200.0);
        assert_eq!(height.shown(200.0), 250.0);
        height.drag(-30.0, 200.0);
        assert_eq!(height.shown(200.0), 170.0, "measured from the press");
        height.end();

        height.drag(-1000.0, 200.0);
        assert_eq!(height.shown(200.0), ResizableHeight::MIN);
        height.end();
        height.drag(10_000.0, 200.0);
        assert_eq!(height.shown(200.0), ResizableHeight::MAX);
    }

    #[test]
    fn a_new_drag_starts_from_the_height_the_last_one_left() {
        let mut height = ResizableHeight::default();
        height.drag(40.0, 200.0);
        height.end();

        height.drag(10.0, 200.0);

        assert_eq!(height.shown(200.0), 250.0);
    }

    #[test]
    fn a_fresh_height_is_not_kept_from_another_window() {
        let mut dragged = ResizableHeight::default();
        dragged.drag(40.0, 200.0);

        assert_eq!(ResizableHeight::default().shown(200.0), 200.0);
    }
}
