//! One line of text that ends in an ellipsis when it does not fit.
//!
//! iced 0.14 cuts a text that does not wrap at the edge of whatever clips it, in the middle of a
//! glyph. [`elided_text`] is as wide as its text; offered less, it draws the longest prefix that
//! fits together with `…`, or nothing when not even the ellipsis fits. It reports what it draws
//! to widget operations.

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::text::{self as advanced_text, Paragraph as _};
use iced::advanced::widget::{Operation, Tree, Widget, tree};
use iced::widget::text::Style;
use iced::{Element, Font, Length, Point, Rectangle, Size, Theme, mouse};

use super::text_measure::TextMeasure;
use crate::style::TEXT_BASE;

const ELLIPSIS: char = '…';

/// `content` on one line, cut with an ellipsis where it does not fit.
pub fn elided_text(content: &str) -> ElidedText<'_> {
    ElidedText {
        content,
        size: TEXT_BASE,
        font: None,
        style: None,
    }
}

/// A text style, boxed so the builder can hold any closure.
type StyleFn<'a> = Box<dyn Fn(&Theme) -> Style + 'a>;

/// Builder for an elided line. See the module docs.
pub struct ElidedText<'a> {
    content: &'a str,
    size: f32,
    font: Option<Font>,
    style: Option<StyleFn<'a>>,
}

impl<'a> ElidedText<'a> {
    #[must_use]
    pub fn size(mut self, size: f32) -> Self {
        self.size = size;
        self
    }

    /// The font, instead of the renderer's default one.
    #[must_use]
    pub fn font(mut self, font: Font) -> Self {
        self.font = Some(font);
        self
    }

    #[must_use]
    pub fn style(mut self, style: impl Fn(&Theme) -> Style + 'a) -> Self {
        self.style = Some(Box::new(style));
        self
    }
}

/// The line as last laid out, kept so that only a change shapes the text again.
#[derive(Default)]
struct Fitted {
    content: String,
    size: f32,
    font: Option<Font>,
    max_width: f32,
    shown: String,
    bounds: Size,
}

/// The longest start of `content` that, with the ellipsis, is at most `max_width` wide: all of
/// `content` when that fits, nothing when the ellipsis alone does not.
fn fit(content: &str, max_width: f32, width: impl Fn(&str) -> f32) -> String {
    if width(content) <= max_width {
        return content.to_owned();
    }
    let cut = |end: usize| {
        let mut line = content[..end].to_owned();
        line.push(ELLIPSIS);
        line
    };
    let ends: Vec<usize> = content.char_indices().map(|(end, _)| end).collect();
    let fitting = ends.partition_point(|end| width(&cut(*end)) <= max_width);
    match fitting.checked_sub(1) {
        Some(last) => cut(ends[last]),
        None => String::new(),
    }
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for ElidedText<'_>
where
    Renderer: advanced_text::Renderer<Font = Font>,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<Fitted>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(Fitted::default())
    }

    fn size(&self) -> Size<Length> {
        Size::new(Length::Shrink, Length::Shrink)
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let fitted = tree.state.downcast_mut::<Fitted>();
        let max_width = limits.max().width;
        let font = self.font.unwrap_or_else(|| renderer.default_font());
        if fitted.content != self.content
            || fitted.size != self.size
            || fitted.font != Some(font)
            || fitted.max_width != max_width
        {
            let measure = TextMeasure::new(renderer).size(self.size).font(font);
            let shown = fit(self.content, max_width, |line| measure.width(line));
            let drawn =
                Renderer::Paragraph::with_text(measure.text(shown.as_str(), Size::INFINITE))
                    .min_bounds();
            *fitted = Fitted {
                content: self.content.to_owned(),
                size: self.size,
                font: Some(font),
                max_width,
                shown,
                bounds: drawn,
            };
        }
        layout::Node::new(limits.resolve(Length::Shrink, Length::Shrink, fitted.bounds))
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        _: &Renderer,
        operation: &mut dyn Operation,
    ) {
        let fitted = tree.state.downcast_ref::<Fitted>();
        operation.text(None, layout.bounds(), &fitted.shown);
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        defaults: &renderer::Style,
        layout: Layout<'_>,
        _: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let bounds = layout.bounds();
        let Some(clip) = bounds.intersection(viewport) else {
            return;
        };
        let fitted = tree.state.downcast_ref::<Fitted>();
        let color = self
            .style
            .as_ref()
            .and_then(|style| style(theme).color)
            .unwrap_or(defaults.text_color);
        let measure = TextMeasure::new(renderer)
            .size(self.size)
            .font(fitted.font.unwrap_or_else(|| renderer.default_font()));
        let line = measure.text(
            fitted.shown.clone(),
            Size::new(f32::INFINITY, bounds.height),
        );
        renderer.fill_text(line, Point::new(bounds.x, bounds.center_y()), color, clip);
    }
}

impl<'a, Message, Renderer> From<ElidedText<'a>> for Element<'a, Message, Theme, Renderer>
where
    Renderer: advanced_text::Renderer<Font = Font> + 'a,
{
    fn from(line: ElidedText<'a>) -> Self {
        Element::new(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::widgets::test_support::focus_probe::Probe;

    const LONG: &str = "a-rather-long-host-name.example.net";

    /// What `content` draws when it is offered `width`.
    fn drawn(content: &str, width: f32) -> String {
        let view: Element<'_, ()> = elided_text(content).into();
        Probe::sized(view, Size::new(width, 40.0)).texts().concat()
    }

    /// The width `drawn` takes.
    fn width_of(content: &str) -> f32 {
        let renderer = crate::widgets::test_support::renderer();
        TextMeasure::new(&renderer).width(content)
    }

    #[test]
    fn text_that_fits_is_unchanged() {
        assert_eq!(drawn(LONG, 2000.0), LONG);
        assert_eq!(drawn("", 100.0), "");
    }

    #[test]
    fn a_narrow_bound_ends_in_an_ellipsis_within_the_bound() {
        let shown = drawn(LONG, 120.0);

        let start = shown.strip_suffix(ELLIPSIS).expect("an ellipsis");
        assert!(LONG.starts_with(start) && !start.is_empty(), "{shown}");
        assert!(width_of(&shown) <= 120.0, "{shown}");
    }

    #[test]
    fn multibyte_text_is_cut_on_char_boundaries() {
        let name = "サーバー番号一二三四五六七八九十";
        for width in [30.0, 57.0, 90.0] {
            let shown = drawn(name, width);
            let start = shown.strip_suffix(ELLIPSIS).expect("an ellipsis");
            assert!(name.starts_with(start), "{shown}");
        }
    }

    #[test]
    fn a_bound_narrower_than_the_ellipsis_draws_nothing_outside() {
        assert_eq!(drawn(LONG, 2.0), "");
    }
}
