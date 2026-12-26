//! Measuring plain text the way the renderer lays it out, for widgets that size themselves to
//! their labels.

use iced::advanced::text::{
    self as advanced_text, Alignment, LineHeight, Paragraph as _, Shaping, Text, Wrapping,
};
use iced::alignment::Vertical;
use iced::{Pixels, Size};

use crate::style::TEXT_BASE;

/// Builds and measures single-line text in the renderer's default font.
pub struct TextMeasure<'a, Renderer: advanced_text::Renderer> {
    renderer: &'a Renderer,
    size: Pixels,
    font: Option<Renderer::Font>,
}

impl<'a, Renderer: advanced_text::Renderer> TextMeasure<'a, Renderer> {
    /// A measure at the base text size.
    pub fn new(renderer: &'a Renderer) -> Self {
        Self {
            renderer,
            size: Pixels(TEXT_BASE),
            font: None,
        }
    }

    /// The same measure at another text size.
    pub fn size(mut self, size: impl Into<Pixels>) -> Self {
        self.size = size.into();
        self
    }

    /// The same measure in another font than the default one.
    pub fn font(mut self, font: Renderer::Font) -> Self {
        self.font = Some(font);
        self
    }

    /// `content` as a text that does not wrap, within `bounds`.
    pub fn text<C>(&self, content: C, bounds: Size) -> Text<C, Renderer::Font> {
        Text {
            content,
            bounds,
            size: self.size,
            line_height: LineHeight::default(),
            font: self.font.unwrap_or_else(|| self.renderer.default_font()),
            align_x: Alignment::Left,
            align_y: Vertical::Center,
            shaping: Shaping::Advanced,
            wrapping: Wrapping::None,
        }
    }

    /// The width `content` takes on one line.
    pub fn width(&self, content: &str) -> f32 {
        Renderer::Paragraph::with_text(self.text(content, Size::INFINITE))
            .min_bounds()
            .width
    }
}
