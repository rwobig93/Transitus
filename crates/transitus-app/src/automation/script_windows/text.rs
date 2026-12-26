//! The lines of text the script windows show next to their controls.

use iced::widget::text;
use iced::{Element, Length};

use crate::style;

/// Builds a line of text; it wraps.
pub struct ScriptText;

impl ScriptText {
    /// Secondary text that explains the control above it.
    pub fn note<'a, M: 'a>(content: String) -> Element<'a, M> {
        text(content)
            .size(style::TEXT_SM)
            .style(crate::theme::secondary_text)
            .width(Length::Fill)
            .wrapping(text::Wrapping::WordOrGlyph)
            .into()
    }

    /// Something that needs the user's attention.
    pub fn warning<'a, M: 'a>(content: String) -> Element<'a, M> {
        text(content)
            .size(style::TEXT_BASE)
            .style(text::danger)
            .width(Length::Fill)
            .wrapping(text::Wrapping::WordOrGlyph)
            .into()
    }
}
