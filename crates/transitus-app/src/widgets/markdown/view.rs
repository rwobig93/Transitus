//! Drawing a [`MarkdownDoc`].

use iced::font::{Style, Weight};
use iced::widget::text::Wrapping;
use iced::widget::{column, container, rich_text, row, rule, space, span, text};
use iced::{Element, Font, Length, Theme};

use super::MarkdownDoc;
use super::document::{Block, BlockKind, SpanStyle};
use crate::style;
use crate::widgets::ui::ButtonKind;

pub struct MarkdownView;

impl MarkdownView {
    /// The indent of each list level below the first.
    const INDENT: f32 = 16.0;

    /// The document as a column of blocks, each followed by one button per accepted link;
    /// `on_link` makes the message a pressed link sends.
    pub fn view<'a, M: Clone + 'a>(
        doc: &MarkdownDoc,
        on_link: impl Fn(String) -> M,
    ) -> Element<'a, M> {
        let mut content = column![].spacing(style::SPACE_SM).width(Length::Fill);
        for block in doc.blocks() {
            content = content.push(Self::block(block));
            for link in &block.links {
                content = content
                    .push(ButtonKind::link(link.label.clone()).on_press(on_link(link.url.clone())));
            }
        }
        content.into()
    }

    fn block<'a, M: 'a>(block: &Block) -> Element<'a, M> {
        match &block.kind {
            BlockKind::Heading(_) => Self::text(block, style::TEXT_HEADING, Weight::Bold),
            BlockKind::Paragraph => Self::text(block, style::TEXT_BASE, Weight::Normal),
            BlockKind::Item { depth, marker } => row![
                space().width(Self::INDENT * depth.saturating_sub(1) as f32),
                text(marker.clone())
                    .size(style::TEXT_BASE)
                    .width(if marker.len() > 3 {
                        Length::Shrink
                    } else {
                        Length::Fixed(Self::INDENT)
                    }),
                Self::text(block, style::TEXT_BASE, Weight::Normal),
            ]
            .spacing(style::SPACE_XS)
            .into(),
            BlockKind::Code => {
                let code: String = block.spans.iter().map(|span| span.text.as_str()).collect();
                container(
                    text(code)
                        .size(style::TEXT_BASE)
                        .font(Font::MONOSPACE)
                        .wrapping(Wrapping::WordOrGlyph),
                )
                .padding(style::SPACE_SM)
                .width(Length::Fill)
                .style(style::card)
                .into()
            }
            BlockKind::Rule => rule::horizontal(style::BORDER).into(),
        }
    }

    /// The spans of `block` as one wrapped paragraph in the theme's text color.
    fn text<'a, M: 'a>(block: &Block, size: f32, weight: Weight) -> Element<'a, M> {
        let spans: Vec<_> = block
            .spans
            .iter()
            .map(|part| {
                let base = Font {
                    weight,
                    ..Font::DEFAULT
                };
                let font = match part.style {
                    SpanStyle::Text => base,
                    SpanStyle::Strong => Font {
                        weight: Weight::Bold,
                        ..base
                    },
                    SpanStyle::Emphasis => Font {
                        style: Style::Italic,
                        ..base
                    },
                    SpanStyle::Code => Font::MONOSPACE,
                };
                span(part.text.clone()).font(font)
            })
            .collect();
        rich_text::<(), M, Theme, iced::Renderer>(spans)
            .size(size)
            .width(Length::Fill)
            .wrapping(Wrapping::WordOrGlyph)
            .into()
    }
}
