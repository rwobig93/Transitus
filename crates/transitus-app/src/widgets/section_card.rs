//! A bordered block under a colored, centered title bar: one section of a settings-like page.
//! Layout only, it adds no focusable widget.

use iced::font::Weight;
use iced::widget::{Column, column, container, space, text};
use iced::{Element, Font, Length, Pixels};

use crate::style;

pub struct SectionCard<'a, M> {
    title: &'static str,
    body: Column<'a, M>,
}

impl<'a, M: 'a> SectionCard<'a, M> {
    pub fn new(title: &'static str) -> Self {
        Self {
            title,
            body: column![].spacing(style::SPACE_SM),
        }
    }

    pub fn push(mut self, element: impl Into<Element<'a, M>>) -> Self {
        self.body = self.body.push(element);
        self
    }

    #[cfg(test)]
    pub fn title(&self) -> &'static str {
        self.title
    }

    pub fn into_element(self) -> Element<'a, M> {
        let heading = text(self.title)
            .size(style::TEXT_TITLE)
            .line_height(Pixels(24.0))
            .font(Font {
                weight: Weight::Bold,
                ..Font::DEFAULT
            });
        let bar = container(heading)
            .center_x(Length::Fill)
            .padding([style::SPACE_SM, style::SPACE_MD])
            .style(style::card_title);
        let divider = container(space::horizontal())
            .width(Length::Fill)
            .height(style::BORDER)
            .style(style::card_divider);
        container(column![
            bar,
            divider,
            container(self.body).padding(style::SPACE_MD)
        ])
        .padding(style::BORDER)
        .width(Length::Fill)
        .style(style::card)
        .clip(true)
        .into()
    }
}
