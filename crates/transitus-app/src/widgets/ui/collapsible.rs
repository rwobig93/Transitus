//! A section whose body shows or hides under a header the user can focus and press.
#![allow(dead_code, reason = "the run result window uses it")]

use iced::widget::{self, column, container, row};
use iced::{Alignment, Element, Length, Padding};

use super::header::HEADING_FONT;
use super::{ButtonKind, Part};
use crate::style;
use crate::widgets::annotated::annotate;
use crate::widgets::icon::Icon;
use crate::widgets::key_button::key_button;

/// The body of a [`Collapsible`], built only while the section is expanded.
type Body<'a, M> = Box<dyn FnOnce() -> Element<'a, M> + 'a>;

/// A header (chevron, title, optional trailing control) that toggles a body. The header button
/// is one focusable; the trailing control sits outside it and keeps its own focus.
pub struct Collapsible<'a, M> {
    title: String,
    expanded: bool,
    on_toggle: M,
    trailing: Option<Element<'a, M>>,
    id: Option<widget::Id>,
    body: Option<Body<'a, M>>,
}

impl<'a, M: Clone + 'a> Collapsible<'a, M> {
    pub fn new(title: impl Into<String>, expanded: bool, on_toggle: M) -> Self {
        Self {
            title: title.into(),
            expanded,
            on_toggle,
            trailing: None,
            id: None,
            body: None,
        }
    }

    /// A control right of the header button, such as a Copy button.
    #[must_use]
    pub fn trailing(mut self, control: impl Into<Element<'a, M>>) -> Self {
        self.trailing = Some(control.into());
        self
    }

    /// The id of the header button.
    #[must_use]
    pub fn id(mut self, id: impl Into<widget::Id>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// The body, called only while the section is expanded.
    #[must_use]
    pub fn body(mut self, body: impl FnOnce() -> Element<'a, M> + 'a) -> Self {
        self.body = Some(Box::new(body));
        self
    }

    pub fn view(self) -> Element<'a, M> {
        let chevron = if self.expanded {
            Icon::ChevronDown
        } else {
            Icon::ChevronRight
        };
        let face = row![
            chevron.view(style::ICON_SM),
            widget::text(self.title.clone())
                .size(style::TEXT_HEADING)
                .font(HEADING_FONT)
        ]
        .spacing(style::SPACE_XS)
        .align_y(Alignment::Center);
        let mut toggle = key_button(face)
            .style(ButtonKind::Ghost.style())
            .width(Length::Fill)
            .on_press(self.on_toggle);
        if let Some(id) = self.id {
            toggle = toggle.id(id);
        }
        let header = row![toggle]
            .extend(self.trailing)
            .spacing(style::SPACE_SM)
            .align_y(Alignment::Center);
        let mut section = column![header].spacing(style::SPACE_XS);
        if let Some(body) = self.body.filter(|_| self.expanded) {
            section = section.push(container(body()).padding(Padding {
                left: style::SPACE_SM,
                ..Padding::ZERO
            }));
        }
        annotate(section, Part::Collapsible(self.title, self.expanded))
    }
}

impl<'a, M: Clone + 'a> From<Collapsible<'a, M>> for Element<'a, M> {
    fn from(collapsible: Collapsible<'a, M>) -> Self {
        collapsible.view()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use iced::advanced::widget::{Id, Operation};
    use iced::keyboard::key::Named;
    use iced::widget::text;
    use iced::{Point, Rectangle};

    use super::*;
    use crate::panels::focus_probe::Probe;
    use crate::widgets::annotated::probe::collect;

    /// Every text a view shows, in tree order.
    struct Texts(Vec<String>);

    impl Operation for Texts {
        fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
            self.0.push(text.to_owned());
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    fn texts(view: Element<'_, &'static str>) -> Vec<String> {
        let mut texts = Texts(Vec::new());
        Probe::new(view).operate(&mut texts);
        texts.0
    }

    fn glyph(icon: Icon) -> String {
        icon.glyph().to_string()
    }

    fn click() -> [iced::Event; 2] {
        [
            iced::Event::Mouse(iced::mouse::Event::ButtonPressed(iced::mouse::Button::Left)),
            iced::Event::Mouse(iced::mouse::Event::ButtonReleased(
                iced::mouse::Button::Left,
            )),
        ]
    }

    fn section<'a>(expanded: bool, built: &'a Cell<u32>) -> Collapsible<'a, &'static str> {
        Collapsible::new("Output", expanded, "toggle")
            .trailing(ButtonKind::Secondary.compact("Copy").on_press("copy"))
            .body(move || {
                built.set(built.get() + 1);
                text("body").into()
            })
    }

    #[test]
    fn a_collapsed_section_shows_header_and_trailing_and_never_builds_its_body() {
        let built = Cell::new(0);

        let view = section(false, &built).view();

        assert_eq!(built.get(), 0);
        assert_eq!(
            collect::<Part, &str>(section(false, &built).view()),
            [Part::Collapsible("Output".to_owned(), false)]
        );
        assert_eq!(
            texts(view),
            [glyph(Icon::ChevronRight), "Output".into(), "Copy".into()]
        );
    }

    #[test]
    fn an_expanded_section_shows_its_body_after_the_header() {
        let built = Cell::new(0);

        let view = section(true, &built).view();

        assert_eq!(built.get(), 1);
        assert_eq!(
            texts(view),
            [
                glyph(Icon::ChevronDown),
                "Output".into(),
                "Copy".into(),
                "body".into()
            ]
        );
        assert_eq!(
            collect::<Part, &str>(section(true, &built).view()),
            [Part::Collapsible("Output".to_owned(), true)]
        );
    }

    #[test]
    fn the_header_is_one_focusable_and_the_trailing_button_is_the_next() {
        let built = Cell::new(0);
        let mut window = Probe::new(section(true, &built).view());

        assert_eq!(
            window.activate_each(Named::Enter),
            [["toggle"], ["copy"]],
            "header first, then the trailing button"
        );
    }

    #[test]
    fn a_click_on_the_header_toggles_once() {
        let built = Cell::new(0);
        let mut window = Probe::new(section(false, &built).view());

        assert_eq!(window.send_at(&click(), Point::new(40.0, 14.0)), ["toggle"]);
    }
}
