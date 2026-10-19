//! A row that paints a style under its content that depends on whether the pointer is over it.
//!
//! [`hover_row`] wraps any element and a `(theme, hovered)` style closure. The style (background,
//! border, shadow and text color) is drawn under the content, so a list row can take the hover
//! fill while the pointer rests on it without any message round trip. The wrapper is transparent
//! to everything else: it lays out exactly as its content, passes every event, operation and
//! cursor query through untouched and captures nothing, so a `mouse_area` around or inside it
//! keeps its presses, drags and double clicks.
//!
//! The hovered flag is read from the cursor at draw time. The widget remembers the last value it
//! saw and asks for a redraw when an event flips it, so the fill follows the pointer.

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::widget::{Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::widget::container;
use iced::{Element, Event, Length, Rectangle, Size, Theme, Vector, mouse};
use std::slice;

use crate::style;

/// The style of a row: the plain hover case of [`style::row`] when `hovered`, none otherwise.
type Look<'a> = Box<dyn Fn(&Theme, bool) -> container::Style + 'a>;

/// `content` over the plain hover fill of [`style::row`].
pub fn hover_row<'a, Message, Renderer>(
    content: impl Into<Element<'a, Message, Theme, Renderer>>,
) -> HoverRow<'a, Message, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    HoverRow {
        content: content.into(),
        look: Box::new(style::row),
    }
}

/// A [`hover_row`] under construction.
pub struct HoverRow<'a, Message, Renderer = iced::Renderer> {
    content: Element<'a, Message, Theme, Renderer>,
    look: Look<'a>,
}

impl<'a, Message, Renderer> HoverRow<'a, Message, Renderer> {
    /// Replaces the style, so a caller can put its own selected or drop colors above the hover
    /// fill.
    pub fn style(mut self, look: impl Fn(&Theme, bool) -> container::Style + 'a) -> Self {
        self.look = Box::new(look);
        self
    }
}

/// The last hovered flag the widget saw.
#[derive(Default)]
struct Hover(bool);

impl<Message, Renderer> Widget<Message, Theme, Renderer> for HoverRow<'_, Message, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<Hover>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(Hover::default())
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(slice::from_ref(&self.content));
    }

    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
    }

    fn size_hint(&self) -> Size<Length> {
        self.content.as_widget().size_hint()
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits)
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
        self.content
            .as_widget_mut()
            .operate(&mut tree.children[0], layout, renderer, operation);
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        self.content.as_widget_mut().update(
            &mut tree.children[0],
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        );
        let hovered = cursor.is_over(layout.bounds());
        let seen = tree.state.downcast_mut::<Hover>();
        if seen.0 != hovered {
            seen.0 = hovered;
            shell.request_redraw();
        }
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        inherited: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let bounds = layout.bounds();
        let look = (self.look)(theme, cursor.is_over(bounds));
        container::draw_background(renderer, &look, bounds);
        self.content.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            &renderer::Style {
                text_color: look.text_color.unwrap_or(inherited.text_color),
            },
            layout,
            cursor,
            viewport,
        );
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.content.as_widget().mouse_interaction(
            &tree.children[0],
            layout,
            cursor,
            viewport,
            renderer,
        )
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        self.content.as_widget_mut().overlay(
            &mut tree.children[0],
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

impl<'a, Message, Renderer> From<HoverRow<'a, Message, Renderer>>
    for Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    fn from(row: HoverRow<'a, Message, Renderer>) -> Self {
        Element::new(row)
    }
}

#[cfg(test)]
mod tests {
    use iced::widget::{container, mouse_area, text};
    use iced::{Background, Color, Point, Size, mouse};

    use super::*;
    use crate::panels::row_cues::paint::{pointer_events, render_with_pointer, rgb8};
    use crate::theme::{Derived, ThemeCatalog};

    const SIZE: Size<u32> = Size::new(200, 24);
    const IN_ROW: Point = Point::new(100.0, 12.0);

    fn row<'a, M: 'a>() -> HoverRow<'a, M> {
        hover_row(container(text("row")).width(Length::Fill).height(24.0))
    }

    fn corner<'a, M: 'a>(
        view: impl Into<Element<'a, M>>,
        theme: &Theme,
        pointer: Option<Point>,
    ) -> [u8; 3] {
        let image = render_with_pointer(
            view.into(),
            theme,
            SIZE,
            1.0,
            theme.palette().background,
            pointer,
        );
        image.rgb(190, 12)
    }

    #[test]
    fn the_row_is_filled_while_the_pointer_is_over_it_and_not_away() {
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let page = rgb8(theme.palette().background);

            let over = corner::<()>(row(), &theme, Some(IN_ROW));
            let away = corner::<()>(row(), &theme, Some(Point::new(100.0, 60.0)));
            let none = corner::<()>(row(), &theme, None);

            assert_eq!(over, rgb8(Derived::hover_fill(&theme)), "{}", app_theme.id);
            assert_eq!(away, page, "{}: pointer elsewhere", app_theme.id);
            assert_eq!(none, page, "{}: no pointer", app_theme.id);
        }
    }

    #[test]
    fn a_custom_style_receives_the_hovered_flag() {
        let theme = ThemeCatalog::builtin().themes()[0].iced();
        let look = |_: &Theme, hovered| container::Style {
            background: Some(Background::Color(if hovered {
                Color::from_rgb8(200, 0, 0)
            } else {
                Color::from_rgb8(0, 0, 200)
            })),
            ..container::Style::default()
        };

        let over = corner::<()>(row().style(look), &theme, Some(IN_ROW));
        let away = corner::<()>(row().style(look), &theme, None);

        assert_eq!(over, [200, 0, 0]);
        assert_eq!(away, [0, 0, 200]);
    }

    #[test]
    fn a_press_reaches_a_mouse_area_inside_the_row() {
        let press = iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
        let view = hover_row(
            mouse_area(container(text("row")).width(Length::Fill).height(24.0)).on_press("pressed"),
        );

        let (messages, _) = pointer_events(view.into(), SIZE, IN_ROW, &[press]);

        assert_eq!(messages, ["pressed"]);
    }

    #[test]
    fn a_press_reaches_a_mouse_area_around_the_row() {
        let press = iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
        let view = mouse_area(row()).on_press("pressed");

        let (messages, _) = pointer_events(view.into(), SIZE, IN_ROW, &[press]);

        assert_eq!(messages, ["pressed"]);
    }

    #[test]
    fn entering_the_row_asks_for_a_redraw_and_moving_elsewhere_does_not() {
        let moved = |at| iced::Event::Mouse(mouse::Event::CursorMoved { position: at });
        let outside = Point::new(100.0, 60.0);

        let (_, entered) = pointer_events::<()>(row().into(), SIZE, IN_ROW, &[moved(IN_ROW)]);
        let (_, elsewhere) = pointer_events::<()>(row().into(), SIZE, outside, &[moved(outside)]);

        assert!(entered);
        assert!(!elsewhere);
    }
}
