//! A transparent wrapper that reports a left or right button press inside it, whatever the
//! content did with the press.
//!
//! iced's `mouse_area` only sees presses that nothing inside it captured, and buttons, rows and
//! text inputs capture theirs. [`press_observer`] runs the wrapped widget first, then publishes
//! its message for a press over its bounds and leaves the event as the content left it. It draws
//! nothing and takes no focus.
//!
//! Over its bounds it also reports the idle pointer when the content reports none. A `stack` hides
//! the pointer from the layers under a child only when that child reports an interaction there,
//! so this keeps a backdrop under a panel from treating the panel as outside itself.

use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::widget::{Operation, Tree, Widget};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::{Element, Event, Length, Rectangle, Size, Theme, Vector, mouse};

/// Wraps `content` so a left or right button press over it publishes `message`.
pub fn press_observer<'a, Message, Renderer>(
    content: impl Into<Element<'a, Message, Theme, Renderer>>,
    message: Message,
) -> PressObserver<'a, Message, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    PressObserver {
        inner: content.into(),
        message,
    }
}

/// Builder for the wrapper. See the module docs.
pub struct PressObserver<'a, Message, Renderer = iced::Renderer> {
    inner: Element<'a, Message, Theme, Renderer>,
    message: Message,
}

impl<'a, Message, Renderer> From<PressObserver<'a, Message, Renderer>>
    for Element<'a, Message, Theme, Renderer>
where
    Message: Clone + 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    fn from(observer: PressObserver<'a, Message, Renderer>) -> Self {
        Element::new(observer)
    }
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for PressObserver<'_, Message, Renderer>
where
    Message: Clone,
    Renderer: iced::advanced::Renderer,
{
    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.inner)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(slice::from_ref(&self.inner));
    }

    fn size(&self) -> Size<Length> {
        self.inner.as_widget().size()
    }

    fn size_hint(&self) -> Size<Length> {
        self.inner.as_widget().size_hint()
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.inner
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
        self.inner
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
        self.inner.as_widget_mut().update(
            &mut tree.children[0],
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        );

        if matches!(
            event,
            Event::Mouse(mouse::Event::ButtonPressed(
                mouse::Button::Left | mouse::Button::Right
            ))
        ) && cursor.is_over(layout.bounds())
        {
            shell.publish(self.message.clone());
        }
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        self.inner.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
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
        let inner = self.inner.as_widget().mouse_interaction(
            &tree.children[0],
            layout,
            cursor,
            viewport,
            renderer,
        );
        if inner == mouse::Interaction::None && cursor.is_over(layout.bounds()) {
            mouse::Interaction::Idle
        } else {
            inner
        }
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        self.inner.as_widget_mut().overlay(
            &mut tree.children[0],
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

#[cfg(test)]
mod tests {
    use iced::Point;
    use iced::widget::{button, column, space};

    use super::*;
    use crate::widgets::key_button::test_support::{Recorder, Ui, build, send};

    #[derive(Clone, Debug, PartialEq)]
    enum Msg {
        Observed,
        Inner,
    }

    fn press() -> Event {
        Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))
    }

    /// A 100 px square holding a button at its top, inside the observer, above an empty strip.
    fn view() -> Ui<Msg> {
        let inside = column![
            button(space::horizontal().height(20.0)).on_press(Msg::Inner),
            space::horizontal().height(80.0)
        ]
        .width(100.0);
        let observed: Element<'static, Msg, Theme, Recorder> =
            press_observer(inside, Msg::Observed).into();
        build(column![observed, space::vertical()].into())
    }

    #[test]
    fn a_press_over_the_content_is_reported() {
        let mut ui = view();

        let messages = send(&mut ui, &[press()], Some(Point::new(10.0, 60.0)));

        assert_eq!(messages, [Msg::Observed]);
    }

    #[test]
    fn a_press_a_button_inside_captured_is_reported_too() {
        let mut ui = view();

        let messages = send(&mut ui, &[press()], Some(Point::new(10.0, 5.0)));

        assert_eq!(messages, [Msg::Observed]);
    }

    #[test]
    fn a_right_press_is_reported_but_a_middle_one_is_not() {
        let mut ui = view();
        let right = Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right));
        let middle = Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Middle));

        let messages = send(&mut ui, &[right], Some(Point::new(10.0, 60.0)));

        assert_eq!(messages, [Msg::Observed]);
        assert!(send(&mut ui, &[middle], Some(Point::new(10.0, 60.0))).is_empty());
    }

    #[test]
    fn a_press_elsewhere_is_not_reported() {
        let mut ui = view();

        assert!(send(&mut ui, &[press()], Some(Point::new(200.0, 60.0))).is_empty());
        assert!(send(&mut ui, &[press()], None).is_empty());
    }
}
