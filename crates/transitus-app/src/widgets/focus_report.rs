//! A transparent wrapper that reports whether keyboard focus is anywhere inside it.
//!
//! [`focus_report`] wraps `content` and publishes `on_change(true)` once a focusable widget
//! inside it holds focus and `on_change(false)` once none does, checked after every event the
//! content handled. It draws nothing and changes no event, layout or operation.

use std::rc::Rc;
use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::widget::{Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::{Element, Event, Length, Rectangle, Size, Theme, Vector, mouse};

use super::key_hook::has_focus;

/// Wraps `content` so a change of keyboard focus into or out of it is published through
/// `on_change`.
pub fn focus_report<'a, Message, Renderer>(
    content: impl Into<Element<'a, Message, Theme, Renderer>>,
    on_change: impl Fn(bool) -> Message + 'a,
) -> Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    Element::new(FocusReport {
        content: content.into(),
        on_change: Rc::new(on_change),
    })
}

struct FocusReport<'a, Message, Renderer> {
    content: Element<'a, Message, Theme, Renderer>,
    on_change: Rc<dyn Fn(bool) -> Message + 'a>,
}

/// Whether the content had focus after the last event.
#[derive(Default)]
struct State {
    focused: bool,
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for FocusReport<'_, Message, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<State>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(State::default())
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
        let focused = has_focus(&mut self.content, &mut tree.children[0], layout, renderer);
        let state = tree.state.downcast_mut::<State>();
        if state.focused != focused {
            state.focused = focused;
            shell.publish((self.on_change)(focused));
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
        self.content.as_widget().draw(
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

#[cfg(test)]
mod tests {
    use iced::advanced::widget::Id;
    use iced::advanced::widget::operation::focusable;
    use iced::keyboard::key::Named;
    use iced::widget::{column, text_input};

    use super::*;
    use crate::widgets::key_button::test_support::{Recorder, build, key_event, run, send};

    #[derive(Clone, Debug, PartialEq)]
    enum Msg {
        Focus(bool),
        Typed(String),
    }

    fn view() -> Element<'static, Msg, Theme, Recorder> {
        let inside = text_input::<Msg, Theme, Recorder>("", "in")
            .id("in")
            .on_input(Msg::Typed);
        let outside = text_input::<Msg, Theme, Recorder>("", "out")
            .id("out")
            .on_input(Msg::Typed);
        column![focus_report(inside, Msg::Focus), outside].into()
    }

    #[test]
    fn focus_entering_and_leaving_the_content_is_published_once_each() {
        let mut ui = build(view());
        let ping = [key_event(false, Named::Shift, false)];
        assert!(send(&mut ui, &ping, None).is_empty(), "nothing focused yet");

        run(&mut ui, Box::new(focusable::focus::<()>(Id::new("in"))));
        assert_eq!(send(&mut ui, &ping, None), [Msg::Focus(true)]);
        assert!(send(&mut ui, &ping, None).is_empty(), "no repeat");

        run(&mut ui, Box::new(focusable::focus::<()>(Id::new("out"))));
        assert_eq!(send(&mut ui, &ping, None), [Msg::Focus(false)]);
    }
}
