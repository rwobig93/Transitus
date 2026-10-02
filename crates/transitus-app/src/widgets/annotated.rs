//! A transparent wrapper that tells widget operations what its content means (plan item 12-52).
//!
//! iced 0.14 has no accessibility tree, so the state a view shows (this tab is the selected
//! one) lives only in how it draws. [`annotate`] wraps a view in a widget that lays out, draws
//! and handles events exactly like the content and, when an operation visits it, reports a
//! payload through `Operation::custom`. The payload is the single, typed source of the state, so
//! a test reads it back with `probe::collect` from a real `view()` and fails when the call that
//! adds it is removed. A future AccessKit integration (upstream issue iced-rs/iced#552) can read
//! the same payloads.

use std::any::Any;

use iced::advanced::layout::{self, Layout};
use iced::advanced::widget::{Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay, renderer};
use iced::{Element, Event, Length, Rectangle, Size, Theme, Vector, mouse};

/// Wraps `content` so operations can read `payload` from it.
pub fn annotate<'a, Message, Renderer, T>(
    content: impl Into<Element<'a, Message, Theme, Renderer>>,
    payload: T,
) -> Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: iced::advanced::Renderer + 'a,
    T: Any + Clone + 'a,
{
    Element::new(Annotated {
        content: content.into(),
        payload,
    })
}

struct Annotated<'a, Message, Renderer, T> {
    content: Element<'a, Message, Theme, Renderer>,
    payload: T,
}

impl<Message, Renderer, T> Widget<Message, Theme, Renderer> for Annotated<'_, Message, Renderer, T>
where
    Renderer: iced::advanced::Renderer,
    T: Any + Clone,
{
    fn tag(&self) -> tree::Tag {
        self.content.as_widget().tag()
    }

    fn state(&self) -> tree::State {
        self.content.as_widget().state()
    }

    fn children(&self) -> Vec<Tree> {
        self.content.as_widget().children()
    }

    fn diff(&self, tree: &mut Tree) {
        self.content.as_widget().diff(tree);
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
        self.content.as_widget_mut().layout(tree, renderer, limits)
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
        let mut payload = self.payload.clone();
        operation.custom(None, layout.bounds(), &mut payload);
        self.content
            .as_widget_mut()
            .operate(tree, layout, renderer, operation);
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
            tree, event, layout, cursor, renderer, clipboard, shell, viewport,
        );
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
        self.content
            .as_widget()
            .draw(tree, renderer, theme, style, layout, cursor, viewport);
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.content
            .as_widget()
            .mouse_interaction(tree, layout, cursor, viewport, renderer)
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        self.content
            .as_widget_mut()
            .overlay(tree, layout, renderer, viewport, translation)
    }
}

/// Test helpers that read the payloads of a built view.
#[cfg(test)]
pub(crate) mod probe {
    use std::any::Any;
    use std::marker::PhantomData;

    use iced::advanced::widget::{Id, Operation};
    use iced::{Element, Rectangle, Theme};

    use crate::panels::focus_probe::Probe;

    struct Collect<T> {
        found: Vec<T>,
        kind: PhantomData<fn() -> T>,
    }

    impl<T: Any + Clone + Send> Operation for Collect<T> {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }

        fn custom(&mut self, _: Option<&Id>, _: Rectangle, state: &mut dyn Any) {
            if let Some(found) = state.downcast_ref::<T>() {
                self.found.push(found.clone());
            }
        }
    }

    /// Builds `view` on the headless renderer and returns every `T` payload in it, in tree
    /// order.
    pub fn collect<T: Any + Clone + Send, Message: 'static>(
        view: Element<'_, Message, Theme, iced::Renderer>,
    ) -> Vec<T> {
        let mut collect = Collect {
            found: Vec::new(),
            kind: PhantomData,
        };
        Probe::new(view).operate(&mut collect);
        collect.found
    }
}

#[cfg(test)]
mod tests {
    use iced::widget::{column, container, text};

    use super::probe::collect;
    use super::*;

    type View = Element<'static, (), Theme, iced::Renderer>;

    #[derive(Clone, Debug, PartialEq)]
    struct Tag(&'static str);

    #[test]
    fn a_view_reports_the_payload_of_every_annotated_widget_in_tree_order() {
        let view: View = column![
            annotate(container(text("a")), Tag("first")),
            annotate(container(text("b")), Tag("second")),
            container(text("c")),
        ]
        .into();

        assert_eq!(collect::<Tag, ()>(view), [Tag("first"), Tag("second")]);
    }

    #[test]
    fn a_payload_of_another_type_is_not_reported() {
        let view: View = annotate(container(text("a")), Tag("only"));

        assert!(collect::<u32, ()>(view).is_empty());
    }

    #[test]
    fn the_wrapper_keeps_its_content_size() {
        let inner: View = container(text("a")).width(Length::Fill).into();
        let wrapped: View = annotate(container(text("a")).width(Length::Fill), Tag("x"));

        assert_eq!(wrapped.as_widget().size(), inner.as_widget().size());
    }
}
