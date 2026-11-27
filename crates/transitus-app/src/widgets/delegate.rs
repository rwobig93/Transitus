//! A wrapper around one child element that forwards every [`Widget`] method to it.
//!
//! [`Delegate`] holds the child and a [`DelegateBehavior`]. Layout, size, operations, mouse
//! interaction and overlays always come from the child; the behavior adds what a wrapper needs
//! on top: a state kept in the widget tree, a look at each event before and after the child sees
//! it, and a say in how the child is drawn. A behavior that overrides nothing is a transparent
//! wrapper.

use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::widget::{Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::{Element, Event, Length, Rectangle, Size, Theme, Vector, mouse};

/// What a [`Delegate`] adds to its child. Every hook defaults to doing nothing.
pub trait DelegateBehavior<Message, Renderer> {
    /// The state the widget keeps in the tree between frames.
    type State: 'static + Default;

    /// Called with each event before the child sees it. Returning `true` keeps the event from the
    /// child.
    fn update(
        &mut self,
        _state: &mut Self::State,
        _event: &Event,
        _layout: Layout<'_>,
        _cursor: mouse::Cursor,
        _shell: &mut Shell<'_, Message>,
    ) -> bool {
        false
    }

    /// Called with each event after the child handled it.
    fn updated(
        &mut self,
        _state: &mut Self::State,
        _layout: Layout<'_>,
        _cursor: mouse::Cursor,
        _shell: &mut Shell<'_, Message>,
    ) {
    }

    /// Draws under the child and returns the style the child is drawn with.
    fn draw_under(
        &self,
        _state: &Self::State,
        _renderer: &mut Renderer,
        _theme: &Theme,
        inherited: &renderer::Style,
        _layout: Layout<'_>,
        _cursor: mouse::Cursor,
    ) -> renderer::Style {
        *inherited
    }
}

/// The behavior state as the tree stores it; a bare `()` would read as a stateless widget.
struct Held<State>(State);

/// `inner` with a [`DelegateBehavior`] on top. See the module docs.
pub struct Delegate<'a, Message, Renderer, Behavior> {
    inner: Element<'a, Message, Theme, Renderer>,
    behavior: Behavior,
}

impl<'a, Message, Renderer, Behavior> Delegate<'a, Message, Renderer, Behavior> {
    pub fn new(inner: Element<'a, Message, Theme, Renderer>, behavior: Behavior) -> Self {
        Self { inner, behavior }
    }

    /// The behavior, for builders that adjust it.
    pub fn behavior_mut(&mut self) -> &mut Behavior {
        &mut self.behavior
    }
}

impl<Message, Renderer, Behavior> Widget<Message, Theme, Renderer>
    for Delegate<'_, Message, Renderer, Behavior>
where
    Renderer: iced::advanced::Renderer,
    Behavior: DelegateBehavior<Message, Renderer>,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<Held<Behavior::State>>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(Held(Behavior::State::default()))
    }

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
        let state = &mut tree.state.downcast_mut::<Held<Behavior::State>>().0;
        if self.behavior.update(state, event, layout, cursor, shell) {
            return;
        }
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
        let state = &mut tree.state.downcast_mut::<Held<Behavior::State>>().0;
        self.behavior.updated(state, layout, cursor, shell);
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
        let state = &tree.state.downcast_ref::<Held<Behavior::State>>().0;
        let style = self
            .behavior
            .draw_under(state, renderer, theme, style, layout, cursor);
        self.inner.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            &style,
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
        self.inner.as_widget().mouse_interaction(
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
        self.inner.as_widget_mut().overlay(
            &mut tree.children[0],
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

impl<'a, Message, Renderer, Behavior> From<Delegate<'a, Message, Renderer, Behavior>>
    for Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: iced::advanced::Renderer + 'a,
    Behavior: DelegateBehavior<Message, Renderer> + 'a,
{
    fn from(delegate: Delegate<'a, Message, Renderer, Behavior>) -> Self {
        Element::new(delegate)
    }
}

#[cfg(test)]
mod tests {
    use iced::advanced::clipboard;
    use iced::widget::{container, mouse_area};
    use iced::{Point, Size};
    use iced_runtime::user_interface::{Cache, State, UserInterface};

    use super::*;
    use crate::widgets::key_button::test_support::Recorder;

    struct Transparent;

    impl<Message, Renderer> DelegateBehavior<Message, Renderer> for Transparent {
        type State = ();
    }

    fn inner<'a>() -> Element<'a, (), Theme, Recorder> {
        mouse_area(container("").width(120.0).height(30.0))
            .interaction(mouse::Interaction::Pointer)
            .into()
    }

    fn laid_out(mut view: Element<'static, (), Theme, Recorder>) -> Size {
        let mut tree = Tree::new(&view);
        let limits = layout::Limits::new(Size::ZERO, Size::new(300.0, 300.0));
        view.as_widget_mut()
            .layout(&mut tree, &Recorder::default(), &limits)
            .size()
    }

    fn interaction(view: Element<'static, (), Theme, Recorder>, at: Point) -> mouse::Interaction {
        let mut renderer = Recorder::default();
        let mut ui = UserInterface::build(
            view,
            Size::new(300.0, 300.0),
            Cache::default(),
            &mut renderer,
        );
        let moved = Event::Mouse(mouse::Event::CursorMoved { position: at });
        let (state, _) = ui.update(
            &[moved],
            mouse::Cursor::Available(at),
            &mut renderer,
            &mut clipboard::Null,
            &mut Vec::new(),
        );
        match state {
            State::Updated {
                mouse_interaction, ..
            } => mouse_interaction,
            State::Outdated => panic!("the interface is outdated"),
        }
    }

    #[test]
    fn a_transparent_delegate_takes_the_size_and_cursor_of_its_child() {
        let delegate: Element<'static, (), Theme, Recorder> =
            Delegate::new(inner(), Transparent).into();

        assert_eq!(delegate.as_widget().size(), inner().as_widget().size());
        assert_eq!(
            delegate.as_widget().size_hint(),
            inner().as_widget().size_hint()
        );
        assert_eq!(laid_out(delegate_of()), laid_out(inner()));
        assert_eq!(laid_out(inner()), Size::new(120.0, 30.0));
        for at in [Point::new(10.0, 10.0), Point::new(250.0, 250.0)] {
            assert_eq!(
                interaction(delegate_of(), at),
                interaction(inner(), at),
                "{at:?}"
            );
        }
        assert_eq!(
            interaction(delegate_of(), Point::new(10.0, 10.0)),
            mouse::Interaction::Pointer
        );
    }

    fn delegate_of() -> Element<'static, (), Theme, Recorder> {
        Delegate::new(inner(), Transparent).into()
    }
}
