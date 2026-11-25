//! The shared shell of the keyboard widgets ([`KeyButton`](super::key_button::KeyButton),
//! [`KeyCheck`](super::key_check::KeyCheck), [`KeySelect`](super::key_select::KeySelect)): an
//! iced widget wrapped so it takes part in focus traversal. [`Passthrough`] delegates layout,
//! drawing and the overlay to the wrapped widget, reports it as focusable while enabled and
//! draws the focus ring or the disabled outline; what each widget does with events is its
//! [`KeyBehavior`].
//!
//! The wrapper is specific to focusable widgets: it owns a `KeyState` and the focus ring. Other
//! single-child wrappers (`annotated`, `chord_guard`, `hover_row`, `connect_bar`, `context_menu`,
//! `named_button`, `workspace::tab_scroll`) keep their own delegation because each has its own
//! state type or tag, forwards the tree without a child slot, or overrides most methods.

use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::widget::{Id, Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::{Element, Event, Length, Rectangle, Size, Theme, Vector, mouse};

use super::key_button::{KeyState, draw_disabled_outline, draw_focus_ring, not_allowed};

/// What distinguishes one keyboard widget from another.
pub trait KeyBehavior<Message, Renderer: iced::advanced::Renderer> {
    /// Whether the widget takes focus and input; a disabled one is skipped by focus traversal.
    fn enabled(&self) -> bool;

    /// The id focus operations address the widget by.
    fn id(&self) -> Option<&Id>;

    /// Handles `event` around the wrapped widget `inner`: focus on pointer presses, the keys the
    /// widget answers to, and the call of `inner`'s own `update` between the two.
    #[allow(clippy::too_many_arguments)]
    fn update(
        &mut self,
        inner: &mut Element<'_, Message, Theme, Renderer>,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    );
}

/// An iced widget made keyboard-focusable by `behavior`.
pub struct Passthrough<'a, B, Message, Renderer> {
    pub inner: Element<'a, Message, Theme, Renderer>,
    pub behavior: B,
}

impl<'a, B, Message, Renderer> Passthrough<'a, B, Message, Renderer> {
    pub fn new(inner: Element<'a, Message, Theme, Renderer>, behavior: B) -> Self {
        Self { inner, behavior }
    }
}

impl<B, Message, Renderer> Widget<Message, Theme, Renderer>
    for Passthrough<'_, B, Message, Renderer>
where
    B: KeyBehavior<Message, Renderer>,
    Renderer: iced::advanced::Renderer,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<KeyState>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(KeyState::default())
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
        let state = tree.state.downcast_mut::<KeyState>();
        if self.behavior.enabled() {
            operation.focusable(self.behavior.id(), layout.bounds(), state);
        } else {
            // A widget that became disabled while focused must not keep a stale focus.
            state.set_focused(false);
        }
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
        self.behavior.update(
            &mut self.inner,
            tree,
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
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
        self.inner.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );

        if !self.behavior.enabled() {
            draw_disabled_outline(renderer, layout.bounds(), viewport, theme);
        } else if tree.state.downcast_ref::<KeyState>().is_focused() {
            draw_focus_ring(renderer, layout.bounds(), viewport, theme);
        }
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        not_allowed(!self.behavior.enabled(), layout.bounds(), cursor).unwrap_or_else(|| {
            self.inner.as_widget().mouse_interaction(
                &tree.children[0],
                layout,
                cursor,
                viewport,
                renderer,
            )
        })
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
