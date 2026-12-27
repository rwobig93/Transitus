//! A column whose header and footer keep their place while the part between them gets only the
//! height they leave, for a popup whose buttons must stay inside a short window. A plain column
//! hands out its height in order, so a long scrollable body would leave the footer none.
//!
//! With [`PinnedFooter::scroll_keys`], PageUp, PageDown, Home and End that nothing else took
//! scroll the body, which may have nothing to focus and so no other way to move from the keyboard.

use iced::advanced::layout::{self, Layout};
use iced::advanced::widget::{Id, Operation, Tree, Widget};
use iced::advanced::{Clipboard, Shell, overlay, renderer};
use iced::{Element, Event, Length, Point, Rectangle, Size, Vector, mouse};

use crate::dialogs::keys::ScrollKey;

/// The height the body keeps however little is left, so it cannot vanish above the buttons.
const MIN_BODY: f32 = 40.0;

/// The column, `spacing` apart, shrinking to its content.
pub struct PinnedFooter<'a, M, Theme, Renderer> {
    /// Header, body if there is one, footer: the order of drawing and of Tab.
    children: Vec<Element<'a, M, Theme, Renderer>>,
    /// The position of the body, which gives way.
    flexible: Option<usize>,
    spacing: f32,
    /// The id of the body's scroll area, when the scroll keys move it.
    scroll_keys: Option<Id>,
}

impl<'a, M, Theme, Renderer> PinnedFooter<'a, M, Theme, Renderer> {
    pub fn new(
        header: impl Into<Element<'a, M, Theme, Renderer>>,
        body: Option<Element<'a, M, Theme, Renderer>>,
        footer: impl Into<Element<'a, M, Theme, Renderer>>,
        spacing: f32,
    ) -> Self {
        let flexible = body.is_some().then_some(1);
        let mut children = vec![header.into()];
        children.extend(body);
        children.push(footer.into());
        Self {
            children,
            flexible,
            spacing,
            scroll_keys: None,
        }
    }

    /// The body is the scroll area with id `body`: PageUp, PageDown, Home and End scroll it.
    #[must_use]
    pub fn scroll_keys(mut self, body: Id) -> Self {
        self.scroll_keys = Some(body);
        self
    }
}

impl<M, Theme, Renderer> Widget<M, Theme, Renderer> for PinnedFooter<'_, M, Theme, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    fn children(&self) -> Vec<Tree> {
        self.children.iter().map(Tree::new).collect()
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(&self.children);
    }

    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Shrink)
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let max = limits.max();
        let gaps = self.spacing * self.children.len().saturating_sub(1) as f32;
        let flexible = self.flexible;
        let mut nodes = vec![layout::Node::default(); self.children.len()];
        let mut left = (max.height - gaps).max(0.0);
        // What the body needs of its minimum is set aside before the fixed parts are measured.
        let reserved = flexible.map_or(0.0, |index| {
            let least = Size::new(max.width, MIN_BODY.min(left));
            self.children[index]
                .as_widget_mut()
                .layout(
                    &mut tree.children[index],
                    renderer,
                    &layout::Limits::new(Size::ZERO, least),
                )
                .size()
                .height
        });
        left -= reserved;
        // The fixed parts first, so the body gets what they leave.
        let order = (0..self.children.len())
            .filter(|index| Some(*index) != flexible)
            .chain(flexible);
        for index in order {
            if Some(index) == flexible {
                left += reserved;
            }
            let node = self.children[index].as_widget_mut().layout(
                &mut tree.children[index],
                renderer,
                &layout::Limits::new(Size::ZERO, Size::new(max.width, left)),
            );
            left = (left - node.size().height).max(0.0);
            nodes[index] = node;
        }
        let mut y = 0.0;
        let nodes: Vec<layout::Node> = nodes
            .into_iter()
            .map(|node| {
                let height = node.size().height;
                let node = node.move_to(Point::new(0.0, y));
                y += height + self.spacing;
                node
            })
            .collect();
        let height = (y - self.spacing).max(0.0);
        layout::Node::with_children(Size::new(max.width, height), nodes)
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
        operation.container(None, layout.bounds());
        operation.traverse(&mut |operation| {
            for ((child, state), layout) in self
                .children
                .iter_mut()
                .zip(&mut tree.children)
                .zip(layout.children())
            {
                child
                    .as_widget_mut()
                    .operate(state, layout, renderer, operation);
            }
        });
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, M>,
        viewport: &Rectangle,
    ) {
        for ((child, state), layout) in self
            .children
            .iter_mut()
            .zip(&mut tree.children)
            .zip(layout.children())
        {
            child.as_widget_mut().update(
                state, event, layout, cursor, renderer, clipboard, shell, viewport,
            );
        }

        let (Some(id), Some(index), Event::Keyboard(key)) =
            (&self.scroll_keys, self.flexible, event)
        else {
            return;
        };
        let Some(pressed) = ScrollKey::of(key).filter(|_| !shell.is_event_captured()) else {
            return;
        };
        let Some(body) = layout.children().nth(index) else {
            return;
        };
        // A body that fits leaves the key to whoever else wants it.
        let overflows = body
            .children()
            .next()
            .is_some_and(|content| content.bounds().height > body.bounds().height);
        if overflows {
            let mut scroll = pressed.operation::<()>(id.clone());
            self.children[index].as_widget_mut().operate(
                &mut tree.children[index],
                body,
                renderer,
                &mut scroll,
            );
            shell.request_redraw();
            shell.capture_event();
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
        self.children
            .iter()
            .zip(&tree.children)
            .zip(layout.children())
            .map(|((child, state), layout)| {
                child
                    .as_widget()
                    .mouse_interaction(state, layout, cursor, viewport, renderer)
            })
            .max()
            .unwrap_or_default()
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
        for ((child, state), layout) in self
            .children
            .iter()
            .zip(&tree.children)
            .zip(layout.children())
        {
            child
                .as_widget()
                .draw(state, renderer, theme, style, layout, cursor, viewport);
        }
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, M, Theme, Renderer>> {
        overlay::from_children(
            &mut self.children,
            tree,
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

impl<'a, M, Theme, Renderer> From<PinnedFooter<'a, M, Theme, Renderer>>
    for Element<'a, M, Theme, Renderer>
where
    M: 'a,
    Theme: 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    fn from(column: PinnedFooter<'a, M, Theme, Renderer>) -> Self {
        Self::new(column)
    }
}
