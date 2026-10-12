//! The room under a workspace for the status bar of its active tab ([`BarSlot`]).
//!
//! A remote display asks its server for a desktop that fits the tab, so the tab's area must not
//! change when focus or the active tab moves. The bar sits below the whole workspace and is the
//! active tab's own, so without a slot its height would change the area of every tile. In a
//! workspace that holds a remote display the slot is as tall as the tallest bar any of the
//! window's tabs can show (laid out at the window's width, so wrapped warnings count), and
//! shows the active tab's bar at the top of it.

use iced::advanced::layout::{self, Layout};
use iced::advanced::widget::{Operation, Tree, Widget};
use iced::advanced::{Clipboard, Shell, overlay, renderer};
use iced::widget::space;
use iced::{Element, Event, Length, Rectangle, Renderer, Size, Theme, Vector, mouse};

use crate::workspace::Workspace;

/// The status bar being shown, in a height that also holds the bars it is sized by. Build it
/// with [`BarSlot::new`] and add the other bars with [`BarSlot::sized_by`]; only the shown bar
/// is drawn and takes events.
pub struct BarSlot<'a, M> {
    /// The shown bar (a spacer without one), then the bars that only size the slot.
    bars: Vec<Element<'a, M>>,
}

impl<'a, M: 'a> BarSlot<'a, M> {
    pub fn new(shown: Option<Element<'a, M>>) -> Self {
        Self {
            bars: vec![shown.unwrap_or_else(|| space().into())],
        }
    }

    /// Makes the slot at least as tall as `bar`.
    pub fn sized_by(mut self, bar: Element<'a, M>) -> Self {
        self.bars.push(bar);
        self
    }

    /// Whether the slot is worth reserving in `workspace`: it holds a remote display.
    pub fn wanted_in(workspace: &Workspace) -> bool {
        workspace
            .tabs()
            .any(|tab| tab.content().display().is_some())
    }
}

impl<'a, M: 'a> From<BarSlot<'a, M>> for Element<'a, M> {
    fn from(slot: BarSlot<'a, M>) -> Self {
        Element::new(slot)
    }
}

impl<M> Widget<M, Theme, Renderer> for BarSlot<'_, M> {
    fn children(&self) -> Vec<Tree> {
        self.bars.iter().map(Tree::new).collect()
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(&self.bars);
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
        let limits = limits.width(Length::Fill).height(Length::Shrink);
        let mut nodes = self
            .bars
            .iter_mut()
            .zip(&mut tree.children)
            .map(|(bar, state)| bar.as_widget_mut().layout(state, renderer, &limits));
        let shown = nodes.next().expect("the shown bar");
        let height = nodes.fold(shown.size().height, |height, node| {
            height.max(node.size().height)
        });
        let size = limits.resolve(
            Length::Fill,
            Length::Shrink,
            Size::new(shown.size().width, height),
        );
        layout::Node::with_children(size, vec![shown])
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
        if let Some(shown) = layout.children().next() {
            self.bars[0]
                .as_widget_mut()
                .operate(&mut tree.children[0], shown, renderer, operation);
        }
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
        if let Some(shown) = layout.children().next() {
            self.bars[0].as_widget_mut().update(
                &mut tree.children[0],
                event,
                shown,
                cursor,
                renderer,
                clipboard,
                shell,
                viewport,
            );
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
        if let Some(shown) = layout.children().next() {
            self.bars[0].as_widget().draw(
                &tree.children[0],
                renderer,
                theme,
                style,
                shown,
                cursor,
                viewport,
            );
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
        layout
            .children()
            .next()
            .map_or(mouse::Interaction::None, |shown| {
                self.bars[0].as_widget().mouse_interaction(
                    &tree.children[0],
                    shown,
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
    ) -> Option<overlay::Element<'b, M, Theme, Renderer>> {
        let shown = layout.children().next()?;
        let (bar, _) = self.bars.split_first_mut()?;
        bar.as_widget_mut().overlay(
            tree.children.first_mut()?,
            shown,
            renderer,
            viewport,
            translation,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialogs::keys::harness::natural_height as height;
    use crate::session::connect::ConnectionState;
    use crate::session::status_bar::{self, Protocol, SessionStatus, SftpButton, Warning};
    use crate::session::test_support::policy;
    use crate::widgets::remote_display::RemoteDisplay;
    use crate::workspace::{Content, LiveTracker};

    fn bar<'a>(status: &'a SessionStatus, state: &'a ConnectionState) -> Element<'a, ()> {
        status_bar::view(status, state, SftpButton::Hidden, |_| ())
    }

    fn plain() -> SessionStatus {
        SessionStatus::new(Protocol::Ssh, "h:22")
    }

    fn telnet() -> SessionStatus {
        SessionStatus::new(Protocol::Telnet, "switch:23")
    }

    fn crowded() -> SessionStatus {
        let mut status = telnet();
        status.warn(Warning::Unencrypted { message: "second" });
        status.warn(Warning::Unencrypted { message: "third" });
        status
    }

    /// The bar of a tab with standing warnings is taller than one without, so a bar that
    /// changes under the workspace changes the area of the tile above it. Whichever bar is
    /// shown, the slot is as tall as the tallest, and a tab without a bar gets the same room.
    #[test]
    fn the_slot_is_as_tall_as_the_tallest_bar_whichever_is_shown() {
        let state = ConnectionState::Connected;
        let (plain, telnet, crowded) = (plain(), telnet(), crowded());
        let tallest = height(bar(&crowded, &state));
        assert!(tallest > height(bar(&plain, &state)) + 30.0);

        let slot = |shown: Option<&SessionStatus>| {
            let slot = BarSlot::new(shown.map(|status| bar(status, &state)));
            height(
                [&plain, &telnet, &crowded]
                    .into_iter()
                    .fold(slot, |slot, status| slot.sized_by(bar(status, &state)))
                    .into(),
            )
        };
        for shown in [Some(&plain), Some(&telnet), Some(&crowded), None] {
            assert!((slot(shown) - tallest).abs() < 0.01);
        }
        let alone = height(BarSlot::new(Some(bar(&plain, &state))).into());
        assert!(
            alone + 30.0 < tallest,
            "without the others it is its own height"
        );
    }

    #[test]
    fn only_a_workspace_with_a_remote_display_wants_a_slot() {
        let mut workspace = Workspace::empty(policy(), LiveTracker::default());
        workspace.open_content(
            "notes",
            None,
            Content::Placeholder {
                kind: "other".into(),
            },
        );
        assert!(!BarSlot::<()>::wanted_in(&workspace));
        workspace.open_content(
            "desktop",
            None,
            Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
        );
        assert!(
            BarSlot::<()>::wanted_in(&workspace),
            "also while it is hidden"
        );
    }
}
