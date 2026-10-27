//! Width of the tabs of a tile: every tab keeps its natural width while they all fit, and when
//! they do not the longer ones shrink to one common width.
//!
//! [`TabFit::widths`] is the arithmetic. [`FitRow`] is the row that applies it: it lays every tab
//! out at its natural width, asks [`TabFit::widths`] how wide each may be in the room the strip
//! has, and lays out again the tabs that must shrink at exactly that width. A tab clips its title
//! to the width it is given, so the chain of widgets that make a tab must fill its width.

use std::cell::Cell;
use std::rc::Rc;

use iced::advanced::layout::{self, Layout};
use iced::advanced::widget::{Operation, Tree, Widget};
use iced::advanced::{Clipboard, Shell, overlay, renderer};
use iced::{Element, Event, Length, Point, Rectangle, Size, Theme, Vector, mouse};

/// The least width a tab shrinks to: its stripe, the status and close glyphs and a few letters.
/// Tabs that would be narrower scroll instead.
pub const MIN_TAB_WIDTH: f32 = 96.0;

/// The width each tab of a bar gets.
pub struct TabFit;

impl TabFit {
    /// The widths of tabs of `natural` widths, `spacing` apart, in `budget` pixels: `natural`
    /// itself when it fits, otherwise every tab wider than a common level takes that level, so the
    /// bar is full to within a pixel a tab. The level never goes below `min`; a tab narrower than
    /// the level keeps its natural width, and when even `min` does not fit the bar overflows (and
    /// scrolls).
    pub fn widths(natural: &[f32], budget: f32, spacing: f32, min: f32) -> Vec<f32> {
        let room = budget - spacing * natural.len().saturating_sub(1) as f32;
        if !room.is_finite() || natural.iter().sum::<f32>() <= room {
            return natural.to_vec();
        }
        let mut order: Vec<f32> = natural.to_vec();
        order.sort_by(f32::total_cmp);
        let mut left = room;
        let mut level = f32::INFINITY;
        for (taken, width) in order.iter().enumerate() {
            let share = left / (order.len() - taken) as f32;
            if *width > share {
                level = share;
                break;
            }
            left -= width;
        }
        // Whole pixels, so rounding never makes the bar a hair too wide to fit.
        let level = level.floor().max(min);
        natural.iter().map(|width| width.min(level)).collect()
    }
}

/// A horizontal row of tabs that shares its room by [`TabFit`]. `budget` holds the width the strip
/// has: the scrollable around the row hides it from its content, so whoever lays that out stores
/// it there first.
pub struct FitRow<'a, Message, Renderer> {
    children: Vec<Element<'a, Message, Theme, Renderer>>,
    spacing: f32,
    budget: Rc<Cell<f32>>,
}

impl<'a, Message, Renderer> FitRow<'a, Message, Renderer> {
    pub fn new(
        children: Vec<Element<'a, Message, Theme, Renderer>>,
        spacing: f32,
        budget: Rc<Cell<f32>>,
    ) -> Self {
        Self {
            children,
            spacing,
            budget,
        }
    }
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for FitRow<'_, Message, Renderer>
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
        Size::new(Length::Shrink, Length::Shrink)
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let height = limits.max().height;
        let natural = layout::Limits::with_compression(
            Size::ZERO,
            Size::new(f32::INFINITY, height),
            Size::new(true, true),
        );
        let mut nodes: Vec<layout::Node> = self
            .children
            .iter_mut()
            .zip(&mut tree.children)
            .map(|(child, state)| child.as_widget_mut().layout(state, renderer, &natural))
            .collect();
        let naturals: Vec<f32> = nodes.iter().map(|node| node.size().width).collect();
        let widths = TabFit::widths(&naturals, self.budget.get(), self.spacing, MIN_TAB_WIDTH);
        for (((child, state), node), width) in self
            .children
            .iter_mut()
            .zip(&mut tree.children)
            .zip(&mut nodes)
            .zip(widths)
        {
            if width != node.size().width {
                let exact = layout::Limits::with_compression(
                    Size::new(width, 0.0),
                    Size::new(width, height),
                    Size::new(false, true),
                );
                *node = child.as_widget_mut().layout(state, renderer, &exact);
            }
        }

        let row_height = nodes
            .iter()
            .map(|node| node.size().height)
            .fold(0.0, f32::max);
        let mut x = 0.0;
        for node in &mut nodes {
            node.move_to_mut(Point::new(x, (row_height - node.size().height) / 2.0));
            x += node.size().width + self.spacing;
        }
        let width = if nodes.is_empty() {
            0.0
        } else {
            x - self.spacing
        };
        layout::Node::with_children(Size::new(width, row_height), nodes)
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
            self.children
                .iter_mut()
                .zip(&mut tree.children)
                .zip(layout.children())
                .for_each(|((child, state), layout)| {
                    child
                        .as_widget_mut()
                        .operate(state, layout, renderer, operation);
                });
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
        shell: &mut Shell<'_, Message>,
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
            .filter(|(_, layout)| layout.bounds().intersects(viewport))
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
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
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

impl<'a, Message, Renderer> From<FitRow<'a, Message, Renderer>>
    for Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    fn from(row: FitRow<'a, Message, Renderer>) -> Self {
        Self::new(row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GAP: f32 = 2.0;
    const MIN: f32 = 40.0;

    fn widths(natural: &[f32], budget: f32) -> Vec<f32> {
        TabFit::widths(natural, budget, GAP, MIN)
    }

    fn filled(widths: &[f32]) -> f32 {
        widths.iter().sum::<f32>() + GAP * widths.len().saturating_sub(1) as f32
    }

    #[test]
    fn tabs_that_fit_keep_their_natural_widths() {
        assert_eq!(widths(&[100.0, 300.0, 50.0], 600.0), [100.0, 300.0, 50.0]);
        assert_eq!(widths(&[100.0, 300.0], 402.0), [100.0, 300.0]);
    }

    #[test]
    fn only_the_long_title_shrinks_when_the_short_ones_fit_beside_it() {
        let fitted = widths(&[60.0, 400.0, 60.0], 300.0);

        assert_eq!(fitted[0], 60.0);
        assert_eq!(fitted[2], 60.0);
        assert_eq!(fitted[1], 176.0);
        assert_eq!(filled(&fitted), 300.0);
    }

    #[test]
    fn two_long_titles_end_up_equal() {
        let fitted = widths(&[500.0, 300.0, 80.0], 400.0);

        assert_eq!(fitted[2], 80.0);
        assert_eq!(fitted[0], fitted[1]);
        assert!(
            (397.0..=400.0).contains(&filled(&fitted)),
            "full to within a pixel a tab: {fitted:?}"
        );
    }

    #[test]
    fn a_crowded_bar_gives_every_tab_the_least_width() {
        assert_eq!(widths(&[200.0; 20], 300.0), [MIN; 20]);
    }

    #[test]
    fn a_tab_narrower_than_the_least_width_is_not_widened() {
        assert_eq!(widths(&[30.0, 300.0, 300.0], 100.0), [30.0, MIN, MIN]);
    }

    #[test]
    fn no_tabs_and_no_room_do_not_panic() {
        assert!(widths(&[], 100.0).is_empty());
        assert_eq!(widths(&[100.0], 0.0), [MIN]);
        assert_eq!(widths(&[100.0, 100.0], -5.0), [MIN, MIN]);
        assert_eq!(widths(&[100.0], f32::INFINITY), [100.0]);
        assert_eq!(widths(&[100.0], f32::NAN), [100.0]);
    }
}
