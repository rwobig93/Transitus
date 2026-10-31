//! Labelled values in two columns, the key column as wide as its longest key.
//!
//! Every row has a key on the left, in secondary text, and a value on the right that fills the
//! rest of the width and wraps. The key column takes the widest key's width (rows of one list
//! therefore line up) up to a share of the available width, so a very long key wraps instead of
//! squeezing the values to nothing. Layout only: the keys are plain text and the values keep
//! their own behaviour.

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::text as advanced_text;
use iced::advanced::widget::{Operation, Tree, Widget};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::widget::text;
use iced::{Element, Event, Length, Point, Rectangle, Size, Theme, Vector, mouse};

use super::text_measure::TextMeasure;
use crate::style;

/// The largest share of the available width the key column takes.
const MAX_KEY_SHARE: f32 = 0.4;

/// Labelled values in two columns.
pub struct KeyValueRows<'a, Message, Renderer = iced::Renderer> {
    keys: Vec<&'a str>,
    /// A key and its value, one after the other.
    cells: Vec<Element<'a, Message, Theme, Renderer>>,
}

impl<'a, Message: 'a, Renderer: advanced_text::Renderer + 'a> KeyValueRows<'a, Message, Renderer> {
    pub fn new() -> Self {
        Self {
            keys: Vec::new(),
            cells: Vec::new(),
        }
    }

    /// A row of `key` and `value`, which can be any element.
    pub fn push(
        mut self,
        key: &'a str,
        value: impl Into<Element<'a, Message, Theme, Renderer>>,
    ) -> Self {
        self.keys.push(key);
        self.cells.push(
            // Shaped as `TextMeasure` measures it, so the column is never a hair too narrow.
            text(key)
                .size(style::TEXT_BASE)
                .shaping(text::Shaping::Advanced)
                .wrapping(text::Wrapping::WordOrGlyph)
                .style(crate::theme::secondary_text)
                .into(),
        );
        self.cells.push(value.into());
        self
    }

    /// A row of `key` and a `value` that wraps.
    pub fn push_text(self, key: &'a str, value: impl text::IntoFragment<'a>) -> Self {
        self.push(
            key,
            text(value)
                .size(style::TEXT_BASE)
                .width(Length::Fill)
                .wrapping(text::Wrapping::WordOrGlyph),
        )
    }
}

impl<'a, Message: 'a, Renderer: advanced_text::Renderer + 'a> Default
    for KeyValueRows<'a, Message, Renderer>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for KeyValueRows<'_, Message, Renderer>
where
    Renderer: advanced_text::Renderer,
{
    fn children(&self) -> Vec<Tree> {
        self.cells.iter().map(Tree::new).collect()
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(&self.cells);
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
        let measure = TextMeasure::new(renderer).size(style::TEXT_BASE);
        let widest = self
            .keys
            .iter()
            .map(|key| measure.width(key))
            .fold(0.0, f32::max);
        let key_width = widest.min(max.width * MAX_KEY_SHARE).ceil();
        let value_x = key_width + style::SPACE_SM;
        let key_limits = layout::Limits::new(Size::ZERO, Size::new(key_width, max.height));
        let value_limits = layout::Limits::new(
            Size::ZERO,
            Size::new((max.width - value_x).max(0.0), max.height),
        );

        let mut nodes = Vec::with_capacity(self.cells.len());
        let (mut y, mut right) = (0.0_f32, 0.0_f32);
        let rows = self.cells.chunks_mut(2).zip(tree.children.chunks_mut(2));
        for (cells, trees) in rows {
            let [key, value] = cells else {
                continue;
            };
            let [key_tree, value_tree] = trees else {
                continue;
            };
            let mut key_node = key.as_widget_mut().layout(key_tree, renderer, &key_limits);
            let mut value_node = value
                .as_widget_mut()
                .layout(value_tree, renderer, &value_limits);
            key_node.move_to_mut(Point::new(0.0, y));
            value_node.move_to_mut(Point::new(value_x, y));
            right = right.max(value_x + value_node.size().width);
            y += key_node.size().height.max(value_node.size().height) + style::SPACE_XS;
            nodes.push(key_node);
            nodes.push(value_node);
        }
        let height = if nodes.is_empty() {
            0.0
        } else {
            y - style::SPACE_XS
        };
        layout::Node::with_children(
            limits.resolve(Length::Fill, Length::Shrink, Size::new(right, height)),
            nodes,
        )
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
            self.cells
                .iter_mut()
                .zip(&mut tree.children)
                .zip(layout.children())
                .for_each(|((cell, state), layout)| {
                    cell.as_widget_mut()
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
        for ((cell, state), layout) in self
            .cells
            .iter_mut()
            .zip(&mut tree.children)
            .zip(layout.children())
        {
            cell.as_widget_mut().update(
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
        self.cells
            .iter()
            .zip(&tree.children)
            .zip(layout.children())
            .map(|((cell, state), layout)| {
                cell.as_widget()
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
        for ((cell, state), layout) in self.cells.iter().zip(&tree.children).zip(layout.children())
        {
            cell.as_widget()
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
            &mut self.cells,
            tree,
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

impl<'a, Message, Renderer> From<KeyValueRows<'a, Message, Renderer>>
    for Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: advanced_text::Renderer + 'a,
{
    fn from(rows: KeyValueRows<'a, Message, Renderer>) -> Self {
        Element::new(rows)
    }
}

#[cfg(test)]
pub(crate) mod probe {
    use iced::advanced::widget::Tree;

    use super::*;
    use crate::dialogs::keys::harness;

    /// The laid-out bounds of the cells of `rows` (key, value, key, value, ...) in a window of
    /// `width`.
    pub fn cells<M>(rows: Element<'_, M, Theme, iced::Renderer>, width: f32) -> Vec<Rectangle> {
        let renderer = harness::renderer();
        let mut rows = rows;
        let mut tree = Tree::new(&rows);
        let limits = layout::Limits::new(Size::ZERO, Size::new(width, 4000.0));
        let node = rows.as_widget_mut().layout(&mut tree, &renderer, &limits);
        node.children().iter().map(|child| child.bounds()).collect()
    }

    /// The width of `content` on one line.
    pub fn width_of(content: &str) -> f32 {
        TextMeasure::new(&harness::renderer())
            .size(style::TEXT_BASE)
            .width(content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows<'a>(keys: &[&'a str]) -> Element<'a, (), Theme, iced::Renderer> {
        keys.iter()
            .fold(KeyValueRows::new(), |rows, key| {
                rows.push_text(key, "value")
            })
            .into()
    }

    fn value_x(cells: &[Rectangle], row: usize) -> f32 {
        cells[2 * row + 1].x
    }

    #[test]
    fn the_key_column_is_as_wide_as_its_longest_key() {
        let keys = ["CPU", "Free space on / before", "Up"];
        let cells = probe::cells(rows(&keys), 800.0);
        let expected = probe::width_of(keys[1]).ceil() + style::SPACE_SM;
        for (row, key) in keys.iter().enumerate() {
            assert_eq!(value_x(&cells, row), expected, "{key}");
        }
    }

    #[test]
    fn short_keys_shrink_the_column_below_a_fixed_width() {
        let cells = probe::cells(rows(&["CPU", "Up"]), 800.0);
        assert!(value_x(&cells, 0) < 96.0, "{}", value_x(&cells, 0));
        let long = probe::cells(rows(&["Free space on / before"]), 800.0);
        assert!(value_x(&long, 0) > value_x(&cells, 0));
    }

    #[test]
    fn a_very_long_key_takes_a_share_of_the_width_and_wraps() {
        let long = "k".repeat(300);
        let cells = probe::cells(rows(&[&long, "short"]), 500.0);
        let limit = 500.0 * MAX_KEY_SHARE + style::SPACE_SM;
        assert!(value_x(&cells, 0) <= limit, "{}", value_x(&cells, 0));
        assert_eq!(value_x(&cells, 0), value_x(&cells, 1));
        assert!(
            cells[1].width >= 500.0 - limit - 1.0,
            "the value keeps the rest of the width: {}",
            cells[1].width
        );
        assert!(cells[0].height > cells[2].height, "the long key wrapped");
    }

    #[test]
    fn rows_stack_with_the_row_gap_and_the_widget_is_as_tall_as_they_are() {
        let cells = probe::cells(rows(&["a", "b"]), 800.0);
        let first = cells[0].y + cells[0].height.max(cells[1].height);
        assert_eq!(cells[2].y, first + style::SPACE_XS);
    }
}
