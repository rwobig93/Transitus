//! A column whose rows keep their widget state by key, so a focused button, a hover or a drag
//! in progress stays with its row when the rows are reordered.
//!
//! iced keeps the state of a column's children by position: after a reorder the row now at an
//! old position inherits that position's state, so focus or a held drag handle jumps to a
//! different row. iced's own keyed column only follows a single insertion or removal, not a
//! reorder. [`KeyedRows`] matches every row's state by its key on each rebuild; a new key
//! starts with fresh state and the state of a key that is gone is dropped.

use std::collections::HashMap;
use std::hash::Hash;

use iced::advanced::layout::{self, Layout};
use iced::advanced::widget::{Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay, renderer};
use iced::widget::Column;
use iced::{Element, Event, Length, Pixels, Rectangle, Size, Theme, Vector, mouse};

/// Rows stacked top to bottom, each with the key its state is kept under.
pub fn keyed_rows<'a, K, Message, Renderer>(
    rows: impl IntoIterator<Item = (K, Element<'a, Message, Theme, Renderer>)>,
) -> KeyedRows<'a, K, Message, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    let (keys, children): (Vec<K>, Vec<_>) = rows.into_iter().unzip();
    KeyedRows {
        keys,
        column: Column::with_children(children),
    }
}

/// Builder for the rows. See the module docs.
pub struct KeyedRows<'a, K, Message, Renderer = iced::Renderer> {
    keys: Vec<K>,
    column: Column<'a, Message, Theme, Renderer>,
}

impl<K, Message, Renderer> KeyedRows<'_, K, Message, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    pub fn spacing(mut self, spacing: impl Into<Pixels>) -> Self {
        self.column = self.column.spacing(spacing);
        self
    }

    pub fn width(mut self, width: impl Into<Length>) -> Self {
        self.column = self.column.width(width);
        self
    }
}

/// The keys the children of the tree belong to, in order.
struct Keys<K>(Vec<K>);

impl<K, Message, Renderer> Widget<Message, Theme, Renderer> for KeyedRows<'_, K, Message, Renderer>
where
    K: Clone + Eq + Hash + 'static,
    Renderer: iced::advanced::Renderer,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<Keys<K>>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(Keys(self.keys.clone()))
    }

    fn children(&self) -> Vec<Tree> {
        self.column.children()
    }

    fn diff(&self, tree: &mut Tree) {
        let Keys(old) = tree.state.downcast_mut::<Keys<K>>();
        if *old != self.keys {
            let mut kept: HashMap<K, Tree> = old
                .drain(..)
                .zip(std::mem::take(&mut tree.children))
                .collect();
            let mut fresh: Option<Vec<Tree>> = None;
            tree.children = self
                .keys
                .iter()
                .enumerate()
                .map(|(index, key)| {
                    kept.remove(key).unwrap_or_else(|| {
                        let fresh = fresh.get_or_insert_with(|| self.column.children());
                        std::mem::replace(&mut fresh[index], Tree::empty())
                    })
                })
                .collect();
            old.clone_from(&self.keys);
        }
        self.column.diff(tree);
    }

    fn size(&self) -> Size<Length> {
        self.column.size()
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.column.layout(tree, renderer, limits)
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
        self.column.operate(tree, layout, renderer, operation);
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
        self.column.update(
            tree, event, layout, cursor, renderer, clipboard, shell, viewport,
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
        self.column
            .mouse_interaction(tree, layout, cursor, viewport, renderer)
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
        self.column
            .draw(tree, renderer, theme, style, layout, cursor, viewport);
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        self.column
            .overlay(tree, layout, renderer, viewport, translation)
    }
}

impl<'a, K, Message, Renderer> From<KeyedRows<'a, K, Message, Renderer>>
    for Element<'a, Message, Theme, Renderer>
where
    K: Clone + Eq + Hash + 'static,
    Message: 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    fn from(rows: KeyedRows<'a, K, Message, Renderer>) -> Self {
        Element::new(rows)
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;
    use iced::widget::text;

    use super::*;
    use crate::widgets::key_button::key_button;
    use crate::widgets::test_support::focus_probe::Probe;

    /// One button per name, each publishing its own name.
    fn view<'a>(names: &[&'static str]) -> Element<'a, &'static str> {
        keyed_rows(names.iter().map(|&name| {
            let row: Element<'a, &'static str> = key_button(text(name)).on_press(name).into();
            (name, row)
        }))
        .into()
    }

    #[test]
    fn focus_stays_with_its_row_when_the_rows_are_reordered() {
        let mut probe = Probe::new(view(&["a", "b", "c"]));
        probe.apply(iced::widget::operation::focus_next::<()>());
        probe.apply(iced::widget::operation::focus_next::<()>());
        assert_eq!(probe.tap(Named::Space), ["b"]);

        let mut probe = probe.rebuilt(view(&["b", "a", "c"]));

        assert_eq!(probe.focused_position(), Some(0), "moved up with its row");
        assert_eq!(probe.tap(Named::Space), ["b"]);
    }

    #[test]
    fn a_new_row_starts_fresh_and_a_removed_one_takes_its_state_along() {
        let mut probe = Probe::new(view(&["a", "b"]));
        probe.apply(iced::widget::operation::focus_next::<()>());

        let mut probe = probe.rebuilt(view(&["c", "b"]));
        assert_eq!(probe.focused_position(), None, "the focused row is gone");

        let mut probe = probe.rebuilt(view(&["b", "c", "a"]));
        assert_eq!(probe.focusable_count(), 3);
        assert_eq!(probe.focused_position(), None);
    }
}
