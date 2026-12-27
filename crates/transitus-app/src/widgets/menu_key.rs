//! A focusable region that publishes a message when the Menu key or Shift+F10 is pressed, for
//! content that opens a context menu but has no keys of its own (a tab in a tab bar).
//!
//! iced's `mouse_area` takes no keyboard focus, so such content could only open its menu with a
//! mouse. [`menu_key`] wraps it and adds what `KeyButton` adds to a button: focus participation
//! (`operate` reports the region to `operation.focusable`, so Tab traversal and `focus(id)` reach
//! it) and the shared focus ring around the whole region.
//!
//! Unlike a pane of rows, a region is never focused by a click: a pointer press anywhere takes
//! focus away. A terminal beside it keeps the keyboard after a click on the tab, so the Menu key
//! and Shift+F10 stay the terminal's until the user moves focus here on purpose.
//!
//! The key acts once per physical press: a held key neither reopens the menu nor leaves the
//! region.

use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::widget::{Id, Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::{Element, Event, Length, Rectangle, Size, Theme, Vector, keyboard, mouse};

use super::context_menu::ContextMenuState;
use super::key_button::{KeyState, draw_focus_ring, is_pointer_press};

/// Wraps `content` so that, while it has focus, the Menu key or Shift+F10 publishes `on_menu`.
pub fn menu_key<'a, Message, Renderer>(
    content: impl Into<Element<'a, Message, Theme, Renderer>>,
    on_menu: Message,
) -> MenuKey<'a, Message, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    MenuKey {
        content: content.into(),
        on_menu,
        id: None,
    }
}

/// Builder and widget of [`menu_key`].
pub struct MenuKey<'a, Message, Renderer = iced::Renderer> {
    content: Element<'a, Message, Theme, Renderer>,
    on_menu: Message,
    id: Option<Id>,
}

impl<Message, Renderer> MenuKey<'_, Message, Renderer> {
    /// Sets the widget id used by `focusable` operations such as `operation::focus(id)`.
    #[must_use]
    pub fn id(mut self, id: impl Into<Id>) -> Self {
        self.id = Some(id.into());
        self
    }
}

impl<'a, Message, Renderer> From<MenuKey<'a, Message, Renderer>>
    for Element<'a, Message, Theme, Renderer>
where
    Message: Clone + 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    fn from(keys: MenuKey<'a, Message, Renderer>) -> Self {
        Element::new(keys)
    }
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for MenuKey<'_, Message, Renderer>
where
    Message: Clone,
    Renderer: iced::advanced::Renderer,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<KeyState>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(KeyState::default())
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
        operation.focusable(
            self.id.as_ref(),
            layout.bounds(),
            tree.state.downcast_mut::<KeyState>(),
        );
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
        let state = tree.state.downcast_mut::<KeyState>();
        if is_pointer_press(event) && state.set_focused(false) {
            shell.request_redraw();
        }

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
        if shell.is_event_captured() {
            return;
        }

        let focused = tree.state.downcast_ref::<KeyState>().is_focused();
        if let Event::Keyboard(keyboard::Event::KeyPressed {
            key,
            modifiers,
            repeat,
            ..
        }) = event
            && focused
            && ContextMenuState::is_open_key(key, *modifiers)
        {
            if !repeat {
                shell.publish(self.on_menu.clone());
            }
            shell.capture_event();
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
        if tree.state.downcast_ref::<KeyState>().is_focused() {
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
    use iced::keyboard::key::{Named, Physical};
    use iced::keyboard::{Key, Location, Modifiers};
    use iced::widget::{container, text};

    use super::*;
    use crate::widgets::test_support::modal::Ui;

    const ID: &str = "menu-key-under-test";

    fn key(named: Named, modifiers: Modifiers, repeat: bool) -> Event {
        let key = Key::Named(named);
        Event::Keyboard(keyboard::Event::KeyPressed {
            modified_key: key.clone(),
            key,
            physical_key: Physical::Unidentified(keyboard::key::NativeCode::Unidentified),
            location: Location::Standard,
            modifiers,
            text: None,
            repeat,
        })
    }

    fn region() -> Element<'static, &'static str> {
        container(menu_key(text("tab"), "menu").id(ID)).into()
    }

    fn open_keys() -> [(Named, Modifiers); 2] {
        [
            (Named::ContextMenu, Modifiers::empty()),
            (Named::F10, Modifiers::SHIFT),
        ]
    }

    #[test]
    fn the_menu_key_and_shift_f10_publish_once_while_the_region_has_focus() {
        for (named, modifiers) in open_keys() {
            let mut ui = Ui::new(region());
            ui.focus(ID);

            assert_eq!(ui.send(&[key(named, modifiers, false)], None), ["menu"]);
            assert!(
                ui.send(&[key(named, modifiers, true)], None).is_empty(),
                "a held {named:?} does not reopen the menu"
            );
        }
    }

    #[test]
    fn the_keys_are_left_alone_without_focus_and_other_keys_are_never_taken() {
        let mut ui = Ui::new(region());
        for (named, modifiers) in open_keys() {
            assert!(
                ui.send(&[key(named, modifiers, false)], None).is_empty(),
                "{named:?} without focus"
            );
        }

        ui.focus(ID);
        for (named, modifiers) in [
            (Named::F10, Modifiers::empty()),
            (Named::ContextMenu, Modifiers::CTRL),
            (Named::F10, Modifiers::SHIFT | Modifiers::CTRL),
            (Named::Enter, Modifiers::empty()),
        ] {
            assert!(
                ui.send(&[key(named, modifiers, false)], None).is_empty(),
                "{named:?} {modifiers:?}"
            );
        }
    }

    #[test]
    fn a_pointer_press_takes_focus_away() {
        let mut ui = Ui::new(region());
        ui.focus(ID);
        assert_eq!(ui.focused_position(), Some(0));

        let press = Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
        ui.send(&[press], Some(iced::Point::new(2.0, 2.0)));

        assert_eq!(ui.focused_position(), None);
        assert!(
            ui.send(&[key(Named::ContextMenu, Modifiers::empty(), false)], None)
                .is_empty()
        );
    }

    #[test]
    fn tab_traversal_reaches_the_region() {
        let mut ui = Ui::new(region());

        ui.tab();

        assert_eq!(ui.focused(), Some(Ui::<&str>::named(ID)));
    }
}
