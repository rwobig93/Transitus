//! The button kinds of the app and the row that right-aligns a dialog's buttons.

use iced::widget::{button, row, space, text};
use iced::{Element, Theme};

use crate::style;
use crate::widgets::icon::Icon;
use crate::widgets::key_button::{KeyButton, key_button};
use crate::widgets::named_button::{NamedButton, named_icon};

/// How a button looks and what it asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonKind {
    /// The main action.
    Primary,
    /// An ordinary action.
    Secondary,
    /// A destructive action.
    Danger,
    /// A quiet action, filled only under the pointer.
    Ghost,
    /// A small action in a panel or drawer header.
    Header,
}

impl ButtonKind {
    /// The style function of this kind.
    pub fn style(self) -> fn(&Theme, button::Status) -> button::Style {
        match self {
            Self::Primary => style::button_primary,
            Self::Secondary => style::button_secondary,
            Self::Danger => style::button_danger,
            Self::Ghost => style::button_ghost,
            Self::Header => style::button_header,
        }
    }

    /// A button with a text label at the regular size.
    pub fn button<'a, M: Clone + 'a>(self, label: impl text::IntoFragment<'a>) -> KeyButton<'a, M> {
        key_button(text(label).size(style::TEXT_BASE)).style(self.style())
    }

    /// A button with a text label at the small size, for panels, drawers and headers.
    pub fn compact<'a, M: Clone + 'a>(
        self,
        label: impl text::IntoFragment<'a>,
    ) -> KeyButton<'a, M> {
        key_button(text(label).size(style::TEXT_SM))
            .padding(style::COMPACT_PADDING)
            .style(self.style())
    }

    /// An icon button named `name`; chain `.size(style::ICON_MD)` for the larger glyph.
    pub fn icon<'a, M: Clone + 'a>(
        self,
        icon: Icon,
        name: &'a str,
        on_press: Option<M>,
    ) -> NamedButton<'a, M> {
        named_icon(icon, name, on_press)
            .size(style::ICON_SM)
            .style(self.style())
    }
}

/// The buttons at the foot of a dialog: pushed to the right edge, in the order they are added.
pub struct ButtonRow<'a, M> {
    buttons: Vec<Element<'a, M>>,
}

impl<'a, M: 'a> ButtonRow<'a, M> {
    pub fn new() -> Self {
        Self {
            buttons: Vec::new(),
        }
    }

    #[must_use]
    pub fn push(mut self, button: impl Into<Element<'a, M>>) -> Self {
        self.buttons.push(button.into());
        self
    }

    pub fn view(self) -> Element<'a, M> {
        row![space::horizontal()]
            .extend(self.buttons)
            .spacing(style::SPACE_SM)
            .into()
    }
}

impl<'a, M: 'a> Default for ButtonRow<'a, M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a, M: 'a> From<ButtonRow<'a, M>> for Element<'a, M> {
    fn from(row: ButtonRow<'a, M>) -> Self {
        row.view()
    }
}

#[cfg(test)]
mod tests {
    use iced::advanced::widget::operation::focusable::Focusable;
    use iced::advanced::widget::{Id, Operation};
    use iced::keyboard::key::Named;
    use iced::{Point, Rectangle, Size};

    use super::*;
    use crate::panels::focus_probe::Probe;
    use crate::theme::ThemeCatalog;

    const KINDS: [ButtonKind; 5] = [
        ButtonKind::Primary,
        ButtonKind::Secondary,
        ButtonKind::Danger,
        ButtonKind::Ghost,
        ButtonKind::Header,
    ];

    fn click() -> [iced::Event; 2] {
        [
            iced::Event::Mouse(iced::mouse::Event::ButtonPressed(iced::mouse::Button::Left)),
            iced::Event::Mouse(iced::mouse::Event::ButtonReleased(
                iced::mouse::Button::Left,
            )),
        ]
    }

    /// The bounds of the one focusable in `view`.
    fn bounds_of(view: Element<'_, ()>) -> Rectangle {
        struct Found(Vec<Rectangle>);

        impl Operation for Found {
            fn focusable(&mut self, _: Option<&Id>, bounds: Rectangle, _: &mut dyn Focusable) {
                self.0.push(bounds);
            }

            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
        }

        let mut found = Found(Vec::new());
        Probe::new(view).operate(&mut found);
        assert_eq!(found.0.len(), 1);
        found.0[0]
    }

    #[test]
    fn every_kind_maps_to_its_style_function_in_every_state() {
        let expected: [fn(&Theme, button::Status) -> button::Style; 5] = [
            style::button_primary,
            style::button_secondary,
            style::button_danger,
            style::button_ghost,
            style::button_header,
        ];
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            for (kind, expected) in KINDS.into_iter().zip(expected) {
                for status in [
                    button::Status::Active,
                    button::Status::Hovered,
                    button::Status::Pressed,
                    button::Status::Disabled,
                ] {
                    assert_eq!(
                        (kind.style())(&theme, status),
                        expected(&theme, status),
                        "{} {kind:?} {status:?}",
                        app_theme.id
                    );
                }
            }
            assert_ne!(
                (ButtonKind::Primary.style())(&theme, button::Status::Active),
                (ButtonKind::Secondary.style())(&theme, button::Status::Active),
                "{}: the kinds look different",
                app_theme.id
            );
        }
    }

    #[test]
    fn a_compact_button_is_shorter_than_a_regular_one_with_the_same_label() {
        for kind in KINDS {
            let regular = bounds_of(kind.button("Label").on_press(()).into());
            let compact = bounds_of(kind.compact("Label").on_press(()).into());

            assert!(compact.height < regular.height, "{kind:?}");
            assert!(compact.width < regular.width, "{kind:?}");
        }
    }

    #[test]
    fn each_kind_is_one_focusable_and_a_missing_press_is_not_focusable() {
        for kind in KINDS {
            let regular = kind.button::<()>("Label").on_press(());
            assert_eq!(Probe::new(regular.into()).focusable_count(), 1, "{kind:?}");
            let compact = kind.compact::<()>("Label").on_press(());
            assert_eq!(Probe::new(compact.into()).focusable_count(), 1, "{kind:?}");
            let unpressable = kind.button::<()>("Label");
            assert_eq!(
                Probe::new(unpressable.into()).focusable_count(),
                0,
                "{kind:?}"
            );
            let icon = kind.icon(Icon::Close, "Close", Some(()));
            assert_eq!(Probe::new(icon.into()).focusable_count(), 1, "{kind:?}");
            let disabled = kind.icon::<()>(Icon::Close, "Close", None);
            assert_eq!(Probe::new(disabled.into()).focusable_count(), 0, "{kind:?}");
        }
    }

    #[test]
    fn an_icon_button_is_drawn_at_the_small_icon_size_unless_asked_otherwise() {
        let small = ButtonKind::Ghost.icon(Icon::Close, "Close", Some(()));
        let large = ButtonKind::Ghost
            .icon(Icon::Close, "Close", Some(()))
            .size(style::ICON_MD);

        assert!(bounds_of(small.into()).height < bounds_of(large.into()).height);
    }

    #[test]
    fn a_button_row_sits_at_the_right_edge_in_push_order() {
        let row = ButtonRow::new()
            .push(ButtonKind::Secondary.button("Cancel").on_press("cancel"))
            .push(ButtonKind::Primary.button("Save").on_press("save"));
        let mut window = Probe::sized(row.into(), Size::new(400.0, 80.0));

        assert_eq!(
            window.activate_each(Named::Enter),
            [["cancel"], ["save"]],
            "focus order is push order"
        );
        let near_right = Point::new(392.0, 12.0);
        assert_eq!(window.send_at(&click(), near_right), ["save"]);
        let near_left = Point::new(8.0, 12.0);
        assert!(window.send_at(&click(), near_left).is_empty());
    }
}
