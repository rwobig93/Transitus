//! The small protocol label in front of a session's name, shared by the Sessions panel rows and
//! the connect bar matches so the two lists cannot drift apart.

use iced::widget::text;
use iced::{Element, Theme};

use crate::theme;

/// The text size of the tag.
pub const TAG_SIZE: f32 = 11.0;

/// Secondary text inside a row. On a selected row it takes the row's own text color: the
/// secondary color is derived for the page, and on the selection fill it would all but vanish.
pub fn secondary_in_row(theme: &Theme, selected: bool) -> text::Style {
    if selected {
        text::Style {
            color: Some(theme::Derived::selected_row(theme).text),
        }
    } else {
        theme::secondary_text(theme)
    }
}

/// A protocol label such as `SSH` in small secondary text.
pub struct ProtocolTag {
    label: &'static str,
    selected: bool,
}

impl ProtocolTag {
    pub fn new(label: &'static str) -> Self {
        Self {
            label,
            selected: false,
        }
    }

    /// Whether the tag sits on a selected row, where it takes the row's text color.
    #[must_use]
    pub fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }

    pub fn view<'a, M: 'a>(self) -> Element<'a, M> {
        let selected = self.selected;
        text(self.label)
            .size(TAG_SIZE)
            .style(move |theme: &Theme| secondary_in_row(theme, selected))
            .into()
    }
}

#[cfg(test)]
mod tests {
    use iced::Color;

    use super::*;

    fn color(style: text::Style) -> Color {
        style.color.expect("a color")
    }

    #[test]
    fn the_tag_is_secondary_text_and_takes_the_row_color_on_a_selected_row() {
        for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            assert_eq!(
                color(secondary_in_row(&theme, false)),
                crate::theme::Derived::secondary_text(&theme)
            );
            assert_eq!(
                color(secondary_in_row(&theme, true)),
                crate::theme::Derived::selected_row(&theme).text
            );
        }
    }

    #[test]
    fn the_tag_draws_its_label() {
        use crate::widgets::test_support::texts::texts;

        let shown = texts(ProtocolTag::new("SSH").selected(true).view::<()>());
        assert_eq!(shown, ["SSH"]);
    }
}
