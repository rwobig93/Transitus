//! The small dot in front of a session's name in the Sessions panel that shows its color.
//!
//! The dot is annotated with an [`AccentMark`] naming the color, so a widget operation (and a
//! future accessibility tree) reads it as text; the row's tip names the color too. In a
//! high-contrast theme the dot takes the body text color, see [`Derived::accent_mark`].

use iced::widget::{container, space};
use iced::{Border, Element, Length, Theme, border};
use transitus_core::model::SessionAccent;

use super::annotated::annotate;
use crate::strings;
use crate::theme::Derived;

/// The diameter of the dot.
pub const DOT_SIZE: f32 = 8.0;

/// What an operation reads from the dot: the color it stands for and its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccentMark {
    pub accent: SessionAccent,
    pub name: String,
}

/// A round dot in the color of `accent`, outlined in the text color of the row it sits on
/// (`selected`: the selected row's) so it stays visible on any fill.
pub fn accent_dot<'a, M: 'a>(accent: SessionAccent, selected: bool) -> Element<'a, M> {
    let dot = container(space())
        .width(Length::Fixed(DOT_SIZE))
        .height(Length::Fixed(DOT_SIZE))
        .style(move |theme: &Theme| dot_style(theme, accent, selected));
    annotate(
        dot,
        AccentMark {
            accent,
            name: strings::session_accent_tip(accent),
        },
    )
}

fn dot_style(theme: &Theme, accent: SessionAccent, selected: bool) -> container::Style {
    let outline = if selected {
        Derived::selected_row(theme).text
    } else {
        theme.palette().text
    };
    container::Style {
        background: Some(Derived::accent_mark(theme, accent).into()),
        border: Border {
            color: outline,
            width: 1.0,
            radius: border::radius(DOT_SIZE / 2.0),
        },
        ..container::Style::default()
    }
}

#[cfg(test)]
mod tests {
    use iced::Background;

    use super::*;
    use crate::theme::ThemeCatalog;

    #[test]
    fn a_dot_of_a_custom_color_is_filled_with_the_adjusted_color_and_named_by_its_hex() {
        let custom = SessionAccent::Custom(transitus_core::model::Rgb { r: 0, g: 0, b: 0 });
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let style = dot_style(&theme, custom, false);
            assert_eq!(
                style.background,
                Some(Background::Color(Derived::accent_mark(&theme, custom))),
                "{}",
                app_theme.id
            );
        }
        assert_eq!(strings::session_accent_tip(custom), "Color: Custom #000000");
    }

    #[test]
    fn the_dot_is_filled_with_the_mark_color_and_outlined_in_the_row_text() {
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            for selected in [false, true] {
                let style = dot_style(&theme, SessionAccent::Teal, selected);
                assert_eq!(
                    style.background,
                    Some(Background::Color(Derived::accent_mark(
                        &theme,
                        SessionAccent::Teal
                    ))),
                    "{}",
                    app_theme.id
                );
                let text = if selected {
                    Derived::selected_row(&theme).text
                } else {
                    theme.palette().text
                };
                assert_eq!(style.border.color, text, "{}", app_theme.id);
            }
        }
    }
}
