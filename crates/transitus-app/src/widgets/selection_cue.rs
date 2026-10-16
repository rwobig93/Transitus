//! The cue that marks the selected entry of a strip or list by shape, not only by color (plan
//! item 12-52).
//!
//! A selected tab, dialog tab, profile entry or script run used to differ from its neighbours
//! by a fill or text color alone, which is lost on a monochrome display and for some color
//! vision. Two shapes carry the state instead, and the existing color styling stays on top:
//!
//! - [`marked`]: a leading [`MARKER`] in a fixed-width cell, so selecting an entry never shifts
//!   its label
//! - [`underlined`]: a [`BAR_THICKNESS`] bar under the entry, transparent (but the same size)
//!   while unselected, in the theme's `primary.strong` like the focus ring
//!
//! Both report a [`Cue`] to widget operations (see [`annotate`]) so a test can read the state
//! from a real view.

use iced::widget::{column, container, row, space, text};
use iced::{Alignment, Background, Color, Element, Length, Pixels, Theme};

use super::annotated::annotate;
use crate::strings;

/// Leading text of a selected entry.
pub const MARKER: &str = strings::SELECTED_MARKER;
/// Thickness of the selection bar in logical pixels.
pub const BAR_THICKNESS: f32 = 2.0;
/// The text size of a label that sets none (iced's default), for [`marked`].
pub const DEFAULT_TEXT_SIZE: f32 = 16.0;
/// Width of the marker cell, in ems of the label's text size.
const MARKER_EMS: f32 = 1.2;

/// Which shape a [`Cue`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// The leading [`MARKER`].
    Marker,
    /// The [`BAR_THICKNESS`] bar.
    Bar,
}

/// What a selection cue says, reported to widget operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cue {
    pub shape: Shape,
    pub selected: bool,
}

/// The text of the marker cell for an entry.
pub const fn marker(selected: bool) -> &'static str {
    if selected { MARKER } else { "" }
}

/// The color of the selection bar: `primary.strong`, the focus ring color, which the contrast
/// tests hold to the selection floor against the page in every built-in theme.
pub fn bar_color(theme: &Theme, selected: bool) -> Color {
    if selected {
        theme.extended_palette().primary.strong.color
    } else {
        Color::TRANSPARENT
    }
}

/// `content` led by the selection marker cell, whose width is fixed so it does not move
/// `content` when the marker appears. `size` is the text size of the content, which sets the
/// cell's width.
pub fn marked<'a, Message: 'a>(
    content: impl Into<Element<'a, Message>>,
    selected: bool,
    size: impl Into<Pixels>,
) -> Element<'a, Message> {
    let size = size.into();
    let cell = text(marker(selected))
        .size(size)
        .width(Length::Fixed(size.0 * MARKER_EMS));
    annotate(
        row![cell, content.into()].align_y(Alignment::Center),
        Cue {
            shape: Shape::Marker,
            selected,
        },
    )
}

/// `content` above the selection bar, a [`BAR_THICKNESS`] strip across its full width.
pub fn underlined<'a, Message: 'a>(
    content: impl Into<Element<'a, Message>>,
    selected: bool,
) -> Element<'a, Message> {
    underline(content, selected, Length::Fill)
}

/// [`underlined`] as wide as `content` only, so a row of them sizes each to its title instead of
/// sharing the row.
pub fn underlined_fit<'a, Message: 'a>(
    content: impl Into<Element<'a, Message>>,
    selected: bool,
) -> Element<'a, Message> {
    underline(content, selected, Length::Shrink)
}

fn underline<'a, Message: 'a>(
    content: impl Into<Element<'a, Message>>,
    selected: bool,
    width: Length,
) -> Element<'a, Message> {
    let bar = container(space::horizontal())
        .width(Length::Fill)
        .height(BAR_THICKNESS)
        .style(move |theme: &Theme| container::Style {
            background: Some(Background::Color(bar_color(theme, selected))),
            ..container::Style::default()
        });
    annotate(
        column![content.into(), bar].width(width),
        Cue {
            shape: Shape::Bar,
            selected,
        },
    )
}

#[cfg(test)]
pub(crate) mod probe {
    use iced::Element;

    use super::{Cue, Shape};
    use crate::widgets::annotated::probe::collect;

    /// The `(shape, selected)` cues of a view, in tree order.
    pub fn cues<M: 'static>(view: Element<'_, M>) -> Vec<(Shape, bool)> {
        collect::<Cue, M>(view)
            .into_iter()
            .map(|cue| (cue.shape, cue.selected))
            .collect()
    }

    /// The selected flag of each cue of `shape` in `view`, in tree order: one per entry.
    pub fn flags<M: 'static>(view: Element<'_, M>, shape: Shape) -> Vec<bool> {
        cues(view)
            .into_iter()
            .filter(|cue| cue.0 == shape)
            .map(|cue| cue.1)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use iced::widget::{column, text};

    use super::probe::{cues, flags};
    use super::*;
    use crate::contrast::{Floors, assert_floors};
    use crate::theme::ThemeCatalog;

    #[test]
    fn only_a_selected_entry_has_a_marker() {
        assert_eq!(marker(true), MARKER);
        assert_eq!(marker(false), "");
        assert!(!MARKER.trim().is_empty(), "the marker is a visible glyph");
    }

    #[test]
    fn marked_and_underlined_report_their_state_to_operations() {
        let view: Element<'_, ()> = column![
            marked(text("a"), true, 13),
            marked(text("b"), false, 13),
            underlined(text("c"), true),
            underlined(text("d"), false),
        ]
        .into();

        assert_eq!(
            cues(view),
            [
                (Shape::Marker, true),
                (Shape::Marker, false),
                (Shape::Bar, true),
                (Shape::Bar, false),
            ]
        );
    }

    #[test]
    fn flags_list_the_entries_of_one_shape() {
        let view = || -> Element<'_, ()> {
            column![marked(text("a"), true, 13), underlined(text("b"), false)].into()
        };
        assert_eq!(flags(view(), Shape::Marker), [true]);
        assert_eq!(flags(view(), Shape::Bar), [false]);
    }

    #[test]
    fn the_bar_is_visible_only_on_the_selected_entry_in_every_built_in_theme() {
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let page = theme.extended_palette().background.base.color;
            let on = bar_color(&theme, true);
            let off = bar_color(&theme, false);

            assert!(on.a > 0.99, "{}: visible", app_theme.id);
            assert_eq!(off.a, 0.0, "{}: invisible", app_theme.id);
            // The bar is the focus ring color, which the contrast floors already cover.
            assert_eq!(on, theme.extended_palette().primary.strong.color);
            let floors = if app_theme.id.starts_with("high-contrast") {
                Floors::HIGH_CONTRAST
            } else {
                Floors::BUILT_IN
            };
            assert!(
                on.relative_contrast(page) >= floors.selection,
                "{}: bar contrast {:.2}",
                app_theme.id,
                on.relative_contrast(page)
            );
            assert_floors(&app_theme.id, &theme, &floors);
        }
    }
}
