//! Modal dialogs. Each dialog is its own module with its own state, `Message`, `update` and
//! view (see the how-to in `app.rs`); this file holds what they share.

pub mod profile_editors;
pub mod session_editor;

use iced::widget::{center, container, opaque, stack};
use iced::{Color, Element, Length};

/// How dark the backdrop behind a modal dialog is.
const BACKDROP_ALPHA: f32 = 0.55;

/// Draws `dialog` centred over `base`, dimming `base` and keeping every click that lands
/// outside the dialog away from it.
pub fn modal<'a, M: 'a>(base: Element<'a, M>, dialog: Element<'a, M>) -> Element<'a, M> {
    let backdrop = container(center(opaque(dialog)))
        .width(Length::Fill)
        .height(Length::Fill)
        .style(|_theme| container::Style {
            background: Some(Color::from_rgba(0.0, 0.0, 0.0, BACKDROP_ALPHA).into()),
            ..container::Style::default()
        });
    stack![base, opaque(backdrop)].into()
}
