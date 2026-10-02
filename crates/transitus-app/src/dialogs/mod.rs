//! Modal dialogs. Each dialog is its own module with its own state, `Message`, `update` and
//! view (see the how-to in `app.rs`); this file holds what they share.
//!
//! # Keyboard
//!
//! Tab and Shift+Tab move focus between the focusable widgets of a dialog (text fields, and
//! `key_button`s); [`modal`] keeps focus operations from reaching what the dialog covers. The
//! rules for when Tab is ours (never while a terminal owns the keyboard) are in [`focus`].

pub mod focus;
pub mod profile_editors;
pub mod session_editor;

use iced::widget::{center, container, opaque, stack};
use iced::{Color, Element, Length, Theme};

pub use focus::{FocusKeys, FocusMove, KeyboardOwner};

/// How dark the backdrop behind a modal dialog is.
const BACKDROP_ALPHA: f32 = 0.55;

/// Draws `dialog` centred over `base`, dimming `base` and keeping every click that lands
/// outside the dialog, and every focus move (Tab), away from it.
pub fn modal<'a, M: 'a, R: iced::advanced::Renderer + 'a>(
    base: Element<'a, M, Theme, R>,
    dialog: Element<'a, M, Theme, R>,
) -> Element<'a, M, Theme, R> {
    let backdrop = container(center(opaque(dialog)))
        .width(Length::Fill)
        .height(Length::Fill)
        .style(|_theme| container::Style {
            background: Some(Color::from_rgba(0.0, 0.0, 0.0, BACKDROP_ALPHA).into()),
            ..container::Style::default()
        });
    stack![focus::inert(base), opaque(backdrop)].into()
}
