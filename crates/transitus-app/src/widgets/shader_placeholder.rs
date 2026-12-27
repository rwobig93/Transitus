//! The layer a shader widget keeps above its shader for the time the shader cannot draw.
//!
//! The interim software renderer draws the chrome but no shader primitives, so a terminal or
//! remote display would show nothing. The shader stays in the tree, so its layout, its events and
//! its state do not change; this layer only says why the area is empty.

use iced::widget::{container, space, text};
use iced::{Element, Length};

use crate::strings;
use crate::style;

/// A centered note while `shaders` is false, else an empty layer. The layer is always present so
/// the widgets below it keep their state when it toggles.
pub fn layer<'a, M: 'a>(shaders: bool) -> Element<'a, M> {
    if shaders {
        return space::horizontal().into();
    }
    container(text(strings::WAITING_FOR_GRAPHICS_DEVICE).size(style::TEXT_BASE))
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::widgets::test_support::focus_probe::Probe;

    #[test]
    fn the_note_shows_only_without_shaders() {
        assert_eq!(
            Probe::new(layer::<()>(false)).texts(),
            [strings::WAITING_FOR_GRAPHICS_DEVICE]
        );
        assert!(Probe::new(layer::<()>(true)).texts().is_empty());
    }
}
