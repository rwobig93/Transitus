//! A three-way checkbox for settings that may be left as they are: unchanged (a dash), on (a
//! check) and off (an empty box).
//!
//! It is a [`key_check`] with the state also written beside the box, so the three states differ
//! by shape and by word, never by color alone. Clicking or Space cycles unchanged, on, off and
//! back ([`next`]); focus, the focus ring and the disabled look are the checkbox's own.

use iced::widget::checkbox::Icon as BoxIcon;
use iced::widget::{row, text};
use iced::{Alignment, Element, Pixels, advanced::text as advanced_text};

use super::icon::{ICON_FONT, Icon};
use super::key_check::key_check;
use crate::strings;

const SPACING: f32 = 8.0;

/// What a press of the box changes the state to: unchanged, on, off, unchanged...
pub const fn next(value: Option<bool>) -> Option<bool> {
    match value {
        None => Some(true),
        Some(true) => Some(false),
        Some(false) => None,
    }
}

/// The word beside the box.
pub const fn caption(value: Option<bool>) -> &'static str {
    match value {
        None => strings::BULK_UNCHANGED,
        Some(on) => strings::on_off_label(on),
    }
}

/// A box showing `value` (`None` is unchanged) that publishes `on_change(next(value))` when
/// toggled.
pub fn tri_state<'a, Message: 'a>(
    value: Option<bool>,
    on_change: impl Fn(Option<bool>) -> Message + 'a,
) -> Element<'a, Message> {
    let toggle = key_check(value.unwrap_or(true)).on_toggle(move |_| on_change(next(value)));
    let toggle = if value.is_none() {
        toggle.icon(BoxIcon {
            font: ICON_FONT,
            code_point: Icon::Minus.glyph(),
            size: Some(Pixels(14.0)),
            line_height: iced::widget::text::LineHeight::default(),
            shaping: advanced_text::Shaping::Basic,
        })
    } else {
        toggle
    };
    row![
        text(caption(value)).style(crate::theme::secondary_text),
        toggle
    ]
    .spacing(SPACING)
    .align_y(Alignment::Center)
    .into()
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;

    use super::*;
    use crate::widgets::test_support::modal::Ui;

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Msg {
        Set(Option<bool>),
    }

    fn ui(value: Option<bool>) -> Ui<'static, Msg> {
        Ui::new(tri_state(value, Msg::Set))
    }

    #[test]
    fn the_state_cycles_unchanged_on_off_and_back() {
        assert_eq!(next(None), Some(true));
        assert_eq!(next(Some(true)), Some(false));
        assert_eq!(next(Some(false)), None);
    }

    #[test]
    fn each_state_has_its_own_word() {
        let words = [None, Some(true), Some(false)].map(caption);
        assert_eq!(words, [strings::BULK_UNCHANGED, "On", "Off"]);
    }

    #[test]
    fn space_on_the_focused_box_publishes_the_next_state() {
        for value in [None, Some(true), Some(false)] {
            let mut ui = ui(value);
            ui.tab();
            assert_eq!(ui.focused_position(), Some(0), "{value:?}: one control");

            let published = ui.tap(Named::Space);

            assert_eq!(published, vec![Msg::Set(next(value))], "{value:?}");
        }
    }

    #[test]
    fn enter_leaves_the_box_alone_so_it_still_submits_the_form() {
        let mut ui = ui(None);
        ui.tab();

        assert!(ui.tap(Named::Enter).is_empty());
    }
}
