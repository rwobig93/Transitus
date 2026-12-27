//! The input capture cue of a remote display: a pill in the theme's success or danger
//! color, with the words as well so color is never the only signal, telling whether the display
//! holds the keyboard and which chord changes that. A tab's bar shows it first while the display
//! is on screen, so a keyboard-only user can find both the way in and the way out.
//!
//! The chord is `chords::workspace::Action::DisplayKeyboard` (Ctrl+Shift+K): it takes the keyboard when
//! the focused tile holds a display and gives it back when the display has it.

use iced::widget::tooltip::Position;
use iced::widget::{container, mouse_area, row, text};
use iced::{Alignment, Element, mouse};

use crate::strings;
use crate::style::{self, PillKind};
use crate::theme::secondary_text;
use crate::widgets::named_button::{tip, tip_element};
use crate::widgets::ui::Pill;

/// The chord that takes and releases the keyboard, as shown to the user.
pub const CHORD: &str = "Ctrl+Shift+K";

/// Widest the explanation grows before it wraps.
const TIP_WIDTH: f32 = 320.0;

/// Whether a display holds the keyboard, and how that is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cue {
    captured: bool,
}

impl Cue {
    pub const fn new(captured: bool) -> Self {
        Self { captured }
    }

    /// The words in the pill.
    pub const fn label(self) -> &'static str {
        if self.captured {
            strings::REMOTE_DISPLAY_INPUT_CAPTURED
        } else {
            strings::REMOTE_DISPLAY_INPUT_IGNORED
        }
    }

    /// The explanation shown on hover.
    pub fn explanation(self) -> String {
        if self.captured {
            strings::remote_display_input_captured_tip(CHORD)
        } else {
            strings::remote_display_input_ignored_tip(CHORD)
        }
    }

    /// The pill's kind: success when captured, danger when not.
    pub fn kind(self) -> PillKind {
        if self.captured {
            PillKind::Success
        } else {
            PillKind::Danger
        }
    }

    /// The filled pill alone.
    pub fn pill<'a, M: Clone + 'a>(self) -> Element<'a, M> {
        Pill::new(self.kind(), self.label()).view()
    }

    /// The pill and the chord, as the first item of a status bar's summary row. Pressing it
    /// sends `on_press`, which takes or releases the keyboard like the chord.
    pub fn view<'a, M: Clone + 'a>(self, on_press: M) -> Element<'a, M> {
        let cue = row![
            self.pill(),
            text(CHORD).size(style::TEXT_SM).style(secondary_text)
        ]
        .spacing(style::SPACE_XS)
        .align_y(Alignment::Center);
        let cue = mouse_area(cue)
            .on_press(on_press)
            .interaction(mouse::Interaction::Pointer);
        tip(
            cue,
            container(tip_element(&self.explanation())).max_width(TIP_WIDTH),
            Position::Bottom,
        )
    }
}

/// The cue as the first item of a status bar's summary row.
pub fn view<'a, M: Clone + 'a>(captured: bool, on_press: M) -> Element<'a, M> {
    Cue::new(captured).view(on_press)
}

#[cfg(test)]
mod tests {
    use iced::advanced::widget::{Id, Operation};
    use iced::keyboard::{Key, Modifiers};
    use iced::{Background, Rectangle};

    use super::*;
    use crate::chords::Reserved;
    use crate::chords::workspace::Action;
    use crate::theme::ThemeCatalog;
    use crate::widgets::named_button::TipDelay;
    use crate::widgets::test_support::focus_probe::Probe;

    /// Every text a view shows, in tree order.
    struct Texts(Vec<String>);

    impl Operation for Texts {
        fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
            self.0.push(text.to_owned());
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    fn shown(captured: bool) -> Vec<String> {
        TipDelay::instant_on_this_thread();
        let mut texts = Texts(Vec::new());
        Probe::new(view(captured, ())).operate(&mut texts);
        texts.0
    }

    #[test]
    fn the_pill_names_the_state_in_words_and_the_chord_follows_it() {
        assert_eq!(shown(true), [strings::REMOTE_DISPLAY_INPUT_CAPTURED, CHORD]);
        assert_eq!(shown(false), [strings::REMOTE_DISPLAY_INPUT_IGNORED, CHORD]);
        assert_eq!(Cue::new(true).label(), "Input captured");
        assert_eq!(Cue::new(false).label(), "Input ignored");
    }

    #[test]
    fn the_explanation_covers_the_state_and_names_the_chord() {
        let captured = Cue::new(true).explanation();
        let ignored = Cue::new(false).explanation();
        assert_ne!(captured, ignored);
        for tip in [&captured, &ignored] {
            assert!(tip.contains(CHORD), "{tip}");
        }
        assert!(captured.contains("remote"), "{captured}");
        assert!(ignored.contains("click"), "{ignored}");
    }

    /// The pill follows the theme's success and danger colors, so editing them recolors it.
    #[test]
    fn the_pill_is_filled_with_the_theme_success_or_danger_pair() {
        for theme in ThemeCatalog::builtin().themes() {
            let theme = theme.iced();
            let palette = theme.extended_palette();
            for (captured, pair) in [(true, palette.success.base), (false, palette.danger.base)] {
                let style = style::pill(&theme, Cue::new(captured).kind());
                assert_eq!(
                    style.background,
                    Some(Background::Color(pair.color)),
                    "captured {captured}"
                );
                assert_eq!(style.text_color, Some(pair.text), "captured {captured}");
            }
        }
    }

    #[test]
    fn the_named_chord_is_the_one_the_workspace_acts_on() {
        let key = Key::Character("k".into());
        let modifiers = Modifiers::CTRL | Modifiers::SHIFT;
        assert_eq!(
            Reserved::of(&key, modifiers),
            Some(Reserved::Workspace(Action::DisplayKeyboard))
        );
        assert_eq!(CHORD, "Ctrl+Shift+K");
    }

    #[test]
    fn a_right_click_on_the_capture_cue_does_nothing() {
        for captured in [true, false] {
            let mut probe = Probe::new(view(captured, "pressed"));
            let right = iced::Event::Mouse(iced::mouse::Event::ButtonPressed(
                iced::mouse::Button::Right,
            ));
            assert!(
                probe
                    .send_at(&[right], iced::Point::new(8.0, 8.0))
                    .is_empty()
            );
        }
    }
}
