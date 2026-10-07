//! The keyboard cue of a remote display (12-49): words, not color, telling whether the display
//! holds the keyboard and which chord changes that. A tab's bar shows it while the display is on
//! screen, so a keyboard-only user can find both the way in and the way out.
//!
//! The chord is `workspace::Action::DisplayKeyboard` (Ctrl+Shift+K): it takes the keyboard when
//! the focused tile holds a display and gives it back when the display has it. The texts live
//! here, next to the widget that owns the capture, until the string catalog adopts them.

use iced::Element;
use iced::widget::text;

/// The chord that takes and releases the keyboard, as shown to the user.
pub const CHORD: &str = "Ctrl+Shift+K";

/// The persistent text for a display that holds the keyboard (`captured`) or does not.
pub fn text_for(captured: bool) -> String {
    if captured {
        format!("Keyboard captured: {CHORD} releases it")
    } else {
        format!("Keyboard not captured: click the display or press {CHORD}")
    }
}

/// The cue as a line of a status bar.
pub fn view<'a, M: 'a>(captured: bool) -> Element<'a, M> {
    text(text_for(captured)).size(12).into()
}

#[cfg(test)]
mod tests {
    use iced::keyboard::{Key, Modifiers};

    use super::*;
    use crate::reserved_keys::Reserved;
    use crate::workspace::Action;

    #[test]
    fn the_text_names_the_state_and_the_chord_in_words() {
        assert_ne!(text_for(true), text_for(false));
        assert!(text_for(true).contains("captured"));
        assert!(text_for(true).contains(CHORD));
        assert!(text_for(false).contains(CHORD));
        assert!(text_for(false).contains("not captured"));
    }

    /// The chord the words name is the chord the workspace acts on, and it is reserved.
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
}
