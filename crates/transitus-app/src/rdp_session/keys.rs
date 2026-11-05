//! Text and keys of a send as the input events an RDP server gets for typing them.
//!
//! Text goes as Unicode key events, which the server types whatever its keyboard layout is.
//! Key tokens go as scancodes, since a token names a key (Enter, F5, Ctrl-C), not a character.

use transitus_core::button_bar::{KeyToken, Piece};
use transitus_display::{KeyEvent, RemoteInputEvent, Scancode};

use crate::key_strokes::{KeySink, type_pieces};

/// The input events for the pieces of a send. Characters that have no key are counted, never
/// dropped unnoticed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RdpKeyStrokes {
    events: Vec<RemoteInputEvent>,
    skipped: usize,
}

impl RdpKeyStrokes {
    pub fn from_pieces(pieces: &[Piece<'_>]) -> Self {
        let mut strokes = Self::default();
        strokes.skipped += type_pieces(&mut strokes, pieces);
        strokes
    }

    pub fn events(&self) -> &[RemoteInputEvent] {
        &self.events
    }

    /// How many characters had no key to press.
    pub fn skipped(&self) -> usize {
        self.skipped
    }

    fn event(&mut self, scancode: Option<Scancode>, text: Option<char>, pressed: bool) {
        self.events.push(RemoteInputEvent::Key(KeyEvent::new(
            scancode, text, pressed,
        )));
    }

    fn tap(&mut self, scancode: Scancode) {
        self.event(Some(scancode), None, true);
        self.event(Some(scancode), None, false);
    }

    /// The key a token presses, and whether Control is held around it.
    fn token_key(key: KeyToken) -> Option<(bool, Scancode)> {
        let plain = |code| Some((false, code));
        match key {
            KeyToken::Ctrl(letter) => Scancode::letter(letter).map(|code| (true, code)),
            KeyToken::Nul => Some((true, Scancode::SPACE)),
            KeyToken::Enter => plain(Scancode::ENTER),
            KeyToken::Tab => plain(Scancode::TAB),
            KeyToken::Esc => plain(Scancode::ESC),
            KeyToken::Backspace => plain(Scancode::BACKSPACE),
            KeyToken::Delete => plain(Scancode::DELETE),
            KeyToken::Insert => plain(Scancode::INSERT),
            KeyToken::Space => plain(Scancode::SPACE),
            KeyToken::Up => plain(Scancode::UP),
            KeyToken::Down => plain(Scancode::DOWN),
            KeyToken::Right => plain(Scancode::RIGHT),
            KeyToken::Left => plain(Scancode::LEFT),
            KeyToken::Home => plain(Scancode::HOME),
            KeyToken::End => plain(Scancode::END),
            KeyToken::PageUp => plain(Scancode::PAGE_UP),
            KeyToken::PageDown => plain(Scancode::PAGE_DOWN),
            KeyToken::Function(number) => Scancode::function(number).and_then(plain),
        }
    }
}

impl KeySink for RdpKeyStrokes {
    fn character(&mut self, c: char) -> bool {
        let typed = !c.is_control();
        if typed {
            self.event(None, Some(c), true);
            self.event(None, Some(c), false);
        }
        typed
    }

    fn token(&mut self, key: KeyToken) {
        let Some((control, code)) = Self::token_key(key) else {
            self.skipped += 1;
            return;
        };
        if control {
            self.event(Some(Scancode::CONTROL_LEFT), None, true);
        }
        self.tap(code);
        if control {
            self.event(Some(Scancode::CONTROL_LEFT), None, false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(text: &str) -> Vec<Piece<'_>> {
        vec![Piece::Text(text.into())]
    }

    fn unicode(c: char, pressed: bool) -> RemoteInputEvent {
        RemoteInputEvent::Key(KeyEvent::new(None, Some(c), pressed))
    }

    fn code(scancode: Scancode, pressed: bool) -> RemoteInputEvent {
        RemoteInputEvent::Key(KeyEvent::new(Some(scancode), None, pressed))
    }

    #[test]
    fn text_is_typed_as_unicode_presses_and_releases() {
        let strokes = RdpKeyStrokes::from_pieces(&text("aB1!"));
        let expected: Vec<_> = "aB1!"
            .chars()
            .flat_map(|c| [unicode(c, true), unicode(c, false)])
            .collect();
        assert_eq!(strokes.events(), expected);
        assert_eq!(strokes.skipped(), 0);
    }

    #[test]
    fn a_character_outside_the_basic_plane_is_one_unicode_key() {
        let strokes = RdpKeyStrokes::from_pieces(&text("\u{1F600}"));
        assert_eq!(
            strokes.events(),
            [unicode('\u{1F600}', true), unicode('\u{1F600}', false)]
        );
    }

    #[test]
    fn line_ends_tabs_and_control_characters_are_keys_or_skipped() {
        let strokes = RdpKeyStrokes::from_pieces(&text("a\r\n\tb\x07"));
        assert_eq!(
            strokes.events(),
            [
                unicode('a', true),
                unicode('a', false),
                code(Scancode::ENTER, true),
                code(Scancode::ENTER, false),
                code(Scancode::TAB, true),
                code(Scancode::TAB, false),
                unicode('b', true),
                unicode('b', false),
            ]
        );
        assert_eq!(strokes.skipped(), 1, "the bell has no key");
    }

    #[test]
    fn control_letters_hold_control_around_the_letter() {
        let strokes = RdpKeyStrokes::from_pieces(&[Piece::Key(KeyToken::Ctrl('c'))]);
        assert_eq!(
            strokes.events(),
            [
                code(Scancode::CONTROL_LEFT, true),
                code(Scancode::letter('c').expect("c"), true),
                code(Scancode::letter('c').expect("c"), false),
                code(Scancode::CONTROL_LEFT, false),
            ]
        );
    }

    #[test]
    fn named_keys_are_scancodes_without_text() {
        let strokes = RdpKeyStrokes::from_pieces(&[
            Piece::Key(KeyToken::Up),
            Piece::Key(KeyToken::Function(5)),
        ]);
        assert_eq!(
            strokes.events(),
            [
                code(Scancode::UP, true),
                code(Scancode::UP, false),
                code(Scancode::function(5).expect("F5"), true),
                code(Scancode::function(5).expect("F5"), false),
            ]
        );
    }

    #[test]
    fn a_key_without_a_scancode_is_counted_not_dropped_unnoticed() {
        let strokes = RdpKeyStrokes::from_pieces(&[Piece::Key(KeyToken::Ctrl('1'))]);
        assert!(strokes.events().is_empty());
        assert_eq!(strokes.skipped(), 1);
    }
}
