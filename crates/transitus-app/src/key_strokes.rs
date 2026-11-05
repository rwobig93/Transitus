//! Text and key tokens of a send, walked once for every remote desktop protocol: what counts as
//! a key press of its own (a line end, Tab, Escape, Backspace) and which characters have no key.
//! A protocol supplies only how one character and one [`KeyToken`] become its key events
//! ([`KeySink`]).

use transitus_core::button_bar::{KeyToken, Piece};

/// Where the keys of a send are written, as the events of one protocol.
pub trait KeySink {
    /// Types `c` as the keyboard would; false when the protocol has no key for it.
    fn character(&mut self, c: char) -> bool;

    /// Presses `key`, holding Control around it for the tokens that need it.
    fn token(&mut self, key: KeyToken);
}

/// Writes `pieces` to `sink`; how many characters had no key and were left out.
pub fn type_pieces(sink: &mut impl KeySink, pieces: &[Piece<'_>]) -> usize {
    let mut skipped = 0;
    for piece in pieces {
        match piece {
            Piece::Text(text) => skipped += type_text(sink, text),
            Piece::Key(key) => sink.token(*key),
        }
    }
    skipped
}

fn type_text(sink: &mut impl KeySink, text: &str) -> usize {
    let mut skipped = 0;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                // CR LF is one Enter, as a line ending is.
                chars.next_if_eq(&'\n');
                sink.token(KeyToken::Enter);
            }
            '\n' => sink.token(KeyToken::Enter),
            '\t' => sink.token(KeyToken::Tab),
            '\x1b' => sink.token(KeyToken::Esc),
            '\x08' => sink.token(KeyToken::Backspace),
            c if !sink.character(c) => skipped += 1,
            _ => {}
        }
    }
    skipped
}
