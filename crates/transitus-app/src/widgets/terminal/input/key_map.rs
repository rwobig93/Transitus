use transitus_core::model::{ChordKey, KeyChord, KeyMappingProfile};

use super::keys::{Key, KeyInput, KeyModes, NamedKey, encode_key};

/// What the bound chords of one key mapping send, encoded once when the mapping is read. A
/// chord without a binding keeps its xterm encoding ([`encode_key`]), so an empty map changes
/// nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyMap {
    /// Each bound chord and its bytes; `None` sends nothing.
    bindings: Vec<(KeyChord, Option<Vec<u8>>)>,
}

/// The map that binds nothing, for a context with no session behind it.
static EMPTY: KeyMap = KeyMap {
    bindings: Vec::new(),
};

impl KeyMap {
    /// The map that binds nothing.
    pub fn empty() -> &'static Self {
        &EMPTY
    }

    /// The bindings of `profile`. The first binding of a chord wins, as in
    /// [`KeyMappingProfile::binding`]; one whose text cannot be encoded is left out (logged), so
    /// its key keeps the usual encoding.
    pub fn of(profile: &KeyMappingProfile) -> Self {
        let mut bindings: Vec<(KeyChord, Option<Vec<u8>>)> =
            Vec::with_capacity(profile.bindings.len());
        for binding in &profile.bindings {
            if bindings.iter().any(|(chord, _)| *chord == binding.chord) {
                continue;
            }
            match binding.action.bytes() {
                Ok(bytes) => {
                    bindings.push((binding.chord, bytes.filter(|bytes| !bytes.is_empty())));
                }
                Err(err) => tracing::warn!(
                    chord = %binding.chord,
                    error = %err,
                    "a key binding that cannot be encoded is left out"
                ),
            }
        }
        Self { bindings }
    }

    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    /// The binding of the chord `input` is: `Some(None)` for a binding that sends nothing, `None`
    /// when the chord is not bound (or is no chord a mapping can bind).
    pub fn bound(&self, input: &KeyInput) -> Option<Option<&[u8]>> {
        let chord = chord_of(input)?;
        self.bindings
            .iter()
            .find(|(bound, _)| *bound == chord)
            .map(|(_, bytes)| bytes.as_deref())
    }

    /// The bytes `input` sends in `modes`: its binding's when it has one (none for a binding that
    /// sends nothing), else xterm's.
    pub fn encode(&self, input: &KeyInput, modes: KeyModes) -> Option<Vec<u8>> {
        match self.bound(input) {
            Some(bytes) => bytes.map(<[u8]>::to_vec),
            None => encode_key(input, modes),
        }
    }
}

/// The chord of a key press, when a mapping can bind it: a named key from [`ChordKey`] with the
/// Ctrl, Alt and Shift it was pressed with. Characters, keypad keys with NumLock on, Enter, Tab,
/// Escape and any press with the logo key held (left to the OS) are never bound.
pub fn chord_of(input: &KeyInput) -> Option<KeyChord> {
    let Key::Named(named) = input.key else {
        return None;
    };
    if input.mods.logo {
        return None;
    }
    let key = match named {
        NamedKey::Backspace => ChordKey::Backspace,
        NamedKey::Delete => ChordKey::Delete,
        NamedKey::Insert => ChordKey::Insert,
        NamedKey::Home => ChordKey::Home,
        NamedKey::End => ChordKey::End,
        NamedKey::PageUp => ChordKey::PageUp,
        NamedKey::PageDown => ChordKey::PageDown,
        NamedKey::Up => ChordKey::Up,
        NamedKey::Down => ChordKey::Down,
        NamedKey::Left => ChordKey::Left,
        NamedKey::Right => ChordKey::Right,
        NamedKey::F(n) if (1..=ChordKey::MAX_FUNCTION).contains(&n) => ChordKey::F(n),
        NamedKey::F(_) | NamedKey::Enter | NamedKey::Tab | NamedKey::Escape => return None,
    };
    Some(KeyChord {
        key,
        ctrl: input.mods.ctrl,
        alt: input.mods.alt,
        shift: input.mods.shift,
    })
}
