use std::fmt;

use serde::{Deserialize, Serialize};

use crate::broadcast::{RawError, SendMode};
use crate::button_bar::Piece;
use crate::model::id_type;

id_type!(KeyMappingProfileId, "Unique id of a [`KeyMappingProfile`].");

impl KeyMappingProfileId {
    /// The pinned id of the built-in `Default` mapping, which binds nothing: the terminal
    /// baseline of every protocol with a terminal.
    pub const BUILTIN_DEFAULT: Self = Self(uuid::Uuid::from_u128(
        0x2aa2_9eae_1e36_508c_9945_838e_d04c_9076,
    ));
}

/// The key of a [`KeyChord`]: one of the keys whose terminal encoding a mapping can replace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ChordKey {
    Backspace,
    Delete,
    Insert,
    Home,
    End,
    PageUp,
    PageDown,
    Up,
    Down,
    Left,
    Right,
    /// F1 to F24.
    F(u8),
}

impl ChordKey {
    /// The highest function key a chord can name.
    pub const MAX_FUNCTION: u8 = 24;

    const NAMED: [(&'static str, ChordKey); 11] = [
        ("backspace", ChordKey::Backspace),
        ("delete", ChordKey::Delete),
        ("insert", ChordKey::Insert),
        ("home", ChordKey::Home),
        ("end", ChordKey::End),
        ("pageup", ChordKey::PageUp),
        ("pagedown", ChordKey::PageDown),
        ("up", ChordKey::Up),
        ("down", ChordKey::Down),
        ("left", ChordKey::Left),
        ("right", ChordKey::Right),
    ];

    /// Every key a chord can name, in the order an editor lists them.
    pub fn all() -> impl Iterator<Item = ChordKey> {
        Self::NAMED
            .into_iter()
            .map(|(_, key)| key)
            .chain((1..=Self::MAX_FUNCTION).map(ChordKey::F))
    }

    /// Reads a key name, case-insensitively (`pageup`, `F5`).
    pub fn parse(name: &str) -> Option<Self> {
        let lower = name.trim().to_ascii_lowercase();
        if let Some(number) = lower.strip_prefix('f')
            && let Ok(number) = number.parse::<u8>()
        {
            return (1..=Self::MAX_FUNCTION)
                .contains(&number)
                .then_some(Self::F(number));
        }
        Self::NAMED
            .iter()
            .find(|(candidate, _)| *candidate == lower)
            .map(|(_, key)| *key)
    }
}

impl fmt::Display for ChordKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Backspace => "Backspace",
            Self::Delete => "Delete",
            Self::Insert => "Insert",
            Self::Home => "Home",
            Self::End => "End",
            Self::PageUp => "PageUp",
            Self::PageDown => "PageDown",
            Self::Up => "Up",
            Self::Down => "Down",
            Self::Left => "Left",
            Self::Right => "Right",
            Self::F(number) => return write!(f, "F{number}"),
        };
        f.write_str(name)
    }
}

/// A chord that cannot be read.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not a key chord such as `Ctrl+Left` or `F5`")]
pub struct ChordError(pub String);

/// A key plus modifiers, written `Ctrl+Alt+Shift+Key` (modifiers in that order, each at most
/// once). Stored as that text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
#[cfg_attr(
    feature = "jsonschema",
    derive(schemars::JsonSchema),
    schemars(with = "String")
)]
pub struct KeyChord {
    pub key: ChordKey,
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
}

impl KeyChord {
    /// The key with no modifier.
    pub const fn plain(key: ChordKey) -> Self {
        Self {
            key,
            ctrl: false,
            alt: false,
            shift: false,
        }
    }

    /// The key with Ctrl held.
    pub const fn ctrl(key: ChordKey) -> Self {
        Self {
            ctrl: true,
            ..Self::plain(key)
        }
    }

    pub fn parse(text: &str) -> Result<Self, ChordError> {
        let err = || ChordError(text.to_owned());
        let mut parts: Vec<&str> = text.split('+').collect();
        let key = ChordKey::parse(parts.pop().ok_or_else(err)?).ok_or_else(err)?;
        let mut chord = Self::plain(key);
        for part in parts {
            let flag = match part.trim().to_ascii_lowercase().as_str() {
                "ctrl" => &mut chord.ctrl,
                "alt" => &mut chord.alt,
                "shift" => &mut chord.shift,
                _ => return Err(err()),
            };
            if std::mem::replace(flag, true) {
                return Err(err());
            }
        }
        Ok(chord)
    }
}

impl fmt::Display for KeyChord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (held, name) in [
            (self.ctrl, "Ctrl"),
            (self.alt, "Alt"),
            (self.shift, "Shift"),
        ] {
            if held {
                write!(f, "{name}+")?;
            }
        }
        write!(f, "{}", self.key)
    }
}

impl TryFrom<String> for KeyChord {
    type Error = ChordError;

    fn try_from(text: String) -> Result<Self, ChordError> {
        Self::parse(&text)
    }
}

impl From<KeyChord> for String {
    fn from(chord: KeyChord) -> Self {
        chord.to_string()
    }
}

/// `KeyAction` as the JSON schema subset the API typings support: a one-entry object or `"ignore"`.
#[cfg(feature = "jsonschema")]
fn action_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "anyOf": [
            { "type": "object", "additionalProperties": { "type": "string" } },
            { "type": "string", "const": "ignore" }
        ]
    })
}

/// What a bound key does instead of its usual encoding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "jsonschema",
    derive(schemars::JsonSchema),
    schemars(schema_with = "action_schema")
)]
pub enum KeyAction {
    /// Sends these bytes, written in the raw send syntax (`{key:ctrl-h}`, `{key:esc}b`; see
    /// [`SendMode::encode_raw`]).
    Send(String),
    /// Sends nothing.
    Ignore,
}

impl KeyAction {
    /// The bytes to write: `None` for [`Self::Ignore`].
    pub fn bytes(&self) -> Result<Option<Vec<u8>>, RawError> {
        match self {
            Self::Send(spec) => SendMode::encode_raw(spec).map(Some),
            Self::Ignore => Ok(None),
        }
    }

    /// What a send reads as to a person: keys by name and typed text as it is, joined with
    /// commas (`Esc, b`). `None` for [`Self::Ignore`] and for text that cannot be read.
    pub fn describe(&self) -> Option<String> {
        let Self::Send(spec) = self else {
            return None;
        };
        let pieces = SendMode::raw_pieces(spec).ok()?;
        let parts: Vec<String> = pieces
            .into_iter()
            .map(|piece| match piece {
                Piece::Text(text) => text.into_owned(),
                Piece::Key(key) => key.label(),
            })
            .collect();
        Some(parts.join(", "))
    }
}

/// One entry of a [`KeyMappingProfile`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct KeyBinding {
    pub chord: KeyChord,
    pub action: KeyAction,
}

impl KeyBinding {
    /// A binding that sends the raw-syntax `spec`.
    pub fn send(chord: KeyChord, spec: &str) -> Self {
        Self {
            chord,
            action: KeyAction::Send(spec.to_owned()),
        }
    }
}

/// Replaces what some keys send to the terminal: a chord with no binding keeps its usual
/// encoding, so an empty profile changes nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct KeyMappingProfile {
    pub id: KeyMappingProfileId,
    pub name: String,
    pub bindings: Vec<KeyBinding>,
    pub schema_version: u32,
}

impl KeyMappingProfile {
    /// Current schema version for [`KeyMappingProfile`], consumed by storage migrations.
    pub const SCHEMA_VERSION: u32 = 1;

    /// The binding of `chord`, if there is one.
    pub fn binding(&self, chord: KeyChord) -> Option<&KeyBinding> {
        self.bindings.iter().find(|binding| binding.chord == chord)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chords_read_and_write_in_one_canonical_form() {
        let chord = KeyChord::parse("shift+CTRL+pageup").expect("chord");
        assert_eq!(
            chord,
            KeyChord {
                key: ChordKey::PageUp,
                ctrl: true,
                alt: false,
                shift: true
            }
        );
        assert_eq!(chord.to_string(), "Ctrl+Shift+PageUp");
        assert_eq!(KeyChord::parse("f24").unwrap().to_string(), "F24");
        for bad in [
            "",
            "Ctrl+",
            "Ctrl+Ctrl+Left",
            "Hyper+Left",
            "F0",
            "F25",
            "x",
        ] {
            assert!(KeyChord::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn every_key_name_reads_back() {
        for key in ChordKey::all() {
            assert_eq!(ChordKey::parse(&key.to_string()), Some(key));
        }
        assert_eq!(ChordKey::all().count(), 11 + 24);
    }

    #[test]
    fn a_profile_round_trips_through_toml() {
        let original = KeyMappingProfile {
            id: KeyMappingProfileId::random(),
            name: "Mine".into(),
            bindings: vec![
                KeyBinding::send(KeyChord::plain(ChordKey::Backspace), "{key:ctrl-h}"),
                KeyBinding {
                    chord: KeyChord::ctrl(ChordKey::F(5)),
                    action: KeyAction::Ignore,
                },
            ],
            schema_version: KeyMappingProfile::SCHEMA_VERSION,
        };

        let text = toml::to_string(&original).expect("serialize");
        let back: KeyMappingProfile = toml::from_str(&text).expect("deserialize");

        assert_eq!(original, back);
        assert!(text.contains("chord = \"Ctrl+F5\""), "{text}");
    }

    #[test]
    fn an_unreadable_chord_fails_to_load() {
        let text = "id = \"00000000-0000-0000-0000-000000000001\"\nname = \"x\"\nschema_version = 1\n\
                    [[bindings]]\nchord = \"Hyper+Left\"\naction = \"ignore\"\n";
        assert!(toml::from_str::<KeyMappingProfile>(text).is_err());
    }

    #[test]
    fn actions_encode_through_the_raw_send_syntax() {
        let send = |spec: &str| KeyAction::Send(spec.to_owned()).bytes();
        assert_eq!(send("{key:ctrl-h}"), Ok(Some(vec![0x08])));
        assert_eq!(send("{key:esc}b"), Ok(Some(b"\x1bb".to_vec())));
        assert_eq!(KeyAction::Ignore.bytes(), Ok(None));
        assert!(send("{key:nope}").is_err());
    }

    fn described(spec: &str) -> Option<String> {
        KeyAction::Send(spec.to_owned()).describe()
    }

    #[test]
    fn a_send_reads_as_key_names_and_typed_text() {
        assert_eq!(described("{key:esc}b").as_deref(), Some("Esc, b"));
        assert_eq!(described("{key:up}").as_deref(), Some("Up"));
        assert_eq!(described("{key:pagedown}").as_deref(), Some("Page down"));
        assert_eq!(described("{key:f5}").as_deref(), Some("F5"));
        assert_eq!(described("{key:return}").as_deref(), Some("Enter"));
    }

    #[test]
    fn control_letters_read_as_ctrl_plus_the_capital() {
        assert_eq!(described("{key:ctrl-p}").as_deref(), Some("Ctrl+P"));
        assert_eq!(
            described("{key:ctrl-x}{key:ctrl-c}").as_deref(),
            Some("Ctrl+X, Ctrl+C")
        );
    }

    #[test]
    fn literal_text_and_doubled_braces_read_as_typed() {
        assert_eq!(described("hello").as_deref(), Some("hello"));
        assert_eq!(described("a{{b}}").as_deref(), Some("a{b}"));
        assert_eq!(described("ls{key:enter}").as_deref(), Some("ls, Enter"));
        assert_eq!(described("").as_deref(), Some(""));
    }

    #[test]
    fn ignore_and_unreadable_text_have_no_description() {
        assert_eq!(KeyAction::Ignore.describe(), None);
        assert_eq!(described("{key:nope}"), None);
        assert_eq!(described("{oops"), None);
    }
}
