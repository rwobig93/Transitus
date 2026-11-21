use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};

use crate::model::Rgb;

/// The color a session is marked with on its tabs and in the session tree: a named color of a
/// fixed palette or a custom `#rrggbb` color, which the app adjusts so it stays readable on each
/// theme. Stored and exchanged as one string: the lower-case palette name or the lower-case
/// `#rrggbb` hex form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionAccent {
    Red,
    Orange,
    Yellow,
    Green,
    Teal,
    Blue,
    Purple,
    Pink,
    Gray,
    Custom(Rgb),
}

impl SessionAccent {
    /// Every palette color, in the order the editor lists them; excludes [`Self::Custom`].
    pub const ALL: [Self; 9] = [
        Self::Red,
        Self::Orange,
        Self::Yellow,
        Self::Green,
        Self::Teal,
        Self::Blue,
        Self::Purple,
        Self::Pink,
        Self::Gray,
    ];

    /// The stored name of a palette color; `None` for a custom color.
    pub const fn palette_name(self) -> Option<&'static str> {
        Some(match self {
            Self::Red => "red",
            Self::Orange => "orange",
            Self::Yellow => "yellow",
            Self::Green => "green",
            Self::Teal => "teal",
            Self::Blue => "blue",
            Self::Purple => "purple",
            Self::Pink => "pink",
            Self::Gray => "gray",
            Self::Custom(_) => return None,
        })
    }

    fn parse(text: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|accent| accent.palette_name() == Some(text))
            .or_else(|| {
                text.starts_with('#')
                    .then(|| Rgb::parse_hex(text))
                    .flatten()
                    .map(Self::Custom)
            })
    }
}

impl Serialize for SessionAccent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Custom(rgb) => serializer.serialize_str(&rgb.to_hex()),
            palette => serializer.serialize_str(palette.palette_name().unwrap_or_default()),
        }
    }
}

impl<'de> Deserialize<'de> for SessionAccent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).ok_or_else(|| {
            de::Error::custom(format!(
                "unknown session color `{text}`: expected red, orange, yellow, green, teal, blue, \
                 purple, pink, gray or a #rrggbb color"
            ))
        })
    }
}

#[cfg(feature = "jsonschema")]
impl schemars::JsonSchema for SessionAccent {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "SessionAccent".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "The color a session is marked with on its tabs and in the session tree: a named color of a\nfixed palette or a custom `#rrggbb` color, which the app adjusts so it stays readable on each\ntheme. Stored and exchanged as one string: the lower-case palette name or the lower-case\n`#rrggbb` hex form.",
            "type": "string",
            "pattern": "^(red|orange|yellow|green|teal|blue|purple|pink|gray|#[0-9a-fA-F]{6})$"
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ProtocolConfig, Session, SessionId, SshSessionConfig, TerminalSettings};

    fn session() -> Session {
        Session {
            id: SessionId::random(),
            name: "sw".to_owned(),
            folder: None,
            tags: Vec::new(),
            protocol: ProtocolConfig::Ssh(SshSessionConfig::default()),
            schema_version: Session::SCHEMA_VERSION,
            terminal: TerminalSettings::default(),
            order: None,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            accent: None,
        }
    }

    #[test]
    fn every_color_is_listed_once_and_named_in_lower_case() {
        let names: Vec<String> = SessionAccent::ALL
            .iter()
            .map(|accent| serde_json::to_string(accent).expect("name"))
            .collect();
        assert_eq!(
            names,
            [
                "\"red\"",
                "\"orange\"",
                "\"yellow\"",
                "\"green\"",
                "\"teal\"",
                "\"blue\"",
                "\"purple\"",
                "\"pink\"",
                "\"gray\""
            ]
        );
        for accent in SessionAccent::ALL {
            let name = serde_json::to_string(&accent).expect("name");
            assert_eq!(
                serde_json::from_str::<SessionAccent>(&name).ok(),
                Some(accent)
            );
        }
        assert!(serde_json::from_str::<SessionAccent>("\"magenta\"").is_err());
    }

    fn custom(r: u8, g: u8, b: u8) -> SessionAccent {
        SessionAccent::Custom(Rgb { r, g, b })
    }

    #[test]
    fn a_custom_color_is_one_lower_case_hex_string() {
        let accent = custom(0x1a, 0x2b, 0x3c);
        let json = serde_json::to_string(&accent).expect("json");
        assert_eq!(json, "\"#1a2b3c\"");
        assert_eq!(
            serde_json::from_str::<SessionAccent>(&json).ok(),
            Some(accent)
        );
    }

    #[test]
    fn a_short_or_upper_case_hex_is_normalised() {
        let loaded: SessionAccent = serde_json::from_str("\"#ABC\"").expect("short");
        assert_eq!(loaded, custom(0xaa, 0xbb, 0xcc));
        assert_eq!(serde_json::to_string(&loaded).expect("json"), "\"#aabbcc\"");
        let upper: SessionAccent = serde_json::from_str("\"#1A2B3C\"").expect("upper");
        assert_eq!(upper, custom(0x1a, 0x2b, 0x3c));
    }

    #[test]
    fn an_invalid_color_string_fails_with_the_accepted_forms() {
        for bad in [
            "\"1a2b3c\"",
            "\"#12\"",
            "\"#12345g\"",
            "\"#1234567\"",
            "\"\"",
            "\"Red\"",
        ] {
            let error = serde_json::from_str::<SessionAccent>(bad)
                .expect_err(bad)
                .to_string();
            assert!(error.contains("#rrggbb"), "{bad}: {error}");
        }
    }

    #[test]
    fn a_custom_accent_round_trips_through_the_session_file() {
        let mut marked = session();
        marked.accent = Some(custom(0x1a, 0x2b, 0x3c));
        let text = toml::to_string(&marked).expect("toml");
        assert!(text.contains("accent = \"#1a2b3c\""), "{text}");
        let loaded: Session = toml::from_str(&text).expect("file");
        assert_eq!(loaded, marked);
    }

    #[test]
    fn a_session_file_with_an_invalid_accent_fails_to_load() {
        let mut marked = session();
        marked.accent = Some(SessionAccent::Red);
        let text = toml::to_string(&marked)
            .expect("toml")
            .replace("accent = \"red\"", "accent = \"#12\"");
        assert!(toml::from_str::<Session>(&text).is_err());
    }

    #[test]
    fn a_session_without_an_accent_writes_no_accent_key() {
        let text = toml::to_string(&session()).expect("toml");
        assert!(!text.contains("accent"), "{text}");
    }

    #[test]
    fn a_session_file_from_before_accents_loads_without_one() {
        let text = toml::to_string(&session()).expect("toml");
        let loaded: Session = toml::from_str(&text).expect("old file");
        assert_eq!(loaded.accent, None);
    }

    #[test]
    fn an_accent_round_trips_through_the_session_file() {
        let mut marked = session();
        marked.accent = Some(SessionAccent::Teal);
        let text = toml::to_string(&marked).expect("toml");
        assert!(text.contains("accent = \"teal\""), "{text}");
        let loaded: Session = toml::from_str(&text).expect("file");
        assert_eq!(loaded, marked);
    }
}
