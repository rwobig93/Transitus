use serde::{Deserialize, Serialize};

/// The color a session is marked with on its tabs and in the session tree: a named color of a
/// fixed palette rather than a free color, so every one can be drawn readably on each theme.
/// Stored and exchanged by its lower-case name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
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
}

impl SessionAccent {
    /// Every color, in the order the editor lists them.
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
