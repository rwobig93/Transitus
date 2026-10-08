use bitflags::bitflags;
use serde::{Deserialize, Serialize};

use crate::model::{color_profile::Rgb, id_type};

id_type!(HighlightProfileId, "Unique id of a [`HighlightProfile`].");

bitflags! {
    /// Text style applied to a [`HighlightRule`] match.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(transparent)]
    pub struct TextStyle: u8 {
        const BOLD = 0b0000_0001;
        const UNDERLINE = 0b0000_0010;
        const ITALIC = 0b0000_0100;
        const STRIKETHROUGH = 0b0000_1000;
        const BLINK = 0b0001_0000;
    }
}

/// A single highlight match rule.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct HighlightRule {
    pub regex: String,
    pub enabled: bool,
    pub fg: Option<Rgb>,
    pub bg: Option<Rgb>,
    /// Flags joined with ` | `: BOLD, UNDERLINE, ITALIC, STRIKETHROUGH, BLINK; empty for none.
    #[cfg_attr(feature = "jsonschema", schemars(with = "String"))]
    pub style: TextStyle,
}

/// A named, ordered set of highlight rules. Rules are a `Vec`, not a set:
/// match precedence depends on order, so it must survive a round trip.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct HighlightProfile {
    pub id: HighlightProfileId,
    pub name: String,
    pub rules: Vec<HighlightRule>,
    pub schema_version: u32,
}

impl HighlightProfile {
    /// Current schema version for [`HighlightProfile`], consumed by storage
    /// migrations (2-2).
    pub const SCHEMA_VERSION: u32 = 1;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> HighlightProfile {
        HighlightProfile {
            id: HighlightProfileId::random(),
            name: "Errors and warnings".into(),
            rules: vec![
                HighlightRule {
                    regex: "ERROR".into(),
                    enabled: true,
                    fg: Some(Rgb { r: 255, g: 0, b: 0 }),
                    bg: None,
                    style: TextStyle::BOLD,
                },
                HighlightRule {
                    regex: "WARN".into(),
                    enabled: true,
                    fg: Some(Rgb {
                        r: 255,
                        g: 165,
                        b: 0,
                    }),
                    bg: None,
                    style: TextStyle::BOLD | TextStyle::UNDERLINE,
                },
                HighlightRule {
                    regex: "DEBUG".into(),
                    enabled: false,
                    fg: None,
                    bg: None,
                    style: TextStyle::empty(),
                },
            ],
            schema_version: HighlightProfile::SCHEMA_VERSION,
        }
    }

    #[test]
    fn round_trips_through_json() {
        let original = sample();

        let json = serde_json::to_string(&original).expect("serialize");
        let reconstructed: HighlightProfile = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(original, reconstructed);
    }

    /// Regression test against accidentally swapping the ordered `Vec` for
    /// a `HashSet`/`HashMap`, which would silently drop match precedence.
    #[test]
    fn preserves_rule_order_through_round_trip() {
        let original = sample();
        let expected_order: Vec<String> = original.rules.iter().map(|r| r.regex.clone()).collect();

        let json = serde_json::to_string(&original).expect("serialize");
        let reconstructed: HighlightProfile = serde_json::from_str(&json).expect("deserialize");
        let actual_order: Vec<String> = reconstructed
            .rules
            .iter()
            .map(|r| r.regex.clone())
            .collect();

        assert_eq!(actual_order, expected_order);
    }
}
