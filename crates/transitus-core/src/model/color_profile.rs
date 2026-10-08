use serde::{Deserialize, Serialize};

use crate::model::id_type;

id_type!(ColorProfileId, "Unique id of a [`ColorProfile`].");

/// A packed 24-bit RGB color.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

/// A terminal color scheme: the 16-color ANSI palette plus the standalone
/// background/foreground/cursor colors.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct ColorProfile {
    pub id: ColorProfileId,
    pub name: String,
    /// Exactly 16 colors: the ANSI palette, black first.
    pub palette: [Rgb; 16],
    pub background: Rgb,
    pub foreground: Rgb,
    pub cursor: Rgb,
    pub schema_version: u32,
}

impl ColorProfile {
    /// Current schema version for [`ColorProfile`], consumed by storage
    /// migrations (2-2).
    pub const SCHEMA_VERSION: u32 = 1;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_json() {
        let original = ColorProfile {
            id: ColorProfileId::random(),
            name: "Default".into(),
            palette: [Rgb::default(); 16],
            background: Rgb { r: 0, g: 0, b: 0 },
            foreground: Rgb {
                r: 255,
                g: 255,
                b: 255,
            },
            cursor: Rgb {
                r: 255,
                g: 255,
                b: 0,
            },
            schema_version: ColorProfile::SCHEMA_VERSION,
        };

        let json = serde_json::to_string(&original).expect("serialize");
        let reconstructed: ColorProfile = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(original, reconstructed);
    }
}
