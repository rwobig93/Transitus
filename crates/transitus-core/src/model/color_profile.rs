use serde::{Deserialize, Serialize};

use crate::model::id_type;

id_type!(ColorProfileId, "Unique id of a [`ColorProfile`].");

/// A packed 24-bit RGB color.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Rgb {
    /// Reads `#rrggbb`, `rrggbb` or `#rgb` (each digit doubled), ignoring surrounding whitespace.
    pub fn parse_hex(text: &str) -> Option<Self> {
        let hex = text.trim();
        let hex = hex.strip_prefix('#').unwrap_or(hex);
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let channel = |range: std::ops::Range<usize>| u8::from_str_radix(&hex[range], 16).ok();
        match hex.len() {
            6 => Some(Self {
                r: channel(0..2)?,
                g: channel(2..4)?,
                b: channel(4..6)?,
            }),
            3 => {
                let double = |i: usize| channel(i..i + 1).map(|n| n * 17);
                Some(Self {
                    r: double(0)?,
                    g: double(1)?,
                    b: double(2)?,
                })
            }
            _ => None,
        }
    }

    /// The lower-case `#rrggbb` form.
    pub fn to_hex(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
    }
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
    /// migrations.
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

    #[test]
    fn hex_parses_six_and_three_digit_forms() {
        let rgb = |r, g, b| Some(Rgb { r, g, b });
        assert_eq!(Rgb::parse_hex("#1a2B3c"), rgb(0x1a, 0x2b, 0x3c));
        assert_eq!(Rgb::parse_hex("1a2b3c"), rgb(0x1a, 0x2b, 0x3c));
        assert_eq!(Rgb::parse_hex("#fa0"), rgb(0xff, 0xaa, 0));
        assert_eq!(Rgb::parse_hex(" #fa0 "), rgb(0xff, 0xaa, 0));
    }

    #[test]
    fn hex_rejects_other_lengths_and_characters() {
        for bad in [
            "",
            "#",
            "#12",
            "#1234",
            "#12345",
            "#1234567",
            "#12345g",
            "red",
            "# fa0",
            "é1é2é3",
        ] {
            assert_eq!(Rgb::parse_hex(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn hex_formats_in_lower_case() {
        let color = Rgb {
            r: 1,
            g: 0xAB,
            b: 255,
        };
        assert_eq!(color.to_hex(), "#01abff");
    }
}
