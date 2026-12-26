//! The application-wide typography values: the interface font and size and how the terminal
//! draws its text. The defaults equal what the app drew before these were settings.

use serde::{Deserialize, Serialize};

/// The terminal font sizes the app accepts, in pixels.
pub const MIN_FONT_SIZE: f32 = 6.0;
pub const MAX_FONT_SIZE: f32 = 72.0;

/// The interface font sizes the app accepts, in pixels. Narrower than the terminal's, because
/// the whole interface is scaled by the size.
pub const MIN_UI_FONT_SIZE: f32 = 9.0;
pub const MAX_UI_FONT_SIZE: f32 = 24.0;

/// The interface text size the shared text size constants are written for.
pub const DEFAULT_UI_FONT_SIZE: f32 = 13.0;
pub const DEFAULT_TERMINAL_FONT_SIZE: f32 = 14.0;

/// The terminal line height as a multiple of the font's natural line height.
pub const MIN_LINE_HEIGHT: f32 = 0.8;
pub const MAX_LINE_HEIGHT: f32 = 2.0;
pub const DEFAULT_LINE_HEIGHT: f32 = 1.0;

/// Extra horizontal space after each terminal cell's glyph, in pixels.
pub const MIN_LETTER_SPACING: f32 = -2.0;
pub const MAX_LETTER_SPACING: f32 = 8.0;
pub const DEFAULT_LETTER_SPACING: f32 = 0.0;

/// Typography settings. An empty family means the bundled JetBrains Mono. A file written
/// without any of them loads the defaults; [`TypographySettings::clamped`] bounds the values
/// before they are used.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TypographySettings {
    pub ui_font_family: String,
    pub ui_font_size: f32,
    pub terminal_font_family: String,
    pub terminal_font_size: f32,
    /// A multiple of the font's natural line height.
    pub terminal_line_height: f32,
    /// Extra pixels after each cell's glyph.
    pub terminal_letter_spacing: f32,
    /// Bold text takes the bright variant of its ANSI colour.
    pub bold_is_bright: bool,
    /// Bold text is drawn with the font's bold weight.
    pub bold_uses_bold_weight: bool,
}

impl Default for TypographySettings {
    fn default() -> Self {
        Self {
            ui_font_family: String::new(),
            ui_font_size: DEFAULT_UI_FONT_SIZE,
            terminal_font_family: String::new(),
            terminal_font_size: DEFAULT_TERMINAL_FONT_SIZE,
            terminal_line_height: DEFAULT_LINE_HEIGHT,
            terminal_letter_spacing: DEFAULT_LETTER_SPACING,
            bold_is_bright: false,
            bold_uses_bold_weight: true,
        }
    }
}

impl TypographySettings {
    /// These settings with every number inside its range (a NaN becomes the default) and the
    /// family names trimmed.
    pub fn clamped(&self) -> Self {
        Self {
            ui_font_family: self.ui_font_family.trim().to_owned(),
            ui_font_size: bound(
                self.ui_font_size,
                MIN_UI_FONT_SIZE,
                MAX_UI_FONT_SIZE,
                DEFAULT_UI_FONT_SIZE,
            ),
            terminal_font_family: self.terminal_font_family.trim().to_owned(),
            terminal_font_size: bound(
                self.terminal_font_size,
                MIN_FONT_SIZE,
                MAX_FONT_SIZE,
                DEFAULT_TERMINAL_FONT_SIZE,
            ),
            terminal_line_height: bound(
                self.terminal_line_height,
                MIN_LINE_HEIGHT,
                MAX_LINE_HEIGHT,
                DEFAULT_LINE_HEIGHT,
            ),
            terminal_letter_spacing: bound(
                self.terminal_letter_spacing,
                MIN_LETTER_SPACING,
                MAX_LETTER_SPACING,
                DEFAULT_LETTER_SPACING,
            ),
            bold_is_bright: self.bold_is_bright,
            bold_uses_bold_weight: self.bold_uses_bold_weight,
        }
    }
}

fn bound(value: f32, min: f32, max: f32, default: f32) -> f32 {
    if value.is_nan() {
        default
    } else {
        value.clamp(min, max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_without_typography_loads_the_defaults() {
        let parsed: TypographySettings = toml::from_str("").expect("parse");
        assert_eq!(parsed, TypographySettings::default());
        let partial: TypographySettings =
            toml::from_str("terminal_font_size = 20.0").expect("parse");
        assert_eq!(partial.terminal_font_size, 20.0);
        assert_eq!(
            partial.terminal_line_height,
            TypographySettings::default().terminal_line_height
        );
    }

    #[test]
    fn typography_survives_a_round_trip() {
        let settings = TypographySettings {
            ui_font_family: "Inter".into(),
            ui_font_size: 15.5,
            terminal_font_family: "Fira Code".into(),
            terminal_font_size: 18.0,
            terminal_line_height: 1.25,
            terminal_letter_spacing: -0.5,
            bold_is_bright: true,
            bold_uses_bold_weight: false,
        };
        let text = toml::to_string(&settings).expect("serialise");
        assert_eq!(toml::from_str::<TypographySettings>(&text), Ok(settings));
    }

    #[test]
    fn numbers_are_clamped_and_families_trimmed() {
        let wild = TypographySettings {
            ui_font_family: "  Inter ".into(),
            ui_font_size: 500.0,
            terminal_font_size: 1.0,
            terminal_line_height: 9.0,
            terminal_letter_spacing: -40.0,
            ..TypographySettings::default()
        };
        let clamped = wild.clamped();
        assert_eq!(clamped.ui_font_family, "Inter");
        assert_eq!(clamped.ui_font_size, MAX_UI_FONT_SIZE);
        assert_eq!(clamped.terminal_font_size, MIN_FONT_SIZE);
        assert_eq!(clamped.terminal_line_height, MAX_LINE_HEIGHT);
        assert_eq!(clamped.terminal_letter_spacing, MIN_LETTER_SPACING);
    }

    #[test]
    fn the_ui_font_has_a_narrower_range_than_the_terminal_font() {
        let sizes = |ui, terminal| {
            let clamped = TypographySettings {
                ui_font_size: ui,
                terminal_font_size: terminal,
                ..TypographySettings::default()
            }
            .clamped();
            (clamped.ui_font_size, clamped.terminal_font_size)
        };
        assert_eq!(sizes(500.0, 72.0), (24.0, 72.0));
        assert_eq!(sizes(1.0, 6.0), (9.0, 6.0));
    }

    #[test]
    fn a_nan_falls_back_to_the_default() {
        let nan = TypographySettings {
            ui_font_size: f32::NAN,
            terminal_font_size: f32::NAN,
            terminal_line_height: f32::NAN,
            terminal_letter_spacing: f32::NAN,
            ..TypographySettings::default()
        };
        assert_eq!(nan.clamped(), TypographySettings::default());
    }
}
