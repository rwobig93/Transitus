//! The mouse and scrolling values: how the terminal zoom is limited and stepped.

use serde::{Deserialize, Serialize};

/// The zoom sizes the app accepts, in pixels. The glyph atlas page is 512 px, so a size above
/// this is unsafe to draw.
pub const MIN_ZOOM_PX: f32 = 6.0;
pub const MAX_ZOOM_PX: f32 = 72.0;

/// The percent of the font size one mouse wheel notch changes it by.
pub const MIN_ZOOM_PERCENT_PER_NOTCH: f32 = 1.0;
pub const MAX_ZOOM_PERCENT_PER_NOTCH: f32 = 50.0;
pub const DEFAULT_ZOOM_PERCENT_PER_NOTCH: f32 = 10.0;

/// Mouse and scrolling settings. A file written without any of them loads the defaults;
/// [`MouseSettings::clamped`] bounds the values before they are used.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MouseSettings {
    /// Ctrl+0 resets a terminal's zoom to its configured size.
    pub zoom_reset_shortcut: bool,
    pub zoom_min_px: f32,
    pub zoom_max_px: f32,
    pub zoom_percent_per_notch: f32,
}

impl Default for MouseSettings {
    fn default() -> Self {
        Self {
            zoom_reset_shortcut: true,
            zoom_min_px: MIN_ZOOM_PX,
            zoom_max_px: MAX_ZOOM_PX,
            zoom_percent_per_notch: DEFAULT_ZOOM_PERCENT_PER_NOTCH,
        }
    }
}

impl MouseSettings {
    /// These settings with every number inside its range (a NaN becomes the default) and the
    /// minimum never above the maximum: an inverted pair swaps.
    pub fn clamped(&self) -> Self {
        let min = bound(self.zoom_min_px, MIN_ZOOM_PX, MAX_ZOOM_PX, MIN_ZOOM_PX);
        let max = bound(self.zoom_max_px, MIN_ZOOM_PX, MAX_ZOOM_PX, MAX_ZOOM_PX);
        let (zoom_min_px, zoom_max_px) = if min > max { (max, min) } else { (min, max) };
        Self {
            zoom_reset_shortcut: self.zoom_reset_shortcut,
            zoom_min_px,
            zoom_max_px,
            zoom_percent_per_notch: bound(
                self.zoom_percent_per_notch,
                MIN_ZOOM_PERCENT_PER_NOTCH,
                MAX_ZOOM_PERCENT_PER_NOTCH,
                DEFAULT_ZOOM_PERCENT_PER_NOTCH,
            ),
        }
    }

    /// How many pixels one wheel notch changes a font of `size` px by: the configured percent
    /// of the size, rounded, and at least one pixel so every notch moves the size.
    pub fn zoom_step_px(&self, size: f32) -> f32 {
        (size * self.zoom_percent_per_notch / 100.0)
            .round()
            .max(1.0)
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
    fn a_file_without_mouse_settings_loads_the_defaults() {
        let parsed: MouseSettings = toml::from_str("").expect("parse");
        assert_eq!(parsed, MouseSettings::default());
        let partial: MouseSettings = toml::from_str("zoom_max_px = 40.0").expect("parse");
        assert_eq!(partial.zoom_max_px, 40.0);
        assert!(partial.zoom_reset_shortcut);
        assert_eq!(partial.zoom_min_px, MIN_ZOOM_PX);
    }

    #[test]
    fn mouse_settings_survive_a_round_trip() {
        let settings = MouseSettings {
            zoom_reset_shortcut: false,
            zoom_min_px: 8.0,
            zoom_max_px: 48.0,
            zoom_percent_per_notch: 25.0,
        };
        let text = toml::to_string(&settings).expect("serialise");
        assert_eq!(toml::from_str::<MouseSettings>(&text), Ok(settings));
    }

    #[test]
    fn numbers_are_clamped_and_an_inverted_pair_swaps() {
        let wild = MouseSettings {
            zoom_min_px: 1.0,
            zoom_max_px: 500.0,
            zoom_percent_per_notch: 90.0,
            ..MouseSettings::default()
        };
        let clamped = wild.clamped();
        assert_eq!(clamped.zoom_min_px, MIN_ZOOM_PX);
        assert_eq!(clamped.zoom_max_px, MAX_ZOOM_PX);
        assert_eq!(clamped.zoom_percent_per_notch, MAX_ZOOM_PERCENT_PER_NOTCH);

        let inverted = MouseSettings {
            zoom_min_px: 40.0,
            zoom_max_px: 12.0,
            ..MouseSettings::default()
        };
        let swapped = inverted.clamped();
        assert_eq!((swapped.zoom_min_px, swapped.zoom_max_px), (12.0, 40.0));
    }

    #[test]
    fn a_nan_falls_back_to_the_default() {
        let nan = MouseSettings {
            zoom_min_px: f32::NAN,
            zoom_max_px: f32::NAN,
            zoom_percent_per_notch: f32::NAN,
            ..MouseSettings::default()
        };
        assert_eq!(nan.clamped(), MouseSettings::default());
    }

    #[test]
    fn a_notch_moves_the_size_by_the_percent_and_at_least_one_pixel() {
        let settings = MouseSettings::default();
        assert_eq!(settings.zoom_step_px(14.0), 1.0);
        assert_eq!(settings.zoom_step_px(40.0), 4.0);
        assert_eq!(
            settings.zoom_step_px(6.0),
            1.0,
            "small sizes round up to 1 px"
        );
        let coarse = MouseSettings {
            zoom_percent_per_notch: 50.0,
            ..settings
        };
        assert_eq!(coarse.zoom_step_px(14.0), 7.0);
    }
}
