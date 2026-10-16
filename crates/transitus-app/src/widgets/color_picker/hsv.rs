//! Hue, saturation and value: the model of the picker's two controls, with the conversions to
//! and from 8-bit RGB.

use iced::Color;
use transitus_core::model::Rgb;

/// A color as hue (degrees, `0..360`), saturation and value (both `0..=1`).
///
/// Grays and black have no hue of their own, so a picker keeps its `Hsv` while the user drags
/// and converts a color back only when that color changed from outside.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Hsv {
    hue: f32,
    saturation: f32,
    value: f32,
}

impl Hsv {
    pub const HUE_MAX: f32 = 360.0;

    pub fn new(hue: f32, saturation: f32, value: f32) -> Self {
        Self {
            hue: hue.rem_euclid(Self::HUE_MAX),
            saturation: saturation.clamp(0.0, 1.0),
            value: value.clamp(0.0, 1.0),
        }
    }

    pub fn of(rgb: Rgb) -> Self {
        let [r, g, b] = [rgb.r, rgb.g, rgb.b].map(|c| f32::from(c) / 255.0);
        let max = r.max(g).max(b);
        let chroma = max - r.min(g).min(b);
        let hue = if chroma == 0.0 {
            0.0
        } else if max == r {
            60.0 * ((g - b) / chroma)
        } else if max == g {
            60.0 * ((b - r) / chroma + 2.0)
        } else {
            60.0 * ((r - g) / chroma + 4.0)
        };
        let saturation = if max == 0.0 { 0.0 } else { chroma / max };
        Self::new(hue, saturation, max)
    }

    pub fn rgb(self) -> Rgb {
        let chroma = self.value * self.saturation;
        let sector = self.hue / 60.0;
        let second = chroma * (1.0 - (sector % 2.0 - 1.0).abs());
        let (r, g, b) = match sector as u8 {
            0 => (chroma, second, 0.0),
            1 => (second, chroma, 0.0),
            2 => (0.0, chroma, second),
            3 => (0.0, second, chroma),
            4 => (second, 0.0, chroma),
            _ => (chroma, 0.0, second),
        };
        let floor = self.value - chroma;
        let byte = |channel: f32| ((channel + floor) * 255.0).round() as u8;
        Rgb {
            r: byte(r),
            g: byte(g),
            b: byte(b),
        }
    }

    pub fn hue(self) -> f32 {
        self.hue
    }

    pub fn saturation(self) -> f32 {
        self.saturation
    }

    pub fn value(self) -> f32 {
        self.value
    }

    #[must_use]
    pub fn with_hue(self, hue: f32) -> Self {
        Self::new(hue, self.saturation, self.value)
    }

    #[must_use]
    pub fn with_saturation(self, saturation: f32) -> Self {
        Self::new(self.hue, saturation, self.value)
    }

    #[must_use]
    pub fn with_value(self, value: f32) -> Self {
        Self::new(self.hue, self.saturation, value)
    }

    /// The color at full saturation and value: the right edge of the picker's square.
    pub fn pure_hue(self) -> Color {
        color_of(Self::new(self.hue, 1.0, 1.0).rgb())
    }
}

pub fn color_of(rgb: Rgb) -> Color {
    Color::from_rgb8(rgb.r, rgb.g, rgb.b)
}

pub fn rgb_of(color: Color) -> Rgb {
    let [r, g, b, _] = color.into_rgba8();
    Rgb { r, g, b }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rgb(r: u8, g: u8, b: u8) -> Rgb {
        Rgb { r, g, b }
    }

    #[test]
    fn primaries_and_secondaries_sit_on_the_hue_wheel() {
        for (color, hue) in [
            (rgb(255, 0, 0), 0.0),
            (rgb(255, 255, 0), 60.0),
            (rgb(0, 255, 0), 120.0),
            (rgb(0, 255, 255), 180.0),
            (rgb(0, 0, 255), 240.0),
            (rgb(255, 0, 255), 300.0),
        ] {
            let hsv = Hsv::of(color);
            assert!((hsv.hue() - hue).abs() < 0.01, "{color:?}: {}", hsv.hue());
            assert_eq!((hsv.saturation(), hsv.value()), (1.0, 1.0));
            assert_eq!(hsv.rgb(), color);
        }
    }

    #[test]
    fn grays_have_no_saturation_and_black_no_value() {
        let gray = Hsv::of(rgb(128, 128, 128));
        assert_eq!(gray.saturation(), 0.0);
        assert!((gray.value() - 128.0 / 255.0).abs() < 1e-6);
        assert_eq!(Hsv::of(rgb(0, 0, 0)).value(), 0.0);
        assert_eq!(Hsv::of(rgb(255, 255, 255)).rgb(), rgb(255, 255, 255));
    }

    #[test]
    fn rgb_survives_a_round_trip() {
        // Every 3rd value of every channel, plus the top of the range.
        let steps = (0..=255u8).step_by(3).chain([254, 255]);
        for r in steps.clone() {
            for g in steps.clone() {
                for b in steps.clone() {
                    let color = rgb(r, g, b);
                    assert_eq!(Hsv::of(color).rgb(), color);
                }
            }
        }
    }

    #[test]
    fn hue_wraps_and_the_other_parts_clamp() {
        assert_eq!(Hsv::new(360.0, 1.0, 1.0).rgb(), rgb(255, 0, 0));
        assert_eq!(Hsv::new(-60.0, 1.0, 1.0), Hsv::new(300.0, 1.0, 1.0));
        let clamped = Hsv::new(10.0, 2.0, -1.0);
        assert_eq!((clamped.saturation(), clamped.value()), (1.0, 0.0));
    }

    #[test]
    fn changing_one_part_keeps_the_others() {
        let hsv = Hsv::new(200.0, 0.5, 0.75);
        assert_eq!(hsv.with_hue(10.0), Hsv::new(10.0, 0.5, 0.75));
        assert_eq!(hsv.with_saturation(0.1), Hsv::new(200.0, 0.1, 0.75));
        assert_eq!(hsv.with_value(0.2), Hsv::new(200.0, 0.5, 0.2));
    }

    #[test]
    fn a_dragged_hue_survives_a_gray_that_has_none() {
        let dragged = Hsv::new(210.0, 0.0, 0.5);
        assert_eq!(
            Hsv::of(dragged.rgb()).hue(),
            0.0,
            "the color alone forgets it"
        );
        assert_eq!(dragged.with_saturation(1.0).hue(), 210.0);
    }

    #[test]
    fn the_pure_hue_is_the_color_at_full_saturation_and_value() {
        assert_eq!(
            Hsv::new(120.0, 0.2, 0.3).pure_hue(),
            Color::from_rgb8(0, 255, 0)
        );
        assert_eq!(rgb_of(Color::from_rgb8(1, 2, 3)), rgb(1, 2, 3));
    }
}
