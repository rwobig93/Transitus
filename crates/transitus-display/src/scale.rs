//! Where the remote image goes on screen, and what size to ask the remote side for.
//!
//! Everything here is in *physical* pixels: HiDPI blur (Remmina #1778) comes from treating the
//! remote desktop as logical pixels and letting the OS scale stretch it. The design-around is
//! to ask the remote for the widget's physical size and the OS scale as its desktop scale
//! ([`DisplayRequest`]), then draw it 1:1; the scale modes only resample when the remote
//! could not follow.

use crate::framebuffer::MAX_DIMENSION;

/// How the remote image is scaled into the widget.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScaleMode {
    /// The blur-free factor nearest to what makes the remote UI appear at the local UI size
    /// (OS scale over negotiated scale): whole multiples when enlarging, whole fractions when
    /// shrinking, stepping down until it fits. Falls back to `Fit` when nothing does.
    #[default]
    Smart,
    /// As large as fits, keeping the aspect ratio; any factor, so it may blur.
    Fit,
    /// One remote pixel per physical pixel; larger images are clipped at the right and bottom.
    Actual,
}

/// Smallest whole fraction [`ScaleMode::Smart`] shrinks to before falling back to fit.
const SMART_MIN_DIVISOR: u32 = 8;

/// The remote image's position and scale inside the widget area, in physical pixels.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Placement {
    /// Top-left of the image inside the area, whole pixels; centered when smaller than the
    /// area, anchored top-left when larger.
    pub x: f32,
    pub y: f32,
    /// Physical pixels per remote pixel. The cursor layer uses the same factor.
    pub scale: f32,
    /// Remote framebuffer size.
    pub source: (u32, u32),
}

impl Placement {
    /// `area` is the widget size in physical pixels, `window_scale` the OS scale of the window
    /// and `negotiated_scale` the desktop scale the remote reported (1.0 when it has none).
    pub fn new(
        mode: ScaleMode,
        area: (f32, f32),
        source: (u32, u32),
        window_scale: f32,
        negotiated_scale: f32,
    ) -> Self {
        let (sw, sh) = (source.0.max(1) as f32, source.1.max(1) as f32);
        let fit = (area.0 / sw).min(area.1 / sh).max(f32::MIN_POSITIVE);
        let scale = match mode {
            ScaleMode::Actual => 1.0,
            ScaleMode::Fit => fit,
            ScaleMode::Smart => {
                smart_scale(positive(window_scale) / positive(negotiated_scale), fit)
            }
        };
        let offset = |extent: f32, size: f32| ((extent - size) / 2.0).floor().max(0.0);
        Self {
            x: offset(area.0, sw * scale),
            y: offset(area.1, sh * scale),
            scale,
            source,
        }
    }

    pub fn width(&self) -> f32 {
        self.source.0 as f32 * self.scale
    }

    pub fn height(&self) -> f32 {
        self.source.1 as f32 * self.scale
    }

    /// True when every remote pixel covers a whole number of physical pixels, so nearest
    /// sampling draws it without blur; otherwise the renderer filters linearly.
    pub fn is_pixel_exact(&self) -> bool {
        self.scale >= 1.0 && self.scale.fract() == 0.0
    }

    /// The remote pixel under physical point `(x, y)` of the area, `None` outside the image.
    pub fn to_remote(&self, x: f32, y: f32) -> Option<(u32, u32)> {
        let rx = ((x - self.x) / self.scale).floor();
        let ry = ((y - self.y) / self.scale).floor();
        let inside = |v: f32, max: u32| v >= 0.0 && v < max as f32;
        (inside(rx, self.source.0) && inside(ry, self.source.1)).then_some((rx as u32, ry as u32))
    }
}

pub(crate) fn positive(value: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        1.0
    }
}

/// The nearest blur-free factor to `ideal` (ties to the smaller), stepped down until it fits.
fn smart_scale(ideal: f32, fit: f32) -> f32 {
    // Candidates in descending order: n, n-1, ..., 1, 1/2, ..., 1/SMART_MIN_DIVISOR.
    let start = if ideal >= 1.0 {
        (ideal - 0.5).ceil().max(1.0)
    } else {
        1.0 / (1.0 / ideal - 0.5).ceil().min(SMART_MIN_DIVISOR as f32)
    };
    let mut candidate = start;
    while candidate > fit {
        candidate = if candidate > 1.0 {
            candidate - 1.0
        } else {
            let divisor = (1.0 / candidate).round() + 1.0;
            if divisor > SMART_MIN_DIVISOR as f32 {
                return fit;
            }
            1.0 / divisor
        };
    }
    candidate
}

/// What to ask the remote for so it renders at the widget's native resolution: its physical
/// size (clamped to `1..=MAX_DIMENSION`) and the OS scale as the desktop scale factor.
/// Protocols round to what they support (RDP display control wants even widths from 200).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DisplayRequest {
    pub width: u32,
    pub height: u32,
    /// Desired desktop scale factor, 1.0 = 100 %.
    pub scale: f32,
}

impl DisplayRequest {
    /// For a widget of `logical` size on a window with OS scale `window_scale`.
    pub fn for_area(logical: (f32, f32), window_scale: f32) -> Self {
        let scale = positive(window_scale);
        let physical = |v: f32| ((v * scale).floor() as u32).clamp(1, MAX_DIMENSION);
        Self {
            width: physical(logical.0),
            height: physical(logical.1),
            scale,
        }
    }

    /// The scale as a percentage (RDP DesktopScaleFactor).
    pub fn scale_percent(&self) -> u32 {
        (self.scale * 100.0).round() as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actual_is_one_physical_pixel_per_remote_pixel_whatever_the_os_scale() {
        let p = Placement::new(ScaleMode::Actual, (1000.0, 800.0), (800, 600), 2.0, 1.0);
        assert_eq!((p.scale, p.x, p.y), (1.0, 100.0, 100.0));
        assert!(p.is_pixel_exact());
        // Larger than the area: anchored, clipped.
        let p = Placement::new(ScaleMode::Actual, (400.0, 300.0), (800, 600), 1.0, 1.0);
        assert_eq!((p.x, p.y), (0.0, 0.0));
    }

    #[test]
    fn fit_keeps_the_aspect_ratio_and_centers() {
        let p = Placement::new(ScaleMode::Fit, (1000.0, 1000.0), (800, 400), 1.0, 1.0);
        assert_eq!(p.scale, 1.25);
        assert_eq!((p.width(), p.height()), (1000.0, 500.0));
        assert_eq!((p.x, p.y), (0.0, 250.0));
        assert!(!p.is_pixel_exact());
    }

    #[test]
    fn smart_picks_the_nearest_blur_free_factor_that_fits() {
        let smart = |area: (f32, f32), window: f32, negotiated: f32| {
            Placement::new(ScaleMode::Smart, area, (800, 600), window, negotiated).scale
        };
        // The remote followed the OS scale: draw 1:1.
        assert_eq!(smart((2000.0, 2000.0), 2.0, 2.0), 1.0);
        // A 100 % remote on a 200 % screen: double it when there is room ...
        assert_eq!(smart((2000.0, 2000.0), 2.0, 1.0), 2.0);
        // ... step down to 1:1 when there is not.
        assert_eq!(smart((1000.0, 1000.0), 2.0, 1.0), 1.0);
        // 150 %: ties go to the smaller factor.
        assert_eq!(smart((4000.0, 4000.0), 1.5, 1.0), 1.0);
        assert_eq!(smart((4000.0, 4000.0), 1.75, 1.0), 2.0);
        // A 200 % remote on a 100 % screen: halve it.
        assert_eq!(smart((2000.0, 2000.0), 1.0, 2.0), 0.5);
        // Too small even at 1:1: whole fractions first ...
        assert_eq!(smart((500.0, 500.0), 1.0, 1.0), 0.5);
        // ... then any factor once no whole fraction fits.
        let tiny = smart((10.0, 10.0), 1.0, 1.0);
        assert!((tiny - 10.0 / 800.0).abs() < 1e-6, "{tiny}");
    }

    #[test]
    fn to_remote_inverts_the_placement() {
        let p = Placement::new(ScaleMode::Smart, (2000.0, 1500.0), (800, 600), 2.0, 1.0);
        assert_eq!((p.scale, p.x, p.y), (2.0, 200.0, 150.0));
        assert_eq!(p.to_remote(200.0, 150.0), Some((0, 0)));
        assert_eq!(p.to_remote(201.9, 151.9), Some((0, 0)));
        assert_eq!(p.to_remote(202.0, 152.0), Some((1, 1)));
        assert_eq!(p.to_remote(1799.9, 1349.9), Some((799, 599)));
        assert_eq!(p.to_remote(1800.0, 700.0), None);
        assert_eq!(p.to_remote(199.0, 700.0), None);
    }

    #[test]
    fn request_is_the_physical_size_at_the_os_scale() {
        let r = DisplayRequest::for_area((640.5, 480.0), 1.5);
        assert_eq!((r.width, r.height, r.scale_percent()), (960, 720, 150));
        let r = DisplayRequest::for_area((0.0, 1e9), f32::NAN);
        assert_eq!((r.width, r.height, r.scale), (1, MAX_DIMENSION, 1.0));
    }
}
