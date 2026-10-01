//! The remote pointer shape, drawn by the client at the local pointer position.

use crate::framebuffer::BYTES_PER_PIXEL;
use crate::scale::Placement;

/// Largest accepted cursor side (RDP large pointers are at most 384 pixels).
pub const MAX_CURSOR_SIDE: u32 = 512;

/// Why a cursor shape was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CursorError {
    #[error("cursor {width}x{height} is larger than {MAX_CURSOR_SIDE} per side")]
    TooLarge { width: u32, height: u32 },
    #[error("expected {expected} bytes of RGBA cursor pixels, got {actual}")]
    PixelLength { expected: usize, actual: usize },
}

/// A pointer shape in remote pixels: straight-alpha RGBA8 rows plus the hotspot. Matches
/// `transitus_rfb::pseudo::cursor::CursorImage` field for field; a zero-sized image hides the
/// pointer.
///
/// # Scale (FreeRDP #9687)
///
/// The server rendered the bitmap at the negotiated desktop scale, in the same pixels as the
/// framebuffer, so it is drawn with the framebuffer's remote-to-screen factor
/// ([`Placement::scale`]) and nothing else. Multiplying it by the OS window scale as well is
/// the "cursor the wrong size under HiDPI" bug.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CursorImage {
    width: u32,
    height: u32,
    hotspot_x: u32,
    hotspot_y: u32,
    rgba: Vec<u8>,
}

impl CursorImage {
    /// Validates the size and pixel length; a hotspot outside the image is clamped to it.
    pub fn new(
        width: u32,
        height: u32,
        hotspot: (u32, u32),
        rgba: Vec<u8>,
    ) -> Result<Self, CursorError> {
        if width > MAX_CURSOR_SIDE || height > MAX_CURSOR_SIDE {
            return Err(CursorError::TooLarge { width, height });
        }
        let expected = width as usize * height as usize * BYTES_PER_PIXEL;
        if rgba.len() != expected {
            return Err(CursorError::PixelLength {
                expected,
                actual: rgba.len(),
            });
        }
        Ok(Self {
            width,
            height,
            hotspot_x: hotspot.0.min(width.saturating_sub(1)),
            hotspot_y: hotspot.1.min(height.saturating_sub(1)),
            rgba,
        })
    }

    /// The hidden pointer.
    pub fn hidden() -> Self {
        Self {
            width: 0,
            height: 0,
            hotspot_x: 0,
            hotspot_y: 0,
            rgba: Vec::new(),
        }
    }

    pub fn is_hidden(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn hotspot(&self) -> (u32, u32) {
        (self.hotspot_x, self.hotspot_y)
    }

    pub fn rgba(&self) -> &[u8] {
        &self.rgba
    }

    /// Where the shape is drawn for a pointer at physical point `pointer` of the widget area:
    /// the hotspot on the pointer, both scaled by the placement's factor, snapped to whole
    /// pixels. `None` when hidden.
    pub fn quad(&self, pointer: (f32, f32), placement: &Placement) -> Option<CursorQuad> {
        if self.is_hidden() {
            return None;
        }
        let scale = placement.scale;
        Some(CursorQuad {
            x: (pointer.0 - self.hotspot_x as f32 * scale).round(),
            y: (pointer.1 - self.hotspot_y as f32 * scale).round(),
            width: (self.width as f32 * scale).round().max(1.0),
            height: (self.height as f32 * scale).round().max(1.0),
            scale,
        })
    }
}

/// A cursor shape's rectangle in physical pixels of the widget area.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CursorQuad {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    /// Physical pixels per cursor bitmap pixel.
    pub scale: f32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scale::ScaleMode;

    fn arrow(side: u32) -> CursorImage {
        CursorImage::new(side, side, (2, 3), vec![255; (side * side * 4) as usize]).expect("ok")
    }

    #[test]
    fn cursor_follows_the_display_scale_not_the_window_scale() {
        // The FreeRDP #9687 pattern: OS scale 2.0, remote rendering at 200 % (negotiated) so the
        // 64 px bitmap is already HiDPI; the framebuffer is drawn 1:1 and so is the cursor.
        let placement = Placement::new(ScaleMode::Smart, (2000.0, 2000.0), (1600, 1200), 2.0, 2.0);
        let quad = arrow(64).quad((500.0, 400.0), &placement).expect("visible");
        assert_eq!(quad.scale, placement.scale);
        assert_eq!(quad.scale, 1.0, "not the window scale");
        assert_eq!((quad.width, quad.height), (64.0, 64.0));
        assert_eq!((quad.x, quad.y), (498.0, 397.0), "hotspot on the pointer");

        // 1:1 on a 150 % window: still one physical pixel per cursor pixel.
        let placement = Placement::new(ScaleMode::Actual, (900.0, 900.0), (800, 600), 1.5, 1.0);
        assert_eq!(
            arrow(32)
                .quad((0.0, 0.0), &placement)
                .expect("visible")
                .width,
            32.0
        );

        // A 100 % remote enlarged 2x by smart scaling: the cursor is enlarged with it.
        let placement = Placement::new(ScaleMode::Smart, (2000.0, 2000.0), (800, 600), 2.0, 1.0);
        let quad = arrow(32).quad((100.0, 100.0), &placement).expect("visible");
        assert_eq!((quad.width, quad.x, quad.y), (64.0, 96.0, 94.0));
    }

    #[test]
    fn invalid_shapes_are_refused_and_empty_ones_hide() {
        assert!(CursorImage::new(2, 2, (0, 0), vec![0; 15]).is_err());
        assert!(CursorImage::new(MAX_CURSOR_SIDE + 1, 1, (0, 0), vec![]).is_err());
        let clamped = CursorImage::new(2, 2, (9, 9), vec![0; 16]).expect("ok");
        assert_eq!(clamped.hotspot(), (1, 1));
        let placement = Placement::new(ScaleMode::Actual, (10.0, 10.0), (10, 10), 1.0, 1.0);
        assert!(CursorImage::hidden().quad((1.0, 1.0), &placement).is_none());
        assert!(
            CursorImage::new(0, 0, (0, 0), vec![])
                .expect("ok")
                .is_hidden()
        );
    }
}
