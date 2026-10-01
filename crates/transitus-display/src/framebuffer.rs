//! The remote desktop's pixels and what changed since the renderer last looked.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::rect::{DirtyRegion, Rect};

/// Bytes per pixel: RGBA8, row-major, rows tightly packed.
pub const BYTES_PER_PIXEL: usize = 4;

/// Largest accepted side, in pixels (per-side cap of ExtendedDesktopSize servers and the
/// common GPU texture limit). A per-monitor framebuffer (7-3/7-6) stays well below it.
pub const MAX_DIMENSION: u32 = 8192;

/// Why a framebuffer operation was refused. The framebuffer is unchanged after an error.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FramebufferError {
    #[error("framebuffer size {width}x{height} is zero or larger than {MAX_DIMENSION} per side")]
    InvalidSize { width: u32, height: u32 },
    #[error("rectangle {rect:?} is outside the {width}x{height} framebuffer")]
    OutOfBounds { rect: Rect, width: u32, height: u32 },
    #[error("expected {expected} bytes of RGBA pixels, got {actual}")]
    PixelLength { expected: usize, actual: usize },
}

/// A remote desktop surface: RGBA8 pixels plus the [`DirtyRegion`] changed since the last
/// [`take_dirty`](Self::take_dirty).
///
/// Alpha is carried but not drawn: remote desktops are opaque. Protocol decoders convert their
/// pixel format to RGBA before [`apply_update`](Self::apply_update); rectangles are validated,
/// so a malformed server update is an error, never a panic or an out-of-bounds write.
#[derive(Clone, Debug)]
pub struct Framebuffer {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
    dirty: DirtyRegion,
    generation: u64,
}

impl Framebuffer {
    /// A black framebuffer, entirely dirty.
    pub fn new(width: u32, height: u32) -> Result<Self, FramebufferError> {
        let mut framebuffer = Self {
            width: 0,
            height: 0,
            pixels: Vec::new(),
            dirty: DirtyRegion::default(),
            generation: 0,
        };
        framebuffer.resize(width, height)?;
        Ok(framebuffer)
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn bounds(&self) -> Rect {
        Rect::new(0, 0, self.width, self.height)
    }

    /// All pixels, `width * height * 4` bytes.
    pub fn pixels(&self) -> &[u8] {
        &self.pixels
    }

    /// Bumped by every resize; a renderer holding a texture of another generation must
    /// recreate it and upload everything.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Changes the size (a desktop resize, RDP display control or VNC DesktopSize): the
    /// content is reset to opaque black and marked dirty.
    pub fn resize(&mut self, width: u32, height: u32) -> Result<(), FramebufferError> {
        if width == 0 || height == 0 || width > MAX_DIMENSION || height > MAX_DIMENSION {
            return Err(FramebufferError::InvalidSize { width, height });
        }
        self.width = width;
        self.height = height;
        self.pixels = [0, 0, 0, 255].repeat(pixel_count(width, height));
        self.dirty = DirtyRegion::default();
        self.dirty.add(self.bounds());
        self.generation += 1;
        Ok(())
    }

    /// Writes `pixels` (RGBA8, `rect.width * rect.height * 4` bytes, rows tightly packed) into
    /// `rect` and marks it dirty.
    pub fn apply_update(&mut self, rect: Rect, pixels: &[u8]) -> Result<(), FramebufferError> {
        self.check_inside(rect)?;
        let expected = pixel_count(rect.width, rect.height) * BYTES_PER_PIXEL;
        if pixels.len() != expected {
            return Err(FramebufferError::PixelLength {
                expected,
                actual: pixels.len(),
            });
        }
        if rect.is_empty() {
            return Ok(());
        }
        let row_bytes = rect.width as usize * BYTES_PER_PIXEL;
        for (row, source) in pixels.chunks_exact(row_bytes).enumerate() {
            let start = self.offset(rect.x, rect.y + row as u32);
            self.pixels[start..start + row_bytes].copy_from_slice(source);
        }
        self.dirty.add(rect);
        Ok(())
    }

    /// Copies `source` to the same-sized rectangle at `(x, y)` (VNC CopyRect, RDP ScrBlt);
    /// overlapping areas copy as if through a temporary buffer.
    pub fn copy_rect(&mut self, source: Rect, x: u32, y: u32) -> Result<(), FramebufferError> {
        let target = Rect::new(x, y, source.width, source.height);
        self.check_inside(source)?;
        self.check_inside(target)?;
        if source.is_empty() {
            return Ok(());
        }
        let row_bytes = source.width as usize * BYTES_PER_PIXEL;
        let copy_row = |framebuffer: &mut Self, row: u32| {
            let from = framebuffer.offset(source.x, source.y + row);
            let to = framebuffer.offset(x, y + row);
            framebuffer.pixels.copy_within(from..from + row_bytes, to);
        };
        // Moving down, copy bottom-up so no source row is overwritten before it is read.
        if y > source.y {
            (0..source.height).rev().for_each(|row| copy_row(self, row));
        } else {
            (0..source.height).for_each(|row| copy_row(self, row));
        }
        self.dirty.add(target);
        Ok(())
    }

    pub fn is_dirty(&self) -> bool {
        !self.dirty.is_empty()
    }

    /// The disjoint rectangles changed since the last call, each changed pixel in exactly one
    /// of them; the region is empty afterwards.
    pub fn take_dirty(&mut self) -> Vec<Rect> {
        self.dirty.take()
    }

    fn check_inside(&self, rect: Rect) -> Result<(), FramebufferError> {
        if rect.fits(self.width, self.height) {
            Ok(())
        } else {
            Err(FramebufferError::OutOfBounds {
                rect,
                width: self.width,
                height: self.height,
            })
        }
    }

    fn offset(&self, x: u32, y: u32) -> usize {
        (y as usize * self.width as usize + x as usize) * BYTES_PER_PIXEL
    }
}

fn pixel_count(width: u32, height: u32) -> usize {
    width as usize * height as usize
}

/// A [`Framebuffer`] shared between the protocol task that decodes into it and the renderer
/// that uploads it. Cloning shares the same framebuffer.
#[derive(Clone, Debug)]
pub struct SharedFramebuffer(Arc<Mutex<Framebuffer>>);

impl SharedFramebuffer {
    pub fn new(framebuffer: Framebuffer) -> Self {
        Self(Arc::new(Mutex::new(framebuffer)))
    }

    /// Locks the framebuffer. Keep the guard short: the renderer waits on it every frame.
    /// A panic while locked cannot leave it inconsistent (every write is a plain copy), so a
    /// poisoned lock is recovered.
    pub fn lock(&self) -> MutexGuard<'_, Framebuffer> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn solid(rect: Rect, value: u8) -> Vec<u8> {
        vec![value; rect.width as usize * rect.height as usize * BYTES_PER_PIXEL]
    }

    /// Which pixels of a `w` x `h` surface the rectangles cover, and how often.
    fn coverage(rects: &[Rect], w: u32, h: u32) -> Vec<u32> {
        let mut counts = vec![0; (w * h) as usize];
        for rect in rects {
            for y in rect.y..rect.y + rect.height {
                for x in rect.x..rect.x + rect.width {
                    counts[(y * w + x) as usize] += 1;
                }
            }
        }
        counts
    }

    #[test]
    fn overlapping_updates_are_reported_exactly_once() {
        let mut fb = Framebuffer::new(32, 32).expect("size");
        fb.take_dirty();
        let updates = [
            Rect::new(2, 2, 10, 10),
            Rect::new(8, 6, 10, 10),
            Rect::new(4, 4, 3, 3),
            Rect::new(0, 14, 20, 2),
            Rect::new(10, 0, 4, 30),
        ];
        let mut changed = vec![0_u32; 32 * 32];
        for (i, rect) in updates.iter().enumerate() {
            fb.apply_update(*rect, &solid(*rect, i as u8))
                .expect("update");
            for (c, n) in changed.iter_mut().zip(coverage(&[*rect], 32, 32)) {
                *c = (*c).max(n);
            }
        }

        let dirty = fb.take_dirty();
        // Every changed pixel once, nothing unchanged, nothing twice (a merge that keeps
        // overlaps, drops a piece or pads with unchanged pixels fails here).
        assert_eq!(coverage(&dirty, 32, 32), changed);
        assert!(fb.take_dirty().is_empty(), "reported only once");
        assert!(!fb.is_dirty());
    }

    #[test]
    fn pseudo_random_updates_match_a_pixel_mask() {
        let (w, h) = (48_u32, 40_u32);
        let mut fb = Framebuffer::new(w, h).expect("size");
        fb.take_dirty();
        let mut seed = 0x2545_f491_u32;
        let mut next = |bound: u32| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed % bound
        };
        for round in 0..20 {
            let mut changed = vec![0_u32; (w * h) as usize];
            for _ in 0..(round % 7 + 1) {
                let (x, y) = (next(w), next(h));
                let rect = Rect::new(x, y, next(w - x) + 1, next(h - y) + 1);
                fb.apply_update(rect, &solid(rect, 7)).expect("update");
                for (c, n) in changed.iter_mut().zip(coverage(&[rect], w, h)) {
                    *c = (*c).max(n);
                }
            }
            assert_eq!(coverage(&fb.take_dirty(), w, h), changed, "round {round}");
        }
    }

    #[test]
    fn update_writes_rows_at_the_right_place() {
        let mut fb = Framebuffer::new(4, 3).expect("size");
        let rect = Rect::new(1, 1, 2, 2);
        let pixels: Vec<u8> = (0..16).collect();
        fb.apply_update(rect, &pixels).expect("update");
        let px = |x: usize, y: usize| &fb.pixels()[(y * 4 + x) * 4..(y * 4 + x) * 4 + 4];
        assert_eq!(px(1, 1), &[0, 1, 2, 3]);
        assert_eq!(px(2, 1), &[4, 5, 6, 7]);
        assert_eq!(px(1, 2), &[8, 9, 10, 11]);
        assert_eq!(px(2, 2), &[12, 13, 14, 15]);
        assert_eq!(px(0, 0), &[0, 0, 0, 255], "untouched stays opaque black");
    }

    #[test]
    fn malformed_updates_are_refused_without_changes() {
        let mut fb = Framebuffer::new(8, 8).expect("size");
        fb.take_dirty();
        let outside = Rect::new(6, 6, 4, 1);
        assert!(matches!(
            fb.apply_update(outside, &solid(outside, 1)),
            Err(FramebufferError::OutOfBounds { .. })
        ));
        let huge = Rect::new(u32::MAX, 0, 2, 1);
        assert!(
            fb.apply_update(huge, &solid(Rect::new(0, 0, 2, 1), 1))
                .is_err()
        );
        assert_eq!(
            fb.apply_update(Rect::new(0, 0, 2, 2), &[0; 3]),
            Err(FramebufferError::PixelLength {
                expected: 16,
                actual: 3
            })
        );
        assert!(!fb.is_dirty());
        assert!(Framebuffer::new(0, 5).is_err());
        assert!(Framebuffer::new(MAX_DIMENSION + 1, 5).is_err());
    }

    #[test]
    fn copy_rect_handles_overlap_in_both_directions() {
        let mut fb = Framebuffer::new(1, 4).expect("size");
        let column: Vec<u8> = [1, 2, 3, 4].iter().flat_map(|v| [*v; 4]).collect();
        fb.apply_update(fb.bounds(), &column).expect("update");
        fb.take_dirty();

        fb.copy_rect(Rect::new(0, 0, 1, 3), 0, 1).expect("down");
        let rows = |fb: &Framebuffer| fb.pixels().chunks(4).map(|p| p[0]).collect::<Vec<_>>();
        assert_eq!(rows(&fb), [1, 1, 2, 3]);
        assert_eq!(fb.take_dirty(), vec![Rect::new(0, 1, 1, 3)]);

        fb.copy_rect(Rect::new(0, 1, 1, 3), 0, 0).expect("up");
        assert_eq!(rows(&fb), [1, 2, 3, 3]);
        assert!(fb.copy_rect(Rect::new(0, 0, 1, 2), 0, 3).is_err());
    }

    #[test]
    fn resize_resets_marks_everything_dirty_and_bumps_the_generation() {
        let mut fb = Framebuffer::new(4, 4).expect("size");
        fb.take_dirty();
        let generation = fb.generation();
        fb.resize(6, 2).expect("resize");
        assert_eq!(fb.pixels().len(), 6 * 2 * 4);
        assert_eq!(fb.take_dirty(), vec![Rect::new(0, 0, 6, 2)]);
        assert_eq!(fb.generation(), generation + 1);
    }
}
