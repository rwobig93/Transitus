//! Pixel rectangles and the dirty region of a framebuffer.

/// An axis-aligned rectangle in remote framebuffer pixels. Empty when either side is zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl Rect {
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Exclusive right edge, widened so a rectangle near `u32::MAX` cannot overflow.
    pub fn right(&self) -> u64 {
        u64::from(self.x) + u64::from(self.width)
    }

    /// Exclusive bottom edge.
    pub fn bottom(&self) -> u64 {
        u64::from(self.y) + u64::from(self.height)
    }

    pub fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    pub fn area(&self) -> u64 {
        u64::from(self.width) * u64::from(self.height)
    }

    /// True when the rectangle lies inside a `width` x `height` surface.
    pub fn fits(&self, width: u32, height: u32) -> bool {
        self.right() <= u64::from(width) && self.bottom() <= u64::from(height)
    }

    pub fn contains(&self, other: &Rect) -> bool {
        other.x >= self.x
            && other.y >= self.y
            && other.right() <= self.right()
            && other.bottom() <= self.bottom()
    }

    pub fn intersection(&self, other: &Rect) -> Option<Rect> {
        let x = self.x.max(other.x);
        let y = self.y.max(other.y);
        let right = self.right().min(other.right());
        let bottom = self.bottom().min(other.bottom());
        (right > u64::from(x) && bottom > u64::from(y)).then(|| {
            // Both extents are bounded by an input width/height, so they fit in u32.
            let width = u32::try_from(right - u64::from(x)).unwrap_or(u32::MAX);
            let height = u32::try_from(bottom - u64::from(y)).unwrap_or(u32::MAX);
            Rect::new(x, y, width, height)
        })
    }

    /// The smallest rectangle covering both.
    pub fn bounding(&self, other: &Rect) -> Rect {
        let x = self.x.min(other.x);
        let y = self.y.min(other.y);
        let right = self.right().max(other.right());
        let bottom = self.bottom().max(other.bottom());
        Rect::new(
            x,
            y,
            u32::try_from(right - u64::from(x)).unwrap_or(u32::MAX),
            u32::try_from(bottom - u64::from(y)).unwrap_or(u32::MAX),
        )
    }

    /// `self` minus `other`: up to four disjoint pieces (top and bottom bands full width, left
    /// and right pieces between them).
    pub fn subtract(&self, other: &Rect) -> Vec<Rect> {
        let Some(cut) = self.intersection(other) else {
            return vec![*self];
        };
        let mut pieces = Vec::with_capacity(4);
        // Saturating: only a rectangle reaching past `u32::MAX` could overflow, and every
        // rectangle a framebuffer accepts is bounded by its size.
        let (cut_right, cut_bottom) = (
            cut.x.saturating_add(cut.width),
            cut.y.saturating_add(cut.height),
        );
        let (right, bottom) = (
            self.x.saturating_add(self.width),
            self.y.saturating_add(self.height),
        );
        if cut.y > self.y {
            pieces.push(Rect::new(self.x, self.y, self.width, cut.y - self.y));
        }
        if cut_bottom < bottom {
            pieces.push(Rect::new(
                self.x,
                cut_bottom,
                self.width,
                bottom - cut_bottom,
            ));
        }
        if cut.x > self.x {
            pieces.push(Rect::new(self.x, cut.y, cut.x - self.x, cut.height));
        }
        if cut_right < right {
            pieces.push(Rect::new(cut_right, cut.y, right - cut_right, cut.height));
        }
        pieces
    }
}

/// Changed areas since the last [`take`](DirtyRegion::take), kept as disjoint rectangles.
///
/// Every changed pixel is covered exactly once: a new rectangle drops the ones it contains and
/// only its parts outside the others are added. Past [`MAX_DIRTY_RECTS`](Self::MAX_DIRTY_RECTS)
/// pieces the region collapses to one bounding rectangle (a superset, still covered once), so
/// a storm of tiny updates costs one larger upload instead of thousands of small ones.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirtyRegion {
    rects: Vec<Rect>,
}

impl DirtyRegion {
    pub const MAX_DIRTY_RECTS: usize = 64;

    pub fn add(&mut self, rect: Rect) {
        if rect.is_empty() || self.rects.iter().any(|r| r.contains(&rect)) {
            return;
        }
        self.rects.retain(|r| !rect.contains(r));
        let mut pieces = vec![rect];
        for existing in &self.rects {
            pieces = pieces
                .iter()
                .flat_map(|piece| piece.subtract(existing))
                .collect();
        }
        self.rects.extend(pieces);
        if self.rects.len() > Self::MAX_DIRTY_RECTS {
            let bounds = self.bounds().unwrap_or_default();
            self.rects = vec![bounds];
        }
    }

    /// The bounding rectangle of everything dirty.
    pub fn bounds(&self) -> Option<Rect> {
        self.rects.iter().copied().reduce(|a, b| a.bounding(&b))
    }

    pub fn is_empty(&self) -> bool {
        self.rects.is_empty()
    }

    pub fn rects(&self) -> &[Rect] {
        &self.rects
    }

    /// Returns the dirty rectangles and clears the region.
    pub fn take(&mut self) -> Vec<Rect> {
        std::mem::take(&mut self.rects)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subtract_leaves_disjoint_pieces_with_the_right_area() {
        let a = Rect::new(0, 0, 10, 10);
        let hole = Rect::new(3, 4, 2, 2);
        let pieces = a.subtract(&hole);
        assert_eq!(pieces.len(), 4);
        assert_eq!(pieces.iter().map(Rect::area).sum::<u64>(), 100 - 4);
        assert!(pieces.iter().all(|p| p.intersection(&hole).is_none()));
        assert_eq!(a.subtract(&Rect::new(20, 20, 1, 1)), vec![a]);
        assert!(a.subtract(&a).is_empty());
    }

    #[test]
    fn intersection_and_bounding() {
        let a = Rect::new(0, 0, 4, 4);
        let b = Rect::new(2, 3, 4, 4);
        assert_eq!(a.intersection(&b), Some(Rect::new(2, 3, 2, 1)));
        assert_eq!(a.bounding(&b), Rect::new(0, 0, 6, 7));
        assert_eq!(
            a.intersection(&Rect::new(4, 0, 1, 1)),
            None,
            "edges touch only"
        );
    }

    #[test]
    fn a_containing_rect_replaces_what_it_covers() {
        let mut region = DirtyRegion::default();
        region.add(Rect::new(1, 1, 2, 2));
        region.add(Rect::new(5, 5, 1, 1));
        region.add(Rect::new(0, 0, 10, 10));
        assert_eq!(region.rects(), &[Rect::new(0, 0, 10, 10)]);
        region.add(Rect::new(2, 2, 3, 3));
        assert_eq!(region.take(), vec![Rect::new(0, 0, 10, 10)]);
        assert!(region.is_empty());
    }

    #[test]
    fn too_many_pieces_collapse_to_the_bounds() {
        let mut region = DirtyRegion::default();
        for i in 0..=u32::try_from(DirtyRegion::MAX_DIRTY_RECTS).expect("small") {
            region.add(Rect::new(i * 2, 0, 1, 1));
        }
        let bounds = Rect::new(0, 0, 2 * 64 + 1, 1);
        assert_eq!(region.rects(), &[bounds]);
    }
}
