//! Reflow-aware selection anchors.
//!
//! An [`Anchor`] is an absolute history row (stable across scrollback eviction,
//! see [`crate::scrollback::Scrollback::first_abs`]) plus a grapheme index
//! counted from the start of that row and continuing through its wrapped
//! continuation rows. Reflow rewrites every anchor it touches to the first row
//! of its logical line, where the grapheme index is invariant under re-wrap, so
//! a selection keeps covering the same text at any width.

/// One end of a selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Anchor {
    /// Absolute history row: `Scrollback::first_abs() + index` over scrollback
    /// rows followed by grid rows.
    pub row: u64,
    /// Grapheme index from the start of `row`, running into wrapped
    /// continuation rows. Wide characters count once.
    pub grapheme: usize,
}

impl Anchor {
    pub const fn new(row: u64, grapheme: usize) -> Self {
        Self { row, grapheme }
    }
}

/// A selection between two anchors; `start` is inclusive, `end` exclusive, in
/// whichever order the user dragged them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    pub start: Anchor,
    pub end: Anchor,
}

impl Selection {
    pub const fn new(start: Anchor, end: Anchor) -> Self {
        Self { start, end }
    }

    pub(crate) fn anchors_mut(&mut self) -> [&mut Anchor; 2] {
        [&mut self.start, &mut self.end]
    }

    /// Drops the selection when it lies wholly in evicted history, otherwise
    /// clamps an evicted end to the oldest remaining row.
    pub(crate) fn clamp_to(mut self, first_abs: u64) -> Option<Self> {
        if self.start.row < first_abs && self.end.row < first_abs {
            return None;
        }
        for anchor in self.anchors_mut() {
            if anchor.row < first_abs {
                *anchor = Anchor::new(first_abs, 0);
            }
        }
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_drops_fully_evicted_and_clamps_partial() {
        let sel = Selection::new(Anchor::new(2, 5), Anchor::new(8, 1));
        assert_eq!(sel.clamp_to(10), None);
        let clamped = sel.clamp_to(4).expect("partially retained");
        assert_eq!(clamped.start, Anchor::new(4, 0));
        assert_eq!(clamped.end, Anchor::new(8, 1));
    }
}
