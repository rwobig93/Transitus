//! Work accounting for one [`TermParser::feed`](crate::parser::TermParser::feed) call.
//!
//! The byte cap ([`FEED_CHUNK_BYTES`]) alone does not bound how long a call
//! takes: a few bytes can ask for a row or a screenful of work (REP, DECALN,
//! scrolls and erases that fill with a background color), and the app parses
//! on its UI thread. Every action charges an estimate of its cost in units of
//! about one printed character of plain text (0.06-0.1 us in a release build
//! on the dev host, 2026-10-01), and `feed` stops at the first action boundary
//! once a call has spent [`FEED_WORK_BUDGET`]. Estimates err high: an
//! overcharge only spreads the input over more calls and never changes what is
//! drawn.
//!
//! [`FEED_CHUNK_BYTES`]: crate::parser::FEED_CHUNK_BYTES

use crate::grid::Grid;
use crate::parser::FEED_CHUNK_BYTES;

/// Work units one feed call may spend before returning early: a chunk of
/// plain text (one unit per character plus line feeds) fits with room to
/// spare, and the whole budget is about 5-13 ms, under one 60 Hz frame.
pub const FEED_WORK_BUDGET: usize = 2 * FEED_CHUNK_BYTES;

/// Work spent by the current feed call.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct WorkMeter {
    spent: usize,
}

impl WorkMeter {
    pub(crate) fn start(&mut self) {
        self.spent = 0;
    }

    pub(crate) fn charge(&mut self, units: usize) {
        self.spent = self.spent.saturating_add(units);
    }

    /// Whether the budget is spent, counting `pending` units owed but not yet
    /// charged (queued plain text, see `AsciiRun`).
    pub(crate) fn exhausted(&self, pending: usize) -> bool {
        self.spent.saturating_add(pending) >= FEED_WORK_BUDGET
    }

    pub(crate) fn spent(&self) -> usize {
        self.spent
    }
}

/// Cost estimates for a grid of the current size, in work units.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Costs {
    rows: usize,
    cols: usize,
}

impl Costs {
    /// Printing a non-ASCII character (width lookup, grapheme check).
    const NON_ASCII_PRINT: usize = 2;
    /// Bytes of the previous cell's cluster re-read per unit when a
    /// character may join it (up to [`crate::grid::MAX_CLUSTER_BYTES`], about
    /// 1-2 us at the cap for emoji ZWJ links).
    const JOIN_BYTES_PER_UNIT: usize = 2;
    /// Extra per printed cell while an OSC 8 link is open (range upkeep).
    const OPEN_LINK: usize = 8;
    /// Extra per printed cell while earlier link ranges are kept.
    const LINK_RANGES: usize = 1;

    pub(crate) fn of(grid: &Grid) -> Self {
        Self {
            rows: grid.rows(),
            cols: grid.cols(),
        }
    }

    /// Filling, shifting or erasing one row.
    pub(crate) fn row(self) -> usize {
        2 + self.cols / 16
    }

    /// Moving one row into the scrollback (compacting copy and eviction).
    pub(crate) fn history_row(self) -> usize {
        2 + self.cols / 8
    }

    /// `n` rows of [`Self::row`] work, at most a screenful.
    pub(crate) fn rows(self, n: usize) -> usize {
        n.min(self.rows) * self.row()
    }

    /// A new blank screen and tab stops (RIS) or the alternate screen.
    pub(crate) fn new_screen(self) -> usize {
        self.rows + self.cols / 8
    }

    /// Printing `c` next to a cell holding a `cluster`-byte grapheme cluster
    /// (0 for a single character), inserting at column `insert` in insert
    /// mode (IRM).
    pub(crate) fn print(
        self,
        c: char,
        cluster: usize,
        insert: Option<usize>,
        link: LinkCost,
    ) -> usize {
        let base = if c.is_ascii() {
            1
        } else {
            Self::NON_ASCII_PRINT
        };
        let join = cluster / Self::JOIN_BYTES_PER_UNIT;
        let shift = insert.map_or(0, |col| 1 + self.cols.saturating_sub(col) / 64);
        let link = match link {
            LinkCost::None => 0,
            LinkCost::Ranges => Self::LINK_RANGES,
            LinkCost::Open => Self::OPEN_LINK,
        };
        base + join + shift + link
    }
}

/// Hyperlink bookkeeping a printed cell pays for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinkCost {
    None,
    Ranges,
    Open,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meter_is_exhausted_at_the_budget_and_restarts() {
        let mut meter = WorkMeter::default();
        meter.charge(FEED_WORK_BUDGET - 1);
        assert!(!meter.exhausted(0));
        assert!(meter.exhausted(1), "owed units count");
        meter.charge(1);
        assert!(meter.exhausted(0));
        meter.charge(usize::MAX);
        assert_eq!(meter.spent(), usize::MAX, "saturates");
        meter.start();
        assert_eq!(meter.spent(), 0);
    }

    #[test]
    fn costs_scale_with_the_grid() {
        let small = Costs::of(&Grid::new(24, 80));
        let wide = Costs::of(&Grid::new(4, 4096));
        assert!(wide.row() > 16 * small.row() / 2);
        assert_eq!(small.rows(usize::MAX), 24 * small.row());
        assert_eq!(small.print('x', 0, None, LinkCost::None), 1);
        assert!(small.print('\u{301}', 0, None, LinkCost::None) > 1);
        let capped = crate::grid::MAX_CLUSTER_BYTES;
        assert!(small.print('\u{301}', capped, None, LinkCost::None) >= 16);
        assert!(
            wide.print('x', 0, Some(0), LinkCost::None)
                > wide.print('x', 0, Some(4000), LinkCost::None)
        );
        assert!(
            small.print('x', 0, None, LinkCost::Open) > small.print('x', 0, None, LinkCost::Ranges)
        );
    }
}
