//! Bounded scrollback history.
//!
//! Two caps apply, oldest rows evicted first: `max_lines` counts logical lines
//! (a soft-wrapped line counts once, so narrowing the window and re-wrapping
//! never evicts history by line count), and `max_bytes` bounds the real row
//! footprint so a hostile or runaway stream cannot grow memory without limit.
//!
//! Internally the history is two ring buffers: `pending` holds rows not yet
//! re-wrapped to the current width (only non-empty while a chunked reflow is
//! in progress, see [`crate::reflow`]) and `rows` holds current-width rows.
//! Both read as one sequence, oldest first.

use std::collections::VecDeque;

use crate::grid::Row;
use crate::reflow::ReflowStatus;

/// Scrollback limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScrollbackConfig {
    /// Maximum logical lines kept; 0 disables history.
    pub max_lines: usize,
    /// Maximum bytes of row storage kept.
    pub max_bytes: usize,
}

impl ScrollbackConfig {
    /// Byte budget per line used by [`Self::for_lines`]; close to the measured
    /// cost of a soft-wrapped line (about 2.6 KiB) and well above a typical
    /// 120-column line (about 0.7 KiB).
    const BYTES_PER_LINE: usize = 2_688;
    /// Floor of the scaled byte cap; the cap of the default 10,000 lines.
    const MIN_BYTES: usize = 32 * 1024 * 1024;
    /// Ceiling of the scaled byte cap, so a hostile stream stays bounded.
    const MAX_BYTES: usize = 256 * 1024 * 1024;

    /// Limits for `lines` logical lines with a byte cap scaled to match, so a
    /// larger line count is not silently held back by the byte cap. The cap is
    /// clamped to 32..=256 MiB: 10,000 lines gives 32 MiB and 100,000 lines
    /// (and anything above) gives 256 MiB. 0 lines disables history.
    pub fn for_lines(lines: usize) -> Self {
        Self {
            max_lines: lines,
            max_bytes: lines
                .saturating_mul(Self::BYTES_PER_LINE)
                .clamp(Self::MIN_BYTES, Self::MAX_BYTES),
        }
    }
}

impl Default for ScrollbackConfig {
    fn default() -> Self {
        Self {
            max_lines: 10_000,
            max_bytes: 32 * 1024 * 1024,
        }
    }
}

/// Ring buffer of rows that scrolled off the primary screen.
#[derive(Clone, Debug)]
pub struct Scrollback {
    pending: VecDeque<Row>,
    rows: VecDeque<Row>,
    config: ScrollbackConfig,
    bytes: usize,
    lines: usize,
    evicted: u64,
    /// The row evicted last, kept for its allocation (see [`Self::commit`]).
    spare: Option<Row>,
}

impl Scrollback {
    pub fn new(config: ScrollbackConfig) -> Self {
        Self {
            pending: VecDeque::new(),
            rows: VecDeque::new(),
            config,
            bytes: 0,
            lines: 0,
            evicted: 0,
            spare: None,
        }
    }

    pub fn config(&self) -> ScrollbackConfig {
        self.config
    }

    /// Replaces the limits, evicting immediately if now over them.
    pub fn set_config(&mut self, config: ScrollbackConfig) {
        self.config = config;
        self.enforce();
    }

    /// Stored rows.
    pub fn len(&self) -> usize {
        self.pending.len() + self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Row `i`, 0 being the oldest.
    pub fn get(&self, i: usize) -> Option<&Row> {
        match i.checked_sub(self.pending.len()) {
            None => self.pending.get(i),
            Some(j) => self.rows.get(j),
        }
    }

    /// Rows oldest first.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Row> {
        self.pending.iter().chain(self.rows.iter())
    }

    /// Absolute history index of the oldest stored row (total rows evicted so
    /// far); absolute indices stay stable as old rows are dropped.
    pub fn first_abs(&self) -> u64 {
        self.evicted
    }

    /// Bytes currently accounted to stored rows.
    pub fn byte_size(&self) -> usize {
        self.bytes
    }

    /// Logical lines currently stored (a trailing soft-wrapped line that
    /// continues into the grid is not counted).
    pub fn line_count(&self) -> usize {
        self.lines
    }

    /// Whether a chunked reflow still has rows at an old width.
    pub fn is_reflow_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    pub fn reflow_status(&self) -> ReflowStatus {
        if self.pending.is_empty() {
            ReflowStatus::Done
        } else {
            ReflowStatus::Pending {
                remaining_rows: self.pending.len(),
            }
        }
    }

    /// Drops all history.
    pub fn clear(&mut self) {
        self.evicted += self.len() as u64;
        self.pending.clear();
        self.rows.clear();
        self.bytes = 0;
        self.lines = 0;
    }

    /// Appends the newest row, then evicts oldest rows while over a limit.
    pub fn push(&mut self, mut row: Row) {
        row.compact();
        self.account_add(&row);
        self.rows.push_back(row);
        self.enforce();
    }

    /// [`Self::push`] for a row of the live screen: moves its content into
    /// history and leaves `live` blank at `width`, keeping its allocation. The
    /// history row reuses the allocation of the row evicted last, so a full
    /// scrollback scrolling steadily asks the allocator for nothing.
    pub(crate) fn commit(&mut self, live: &mut Row, width: usize) {
        if live.has_clusters() || live.has_links() {
            let full = std::mem::replace(live, Row::new(width));
            self.push(full);
            return;
        }
        let mut stored = self.spare.take().unwrap_or_default();
        stored.take_compact_from(live, width);
        self.account_add(&stored);
        self.rows.push_back(stored);
        self.enforce();
    }

    pub(crate) fn back(&self) -> Option<&Row> {
        self.rows.back().or_else(|| self.pending.back())
    }

    pub(crate) fn pop_back(&mut self) -> Option<Row> {
        let row = self.rows.pop_back().or_else(|| self.pending.pop_back())?;
        self.account_sub(&row);
        Some(row)
    }

    pub(crate) fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Pops the newest logical line (its last row plus the wrapped rows
    /// before it), returned oldest first.
    pub(crate) fn pop_line_back(&mut self) -> Option<Vec<Row>> {
        let mut line = vec![self.pop_back()?];
        while self.back().is_some_and(Row::is_wrapped) {
            match self.pop_back() {
                Some(row) => line.push(row),
                None => break,
            }
        }
        line.reverse();
        Some(line)
    }

    /// Like [`Self::pop_line_back`] but only from the not-yet-reflowed rows.
    pub(crate) fn pop_pending_line_back(&mut self) -> Option<Vec<Row>> {
        let mut line = vec![self.pending.pop_back()?];
        while self.pending.back().is_some_and(Row::is_wrapped) {
            match self.pending.pop_back() {
                Some(row) => line.push(row),
                None => break,
            }
        }
        for row in &line {
            self.account_sub(row);
        }
        line.reverse();
        Some(line)
    }

    /// Marks every stored row as needing reflow to a new width.
    pub(crate) fn begin_reflow(&mut self) {
        if self.pending.is_empty() {
            std::mem::swap(&mut self.pending, &mut self.rows);
        } else {
            self.pending.append(&mut self.rows);
        }
    }

    /// Prepends re-wrapped rows (given oldest first) to the current-width
    /// region, directly after the remaining pending rows.
    pub(crate) fn push_front_reflowed(&mut self, rows: Vec<Row>) {
        for mut row in rows.into_iter().rev() {
            row.compact();
            self.account_add(&row);
            self.rows.push_front(row);
        }
        self.enforce();
    }

    fn account_add(&mut self, row: &Row) {
        self.bytes += row.footprint();
        if !row.is_wrapped() {
            self.lines += 1;
        }
    }

    fn account_sub(&mut self, row: &Row) {
        self.bytes = self.bytes.saturating_sub(row.footprint());
        if !row.is_wrapped() {
            self.lines = self.lines.saturating_sub(1);
        }
    }

    fn over_limit(&self) -> bool {
        !self.is_empty()
            && (self.config.max_lines == 0
                || self.lines > self.config.max_lines
                || self.bytes > self.config.max_bytes)
    }

    fn enforce(&mut self) {
        while self.over_limit() {
            let Some(row) = self.pending.pop_front().or_else(|| self.rows.pop_front()) else {
                break;
            };
            self.account_sub(&row);
            self.evicted += 1;
            self.spare = Some(row);
        }
    }
}

impl Default for Scrollback {
    fn default() -> Self {
        Self::new(ScrollbackConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grid::Grid;

    fn feed_lines(grid: &mut Grid, sb: &mut Scrollback, lines: &[&str]) {
        for line in lines {
            let mut rest = *line;
            while !rest.is_empty() {
                let n = grid.write(sb, rest);
                rest = &rest[n..];
            }
            grid.carriage_return();
            grid.linefeed(sb);
        }
    }

    #[test]
    fn line_cap_evicts_whole_oldest_logical_line() {
        let mut grid = Grid::new(1, 4);
        let mut sb = Scrollback::new(ScrollbackConfig {
            max_lines: 2,
            max_bytes: usize::MAX,
        });
        feed_lines(&mut grid, &mut sb, &["aaaaaaaaa", "bb", "cc"]);
        assert_eq!(sb.line_count(), 2);
        assert_eq!(sb.get(0).expect("row").text(), "bb");
        assert_eq!(sb.first_abs(), 3, "three rows of the wrapped line evicted");
    }

    #[test]
    fn byte_cap_evicts_oldest_first() {
        let mut grid = Grid::new(1, 80);
        let one_row = {
            let mut row = Row::new(80);
            row.put(0, "x", crate::cell::AttrId::DEFAULT, false);
            row.compact();
            row.footprint()
        };
        let mut sb = Scrollback::new(ScrollbackConfig {
            max_lines: usize::MAX,
            max_bytes: one_row * 3,
        });
        feed_lines(&mut grid, &mut sb, &["1", "2", "3", "4", "5"]);
        assert_eq!(sb.len(), 3);
        assert_eq!(sb.get(0).expect("row").text(), "3");
        assert!(sb.byte_size() <= one_row * 3);
    }

    #[test]
    fn zero_limits_do_not_panic_and_keep_nothing() {
        let mut grid = Grid::new(1, 10);
        let mut sb = Scrollback::new(ScrollbackConfig {
            max_lines: 0,
            max_bytes: 0,
        });
        feed_lines(
            &mut grid,
            &mut sb,
            &["a", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "c"],
        );
        assert!(sb.is_empty());
        assert_eq!(sb.byte_size(), 0);
    }

    #[test]
    fn shrinking_config_evicts_immediately() {
        let mut grid = Grid::new(1, 10);
        let mut sb = Scrollback::default();
        feed_lines(&mut grid, &mut sb, &["a", "b", "c", "d"]);
        sb.set_config(ScrollbackConfig {
            max_lines: 1,
            ..ScrollbackConfig::default()
        });
        assert_eq!(sb.len(), 1);
        assert_eq!(sb.get(0).expect("row").text(), "d");
    }

    #[test]
    fn for_lines_scales_and_clamps_the_byte_cap() {
        const MIB: usize = 1024 * 1024;
        assert_eq!(
            ScrollbackConfig::for_lines(10_000),
            ScrollbackConfig::default()
        );
        assert_eq!(ScrollbackConfig::for_lines(1).max_bytes, 32 * MIB);
        assert_eq!(
            ScrollbackConfig::for_lines(20_000).max_bytes,
            20_000 * ScrollbackConfig::BYTES_PER_LINE
        );
        assert_eq!(ScrollbackConfig::for_lines(100_000).max_bytes, 256 * MIB);
        assert_eq!(ScrollbackConfig::for_lines(usize::MAX).max_bytes, 256 * MIB);
        assert_eq!(
            ScrollbackConfig::for_lines(usize::MAX).max_lines,
            usize::MAX
        );
    }

    #[test]
    fn for_lines_zero_disables_history() {
        let mut grid = Grid::new(1, 10);
        let mut sb = Scrollback::new(ScrollbackConfig::for_lines(0));
        feed_lines(&mut grid, &mut sb, &["a", "b"]);
        assert!(sb.is_empty());
        assert_eq!(sb.byte_size(), 0);
    }

    #[test]
    fn for_lines_shrink_evicts_oldest_and_counts_wrapped_line_once() {
        let mut grid = Grid::new(1, 5);
        let mut sb = Scrollback::new(ScrollbackConfig::for_lines(100_000));
        let names: Vec<String> = (0..100_000).map(|i| format!("{:04}", i % 10_000)).collect();
        let lines: Vec<&str> = names.iter().map(String::as_str).collect();
        feed_lines(&mut grid, &mut sb, &lines);
        feed_lines(&mut grid, &mut sb, &["wrappedwrapped", "tail"]);
        assert!(sb.line_count() > 1_000);
        sb.set_config(ScrollbackConfig::for_lines(1_000));
        assert_eq!(sb.line_count(), 1_000);
        assert!(sb.len() > 1_000, "the wrapped line holds several rows");
        assert_eq!(sb.iter().last().expect("row").text(), "tail");
    }

    /// Target from the brief: under 20 bytes/char amortized for a full
    /// scrollback of plain ASCII. Measured with the crate's own footprint
    /// accounting (inline row struct plus heap capacity), not an allocator.
    #[test]
    fn ascii_scrollback_stays_under_20_bytes_per_char() {
        let cols = 80;
        let mut grid = Grid::new(24, cols);
        let mut sb = Scrollback::new(ScrollbackConfig {
            max_lines: 10_000,
            max_bytes: usize::MAX,
        });
        let full = "x".repeat(cols);
        let half = "y".repeat(cols / 2);
        let mut chars = 0usize;
        for i in 0..10_000 + 24 {
            let line = if i % 2 == 0 { &full } else { &half };
            feed_lines(&mut grid, &mut sb, &[line]);
            chars += line.len();
        }
        assert_eq!(sb.line_count(), 10_000);
        let stored_chars: usize = sb.iter().map(|r| r.text().len()).sum();
        assert!(stored_chars < chars);
        let per_char = sb.byte_size() as f64 / stored_chars as f64;
        println!("ascii scrollback: {per_char:.2} bytes/char");
        assert!(per_char < 20.0, "{per_char:.2} bytes/char");
    }

    #[test]
    fn clear_advances_absolute_base() {
        let mut grid = Grid::new(1, 10);
        let mut sb = Scrollback::default();
        feed_lines(&mut grid, &mut sb, &["a", "b"]);
        let before = sb.len() as u64;
        sb.clear();
        assert_eq!(sb.first_abs(), before);
        assert_eq!(sb.byte_size(), 0);
    }
}
