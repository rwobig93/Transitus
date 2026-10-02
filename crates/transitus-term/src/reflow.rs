//! Resize with re-wrap across scrollback and grid.
//!
//! A column change re-wraps every logical line (rows joined by the wrap flag)
//! to the new width. Work is split so a huge scrollback cannot stall the
//! caller:
//!
//! 1. [`Grid::resize`] synchronously re-wraps the visible screen, the logical
//!    line straddling the scrollback/grid boundary and just enough of the
//!    newest history to fill the screen, then marks the rest of history as
//!    pending.
//! 2. [`Grid::reflow_step`] re-wraps at least one and roughly `max_rows`
//!    pending rows per call, newest first, and reports what is left. Output
//!    may keep arriving between steps. A single logical line is re-wrapped
//!    atomically; its size is bounded by the scrollback byte cap.
//!
//! Invariants: content and wrap boundaries are preserved; the cursor keeps
//! its logical position (a cursor just past the end of a full row is
//! normalized to pending-wrap on that row); selection anchors are rewritten to
//! (first row of their logical line, grapheme index in the line), which
//! re-wrap does not change.
//!
//! Screen placement after re-wrap:
//! - Bottom-anchored when content or the cursor reached the last screen row
//!   (the usual shell case): the last content row stays at the bottom and
//!   history is pulled down to fill the screen when lines get shorter.
//! - Otherwise top-anchored: the text that started the screen stays at the
//!   top, so a sparse screen (for example after `clear`) keeps its layout.
//! - Either way the view then moves down as needed so the cursor and all
//!   content below it are visible, pushing top rows into history. If content
//!   below the cursor alone exceeds the height, the cursor is kept visible
//!   and the rows past the bottom are dropped.
//!
//! The alternate screen is truncated/padded, never re-wrapped, and never
//! touches history.

use std::collections::VecDeque;

use crate::cell::Cell;
use crate::grid::{Cursor, Grid, Row, clamp_dims};
use crate::scrollback::Scrollback;
use crate::selection::{Anchor, Selection};

/// Default pending rows handled per [`Grid::reflow_step`] in [`reflow`].
pub const REFLOW_STEP_ROWS: usize = 1024;

/// Progress of a chunked reflow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReflowStatus {
    Done,
    Pending { remaining_rows: usize },
}

impl ReflowStatus {
    pub fn is_pending(self) -> bool {
        matches!(self, Self::Pending { .. })
    }
}

/// Re-wraps grid and scrollback to `new_cols`, running every chunk to
/// completion. Interactive callers use [`Grid::resize`] plus
/// [`Grid::reflow_step`] instead.
pub fn reflow(grid: &mut Grid, sb: &mut Scrollback, new_cols: usize) {
    let rows = grid.rows();
    let mut status = grid.resize(sb, rows, new_cols);
    while status.is_pending() {
        status = grid.reflow_step(sb, REFLOW_STEP_ROWS);
    }
}

impl Grid {
    /// Resizes to `rows` x `cols` (clamped). Returns [`ReflowStatus::Pending`]
    /// while older history still needs [`Grid::reflow_step`] calls.
    pub fn resize(&mut self, sb: &mut Scrollback, rows: usize, cols: usize) -> ReflowStatus {
        let (rows, cols) = clamp_dims(rows, cols);
        if rows == self.rows() && cols == self.cols() {
            return sb.reflow_status();
        }
        if cols != self.cols() {
            sb.begin_reflow();
        }
        if let Some(alt) = self.alt_mut() {
            resize_alt(alt, rows, cols);
            self.selection = None;
        }
        self.reflow_primary(sb, rows, cols);
        self.set_dims(rows, cols);
        sb.reflow_status()
    }

    /// Re-wraps up to about `max_rows` pending history rows (at least one
    /// logical line).
    pub fn reflow_step(&mut self, sb: &mut Scrollback, max_rows: usize) -> ReflowStatus {
        let mut lines = Vec::new();
        let mut taken = 0;
        while taken < max_rows.max(1) {
            let Some(line) = sb.pop_pending_line_back() else {
                break;
            };
            taken += line.len();
            lines.push(line);
        }
        if lines.is_empty() {
            return sb.reflow_status();
        }
        let segment: Vec<Row> = lines.into_iter().rev().flatten().collect();
        let abs = sb.first_abs() + sb.pending_len() as u64;
        let mut sel = self.selection;
        let fixes = AnchorFix::collect(sel.as_ref(), abs, &segment);
        let out = rewrap(&segment, self.cols(), &[]);
        if let Some(s) = sel.as_mut() {
            let end = abs + segment.len() as u64;
            for anchor in s.anchors_mut() {
                if anchor.row >= end {
                    anchor.row = anchor.row - segment.len() as u64 + out.rows.len() as u64;
                }
            }
        }
        AnchorFix::apply(&mut sel, &fixes, abs, &out.line_starts);
        sb.push_front_reflowed(out.rows);
        self.selection = sel;
        self.retain_selection(sb);
        sb.reflow_status()
    }

    fn reflow_primary(&mut self, sb: &mut Scrollback, rows: usize, cols: usize) {
        let old_cursor = self.primary.cursor;
        let mut sel = self.selection;
        let grid_abs = sb.first_abs() + sb.len() as u64;

        // Visible rows worth keeping: content, the cursor row, selected rows.
        let mut keep = old_cursor.row + 1;
        for (i, row) in self.primary.lines.iter().enumerate() {
            if !row.is_empty() || row.is_wrapped() {
                keep = keep.max(i + 1);
            }
        }
        if let Some(s) = sel {
            for anchor in [s.start, s.end] {
                if let Some(off) = anchor.row.checked_sub(grid_abs) {
                    let off = usize::try_from(off).unwrap_or(usize::MAX);
                    keep = keep.max(off.saturating_add(1));
                }
            }
        }
        keep = keep.min(self.primary.lines.len());

        // Tail segment: history rows the first visible line continues from,
        // then the kept visible rows.
        let mut input = Vec::new();
        while sb.back().is_some_and(Row::is_wrapped) {
            match sb.pop_back() {
                Some(row) => input.push(row),
                None => break,
            }
        }
        input.reverse();
        let head_len = input.len();
        input.extend(
            std::mem::take(&mut self.primary.lines)
                .into_iter()
                .take(keep),
        );
        let tail_abs = sb.first_abs() + sb.len() as u64;
        let tail_fixes = AnchorFix::collect(sel.as_ref(), tail_abs, &input);
        // Content (or the cursor) on the last row means the screen is filled
        // from the bottom; keep it that way.
        let bottom_anchored = keep == self.rows();
        let probes = [
            CursorProbe {
                row: head_len + old_cursor.row,
                col: old_cursor.col,
                pending: old_cursor.pending_wrap,
            },
            CursorProbe {
                row: head_len,
                col: 0,
                pending: false,
            },
        ];
        let tail = rewrap(&input, cols, &probes);
        drop(input);

        // Pull whole history lines until the screen above the cursor can fill.
        let mut pulled = Vec::new();
        let mut pulled_rows = 0;
        while pulled_rows < rows {
            let Some(line) = sb.pop_line_back() else {
                break;
            };
            let abs = sb.first_abs() + sb.len() as u64;
            let fixes = AnchorFix::collect(sel.as_ref(), abs, &line);
            let out = rewrap(&line, cols, &[]);
            pulled_rows += out.rows.len();
            pulled.push((out, fixes));
        }

        let base = sb.first_abs() + sb.len() as u64;
        let mut combined: Vec<Row> = Vec::with_capacity(pulled_rows + tail.rows.len());
        for (out, fixes) in pulled.into_iter().rev() {
            AnchorFix::apply(
                &mut sel,
                &fixes,
                base + combined.len() as u64,
                &out.line_starts,
            );
            combined.extend(out.rows);
        }
        AnchorFix::apply(
            &mut sel,
            &tail_fixes,
            base + combined.len() as u64,
            &tail.line_starts,
        );
        let cursor = tail.cursors[0];
        let cursor_phys = combined.len() + cursor.row;
        let old_top_phys = combined.len() + tail.cursors[1].row;
        combined.extend(tail.rows);

        let lowest_top = combined.len().saturating_sub(rows);
        let anchored = if bottom_anchored {
            lowest_top
        } else {
            old_top_phys
        };
        let top = anchored.max(lowest_top).min(cursor_phys);
        let mut visible = combined.split_off(top);
        for row in combined {
            sb.push(row);
        }
        if visible.len() > rows {
            visible.truncate(rows);
            if let Some(last) = visible.last_mut() {
                last.set_wrapped(false);
            }
        }
        let mut lines: VecDeque<Row> = visible.into();
        while lines.len() < rows {
            lines.push_back(Row::new(cols));
        }
        self.primary.lines = lines;
        self.primary.cursor = Cursor {
            row: cursor_phys - top,
            ..cursor
        };
        self.primary.last = None;

        let screen_end = base + (top + rows) as u64;
        self.selection = sel.filter(|s| s.start.row < screen_end && s.end.row < screen_end);
        self.retain_selection(sb);
    }
}

fn resize_alt(alt: &mut crate::grid::Screen, rows: usize, cols: usize) {
    for row in &mut alt.lines {
        row.truncate_width(cols);
    }
    let overflow = (alt.cursor.row + 1).saturating_sub(rows);
    alt.lines.drain(..overflow.min(alt.lines.len()));
    alt.lines.truncate(rows);
    while alt.lines.len() < rows {
        alt.lines.push_back(Row::new(cols));
    }
    alt.cursor = Cursor {
        row: alt.cursor.row.saturating_sub(overflow).min(rows - 1),
        col: alt.cursor.col.min(cols - 1),
        pending_wrap: false,
    };
    alt.last = None;
}

/// Cursor position in a rewrap input: `row` indexes the input rows.
#[derive(Clone, Copy, Debug)]
struct CursorProbe {
    row: usize,
    col: usize,
    pending: bool,
}

struct Rewrapped {
    rows: Vec<Row>,
    /// Output row index where each input logical line starts.
    line_starts: Vec<usize>,
    /// One output position per probe, in probe order.
    cursors: Vec<Cursor>,
}

/// Re-wraps `input` (whole logical lines, oldest first) to `width`, mapping
/// each probe to its new position. Probes must point inside `input`.
fn rewrap(input: &[Row], width: usize, probes: &[CursorProbe]) -> Rewrapped {
    let mut out = Rewrapped {
        rows: Vec::with_capacity(input.len()),
        line_starts: Vec::new(),
        cursors: vec![Cursor::default(); probes.len()],
    };
    let mut start = 0;
    while start < input.len() {
        let mut end = start;
        while end + 1 < input.len() && input[end].is_wrapped() {
            end += 1;
        }
        let local: Vec<(usize, CursorProbe)> = probes
            .iter()
            .enumerate()
            .filter(|(_, p)| (start..=end).contains(&p.row))
            .map(|(i, p)| {
                let probe = CursorProbe {
                    row: p.row - start,
                    ..*p
                };
                (i, probe)
            })
            .collect();
        out.line_starts.push(out.rows.len());
        LineWriter::new(width, &mut out.rows).write(&input[start..=end], &local, &mut out.cursors);
        start = end + 1;
    }
    out
}

/// Lays one logical line out into rows of a fixed width.
struct LineWriter<'a> {
    width: usize,
    out: &'a mut Vec<Row>,
    first: usize,
    col: usize,
}

impl<'a> LineWriter<'a> {
    fn new(width: usize, out: &'a mut Vec<Row>) -> Self {
        let first = out.len();
        out.push(Row::new(width));
        Self {
            width,
            out,
            first,
            col: 0,
        }
    }

    fn current(&mut self) -> &mut Row {
        let last = self.out.len() - 1;
        &mut self.out[last]
    }

    fn new_row(&mut self) {
        self.current().set_wrapped(true);
        let width = self.width;
        self.out.push(Row::new(width));
        self.col = 0;
    }

    /// Writes `line`, storing each `(result index, probe)` position into
    /// `results`.
    fn write(mut self, line: &[Row], probes: &[(usize, CursorProbe)], results: &mut [Cursor]) {
        // Each probe becomes a cell offset into the line's content. "After"
        // mode maps the cell before the cursor and steps right, so a cursor
        // just past the content lands in pending-wrap at a full row's end
        // instead of opening an empty row.
        let total: usize = line.iter().map(Row::content_width).sum();
        let targets: Vec<(usize, usize, bool)> = probes
            .iter()
            .map(|(i, p)| {
                let before: usize = line[..p.row].iter().map(Row::content_width).sum();
                let row = &line[p.row];
                let col = if row.is_wrapped() {
                    p.col.min(row.content_width())
                } else {
                    p.col
                };
                // A pending-wrap cursor sits on the last written cell but
                // logically follows it.
                let offset = before + col + usize::from(p.pending);
                let after = offset > 0 && (p.pending || offset == total);
                (*i, if after { offset - 1 } else { offset }, after)
            })
            .collect();

        let mut found: Vec<Option<(usize, usize)>> = vec![None; targets.len()];
        let mut offset = 0;
        for row in line {
            let limit = row.content_width();
            let mut c = 0;
            while c < limit {
                let mut cell = row.cell(c);
                if cell.is_spacer() {
                    cell = Cell::BLANK;
                }
                let w = cell.width();
                if self.col + w > self.width {
                    if w == 2 && self.col + 1 == self.width {
                        self.current().set_padded(true);
                    }
                    self.new_row();
                }
                for ((_, t, _), slot) in targets.iter().zip(found.iter_mut()) {
                    if slot.is_none() && (offset..offset + w).contains(t) {
                        *slot = Some((self.out.len() - 1, self.col + (t - offset)));
                    }
                }
                self.current().push_from(row, cell);
                self.col += w;
                offset += w;
                c += w;
            }
        }
        for row in &mut self.out[self.first..] {
            row.trim();
        }

        let (end_row, end_col) = (self.out.len() - 1, self.col);
        for (target, found) in targets.iter().zip(found) {
            let (_, t, after) = *target;
            // Past the content: continue in blank cells, wrapping as needed.
            let (row, col) = found.unwrap_or_else(|| {
                let linear = end_col + (t - offset);
                (end_row + linear / self.width, linear % self.width)
            });
            while self.out.len() <= row {
                self.new_row();
            }
            let cursor = if !after {
                Cursor {
                    row,
                    col,
                    pending_wrap: false,
                }
            } else if col + 1 >= self.width {
                Cursor {
                    row,
                    col: self.width - 1,
                    pending_wrap: true,
                }
            } else {
                Cursor {
                    row,
                    col: col + 1,
                    pending_wrap: false,
                }
            };
            results[target.0] = cursor;
        }
    }
}

/// A selection anchor located inside a rewrap segment.
struct AnchorFix {
    /// 0 for `start`, 1 for `end`.
    slot: usize,
    /// Logical line index within the segment.
    line: usize,
    /// Grapheme index from the start of that logical line.
    grapheme: usize,
}

impl AnchorFix {
    fn collect(sel: Option<&Selection>, abs: u64, rows: &[Row]) -> Vec<Self> {
        let Some(sel) = sel else {
            return Vec::new();
        };
        let mut fixes = Vec::new();
        for (slot, anchor) in [sel.start, sel.end].into_iter().enumerate() {
            let Some(idx) = anchor.row.checked_sub(abs) else {
                continue;
            };
            let Ok(idx) = usize::try_from(idx) else {
                continue;
            };
            if idx >= rows.len() {
                continue;
            }
            let mut start = idx;
            while start > 0 && rows[start - 1].is_wrapped() {
                start -= 1;
            }
            let before: usize = rows[start..idx]
                .iter()
                .map(|r| r.graphemes_before(r.content_width()))
                .sum();
            let line = (0..=start)
                .filter(|&i| i == 0 || !rows[i - 1].is_wrapped())
                .count()
                - 1;
            fixes.push(Self {
                slot,
                line,
                // An anchor can name any grapheme index (a drag past the end of a line is clamped
                // later, not here), so the sum must not overflow.
                grapheme: before.saturating_add(anchor.grapheme),
            });
        }
        fixes
    }

    fn apply(sel: &mut Option<Selection>, fixes: &[Self], abs: u64, line_starts: &[usize]) {
        let Some(sel) = sel.as_mut() else {
            return;
        };
        for fix in fixes {
            if let Some(start) = line_starts.get(fix.line) {
                let target = Anchor::new(abs + *start as u64, fix.grapheme);
                if fix.slot == 0 {
                    sel.start = target;
                } else {
                    sel.end = target;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scrollback::ScrollbackConfig;

    fn put_str(grid: &mut Grid, sb: &mut Scrollback, s: &str) {
        let mut rest = s;
        while !rest.is_empty() {
            let n = grid.write(sb, rest);
            rest = &rest[n..];
        }
    }

    #[test]
    fn chunked_steps_are_bounded_and_match_full_reflow() {
        let build = || {
            let mut grid = Grid::new(5, 20);
            let mut sb = Scrollback::new(ScrollbackConfig::default());
            for i in 0..300 {
                put_str(
                    &mut grid,
                    &mut sb,
                    &format!("line {i} {}", "z".repeat(i % 37)),
                );
                grid.carriage_return();
                grid.linefeed(&mut sb);
            }
            (grid, sb)
        };
        let (mut full_grid, mut full_sb) = build();
        reflow(&mut full_grid, &mut full_sb, 13);

        let (mut grid, mut sb) = build();
        let mut status = grid.resize(&mut sb, 5, 13);
        let mut steps = 0;
        while let ReflowStatus::Pending { remaining_rows } = status {
            status = grid.reflow_step(&mut sb, 16);
            let after = match status {
                ReflowStatus::Pending { remaining_rows } => remaining_rows,
                ReflowStatus::Done => 0,
            };
            assert!(
                remaining_rows - after <= 16 + 3,
                "one step stays near the budget"
            );
            steps += 1;
        }
        assert!(steps > 10, "work was split across calls");
        let texts = |sb: &Scrollback| {
            sb.iter()
                .map(|r| (r.text(), r.is_wrapped()))
                .collect::<Vec<_>>()
        };
        assert_eq!(texts(&sb), texts(&full_sb));
        assert_eq!(grid.cursor(), full_grid.cursor());
    }

    #[test]
    fn output_during_pending_reflow_is_kept_in_order() {
        let mut grid = Grid::new(3, 10);
        let mut sb = Scrollback::new(ScrollbackConfig::default());
        for i in 0..50 {
            put_str(&mut grid, &mut sb, &format!("old{i}"));
            grid.carriage_return();
            grid.linefeed(&mut sb);
        }
        assert!(grid.resize(&mut sb, 3, 6).is_pending());
        put_str(&mut grid, &mut sb, "new");
        grid.carriage_return();
        grid.linefeed(&mut sb);
        while grid.reflow_step(&mut sb, 4).is_pending() {}
        let text: Vec<String> = sb
            .iter()
            .chain(grid.visible_rows())
            .map(Row::text)
            .collect();
        let pos_old = text.iter().position(|t| t == "old49").expect("old line");
        let pos_new = text.iter().position(|t| t == "new").expect("new line");
        assert!(pos_old < pos_new);
        assert_eq!(text.first().map(String::as_str), Some("old0"));
    }

    #[test]
    fn resize_with_alt_screen_leaves_history_untouched() {
        let mut grid = Grid::new(4, 10);
        let mut sb = Scrollback::new(ScrollbackConfig::default());
        put_str(&mut grid, &mut sb, "primary text here");
        grid.swap_alt();
        grid.set_cursor(0, 0);
        put_str(&mut grid, &mut sb, "alt 0123456789");
        reflow(&mut grid, &mut sb, 5);
        assert_eq!(grid.row(0).expect("row").text(), "alt 0");
        assert_eq!(grid.row(1).expect("row").text(), "6789");
        grid.swap_alt();
        let text: Vec<String> = sb
            .iter()
            .chain(grid.visible_rows())
            .map(Row::text)
            .collect();
        assert_eq!(&text[..4], &["prima", "ry te", "xt he", "re"]);
        assert!(text.iter().all(|t| !t.contains("alt")));
    }

    #[test]
    fn extreme_resizes_do_not_panic() {
        let mut grid = Grid::new(3, 8);
        let mut sb = Scrollback::new(ScrollbackConfig::default());
        put_str(
            &mut grid,
            &mut sb,
            "中文字符 emoji 👨\u{200d}👩\u{200d}👧 e\u{301}",
        );
        for (r, c) in [(0, 0), (usize::MAX, usize::MAX), (1, 1), (2, 3), (3, 8)] {
            let mut status = grid.resize(&mut sb, r, c);
            while status.is_pending() {
                status = grid.reflow_step(&mut sb, 0);
            }
        }
        let all: String = sb
            .iter()
            .chain(grid.visible_rows())
            .map(Row::text)
            .collect();
        assert!(all.contains("中文字符"));
    }
}
