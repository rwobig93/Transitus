//! Scroll, insert, delete and erase operations of the grid.

use super::{AttrId, EraseMode, Grid, Row, Scrollback};

impl Grid {
    /// Moves up one row, scrolling the region down at its top margin (RI).
    pub fn reverse_index(&mut self) {
        let top = self.region.0;
        let row = self.cursor().row;
        if row == top {
            self.scroll_region_down(1, AttrId::DEFAULT);
        } else if row > 0 {
            self.active_mut().cursor.row -= 1;
        }
        let screen = self.active_mut();
        screen.cursor.pending_wrap = false;
        screen.last = None;
    }

    /// Scrolls the scroll region up by `n` rows (SU, or a linefeed at the
    /// bottom margin); new rows carry `fill`. Only a full-screen region on
    /// the primary screen feeds `sb`.
    pub fn scroll_region_up(&mut self, sb: &mut Scrollback, n: usize, fill: AttrId) {
        let (top, bottom) = self.region;
        let n = n.min(bottom - top + 1);
        if n == 0 {
            return;
        }
        if top == 0 && bottom == self.rows - 1 {
            self.scroll_up(sb, n);
            if fill != AttrId::DEFAULT {
                let cols = self.cols;
                let lines = &mut self.active_mut().lines;
                let len = lines.len();
                for row in lines.range_mut(len - n..) {
                    row.reset_filled(cols, fill);
                }
            }
            return;
        }
        self.rotate_rows(top, bottom, n, true, fill);
    }

    /// Scrolls the scroll region down by `n` rows (SD, or RI at the top
    /// margin); new rows at the top carry `fill`.
    pub fn scroll_region_down(&mut self, n: usize, fill: AttrId) {
        let (top, bottom) = self.region;
        self.rotate_rows(top, bottom, n, false, fill);
    }

    /// Inserts `n` blank rows at the cursor, pushing rows below it off the
    /// bottom margin (IL). No-op when the cursor is outside the region.
    pub fn insert_lines(&mut self, n: usize, fill: AttrId) {
        let (top, bottom) = self.region;
        let row = self.cursor().row;
        if row < top || row > bottom {
            return;
        }
        self.rotate_rows(row, bottom, n, false, fill);
        self.active_mut().cursor.col = 0;
    }

    /// Deletes `n` rows at the cursor, pulling rows below it up from the
    /// bottom margin (DL). No-op when the cursor is outside the region.
    pub fn delete_lines(&mut self, n: usize, fill: AttrId) {
        let (top, bottom) = self.region;
        let row = self.cursor().row;
        if row < top || row > bottom {
            return;
        }
        self.rotate_rows(row, bottom, n, true, fill);
        self.active_mut().cursor.col = 0;
    }

    /// Inserts `n` blank cells at the cursor (ICH).
    pub fn insert_chars(&mut self, n: usize, fill: AttrId) {
        self.edit_cursor_row(|row, col| row.insert_blanks(col, n, fill));
    }

    /// Deletes `n` cells at the cursor (DCH).
    pub fn delete_chars(&mut self, n: usize, fill: AttrId) {
        self.edit_cursor_row(|row, col| row.delete_cells(col, n, fill));
    }

    /// Erases `n` cells from the cursor without shifting (ECH).
    pub fn erase_chars(&mut self, n: usize, fill: AttrId) {
        self.edit_cursor_row(|row, col| row.erase(col, col.saturating_add(n), fill));
    }

    /// Erases part of the cursor row (EL).
    pub fn erase_in_line(&mut self, mode: EraseMode, fill: AttrId) {
        let cols = self.cols;
        self.edit_cursor_row(|row, col| match mode {
            EraseMode::ToEnd => row.erase(col, cols, fill),
            EraseMode::ToStart => row.erase(0, col + 1, fill),
            EraseMode::All => row.erase(0, cols, fill),
        });
    }

    /// Erases part of the screen (ED 0-2); the cursor does not move.
    pub fn erase_in_display(&mut self, mode: EraseMode, fill: AttrId) {
        let cols = self.cols;
        let cur = self.cursor().row;
        let rows = match mode {
            EraseMode::ToEnd => cur + 1..self.rows,
            EraseMode::ToStart => 0..cur,
            EraseMode::All => 0..self.rows,
        };
        for row in self.active_mut().lines.range_mut(rows) {
            row.erase(0, cols, fill);
        }
        if mode != EraseMode::All {
            self.erase_in_line(mode, fill);
        }
        let screen = self.active_mut();
        screen.cursor.pending_wrap = false;
        screen.last = None;
    }

    /// Applies `edit` to the cursor row at the cursor column, ending any
    /// pending wrap and grapheme join.
    fn edit_cursor_row(&mut self, edit: impl FnOnce(&mut Row, usize)) {
        let screen = self.active_mut();
        let cur = screen.cursor;
        if let Some(row) = screen.lines.get_mut(cur.row) {
            edit(row, cur.col);
        }
        screen.cursor.pending_wrap = false;
        screen.last = None;
    }

    /// Rotates rows `top..=bottom` by `n` (up moves content toward `top`)
    /// and blanks the rows that entered with `fill`. Screen content moves
    /// under any selection, so the selection is dropped.
    fn rotate_rows(&mut self, top: usize, bottom: usize, n: usize, up: bool, fill: AttrId) {
        if top > bottom || bottom >= self.rows {
            return;
        }
        let span = bottom - top + 1;
        let n = n.min(span);
        if n == 0 {
            return;
        }
        let cols = self.cols;
        let screen = self.active_mut();
        let rows = &mut screen.lines.make_contiguous()[top..=bottom];
        let fresh = if up {
            rows.rotate_left(n);
            span - n..span
        } else {
            rows.rotate_right(n);
            0..n
        };
        for row in &mut rows[fresh] {
            row.reset_filled(cols, fill);
        }
        screen.cursor.pending_wrap = false;
        screen.last = None;
        self.selection = None;
    }
}
