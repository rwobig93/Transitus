//! Visible grid ([`Grid`]) and compact row storage ([`Row`]).
//!
//! Rows store cells only up to the last non-blank cell; trailing
//! default-attribute spaces are implied by the row width. A row that wrapped
//! into the next one carries [`Row::is_wrapped`]; its full width (minus a
//! wide-character padding column, [`Row::is_padded`]) is content for reflow.

use std::collections::VecDeque;
use std::fmt;

use crate::cell::{AttrId, AttrTable, Attrs, Cell, cluster_width, is_single_grapheme};
use crate::scrollback::Scrollback;
use crate::selection::{Anchor, Selection};

/// Smallest accepted column count (one wide character).
pub const MIN_COLS: usize = 2;
/// Largest accepted column count.
pub const MAX_COLS: usize = 4096;
/// Smallest accepted row count.
pub const MIN_ROWS: usize = 1;
/// Largest accepted row count.
pub const MAX_ROWS: usize = 4096;
/// Maximum input bytes one [`Grid::write`] call consumes before returning.
pub const WRITE_CHUNK_BYTES: usize = 64 * 1024;

/// Clamps requested dimensions into the supported range; never fails, so
/// zero-sized or absurd window sizes cannot panic the grid.
pub fn clamp_dims(rows: usize, cols: usize) -> (usize, usize) {
    (
        rows.clamp(MIN_ROWS, MAX_ROWS),
        cols.clamp(MIN_COLS, MAX_COLS),
    )
}

const WRAPPED: u8 = 1;
const PADDED: u8 = 1 << 1;

/// A borrowed grapheme from a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grapheme<'a> {
    Char(char),
    Cluster(&'a str),
}

impl fmt::Display for Grapheme<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Char(c) => write!(f, "{c}"),
            Self::Cluster(s) => f.write_str(s),
        }
    }
}

/// One line of cells with trailing-blank trim.
#[derive(Clone, Debug, Default)]
pub struct Row {
    cells: Vec<Cell>,
    clusters: Vec<Box<str>>,
    width: u16,
    flags: u8,
}

impl Row {
    pub fn new(width: usize) -> Self {
        let width = width.clamp(MIN_COLS, MAX_COLS);
        Self {
            cells: Vec::new(),
            clusters: Vec::new(),
            width: u16::try_from(width).unwrap_or(u16::MAX),
            flags: 0,
        }
    }

    /// Column count this row was laid out for.
    pub fn width(&self) -> usize {
        usize::from(self.width)
    }

    /// Number of stored cells (trailing blanks excluded).
    pub fn len(&self) -> usize {
        self.cells.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }

    pub fn cells(&self) -> &[Cell] {
        &self.cells
    }

    /// The cell at `col`; unstored or out-of-range columns read as blank.
    pub fn cell(&self, col: usize) -> Cell {
        self.cells.get(col).copied().unwrap_or(Cell::BLANK)
    }

    /// The grapheme at `col`, or `None` for the spacer half of a wide cell.
    pub fn grapheme(&self, col: usize) -> Option<Grapheme<'_>> {
        let cell = self.cell(col);
        if cell.is_spacer() {
            return None;
        }
        Some(match cell.cluster_index() {
            Some(i) => Grapheme::Cluster(self.clusters.get(i).map_or("", |s| s)),
            None => Grapheme::Char(cell.char().unwrap_or(' ')),
        })
    }

    /// True when the text continues on the next row (soft wrap).
    pub fn is_wrapped(&self) -> bool {
        self.flags & WRAPPED != 0
    }

    pub fn set_wrapped(&mut self, wrapped: bool) {
        if wrapped {
            self.flags |= WRAPPED;
        } else {
            self.flags &= !(WRAPPED | PADDED);
        }
    }

    /// True when the last column is padding left by a wide character that
    /// wrapped to the next row.
    pub fn is_padded(&self) -> bool {
        self.flags & PADDED != 0
    }

    pub(crate) fn set_padded(&mut self, padded: bool) {
        if padded {
            self.flags |= PADDED;
        } else {
            self.flags &= !PADDED;
        }
    }

    /// Stored text with wide spacers skipped (no trailing blanks).
    pub fn text(&self) -> String {
        let mut out = String::with_capacity(self.cells.len());
        self.push_text(0, self.cells.len(), &mut out);
        out
    }

    /// Appends the graphemes in columns `start..end` to `out`. Wrapped rows
    /// include their unstored trailing blanks, since those are content.
    pub fn push_text(&self, start: usize, end: usize, out: &mut String) {
        let limit = if self.is_wrapped() {
            self.content_width()
        } else {
            self.cells.len()
        };
        for col in start..end.min(limit) {
            if let Some(g) = self.grapheme(col) {
                match g {
                    Grapheme::Char(c) => out.push(c),
                    Grapheme::Cluster(s) => out.push_str(s),
                }
            }
        }
    }

    /// Heap bytes owned by this row.
    pub fn heap_bytes(&self) -> usize {
        self.cells.capacity() * size_of::<Cell>()
            + self.clusters.capacity() * size_of::<Box<str>>()
            + self.clusters.iter().map(|s| s.len()).sum::<usize>()
    }

    /// Total bytes attributable to this row (inline struct plus heap).
    pub fn footprint(&self) -> usize {
        size_of::<Self>() + self.heap_bytes()
    }

    /// Erases columns `start..end` to blanks carrying `attr`. Erasing through
    /// the last column clears the wrap flag.
    pub fn erase(&mut self, start: usize, end: usize, attr: AttrId) {
        let width = self.width();
        let end = end.min(width);
        if start >= end {
            return;
        }
        self.break_wide_at(start);
        self.break_wide_at(end);
        let fill = Cell::blank(attr);
        if fill.is_blank() && end >= self.cells.len() {
            self.cells.truncate(start);
        } else {
            if self.cells.len() < end {
                self.cells.resize(end, Cell::BLANK);
            }
            self.cells[start..end].fill(fill);
        }
        if end == width {
            self.set_wrapped(false);
        }
        self.trim();
    }

    /// Cells of content for reflow: full width for wrapped rows (minus
    /// padding), stored length otherwise.
    pub(crate) fn content_width(&self) -> usize {
        if self.is_wrapped() {
            self.width() - usize::from(self.is_padded())
        } else {
            self.cells.len()
        }
    }

    /// Graphemes in columns `0..col`; unstored columns count one each.
    pub(crate) fn graphemes_before(&self, col: usize) -> usize {
        let stored = col.min(self.cells.len());
        let spacers = self.cells[..stored]
            .iter()
            .filter(|c| c.is_spacer())
            .count();
        stored - spacers + col.saturating_sub(self.cells.len())
    }

    /// Column of the `g`-th grapheme; past the stored cells each grapheme is
    /// one blank column.
    pub(crate) fn col_of_grapheme(&self, g: usize) -> usize {
        let mut seen = 0;
        for (col, cell) in self.cells.iter().enumerate() {
            if cell.is_spacer() {
                continue;
            }
            if seen == g {
                return col;
            }
            seen += 1;
        }
        self.cells.len() + (g - seen)
    }

    /// Writes one grapheme at `col`, repairing any wide character it splits.
    pub(crate) fn put(&mut self, col: usize, text: &str, attr: AttrId, wide: bool) {
        let w = if wide { 2 } else { 1 };
        let width = self.width();
        if col + w > width {
            return;
        }
        self.break_wide_at(col);
        if wide {
            self.break_wide_at(col + 1);
        }
        if col + w == width {
            self.set_padded(false);
        }
        let cell = self.make_cell(text, attr, wide);
        if cell.is_blank() && col >= self.cells.len() {
            return;
        }
        if self.cells.len() < col + w {
            self.cells.resize(col + w, Cell::BLANK);
        }
        self.cells[col] = cell;
        if wide {
            self.cells[col + 1] = Cell::spacer(attr);
        }
        self.trim();
    }

    /// Replaces the grapheme text at `col`, keeping its attribute and width.
    pub(crate) fn set_text(&mut self, col: usize, text: &str) {
        let Some(old) = self.cells.get(col).copied() else {
            return;
        };
        let cell = self.make_cell(text, old.attr(), old.is_wide());
        self.cells[col] = cell;
    }

    /// Appends a grapheme copied from `src` (plus its spacer when wide).
    pub(crate) fn push_from(&mut self, src: &Row, cell: Cell) {
        let cell = match cell.cluster_index() {
            Some(i) => {
                let text = src.clusters.get(i).map_or("", |s| s);
                let index = self.store_cluster(text);
                cell.with_cluster_index(index)
            }
            None => cell,
        };
        self.cells.push(cell);
        if cell.is_wide() {
            self.cells.push(Cell::spacer(cell.attr()));
        }
    }

    /// Trims, drops unreferenced clusters and releases spare capacity.
    pub(crate) fn compact(&mut self) {
        self.trim();
        self.compact_clusters();
        self.cells.shrink_to_fit();
        self.clusters.shrink_to_fit();
    }

    /// Re-lays the row for a new width without reflow (alternate screen).
    pub(crate) fn truncate_width(&mut self, width: usize) {
        let width = width.clamp(MIN_COLS, MAX_COLS);
        if self.cells.len() > width {
            self.break_wide_at(width);
            self.cells.truncate(width);
        }
        self.width = u16::try_from(width).unwrap_or(u16::MAX);
        self.flags = 0;
        self.trim();
    }

    pub(crate) fn trim(&mut self) {
        while self.cells.last().is_some_and(|c| c.is_blank()) {
            self.cells.pop();
        }
    }

    /// Appends grapheme `col`'s text to `out`.
    pub(crate) fn push_grapheme(&self, col: usize, out: &mut String) {
        if let Some(g) = self.grapheme(col) {
            match g {
                Grapheme::Char(c) => out.push(c),
                Grapheme::Cluster(s) => out.push_str(s),
            }
        }
    }

    /// If `col` holds half of a wide character, blanks both halves.
    fn break_wide_at(&mut self, col: usize) {
        let Some(cell) = self.cells.get(col).copied() else {
            return;
        };
        if cell.is_spacer() && col > 0 {
            let lead = self.cells[col - 1];
            self.cells[col - 1] = Cell::blank(lead.attr());
            self.cells[col] = Cell::blank(cell.attr());
        } else if cell.is_wide() {
            self.cells[col] = Cell::blank(cell.attr());
            if let Some(next) = self.cells.get_mut(col + 1) {
                *next = Cell::blank(cell.attr());
            }
        }
    }

    fn make_cell(&mut self, text: &str, attr: AttrId, wide: bool) -> Cell {
        let mut chars = text.chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) => Cell::from_char(c, attr, wide),
            _ => Cell::from_cluster(self.store_cluster(text), attr, wide),
        }
    }

    fn store_cluster(&mut self, text: &str) -> u32 {
        if self.clusters.len() > 2 * self.cells.len().max(8) {
            self.compact_clusters();
        }
        self.clusters.push(text.into());
        u32::try_from(self.clusters.len() - 1).unwrap_or(u32::MAX)
    }

    fn compact_clusters(&mut self) {
        if self.clusters.is_empty() {
            return;
        }
        let mut old: Vec<Option<Box<str>>> = std::mem::take(&mut self.clusters)
            .into_iter()
            .map(Some)
            .collect();
        for cell in &mut self.cells {
            let Some(i) = cell.cluster_index() else {
                continue;
            };
            let text = old.get_mut(i).and_then(Option::take).unwrap_or_default();
            let index = u32::try_from(self.clusters.len()).unwrap_or(u32::MAX);
            self.clusters.push(text);
            *cell = cell.with_cluster_index(index);
        }
    }
}

/// Cursor position; `pending_wrap` is the xterm "last column" state where the
/// next printable character wraps first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    pub row: usize,
    pub col: usize,
    pub pending_wrap: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct Screen {
    pub(crate) lines: VecDeque<Row>,
    pub(crate) cursor: Cursor,
    /// Position of the last printed cell, for grapheme joining.
    pub(crate) last: Option<(usize, usize)>,
}

impl Screen {
    fn new(rows: usize, cols: usize) -> Self {
        Self {
            lines: (0..rows).map(|_| Row::new(cols)).collect(),
            cursor: Cursor::default(),
            last: None,
        }
    }
}

/// The visible terminal grid: a primary screen whose rows scroll into a
/// [`Scrollback`], and an optional alternate screen that never does.
#[derive(Clone, Debug)]
pub struct Grid {
    rows: usize,
    cols: usize,
    pub(crate) primary: Screen,
    alt: Option<Screen>,
    attrs: AttrTable,
    pen: AttrId,
    pub(crate) selection: Option<Selection>,
    scratch: String,
}

impl Grid {
    /// Creates a blank grid; dimensions are clamped (see [`clamp_dims`]).
    pub fn new(rows: usize, cols: usize) -> Self {
        let (rows, cols) = clamp_dims(rows, cols);
        Self {
            rows,
            cols,
            primary: Screen::new(rows, cols),
            alt: None,
            attrs: AttrTable::new(),
            pen: AttrId::DEFAULT,
            selection: None,
            scratch: String::new(),
        }
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn cols(&self) -> usize {
        self.cols
    }

    pub(crate) fn set_dims(&mut self, rows: usize, cols: usize) {
        self.rows = rows;
        self.cols = cols;
    }

    pub fn cursor(&self) -> Cursor {
        self.active().cursor
    }

    /// Row `r` of the active screen.
    pub fn row(&self, r: usize) -> Option<&Row> {
        self.active().lines.get(r)
    }

    /// Mutable row `r` of the active screen (ends any grapheme join).
    pub fn row_mut(&mut self, r: usize) -> Option<&mut Row> {
        let screen = self.active_mut();
        screen.last = None;
        screen.lines.get_mut(r)
    }

    /// Rows of the active screen, top to bottom.
    pub fn visible_rows(&self) -> impl Iterator<Item = &Row> {
        self.active().lines.iter()
    }

    pub fn attrs(&self) -> &AttrTable {
        &self.attrs
    }

    /// Sets the attributes applied to subsequently printed cells.
    pub fn set_pen(&mut self, attrs: Attrs) {
        self.pen = self.attrs.intern(attrs);
    }

    pub fn pen(&self) -> AttrId {
        self.pen
    }

    pub fn is_alt(&self) -> bool {
        self.alt.is_some()
    }

    /// Switches between primary and alternate screen and returns whether the
    /// alternate screen is now active. Entering starts a blank alternate
    /// screen at the primary cursor; leaving discards it. The trigger (DECSET
    /// 1047/1049) and cursor save/restore semantics belong to the parser.
    pub fn swap_alt(&mut self) -> bool {
        self.selection = None;
        self.primary.last = None;
        if self.alt.take().is_some() {
            return false;
        }
        let mut alt = Screen::new(self.rows, self.cols);
        alt.cursor = Cursor {
            pending_wrap: false,
            ..self.primary.cursor
        };
        self.alt = Some(alt);
        true
    }

    /// Prints up to [`WRITE_CHUNK_BYTES`] of `text` and returns the bytes
    /// consumed (always a char boundary). Callers loop on the remainder, so
    /// a runaway line yields back after each bounded chunk. Control
    /// characters are ignored; they belong to the parser.
    pub fn write(&mut self, sb: &mut Scrollback, text: &str) -> usize {
        let mut end = text.len().min(WRITE_CHUNK_BYTES);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        for c in text[..end].chars() {
            self.print(sb, c);
        }
        end
    }

    /// Prints one character at the cursor, joining it to the previous cell
    /// when it extends that cell's grapheme cluster.
    pub fn print(&mut self, sb: &mut Scrollback, c: char) {
        if c.is_control() {
            return;
        }
        let mut scratch = std::mem::take(&mut self.scratch);
        if !self.try_join(sb, c, &mut scratch) {
            scratch.clear();
            scratch.push(c);
            match cluster_width(&scratch) {
                0 => self.attach_zero_width(c, &mut scratch),
                w => {
                    let pen = self.pen;
                    self.place(sb, &scratch, w, pen);
                }
            }
        }
        self.scratch = scratch;
    }

    pub fn carriage_return(&mut self) {
        let screen = self.active_mut();
        screen.cursor.col = 0;
        screen.cursor.pending_wrap = false;
        screen.last = None;
    }

    /// Moves down one row, scrolling the top row into `sb` at the bottom.
    pub fn linefeed(&mut self, sb: &mut Scrollback) {
        self.advance_row(sb);
        self.active_mut().last = None;
    }

    /// Moves the cursor, clamped to the grid.
    pub fn set_cursor(&mut self, row: usize, col: usize) {
        let (rows, cols) = (self.rows, self.cols);
        let screen = self.active_mut();
        screen.cursor = Cursor {
            row: row.min(rows - 1),
            col: col.min(cols - 1),
            pending_wrap: false,
        };
        screen.last = None;
    }

    /// Scrolls the whole screen up by `n` rows (clamped to the height). The
    /// primary screen pushes the rows into `sb`; the alternate screen drops
    /// them.
    pub fn scroll_up(&mut self, sb: &mut Scrollback, n: usize) {
        let n = n.min(self.rows);
        let cols = self.cols;
        let to_history = self.alt.is_none();
        let screen = self.active_mut();
        for _ in 0..n {
            if let Some(row) = screen.lines.pop_front() {
                screen.lines.push_back(Row::new(cols));
                if to_history {
                    sb.push(row);
                }
            }
        }
        screen.last = None;
        if to_history {
            self.retain_selection(sb);
        }
    }

    pub fn selection(&self) -> Option<Selection> {
        self.selection
    }

    pub fn set_selection(&mut self, selection: Option<Selection>) {
        self.selection = selection;
    }

    /// Absolute history index of visible row `r`.
    pub fn abs_row(&self, sb: &Scrollback, r: usize) -> u64 {
        sb.first_abs() + (sb.len() + r) as u64
    }

    /// Row at absolute history index `abs` (scrollback, then active screen).
    pub fn history_row<'a>(&'a self, sb: &'a Scrollback, abs: u64) -> Option<&'a Row> {
        let idx = usize::try_from(abs.checked_sub(sb.first_abs())?).ok()?;
        if idx < sb.len() {
            sb.get(idx)
        } else {
            self.active().lines.get(idx - sb.len())
        }
    }

    /// Anchor for the cell at (`abs` row, `col`).
    pub fn anchor_at(&self, sb: &Scrollback, abs: u64, col: usize) -> Option<Anchor> {
        let row = self.history_row(sb, abs)?;
        Some(Anchor::new(abs, row.graphemes_before(col.min(row.width()))))
    }

    /// Resolves an anchor to (absolute row, column); the column may equal the
    /// row width for an end-of-row position.
    pub fn resolve_anchor(&self, sb: &Scrollback, anchor: Anchor) -> Option<(u64, usize)> {
        let mut abs = anchor.row;
        let mut g = anchor.grapheme;
        let mut row = self.history_row(sb, abs)?;
        loop {
            if row.is_wrapped() {
                let n = row.graphemes_before(row.content_width());
                if g < n {
                    return Some((abs, row.col_of_grapheme(g)));
                }
                match self.history_row(sb, abs + 1) {
                    Some(next) => {
                        g -= n;
                        abs += 1;
                        row = next;
                    }
                    None => return Some((abs, row.width())),
                }
            } else {
                return Some((abs, row.col_of_grapheme(g).min(row.width())));
            }
        }
    }

    /// Text covered by the current selection; logical lines are joined with
    /// `\n`, wrapped rows without a separator.
    pub fn selection_text(&self, sb: &Scrollback) -> Option<String> {
        let sel = self.selection?;
        let a = self.resolve_anchor(sb, sel.start)?;
        let b = self.resolve_anchor(sb, sel.end)?;
        let (start, end) = if a <= b { (a, b) } else { (b, a) };
        let mut out = String::new();
        for abs in start.0..=end.0 {
            let row = self.history_row(sb, abs)?;
            let from = if abs == start.0 { start.1 } else { 0 };
            let to = if abs == end.0 { end.1 } else { row.width() };
            row.push_text(from, to, &mut out);
            if abs != end.0 && !row.is_wrapped() {
                out.push('\n');
            }
        }
        Some(out)
    }

    pub(crate) fn retain_selection(&mut self, sb: &Scrollback) {
        self.selection = self.selection.and_then(|s| s.clamp_to(sb.first_abs()));
    }

    pub(crate) fn alt_mut(&mut self) -> Option<&mut Screen> {
        self.alt.as_mut()
    }

    fn active(&self) -> &Screen {
        self.alt.as_ref().unwrap_or(&self.primary)
    }

    fn active_mut(&mut self) -> &mut Screen {
        self.alt.as_mut().unwrap_or(&mut self.primary)
    }

    /// Joins `c` onto the last printed cell when the result is still one
    /// grapheme cluster; re-places the cluster if its width changed.
    fn try_join(&mut self, sb: &mut Scrollback, c: char, scratch: &mut String) -> bool {
        let Some((r, col)) = self.active().last else {
            return false;
        };
        let Some(row) = self.active().lines.get(r) else {
            return false;
        };
        let prev = row.cell(col);
        if c.is_ascii() && prev.char().is_some_and(|p| p.is_ascii()) {
            return false;
        }
        scratch.clear();
        row.push_grapheme(col, scratch);
        scratch.push(c);
        if !is_single_grapheme(scratch) {
            return false;
        }
        let old_w = prev.width().max(1);
        let new_w = cluster_width(scratch).clamp(1, 2);
        let screen = self.active_mut();
        let Some(row) = screen.lines.get_mut(r) else {
            return false;
        };
        if new_w == old_w {
            row.set_text(col, scratch);
            return true;
        }
        row.put(col, " ", AttrId::DEFAULT, false);
        screen.cursor = Cursor {
            row: r,
            col,
            pending_wrap: false,
        };
        self.place(sb, scratch, new_w, prev.attr());
        true
    }

    /// Stores a zero-width, non-joining cluster (for example U+200B) with the
    /// previous cell so copy keeps it; dropped when there is no previous cell.
    fn attach_zero_width(&mut self, c: char, scratch: &mut String) {
        let screen = self.active_mut();
        let Some((r, col)) = screen.last else {
            return;
        };
        let Some(row) = screen.lines.get_mut(r) else {
            return;
        };
        scratch.clear();
        row.push_grapheme(col, scratch);
        scratch.push(c);
        row.set_text(col, scratch);
    }

    fn place(&mut self, sb: &mut Scrollback, text: &str, w: usize, attr: AttrId) {
        let cols = self.cols;
        if self.active().cursor.pending_wrap {
            self.wrap_line(sb);
        }
        if w == 2 && self.active().cursor.col + 2 > cols {
            let cur = self.active().cursor;
            if let Some(row) = self.active_mut().lines.get_mut(cur.row) {
                row.put(cur.col, " ", AttrId::DEFAULT, false);
                row.set_padded(true);
            }
            self.wrap_line(sb);
        }
        let screen = self.active_mut();
        let cur = screen.cursor;
        if let Some(row) = screen.lines.get_mut(cur.row) {
            row.put(cur.col, text, attr, w == 2);
        }
        screen.last = Some((cur.row, cur.col));
        let next = cur.col + w;
        if next >= cols {
            screen.cursor.col = cols - 1;
            screen.cursor.pending_wrap = true;
        } else {
            screen.cursor.col = next;
        }
    }

    fn wrap_line(&mut self, sb: &mut Scrollback) {
        let screen = self.active_mut();
        let r = screen.cursor.row;
        if let Some(row) = screen.lines.get_mut(r) {
            row.set_wrapped(true);
        }
        self.advance_row(sb);
        self.active_mut().cursor.col = 0;
    }

    fn advance_row(&mut self, sb: &mut Scrollback) {
        let rows = self.rows;
        let screen = self.active_mut();
        screen.cursor.pending_wrap = false;
        if screen.cursor.row + 1 < rows {
            screen.cursor.row += 1;
        } else {
            self.scroll_up(sb, 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scrollback::ScrollbackConfig;

    fn setup(rows: usize, cols: usize) -> (Grid, Scrollback) {
        (
            Grid::new(rows, cols),
            Scrollback::new(ScrollbackConfig::default()),
        )
    }

    fn put_str(grid: &mut Grid, sb: &mut Scrollback, s: &str) {
        let mut rest = s;
        while !rest.is_empty() {
            let n = grid.write(sb, rest);
            rest = &rest[n..];
        }
    }

    #[test]
    fn dimensions_are_clamped_not_panicking() {
        for (r, c) in [(0, 0), (usize::MAX, usize::MAX), (1, 1), (0, 80)] {
            let (mut grid, mut sb) = setup(r, c);
            assert!((MIN_ROWS..=MAX_ROWS).contains(&grid.rows()));
            assert!((MIN_COLS..=MAX_COLS).contains(&grid.cols()));
            put_str(&mut grid, &mut sb, "a中b");
            grid.set_cursor(usize::MAX, usize::MAX);
            grid.scroll_up(&mut sb, usize::MAX);
            grid.linefeed(&mut sb);
            if let Some(row) = grid.row_mut(0) {
                row.erase(usize::MAX, 0, AttrId::DEFAULT);
                row.erase(0, usize::MAX, AttrId::DEFAULT);
            }
            assert_eq!(grid.cursor().row, grid.rows() - 1);
        }
    }

    #[test]
    fn trailing_blanks_are_not_stored() {
        let (mut grid, mut sb) = setup(3, 10);
        put_str(&mut grid, &mut sb, "ab   ");
        let row = grid.row(0).expect("row");
        assert_eq!(row.len(), 2);
        assert_eq!(row.text(), "ab");
        assert_eq!(grid.cursor().col, 5);
    }

    #[test]
    fn wrap_sets_continuation_flag() {
        let (mut grid, mut sb) = setup(3, 4);
        put_str(&mut grid, &mut sb, "abcdef");
        assert!(grid.row(0).expect("row").is_wrapped());
        assert!(!grid.row(1).expect("row").is_wrapped());
        assert_eq!(grid.row(1).expect("row").text(), "ef");
    }

    #[test]
    fn pending_wrap_holds_cursor_in_last_column() {
        let (mut grid, mut sb) = setup(3, 4);
        put_str(&mut grid, &mut sb, "abcd");
        let cur = grid.cursor();
        assert_eq!((cur.row, cur.col, cur.pending_wrap), (0, 3, true));
        assert!(!grid.row(0).expect("row").is_wrapped());
    }

    #[test]
    fn wide_char_at_last_column_pads_and_wraps() {
        let (mut grid, mut sb) = setup(3, 4);
        put_str(&mut grid, &mut sb, "abc中");
        let row0 = grid.row(0).expect("row");
        assert!(row0.is_wrapped() && row0.is_padded());
        assert_eq!(row0.text(), "abc");
        assert_eq!(grid.row(1).expect("row").text(), "中");
        assert_eq!(grid.cursor().col, 2);
    }

    #[test]
    fn overwriting_half_of_wide_char_blanks_both_halves() {
        let (mut grid, mut sb) = setup(2, 6);
        put_str(&mut grid, &mut sb, "中文");
        grid.set_cursor(0, 1);
        put_str(&mut grid, &mut sb, "x");
        let row = grid.row(0).expect("row");
        assert_eq!(row.text(), " x文");
        assert!(!row.cell(0).is_wide());
    }

    #[test]
    fn combining_mark_joins_previous_cell() {
        let (mut grid, mut sb) = setup(2, 6);
        put_str(&mut grid, &mut sb, "e\u{301}x");
        let row = grid.row(0).expect("row");
        assert_eq!(row.grapheme(0), Some(Grapheme::Cluster("e\u{301}")));
        assert_eq!(row.text(), "e\u{301}x");
        assert_eq!(grid.cursor().col, 2);
    }

    #[test]
    fn combining_mark_split_across_writes_still_joins() {
        let (mut grid, mut sb) = setup(2, 6);
        put_str(&mut grid, &mut sb, "e");
        put_str(&mut grid, &mut sb, "\u{301}");
        assert_eq!(grid.cursor().col, 1);
        assert_eq!(grid.row(0).expect("row").text(), "e\u{301}");
    }

    #[test]
    fn join_that_widens_at_last_column_rewraps() {
        let (mut grid, mut sb) = setup(3, 4);
        put_str(&mut grid, &mut sb, "abc\u{2764}");
        assert_eq!(
            grid.cursor(),
            Cursor {
                row: 0,
                col: 3,
                pending_wrap: true
            }
        );
        put_str(&mut grid, &mut sb, "\u{fe0f}");
        assert!(grid.row(0).expect("row").is_padded());
        assert_eq!(grid.row(1).expect("row").text(), "\u{2764}\u{fe0f}");
        assert_eq!(grid.cursor().col, 2);
    }

    #[test]
    fn linefeed_breaks_grapheme_join() {
        let (mut grid, mut sb) = setup(3, 6);
        put_str(&mut grid, &mut sb, "e");
        grid.carriage_return();
        grid.linefeed(&mut sb);
        put_str(&mut grid, &mut sb, "\u{301}");
        assert_eq!(grid.row(0).expect("row").text(), "e");
        assert!(grid.row(1).expect("row").is_empty());
    }

    #[test]
    fn zero_width_space_attaches_without_advancing() {
        let (mut grid, mut sb) = setup(2, 6);
        put_str(&mut grid, &mut sb, "a\u{200b}b");
        assert_eq!(grid.cursor().col, 2);
        assert_eq!(grid.row(0).expect("row").text(), "a\u{200b}b");
    }

    #[test]
    fn control_characters_are_ignored() {
        let (mut grid, mut sb) = setup(2, 6);
        put_str(&mut grid, &mut sb, "a\n\u{1b}\u{9b}b");
        assert_eq!(grid.row(0).expect("row").text(), "ab");
    }

    #[test]
    fn processing_cap_bounds_each_write_of_50mb_line() {
        let (mut grid, mut sb) = setup(24, 80);
        let input = "x".repeat(50 * 1024 * 1024);
        let first = grid.write(&mut sb, &input);
        assert_eq!(
            first, WRITE_CHUNK_BYTES,
            "one call handles exactly one bounded chunk"
        );
        let second = grid.write(&mut sb, &input[first..]);
        assert_eq!(second, WRITE_CHUNK_BYTES);
        let expected_calls = input.len().div_ceil(WRITE_CHUNK_BYTES);
        assert_eq!(expected_calls, 800);
        assert!(sb.byte_size() <= sb.config().max_bytes);
    }

    #[test]
    fn processing_cap_splits_on_char_boundary() {
        let (mut grid, mut sb) = setup(24, 80);
        let input = format!("{}é", "x".repeat(WRITE_CHUNK_BYTES - 1));
        let n = grid.write(&mut sb, &input);
        assert_eq!(n, WRITE_CHUNK_BYTES - 1);
        assert_eq!(grid.write(&mut sb, &input[n..]), 2);
    }

    #[test]
    fn scrolled_rows_enter_scrollback_on_primary_only() {
        let (mut grid, mut sb) = setup(2, 10);
        for line in ["one", "two", "three"] {
            put_str(&mut grid, &mut sb, line);
            grid.carriage_return();
            grid.linefeed(&mut sb);
        }
        assert_eq!(sb.len(), 2);
        assert_eq!(sb.get(0).expect("row").text(), "one");
        assert!(grid.swap_alt());
        put_str(&mut grid, &mut sb, "alt");
        grid.linefeed(&mut sb);
        grid.linefeed(&mut sb);
        assert_eq!(sb.len(), 2, "alternate screen never scrolls into history");
        assert!(!grid.swap_alt());
        assert_eq!(grid.row(0).expect("row").text(), "three");
    }

    #[test]
    fn alt_screen_starts_blank_at_primary_cursor() {
        let (mut grid, mut sb) = setup(3, 10);
        put_str(&mut grid, &mut sb, "hello");
        grid.swap_alt();
        assert!(grid.visible_rows().all(Row::is_empty));
        assert_eq!(grid.cursor().col, 5);
    }

    #[test]
    fn erase_through_last_column_clears_wrap() {
        let (mut grid, mut sb) = setup(3, 4);
        put_str(&mut grid, &mut sb, "abcdef");
        let row = grid.row_mut(0).expect("row");
        row.erase(2, 4, AttrId::DEFAULT);
        assert!(!row.is_wrapped());
        assert_eq!(row.text(), "ab");
    }

    #[test]
    fn erase_with_background_is_stored() {
        let (mut grid, _sb) = setup(3, 8);
        let attr = AttrId::default();
        let row = grid.row_mut(0).expect("row");
        row.erase(0, 3, attr);
        assert!(row.is_empty());
        let mut table = AttrTable::new();
        let bg = table.intern(Attrs {
            bg: crate::cell::Color::Indexed(4),
            ..Attrs::default()
        });
        row.erase(0, 3, bg);
        assert_eq!(row.len(), 3);
    }

    #[test]
    fn cluster_table_stays_bounded_under_overwrite() {
        let (mut grid, mut sb) = setup(2, 8);
        for _ in 0..1000 {
            grid.set_cursor(0, 0);
            put_str(&mut grid, &mut sb, "e\u{301}");
        }
        let row = grid.row(0).expect("row");
        assert!(row.clusters.len() <= 2 * 8 + 1);
        assert_eq!(row.text(), "e\u{301}");
    }
}
