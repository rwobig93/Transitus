//! Visible grid ([`Grid`]) and compact row storage ([`Row`]).
//!
//! Rows store cells only up to the last non-blank cell; trailing
//! default-attribute spaces are implied by the row width. A row that wrapped
//! into the next one carries [`Row::is_wrapped`]; its full width (minus a
//! wide-character padding column, [`Row::is_padded`]) is content for reflow.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;

use unicode_width::UnicodeWidthChar;

use crate::cell::{AttrId, AttrTable, Attrs, Cell, cluster_width, is_single_grapheme};
use crate::osc::Hyperlink;
use crate::row_links::RowLinks;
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
/// Longest grapheme cluster one cell stores, in bytes. Joining re-reads the
/// whole cluster, so without a bound a run of combining marks, conjoining
/// jamo or ZWJ links costs time quadratic in its length (64 KiB of U+0301
/// took 14 s, 12-1). 64 bytes holds the longest RGI emoji ZWJ sequences
/// (41 bytes) and a UAX #15 stream-safe run of 30 two-byte non-starters;
/// characters that would join a cluster past it are not stored (xterm keeps
/// at most 10 combining characters per cell, Alacritty 5).
pub const MAX_CLUSTER_BYTES: usize = 64;

/// True for characters that never share a grapheme cluster with a neighbor
/// that also satisfies this: Grapheme_Cluster_Break is Other (no marks, no
/// ZWJ, no prepend, no Hangul jamo, no regional indicator, no control) and
/// none is Extended_Pictographic. Printable ASCII, Latin letters, Cyrillic
/// capitals and small letters, box drawing and blocks, kana, CJK ideographs
/// and fullwidth forms: text where the answer to "does it join the previous
/// character?" is known without running the segmentation tables, which is
/// about half of what printing a CJK character costs. The ranges are checked
/// against `unicode-segmentation` by a test, so a Unicode update that breaks
/// one fails the build instead of changing behavior.
fn never_clusters(c: char) -> bool {
    matches!(
        c,
        ' '..='~'
            | '\u{c0}'..='\u{24f}'
            | '\u{410}'..='\u{44f}'
            | '\u{2500}'..='\u{259f}'
            | '\u{3041}'..='\u{3096}'
            | '\u{30a1}'..='\u{30fa}'
            | '\u{3400}'..='\u{4dbf}'
            | '\u{4e00}'..='\u{9fff}'
            | '\u{ff01}'..='\u{ff60}'
    )
}

/// [`cluster_width`] of the one-character cluster `c` (not a control
/// character), from the per-character table instead of the string walk.
fn char_width(c: char) -> usize {
    c.width().unwrap_or(0).min(2)
}

/// Clamps requested dimensions into the supported range; never fails, so
/// zero-sized or absurd window sizes cannot panic the grid.
pub fn clamp_dims(rows: usize, cols: usize) -> (usize, usize) {
    (
        rows.clamp(MIN_ROWS, MAX_ROWS),
        cols.clamp(MIN_COLS, MAX_COLS),
    )
}

/// Cells reserved when printing starts on an empty row (capped by its width), so a
/// line of ordinary length is stored without reallocating while it is typed.
const ROW_PREALLOC_CELLS: usize = 128;
/// Cells of allocation a blank row keeps when it is reused (see [`Row::reset`]).
const ROW_KEEP_CELLS: usize = 512;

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
    links: RowLinks,
    width: u16,
    flags: u8,
}

impl Row {
    pub fn new(width: usize) -> Self {
        let width = width.clamp(MIN_COLS, MAX_COLS);
        Self {
            cells: Vec::new(),
            clusters: Vec::new(),
            links: RowLinks::default(),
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
            + self.links.heap_bytes()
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

    /// Inserts `n` blanks carrying `attr` at `col`, shifting cells right;
    /// cells pushed past the last column are lost (ICH). Clears the wrap flag.
    pub fn insert_blanks(&mut self, col: usize, n: usize, attr: AttrId) {
        let width = self.width();
        if col >= width || n == 0 {
            return;
        }
        let n = n.min(width - col);
        self.break_wide_at(col);
        if col < self.cells.len() {
            self.cells
                .splice(col..col, std::iter::repeat_n(Cell::blank(attr), n));
            if self.cells.len() > width {
                self.cells.truncate(width);
                if let Some(last) = self.cells.last_mut().filter(|c| c.is_wide()) {
                    *last = Cell::blank(last.attr());
                }
            }
        } else if attr != AttrId::DEFAULT {
            self.cells.resize(col, Cell::BLANK);
            self.cells.extend(std::iter::repeat_n(Cell::blank(attr), n));
        }
        self.set_wrapped(false);
        self.trim();
    }

    /// Deletes `n` cells at `col`, shifting the rest left and filling the
    /// vacated right edge with blanks carrying `attr` (DCH). Clears the wrap
    /// flag.
    pub fn delete_cells(&mut self, col: usize, n: usize, attr: AttrId) {
        let width = self.width();
        if col >= width || n == 0 {
            return;
        }
        let n = n.min(width - col);
        self.break_wide_at(col);
        self.break_wide_at(col + n);
        if col < self.cells.len() {
            let end = (col + n).min(self.cells.len());
            self.cells.drain(col..end);
        }
        if attr != AttrId::DEFAULT {
            self.cells.resize(width - n, Cell::BLANK);
            self.cells.extend(std::iter::repeat_n(Cell::blank(attr), n));
        }
        self.set_wrapped(false);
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
    /// one blank column, saturating at `usize::MAX`.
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
        self.cells.len().saturating_add(g - seen)
    }

    /// [`Self::put`] for each of the printable ASCII `text` bytes into
    /// consecutive single-cell slots from `col`, the hot case of plain text.
    /// Returns false, changing nothing, when a slot needs the general path:
    /// it lies outside the row or holds half of a wide character.
    pub(crate) fn put_ascii_run(&mut self, col: usize, text: &[u8], attr: AttrId) -> bool {
        let width = self.width();
        let end = col + text.len();
        if end > width {
            return false;
        }
        let stored = self.cells.len();
        if self.cells[col.min(stored)..end.min(stored)]
            .iter()
            .any(|old| old.is_wide() || old.is_spacer())
        {
            return false;
        }
        if end == width {
            self.set_padded(false);
        }
        let overwritten = stored.saturating_sub(col).min(text.len());
        let (over, beyond) = text.split_at(overwritten);
        for (cell, &byte) in self.cells[col.min(stored)..].iter_mut().zip(over) {
            *cell = Cell::from_char(char::from(byte), attr, false);
        }
        // Past the stored cells, blanks stay unstored unless a later character needs the gap.
        let keep = if attr == AttrId::DEFAULT {
            beyond
                .iter()
                .rposition(|&byte| byte != b' ')
                .map_or(0, |i| i + 1)
        } else {
            beyond.len()
        };
        if keep > 0 {
            if self.cells.capacity() == 0 {
                // One allocation for a typical line instead of a doubling chain.
                self.cells.reserve_exact(width.min(ROW_PREALLOC_CELLS));
            }
            let start = col + overwritten;
            if self.cells.len() < start {
                self.cells.resize(start, Cell::BLANK);
            }
            self.cells.extend(
                beyond[..keep]
                    .iter()
                    .map(|&byte| Cell::from_char(char::from(byte), attr, false)),
            );
        }
        self.trim();
        true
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

    pub(crate) fn has_clusters(&self) -> bool {
        !self.clusters.is_empty()
    }

    pub(crate) fn has_links(&self) -> bool {
        !self.links.is_empty()
    }

    /// The OSC 8 link of the cell at `col`.
    pub(crate) fn link(&self, col: usize) -> Option<&Hyperlink> {
        self.links
            .get(self.cell(col).link_slot())
            .map(|link| &**link)
    }

    /// Makes the cell at `col` (and the spacer of a wide cell) part of
    /// `link`, storing a blank cell if it was not stored. Nothing changes if
    /// the row already holds [`crate::row_links::MAX_ROW_LINKS`] other links.
    pub(crate) fn set_link(&mut self, col: usize, link: &Arc<Hyperlink>) {
        let end = (col + self.cell(col).width().max(1)).min(self.width());
        if col >= end {
            return;
        }
        let Some(slot) = self.link_slot_for(link) else {
            return;
        };
        if self.cells.len() < end {
            self.cells.resize(end, Cell::BLANK);
        }
        for cell in &mut self.cells[col..end] {
            *cell = cell.with_link(slot);
        }
    }

    /// The slot of `link` in this row's table; a full table is first
    /// cleared of links no cell refers to any more.
    fn link_slot_for(&mut self, link: &Arc<Hyperlink>) -> Option<u8> {
        self.links.slot_of(link).or_else(|| {
            self.links.retain_used(&mut self.cells);
            self.links.slot_of(link)
        })
    }

    /// Blanks the row in place for reuse at `width`, keeping a modest
    /// allocation so the next line is stored without asking for memory.
    pub(crate) fn reset(&mut self, width: usize) {
        let width = width.clamp(MIN_COLS, MAX_COLS);
        self.width = u16::try_from(width).unwrap_or(u16::MAX);
        self.flags = 0;
        self.cells.clear();
        if self.cells.capacity() > ROW_KEEP_CELLS {
            self.cells = Vec::new();
        }
        if !self.clusters.is_empty() {
            self.clusters = Vec::new();
        }
        self.links.clear();
    }

    /// [`Self::reset`] with every cell carrying `fill` (background color erase), so
    /// scrolls and line edits reuse the row instead of allocating a new one.
    pub(crate) fn reset_filled(&mut self, width: usize, fill: AttrId) {
        self.reset(width);
        if fill != AttrId::DEFAULT {
            self.erase(0, self.width(), fill);
        }
    }

    /// Makes this row what [`Self::compact`] would leave of `live` (a row
    /// without clusters or links), reusing this row's allocation, and blanks
    /// `live` at `width` as [`Self::reset`] does.
    pub(crate) fn take_compact_from(&mut self, live: &mut Row, width: usize) {
        live.trim();
        self.cells.clear();
        self.cells.extend_from_slice(&live.cells);
        self.cells.shrink_to_fit();
        self.clusters = Vec::new();
        self.links.clear();
        self.width = live.width;
        self.flags = live.flags;
        live.reset(width);
    }

    /// Makes this row a copy of `src`, reusing its allocations.
    fn copy_from(&mut self, src: &Row) {
        self.cells.clone_from(&src.cells);
        self.clusters.clone_from(&src.clusters);
        self.links.clone_from(&src.links);
        self.width = src.width;
        self.flags = src.flags;
    }

    /// Replaces the grapheme text at `col`, keeping its attribute and width.
    pub(crate) fn set_text(&mut self, col: usize, text: &str) {
        let Some(old) = self.cells.get(col).copied() else {
            return;
        };
        let cell = self.make_cell(text, old.attr(), old.is_wide());
        self.cells[col] = cell.with_link(old.link_slot());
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
        let slot = match cell.link_slot() {
            0 => 0,
            slot => src
                .links
                .get(slot)
                .and_then(|link| self.link_slot_for(link))
                .unwrap_or(0),
        };
        let cell = cell.with_link(slot);
        self.cells.push(cell);
        if cell.is_wide() {
            self.cells.push(Cell::spacer(cell.attr()).with_link(slot));
        }
    }

    /// Trims, drops unreferenced clusters and links and releases spare capacity.
    pub(crate) fn compact(&mut self) {
        self.trim();
        self.compact_clusters();
        self.links.retain_used(&mut self.cells);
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

/// Which part of a line or display an erase covers (EL/ED parameter).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EraseMode {
    /// From the cursor to the end (inclusive of the cursor cell).
    ToEnd,
    /// From the start to the cursor (inclusive of the cursor cell).
    ToStart,
    All,
}

/// Cursor state saved by DECSC / DECSET 1048 / 1049.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SavedCursor {
    cursor: Cursor,
    pen: AttrId,
}

#[derive(Clone, Debug)]
pub(crate) struct Screen {
    pub(crate) lines: VecDeque<Row>,
    pub(crate) cursor: Cursor,
    /// Position of the last printed cell, for grapheme joining.
    pub(crate) last: Option<(usize, usize)>,
    /// Per-screen saved cursor; the alternate screen starts with none.
    saved: Option<SavedCursor>,
}

impl Screen {
    fn new(rows: usize, cols: usize) -> Self {
        Self {
            lines: (0..rows).map(|_| Row::new(cols)).collect(),
            cursor: Cursor::default(),
            last: None,
            saved: None,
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
    /// Scroll region (DECSTBM), inclusive rows; shared by both screens.
    region: (usize, usize),
    /// Auto-wrap mode (DECAWM).
    autowrap: bool,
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
            region: (0, rows - 1),
            autowrap: true,
        }
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn cols(&self) -> usize {
        self.cols
    }

    /// Records new dimensions; a resize resets the scroll region.
    pub(crate) fn set_dims(&mut self, rows: usize, cols: usize) {
        self.rows = rows;
        self.cols = cols;
        self.region = (0, rows - 1);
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

    /// Interns `attrs` without changing the pen (for example an erase fill).
    pub fn intern_attrs(&mut self, attrs: Attrs) -> AttrId {
        self.attrs.intern(attrs)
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
            match char_width(c) {
                0 => self.attach_zero_width(c, &mut scratch),
                w => {
                    let pen = self.pen;
                    self.place(sb, &scratch, w, pen);
                }
            }
        }
        self.scratch = scratch;
    }

    /// How many printable ASCII characters an [`AsciiRun`] may queue from the
    /// cursor, or `None` if even the first must take the general path: the
    /// run stays on the cursor row, starts without a pending wrap, and has
    /// nothing before the cursor it could join (`try_join` leaves ASCII after
    /// a [`never_clusters`] character alone).
    fn ascii_run_limit(&self) -> Option<usize> {
        let screen = self.active();
        let cur = screen.cursor;
        let may_join = screen.last.is_some_and(|(r, col)| {
            screen
                .lines
                .get(r)
                .is_none_or(|row| row.cell(col).char().is_none_or(|p| !never_clusters(p)))
        });
        let plain = cur.col < self.cols
            && !cur.pending_wrap
            && !may_join
            && screen.lines.get(cur.row).is_some();
        plain.then(|| self.cols - cur.col)
    }

    /// [`Self::print`] for every character of `text` (printable ASCII queued
    /// by an [`AsciiRun`]) at once. Returns false, changing nothing, when a
    /// destination cell needs repair; the caller then prints one by one.
    fn print_ascii_run(&mut self, text: &[u8]) -> bool {
        // The grid has not changed since the run was started (see `AsciiRun`).
        debug_assert!(
            text.is_empty()
                || self
                    .ascii_run_limit()
                    .is_some_and(|limit| text.len() <= limit)
        );
        let (cols, autowrap, pen) = (self.cols, self.autowrap, self.pen);
        let screen = self.alt.as_mut().unwrap_or(&mut self.primary);
        let cur = screen.cursor;
        if text.is_empty() || cur.col + text.len() > cols {
            return false;
        }
        let Some(row) = screen.lines.get_mut(cur.row) else {
            return false;
        };
        if !row.put_ascii_run(cur.col, text, pen) {
            return false;
        }
        let end = cur.col + text.len();
        screen.last = Some((cur.row, end - 1));
        if end >= cols {
            screen.cursor.col = cols - 1;
            screen.cursor.pending_wrap = autowrap;
        } else {
            screen.cursor.col = end;
        }
        true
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
            if let Some(mut row) = screen.lines.pop_front() {
                // The row comes back blank, so it is reused as the new bottom row.
                if to_history {
                    sb.commit(&mut row, cols);
                } else {
                    row.reset(cols);
                }
                screen.lines.push_back(row);
            }
        }
        screen.last = None;
        if to_history {
            self.retain_selection(sb);
        }
    }

    /// Scroll region (DECSTBM) as inclusive `(top, bottom)` rows.
    pub fn scroll_region(&self) -> (usize, usize) {
        self.region
    }

    /// Sets the scroll region to rows `top..=bottom`. Returns false and
    /// leaves the region unchanged unless `top < bottom < rows`.
    pub fn set_scroll_region(&mut self, top: usize, bottom: usize) -> bool {
        if top >= bottom || bottom >= self.rows {
            return false;
        }
        self.region = (top, bottom);
        true
    }

    /// Restores the full-screen scroll region.
    pub fn reset_scroll_region(&mut self) {
        self.region = (0, self.rows - 1);
    }

    /// Auto-wrap mode (DECAWM); on by default.
    pub fn autowrap(&self) -> bool {
        self.autowrap
    }

    /// With auto-wrap off, printing at the last column overwrites it.
    pub fn set_autowrap(&mut self, on: bool) {
        self.autowrap = on;
        if !on {
            self.active_mut().cursor.pending_wrap = false;
        }
    }

    /// Saves the cursor (including pending wrap) and pen for the active
    /// screen (DECSC).
    pub fn save_cursor(&mut self) {
        let pen = self.pen;
        let screen = self.active_mut();
        screen.saved = Some(SavedCursor {
            cursor: screen.cursor,
            pen,
        });
    }

    /// Restores the active screen's saved cursor and pen, clamped to the
    /// current size; without a saved state, homes the cursor with the
    /// default pen (DECRC).
    pub fn restore_cursor(&mut self) {
        let (rows, cols) = (self.rows, self.cols);
        let saved = self.active().saved.unwrap_or_default();
        self.pen = saved.pen;
        let screen = self.active_mut();
        let col = saved.cursor.col.min(cols - 1);
        screen.cursor = Cursor {
            row: saved.cursor.row.min(rows - 1),
            col,
            pending_wrap: saved.cursor.pending_wrap && saved.cursor.col == cols - 1,
        };
        screen.last = None;
    }

    /// Moves the cursor to exactly `cursor` (clamped), keeping its pending
    /// wrap state only in the last column.
    pub fn set_cursor_state(&mut self, cursor: Cursor) {
        self.set_cursor(cursor.row, cursor.col);
        let cols = self.cols;
        let screen = self.active_mut();
        screen.cursor.pending_wrap = cursor.pending_wrap && screen.cursor.col == cols - 1;
    }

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

    /// Fills every cell of the active screen with `c` (DECALN).
    pub fn fill_screen(&mut self, c: char) {
        let cols = self.cols;
        let mut buf = [0; 4];
        let text: &str = c.encode_utf8(&mut buf);
        // One row is built and copied into every row: DECALN is three host bytes, so
        // filling cell by cell made it a cheap way to keep the parser busy (12-1).
        let mut filled = Row::new(cols);
        filled.cells = vec![Cell::from_char(c, AttrId::DEFAULT, false); filled.width()];
        filled.trim();
        let screen = self.active_mut();
        for row in &mut screen.lines {
            if row.width == filled.width {
                row.copy_from(&filled);
            } else {
                row.set_wrapped(false);
                for col in 0..cols {
                    row.put(col, text, AttrId::DEFAULT, false);
                }
            }
        }
        screen.last = None;
    }

    /// Position (row, column) of the most recently printed cell, while it can
    /// still be joined.
    pub(crate) fn last_printed(&self) -> Option<(usize, usize)> {
        self.active().last
    }

    /// Makes the most recently printed cell part of `link`.
    pub(crate) fn link_last_printed(&mut self, link: &Arc<Hyperlink>) {
        let screen = self.active_mut();
        let Some((r, col)) = screen.last else {
            return;
        };
        if let Some(row) = screen.lines.get_mut(r) {
            row.set_link(col, link);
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
        if never_clusters(c) && prev.char().is_some_and(never_clusters) {
            return false;
        }
        scratch.clear();
        row.push_grapheme(col, scratch);
        scratch.push(c);
        if !is_single_grapheme(scratch) {
            return false;
        }
        if scratch.len() > MAX_CLUSTER_BYTES {
            return true;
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
        if scratch.len() <= MAX_CLUSTER_BYTES {
            row.set_text(col, scratch);
        }
    }

    fn place(&mut self, sb: &mut Scrollback, text: &str, w: usize, attr: AttrId) {
        let cols = self.cols;
        let autowrap = self.autowrap;
        if self.active().cursor.pending_wrap && autowrap {
            self.wrap_line(sb);
        }
        if w == 2 && self.active().cursor.col + 2 > cols {
            if autowrap {
                let cur = self.active().cursor;
                if let Some(row) = self.active_mut().lines.get_mut(cur.row) {
                    row.put(cur.col, " ", AttrId::DEFAULT, false);
                    row.set_padded(true);
                }
                self.wrap_line(sb);
            } else {
                self.active_mut().cursor.col = cols - 2;
            }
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
            screen.cursor.pending_wrap = autowrap;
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

    /// Moves down one row; at the bottom margin the scroll region scrolls,
    /// and below the region the cursor stops at the last row.
    fn advance_row(&mut self, sb: &mut Scrollback) {
        let rows = self.rows;
        let bottom = self.region.1;
        let screen = self.active_mut();
        screen.cursor.pending_wrap = false;
        if screen.cursor.row == bottom {
            self.scroll_region_up(sb, 1, AttrId::DEFAULT);
        } else if screen.cursor.row + 1 < rows {
            screen.cursor.row += 1;
        }
    }
}

/// Printable ASCII waiting to be written to the cursor row in one go.
///
/// Plain text is nearly all of a busy terminal's input, and printing it
/// character by character re-finds the cursor row, the previous cell and the
/// destination for every character. A caller (the VT parser) queues the
/// characters that qualify ([`start`], then [`extend`]) and [`flush`]es before
/// anything else touches the grid; the result is exactly what [`Grid::print`]
/// on each of them would leave behind. A character that does not qualify
/// (wrap, a possible join, anything not printable ASCII) is printed with
/// [`Grid::print`] after a flush.
///
/// [`start`]: Self::start
/// [`extend`]: Self::extend
/// [`flush`]: Self::flush
#[derive(Debug)]
pub(crate) struct AsciiRun {
    /// A run never outgrows its row, which has at most [`MAX_COLS`] columns.
    buf: Box<[u8; MAX_COLS]>,
    len: usize,
    /// Characters the run may hold, fixed when its first one is queued; 0
    /// while nothing is queued.
    limit: usize,
}

impl Default for AsciiRun {
    fn default() -> Self {
        Self {
            buf: Box::new([0; MAX_COLS]),
            len: 0,
            limit: 0,
        }
    }
}

impl AsciiRun {
    /// Queues `c` behind the characters already queued, if there are any, it
    /// is printable ASCII and the cursor row has room (a run never wraps).
    /// Returns false, queueing nothing, otherwise.
    #[inline(always)]
    pub(crate) fn extend(&mut self, c: char) -> bool {
        if matches!(c, ' '..='~') && self.len < self.limit {
            // `len < limit <= MAX_COLS`: the mask only lets the compiler see it.
            self.buf[self.len & (MAX_COLS - 1)] = c as u8;
            self.len += 1;
            true
        } else {
            false
        }
    }

    /// Starts a run with `c` if nothing is queued and `c` qualifies against
    /// the grid as it stands: printable ASCII, no pending wrap, nothing before
    /// the cursor it could join. Returns false, queueing nothing, otherwise.
    pub(crate) fn start(&mut self, grid: &Grid, c: char) -> bool {
        if self.len != 0 || !matches!(c, ' '..='~') {
            return false;
        }
        let Some(limit) = grid.ascii_run_limit() else {
            return false;
        };
        self.limit = limit;
        self.buf[0] = c as u8;
        self.len = 1;
        true
    }

    /// [`Self::extend`] or [`Self::start`], whichever applies.
    #[cfg(test)]
    pub(crate) fn push(&mut self, grid: &Grid, c: char) -> bool {
        self.extend(c) || self.start(grid, c)
    }

    /// Characters queued.
    #[inline(always)]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    fn queued(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// The last character queued.
    pub(crate) fn last(&self) -> Option<char> {
        self.queued().last().map(|&byte| char::from(byte))
    }

    /// The queued characters, oldest first.
    pub(crate) fn chars(&self) -> impl Iterator<Item = char> + '_ {
        self.queued().iter().map(|&byte| char::from(byte))
    }

    /// Writes the queued characters to `grid`, as [`Grid::print`] would.
    #[inline]
    pub(crate) fn flush(&mut self, grid: &mut Grid, sb: &mut Scrollback) {
        if self.len == 0 {
            return;
        }
        if !grid.print_ascii_run(self.queued()) {
            for &byte in self.queued() {
                grid.print(sb, char::from(byte));
            }
        }
        self.len = 0;
        self.limit = 0;
    }

    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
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
    fn col_of_grapheme_saturates_for_huge_indexes() {
        let (mut grid, mut sb) = setup(3, 10);
        put_str(&mut grid, &mut sb, "a中b");
        let row = grid.row(0).expect("row");
        assert_eq!(row.col_of_grapheme(0), 0);
        assert_eq!(row.col_of_grapheme(1), 1);
        assert_eq!(row.col_of_grapheme(2), 3);
        assert_eq!(row.col_of_grapheme(3), 4);
        assert_eq!(row.col_of_grapheme(usize::MAX), usize::MAX);
        let anchor = Anchor::new(0, usize::MAX);
        assert_eq!(grid.resolve_anchor(&sb, anchor), Some((0, 10)));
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
    fn clusters_stop_growing_at_the_byte_cap() {
        let cluster_len = |grid: &Grid| match grid.row(0).expect("row").grapheme(0) {
            Some(Grapheme::Cluster(s)) => s.len(),
            other => panic!("expected a cluster, got {other:?}"),
        };
        for (base, link) in [
            ("e", "\u{301}"),
            ("\u{1100}", "\u{1100}"),
            ("\u{1f468}", "\u{200d}\u{1f468}"),
            ("a", "\u{200b}"),
        ] {
            let (mut grid, mut sb) = setup(2, 8);
            let links = link.repeat(MAX_CLUSTER_BYTES / link.len() + 3);
            put_str(&mut grid, &mut sb, &format!("{base}{links}"));
            let len = cluster_len(&grid);
            assert!(
                len <= MAX_CLUSTER_BYTES && len + link.len() > MAX_CLUSTER_BYTES,
                "{base:?}+{link:?}: {len} bytes"
            );
        }
        let (mut grid, mut sb) = setup(2, 8);
        put_str(
            &mut grid,
            &mut sb,
            &format!("e{}x", "\u{301}".repeat(10_000)),
        );
        assert_eq!(
            grid.row(0).expect("row").grapheme(1),
            Some(Grapheme::Char('x'))
        );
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

    fn texts(grid: &Grid) -> Vec<String> {
        grid.visible_rows().map(Row::text).collect()
    }

    fn numbered(rows: usize, cols: usize) -> (Grid, Scrollback) {
        let (mut grid, mut sb) = setup(rows, cols);
        for r in 0..rows {
            grid.set_cursor(r, 0);
            put_str(&mut grid, &mut sb, &r.to_string());
        }
        (grid, sb)
    }

    #[test]
    fn insert_and_delete_chars_shift_within_row() {
        let (mut grid, mut sb) = setup(2, 6);
        put_str(&mut grid, &mut sb, "abcdef");
        grid.set_cursor(0, 1);
        grid.insert_chars(2, AttrId::DEFAULT);
        assert_eq!(grid.row(0).expect("row").text(), "a  bcd");
        grid.delete_chars(3, AttrId::DEFAULT);
        assert_eq!(grid.row(0).expect("row").text(), "acd");
        grid.delete_chars(usize::MAX, AttrId::DEFAULT);
        grid.insert_chars(usize::MAX, AttrId::DEFAULT);
        assert_eq!(grid.row(0).expect("row").text(), "a");
    }

    #[test]
    fn insert_and_delete_chars_repair_wide_characters() {
        let (mut grid, mut sb) = setup(2, 6);
        put_str(&mut grid, &mut sb, "中文x");
        grid.set_cursor(0, 1);
        grid.insert_chars(1, AttrId::DEFAULT);
        let row = grid.row(0).expect("row");
        assert_eq!(row.text(), "   文x", "split wide char blanks both halves");
        assert!(row.cell(3).is_wide());
        grid.set_cursor(0, 4);
        grid.delete_chars(1, AttrId::DEFAULT);
        let row = grid.row(0).expect("row");
        assert_eq!(row.text(), "    x");
        assert!(row.cells().iter().all(|c| !c.is_wide() && !c.is_spacer()));
        grid.set_cursor(1, 0);
        put_str(&mut grid, &mut sb, "abcd中");
        grid.set_cursor(1, 0);
        grid.insert_chars(1, AttrId::DEFAULT);
        let row = grid.row(1).expect("row");
        assert_eq!(
            row.text(),
            " abcd",
            "wide char pushed half off the edge is dropped"
        );
        assert!(row.cells().iter().all(|c| !c.is_wide()));
    }

    #[test]
    fn region_scroll_keeps_rows_outside_and_skips_history() {
        let (mut grid, mut sb) = numbered(5, 4);
        assert!(grid.set_scroll_region(1, 3));
        grid.set_cursor(3, 0);
        grid.linefeed(&mut sb);
        assert_eq!(texts(&grid), ["0", "2", "3", "", "4"]);
        assert_eq!(sb.len(), 0, "partial region never feeds history");
        grid.set_cursor(1, 0);
        grid.reverse_index();
        assert_eq!(texts(&grid), ["0", "", "2", "3", "4"]);
        grid.scroll_region_up(&mut sb, 2, AttrId::DEFAULT);
        assert_eq!(texts(&grid), ["0", "3", "", "", "4"]);
        grid.set_cursor(4, 0);
        grid.linefeed(&mut sb);
        assert_eq!(grid.cursor().row, 4, "below the region the cursor stops");
        assert_eq!(texts(&grid), ["0", "3", "", "", "4"]);
    }

    #[test]
    fn invalid_scroll_regions_are_rejected() {
        let (mut grid, _sb) = setup(5, 4);
        assert!(!grid.set_scroll_region(3, 3));
        assert!(!grid.set_scroll_region(4, 1));
        assert!(!grid.set_scroll_region(0, 5));
        assert_eq!(grid.scroll_region(), (0, 4));
    }

    #[test]
    fn full_region_scroll_feeds_history() {
        let (mut grid, mut sb) = numbered(3, 4);
        grid.scroll_region_up(&mut sb, 2, AttrId::DEFAULT);
        assert_eq!(sb.len(), 2);
        assert_eq!(texts(&grid), ["2", "", ""]);
    }

    #[test]
    fn insert_and_delete_lines_stay_inside_region() {
        let (mut grid, _sb) = numbered(5, 4);
        grid.set_scroll_region(1, 3);
        grid.set_cursor(2, 2);
        grid.insert_lines(1, AttrId::DEFAULT);
        assert_eq!(texts(&grid), ["0", "1", "", "2", "4"]);
        assert_eq!(grid.cursor().col, 0);
        grid.delete_lines(usize::MAX, AttrId::DEFAULT);
        assert_eq!(texts(&grid), ["0", "1", "", "", "4"]);
        grid.set_cursor(4, 0);
        grid.insert_lines(1, AttrId::DEFAULT);
        assert_eq!(
            texts(&grid),
            ["0", "1", "", "", "4"],
            "outside region: no-op"
        );
    }

    #[test]
    fn scroll_fill_carries_background() {
        let (mut grid, mut sb) = numbered(3, 4);
        let fill = grid.intern_attrs(Attrs {
            bg: crate::cell::Color::Indexed(4),
            ..Attrs::default()
        });
        grid.scroll_region_up(&mut sb, 1, fill);
        let row = grid.row(2).expect("row");
        assert_eq!(row.len(), 4);
        assert!(row.cells().iter().all(|c| c.attr() == fill));
    }

    /// A row that scrolls or is inserted away comes back exactly as a new blank row
    /// would, whatever it held (wide characters, clusters, a wrap flag).
    #[test]
    fn rows_blanked_by_edits_equal_new_blank_rows() {
        let fill = AttrId::DEFAULT;
        let colored = {
            let mut grid = Grid::new(3, 12);
            grid.intern_attrs(Attrs {
                bg: crate::cell::Color::Indexed(4),
                ..Attrs::default()
            })
        };
        for fill in [fill, colored] {
            let mut expected = Row::new(12);
            if fill != AttrId::DEFAULT {
                expected.erase(0, 12, fill);
            }
            for edit in 0..4 {
                let (mut grid, mut sb) = setup(3, 12);
                put_str(&mut grid, &mut sb, "e\u{301}中x 中e\u{301}e\u{301} wrap me");
                grid.set_cursor(0, 0);
                match edit {
                    0 => grid.scroll_region_up(&mut sb, 9, fill),
                    1 => grid.scroll_region_down(9, fill),
                    2 => grid.insert_lines(9, fill),
                    _ => grid.delete_lines(9, fill),
                }
                for row in grid.visible_rows() {
                    assert_eq!(format!("{row:?}"), format!("{expected:?}"), "edit {edit}");
                }
            }
        }
    }

    /// Scrolls and line edits that blank whole rows reuse the rows' storage: tens of
    /// thousands of them per second would otherwise be an allocation each (7 times
    /// slower on a 4096 row window).
    #[test]
    fn blanking_rows_with_a_background_reuses_their_storage() {
        let (mut grid, mut sb) = setup(8, 40);
        grid.fill_screen('E');
        let fill = grid.intern_attrs(Attrs {
            bg: crate::cell::Color::Indexed(4),
            ..Attrs::default()
        });
        let storage = |grid: &Grid| {
            let mut ptrs: Vec<_> = grid.visible_rows().map(|r| r.cells().as_ptr()).collect();
            ptrs.sort();
            ptrs
        };
        let before = storage(&grid);
        grid.set_cursor(0, 0);
        grid.delete_lines(usize::MAX, fill);
        assert_eq!(storage(&grid), before, "delete lines");
        grid.insert_lines(usize::MAX, fill);
        assert_eq!(storage(&grid), before, "insert lines");
        grid.scroll_region_down(usize::MAX, fill);
        assert_eq!(storage(&grid), before, "scroll down");
        assert!(
            grid.row(7)
                .expect("row")
                .cells()
                .iter()
                .all(|c| c.attr() == fill)
        );
        let _ = &mut sb;
    }

    #[test]
    fn autowrap_off_overwrites_last_column() {
        let (mut grid, mut sb) = setup(2, 4);
        grid.set_autowrap(false);
        put_str(&mut grid, &mut sb, "abcdef中");
        assert_eq!(texts(&grid), ["ab中", ""]);
        assert!(!grid.cursor().pending_wrap);
        assert!(!grid.row(0).expect("row").is_wrapped());
    }

    #[test]
    fn save_and_restore_cursor_per_screen() {
        let (mut grid, mut sb) = setup(4, 8);
        let bold = Attrs {
            flags: crate::cell::AttrFlags::BOLD,
            ..Attrs::default()
        };
        grid.set_pen(bold);
        put_str(&mut grid, &mut sb, "abcdefgh");
        grid.save_cursor();
        grid.set_pen(Attrs::default());
        grid.set_cursor(2, 1);
        grid.swap_alt();
        grid.restore_cursor();
        assert_eq!(grid.cursor(), Cursor::default(), "alt has no saved cursor");
        grid.swap_alt();
        grid.restore_cursor();
        assert_eq!(
            grid.cursor(),
            Cursor {
                row: 0,
                col: 7,
                pending_wrap: true
            }
        );
        assert_eq!(grid.attrs().get(grid.pen()), bold);
        grid.resize(&mut sb, 2, 4);
        grid.restore_cursor();
        assert_eq!(grid.cursor().col, 3, "restored position is clamped");
        assert!(!grid.cursor().pending_wrap);
    }

    #[test]
    fn erase_in_line_and_display_modes() {
        let (mut grid, mut sb) = setup(3, 4);
        for r in 0..3 {
            grid.set_cursor(r, 0);
            put_str(&mut grid, &mut sb, "abcd");
        }
        grid.set_cursor(1, 1);
        grid.erase_in_line(EraseMode::ToEnd, AttrId::DEFAULT);
        assert_eq!(texts(&grid), ["abcd", "a", "abcd"]);
        grid.set_cursor(2, 2);
        grid.erase_in_line(EraseMode::ToStart, AttrId::DEFAULT);
        assert_eq!(texts(&grid), ["abcd", "a", "   d"]);
        grid.set_cursor(1, 0);
        grid.erase_in_display(EraseMode::ToEnd, AttrId::DEFAULT);
        assert_eq!(texts(&grid), ["abcd", "", ""]);
        put_str(&mut grid, &mut sb, "xy");
        grid.set_cursor(1, 0);
        grid.erase_in_display(EraseMode::ToStart, AttrId::DEFAULT);
        assert_eq!(texts(&grid), ["", " y", ""]);
        grid.erase_chars(usize::MAX, AttrId::DEFAULT);
        grid.erase_in_display(EraseMode::All, AttrId::DEFAULT);
        assert!(grid.visible_rows().all(Row::is_empty));
    }

    #[test]
    fn fill_screen_clears_wrap_padding_and_clusters() {
        let (mut grid, mut sb) = setup(2, 3);
        put_str(&mut grid, &mut sb, "ab\u{4e2d}e\u{301}");
        assert!(grid.row(0).expect("row").is_padded());
        grid.fill_screen('E');
        for r in 0..2 {
            let row = grid.row(r).expect("row");
            assert_eq!(row.text(), "EEE");
            assert!(!row.is_wrapped() && !row.is_padded());
            assert!((0..3).all(|c| row.grapheme(c) == Some(Grapheme::Char('E'))));
        }
    }

    #[test]
    fn fill_screen_writes_every_cell() {
        let (mut grid, mut sb) = setup(2, 3);
        put_str(&mut grid, &mut sb, "中");
        grid.fill_screen('E');
        assert_eq!(texts(&grid), ["EEE", "EEE"]);
    }

    #[test]
    fn resize_resets_scroll_region() {
        let (mut grid, mut sb) = setup(5, 4);
        grid.set_scroll_region(1, 2);
        grid.resize(&mut sb, 8, 4);
        assert_eq!(grid.scroll_region(), (0, 7));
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

    #[test]
    fn char_width_is_the_cluster_width_of_one_character() {
        let mut buf = [0; 4];
        for c in ('\0'..=char::MAX).filter(|c| !c.is_control()) {
            assert_eq!(
                char_width(c),
                cluster_width(c.encode_utf8(&mut buf)),
                "U+{:04X}",
                c as u32
            );
        }
    }

    /// Two `never_clusters` characters must never form one cluster. The break
    /// rules join a pair only when one side is Extend, ZWJ or SpacingMark, is
    /// Prepend, is Hangul jamo or a syllable, or both are regional indicators,
    /// so each character is checked against a sample of every such class on
    /// both sides (and against Extended_Pictographic, which the doc promises).
    #[test]
    fn never_clusters_characters_are_plain_other() {
        let single = |text: &str| is_single_grapheme(text);
        let base = 'a';
        let (jamo_l, jamo_v, jamo_t) = ('\u{1100}', '\u{1161}', '\u{11a8}');
        let indicator = '\u{1f1e6}';
        let mut checked = 0;
        for c in ('\0'..=char::MAX).filter(|&c| never_clusters(c)) {
            let after = |a: char| single(&format!("{a}{c}"));
            let before = |b: char| single(&format!("{c}{b}"));
            let class = format!("U+{:04X}", c as u32);
            assert!(
                !after(base),
                "{class} joins a base: Extend, ZWJ or SpacingMark"
            );
            assert!(!before(base), "{class} is Prepend");
            for jamo in [jamo_l, jamo_v, jamo_t] {
                assert!(!after(jamo) && !before(jamo), "{class} joins Hangul jamo");
            }
            assert!(!after(indicator), "{class} is a regional indicator");
            assert!(
                !single(&format!("{c}\u{200d}\u{1f600}")),
                "{class} is Extended_Pictographic"
            );
            checked += 1;
        }
        assert!(checked > 25_000, "{checked}");
    }

    /// Runs a deterministic operation stream, printing text through `print`.
    fn run_ops(
        seed: u64,
        (rows, cols): (usize, usize),
        print: fn(&mut Grid, &mut Scrollback, &str),
    ) -> (Grid, Scrollback) {
        let (mut grid, mut sb) = setup(rows, cols);
        let mut rng = test_rng::Rng::new(seed);
        let pens = [
            Attrs::default(),
            Attrs {
                flags: crate::cell::AttrFlags::BOLD,
                ..Attrs::default()
            },
            Attrs {
                bg: crate::cell::Color::Indexed(4),
                ..Attrs::default()
            },
        ];
        let texts = [
            "ab c",
            " ",
            "x",
            "中",
            "中文 日本語",
            "é",
            "e\u{301}",
            "\u{200d}",
            "\u{600}",
            "\u{1100}\u{1161}",
            "😀",
            "z",
        ];
        for _ in 0..400 {
            match rng.below(24) {
                0 => grid.carriage_return(),
                1 => grid.linefeed(&mut sb),
                2 => grid.set_cursor(rng.below(rows + 1), rng.below(cols + 1)),
                3 => grid.set_autowrap(rng.below(4) != 0),
                4 => grid.set_pen(pens[rng.below(pens.len())]),
                5 => grid.erase_in_line(
                    [EraseMode::ToEnd, EraseMode::ToStart, EraseMode::All][rng.below(3)],
                    AttrId::DEFAULT,
                ),
                6 => grid.insert_chars(1 + rng.below(3), AttrId::DEFAULT),
                7 => grid.delete_chars(1 + rng.below(3), AttrId::DEFAULT),
                8 => grid.erase_chars(1 + rng.below(3), AttrId::DEFAULT),
                9 => {
                    grid.swap_alt();
                }
                _ => {
                    let mut text = String::new();
                    for _ in 0..1 + rng.below(4) {
                        text.push_str(texts[rng.below(texts.len())]);
                    }
                    print(&mut grid, &mut sb, &text);
                }
            }
        }
        (grid, sb)
    }

    fn assert_same(a: &(Grid, Scrollback), b: &(Grid, Scrollback), what: &str) {
        let ((ga, sa), (gb, sb)) = (a, b);
        assert_eq!(ga.cursor(), gb.cursor(), "{what}: cursor");
        assert_eq!(ga.last_printed(), gb.last_printed(), "{what}: last printed");
        assert_eq!(ga.is_alt(), gb.is_alt(), "{what}: screen");
        for (i, (ra, rb)) in ga.visible_rows().zip(gb.visible_rows()).enumerate() {
            assert_eq!(ra.cells(), rb.cells(), "{what}: row {i} cells");
            assert_eq!(ra.text(), rb.text(), "{what}: row {i} text");
            assert_eq!(ra.is_wrapped(), rb.is_wrapped(), "{what}: row {i} wrap");
            assert_eq!(ra.is_padded(), rb.is_padded(), "{what}: row {i} pad");
        }
        assert_eq!(sa.len(), sb.len(), "{what}: history length");
        for i in 0..sa.len() {
            let (ra, rb) = (sa.get(i).expect("row"), sb.get(i).expect("row"));
            assert_eq!(ra.cells(), rb.cells(), "{what}: history {i} cells");
            assert_eq!(ra.is_wrapped(), rb.is_wrapped(), "{what}: history {i} wrap");
            assert_eq!(ra.is_padded(), rb.is_padded(), "{what}: history {i} pad");
        }
    }

    /// An [`AsciiRun`] must leave the grid exactly as printing each character with
    /// [`Grid::print`] would, whatever state the operation stream has reached.
    #[test]
    fn ascii_run_matches_printing_one_by_one() {
        fn one_by_one(grid: &mut Grid, sb: &mut Scrollback, text: &str) {
            for c in text.chars() {
                grid.print(sb, c);
            }
        }
        fn queued(grid: &mut Grid, sb: &mut Scrollback, text: &str) {
            let mut run = AsciiRun::default();
            for c in text.chars() {
                if !run.push(grid, c) {
                    run.flush(grid, sb);
                    grid.print(sb, c);
                }
            }
            run.flush(grid, sb);
        }
        for seed in 1..=60 {
            for dims in [(4, 6), (3, 2), (5, 17)] {
                let a = run_ops(seed, dims, one_by_one);
                let b = run_ops(seed, dims, queued);
                assert_same(&a, &b, &format!("seed {seed} {dims:?}"));
            }
        }
    }

    #[test]
    fn ascii_run_declines_what_it_cannot_match() {
        let (mut grid, mut sb) = setup(2, 4);
        let mut run = AsciiRun::default();
        put_str(&mut grid, &mut sb, "abcd");
        assert!(grid.cursor().pending_wrap);
        assert!(!run.push(&grid, 'x'), "pending wrap");
        grid.set_cursor(1, 0);
        put_str(&mut grid, &mut sb, "\u{600}");
        assert!(!run.push(&grid, 'x'), "a Prepend character joins ASCII");
        assert!(!run.push(&grid, '中'), "not ASCII");
        assert!(!run.push(&grid, '\u{7f}'), "control");
        assert!(run.is_empty());

        // A run stops at the end of the row.
        grid.set_cursor(0, 1);
        grid.print(&mut sb, 'a');
        assert!(run.push(&grid, 'b'));
        assert!(run.push(&grid, 'c'));
        assert!(!run.push(&grid, 'd'), "no room: column 4 does not exist");
        run.flush(&mut grid, &mut sb);
        assert!(run.is_empty());
        assert_eq!(grid.row(0).expect("row").text(), "aabc");
        assert!(grid.cursor().pending_wrap);

        // Half of a wide character takes the repair path, and still comes out right.
        let (mut grid, mut sb) = setup(1, 6);
        put_str(&mut grid, &mut sb, "中");
        grid.set_cursor(0, 1);
        assert!(run.push(&grid, 'x'));
        run.flush(&mut grid, &mut sb);
        assert_eq!(grid.row(0).expect("row").text(), " x");
    }

    #[test]
    fn ascii_run_follows_text_that_cannot_join_it() {
        let (mut grid, mut sb) = setup(2, 12);
        let mut run = AsciiRun::default();
        put_str(&mut grid, &mut sb, "中é");
        assert!(
            run.push(&grid, 'x'),
            "kanji and Latin letters never join ASCII"
        );
        run.flush(&mut grid, &mut sb);
        assert_eq!(grid.row(0).expect("row").text(), "中éx");
        put_str(&mut grid, &mut sb, "😀");
        assert!(!run.push(&grid, 'y'), "an emoji may start a longer cluster");
    }

    #[test]
    fn ascii_run_keeps_gaps_blank_and_trims_trailing_blanks() {
        let (mut grid, mut sb) = setup(1, 12);
        let mut run = AsciiRun::default();
        grid.set_cursor(0, 3);
        for c in "ab  ".chars() {
            assert!(run.push(&grid, c));
        }
        run.flush(&mut grid, &mut sb);
        let row = grid.row(0).expect("row");
        assert_eq!(row.len(), 5, "trailing blanks are not stored");
        assert_eq!(row.text(), "   ab");
        grid.set_cursor(0, 3);
        for c in "    ".chars() {
            assert!(run.push(&grid, c));
        }
        run.flush(&mut grid, &mut sb);
        assert!(
            grid.row(0).expect("row").is_empty(),
            "blanks overwrote the text"
        );
    }

    /// Scrolling reuses rows: history keeps the content, the screen gets a
    /// blank row, and nothing leaks between them.
    #[test]
    fn scrolled_rows_are_reused_blank() {
        let (mut grid, mut sb) = setup(3, 8);
        for i in 0..40 {
            put_str(&mut grid, &mut sb, &format!("line{i}"));
            grid.set_pen(Attrs {
                flags: crate::cell::AttrFlags::BOLD,
                ..Attrs::default()
            });
            put_str(&mut grid, &mut sb, "e\u{301}");
            grid.set_pen(Attrs::default());
            grid.carriage_return();
            grid.linefeed(&mut sb);
        }
        assert_eq!(grid.row(2).expect("row").text(), "");
        assert!(
            grid.visible_rows()
                .all(|r| !r.is_wrapped() && !r.is_padded())
        );
        let last = sb.get(sb.len() - 1).expect("row");
        assert_eq!(last.text(), "line37e\u{301}");
        assert_eq!(grid.row(0).expect("row").text(), "line38e\u{301}");
        assert_eq!(last.width(), 8);
        // Rows leave the grid compact, as `Row::compact` leaves them.
        for row in sb.iter() {
            assert_eq!(row.cells.capacity(), row.cells.len());
            assert_eq!(row.clusters.capacity(), row.clusters.len());
        }
    }

    /// `Scrollback::commit` (row reuse) must store exactly what `Scrollback::push`
    /// of the same row stores, evictions included, and leave the live row blank.
    #[test]
    fn commit_stores_what_push_stores() {
        let config = crate::scrollback::ScrollbackConfig {
            max_lines: 5,
            max_bytes: usize::MAX,
        };
        let (mut by_push, mut by_commit) = (Scrollback::new(config), Scrollback::new(config));
        let mut live = Row::new(10);
        let mut rng = test_rng::Rng::new(7);
        let mut table = AttrTable::new();
        let attrs = [
            AttrId::DEFAULT,
            table.intern(Attrs {
                bg: crate::cell::Color::Indexed(1),
                ..Attrs::default()
            }),
        ];
        // (text, wide)
        let pieces = [
            ("abc", false),
            (" ", false),
            ("中", true),
            ("e\u{301}", false),
            ("x", false),
            ("\u{1f469}\u{200d}\u{1f467}", true),
        ];
        for round in 0..200 {
            let mut row = Row::new(10);
            let mut col = 0;
            for _ in 0..rng.below(8) {
                let (text, wide) = pieces[rng.below(pieces.len())];
                row.put(col, text, attrs[rng.below(attrs.len())], wide);
                col += if wide { 2 } else { 1 };
                if col >= 10 {
                    break;
                }
            }
            row.set_wrapped(round % 7 == 0);
            live.clone_from(&row);
            by_push.push(row.clone());
            by_commit.commit(&mut live, 10);
            assert!(live.is_empty() && !live.is_wrapped() && !live.is_padded());
            assert_eq!(live.width(), 10);
            assert_eq!(by_push.len(), by_commit.len(), "round {round}");
            assert_eq!(by_push.byte_size(), by_commit.byte_size(), "round {round}");
            assert_eq!(
                by_push.line_count(),
                by_commit.line_count(),
                "round {round}"
            );
            assert_eq!(by_push.first_abs(), by_commit.first_abs(), "round {round}");
            for (a, b) in by_push.iter().zip(by_commit.iter()) {
                assert_eq!(a.cells(), b.cells(), "round {round}");
                assert_eq!(a.is_wrapped(), b.is_wrapped());
                assert_eq!(a.width(), b.width());
                assert_eq!(a.heap_bytes(), b.heap_bytes(), "round {round}");
            }
        }
    }
}

/// Deterministic pseudo-random numbers for the equivalence tests.
#[cfg(test)]
pub(crate) mod test_rng {
    pub(crate) struct Rng(u64);

    impl Rng {
        pub(crate) fn new(seed: u64) -> Self {
            Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
        }

        /// A value in `0..n`.
        pub(crate) fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 >> 33).unwrap_or(0) % n
        }
    }
}
