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

mod edit;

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
/// took 14 s). 64 bytes holds the longest RGI emoji ZWJ sequences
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

    /// Fills every cell of the active screen with `c` (DECALN).
    pub fn fill_screen(&mut self, c: char) {
        let cols = self.cols;
        let mut buf = [0; 4];
        let text: &str = c.encode_utf8(&mut buf);
        // One row is built and copied into every row: DECALN is three host bytes, so
        // filling cell by cell made it a cheap way to keep the parser busy.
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
mod tests;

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
