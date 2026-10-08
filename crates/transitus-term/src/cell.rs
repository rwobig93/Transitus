//! Cells, interned attributes and grapheme-cluster width.
//!
//! A [`Cell`] is 8 bytes: the grapheme (an inline `char`, or an index into the
//! owning row's cluster table for multi-codepoint clusters), an [`AttrId`],
//! width flags and a link slot (an index into the row's OSC 8 link table).
//! Attribute sets are interned once in an [`AttrTable`] and cells only carry
//! the 16-bit id, so colored output does not grow per-cell storage.

use std::collections::HashMap;

use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

/// Unicode version of the width tables (`unicode-width`); the grapheme
/// segmentation tables (`unicode-segmentation`) must match it.
pub const UNICODE_VERSION: (u8, u8, u8) = unicode_width::UNICODE_VERSION;

/// Terminal cell width of one grapheme cluster.
///
/// Rule: the `unicode-width` string width of the whole cluster (which already
/// treats emoji ZWJ, modifier, presentation and flag sequences as 2), clamped
/// to at most 2. A result of 0 means the cluster occupies no cell of its own
/// and is attached to the preceding cell by the grid.
pub fn cluster_width(cluster: &str) -> usize {
    if cluster.len() == 1 {
        return usize::from(!cluster.as_bytes()[0].is_ascii_control());
    }
    cluster.width().min(2)
}

/// True when `text` is exactly one extended grapheme cluster.
pub fn is_single_grapheme(text: &str) -> bool {
    let mut clusters = text.graphemes(true);
    clusters.next().is_some() && clusters.next().is_none()
}

/// A color as set by SGR.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Color {
    /// Terminal default foreground/background.
    #[default]
    Default,
    /// 256-color palette index (0-15 are the ANSI colors).
    Indexed(u8),
    /// 24-bit true color.
    Rgb(u8, u8, u8),
}

/// SGR rendition flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AttrFlags(u8);

impl AttrFlags {
    pub const BOLD: Self = Self(1);
    pub const DIM: Self = Self(1 << 1);
    pub const ITALIC: Self = Self(1 << 2);
    pub const UNDERLINE: Self = Self(1 << 3);
    pub const BLINK: Self = Self(1 << 4);
    pub const INVERSE: Self = Self(1 << 5);
    pub const HIDDEN: Self = Self(1 << 6);
    pub const STRIKETHROUGH: Self = Self(1 << 7);

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

/// A full attribute set (colors plus rendition flags).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Attrs {
    pub fg: Color,
    pub bg: Color,
    pub flags: AttrFlags,
}

/// Interned handle to an [`Attrs`] value in an [`AttrTable`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AttrId(u16);

impl AttrId {
    /// The default attribute set; always id 0.
    pub const DEFAULT: Self = Self(0);

    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Interning table keyed by attribute value.
///
/// Bounded at [`AttrTable::CAPACITY`] entries: once full, new distinct values
/// intern to [`AttrId::DEFAULT`] (lossy, but a hostile stream of unique
/// true-color pairs cannot grow memory without bound).
#[derive(Clone, Debug)]
pub struct AttrTable {
    entries: Vec<Attrs>,
    lookup: HashMap<Attrs, AttrId>,
    /// The latest few interned values, checked before hashing: colored output
    /// switches between a handful of attribute sets, and hashing one costs
    /// more than comparing four.
    recent: [(Attrs, AttrId); Self::RECENT],
    /// Slot of `recent` the next new value replaces.
    next_recent: usize,
}

impl AttrTable {
    pub const CAPACITY: usize = u16::MAX as usize + 1;
    const RECENT: usize = 4;

    pub fn new() -> Self {
        let mut lookup = HashMap::new();
        lookup.insert(Attrs::default(), AttrId::DEFAULT);
        Self {
            entries: vec![Attrs::default()],
            lookup,
            recent: [(Attrs::default(), AttrId::DEFAULT); Self::RECENT],
            next_recent: 0,
        }
    }

    /// Returns the id for `attrs`, inserting it if unseen.
    pub fn intern(&mut self, attrs: Attrs) -> AttrId {
        if let Some(&(_, id)) = self.recent.iter().find(|(seen, _)| *seen == attrs) {
            return id;
        }
        let id = self.intern_hashed(attrs);
        if id != AttrId::DEFAULT || attrs == Attrs::default() {
            // A full table maps unknown values to the default, which is not
            // their id: only real entries are remembered.
            self.recent[self.next_recent] = (attrs, id);
            self.next_recent = (self.next_recent + 1) % Self::RECENT;
        }
        id
    }

    fn intern_hashed(&mut self, attrs: Attrs) -> AttrId {
        if let Some(&id) = self.lookup.get(&attrs) {
            return id;
        }
        let Ok(raw) = u16::try_from(self.entries.len()) else {
            return AttrId::DEFAULT;
        };
        let id = AttrId(raw);
        self.entries.push(attrs);
        self.lookup.insert(attrs, id);
        id
    }

    /// Resolves an id; unknown ids resolve to the default set.
    pub fn get(&self, id: AttrId) -> Attrs {
        self.entries.get(id.index()).copied().unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Default for AttrTable {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct CellFlags(u8);

impl CellFlags {
    const WIDE: u8 = 1;
    const SPACER: u8 = 1 << 1;
    const CLUSTER: u8 = 1 << 2;
}

/// One terminal cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    content: u32,
    attr: AttrId,
    flags: CellFlags,
    /// 1-based slot in the owning row's link table (0 = no link).
    link: u8,
}

impl Cell {
    /// A space with default attributes; trailing runs of these are not stored.
    pub const BLANK: Cell = Cell::blank(AttrId::DEFAULT);

    /// A space carrying `attr` (for example an erase with a background color).
    pub const fn blank(attr: AttrId) -> Self {
        Self {
            content: ' ' as u32,
            attr,
            flags: CellFlags(0),
            link: 0,
        }
    }

    pub(crate) fn from_char(c: char, attr: AttrId, wide: bool) -> Self {
        Self {
            content: c as u32,
            attr,
            flags: CellFlags(if wide { CellFlags::WIDE } else { 0 }),
            link: 0,
        }
    }

    pub(crate) fn from_cluster(index: u32, attr: AttrId, wide: bool) -> Self {
        let wide = if wide { CellFlags::WIDE } else { 0 };
        Self {
            content: index,
            attr,
            flags: CellFlags(CellFlags::CLUSTER | wide),
            link: 0,
        }
    }

    pub(crate) fn spacer(attr: AttrId) -> Self {
        Self {
            content: ' ' as u32,
            attr,
            flags: CellFlags(CellFlags::SPACER),
            link: 0,
        }
    }

    pub const fn attr(self) -> AttrId {
        self.attr
    }

    /// 2 for a wide cell, 0 for the spacer right of a wide cell, else 1.
    pub const fn width(self) -> usize {
        if self.flags.0 & CellFlags::WIDE != 0 {
            2
        } else if self.flags.0 & CellFlags::SPACER != 0 {
            0
        } else {
            1
        }
    }

    pub const fn is_wide(self) -> bool {
        self.flags.0 & CellFlags::WIDE != 0
    }

    pub const fn is_spacer(self) -> bool {
        self.flags.0 & CellFlags::SPACER != 0
    }

    /// True for a default-attribute space (the trimmed, unstored state).
    pub fn is_blank(self) -> bool {
        self == Self::BLANK
    }

    /// The inline character, or `None` for spacers and multi-codepoint clusters.
    pub fn char(self) -> Option<char> {
        if self.flags.0 & (CellFlags::CLUSTER | CellFlags::SPACER) != 0 {
            None
        } else {
            char::from_u32(self.content)
        }
    }

    /// Branch-free probe for scanning plain text: the code point of a narrow,
    /// inline cell, and a value above `0x7f` for every cell that is wide, a
    /// spacer, a cluster or a non-ASCII character. A run of cells is plain
    /// ASCII when the OR of its probes is at most `0x7f`.
    pub(crate) fn ascii_probe(self) -> u32 {
        self.content | (u32::from(self.flags.0 != 0) << 8)
    }

    pub(crate) fn cluster_index(self) -> Option<usize> {
        (self.flags.0 & CellFlags::CLUSTER != 0).then_some(self.content as usize)
    }

    pub(crate) fn with_cluster_index(self, index: u32) -> Self {
        Self {
            content: index,
            ..self
        }
    }

    /// Slot of this cell's link in its row's link table; 0 for none.
    pub(crate) const fn link_slot(self) -> u8 {
        self.link
    }

    pub(crate) fn with_link(self, slot: u8) -> Self {
        Self { link: slot, ..self }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cell_is_eight_bytes() {
        assert_eq!(std::mem::size_of::<Cell>(), 8);
    }

    #[test]
    fn intern_dedupes_by_value() {
        let mut table = AttrTable::new();
        let bold = Attrs {
            flags: AttrFlags::BOLD,
            ..Attrs::default()
        };
        let a = table.intern(bold);
        let b = table.intern(bold);
        assert_eq!(a, b);
        assert_ne!(a, AttrId::DEFAULT);
        assert_eq!(table.intern(Attrs::default()), AttrId::DEFAULT);
        assert_eq!(table.get(a), bold);
        assert_eq!(table.len(), 2);
    }

    /// The recent-value shortcut must not change which id a value gets: ids are
    /// handed out in order of first sight, and a repeat gets its first id.
    #[test]
    fn intern_ids_follow_first_sight_whatever_the_access_pattern() {
        let value = |n: u8| Attrs {
            fg: Color::Indexed(n),
            bg: if n.is_multiple_of(3) {
                Color::Rgb(n, 1, 2)
            } else {
                Color::Default
            },
            flags: AttrFlags::empty(),
        };
        let mut table = AttrTable::new();
        let mut first_seen: Vec<u8> = Vec::new();
        let mut state = 12345u32;
        for step in 0..5000 {
            // A few hot values with occasional new or old ones in between.
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let n = match (state >> 24) % 4 {
                0 => ((state >> 8) % 40) as u8,
                _ => ((state >> 8) % 6) as u8,
            };
            let expected = match first_seen.iter().position(|&seen| seen == n) {
                Some(i) => i + 1,
                None => {
                    first_seen.push(n);
                    first_seen.len()
                }
            };
            let id = table.intern(value(n));
            assert_eq!(id.index(), expected, "step {step}, value {n}");
            assert_eq!(table.get(id), value(n));
        }
        assert_eq!(table.intern(Attrs::default()), AttrId::DEFAULT);
    }

    #[test]
    fn full_table_falls_back_to_default_without_growing() {
        let mut table = AttrTable::new();
        for i in 0..AttrTable::CAPACITY as u32 + 10 {
            let [_, r, g, b] = i.to_be_bytes();
            let fg = Color::Rgb(r, g, b);
            table.intern(Attrs {
                fg,
                bg: Color::Indexed(1),
                ..Attrs::default()
            });
        }
        assert_eq!(table.len(), AttrTable::CAPACITY);
        let overflow = table.intern(Attrs {
            fg: Color::Rgb(9, 9, 9),
            bg: Color::Indexed(2),
            ..Attrs::default()
        });
        assert_eq!(overflow, AttrId::DEFAULT);
    }

    #[test]
    fn unknown_id_resolves_to_default() {
        let table = AttrTable::new();
        assert_eq!(table.get(AttrId(500)), Attrs::default());
    }

    #[test]
    fn segmentation_and_width_tables_share_ucd_version() {
        let (a, b, c) = unicode_segmentation::UNICODE_VERSION;
        let seg = (a as u8, b as u8, c as u8);
        assert_eq!(
            seg, UNICODE_VERSION,
            "bump unicode-width and unicode-segmentation together"
        );
    }

    #[test]
    fn ucd_version_is_at_least_18() {
        assert!(
            UNICODE_VERSION >= (18, 0, 0),
            "expected UCD 18.0.0 or later, got {UNICODE_VERSION:?}"
        );
    }

    #[test]
    fn flags_ops() {
        let mut f = AttrFlags::empty();
        f.insert(AttrFlags::BOLD.union(AttrFlags::ITALIC));
        assert!(f.contains(AttrFlags::BOLD));
        f.remove(AttrFlags::BOLD);
        assert!(!f.contains(AttrFlags::BOLD));
        assert!(f.contains(AttrFlags::ITALIC));
    }
}
