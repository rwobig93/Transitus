//! The OSC 8 links one row refers to, indexed by [`Cell::link_slot`].
//!
//! A cell stores a 1-based slot into its own row's table, so a link moves with
//! its text whenever a whole row moves, and cells copied between rows are
//! re-pointed at the destination's table (see `Row::push_from`). A row holds
//! at most [`MAX_ROW_LINKS`] distinct links: slots are one byte, which keeps
//! [`Cell`] at 8 bytes, and the bound keeps a hostile stream from growing a
//! row without limit. A link that does not fit is not stored. Links are compared by pointer:
//! the parser shares one allocation between equal links. While the table holds 255 links
//! that cells still use, each further distinct link re-compacts the table (O(columns)) and is
//! still not stored; the work is bounded by the escape sequences sent.

use std::sync::Arc;

use crate::cell::Cell;
use crate::osc::Hyperlink;

/// Distinct links one row can refer to.
pub(crate) const MAX_ROW_LINKS: usize = 255;

#[derive(Clone, Debug)]
struct Entries {
    links: Vec<Arc<Hyperlink>>,
}

/// Link table of one row; empty (and unallocated) for rows without links.
#[derive(Clone, Debug, Default)]
pub(crate) struct RowLinks(Option<Box<Entries>>);

impl RowLinks {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    /// The link a cell's `slot` refers to; `None` for slot 0 or an unknown slot.
    pub(crate) fn get(&self, slot: u8) -> Option<&Arc<Hyperlink>> {
        let index = usize::from(slot.checked_sub(1)?);
        self.0.as_ref()?.links.get(index)
    }

    /// The slot of `link`, adding it if it is new. `None` when the table is full.
    pub(crate) fn slot_of(&mut self, link: &Arc<Hyperlink>) -> Option<u8> {
        let entries = self
            .0
            .get_or_insert_with(|| Box::new(Entries { links: Vec::new() }));
        let found = entries
            .links
            .iter()
            .rposition(|known| Arc::ptr_eq(known, link));
        let index = match found {
            Some(index) => index,
            None if entries.links.len() < MAX_ROW_LINKS => {
                entries.links.push(Arc::clone(link));
                entries.links.len() - 1
            }
            None => return None,
        };
        u8::try_from(index + 1).ok()
    }

    pub(crate) fn clear(&mut self) {
        self.0 = None;
    }

    /// Drops the links no cell of `cells` refers to and renumbers the rest
    /// (in order of first use), releasing spare capacity.
    pub(crate) fn retain_used(&mut self, cells: &mut [Cell]) {
        let Some(mut entries) = self.0.take() else {
            return;
        };
        let mut remap = [0u8; MAX_ROW_LINKS + 1];
        let mut kept: Vec<Arc<Hyperlink>> = Vec::new();
        for cell in cells {
            let old = cell.link_slot();
            if old == 0 {
                continue;
            }
            let slot = &mut remap[usize::from(old)];
            if *slot == 0
                && let Some(link) = entries.links.get(usize::from(old) - 1)
            {
                kept.push(Arc::clone(link));
                *slot = u8::try_from(kept.len()).unwrap_or(0);
            }
            *cell = cell.with_link(*slot);
        }
        if !kept.is_empty() {
            kept.shrink_to_fit();
            entries.links = kept;
            self.0 = Some(entries);
        }
    }

    /// Bytes attributed to the table. Links are shared between rows, but each
    /// row is charged for the targets it refers to so that retained history
    /// cannot hold more link text than the scrollback budget allows.
    pub(crate) fn heap_bytes(&self) -> usize {
        self.0.as_ref().map_or(0, |entries| {
            let targets: usize = entries
                .links
                .iter()
                .map(|link| {
                    size_of::<Hyperlink>()
                        + link.uri.len()
                        + link.id.as_ref().map_or(0, String::len)
                })
                .sum();
            size_of::<Entries>() + entries.links.capacity() * size_of::<Arc<Hyperlink>>() + targets
        })
    }
}
