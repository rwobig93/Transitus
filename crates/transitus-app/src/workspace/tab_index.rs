//! The number that tells apart the tabs of one session ([`TabIndex`]).
//!
//! One index is shared by every window. A tab takes the lowest number not used by another tab of
//! its session when it is created and keeps it until it closes, so numbers never move while a
//! tab is open and a freed number is the next one handed out.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

/// The tabs that count each other: the tabs of one session key, with the file tabs of a session
/// apart from its other tabs.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Group {
    files: bool,
    session: String,
}

/// The numbers in use per group.
#[derive(Clone, Debug, Default)]
pub struct TabIndex(Arc<Mutex<HashMap<Group, BTreeSet<u32>>>>);

impl TabIndex {
    /// Takes the lowest free number of the group of `session` until the slot is dropped. A tab
    /// without a session is in no group and has no slot.
    pub fn claim(&self, session: Option<&str>, files: bool) -> Option<IndexSlot> {
        let group = Group {
            files,
            session: session?.to_owned(),
        };
        let mut groups = self.lock();
        let used = groups.entry(group.clone()).or_default();
        let number = (1..)
            .find(|candidate| !used.contains(candidate))
            .unwrap_or(u32::MAX);
        used.insert(number);
        Some(IndexSlot {
            index: self.clone(),
            group,
            number,
        })
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Group, BTreeSet<u32>>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// A tab's number in its group; the number is free again when the slot is dropped.
#[derive(Debug)]
pub struct IndexSlot {
    index: TabIndex,
    group: Group,
    number: u32,
}

impl IndexSlot {
    /// The number and the count of tabs in the group, when the group has more than one tab.
    pub fn badge(&self) -> Option<TabNumber> {
        let groups = self.index.lock();
        let of = groups.get(&self.group)?.len();
        (of > 1).then_some(TabNumber {
            number: self.number,
            of,
        })
    }
}

impl Drop for IndexSlot {
    fn drop(&mut self) {
        let mut groups = self.index.lock();
        if let Some(used) = groups.get_mut(&self.group) {
            used.remove(&self.number);
            if used.is_empty() {
                groups.remove(&self.group);
            }
        }
    }
}

/// "`number` of `of`": which of the tabs of a session a tab is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TabNumber {
    pub number: u32,
    pub of: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn badge(slot: &Option<IndexSlot>) -> Option<(u32, usize)> {
        slot.as_ref()?.badge().map(|b| (b.number, b.of))
    }

    #[test]
    fn a_lone_tab_has_no_badge_and_two_tabs_are_numbered_one_and_two() {
        let index = TabIndex::default();

        let first = index.claim(Some("a"), false);
        assert_eq!(badge(&first), None);
        let second = index.claim(Some("a"), false);

        assert_eq!(badge(&first), Some((1, 2)));
        assert_eq!(badge(&second), Some((2, 2)));
    }

    #[test]
    fn a_tab_without_a_session_has_no_slot() {
        assert!(TabIndex::default().claim(None, false).is_none());
    }

    #[test]
    fn numbers_stay_while_open_and_a_freed_number_is_handed_out_first() {
        let index = TabIndex::default();
        let first = index.claim(Some("a"), false);
        let second = index.claim(Some("a"), false);
        let third = index.claim(Some("a"), false);

        drop(first);
        assert_eq!(badge(&second), Some((2, 2)), "the second keeps its number");
        assert_eq!(badge(&third), Some((3, 2)));

        let reopened = index.claim(Some("a"), false);
        assert_eq!(badge(&reopened), Some((1, 3)));
    }

    #[test]
    fn closing_down_to_one_tab_hides_its_badge() {
        let index = TabIndex::default();
        let first = index.claim(Some("a"), false);
        let second = index.claim(Some("a"), false);

        drop(second);

        assert_eq!(badge(&first), None);
    }

    #[test]
    fn sessions_and_file_tabs_are_counted_apart() {
        let index = TabIndex::default();
        let terminal = index.claim(Some("saved"), false);
        let other = index.claim(Some("other"), false);
        let files = index.claim(Some("saved"), true);

        assert_eq!(badge(&terminal), None);
        assert_eq!(badge(&other), None);
        assert_eq!(badge(&files), None);

        let second_files = index.claim(Some("saved"), true);
        assert_eq!(badge(&files), Some((1, 2)));
        assert_eq!(badge(&second_files), Some((2, 2)));
        assert_eq!(badge(&terminal), None);
    }

    #[test]
    fn quick_connect_keys_are_numbered_like_saved_ones() {
        let index = TabIndex::default();
        let key = Some("quick:ssh:me@host:22");
        let first = index.claim(key, false);
        let second = index.claim(key, false);

        assert_eq!(badge(&first), Some((1, 2)));
        assert_eq!(badge(&second), Some((2, 2)));
    }
}
