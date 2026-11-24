//! What the tab status marks are derived from, read before any of it is changed.

use std::collections::HashSet;

use crate::workspace::TabId;

/// The tabs a question waits on and whether a vault dialog is open.
#[derive(Debug, Default)]
pub struct TabStatusSnapshot {
    /// Tabs with a session or RDP question.
    asking: HashSet<TabId>,
    /// Files tabs connecting through a session that waits on a question.
    files_waiting: Vec<TabId>,
    vault_dialog: bool,
}

impl TabStatusSnapshot {
    pub fn new(asking: HashSet<TabId>, vault_dialog: bool) -> Self {
        Self {
            asking,
            files_waiting: Vec::new(),
            vault_dialog,
        }
    }

    #[must_use]
    pub fn with_files_waiting(mut self, tabs: impl IntoIterator<Item = TabId>) -> Self {
        self.files_waiting.extend(tabs);
        self
    }

    /// Whether the connect clock of `tab` stands still: a question for the tab, or a vault
    /// dialog any connect may wait on.
    pub fn clock_paused(&self, tab: TabId) -> bool {
        self.vault_dialog || self.asking.contains(&tab)
    }

    /// Whether a question waits on `tab`, for its status mark.
    pub fn prompting(&self, tab: TabId) -> bool {
        self.asking.contains(&tab) || self.files_waiting.contains(&tab)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_pauses_its_tab_and_a_vault_dialog_pauses_every_tab() {
        let (asked, other) = (TabId::test(1), TabId::test(2));
        let snapshot = TabStatusSnapshot::new(HashSet::from([asked]), false);
        assert!(snapshot.clock_paused(asked));
        assert!(!snapshot.clock_paused(other));

        let snapshot = TabStatusSnapshot::new(HashSet::new(), true);
        assert!(snapshot.clock_paused(other));
    }

    #[test]
    fn a_files_tab_waiting_on_a_session_shows_a_prompt_but_keeps_its_clock_running() {
        let (asked, files) = (TabId::test(1), TabId::test(2));
        let snapshot =
            TabStatusSnapshot::new(HashSet::from([asked]), false).with_files_waiting([files]);
        assert!(snapshot.prompting(asked) && snapshot.prompting(files));
        assert!(!snapshot.clock_paused(files));
        assert!(!snapshot.prompting(TabId::test(3)));
    }
}
