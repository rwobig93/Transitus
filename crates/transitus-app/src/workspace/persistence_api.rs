//! Loading, restoring and saving the layout.

use super::*;

impl Workspace {
    /// Starts saving the layout to `config_dir` and loads what an earlier run saved, offering
    /// to restore it. Never fails: see the module docs.
    pub fn load_persisted(&mut self, config_dir: &Path) {
        match WorkspaceStore::open(config_dir) {
            Ok(store) => {
                let outcome = store.load();
                self.persistence.notice = outcome.notice;
                if let Some(layout) = outcome.layout {
                    self.persistence.saved = Some(layout.clone());
                    if layout.is_worth_restoring() {
                        self.persistence.offer = Some(layout);
                    }
                }
                self.persistence.store = Some(store);
            }
            Err(err) => {
                tracing::warn!(error = %err, "workspace layout cannot be stored");
                self.persistence.notice =
                    Some(strings::workspace_layout_unavailable(&err.to_string()));
            }
        }
    }

    /// The layout as it would be saved now.
    pub fn snapshot(&self) -> SavedLayout {
        SavedLayout::capture(&self.tiling)
    }

    /// Offers `layout` for restore like a layout loaded from disk, without saving this
    /// workspace: the host keeps it with the other windows.
    pub fn offer_restore(&mut self, layout: SavedLayout) {
        self.persistence.offer = Some(layout);
    }

    /// Whether a restore offer is waiting for the user's answer.
    pub fn has_restore_offer(&self) -> bool {
        self.persistence.offer.is_some()
    }

    /// Replaces the open tabs with the offered saved layout.
    pub(super) fn restore(&mut self) {
        let Some(layout) = self.persistence.offer.take() else {
            return;
        };
        for tab in self.tiling.close_all() {
            self.retire(tab);
        }
        let (tracker, policy) = (self.tracker.clone(), self.escape_policy.clone());
        let mut opened = self.tabs_opened;
        self.tiling = layout.into_tiling(&mut |saved: &SavedTab| {
            opened += 1;
            restored_tab(&tracker, &policy, saved, opened)
        });
        self.tabs_opened = opened;
        self.drag = None;
        self.events.push(Event::LayoutRestored);
    }

    /// Writes the layout if it changed. Paused while a restore offer is open or a tab is being
    /// dragged. A failed save is reported and retried on the next change.
    pub(super) fn persist(&mut self) {
        self.persist_layout(false);
    }

    /// Writes the layout now even if it looks unchanged, for a close that cannot wait for the
    /// usual save. The pause of a restore offer or a drag still holds.
    pub fn persist_now(&mut self) {
        self.persist_layout(true);
    }

    pub(super) fn persist_layout(&mut self, force: bool) {
        if self.persistence.offer.is_some() || self.drag.as_ref().is_some_and(TabDrag::is_active) {
            return;
        }
        let Some(store) = &self.persistence.store else {
            return;
        };
        let snapshot = SavedLayout::capture(&self.tiling);
        if !force && self.persistence.saved.as_ref() == Some(&snapshot) {
            return;
        }
        match store.save(&snapshot) {
            Ok(()) => {
                self.persistence.saved = Some(snapshot);
                self.persistence.notice = None;
            }
            Err(err) => {
                tracing::error!(error = %err, "workspace layout could not be saved");
                self.persistence.notice =
                    Some(strings::workspace_layout_save_failed(&err.to_string()));
            }
        }
    }
}
