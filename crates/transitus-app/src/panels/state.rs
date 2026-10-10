//! The persisted panel layout: which panels are pinned or collapsed and how big each slot is.
//!
//! [`PanelLayout`] is plain data with no iced types, so [`super::dock::Dock`] can own and test
//! the behaviour around it. [`LayoutStore`] saves it through 2-2's [`SingletonStore`] (atomic
//! write, rotating backups, cross-process lock) and never fails startup: a missing, corrupt or
//! unreadable file yields the defaults plus a notice for the caller to report.
//!
//! The file holds no secrets. Preferences are keyed by panel id and kept for panels that are
//! not registered in the current run, so a panel that is absent for one session keeps its
//! state. [`PanelLayout::prune_unregistered`] bounds that at load, and a per-session panel's
//! entry is dropped when the panel closes ([`PanelLayout::forget`]).

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use transitus_core::storage::{LoadError, SingletonStore, StoreError, Versioned};

use super::{PanelId, Slot};
use crate::strings;

/// File name inside the config directory.
const LAYOUT_FILE_NAME: &str = "panel-layout.toml";
/// Rotating backups kept for the layout file; the data is cheap to recreate.
const MAX_LAYOUT_BACKUPS: usize = 3;
/// Customised preferences kept for panels that are not registered at load.
const MAX_UNREGISTERED_PREFS: usize = 64;

/// The persisted preferences of one slot.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SlotPref {
    /// Whether the slot's docked area is shown; the edge strip stays either way.
    pub visible: bool,
    /// Width (left, right) or height (bottom) of the docked area in logical pixels. A value
    /// that is not a positive finite number means "unset" and becomes the slot's default in
    /// [`PanelLayout::sanitized`].
    pub size: f32,
}

impl Default for SlotPref {
    fn default() -> Self {
        Self {
            visible: true,
            size: 0.0,
        }
    }
}

/// The persisted preferences of one panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PanelPref {
    /// Pinned panels occupy layout space; unpinned ones auto-hide to an edge tab.
    pub pinned: bool,
    /// A collapsed pinned panel is reduced to an edge tab until expanded.
    pub collapsed: bool,
}

impl Default for PanelPref {
    fn default() -> Self {
        Self {
            pinned: true,
            collapsed: false,
        }
    }
}

/// Everything the panel framework persists.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PanelLayout {
    pub schema_version: u32,
    /// Draw each panel's title beside its icon on the left edge strip (12-56). Off by default:
    /// that strip then shows the icon alone, named by a tooltip and by a tip while the tab has
    /// keyboard focus. The bottom strip always shows both. Declared before the tables because
    /// TOML wants plain values first.
    pub edge_labels: bool,
    pub left: SlotPref,
    pub bottom: SlotPref,
    /// Preferences by panel id.
    pub panels: BTreeMap<String, PanelPref>,
}

impl PanelLayout {
    /// The current schema version of the file.
    pub const LAYOUT_SCHEMA_VERSION: u32 = 1;

    pub fn slot(&self, slot: Slot) -> &SlotPref {
        match slot {
            Slot::Left => &self.left,
            Slot::Bottom => &self.bottom,
        }
    }

    pub fn slot_mut(&mut self, slot: Slot) -> &mut SlotPref {
        match slot {
            Slot::Left => &mut self.left,
            Slot::Bottom => &mut self.bottom,
        }
    }

    /// The preferences of `id`, or the defaults for a panel never seen before.
    pub fn panel(&self, id: &PanelId) -> PanelPref {
        self.panels.get(id.as_str()).copied().unwrap_or_default()
    }

    /// Edits the preferences of `id`, creating them from the defaults if needed.
    pub fn panel_mut(&mut self, id: &PanelId) -> &mut PanelPref {
        self.panels.entry(id.as_str().to_owned()).or_default()
    }

    /// Drops the preferences of `id`, for a panel that is gone for good (a closed per-session
    /// panel), so the file does not grow with every session.
    pub fn forget(&mut self, id: &PanelId) {
        self.panels.remove(id.as_str());
    }

    /// Drops what the file keeps for panels that are not registered: entries equal to the
    /// defaults say nothing, and at most [`MAX_UNREGISTERED_PREFS`] customised ones stay, the
    /// first in id order. Entries of registered panels are never touched.
    pub fn prune_unregistered(&mut self, registered: &BTreeSet<PanelId>) {
        let mut kept = 0;
        self.panels.retain(|id, pref| {
            if registered.contains(&PanelId::new(id.as_str())) {
                return true;
            }
            let keep = *pref != PanelPref::default() && kept < MAX_UNREGISTERED_PREFS;
            kept += usize::from(keep);
            keep
        });
    }

    /// Puts every size into its slot's bounds so a hand-edited or corrupt value cannot make a
    /// panel invisible or larger than any window.
    #[must_use]
    pub fn sanitized(mut self) -> Self {
        for slot in Slot::ALL {
            let pref = self.slot_mut(slot);
            pref.size = slot.clamp_size(pref.size);
        }
        self
    }
}

impl Default for PanelLayout {
    fn default() -> Self {
        Self {
            schema_version: Self::LAYOUT_SCHEMA_VERSION,
            left: SlotPref {
                visible: true,
                size: Slot::Left.default_size(),
            },
            bottom: SlotPref {
                visible: true,
                size: Slot::Bottom.default_size(),
            },
            edge_labels: false,
            panels: BTreeMap::new(),
        }
    }
}

impl Versioned for PanelLayout {
    const SCHEMA_VERSION: u32 = PanelLayout::LAYOUT_SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// The result of reading the layout at startup.
#[derive(Debug)]
pub struct LoadOutcome {
    pub layout: PanelLayout,
    /// Set when the saved layout could not be used as it was; shown to the user and logged.
    pub notice: Option<String>,
}

/// The saved layout file in the config directory.
pub struct LayoutStore {
    store: SingletonStore<PanelLayout>,
}

impl LayoutStore {
    pub fn open(config_dir: &Path) -> io::Result<Self> {
        Ok(Self {
            store: SingletonStore::open(config_dir, LAYOUT_FILE_NAME, MAX_LAYOUT_BACKUPS)?,
        })
    }

    /// Loads the saved layout. A missing file is normal (first run) and gives the defaults with
    /// no notice; a corrupt file with no usable backup gives the defaults and a notice.
    pub fn load(&self) -> LoadOutcome {
        match self.store.load() {
            Ok(loaded) => {
                let notice = loaded.used_backup().then(|| {
                    tracing::warn!("panel layout restored from a backup");
                    strings::PANEL_LAYOUT_FROM_BACKUP.to_owned()
                });
                LoadOutcome {
                    layout: loaded.into_value().sanitized(),
                    notice,
                }
            }
            Err(LoadError::NotFound(_)) => LoadOutcome {
                layout: PanelLayout::default(),
                notice: None,
            },
            Err(err) => {
                tracing::warn!(error = %err, "panel layout could not be loaded, using defaults");
                LoadOutcome {
                    layout: PanelLayout::default(),
                    notice: Some(strings::panel_layout_unreadable(&err.to_string())),
                }
            }
        }
    }

    pub fn save(&self, layout: &PanelLayout) -> Result<(), StoreError> {
        self.store.save(layout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(dir: &tempfile::TempDir) -> LayoutStore {
        LayoutStore::open(dir.path()).expect("open store")
    }

    fn sample() -> PanelLayout {
        let mut layout = PanelLayout::default();
        layout.left.size = 300.0;
        layout.bottom.visible = false;
        layout.edge_labels = true;
        *layout.panel_mut(&PanelId::new("tree")) = PanelPref {
            pinned: false,
            collapsed: true,
        };
        layout
    }

    #[test]
    fn a_saved_layout_round_trips_through_the_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let layout = sample();

        store(&dir).save(&layout).expect("save");
        let outcome = store(&dir).load();

        assert_eq!(outcome.layout, layout);
        assert!(outcome.notice.is_none());
    }

    fn customised() -> PanelPref {
        PanelPref {
            pinned: false,
            collapsed: false,
        }
    }

    fn ids(names: &[&str]) -> BTreeSet<PanelId> {
        names.iter().map(|name| PanelId::new(*name)).collect()
    }

    #[test]
    fn forgetting_a_panel_removes_only_its_preferences() {
        let mut layout = sample();
        *layout.panel_mut(&PanelId::new("sftp-1")) = customised();

        layout.forget(&PanelId::new("sftp-1"));

        assert!(!layout.panels.contains_key("sftp-1"));
        assert!(layout.panels.contains_key("tree"));
        layout.forget(&PanelId::new("sftp-1"));
    }

    #[test]
    fn pruning_keeps_registered_and_customised_entries_and_drops_defaults() {
        let mut layout = PanelLayout::default();
        *layout.panel_mut(&PanelId::new("tree")) = PanelPref::default();
        *layout.panel_mut(&PanelId::new("kept")) = customised();
        *layout.panel_mut(&PanelId::new("gone")) = PanelPref::default();

        layout.prune_unregistered(&ids(&["tree"]));

        let left: Vec<_> = layout.panels.keys().map(String::as_str).collect();
        assert_eq!(left, ["kept", "tree"]);
    }

    #[test]
    fn pruning_caps_the_customised_unregistered_entries() {
        let mut layout = PanelLayout::default();
        for n in 0..MAX_UNREGISTERED_PREFS + 10 {
            *layout.panel_mut(&PanelId::new(format!("sftp-{n:03}"))) = customised();
        }
        *layout.panel_mut(&PanelId::new("zz-registered")) = customised();

        layout.prune_unregistered(&ids(&["zz-registered"]));

        assert_eq!(layout.panels.len(), MAX_UNREGISTERED_PREFS + 1);
        assert!(
            layout.panels.contains_key("sftp-000"),
            "the first in id order stay"
        );
        assert!(!layout.panels.contains_key("sftp-073"));
        assert!(layout.panels.contains_key("zz-registered"));
    }

    #[test]
    fn a_missing_file_gives_the_defaults_without_a_notice() {
        let dir = tempfile::tempdir().expect("tempdir");

        let outcome = store(&dir).load();

        assert_eq!(outcome.layout, PanelLayout::default());
        assert!(outcome.notice.is_none());
    }

    #[test]
    fn a_corrupt_file_gives_the_defaults_and_a_notice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        std::fs::write(dir.path().join(LAYOUT_FILE_NAME), "not [ toml").expect("write");

        let outcome = store.load();

        assert_eq!(outcome.layout, PanelLayout::default());
        assert!(outcome.notice.is_some());
    }

    #[test]
    fn a_corrupt_file_falls_back_to_the_newest_backup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        let layout = sample();
        store.save(&layout).expect("first save");
        // The second save backs up the first, valid, file.
        store.save(&layout).expect("second save");
        std::fs::write(dir.path().join(LAYOUT_FILE_NAME), "\0\0 garbage").expect("corrupt");

        let outcome = store.load();

        assert_eq!(outcome.layout, layout);
        assert!(outcome.notice.is_some(), "restoring a backup is reported");
    }

    #[test]
    fn out_of_range_and_non_finite_sizes_are_clamped_on_load() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        let mut layout = PanelLayout::default();
        layout.left.size = 5.0;
        layout.bottom.size = 1.0e9;
        store.save(&layout).expect("save");

        let loaded = store.load().layout;

        assert_eq!(loaded.left.size, Slot::Left.min_size());
        assert_eq!(loaded.bottom.size, Slot::Bottom.max_size());

        layout.bottom.size = f32::NAN;
        store.save(&layout).expect("save");

        assert_eq!(store.load().layout.bottom.size, Slot::Bottom.default_size());
    }

    #[test]
    fn a_file_with_the_removed_right_table_loads_without_a_notice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        std::fs::write(
            dir.path().join(LAYOUT_FILE_NAME),
            "schema_version = 1\n\n[left]\nvisible = false\nsize = 300.0\n\n\
             [right]\nvisible = false\nsize = 300.0\n\n[bottom]\nvisible = false\nsize = 200.0\n",
        )
        .expect("write");

        let outcome = store.load();

        assert!(outcome.notice.is_none(), "{:?}", outcome.notice);
        assert!(!outcome.layout.left.visible);
        assert_eq!(outcome.layout.left.size, 300.0);
        assert!(!outcome.layout.bottom.visible);
        assert_eq!(outcome.layout.bottom.size, 200.0);

        store.save(&outcome.layout).expect("save");
        let rewritten = std::fs::read_to_string(dir.path().join(LAYOUT_FILE_NAME)).expect("read");
        assert!(!rewritten.contains("[right]"), "{rewritten}");
    }

    #[test]
    fn a_partial_file_keeps_the_defaults_for_missing_fields() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        std::fs::write(
            dir.path().join(LAYOUT_FILE_NAME),
            "schema_version = 1\n\n[panels.tree]\npinned = false\n\n[bottom]\nvisible = false\n",
        )
        .expect("write");

        let layout = store.load().layout;

        let tree = layout.panel(&PanelId::new("tree"));
        assert!(!tree.pinned);
        assert!(!tree.collapsed);
        assert_eq!(layout.left, PanelLayout::default().left);
        assert!(!layout.bottom.visible);
        assert_eq!(layout.bottom.size, Slot::Bottom.default_size());
        assert!(
            !layout.edge_labels,
            "a file from before the option keeps the icon-only strips"
        );
    }
}
