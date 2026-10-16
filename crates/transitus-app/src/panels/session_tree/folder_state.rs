//! Which folders of the session tree are closed, kept in the config directory so the tree
//! reopens as the user left it. It holds folder ids only: no names, hosts or tags.

use std::collections::HashSet;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use transitus_core::model::FolderId;
use transitus_core::storage::{LoadError, SingletonStore, StoreError, Versioned};

/// File name inside the config directory.
const FILE_NAME: &str = "folder-state.toml";
/// Rotating backups kept for the file; the state is cheap to recreate.
const MAX_BACKUPS: usize = 3;

/// The saved file: the closed folders in id order, so an unchanged tree rewrites the same text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct FolderState {
    schema_version: u32,
    collapsed: Vec<FolderId>,
}

impl FolderState {
    const SCHEMA_VERSION: u32 = 1;

    fn new(collapsed: &HashSet<FolderId>) -> Self {
        let mut collapsed: Vec<FolderId> = collapsed.iter().copied().collect();
        collapsed.sort_by_key(|id| id.0);
        Self {
            schema_version: Self::SCHEMA_VERSION,
            collapsed,
        }
    }
}

impl Default for FolderState {
    fn default() -> Self {
        Self::new(&HashSet::new())
    }
}

impl Versioned for FolderState {
    const SCHEMA_VERSION: u32 = FolderState::SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// The saved closed folders, through 2-2's [`SingletonStore`] (atomic write, rotating backups,
/// cross-process lock).
pub struct FolderStore {
    store: SingletonStore<FolderState>,
}

impl FolderStore {
    pub fn open(config_dir: &Path) -> io::Result<Self> {
        Ok(Self {
            store: SingletonStore::open(config_dir, FILE_NAME, MAX_BACKUPS)?,
        })
    }

    /// The closed folders. A missing file is normal (first run); an unreadable one means every
    /// folder open, which the next change replaces.
    pub fn load(&self) -> HashSet<FolderId> {
        match self.store.load() {
            Ok(loaded) => loaded.into_value().collapsed.into_iter().collect(),
            Err(LoadError::NotFound(_)) => HashSet::new(),
            Err(err) => {
                tracing::warn!(error = %err, "the folder state could not be loaded");
                HashSet::new()
            }
        }
    }

    pub fn save(&self, collapsed: &HashSet<FolderId>) -> Result<(), StoreError> {
        self.store.save(&FolderState::new(collapsed))
    }
}

/// Keeps the saved closed folders in step with the tree while the user wants them remembered:
/// reads them once at startup for the first load of the tree to apply, and writes the set again
/// whenever it changes.
#[derive(Default)]
pub struct FolderMemory {
    store: Option<FolderStore>,
    enabled: bool,
    /// What was read at startup, waiting for the first load of the tree.
    pending: Option<HashSet<FolderId>>,
    /// What the file holds; `None` when it is unknown or out of date.
    saved: Option<HashSet<FolderId>>,
}

impl FolderMemory {
    /// Opens the file under `config_dir`. With `enabled` the saved folders are read now.
    pub fn open(&mut self, config_dir: &Path, enabled: bool) {
        self.store = match FolderStore::open(config_dir) {
            Ok(store) => Some(store),
            Err(err) => {
                tracing::warn!(error = %err, "the folder state could not be opened");
                None
            }
        };
        self.enabled = enabled;
        self.pending = self
            .store
            .as_ref()
            .filter(|_| enabled)
            .map(FolderStore::load);
        self.saved = self.pending.clone();
    }

    /// Turns remembering on or off. Turning it on writes the current set at the next
    /// [`FolderMemory::sync`], so a file from before the pause is not read back later.
    pub fn set_enabled(&mut self, enabled: bool) {
        if self.enabled != enabled {
            self.enabled = enabled;
            self.saved = None;
        }
    }

    /// The folders saved by the last run, once; `None` when remembering is off or they were
    /// already taken.
    pub fn take_pending(&mut self) -> Option<HashSet<FolderId>> {
        self.pending.take().filter(|_| self.enabled)
    }

    /// Writes `closed` when remembering is on and the file does not hold it yet. A failed write
    /// is logged and tried again at the next change.
    pub fn sync(&mut self, closed: HashSet<FolderId>) {
        let Some(store) = self.store.as_ref().filter(|_| self.enabled) else {
            return;
        };
        if self.saved.as_ref() == Some(&closed) {
            return;
        }
        match store.save(&closed) {
            Ok(()) => self.saved = Some(closed),
            Err(err) => tracing::error!(error = %err, "the folder state could not be saved"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn closed(count: usize) -> HashSet<FolderId> {
        (0..count).map(|_| FolderId::random()).collect()
    }

    fn file(dir: &tempfile::TempDir) -> HashSet<FolderId> {
        FolderStore::open(dir.path()).expect("open").load()
    }

    #[test]
    fn a_changed_set_is_written_and_an_unchanged_one_is_not() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut memory = FolderMemory::default();
        memory.open(dir.path(), true);
        let first = closed(2);

        memory.sync(first.clone());
        assert_eq!(file(&dir), first);

        std::fs::remove_file(dir.path().join(FILE_NAME)).expect("remove");
        memory.sync(first.clone());
        assert!(file(&dir).is_empty(), "the same set is not written again");

        let second = closed(1);
        memory.sync(second.clone());
        assert_eq!(file(&dir), second);
    }

    #[test]
    fn the_saved_folders_are_handed_over_once_and_only_while_remembering() {
        let dir = tempfile::tempdir().expect("tempdir");
        let saved = closed(3);
        FolderStore::open(dir.path())
            .expect("open")
            .save(&saved)
            .expect("save");

        let mut memory = FolderMemory::default();
        memory.open(dir.path(), true);
        assert_eq!(memory.take_pending(), Some(saved));
        assert_eq!(memory.take_pending(), None, "applied once");

        let mut off = FolderMemory::default();
        off.open(dir.path(), false);
        assert_eq!(off.take_pending(), None, "off reads nothing");
    }

    #[test]
    fn nothing_is_written_while_remembering_is_off_and_turning_it_on_writes_the_current_set() {
        let dir = tempfile::tempdir().expect("tempdir");
        let before = closed(2);
        FolderStore::open(dir.path())
            .expect("open")
            .save(&before)
            .expect("save");
        let mut memory = FolderMemory::default();
        memory.open(dir.path(), false);
        let now = closed(1);

        memory.sync(now.clone());
        assert_eq!(file(&dir), before, "off leaves the file alone");

        memory.set_enabled(true);
        memory.sync(now.clone());
        assert_eq!(file(&dir), now);
    }

    #[test]
    fn an_empty_set_is_written_when_the_file_held_closed_folders() {
        let dir = tempfile::tempdir().expect("tempdir");
        FolderStore::open(dir.path())
            .expect("open")
            .save(&closed(2))
            .expect("save");
        let mut memory = FolderMemory::default();
        memory.open(dir.path(), true);

        memory.sync(HashSet::new());

        assert!(
            file(&dir).is_empty(),
            "expanding every folder is remembered"
        );
    }

    #[test]
    fn the_closed_folders_round_trip_and_a_missing_file_means_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = FolderStore::open(dir.path()).expect("open");
        assert!(store.load().is_empty());

        let closed: HashSet<FolderId> = (0..3).map(|_| FolderId::random()).collect();
        store.save(&closed).expect("save");

        assert_eq!(store.load(), closed);
        assert_eq!(
            FolderStore::open(dir.path()).expect("reopen").load(),
            closed
        );
    }

    #[test]
    fn the_file_lists_folders_in_a_stable_order() {
        let closed: HashSet<FolderId> = (0..8).map(|_| FolderId::random()).collect();

        let first = toml::to_string(&FolderState::new(&closed)).expect("serialize");
        let second = toml::to_string(&FolderState::new(&closed)).expect("serialize");

        assert_eq!(first, second);
    }

    #[test]
    fn an_unreadable_file_means_every_folder_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(FILE_NAME), "collapsed = [\"not an id\"").expect("write");

        let store = FolderStore::open(dir.path()).expect("open");

        assert!(store.load().is_empty());
    }
}
