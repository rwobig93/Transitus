//! The key files the user signed in with at the sign-in prompt, kept in the data directory so
//! the prompt can offer them again. It holds paths only: never a passphrase or key material.

use std::path::Path;

use serde::{Deserialize, Serialize};
use transitus_core::storage::{LoadError, SingletonStore, StoreError, Versioned};
use transitus_ssh::keys::expand_home;

/// File name inside the data directory.
const FILE_NAME: &str = "key-history.toml";
/// Rotating backups kept for the file; the history is cheap to recreate.
const MAX_BACKUPS: usize = 3;

/// The saved file: the paths, most recent first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct KeyHistoryFile {
    schema_version: u32,
    paths: Vec<String>,
}

impl KeyHistoryFile {
    const SCHEMA_VERSION: u32 = 1;
}

impl Default for KeyHistoryFile {
    fn default() -> Self {
        Self {
            schema_version: Self::SCHEMA_VERSION,
            paths: Vec::new(),
        }
    }
}

impl Versioned for KeyHistoryFile {
    const SCHEMA_VERSION: u32 = KeyHistoryFile::SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// The key files picked at the sign-in prompt, most recent first and each once. Without a
/// store (no data directory, or it could not be opened) the history lasts for this run only.
#[derive(Default)]
pub struct KeyFileHistory {
    store: Option<SingletonStore<KeyHistoryFile>>,
    paths: Vec<String>,
}

impl KeyFileHistory {
    /// The most paths kept.
    pub const MAX_ENTRIES: usize = 10;

    /// The history saved under `data_dir`. A missing file is an empty history; an unreadable
    /// one is logged and replaced by the next path recorded.
    pub fn open(data_dir: &Path) -> Self {
        let store: SingletonStore<KeyHistoryFile> =
            match SingletonStore::open(data_dir, FILE_NAME, MAX_BACKUPS) {
                Ok(store) => store.replacing_newer(),
                Err(err) => {
                    tracing::warn!(error = %err, "the key file history could not be opened");
                    return Self::default();
                }
            };
        let paths = match store.load() {
            Ok(loaded) => loaded.into_value().paths,
            Err(LoadError::NotFound(_)) => Vec::new(),
            Err(err) => {
                tracing::warn!(error = %err, "the key file history could not be loaded");
                Vec::new()
            }
        };
        let mut history = Self {
            store: Some(store),
            paths: Vec::new(),
        };
        // Read through the same rules as a new entry, so a hand-edited file cannot grow it.
        for path in paths.iter().rev() {
            history.push_front(path);
        }
        history
    }

    /// Every path kept, most recent first, existing or not.
    pub fn paths(&self) -> &[String] {
        &self.paths
    }

    /// The paths to offer: those that still name a file, most recent first.
    pub fn existing(&self) -> Vec<String> {
        self.paths
            .iter()
            .filter(|path| expand_home(Path::new(path.as_str())).is_ok_and(|path| path.is_file()))
            .cloned()
            .collect()
    }

    /// Puts `path` first (once) and saves the history; a failed write is logged and the
    /// history still holds it for this run.
    pub fn record(&mut self, path: &str) {
        if !self.push_front(path) {
            return;
        }
        if let Some(store) = &self.store
            && let Err(err) = self.save(store)
        {
            tracing::warn!(error = %err, "the key file history could not be saved");
        }
    }

    /// Whether the history changed.
    fn push_front(&mut self, path: &str) -> bool {
        let path = path.trim();
        if path.is_empty() || self.paths.first().is_some_and(|first| first == path) {
            return false;
        }
        self.paths.retain(|kept| kept != path);
        self.paths.insert(0, path.to_owned());
        self.paths.truncate(Self::MAX_ENTRIES);
        true
    }

    fn save(&self, store: &SingletonStore<KeyHistoryFile>) -> Result<(), StoreError> {
        store.save(&KeyHistoryFile {
            paths: self.paths.clone(),
            ..KeyHistoryFile::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reopened(dir: &tempfile::TempDir) -> Vec<String> {
        KeyFileHistory::open(dir.path()).paths().to_vec()
    }

    #[test]
    fn a_recorded_path_comes_first_once_and_survives_a_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut history = KeyFileHistory::open(dir.path());
        for path in ["/keys/a", "/keys/b", "/keys/a", " /keys/c "] {
            history.record(path);
        }

        assert_eq!(history.paths(), ["/keys/c", "/keys/a", "/keys/b"]);
        assert_eq!(reopened(&dir), ["/keys/c", "/keys/a", "/keys/b"]);
    }

    #[test]
    fn the_history_keeps_the_ten_most_recent_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut history = KeyFileHistory::open(dir.path());
        for n in 0..15 {
            history.record(&format!("/keys/{n}"));
        }

        let expected: Vec<String> = (5..15).rev().map(|n| format!("/keys/{n}")).collect();
        assert_eq!(history.paths(), expected);
        assert_eq!(reopened(&dir), expected);
    }

    #[test]
    fn the_file_holds_paths_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut history = KeyFileHistory::open(dir.path());
        history.record("/keys/id_work");

        let text = std::fs::read_to_string(dir.path().join(FILE_NAME)).expect("read");
        let file: toml::Table = toml::from_str(&text).expect("toml");
        let mut keys: Vec<&str> = file.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["paths", "schema_version"]);
        assert_eq!(file["paths"].as_array().map(Vec::len), Some(1));
    }

    #[test]
    fn missing_files_are_not_offered_but_stay_listed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let kept = dir.path().join("id_kept");
        std::fs::write(&kept, b"key").expect("write");
        let kept = kept.to_string_lossy().into_owned();
        let mut history = KeyFileHistory::default();
        history.record(&kept);
        history.record(&dir.path().join("id_gone").to_string_lossy());

        assert_eq!(history.existing(), [kept]);
        assert_eq!(history.paths().len(), 2);
    }

    #[test]
    fn an_unreadable_file_is_an_empty_history_that_the_next_path_replaces() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(FILE_NAME), "paths = 7").expect("write");
        let mut history = KeyFileHistory::open(dir.path());
        assert!(history.paths().is_empty());

        history.record("/keys/a");
        assert_eq!(reopened(&dir), ["/keys/a"]);
    }

    #[test]
    fn a_hand_edited_file_is_read_without_repeats_and_capped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut paths: Vec<String> = (0..12).map(|n| format!("\"/keys/{n}\"")).collect();
        paths.insert(1, "\"/keys/0\"".into());
        let text = format!("schema_version = 1\npaths = [{}]\n", paths.join(", "));
        std::fs::write(dir.path().join(FILE_NAME), text).expect("write");

        let expected: Vec<String> = (0..10).map(|n| format!("/keys/{n}")).collect();
        assert_eq!(reopened(&dir), expected);
    }
}
