//! The saved sessions the user connected to last, newest first, for the history section at the
//! bottom of the session list. Kept in the config directory and written on every change; it
//! holds session ids only: no names, hosts or tags.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use transitus_core::model::SessionId;
use transitus_core::storage::{LoadError, SingletonStore, StoreError, Versioned};

/// File name inside the config directory.
const FILE_NAME: &str = "session-history.toml";
/// No backups: a cleared history must not live on in a copy.
const MAX_BACKUPS: usize = 0;

/// The saved file: the sessions newest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct HistoryFile {
    schema_version: u32,
    sessions: Vec<SessionId>,
}

impl HistoryFile {
    const SCHEMA_VERSION: u32 = 1;
}

impl Default for HistoryFile {
    fn default() -> Self {
        Self {
            schema_version: Self::SCHEMA_VERSION,
            sessions: Vec::new(),
        }
    }
}

impl Versioned for HistoryFile {
    const SCHEMA_VERSION: u32 = HistoryFile::SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// The history file, through the [`SingletonStore`] (atomic write, cross-process lock).
struct HistoryStore {
    store: SingletonStore<HistoryFile>,
}

impl HistoryStore {
    fn open(config_dir: &Path) -> io::Result<Self> {
        Ok(Self {
            store: SingletonStore::open(config_dir, FILE_NAME, MAX_BACKUPS)?.replacing_newer(),
        })
    }

    /// The saved sessions. A missing file is an empty history; an unreadable one too, which the
    /// next change replaces.
    fn load(&self) -> Vec<SessionId> {
        match self.store.load() {
            Ok(loaded) => loaded.into_value().sessions,
            Err(LoadError::NotFound(_)) => Vec::new(),
            Err(err) => {
                tracing::warn!(error = %err, "the session history could not be loaded");
                Vec::new()
            }
        }
    }

    fn save(&self, sessions: &[SessionId]) -> Result<(), StoreError> {
        self.store.save(&HistoryFile {
            sessions: sessions.to_vec(),
            ..HistoryFile::default()
        })
    }

    /// Deletes the file; an empty history leaves none behind.
    fn discard(&self) -> io::Result<()> {
        match std::fs::remove_file(self.store.path()) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
            _ => Ok(()),
        }
    }
}

/// The recently connected sessions, newest first, each once and at most `max` of them. Every
/// change is written at once while a file is open (see [`SessionHistory::open`]).
pub struct SessionHistory {
    entries: Vec<SessionId>,
    max: usize,
    store: Option<HistoryStore>,
}

impl SessionHistory {
    /// An empty history kept only in memory, holding at most `max` sessions (at least one).
    pub fn new(max: u16) -> Self {
        Self {
            entries: Vec::new(),
            max: usize::from(max.max(1)),
            store: None,
        }
    }

    /// Opens the file under `config_dir` and reads it, or deletes it when `discard` is set: a
    /// history that is cleared at exit starts empty, even after a crash skipped the exit.
    pub fn open(&mut self, config_dir: &Path, discard: bool) {
        let store = match HistoryStore::open(config_dir) {
            Ok(store) => store,
            Err(err) => {
                tracing::warn!(error = %err, "the session history could not be opened");
                return;
            }
        };
        self.entries = if discard {
            if let Err(err) = store.discard() {
                tracing::error!(error = %err, "the session history could not be deleted");
            }
            Vec::new()
        } else {
            store.load()
        };
        self.store = Some(store);
        let loaded = self.entries.len();
        let mut seen = std::collections::HashSet::new();
        self.entries.retain(|id| seen.insert(*id));
        self.entries.truncate(self.max);
        if self.entries.len() != loaded {
            self.save();
        }
    }

    /// The sessions, newest first.
    pub fn entries(&self) -> &[SessionId] {
        &self.entries
    }

    /// Puts `id` first, moving it there when it is listed already, and drops the oldest beyond
    /// the size.
    pub fn record(&mut self, id: SessionId) {
        if self.entries.first() == Some(&id) {
            return;
        }
        self.entries.retain(|entry| *entry != id);
        self.entries.insert(0, id);
        self.entries.truncate(self.max);
        self.save();
    }

    pub fn remove(&mut self, id: SessionId) {
        let before = self.entries.len();
        self.entries.retain(|entry| *entry != id);
        if self.entries.len() != before {
            self.save();
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.save();
    }

    /// Keeps at most `max` sessions (at least one) from now on; a lower size drops the oldest at
    /// once.
    pub fn set_max(&mut self, max: u16) {
        self.max = usize::from(max.max(1));
        if self.entries.len() > self.max {
            self.entries.truncate(self.max);
            self.save();
        }
    }

    /// Drops the sessions `known` does not know, such as deleted ones.
    pub fn prune(&mut self, known: impl Fn(SessionId) -> bool) {
        let before = self.entries.len();
        self.entries.retain(|id| known(*id));
        if self.entries.len() != before {
            self.save();
        }
    }

    /// Writes the history, or deletes the file when it is empty. A failed write is logged and
    /// done again at the next change.
    fn save(&self) {
        let Some(store) = &self.store else {
            return;
        };
        let result = if self.entries.is_empty() {
            store.discard().map_err(StoreError::from)
        } else {
            store.save(&self.entries)
        };
        if let Err(err) = result {
            tracing::error!(error = %err, "the session history could not be saved");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(count: usize) -> Vec<SessionId> {
        (0..count).map(|_| SessionId::random()).collect()
    }

    fn file(dir: &tempfile::TempDir) -> Vec<SessionId> {
        HistoryStore::open(dir.path()).expect("open").load()
    }

    fn opened(dir: &tempfile::TempDir, max: u16) -> SessionHistory {
        let mut history = SessionHistory::new(max);
        history.open(dir.path(), false);
        history
    }

    #[test]
    fn a_reconnect_moves_the_session_to_the_top_without_a_second_row() {
        let [a, b, c] = ids(3).try_into().expect("three");
        let mut history = SessionHistory::new(20);

        history.record(a);
        history.record(b);
        history.record(c);
        history.record(a);

        assert_eq!(history.entries(), [a, c, b]);
    }

    #[test]
    fn the_oldest_beyond_the_size_are_dropped_and_a_lower_size_drops_them_at_once() {
        let sessions = ids(5);
        let dir = tempfile::tempdir().expect("tempdir");
        let mut history = opened(&dir, 3);

        for id in &sessions {
            history.record(*id);
        }
        assert_eq!(history.entries(), [sessions[4], sessions[3], sessions[2]]);

        history.set_max(1);
        assert_eq!(history.entries(), [sessions[4]]);
        assert_eq!(file(&dir), [sessions[4]], "written at once");

        history.set_max(0);
        history.record(sessions[0]);
        assert_eq!(history.entries(), [sessions[0]], "never below one");
    }

    #[test]
    fn remove_and_clear_take_rows_out_and_clear_deletes_the_file() {
        let [a, b] = ids(2).try_into().expect("two");
        let dir = tempfile::tempdir().expect("tempdir");
        let mut history = opened(&dir, 20);
        history.record(a);
        history.record(b);

        history.remove(a);
        assert_eq!(history.entries(), [b]);
        assert_eq!(file(&dir), [b]);

        history.clear();
        assert!(history.entries().is_empty());
        assert!(!dir.path().join(FILE_NAME).exists());
    }

    #[test]
    fn pruning_drops_unknown_sessions_and_writes_only_a_change() {
        let [kept, gone] = ids(2).try_into().expect("two");
        let dir = tempfile::tempdir().expect("tempdir");
        let mut history = opened(&dir, 20);
        history.record(gone);
        history.record(kept);

        history.prune(|id| id == kept);
        assert_eq!(history.entries(), [kept]);
        assert_eq!(file(&dir), [kept]);

        std::fs::remove_file(dir.path().join(FILE_NAME)).expect("remove");
        history.prune(|id| id == kept);
        assert!(
            !dir.path().join(FILE_NAME).exists(),
            "nothing changed, nothing written"
        );
    }

    #[test]
    fn the_history_round_trips_through_the_file_without_backups() {
        let sessions = ids(3);
        let dir = tempfile::tempdir().expect("tempdir");
        let mut history = opened(&dir, 20);
        for id in &sessions {
            history.record(*id);
        }
        history.record(sessions[1]);

        let reopened = opened(&dir, 20);
        assert_eq!(reopened.entries(), [sessions[1], sessions[2], sessions[0]]);
        let backups = std::fs::read_dir(dir.path().join(".backups"))
            .map(|entries| entries.count())
            .unwrap_or(0);
        assert_eq!(backups, 0, "a cleared history leaves no copy");
    }

    #[test]
    fn a_missing_or_corrupt_file_loads_as_an_empty_history() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(opened(&dir, 20).entries().is_empty());

        std::fs::write(dir.path().join(FILE_NAME), "sessions = [\"not an id\"").expect("write");
        let mut history = opened(&dir, 20);
        assert!(history.entries().is_empty());

        let id = SessionId::random();
        history.record(id);
        assert_eq!(file(&dir), [id], "the next change replaces it");
    }

    #[test]
    fn a_file_longer_than_the_size_or_with_repeats_is_trimmed_on_load() {
        let sessions = ids(4);
        let dir = tempfile::tempdir().expect("tempdir");
        let mut written = sessions.clone();
        written.insert(1, sessions[0]);
        HistoryStore::open(dir.path())
            .expect("open")
            .save(&written)
            .expect("save");

        let history = opened(&dir, 2);

        assert_eq!(history.entries(), [sessions[0], sessions[1]]);
        assert_eq!(file(&dir), [sessions[0], sessions[1]]);
    }

    #[test]
    fn opening_with_discard_deletes_the_file_and_starts_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut before = opened(&dir, 20);
        before.record(SessionId::random());
        assert!(dir.path().join(FILE_NAME).exists());

        let mut history = SessionHistory::new(20);
        history.open(dir.path(), true);

        assert!(history.entries().is_empty());
        assert!(!dir.path().join(FILE_NAME).exists());
        let id = SessionId::random();
        history.record(id);
        assert_eq!(file(&dir), [id], "it keeps writing during the run");
    }
}
