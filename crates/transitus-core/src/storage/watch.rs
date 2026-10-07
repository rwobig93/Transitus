//! Watches a store directory for changes made by another process (headless
//! `transitus-cli` writing while the GUI is open, or vice versa) and emits
//! typed change events keyed by the stored type's id.
//!
//! Implemented as a background thread polling directory entries rather than
//! wrapping the `notify` crate: `notify`/`notify-debouncer-full` are
//! CC0-1.0-only (see `paths.rs`'s doc comment for the full license
//! rationale, which applies equally here), which `deny.toml`'s license
//! allow-list rejects. Polling a snapshot of `(id, mtime)` pairs between
//! ticks is also naturally debounced: a single logical
//! atomic-write-plus-rename only ever changes a file's final mtime once
//! between two polls, so it cannot fan out into more than one event.

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, SystemTime};

use uuid::Uuid;

use super::store::StoredEntity;

/// A change observed in a store directory, keyed by the entity id encoded
/// in the changed file's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreChange<Id> {
    /// The entity was created or its contents changed.
    Changed(Id),
    /// The entity's file was removed.
    Removed(Id),
}

/// Watches one [`super::store::TypedStore`]'s directory and delivers
/// [`StoreChange`] events over a channel.
pub struct StoreWatcher<T: StoredEntity> {
    events: Receiver<StoreChange<T::Id>>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
    _marker: std::marker::PhantomData<T>,
}

impl<T: StoredEntity> StoreWatcher<T> {
    /// Starts polling `dir` every `poll_interval` for entities created,
    /// modified or removed since the previous poll.
    pub fn watch(dir: &Path, poll_interval: Duration) -> io::Result<Self> {
        let (tx, rx) = channel();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_for_thread = Arc::clone(&stop);
        let dir = dir.to_path_buf();

        let mut previous = snapshot(&dir)?;
        let handle = std::thread::spawn(move || {
            while !stop_for_thread.load(Ordering::Relaxed) {
                std::thread::sleep(poll_interval);
                let Ok(current) = snapshot(&dir) else {
                    continue;
                };

                for (id, mtime) in &current {
                    let changed = match previous.get(id) {
                        Some(previous_mtime) => previous_mtime != mtime,
                        None => true,
                    };
                    if changed {
                        let _ = tx.send(StoreChange::Changed(T::id_from_uuid(*id)));
                    }
                }
                for id in previous.keys() {
                    if !current.contains_key(id) {
                        let _ = tx.send(StoreChange::Removed(T::id_from_uuid(*id)));
                    }
                }
                previous = current;
            }
        });

        Ok(Self {
            events: rx,
            stop,
            handle: Some(handle),
            _marker: std::marker::PhantomData,
        })
    }

    /// Blocks for up to `timeout` for the next change event.
    pub fn recv_timeout(&self, timeout: Duration) -> Option<StoreChange<T::Id>> {
        self.events.recv_timeout(timeout).ok()
    }

    /// Returns the next change event if one is already queued, without
    /// blocking.
    pub fn try_recv(&self) -> Option<StoreChange<T::Id>> {
        self.events.try_recv().ok()
    }
}

impl<T: StoredEntity> Drop for StoreWatcher<T> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// `<uuid>.toml` file entries directly in `dir`, mapped to their last
/// modified time. Not recursive: `.backups/` and `.lock` are skipped like
/// [`super::store::TypedStore::list`].
fn snapshot(dir: &Path) -> io::Result<HashMap<Uuid, SystemTime>> {
    let mut entries = HashMap::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("toml") {
            continue;
        }
        let Some(uuid) = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .and_then(|stem| Uuid::parse_str(stem).ok())
        else {
            continue;
        };
        entries.insert(uuid, entry.metadata()?.modified()?);
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Folder, FolderId};
    use crate::storage::store::TypedStore;

    #[test]
    fn a_save_emits_exactly_one_changed_event_for_that_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: TypedStore<Folder> = TypedStore::open(dir.path(), 5).expect("open store");
        let watcher =
            StoreWatcher::<Folder>::watch(store.dir(), Duration::from_millis(20)).expect("watch");

        let folder = Folder {
            id: FolderId::random(),
            name: "Datacenter A".into(),
            parent: None,
            schema_version: Folder::SCHEMA_VERSION,
            order: None,
        };
        store.save(&folder).expect("save");

        let change = watcher
            .recv_timeout(Duration::from_secs(5))
            .expect("a change event is delivered");
        assert_eq!(change, StoreChange::Changed(folder.id));

        // The atomic-write-plus-rename behind one save must not fan out
        // into a second event on the next poll.
        assert!(watcher.recv_timeout(Duration::from_millis(100)).is_none());
    }

    #[test]
    fn a_delete_emits_a_removed_event() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: TypedStore<Folder> = TypedStore::open(dir.path(), 5).expect("open store");
        let folder = Folder {
            id: FolderId::random(),
            name: "Datacenter A".into(),
            parent: None,
            schema_version: Folder::SCHEMA_VERSION,
            order: None,
        };
        store.save(&folder).expect("save");

        let watcher =
            StoreWatcher::<Folder>::watch(store.dir(), Duration::from_millis(20)).expect("watch");
        store.delete(folder.id).expect("delete");

        let change = watcher
            .recv_timeout(Duration::from_secs(5))
            .expect("a change event is delivered");
        assert_eq!(change, StoreChange::Removed(folder.id));
    }
}
