//! Persistence for the session tree, through the typed stores (one TOML file per session and
//! per folder, atomic writes, rotating backups, cross-process lock).
//!
//! [`SessionRepo`] is deliberately free of the tree model's view state: it loads, saves and
//! deletes entities and turns store-watcher events into [`Change`]s. Edits are
//! read-modify-write against the *stored* entity, not the panel's copy, so a rename or move
//! never overwrites a field a script changed in the meantime.
//!
//! Nothing here logs a name, host or tag; the store itself only logs file names (ids).

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::path::Path;
use std::time::Duration;

use transitus_core::model::{Folder, FolderId, Session, SessionId};
use transitus_core::storage::{LoadError, StoreChange, StoreError, StoreWatcher, TypedStore};

use super::model::{Change, DeletePlan, DuplicatePlan, NodeId, OrderChange};

/// Rotating backups kept per entity, the same as the other stores.
const MAX_BACKUPS: usize = 5;

/// Why a store operation failed.
#[derive(Debug)]
pub enum RepoError {
    Io(io::Error),
    Store(StoreError),
    Load(LoadError),
    /// The entity was removed (by another process) before the edit could be applied.
    Gone,
    /// The stored sibling order is no longer the one the edit was made against.
    Changed,
}

impl fmt::Display for RepoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => err.fmt(f),
            Self::Store(err) => err.fmt(f),
            Self::Load(err) => err.fmt(f),
            Self::Gone => f.write_str("the item no longer exists"),
            Self::Changed => f.write_str("the order was changed elsewhere, the tree was reloaded"),
        }
    }
}

impl std::error::Error for RepoError {}

impl From<io::Error> for RepoError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<StoreError> for RepoError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<LoadError> for RepoError {
    fn from(err: LoadError) -> Self {
        match err {
            LoadError::NotFound(_) => Self::Gone,
            other @ (LoadError::CorruptNoBackup { .. } | LoadError::NewerVersion { .. }) => {
                Self::Load(other)
            }
        }
    }
}

/// Everything in the store at one moment.
#[derive(Clone, Default)]
pub struct Snapshot {
    pub folders: Vec<Folder>,
    pub sessions: Vec<Session>,
    /// Files that could not be read (corrupt with no usable backup); they are left on disk.
    pub skipped: usize,
    /// Files a newer version of the app wrote; they are left on disk too.
    pub newer: usize,
}

/// Counts only: a snapshot travels inside messages, and a debug print of a message must not
/// list every session's name and host.
impl fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snapshot")
            .field("folders", &self.folders.len())
            .field("sessions", &self.sessions.len())
            .field("skipped", &self.skipped)
            .field("newer", &self.newer)
            .finish()
    }
}

/// A store-watcher event for one entity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepoEvent {
    Folder(StoreChange<FolderId>),
    Session(StoreChange<SessionId>),
}

/// Watches the folder and session directories for changes made outside the panel.
pub struct RepoWatcher {
    watchers: Option<(StoreWatcher<Folder>, StoreWatcher<Session>)>,
}

impl RepoWatcher {
    /// Every event queued since the last call, without blocking.
    pub fn drain(&self) -> Vec<RepoEvent> {
        let mut events = Vec::new();
        if let Some((folders, sessions)) = &self.watchers {
            while let Some(change) = folders.try_recv() {
                events.push(RepoEvent::Folder(change));
            }
            while let Some(change) = sessions.try_recv() {
                events.push(RepoEvent::Session(change));
            }
        }
        events
    }
}

/// Dropping a `StoreWatcher` waits for its polling thread to notice, up to one poll interval
/// each. The two are stopped on a helper thread so closing the panel (or the app) does not
/// wait for them.
impl Drop for RepoWatcher {
    fn drop(&mut self) {
        if let Some(watchers) = self.watchers.take() {
            std::thread::spawn(move || drop(watchers));
        }
    }
}

/// The folder and session stores under one data directory.
pub struct SessionRepo {
    folders: TypedStore<Folder>,
    sessions: TypedStore<Session>,
}

impl SessionRepo {
    /// Opens (creating if needed) the folder and session stores under `data_root`.
    pub fn open(data_root: &Path) -> Result<Self, RepoError> {
        Ok(Self {
            folders: TypedStore::open(data_root, MAX_BACKUPS)?,
            sessions: TypedStore::open(data_root, MAX_BACKUPS)?,
        })
    }

    /// Starts watching both directories, polling every `poll_interval`.
    pub fn watch(&self, poll_interval: Duration) -> Result<RepoWatcher, RepoError> {
        Ok(RepoWatcher {
            watchers: Some((
                StoreWatcher::watch(self.folders.dir(), poll_interval)?,
                StoreWatcher::watch(self.sessions.dir(), poll_interval)?,
            )),
        })
    }

    /// Reads every folder and session. An unreadable file is counted in
    /// [`Snapshot::skipped`] and does not stop the rest from loading.
    pub fn load_all(&self) -> Result<Snapshot, RepoError> {
        let mut snapshot = Snapshot::default();
        for id in self.folders.list()? {
            match self.folders.load(id) {
                Ok(loaded) => snapshot.folders.push(loaded.into_value()),
                Err(LoadError::NotFound(_)) => {}
                Err(err @ LoadError::NewerVersion { .. }) => {
                    tracing::warn!(error = %err, "a folder file is from a newer version");
                    snapshot.newer += 1;
                }
                Err(err) => {
                    tracing::warn!(error = %err, "a folder file could not be read");
                    snapshot.skipped += 1;
                }
            }
        }
        for id in self.sessions.list()? {
            match self.sessions.load(id) {
                Ok(loaded) => snapshot.sessions.push(loaded.into_value()),
                Err(LoadError::NotFound(_)) => {}
                Err(err @ LoadError::NewerVersion { .. }) => {
                    tracing::warn!(error = %err, "a session file is from a newer version");
                    snapshot.newer += 1;
                }
                Err(err) => {
                    tracing::warn!(error = %err, "a session file could not be read");
                    snapshot.skipped += 1;
                }
            }
        }
        Ok(snapshot)
    }

    /// Turns watcher events into changes by looking at what is on disk now, so an event that is
    /// stale by the time it is handled (a file changed twice, or created then removed) still
    /// yields the right result. An entity whose file cannot be read produces no change: the
    /// tree keeps what it has.
    pub fn changes(&self, events: &[RepoEvent]) -> Vec<Change> {
        let mut seen_folders: HashSet<FolderId> = HashSet::new();
        let mut seen_sessions: HashSet<SessionId> = HashSet::new();
        let mut changes = Vec::new();
        for event in events {
            match *event {
                RepoEvent::Folder(StoreChange::Changed(id) | StoreChange::Removed(id)) => {
                    if !seen_folders.insert(id) {
                        continue;
                    }
                    match self.folders.load(id) {
                        Ok(loaded) => changes.push(Change::Folder(loaded.into_value())),
                        Err(LoadError::NotFound(_)) => changes.push(Change::FolderRemoved(id)),
                        Err(err) => {
                            tracing::warn!(error = %err, "a changed folder file could not be read");
                        }
                    }
                }
                RepoEvent::Session(StoreChange::Changed(id) | StoreChange::Removed(id)) => {
                    if !seen_sessions.insert(id) {
                        continue;
                    }
                    match self.sessions.load(id) {
                        Ok(loaded) => changes.push(Change::Session(loaded.into_value())),
                        Err(LoadError::NotFound(_)) => changes.push(Change::SessionRemoved(id)),
                        Err(err) => {
                            tracing::warn!(error = %err, "a changed session file could not be read");
                        }
                    }
                }
            }
        }
        changes
    }

    pub fn save_folder(&self, folder: &Folder) -> Result<(), RepoError> {
        Ok(self.folders.save(folder)?)
    }

    #[cfg(test)]
    pub fn save_session(&self, session: &Session) -> Result<(), RepoError> {
        Ok(self.sessions.save(session)?)
    }

    /// Applies `edit` to the stored folder and saves it, returning what was saved.
    pub fn update_folder(
        &self,
        id: FolderId,
        edit: impl FnOnce(&mut Folder),
    ) -> Result<Folder, RepoError> {
        let mut folder = self.folders.load(id)?.into_value();
        edit(&mut folder);
        self.folders.save(&folder)?;
        Ok(folder)
    }

    /// Applies `edit` to the stored session and saves it, returning what was saved.
    pub fn update_session(
        &self,
        id: SessionId,
        edit: impl FnOnce(&mut Session),
    ) -> Result<Session, RepoError> {
        let mut session = self.sessions.load(id)?.into_value();
        edit(&mut session);
        self.sessions.save(&session)?;
        Ok(session)
    }

    /// Stores the new orders and returns the entities as saved. Every stored entity is read and
    /// compared with the order the caller saw before the first write, so an order changed from
    /// outside in the meantime refuses the whole reorder with [`RepoError::Changed`] and nothing
    /// is written.
    pub fn reorder(&self, changes: &[OrderChange]) -> Result<Vec<Change>, RepoError> {
        let mut folders = Vec::new();
        let mut sessions = Vec::new();
        for change in changes {
            match change.node {
                NodeId::Folder(id) => {
                    let mut folder = self.folders.load(id)?.into_value();
                    if folder.order != change.from {
                        return Err(RepoError::Changed);
                    }
                    folder.order = Some(change.to);
                    folders.push(folder);
                }
                NodeId::Session(id) => {
                    let mut session = self.sessions.load(id)?.into_value();
                    if session.order != change.from {
                        return Err(RepoError::Changed);
                    }
                    session.order = Some(change.to);
                    sessions.push(session);
                }
            }
        }
        for folder in &folders {
            self.folders.save(folder)?;
        }
        for session in &sessions {
            self.sessions.save(session)?;
        }
        Ok(folders
            .into_iter()
            .map(Change::Folder)
            .chain(sessions.into_iter().map(Change::Session))
            .collect())
    }

    /// Deletes the planned sessions, then the planned folders (each before its parent), so an
    /// interrupted delete never leaves a session whose folder is gone. Stops at the first
    /// failure; what was already deleted stays deleted (each file keeps its backups).
    pub fn delete(&self, plan: &DeletePlan) -> Result<(), RepoError> {
        for id in &plan.sessions {
            self.sessions.delete(*id)?;
        }
        for id in &plan.folders {
            self.folders.delete(*id)?;
        }
        Ok(())
    }

    /// Saves the copies of a duplicate, folders before sessions. If any save fails, the copies
    /// already written are removed again so a half-copied folder is not left behind.
    pub fn save_new(&self, plan: &DuplicatePlan) -> Result<(), RepoError> {
        let mut saved_folders: Vec<FolderId> = Vec::new();
        let mut saved_sessions: Vec<SessionId> = Vec::new();
        let result = (|| -> Result<(), RepoError> {
            for folder in &plan.folders {
                self.folders.save(folder)?;
                saved_folders.push(folder.id);
            }
            for session in &plan.sessions {
                self.sessions.save(session)?;
                saved_sessions.push(session.id);
            }
            Ok(())
        })();
        if result.is_err() {
            for id in saved_sessions {
                if let Err(err) = self.sessions.purge(id) {
                    tracing::warn!(error = %err, "a partial copy could not be removed");
                }
            }
            for id in saved_folders {
                if let Err(err) = self.folders.purge(id) {
                    tracing::warn!(error = %err, "a partial copy could not be removed");
                }
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::super::test_support::{folder, session};
    use super::*;

    fn repo() -> (tempfile::TempDir, SessionRepo) {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = SessionRepo::open(dir.path()).expect("open");
        (dir, repo)
    }

    #[test]
    fn what_is_saved_is_loaded_back() {
        let (_dir, repo) = repo();
        let lab = folder("Lab", None);
        let sw = session("sw", lab.id, "10.0.0.1", &[]);
        repo.save_folder(&lab).expect("save folder");
        repo.save_session(&sw).expect("save session");

        let snapshot = repo.load_all().expect("load");

        assert_eq!(snapshot.folders, vec![lab]);
        assert_eq!(snapshot.sessions, vec![sw]);
        assert_eq!(snapshot.skipped, 0);
    }

    #[test]
    fn an_unreadable_file_is_skipped_and_counted_without_hiding_the_rest() {
        let (dir, repo) = repo();
        let lab = folder("Lab", None);
        repo.save_folder(&lab).expect("save");
        let bad = dir
            .path()
            .join("folders")
            .join(format!("{}.toml", FolderId::random().0));
        std::fs::write(bad, "not = [valid").expect("write");

        let snapshot = repo.load_all().expect("load");

        assert_eq!(snapshot.folders, vec![lab]);
        assert_eq!(snapshot.skipped, 1);
    }

    #[test]
    fn an_edit_keeps_fields_changed_since_the_panel_last_saw_the_entity() {
        let (_dir, repo) = repo();
        let lab = folder("Lab", None);
        let mut sw = session("sw", lab.id, "10.0.0.1", &[]);
        repo.save_session(&sw).expect("save");
        // A script retags the session behind the panel's back.
        sw.tags = vec!["scripted".to_owned()];
        repo.save_session(&sw).expect("script save");

        let renamed = repo
            .update_session(sw.id, |s| s.name = "renamed".to_owned())
            .expect("rename");

        assert_eq!(renamed.tags, vec!["scripted".to_owned()]);
        assert_eq!(renamed.name, "renamed");
        let stored = repo.load_all().expect("load").sessions;
        assert_eq!(stored, vec![renamed]);
    }

    #[test]
    fn editing_a_removed_entity_reports_it_gone() {
        let (_dir, repo) = repo();

        let result = repo.update_folder(FolderId::random(), |_| {});

        assert!(matches!(result, Err(RepoError::Gone)));
    }

    #[test]
    fn delete_removes_the_planned_files_and_only_those() {
        let (_dir, repo) = repo();
        let lab = folder("Lab", None);
        let keep = folder("Keep", None);
        let a = session("a", lab.id, "h", &[]);
        let b = session("b", keep.id, "h", &[]);
        for f in [&lab, &keep] {
            repo.save_folder(f).expect("save");
        }
        for s in [&a, &b] {
            repo.save_session(s).expect("save");
        }

        repo.delete(&DeletePlan {
            sessions: vec![a.id],
            folders: vec![lab.id],
        })
        .expect("delete");

        let snapshot = repo.load_all().expect("load");
        assert_eq!(snapshot.folders, vec![keep]);
        assert_eq!(snapshot.sessions, vec![b]);
    }

    #[test]
    fn a_reorder_is_stored_and_touches_only_the_named_entities() {
        let (_dir, repo) = repo();
        let lab = folder("Lab", None);
        let a = session("a", lab.id, "h", &[]);
        let b = session("b", lab.id, "h", &[]);
        let c = session("c", lab.id, "h", &[]);
        repo.save_folder(&lab).expect("save");
        for s in [&a, &b, &c] {
            repo.save_session(s).expect("save");
        }

        let saved = repo
            .reorder(&[
                OrderChange {
                    node: NodeId::Session(b.id),
                    from: None,
                    to: 0,
                },
                OrderChange {
                    node: NodeId::Session(a.id),
                    from: None,
                    to: 1,
                },
            ])
            .expect("reorder");

        assert_eq!(saved.len(), 2);
        let stored = repo.load_all().expect("load");
        let order_of = |id: SessionId| stored.sessions.iter().find(|s| s.id == id).map(|s| s.order);
        assert_eq!(order_of(a.id), Some(Some(1)));
        assert_eq!(order_of(b.id), Some(Some(0)));
        assert_eq!(
            order_of(c.id),
            Some(None),
            "an unnamed sibling is not written"
        );
        assert_eq!(stored.folders, vec![lab]);
    }

    #[test]
    fn a_reorder_against_a_changed_order_writes_nothing() {
        let (_dir, repo) = repo();
        let lab = folder("Lab", None);
        let mut a = session("a", lab.id, "h", &[]);
        let b = session("b", lab.id, "h", &[]);
        repo.save_folder(&lab).expect("save");
        repo.save_session(&b).expect("save");
        // A script ordered `a` after the panel last looked.
        a.order = Some(7);
        repo.save_session(&a).expect("script save");

        let result = repo.reorder(&[
            OrderChange {
                node: NodeId::Session(b.id),
                from: None,
                to: 0,
            },
            OrderChange {
                node: NodeId::Session(a.id),
                from: None,
                to: 1,
            },
        ]);

        assert!(matches!(result, Err(RepoError::Changed)));
        let stored = repo.load_all().expect("load").sessions;
        let find = |id: SessionId| stored.iter().find(|s| s.id == id).expect("stored");
        assert_eq!(
            find(b.id).order,
            None,
            "the first entity was not written either"
        );
        assert_eq!(find(a.id).order, Some(7));
    }

    #[test]
    fn reordering_a_removed_entity_reports_it_gone() {
        let (_dir, repo) = repo();

        let result = repo.reorder(&[OrderChange {
            node: NodeId::Folder(FolderId::random()),
            from: None,
            to: 0,
        }]);

        assert!(matches!(result, Err(RepoError::Gone)));
    }

    #[test]
    fn a_failed_duplicate_leaves_no_partial_copy() {
        let (dir, repo) = repo();
        let lab = folder("Lab", None);
        let copy_folder = folder("Lab (copy)", None);
        let copy_ok = session("ok", copy_folder.id, "h", &[]);
        let copy_bad = session("bad", copy_folder.id, "h", &[]);
        // A directory squatting on the target file name makes that one save fail.
        std::fs::create_dir(
            dir.path()
                .join("sessions")
                .join(format!("{}.toml", copy_bad.id.0)),
        )
        .expect("squat");
        repo.save_folder(&lab).expect("save");

        let result = repo.save_new(&DuplicatePlan {
            folders: vec![copy_folder],
            sessions: vec![copy_ok, copy_bad],
            root: NodeId::Folder(lab.id),
        });

        assert!(result.is_err());
        let snapshot = repo.load_all().expect("load");
        assert_eq!(snapshot.folders, vec![lab]);
        assert!(snapshot.sessions.is_empty());
    }

    #[test]
    fn a_write_from_outside_shows_up_as_a_change_within_one_poll() {
        let (dir, repo) = repo();
        let lab = folder("Lab", None);
        repo.save_folder(&lab).expect("save");
        let watcher = repo.watch(Duration::from_millis(20)).expect("watch");

        // Another process (a script) writes through its own store instance.
        let outside = SessionRepo::open(dir.path()).expect("open");
        let sw = session("scripted", lab.id, "10.9.9.9", &[]);
        outside.save_session(&sw).expect("outside save");

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut changes = Vec::new();
        while changes.is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
            changes = repo.changes(&watcher.drain());
        }
        assert_eq!(changes, vec![Change::Session(sw.clone())]);

        outside
            .delete(&DeletePlan {
                sessions: vec![sw.id],
                folders: Vec::new(),
            })
            .expect("outside delete");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut changes = Vec::new();
        while changes.is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
            changes = repo.changes(&watcher.drain());
        }
        assert_eq!(changes, vec![Change::SessionRemoved(sw.id)]);
    }
}
