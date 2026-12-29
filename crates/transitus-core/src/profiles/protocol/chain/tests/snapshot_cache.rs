//! [`SessionSnapshotCache`]: every read must return what a read without it would, and an
//! unchanged file must not be loaded again. A changed file gets another length unless the test
//! says otherwise, so no test depends on the resolution of the times.

use std::fs::{self, File};
use std::path::PathBuf;

use tempfile::TempDir;

use super::*;
use crate::profiles::protocol::resolve::tests::blank;

struct Lab {
    dir: TempDir,
    store: TypedStore<Session>,
    cache: SessionSnapshotCache,
}

impl Lab {
    /// Over a cache that keeps a file whatever its age.
    fn new() -> Self {
        let dir = local_dir();
        Self {
            store: TypedStore::open(dir.path(), 3).expect("store"),
            cache: SessionSnapshotCache::with_settle(Duration::ZERO),
            dir,
        }
    }

    fn with(names: &[&str]) -> (Self, Vec<Session>) {
        let lab = Self::new();
        let sessions: Vec<Session> = names.iter().map(|name| lab.add(name)).collect();
        (lab, sessions)
    }

    fn add(&self, name: &str) -> Session {
        let mut session = blank(ProfileProtocol::Ssh);
        session.name = name.to_owned();
        self.store.save(&session).expect("save");
        session
    }

    fn path(&self, session: &Session) -> PathBuf {
        self.store.dir().join(format!("{}.toml", session.id.0))
    }

    /// Reads through the cache, checks the result against a read without it and returns how many
    /// files were loaded.
    fn read(&mut self) -> u64 {
        let before = self.cache.files_read();
        let snapshot = self.cache.read(&self.store);
        assert_eq!(
            snapshot.sessions(),
            SessionSnapshot::read(&self.store).sessions()
        );
        self.cache.files_read() - before
    }

    fn name_of(&mut self, session: &Session) -> String {
        let snapshot = self.cache.read(&self.store);
        snapshot.sessions()[&session.id].name.clone()
    }
}

/// A folder on a file system the cache is for: a container has the usual temporary folder on an
/// overlay.
fn local_dir() -> TempDir {
    if cfg!(target_os = "linux") {
        tempfile::tempdir_in("/dev/shm").expect("tempdir")
    } else {
        tempfile::tempdir().expect("tempdir")
    }
}

#[test]
fn session_snapshot_cache_loads_an_unchanged_store_once() {
    let (mut lab, _) = Lab::with(&["a", "b", "c"]);

    assert_eq!(lab.read(), 3);
    assert_eq!(lab.read(), 0);
    assert_eq!(lab.read(), 0);
}

#[test]
fn session_snapshot_cache_loads_only_the_file_another_writer_saved() {
    let (mut lab, sessions) = Lab::with(&["a", "b", "c"]);
    lab.read();
    let other = TypedStore::<Session>::open(lab.dir.path(), 3).expect("other");
    let mut changed = sessions[1].clone();
    changed.name = "renamed by another program".into();
    other.save(&changed).expect("save");

    assert_eq!(lab.read(), 1);
    assert_eq!(lab.name_of(&sessions[1]), changed.name);
}

#[test]
fn session_snapshot_cache_sees_a_file_rewritten_in_place() {
    let (mut lab, sessions) = Lab::with(&["before", "b"]);
    lab.read();
    let path = lab.path(&sessions[0]);
    let text = fs::read_to_string(&path).expect("read");
    fs::write(&path, text.replace("before", "edited by hand")).expect("write");

    assert_eq!(lab.read(), 1);
    assert_eq!(lab.name_of(&sessions[0]), "edited by hand");
}

#[test]
fn session_snapshot_cache_sees_a_replaced_file_of_the_same_length_and_write_time() {
    let (mut lab, sessions) = Lab::with(&["before", "b"]);
    lab.read();
    let path = lab.path(&sessions[0]);
    let written = fs::metadata(&path)
        .and_then(|meta| meta.modified())
        .expect("time");
    let text = fs::read_to_string(&path).expect("read");
    let replacement = lab.dir.path().join("replacement");
    fs::write(&replacement, text.replace("before", "behind")).expect("write");
    File::options()
        .write(true)
        .open(&replacement)
        .and_then(|file| file.set_modified(written))
        .expect("restore the time");
    fs::rename(&replacement, &path).expect("replace");
    let meta = fs::metadata(&path).expect("metadata");
    assert_eq!(
        (meta.len(), meta.modified().expect("time")),
        (text.len() as u64, written)
    );

    assert_eq!(lab.read(), 1);
    assert_eq!(lab.name_of(&sessions[0]), "behind");
}

#[test]
fn session_snapshot_cache_follows_added_and_deleted_files() {
    let (mut lab, sessions) = Lab::with(&["a", "b"]);
    lab.read();
    lab.store.delete(sessions[0].id).expect("delete");
    let added = lab.add("c");

    assert_eq!(lab.read(), 1);
    let snapshot = lab.cache.read(&lab.store);
    let mut ids: Vec<_> = snapshot.sessions().keys().copied().collect();
    let mut expected = vec![sessions[1].id, added.id];
    ids.sort_by_key(|id| id.0);
    expected.sort_by_key(|id| id.0);
    assert_eq!(ids, expected);

    lab.store.save(&sessions[0]).expect("back again");
    assert_eq!(lab.read(), 1);
}

#[test]
fn session_snapshot_cache_never_keeps_what_a_backup_stood_in_for() {
    let (mut lab, sessions) = Lab::with(&["first", "b"]);
    let mut second = sessions[0].clone();
    second.name = "second".into();
    // Leaves the first version as a backup.
    lab.store.save(&second).expect("save");
    fs::write(lab.path(&sessions[0]), "damaged").expect("damage");

    assert_eq!(lab.read(), 2);
    assert_eq!(lab.read(), 1);
    assert_eq!(lab.name_of(&sessions[0]), "first");

    let backups: Vec<PathBuf> = fs::read_dir(lab.store.dir().join(".backups"))
        .expect("backups")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| fs::read_to_string(path).is_ok_and(|text| text.contains("first")))
        .collect();
    assert_eq!(backups.len(), 1, "{backups:?}");
    let text = fs::read_to_string(&backups[0]).expect("read");
    fs::write(&backups[0], text.replace("first", "another backup")).expect("write");

    assert_eq!(lab.name_of(&sessions[0]), "another backup");
}

#[test]
fn session_snapshot_cache_loads_a_file_that_failed_again() {
    let (mut lab, sessions) = Lab::with(&["a", "b"]);
    fs::write(lab.path(&sessions[0]), "damaged").expect("damage");

    assert_eq!(lab.read(), 2);
    assert_eq!(lab.read(), 1);
}

#[test]
fn session_snapshot_cache_does_not_keep_a_file_that_just_changed() {
    let (mut lab, _) = Lab::with(&["a", "b", "c"]);
    lab.cache = SessionSnapshotCache::with_settle(Duration::from_secs(3600));

    assert_eq!(lab.read(), 3);
    assert_eq!(lab.read(), 3);
}

#[test]
fn session_snapshot_cache_loads_every_file_of_a_file_system_without_exact_stamps() {
    let (mut lab, _) = Lab::with(&["a", "b", "c"]);
    lab.read();
    lab.cache.volume = |_| None;

    assert_eq!(lab.read(), 3);
    assert_eq!(lab.read(), 3);
    assert!(lab.cache.entries.is_empty());
}

#[test]
fn session_snapshot_cache_keeps_no_file_of_another_volume() {
    let (mut lab, _) = Lab::with(&["a", "b"]);
    lab.cache.volume = |_| Some(Volume::NOWHERE);

    assert_eq!(lab.read(), 2);
    assert_eq!(lab.read(), 2);
}
