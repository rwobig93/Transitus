//! The example session a store without sessions starts with.
//!
//! At every start, [`ExampleSeed::run`] saves one top-level `localhost` local shell session
//! when local shells are allowed and the session store lists no sessions. Nothing is recorded:
//! deleting the example (or every session) brings it back at the next start while the store is
//! empty, and a store with at least one session is left alone. Folders do not count as
//! sessions. A failure is logged and never stops the start.

use std::io;
use std::path::Path;

use crate::model::{LocalShellConfig, ProtocolConfig, Session, SessionId, TerminalSettings};
use crate::storage::TypedStore;

/// The words of the example, which the interface owns.
#[derive(Clone, Copy, Debug)]
pub struct SeedText<'a> {
    pub name: &'a str,
    pub description: &'a str,
}

/// What [`ExampleSeed::run`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedOutcome {
    Created(SessionId),
    /// The store holds at least one session.
    HadSessions,
    /// Local shells are turned off.
    NotAllowed,
    /// The store could not be listed or written; logged.
    Failed,
}

/// Adds the example session to an empty session store.
pub struct ExampleSeed {
    sessions: TypedStore<Session>,
}

impl ExampleSeed {
    pub fn new(sessions: TypedStore<Session>) -> Self {
        Self { sessions }
    }

    /// Opens the session store under `data_root`.
    pub fn open(data_root: &Path, max_backups: usize) -> io::Result<Self> {
        TypedStore::open(data_root, max_backups).map(Self::new)
    }

    /// [`run`](Self::run) over the session store under `data_root`; a store that cannot be
    /// opened is a [`SeedOutcome::Failed`] too.
    pub fn run_at(
        data_root: &Path,
        max_backups: usize,
        allowed: bool,
        text: &SeedText<'_>,
    ) -> SeedOutcome {
        match Self::open(data_root, max_backups) {
            Ok(seed) => seed.run(allowed, text),
            Err(err) => {
                tracing::warn!(error = %err, "the session store could not be opened for the example session");
                SeedOutcome::Failed
            }
        }
    }

    /// Saves the example when `allowed` and the store lists no sessions.
    pub fn run(&self, allowed: bool, text: &SeedText<'_>) -> SeedOutcome {
        if !allowed {
            return SeedOutcome::NotAllowed;
        }
        match self.sessions.list() {
            Ok(ids) if !ids.is_empty() => return SeedOutcome::HadSessions,
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(error = %err, "the session store could not be listed for the example session");
                return SeedOutcome::Failed;
            }
        }
        let example = Session {
            accent: None,
            id: SessionId::random(),
            name: text.name.to_owned(),
            folder: None,
            tags: Vec::new(),
            protocol: ProtocolConfig::LocalShell(LocalShellConfig::default()),
            schema_version: Session::SCHEMA_VERSION,
            terminal: TerminalSettings::default(),
            order: None,
            description: text.description.to_owned(),
            notes: String::new(),
            protocol_profile: None,
        };
        match self.sessions.save(&example) {
            Ok(()) => SeedOutcome::Created(example.id),
            Err(err) => {
                tracing::warn!(error = %err, "the example session could not be saved");
                SeedOutcome::Failed
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Folder, FolderId};
    use crate::storage::StoredEntity;

    const TEXT: SeedText<'static> = SeedText {
        name: "localhost",
        description: "A shell on this computer",
    };

    fn seed(dir: &Path) -> ExampleSeed {
        ExampleSeed::open(dir, 3).expect("session store")
    }

    fn sessions(dir: &Path) -> Vec<Session> {
        let store = TypedStore::<Session>::open(dir, 3).expect("store");
        store
            .list()
            .expect("list")
            .into_iter()
            .map(|id| store.load(id).expect("load").into_value())
            .collect()
    }

    fn unrelated() -> Session {
        Session {
            accent: None,
            id: SessionId::random(),
            name: "other".into(),
            folder: None,
            tags: Vec::new(),
            protocol: ProtocolConfig::LocalShell(LocalShellConfig::default()),
            schema_version: Session::SCHEMA_VERSION,
            terminal: TerminalSettings::default(),
            order: None,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
        }
    }

    #[test]
    fn an_empty_store_gets_one_localhost_local_shell() {
        let dir = tempfile::tempdir().expect("tempdir");

        let outcome = seed(dir.path()).run(true, &TEXT);

        let found = sessions(dir.path());
        assert_eq!(found.len(), 1);
        assert_eq!(outcome, SeedOutcome::Created(found[0].id));
        assert_eq!(found[0].name, "localhost");
        assert_eq!(found[0].description, "A shell on this computer");
        assert_eq!(found[0].folder, None);
        assert_eq!(found[0].protocol_profile, None);
        assert!(matches!(found[0].protocol, ProtocolConfig::LocalShell(_)));
    }

    #[test]
    fn a_second_run_adds_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(matches!(
            seed(dir.path()).run(true, &TEXT),
            SeedOutcome::Created(_)
        ));

        assert_eq!(seed(dir.path()).run(true, &TEXT), SeedOutcome::HadSessions);
        assert_eq!(sessions(dir.path()).len(), 1);
    }

    #[test]
    fn a_deleted_example_returns_while_the_store_is_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let SeedOutcome::Created(id) = seed(dir.path()).run(true, &TEXT) else {
            panic!("created");
        };
        TypedStore::<Session>::open(dir.path(), 3)
            .expect("store")
            .delete(id)
            .expect("delete");

        let SeedOutcome::Created(again) = seed(dir.path()).run(true, &TEXT) else {
            panic!("created again");
        };
        assert_ne!(again, id);
        assert_eq!(sessions(dir.path()).len(), 1);
    }

    #[test]
    fn a_store_with_a_session_is_left_alone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = TypedStore::<Session>::open(dir.path(), 3).expect("store");
        store.save(&unrelated()).expect("save");

        assert_eq!(seed(dir.path()).run(true, &TEXT), SeedOutcome::HadSessions);
        assert_eq!(sessions(dir.path()).len(), 1);
    }

    #[test]
    fn nothing_is_created_when_local_shells_are_off() {
        let dir = tempfile::tempdir().expect("tempdir");

        assert_eq!(seed(dir.path()).run(false, &TEXT), SeedOutcome::NotAllowed);
        assert!(sessions(dir.path()).is_empty());
    }

    #[test]
    fn folders_alone_do_not_count_as_sessions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let folders = TypedStore::<Folder>::open(dir.path(), 3).expect("folders");
        folders
            .save(&Folder {
                id: FolderId::random(),
                name: "Lab".into(),
                parent: None,
                order: None,
                schema_version: Folder::SCHEMA_VERSION,
            })
            .expect("save folder");

        assert!(matches!(
            seed(dir.path()).run(true, &TEXT),
            SeedOutcome::Created(_)
        ));
    }

    #[test]
    fn a_store_that_cannot_be_written_fails_without_panicking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let seed = seed(dir.path());
        // A directory where the store keeps its lock file: listing works, writing cannot lock.
        std::fs::create_dir(dir.path().join(Session::KIND_DIR).join(".lock")).expect("block");

        assert_eq!(seed.run(true, &TEXT), SeedOutcome::Failed);
    }

    #[test]
    fn a_data_directory_that_cannot_be_opened_fails_without_panicking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("not-a-directory");
        std::fs::write(&file, b"x").expect("file");

        assert_eq!(
            ExampleSeed::run_at(&file, 3, true, &TEXT),
            SeedOutcome::Failed
        );
    }

    #[test]
    fn run_at_seeds_the_store_under_the_data_directory() {
        let dir = tempfile::tempdir().expect("tempdir");

        assert!(matches!(
            ExampleSeed::run_at(dir.path(), 3, true, &TEXT),
            SeedOutcome::Created(_)
        ));
        assert_eq!(sessions(dir.path()).len(), 1);
    }

    #[test]
    fn a_store_that_cannot_be_listed_fails_without_panicking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let seed = seed(dir.path());
        std::fs::remove_dir_all(dir.path().join(Session::KIND_DIR)).expect("remove");

        assert_eq!(seed.run(true, &TEXT), SeedOutcome::Failed);
    }
}
