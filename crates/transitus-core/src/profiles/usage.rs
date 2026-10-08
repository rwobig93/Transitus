//! Who uses a profile: the lookups the delete guard of [`ProfileStore`](super::ProfileStore)
//! follows.

use std::io;
use std::marker::PhantomData;
use std::path::Path;

use super::MAX_BACKUPS;
use super::kind::ProfileKind;
use super::store::DeleteError;
use crate::button_bar::BarAssignments;
use crate::model::{ButtonBar, ButtonBarId, Session, SessionId};
use crate::storage::{LoadError, Loaded, SingletonStore, TypedStore};

/// A saved session that uses a profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Referrer {
    pub id: SessionId,
    pub name: String,
}

/// Who uses the profiles of a kind, and how to point them somewhere else.
pub trait Usage<P: ProfileKind>: Sized {
    fn open(data_root: &Path) -> io::Result<Self>;

    /// The saved sessions that use `id`, by name. `Err` when a file that could say is unreadable.
    fn users(&self, id: P::Id) -> Result<Vec<Referrer>, DeleteError>;

    /// Points everything that uses `id` at `to` (`None` is "use default"); returns how many
    /// references changed.
    fn reassign(&self, id: P::Id, to: Option<P::Id>) -> Result<usize, DeleteError>;
}

/// Profiles that a field of a saved session points at ([`ProfileKind::referenced_by`]).
pub struct SessionUsage<P> {
    sessions: TypedStore<Session>,
    kind: PhantomData<fn() -> P>,
}

impl<P: ProfileKind> SessionUsage<P> {
    fn referencing(&self, id: P::Id) -> Result<Vec<Session>, DeleteError> {
        let mut found = Vec::new();
        for session_id in self.sessions.list()? {
            let Ok(loaded) = self.sessions.load(session_id) else {
                return Err(DeleteError::SessionsUnreadable);
            };
            let session = loaded.into_value();
            if P::referenced_by(&session) == Some(id) {
                found.push(session);
            }
        }
        found.sort_by_cached_key(|session| session.name.to_lowercase());
        Ok(found)
    }
}

impl<P: ProfileKind> Usage<P> for SessionUsage<P> {
    fn open(data_root: &Path) -> io::Result<Self> {
        Ok(Self {
            sessions: TypedStore::open(data_root, MAX_BACKUPS)?,
            kind: PhantomData,
        })
    }

    fn users(&self, id: P::Id) -> Result<Vec<Referrer>, DeleteError> {
        Ok(self
            .referencing(id)?
            .into_iter()
            .map(|session| Referrer {
                id: session.id,
                name: session.name,
            })
            .collect())
    }

    fn reassign(&self, id: P::Id, to: Option<P::Id>) -> Result<usize, DeleteError> {
        let mut changed = 0;
        for mut session in self.referencing(id)? {
            if P::reassign(&mut session, to) {
                self.sessions.save(&session)?;
                changed += 1;
            }
        }
        Ok(changed)
    }
}

/// The sessions that have a bar as their override in the bar assignments. Overrides of sessions
/// that no longer exist are not users, but are reassigned all the same.
pub struct BarUsage {
    sessions: TypedStore<Session>,
    assignments: SingletonStore<BarAssignments>,
}

impl BarUsage {
    fn overrides_of(&self, id: ButtonBarId) -> Result<Vec<SessionId>, DeleteError> {
        let assignments = match self.assignments.load() {
            Ok(loaded) => loaded.into_value(),
            Err(LoadError::NotFound(_)) => return Ok(Vec::new()),
            Err(err) => return Err(err.into()),
        };
        Ok(assignments
            .overrides
            .iter()
            .filter(|entry| entry.bar == id)
            .map(|entry| entry.session)
            .collect())
    }
}

impl Usage<ButtonBar> for BarUsage {
    fn open(data_root: &Path) -> io::Result<Self> {
        Ok(Self {
            sessions: TypedStore::open(data_root, MAX_BACKUPS)?,
            assignments: SingletonStore::open(data_root, BarAssignments::FILE_NAME, MAX_BACKUPS)?,
        })
    }

    fn users(&self, id: ButtonBarId) -> Result<Vec<Referrer>, DeleteError> {
        let mut found = Vec::new();
        for session in self.overrides_of(id)? {
            match self.sessions.load(session) {
                Ok(loaded) => found.push(Referrer {
                    id: session,
                    name: loaded.into_value().name,
                }),
                Err(LoadError::NotFound(_)) => {}
                Err(_) => return Err(DeleteError::SessionsUnreadable),
            }
        }
        found.sort_by_cached_key(|referrer| referrer.name.to_lowercase());
        Ok(found)
    }

    fn reassign(&self, id: ButtonBarId, to: Option<ButtonBarId>) -> Result<usize, DeleteError> {
        if self.overrides_of(id)?.is_empty() {
            return Ok(0);
        }
        // Re-read under the store's lock, so a change another process made meanwhile is kept.
        self.assignments.update(|stored| {
            let mut next = stored
                .map(Loaded::into_value)
                .unwrap_or_else(BarAssignments::new);
            let changed = next
                .overrides
                .iter()
                .filter(|entry| entry.bar == id)
                .count();
            match to {
                Some(bar) => next
                    .overrides
                    .iter_mut()
                    .filter(|entry| entry.bar == id)
                    .for_each(|entry| entry.bar = bar),
                None => next.overrides.retain(|entry| entry.bar != id),
            }
            Ok::<_, DeleteError>((next, changed))
        })
    }
}
