//! The profile store of one kind ([`ProfileStore`]), its delete guard and the rules a profile has
//! to meet before it is saved.
//!
//! The delete guard lives here, not in a view: [`ProfileStore::delete`] asks the kind's
//! [`Usage`] who uses the profile *now* (the saved sessions that point at it, or for a bar the
//! sessions that have it as their override) and refuses to remove it while someone does, unless
//! the caller names what those sessions use instead. A session file that cannot be read stops
//! the delete too, since it might be the one that points at the profile.

use std::io;
use std::path::Path;

use super::MAX_BACKUPS;
use super::defaults::DefaultsError;
use super::kind::ProfileKind;
use super::usage::{Referrer, Usage};
use crate::storage::{LoadError, StoreError, TypedStore};

/// Longest profile name, in characters.
pub const MAX_NAME_CHARS: usize = 80;

/// A stored profile as the list shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileEntry<Id> {
    pub id: Id,
    pub name: String,
    /// Ships with the app: read-only, and not counted by the name check.
    pub builtin: bool,
}

/// Why a profile name is not acceptable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameProblem {
    Empty,
    TooLong,
    /// Another profile of the type has this name, ignoring case.
    Taken,
}

/// What is wrong with `name` as the name of profile `own` among `entries`, comparing the trimmed
/// name and ignoring case. Built-in entries are not compared.
pub fn check_name<Id: PartialEq>(
    name: &str,
    own: Id,
    entries: &[ProfileEntry<Id>],
) -> Result<(), NameProblem> {
    let name = name.trim();
    if name.is_empty() {
        return Err(NameProblem::Empty);
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(NameProblem::TooLong);
    }
    let lowered = name.to_lowercase();
    if entries
        .iter()
        .any(|entry| !entry.builtin && entry.id != own && entry.name.to_lowercase() == lowered)
    {
        return Err(NameProblem::Taken);
    }
    Ok(())
}

/// The check of what a profile holds, made before it is saved. The profile types differ in what
/// they can get wrong (SSH algorithm names, highlight regexes), so each caller supplies the
/// check for the type; [`AcceptAll`] is for a type with nothing to check.
pub trait ProfileValidator<P> {
    /// Every problem with `profile`, already worded for the user.
    fn validate(&self, profile: &P) -> Result<(), Vec<String>>;
}

/// The validator of a profile type that has nothing to check.
pub struct AcceptAll;

impl<P> ProfileValidator<P> for AcceptAll {
    fn validate(&self, _: &P) -> Result<(), Vec<String>> {
        Ok(())
    }
}

/// Why a profile was not saved.
#[derive(Debug, PartialEq, Eq)]
pub enum SaveError {
    Name(NameProblem),
    /// The profile is a built-in, which cannot be saved over.
    BuiltIn,
    /// The validator found these problems.
    Invalid(Vec<String>),
    Failed(String),
}

impl From<StoreError> for SaveError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::BuiltIn => Self::BuiltIn,
            other => Self::Failed(other.to_string()),
        }
    }
}

impl From<io::Error> for SaveError {
    fn from(err: io::Error) -> Self {
        Self::Failed(err.to_string())
    }
}

/// Why a delete did not happen.
#[derive(Debug, PartialEq, Eq)]
pub enum DeleteError {
    /// The profile is a built-in, which cannot be deleted.
    BuiltIn,
    /// These sessions use the profile and no replacement was named.
    Referenced(Vec<Referrer>),
    /// The replacement is the profile being deleted, or no longer exists.
    ReplacementInvalid,
    /// A session file could not be read, so whether it uses the profile is unknown.
    SessionsUnreadable,
    Failed(String),
}

impl From<StoreError> for DeleteError {
    fn from(err: StoreError) -> Self {
        Self::Failed(err.to_string())
    }
}

impl From<io::Error> for DeleteError {
    fn from(err: io::Error) -> Self {
        Self::Failed(err.to_string())
    }
}

impl From<LoadError> for DeleteError {
    fn from(err: LoadError) -> Self {
        Self::Failed(err.to_string())
    }
}

/// What a delete did besides removing the profile.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeleteOutcome {
    /// How many references to the profile were pointed somewhere else first.
    pub reassigned: usize,
    pub default: DefaultChange,
}

/// What a delete did to the default of the profile's type.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum DefaultChange {
    /// The deleted profile was not the default.
    #[default]
    Kept,
    /// The deleted profile was the default; there is none now.
    Cleared,
    /// The deleted profile was the default and the default could not be cleared.
    Failed(DefaultsError),
}

/// The profile store of one kind, and the [`Usage`] the delete guard reads.
pub struct ProfileStore<P: ProfileKind> {
    profiles: TypedStore<P>,
    usage: P::Usage,
}

impl<P: ProfileKind> ProfileStore<P> {
    /// Opens (creating if needed) the stores under `data_root`.
    pub fn open(data_root: &Path) -> io::Result<Self> {
        Ok(Self {
            profiles: TypedStore::open(data_root, MAX_BACKUPS)?,
            usage: <P::Usage as Usage<P>>::open(data_root)?,
        })
    }

    /// Every readable profile and every built-in, sorted by name (a stored profile before a
    /// built-in of the same name). A file that cannot be read is left out.
    pub fn list(&self) -> io::Result<Vec<ProfileEntry<P::Id>>> {
        let mut entries = Vec::new();
        for id in self.profiles.list()? {
            if P::is_builtin(id) {
                tracing::warn!("a stored profile file uses a built-in profile's id and is ignored");
                continue;
            }
            match self.profiles.load(id) {
                Ok(loaded) => entries.push(ProfileEntry {
                    id,
                    name: loaded.value().name().to_owned(),
                    builtin: false,
                }),
                Err(err) => tracing::warn!(error = %err, "a profile file could not be read"),
            }
        }
        entries.extend(P::builtins().iter().map(|profile| ProfileEntry {
            id: profile.id(),
            name: profile.name().to_owned(),
            builtin: true,
        }));
        entries.sort_by_cached_key(|entry| entry.name.to_lowercase());
        Ok(entries)
    }

    /// Profile `id`; a built-in wins over a stored file that uses its id.
    pub fn load(&self, id: P::Id) -> Result<P, LoadError> {
        match P::builtin(id) {
            Some(builtin) => Ok(builtin),
            None => self.profiles.load(id).map(|loaded| loaded.into_value()),
        }
    }

    pub fn save(&self, profile: &P) -> Result<(), StoreError> {
        if P::is_builtin(profile.id()) {
            return Err(StoreError::BuiltIn);
        }
        self.profiles.save(profile)
    }

    /// Saves `profile` once its name is acceptable among the stored profiles ([`check_name`])
    /// and `validator` has nothing to say about what it holds. Nothing is written otherwise.
    pub fn save_validated(
        &self,
        profile: &P,
        validator: &dyn ProfileValidator<P>,
    ) -> Result<(), SaveError> {
        if P::is_builtin(profile.id()) {
            return Err(SaveError::BuiltIn);
        }
        check_name(profile.name(), profile.id(), &self.list()?).map_err(SaveError::Name)?;
        validator.validate(profile).map_err(SaveError::Invalid)?;
        self.save(profile)?;
        Ok(())
    }

    /// The saved sessions that use `id`, by name, without changing anything. `Err` when a
    /// session file cannot be read.
    pub fn referrers(&self, id: P::Id) -> Result<Vec<Referrer>, DeleteError> {
        self.usage.users(id)
    }

    /// Deletes profile `id`.
    ///
    /// While saved sessions use it this refuses with [`DeleteError::Referenced`], unless
    /// `reassign` says what they use instead (`Some(None)` is "use default"): then each of them
    /// is pointed there first and the profile is removed last, so a failure part way leaves
    /// every session with a profile that exists and the delete can simply be retried.
    pub fn delete(
        &self,
        id: P::Id,
        reassign: Option<Option<P::Id>>,
    ) -> Result<DeleteOutcome, DeleteError> {
        if P::is_builtin(id) {
            return Err(DeleteError::BuiltIn);
        }
        let users = self.usage.users(id)?;
        let mut to = None;
        if !users.is_empty() {
            let Some(choice) = reassign else {
                return Err(DeleteError::Referenced(users));
            };
            if let Some(target) = choice
                && (target == id || self.load(target).is_err())
            {
                return Err(DeleteError::ReplacementInvalid);
            }
            to = choice;
        }
        // Also with no users, so a stale reference (a bar override of a deleted session) goes.
        let reassigned = self.usage.reassign(id, to)?;
        self.profiles.delete(id)?;
        Ok(DeleteOutcome {
            reassigned,
            default: DefaultChange::Kept,
        })
    }
}
