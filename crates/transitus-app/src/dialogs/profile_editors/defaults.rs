//! Which profile of each type is the default, the one a session that says "use default" gets.
//!
//! # Model gap
//!
//! `transitus_core::settings::UserSettings` has no default-profile fields yet, and this item may
//! not change the core crate. The shell therefore talks to [`DefaultProfiles`], a two-method
//! trait, and [`FileDefaults`] keeps the choice in `profiles/defaults.toml` through 2-2's
//! `SingletonStore`. When `UserSettings` gains the fields, implement [`DefaultProfiles`] over
//! it and construct that in `Env::open` (`shell.rs`) instead of [`FileDefaults`]: nothing else
//! changes. Whatever reads "use default" at connect time (`transitus_core::model::resolve`
//! callers) has to read the same source.
//!
//! The shell does not name [`DefaultProfiles`] but [`DefaultFor`], the default of one type, which
//! [`ProfileKind::Defaults`] picks per type: [`FileDefaults`] for the profiles above, and
//! [`BarDefaults`] for button bars, whose default is `BarAssignments::default_bar`.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use transitus_core::button_bar::BarAssignments;
use transitus_core::model::{
    ButtonBar, ButtonBarId, ColorProfileId, HighlightProfileId, KeepaliveProfileId,
    SshConfigProfileId,
};
use transitus_core::storage::{LoadError, SingletonStore, StoreError, Versioned};

use super::kind::ProfileKind;

const FILE_NAME: &str = "defaults.toml";
const MAX_BACKUPS: usize = 5;

/// The saved defaults, one optional profile id per type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileDefaults {
    pub color: Option<ColorProfileId>,
    pub highlight: Option<HighlightProfileId>,
    pub keepalive: Option<KeepaliveProfileId>,
    pub ssh_config: Option<SshConfigProfileId>,
    pub schema_version: u32,
}

impl ProfileDefaults {
    pub const SCHEMA_VERSION: u32 = 1;
}

impl Default for ProfileDefaults {
    fn default() -> Self {
        Self {
            color: None,
            highlight: None,
            keepalive: None,
            ssh_config: None,
            schema_version: Self::SCHEMA_VERSION,
        }
    }
}

impl Versioned for ProfileDefaults {
    const SCHEMA_VERSION: u32 = ProfileDefaults::SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// Where the default of each profile type is read and written.
pub trait DefaultProfiles {
    /// The default profile of type `P`, if one is set.
    fn default_id<P: ProfileKind>(&self) -> Option<P::Id>;

    /// Makes `id` the default of type `P`; `None` leaves no default.
    fn set_default<P: ProfileKind>(&mut self, id: Option<P::Id>) -> Result<(), DefaultsError>;
}

/// Why a default could not be saved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefaultsError(pub String);

impl From<StoreError> for DefaultsError {
    fn from(err: StoreError) -> Self {
        Self(err.to_string())
    }
}

impl From<LoadError> for DefaultsError {
    fn from(err: LoadError) -> Self {
        Self(err.to_string())
    }
}

/// [`DefaultProfiles`] over `<data dir>/profiles/defaults.toml`.
pub struct FileDefaults {
    store: SingletonStore<ProfileDefaults>,
    current: ProfileDefaults,
}

impl FileDefaults {
    /// Opens the file and reads it. A missing file means no defaults; one that cannot be read
    /// (and has no usable backup) is logged and treated the same, and the next change replaces it.
    pub fn open(data_root: &Path) -> io::Result<Self> {
        let store = SingletonStore::open(&data_root.join("profiles"), FILE_NAME, MAX_BACKUPS)?;
        let current = match store.load() {
            Ok(loaded) => loaded.into_value(),
            Err(LoadError::NotFound(_)) => ProfileDefaults::default(),
            Err(err) => {
                tracing::warn!(error = %err, "the default profiles file could not be read");
                ProfileDefaults::default()
            }
        };
        Ok(Self { store, current })
    }
}

impl DefaultProfiles for FileDefaults {
    fn default_id<P: ProfileKind>(&self) -> Option<P::Id> {
        P::default_of(&self.current)
    }

    fn set_default<P: ProfileKind>(&mut self, id: Option<P::Id>) -> Result<(), DefaultsError> {
        // Re-read under the store's lock, so a change another process made to a different type
        // is kept.
        let next = self.store.update(|stored| {
            let mut next = stored
                .map(transitus_core::storage::Loaded::into_value)
                .unwrap_or_default();
            P::set_default_of(&mut next, id);
            Ok::<_, DefaultsError>((next.clone(), next))
        });
        self.current = match next {
            Ok(next) => next,
            // A damaged file with no backup cannot be merged with; write over it.
            Err(_) => {
                let mut next = self.current.clone();
                P::set_default_of(&mut next, id);
                self.store.save(&next)?;
                next
            }
        };
        Ok(())
    }
}

/// The default of one profile type, as the shell reads and writes it. [`FileDefaults`] serves
/// every type that keeps its default in `defaults.toml`; a type that keeps it elsewhere has its
/// own source ([`BarDefaults`]), chosen by [`ProfileKind::Defaults`].
pub trait DefaultFor<P: ProfileKind>: Sized {
    fn open_for(data_root: &Path) -> io::Result<Self>;

    fn get(&self) -> Option<P::Id>;

    /// Makes `id` the default; `None` leaves no default.
    fn set(&mut self, id: Option<P::Id>) -> Result<(), DefaultsError>;
}

impl<P: ProfileKind> DefaultFor<P> for FileDefaults {
    fn open_for(data_root: &Path) -> io::Result<Self> {
        Self::open(data_root)
    }

    fn get(&self) -> Option<P::Id> {
        self.default_id::<P>()
    }

    fn set(&mut self, id: Option<P::Id>) -> Result<(), DefaultsError> {
        self.set_default::<P>(id)
    }
}

/// The default button bar, which lives in the bar assignments next to the per-session overrides
/// (the button bar panel reads it from there), not in `defaults.toml`.
pub struct BarDefaults {
    store: SingletonStore<BarAssignments>,
}

impl DefaultFor<ButtonBar> for BarDefaults {
    fn open_for(data_root: &Path) -> io::Result<Self> {
        Ok(Self {
            store: SingletonStore::open(data_root, BarAssignments::FILE_NAME, MAX_BACKUPS)?,
        })
    }

    fn get(&self) -> Option<ButtonBarId> {
        // Read each time: the panel or another process may have changed it since the dialog opened.
        match self.store.load() {
            Ok(loaded) => loaded.value().default_bar,
            Err(LoadError::NotFound(_)) => None,
            Err(err) => {
                tracing::warn!(error = %err, "the default button bar could not be read");
                None
            }
        }
    }

    fn set(&mut self, id: Option<ButtonBarId>) -> Result<(), DefaultsError> {
        // Re-read under the store's lock, so the overrides saved meanwhile are kept.
        self.store.update(|stored| {
            let mut next = stored
                .map(transitus_core::storage::Loaded::into_value)
                .unwrap_or_else(BarAssignments::new);
            next.default_bar = id;
            Ok::<_, DefaultsError>((next, ()))
        })
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{ColorProfile, KeepaliveProfile};

    use super::*;

    #[test]
    fn no_file_means_no_defaults() {
        let dir = tempfile::tempdir().expect("tempdir");

        let defaults = FileDefaults::open(dir.path()).expect("open");

        assert_eq!(defaults.default_id::<ColorProfile>(), None);
    }

    #[test]
    fn a_default_is_saved_and_read_back_by_a_new_instance() {
        let dir = tempfile::tempdir().expect("tempdir");
        let id = ColorProfileId::random();
        let mut defaults = FileDefaults::open(dir.path()).expect("open");

        defaults.set_default::<ColorProfile>(Some(id)).expect("set");

        assert_eq!(defaults.default_id::<ColorProfile>(), Some(id));
        let again = FileDefaults::open(dir.path()).expect("reopen");
        assert_eq!(again.default_id::<ColorProfile>(), Some(id));
        assert_eq!(again.default_id::<KeepaliveProfile>(), None, "per type");
    }

    #[test]
    fn clearing_a_default_leaves_the_others() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (color, keepalive) = (ColorProfileId::random(), KeepaliveProfileId::random());
        let mut defaults = FileDefaults::open(dir.path()).expect("open");
        defaults
            .set_default::<ColorProfile>(Some(color))
            .expect("set");
        defaults
            .set_default::<KeepaliveProfile>(Some(keepalive))
            .expect("set");

        defaults.set_default::<ColorProfile>(None).expect("clear");

        let again = FileDefaults::open(dir.path()).expect("reopen");
        assert_eq!(again.default_id::<ColorProfile>(), None);
        assert_eq!(again.default_id::<KeepaliveProfile>(), Some(keepalive));
    }

    #[test]
    fn a_change_from_another_instance_to_another_type_is_not_lost() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut first = FileDefaults::open(dir.path()).expect("open");
        let mut second = FileDefaults::open(dir.path()).expect("open");
        let keepalive = KeepaliveProfileId::random();
        second
            .set_default::<KeepaliveProfile>(Some(keepalive))
            .expect("set");

        first
            .set_default::<ColorProfile>(Some(ColorProfileId::random()))
            .expect("set");

        let again = FileDefaults::open(dir.path()).expect("reopen");
        assert_eq!(again.default_id::<KeepaliveProfile>(), Some(keepalive));
    }

    #[test]
    fn a_damaged_file_is_replaced_by_the_next_change() {
        let dir = tempfile::tempdir().expect("tempdir");
        let profiles = dir.path().join("profiles");
        std::fs::create_dir_all(&profiles).expect("mkdir");
        std::fs::write(profiles.join(FILE_NAME), "{{ broken").expect("write");
        let mut defaults = FileDefaults::open(dir.path()).expect("open");
        assert_eq!(defaults.default_id::<ColorProfile>(), None);
        let id = ColorProfileId::random();

        defaults.set_default::<ColorProfile>(Some(id)).expect("set");

        let again = FileDefaults::open(dir.path()).expect("reopen");
        assert_eq!(again.default_id::<ColorProfile>(), Some(id));
    }
}
