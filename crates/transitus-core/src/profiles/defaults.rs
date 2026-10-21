//! Which profile of each type is the default.
//!
//! # Where the defaults are kept
//!
//! The editors and the API name [`DefaultFor`], the default of one type, which
//! [`ProfileKind::Defaults`] picks per type: [`BarDefaults`] for button bars, whose default is
//! `BarAssignments::default_bar`, the protocol default pointers for the protocol profile kinds
//! (`protocol::ProtocolDefaultsStore`), and [`InProtocolProfiles`] for the color, highlight,
//! keepalive and SSH algorithm profiles, whose default is a unit of the protocol default profiles.
//!
//! Older builds kept those four defaults in `profiles/defaults.toml` ([`ProfileDefaults`]). The
//! file stays as it is for them; only the one-time migration reads it, to carry the ids into the
//! protocol default profiles.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::MAX_BACKUPS;
use super::kind::ProfileKind;
use crate::button_bar::BarAssignments;
use crate::model::{
    ButtonBar, ButtonBarId, ColorProfileId, HighlightProfileId, KeepaliveProfileId,
    SshConfigProfileId,
};
use crate::storage::{LoadError, Loaded, SingletonStore, StoreError, Versioned};

const FILE_NAME: &str = "defaults.toml";

/// `profiles/defaults.toml` as older builds wrote it: one optional profile id per type.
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

    /// The file under `data_root`, read and never written. A missing file means no defaults, and
    /// so does one that cannot be read and has no usable backup (logged), as it did for the
    /// builds that wrote it.
    pub(crate) fn read(data_root: &Path) -> io::Result<Self> {
        let store =
            SingletonStore::<Self>::open(&data_root.join("profiles"), FILE_NAME, MAX_BACKUPS)?;
        Ok(match store.load() {
            Ok(loaded) => loaded.into_value(),
            Err(LoadError::NotFound(_)) => Self::default(),
            Err(err) => {
                tracing::warn!(error = %err, "the older default profiles could not be read");
                Self::default()
            }
        })
    }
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

/// The default of one profile type, as the shell reads and writes it, chosen by
/// [`ProfileKind::Defaults`].
pub trait DefaultFor<P: ProfileKind>: Sized {
    /// Whether the type has a default of its own; the editors and the API offer one only then.
    const KEPT: bool = true;

    fn open_for(data_root: &Path) -> io::Result<Self>;

    fn get(&self) -> Option<P::Id>;

    /// Makes `id` the default; `None` leaves no default.
    fn set(&mut self, id: Option<P::Id>) -> Result<(), DefaultsError>;
}

/// The default of a type that has none of its own: the protocol default profiles name a profile
/// of the type in one of their units ([`ProfileKind::DEFAULT_IN`]). Reads no default and refuses
/// to set one.
pub struct InProtocolProfiles;

impl<P: ProfileKind> DefaultFor<P> for InProtocolProfiles {
    const KEPT: bool = false;

    fn open_for(_: &Path) -> io::Result<Self> {
        Ok(Self)
    }

    fn get(&self) -> Option<P::Id> {
        None
    }

    fn set(&mut self, _: Option<P::Id>) -> Result<(), DefaultsError> {
        Err(DefaultsError(
            "the default moved to the protocol default profiles".to_owned(),
        ))
    }
}

/// The default button bar, which lives in the bar assignments next to the per-session overrides
/// (the button bar panel reads it from there).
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
                .map(Loaded::into_value)
                .unwrap_or_else(BarAssignments::new);
            next.default_bar = id;
            Ok::<_, DefaultsError>((next, ()))
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::model::ColorProfile;

    use super::*;

    #[test]
    fn no_file_means_no_defaults() {
        let dir = tempfile::tempdir().expect("tempdir");

        assert_eq!(
            ProfileDefaults::read(dir.path()).expect("read"),
            ProfileDefaults::default()
        );
    }

    #[test]
    fn the_file_of_an_older_build_is_read_and_left_as_it_is() {
        let dir = tempfile::tempdir().expect("tempdir");
        let profiles = dir.path().join("profiles");
        std::fs::create_dir_all(&profiles).expect("mkdir");
        let (color, keepalive) = (ColorProfileId::random(), KeepaliveProfileId::random());
        let text = format!(
            "color = \"{}\"\nkeepalive = \"{}\"\nschema_version = 1\n",
            color.0, keepalive.0
        );
        std::fs::write(profiles.join(FILE_NAME), &text).expect("write");

        let read = ProfileDefaults::read(dir.path()).expect("read");

        assert_eq!((read.color, read.keepalive), (Some(color), Some(keepalive)));
        assert_eq!((read.highlight, read.ssh_config), (None, None));
        let after = std::fs::read_to_string(profiles.join(FILE_NAME)).expect("read back");
        assert_eq!(after, text);
    }

    #[test]
    fn a_damaged_file_means_no_defaults() {
        let dir = tempfile::tempdir().expect("tempdir");
        let profiles = dir.path().join("profiles");
        std::fs::create_dir_all(&profiles).expect("mkdir");
        std::fs::write(profiles.join(FILE_NAME), "{{ broken").expect("write");

        assert_eq!(
            ProfileDefaults::read(dir.path()).expect("read"),
            ProfileDefaults::default()
        );
    }

    #[test]
    fn a_kind_whose_default_is_in_the_protocol_profiles_reads_none_and_refuses_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut defaults =
            <InProtocolProfiles as DefaultFor<ColorProfile>>::open_for(dir.path()).expect("open");

        let set = DefaultFor::<ColorProfile>::set(&mut defaults, Some(ColorProfileId::random()));

        assert!(set.is_err());
        assert_eq!(DefaultFor::<ColorProfile>::get(&defaults), None);
        const { assert!(!<InProtocolProfiles as DefaultFor<ColorProfile>>::KEPT) };
        const { assert!(<BarDefaults as DefaultFor<ButtonBar>>::KEPT) };
        assert!(!dir.path().join("profiles").exists(), "nothing is written");
    }
}
