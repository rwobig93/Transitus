use std::io;
use std::path::{Path, PathBuf};

use transitus_core::button_bar::BarAssignments;
use transitus_core::model::{
    BroadcastGroup, ButtonBar, ColorProfile, Folder, FtpProtocolProfile, HighlightProfile,
    KeepaliveProfile, ProfileProtocol, ProtocolProfileId, RdpProtocolProfile, ScpProtocolProfile,
    SerialProtocolProfile, Session, SftpProtocolProfile, SshConfigProfile, SshProtocolProfile,
    TelnetProtocolProfile, VncProtocolProfile,
};
use transitus_core::profiles::DefaultFor;
use transitus_core::profiles::protocol::{ProtocolDefaultsStore, ProtocolKind};
use transitus_core::storage::{LoadError, SingletonStore, TypedStore};

use crate::error::{ImportError, Result};
use crate::protocol::protocol_kinds;

macro_rules! define_stores {
    ($($field:ident: $ty:ident = $protocol:ident,)*) => {
        /// The 2-2 entity stores an export reads from and an import writes to, all under one data
        /// root. Each write is an atomic temp-file rename with a rotating backup.
        pub struct Stores {
            data_root: PathBuf,
            pub(crate) folders: TypedStore<Folder>,
            pub(crate) sessions: TypedStore<Session>,
            pub(crate) color_profiles: TypedStore<ColorProfile>,
            pub(crate) highlight_profiles: TypedStore<HighlightProfile>,
            pub(crate) keepalive_profiles: TypedStore<KeepaliveProfile>,
            pub(crate) ssh_config_profiles: TypedStore<SshConfigProfile>,
            pub(crate) button_bars: TypedStore<ButtonBar>,
            pub(crate) broadcast_groups: TypedStore<BroadcastGroup>,
            /// The bar overrides and default bar, one file next to the entity folders.
            pub(crate) bar_assignments: SingletonStore<BarAssignments>,
            $(pub(crate) $field: TypedStore<$ty>,)*
        }

        impl Stores {
            /// Opens (creating if needed) every store under `data_root`, keeping `max_backups`
            /// backups per entity.
            pub fn open(data_root: &Path, max_backups: usize) -> io::Result<Self> {
                Ok(Self {
                    data_root: data_root.to_owned(),
                    folders: TypedStore::open(data_root, max_backups)?,
                    sessions: TypedStore::open(data_root, max_backups)?,
                    color_profiles: TypedStore::open(data_root, max_backups)?,
                    highlight_profiles: TypedStore::open(data_root, max_backups)?,
                    keepalive_profiles: TypedStore::open(data_root, max_backups)?,
                    ssh_config_profiles: TypedStore::open(data_root, max_backups)?,
                    button_bars: TypedStore::open(data_root, max_backups)?,
                    broadcast_groups: TypedStore::open(data_root, max_backups)?,
                    bar_assignments: SingletonStore::open(
                        data_root,
                        BarAssignments::FILE_NAME,
                        max_backups,
                    )?,
                    $($field: TypedStore::open(data_root, max_backups)?,)*
                })
            }

            /// The profile that is the default of `protocol` here, if one is set.
            pub(crate) fn default_profile(
                &self,
                protocol: ProfileProtocol,
            ) -> Result<Option<ProtocolProfileId>> {
                Ok(match protocol {
                    $(ProfileProtocol::$protocol => {
                        DefaultFor::<$ty>::get(&self.defaults::<$ty>()?)
                    })*
                    // Local shell profiles do not travel in a bundle yet.
                    ProfileProtocol::LocalShell => None,
                })
            }

            /// Makes `id` the default of `protocol`; `None` leaves it without one.
            pub(crate) fn set_default_profile(
                &self,
                protocol: ProfileProtocol,
                id: Option<ProtocolProfileId>,
            ) -> Result<()> {
                let set = match protocol {
                    $(ProfileProtocol::$protocol => {
                        DefaultFor::<$ty>::set(&mut self.defaults::<$ty>()?, id)
                    })*
                    // Local shell profiles do not travel in a bundle yet.
                    ProfileProtocol::LocalShell => Ok(()),
                };
                set.map_err(|err| ImportError::Invalid(err.0))
            }
        }
    };
}

protocol_kinds!(define_stores);

impl Stores {
    /// The stored bar assignments; `None` before any were saved.
    pub(crate) fn assignments(&self) -> Result<Option<BarAssignments>> {
        match self.bar_assignments.load() {
            Ok(loaded) => Ok(Some(loaded.into_value())),
            Err(LoadError::NotFound(_)) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    fn defaults<P: ProtocolKind>(&self) -> io::Result<ProtocolDefaultsStore> {
        <ProtocolDefaultsStore as DefaultFor<P>>::open_for(&self.data_root)
    }
}
