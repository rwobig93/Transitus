use std::io;
use std::path::Path;

use transitus_core::model::{
    ButtonBar, ColorProfile, Folder, HighlightProfile, KeepaliveProfile, Session, SshConfigProfile,
};
use transitus_core::storage::TypedStore;

/// The 2-2 entity stores an export reads from and an import writes to, all under one data
/// root. Each write is an atomic temp-file rename with a rotating backup.
pub struct Stores {
    pub(crate) folders: TypedStore<Folder>,
    pub(crate) sessions: TypedStore<Session>,
    pub(crate) color_profiles: TypedStore<ColorProfile>,
    pub(crate) highlight_profiles: TypedStore<HighlightProfile>,
    pub(crate) keepalive_profiles: TypedStore<KeepaliveProfile>,
    pub(crate) ssh_config_profiles: TypedStore<SshConfigProfile>,
    pub(crate) button_bars: TypedStore<ButtonBar>,
}

impl Stores {
    /// Opens (creating if needed) every store under `data_root`, keeping `max_backups`
    /// backups per entity.
    pub fn open(data_root: &Path, max_backups: usize) -> io::Result<Self> {
        Ok(Self {
            folders: TypedStore::open(data_root, max_backups)?,
            sessions: TypedStore::open(data_root, max_backups)?,
            color_profiles: TypedStore::open(data_root, max_backups)?,
            highlight_profiles: TypedStore::open(data_root, max_backups)?,
            keepalive_profiles: TypedStore::open(data_root, max_backups)?,
            ssh_config_profiles: TypedStore::open(data_root, max_backups)?,
            button_bars: TypedStore::open(data_root, max_backups)?,
        })
    }
}
