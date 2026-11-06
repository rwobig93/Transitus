//! On-disk TOML storage for the domain-model types: one file per entity
//! under a typed directory (`sessions/<uuid>.toml`,
//! `profiles/color/<uuid>.toml`, ...) rather than one monolithic file, so
//! version control and manual inspection stay practical. Every write goes
//! through [`atomic_write::AtomicWriter`] (crash-safe temp-file-plus-rename)
//! and [`backup::BackupRotator`] (rotating pre-write backups), guarded by
//! [`lock::FileLock`] so the GUI and headless CLI never corrupt each
//! other's writes. See [`store::TypedStore`] and [`store::SingletonStore`]
//! for the load/save API consumers use.

mod atomic_write;
mod backup;
mod lock;
mod migration;
mod pins;
mod store;
mod watch;

pub use atomic_write::{AtomicWriteError, AtomicWriter};
pub use backup::BackupRotator;
pub use lock::{FileLock, LockError};
pub use migration::{MigrationError, Migrator};
pub use pins::{
    EndpointPinFile, EndpointPinStore, Fingerprint, MemoryEndpointPins, PinFile, PinFileError,
    ServerPinLine,
};
pub use store::{
    LoadError, Loaded, SingletonStore, StoreError, StoredEntity, TypedStore, Versioned,
};
pub use watch::{StoreChange, StoreWatcher};

use std::io;
use std::path::Path;

/// Creates `path` (if missing) and restricts it to the current user: `0700`
/// on unix via `DirBuilder`, applied atomically at creation time to avoid a
/// window with default (umask) permissions. Windows has no directory-mode
/// equivalent; per-user isolation there relies on the inherited ACL of the
/// OS user-data directories (`%APPDATA%`/`%LOCALAPPDATA%`), which are
/// already restricted to the owning user account. Reused by the settings layer (settings
/// directory) and vault directory for the same convention.
pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::fs::DirBuilder;
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        if !path.exists() {
            DirBuilder::new().recursive(true).mode(0o700).create(path)?;
        } else {
            let mut perms = std::fs::metadata(path)?.permissions();
            perms.set_mode(0o700);
            std::fs::set_permissions(path, perms)?;
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn ensure_private_dir_sets_owner_only_permissions() {
        let root = tempfile::tempdir().expect("tempdir");
        let target = root.path().join("nested").join("store");

        ensure_private_dir(&target).expect("create");

        let mode = std::fs::metadata(&target)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }
}
