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
mod file_stamp;
mod lock;
mod migration;
mod pins;
mod store;
mod toml_problem;
mod watch;
#[cfg(windows)]
pub mod windows_acl;

pub use atomic_write::{AtomicWriteError, AtomicWriter, sync_dir};
pub use backup::BackupRotator;
pub use file_stamp::{FileStamp, Volume};
pub use lock::{FileLock, LockError};
pub use migration::{MigrationError, Migrator};
pub use pins::{
    EndpointPinFile, EndpointPinStore, Fingerprint, MemoryEndpointPins, PinFile, PinFileError,
    ServerPinLine,
};
#[cfg(feature = "fuzzing")]
pub use store::fuzzing;
pub use store::{
    LoadError, Loaded, SingletonStore, StoreError, StoredEntity, TypedStore, Versioned,
};
pub(crate) use toml_problem::TomlProblem;
pub use watch::{StoreChange, StoreWatcher};

use std::io;
use std::path::Path;

/// Creates `path` (if missing) and restricts it to the current user. On unix the mode is
/// `0700` via `DirBuilder`, applied atomically at creation time to avoid a window with default
/// (umask) permissions, and an existing folder is set to `0700` too. On Windows every folder
/// this creates gets a protected DACL granting only the current user and SYSTEM, which files
/// and folders below inherit; an existing folder keeps its ACL, and
/// [`writable_by_others`] reports one that other accounts can change. Reused by the settings
/// layer (settings directory) and vault directory for the same convention.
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

    #[cfg(windows)]
    {
        if path.is_dir() {
            return Ok(());
        }
        windows_acl::ProtectedDescriptor::current_user_and_system()?.create_dir_all(path)
    }

    #[cfg(not(any(unix, windows)))]
    {
        std::fs::create_dir_all(path)
    }
}

/// Whether accounts other than the current user can add or change files in the folder `path`,
/// so scripts or settings there could be planted. Unix: the group or other write bit. Windows:
/// an owner or a write-granting allow entry other than the current user, SYSTEM, the
/// administrators or TrustedInstaller (see [`windows_acl::ObjectAccess`]). `false` for a path
/// that is not a folder or whose permissions cannot be read.
pub fn writable_by_others(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .is_ok_and(|meta| meta.is_dir() && meta.permissions().mode() & 0o022 != 0)
    }

    #[cfg(windows)]
    {
        path.is_dir()
            && windows_acl::current_user_sid()
                .and_then(|user| {
                    windows_acl::ObjectAccess::read(path)
                        .map(|access| access.writable_by_others(&user))
                })
                .unwrap_or(false)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        false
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

#[cfg(all(test, windows))]
#[allow(
    clippy::expect_used,
    reason = "test-only helpers outside #[test] functions; a failed setup should abort the test"
)]
mod windows_tests {
    use super::*;
    use windows_acl::{ObjectAccess, ProtectedDescriptor};

    /// A temporary folder that grants Authenticated Users Modify to itself and everything
    /// below, like a folder made directly under `C:\`.
    fn shared_folder() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        let me = windows_acl::current_user_sid().expect("sid");
        ProtectedDescriptor::from_sddl(&format!("D:P(A;OICI;FA;;;{me})(A;OICI;0x1301bf;;;AU)"))
            .expect("descriptor")
            .apply(dir.path())
            .expect("apply");
        dir
    }

    #[test]
    fn ensure_private_dir_creates_owner_only_folders_and_leaves_existing_ones_alone() {
        let shared = shared_folder();
        let target = shared.path().join("nested").join("store");

        ensure_private_dir(&target).expect("create");

        for dir in [shared.path().join("nested"), target] {
            assert!(!writable_by_others(&dir), "{}", dir.display());
            assert!(ObjectAccess::read(&dir).expect("read").is_protected());
        }
        assert!(
            writable_by_others(shared.path()),
            "an existing folder is reported, not rewritten"
        );
    }

    #[test]
    fn a_folder_inheriting_authenticated_users_modify_is_writable_by_others() {
        let shared = shared_folder();
        let inherited = shared.path().join("plain");
        std::fs::create_dir(&inherited).expect("mkdir");

        assert!(writable_by_others(&inherited));
        assert!(!writable_by_others(&shared.path().join("missing")));
    }
}
