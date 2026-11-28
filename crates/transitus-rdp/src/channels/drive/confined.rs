//! Server paths resolved inside the shared folder ([`ConfinedRoot`]) and the file operations on
//! what they name ([`Location`]).
//!
//! On Linux and macOS every name is opened relative to a descriptor of the folder, held from
//! the moment it is shared, and no symbolic link is ever followed: the folders on the way are
//! opened with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` where
//! the kernel has it (Linux 5.6+), otherwise one at a time with `O_NOFOLLOW`, and the last name
//! is used through `openat`/`mkdirat`/`unlinkat`/`renameat` on the folder's descriptor with
//! `O_NOFOLLOW`. A local process that swaps a folder for a link while a request is served
//! cannot redirect it. macOS has no `O_PATH`, so the metadata of a name is read by the
//! folder's current path and kept only when it is the entry the descriptor sees.
//!
//! On Windows every name is opened with `NtCreateFile` relative to the handle of the folder
//! before it (`RootDirectory`), starting from a handle of the shared folder held from the
//! moment it is shared, and with `FILE_OPEN_REPARSE_POINT`, so a symbolic link, junction or
//! mount point is opened as itself and refused, never followed. Deleting and renaming go
//! through such handles, so nothing is ever resolved by path after the check.
//!
//! Elsewhere the path is resolved through the filesystem (`canonicalize`) and must still lie
//! inside the folder; the operations then use that path.

use std::fs::Metadata;
use std::io;

use ironrdp_rdpdr::pdu::efs::NtStatus;

use super::volume::VolumeSpace;
use super::{OBJECT_NAME_INVALID, OBJECT_PATH_NOT_FOUND, plain_name, status};

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use self::fd::ConfinedRoot;
#[cfg(windows)]
pub(crate) use self::handle::ConfinedRoot;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) use self::path::ConfinedRoot;

/// One folder entry and its own metadata (a link as a link, never its target).
#[derive(Debug)]
pub(crate) struct Entry {
    pub(crate) name: String,
    pub(crate) meta: Metadata,
}

/// Refuses anything but plain names, so the resolution never depends on the caller's checks:
/// on Windows a relative NT open would otherwise take `name:stream`, `CON` or `name.` as is.
fn plain_names<S: AsRef<str>>(parts: &[S]) -> Result<(), NtStatus> {
    if parts
        .iter()
        .all(|part| plain_name(part.as_ref(), cfg!(windows)))
    {
        Ok(())
    } else {
        Err(status(OBJECT_NAME_INVALID))
    }
}

/// `meta` as found, `None` when nothing is there (anymore): a listed entry removed before its
/// metadata was read is skipped, not a failure of the whole listing. Any other error stays.
fn found(meta: io::Result<Metadata>) -> io::Result<Option<Metadata>> {
    match meta {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// `read`'s metadata of the listed entry `name`, as [`found`] sees it.
#[cfg_attr(not(test), allow(unused_variables))]
fn listed(name: &str, read: impl FnOnce() -> io::Result<Metadata>) -> io::Result<Option<Metadata>> {
    #[cfg(test)]
    if let Some(kind) = MetadataFault::of(name) {
        return found(Err(kind.into()));
    }
    found(read())
}

#[cfg(test)]
thread_local! {
    static METADATA_FAULT: std::cell::RefCell<Option<(String, io::ErrorKind)>> =
        const { std::cell::RefCell::new(None) };
}

/// Makes the metadata read of one listed entry fail on this thread, on every implementation,
/// until the value is dropped.
#[cfg(test)]
pub(super) struct MetadataFault;

#[cfg(test)]
impl MetadataFault {
    pub(super) fn inject(name: &str, kind: io::ErrorKind) -> Self {
        METADATA_FAULT.with_borrow_mut(|slot| *slot = Some((name.to_owned(), kind)));
        Self
    }

    fn of(name: &str) -> Option<io::ErrorKind> {
        METADATA_FAULT.with_borrow(|slot| {
            slot.as_ref()
                .filter(|(faulty, _)| faulty == name)
                .map(|(_, kind)| *kind)
        })
    }
}

#[cfg(test)]
impl Drop for MetadataFault {
    fn drop(&mut self) {
        METADATA_FAULT.with_borrow_mut(|slot| *slot = None);
    }
}

#[cfg(test)]
thread_local! {
    static BEFORE_RENAME: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs `hook` once, on this thread, between the checks of the next rename and the rename.
#[cfg(test)]
pub(super) fn before_next_rename(hook: impl FnOnce() + 'static) {
    BEFORE_RENAME.with_borrow_mut(|slot| *slot = Some(Box::new(hook)));
}

fn before_rename() {
    #[cfg(test)]
    if let Some(hook) = BEFORE_RENAME.with_borrow_mut(Option::take) {
        hook();
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod fd {
    use std::fs::{File, Metadata};
    use std::io;
    use std::os::fd::{AsFd, OwnedFd};
    use std::path::{Path, PathBuf};
    #[cfg(target_os = "linux")]
    use std::sync::atomic::{AtomicBool, Ordering};

    use ironrdp_rdpdr::pdu::efs::NtStatus;
    #[cfg(target_os = "linux")]
    use rustix::fs::ResolveFlags;
    use rustix::fs::{AtFlags, Dir, Mode, OFlags, RenameFlags};
    use rustix::io::Errno;

    use super::{
        Entry, OBJECT_PATH_NOT_FOUND, VolumeSpace, before_rename, found, listed, plain_names,
        status,
    };

    /// How every folder is opened: never through a link (`ENOTDIR` for a link as the last
    /// name, `ELOOP` before it), never inherited by child processes.
    const FOLDER: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    /// The modes `std` creates files and folders with (before the umask).
    const FILE_MODE: Mode = Mode::from_bits_truncate(0o666);
    const FOLDER_MODE: Mode = Mode::from_bits_truncate(0o777);

    /// The shared folder, held open: every server path is resolved beneath it.
    #[derive(Debug)]
    pub(crate) struct ConfinedRoot {
        path: PathBuf,
        dir: OwnedFd,
        /// Cleared when the kernel refuses `openat2`; the folders are then walked one by one.
        #[cfg(target_os = "linux")]
        openat2: AtomicBool,
    }

    /// What a server path names: the shared folder itself, or a name (existing or not) in one
    /// of its folders, which is held open.
    #[derive(Debug)]
    pub(crate) struct Location {
        parent: File,
        /// `None` for the shared folder itself (`parent` is then the folder).
        name: Option<String>,
    }

    impl ConfinedRoot {
        /// Opens `path`, the canonical shared folder.
        pub(crate) fn open(path: PathBuf) -> io::Result<Self> {
            let dir = rustix::fs::open(&path, FOLDER, Mode::empty())?;
            Ok(Self {
                path,
                dir,
                #[cfg(target_os = "linux")]
                openat2: AtomicBool::new(true),
            })
        }

        pub(crate) fn path(&self) -> &Path {
            &self.path
        }

        /// The space of the volume the held folder is on (`fstatvfs`, no path involved).
        pub(crate) fn volume_space(&self) -> Option<VolumeSpace> {
            let stat = rustix::fs::fstatvfs(&self.dir).ok()?;
            VolumeSpace::probed(
                stat.f_blocks.saturating_mul(stat.f_frsize),
                stat.f_bavail.saturating_mul(stat.f_frsize),
            )
        }

        /// Where the plain names `parts` lead. A link anywhere before the last name is
        /// `STATUS_ACCESS_DENIED`, a missing folder `STATUS_OBJECT_PATH_NOT_FOUND`.
        pub(crate) fn locate<S: AsRef<str>>(&self, parts: &[S]) -> Result<Location, NtStatus> {
            plain_names(parts)?;
            let (name, parents) = match parts.split_last() {
                Some((last, parents)) => (Some(last.as_ref().to_owned()), parents),
                None => (None, parts),
            };
            let parent = self.folder(parents).map_err(|errno| {
                if errno == Errno::NOENT {
                    status(OBJECT_PATH_NOT_FOUND)
                } else {
                    NtStatus::ACCESS_DENIED
                }
            })?;
            Ok(Location {
                parent: File::from(parent),
                name,
            })
        }

        /// The folder `parts` names, opened without following a link anywhere on the way.
        fn folder<S: AsRef<str>>(&self, parts: &[S]) -> rustix::io::Result<OwnedFd> {
            let Some((first, rest)) = parts.split_first() else {
                return rustix::fs::openat(&self.dir, ".", FOLDER, Mode::empty());
            };
            #[cfg(target_os = "linux")]
            if self.openat2.load(Ordering::Relaxed) {
                let path = parts
                    .iter()
                    .map(AsRef::as_ref)
                    .collect::<Vec<&str>>()
                    .join("/");
                let resolve =
                    ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
                match rustix::fs::openat2(&self.dir, path, FOLDER, Mode::empty(), resolve) {
                    // Before Linux 5.6, or hidden by a seccomp filter.
                    Err(Errno::NOSYS | Errno::PERM) => self.openat2.store(false, Ordering::Relaxed),
                    result => return result,
                }
            }
            let mut folder = rustix::fs::openat(&self.dir, first.as_ref(), FOLDER, Mode::empty())?;
            for part in rest {
                folder = rustix::fs::openat(&folder, part.as_ref(), FOLDER, Mode::empty())?;
            }
            Ok(folder)
        }

        /// Resolves by walking the folders one by one from now on, as without `openat2` (and
        /// always on macOS).
        #[cfg(test)]
        pub(crate) fn walk_only(&self) {
            #[cfg(target_os = "linux")]
            self.openat2.store(false, Ordering::Relaxed);
        }
    }

    impl Location {
        pub(crate) fn is_root(&self) -> bool {
            self.name.is_none()
        }

        fn name(&self) -> io::Result<&str> {
            self.name
                .as_deref()
                .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
        }

        /// The metadata of what is there, `None` when nothing is; a link is
        /// `STATUS_ACCESS_DENIED`, wherever it points.
        pub(crate) fn metadata(&self) -> Result<Option<Metadata>, NtStatus> {
            let meta = match &self.name {
                Some(name) => own_metadata(&self.parent, name),
                None => self.parent.metadata(),
            };
            match meta {
                Ok(meta) if meta.is_symlink() => Err(NtStatus::ACCESS_DENIED),
                Ok(meta) => Ok(Some(meta)),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(_) => Err(NtStatus::ACCESS_DENIED),
            }
        }

        /// Opens the existing file for reading, and writing when `write`, emptied when
        /// `truncate`.
        pub(crate) fn open_file(&self, write: bool, truncate: bool) -> io::Result<File> {
            let mut flags = if write { OFlags::RDWR } else { OFlags::RDONLY };
            if truncate {
                flags |= OFlags::TRUNC;
            }
            self.open(flags)
        }

        /// Creates the file, which must not exist yet, for reading and writing.
        pub(crate) fn create_file(&self) -> io::Result<File> {
            self.open(OFlags::RDWR | OFlags::CREATE | OFlags::EXCL)
        }

        /// Opens a regular file only: `O_NONBLOCK` keeps a FIFO from blocking the session
        /// until a writer appears, and it and devices are then refused.
        fn open(&self, flags: OFlags) -> io::Result<File> {
            let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let name = self.name()?;
            let fd = rustix::fs::openat(&self.parent, name, flags | OFlags::NONBLOCK, FILE_MODE)
                .map_err(refused)?;
            let file = File::from(fd);
            if !file.metadata()?.is_file() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let status = rustix::fs::fcntl_getfl(&file)?;
            rustix::fs::fcntl_setfl(&file, status.difference(OFlags::NONBLOCK))?;
            Ok(file)
        }

        pub(crate) fn create_dir(&self) -> io::Result<()> {
            rustix::fs::mkdirat(&self.parent, self.name()?, FOLDER_MODE).map_err(refused)
        }

        /// Removes the file, or the empty folder when `dir`; never the shared folder.
        pub(crate) fn remove(&self, dir: bool) -> io::Result<()> {
            let flags = if dir {
                AtFlags::REMOVEDIR
            } else {
                AtFlags::empty()
            };
            rustix::fs::unlinkat(&self.parent, self.name()?, flags).map_err(refused)
        }

        /// Moves what is here to `to`, replacing a file there only when `replace`; never the
        /// shared folder. Otherwise an existing `to` is `AlreadyExists`, refused by the kernel
        /// in the rename itself (`RENAME_NOREPLACE`) where it can.
        pub(crate) fn rename_to(&self, to: &Self, replace: bool) -> io::Result<()> {
            let (name, to_name) = (self.name()?, to.name()?);
            before_rename();
            if replace {
                return rustix::fs::renameat(&self.parent, name, &to.parent, to_name)
                    .map_err(refused);
            }
            let flags = RenameFlags::NOREPLACE;
            match rustix::fs::renameat_with(&self.parent, name, &to.parent, to_name, flags) {
                // Before Linux 3.15, a file system without the flag, or hidden by a seccomp
                // filter (a real refusal fails the plain rename the same way).
                Err(Errno::INVAL | Errno::NOSYS | Errno::PERM) => self.rename_unless_found(to),
                // A macOS file system without `RENAME_EXCL`.
                #[cfg(target_os = "macos")]
                Err(Errno::NOTSUP) => self.rename_unless_found(to),
                result => result.map_err(refused),
            }
        }

        /// The rename without `RENAME_NOREPLACE`: `to` is checked first, so a file created
        /// between the check and the rename is still replaced.
        pub(super) fn rename_unless_found(&self, to: &Self) -> io::Result<()> {
            let (name, to_name) = (self.name()?, to.name()?);
            if found(own_metadata(&to.parent, to_name))?.is_some() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            rustix::fs::renameat(&self.parent, name, &to.parent, to_name).map_err(refused)
        }

        /// The entries of this folder whose names `keep` accepts, unsorted. Names that are not
        /// valid Unicode cannot be sent and are skipped.
        pub(crate) fn list(&self, mut keep: impl FnMut(&str) -> bool) -> io::Result<Vec<Entry>> {
            let mut dir = Dir::new(self.open_folder()?)?;
            let mut entries = Vec::new();
            while let Some(entry) = dir.read() {
                let entry = entry?;
                let Ok(name) = entry.file_name().to_str() else {
                    continue;
                };
                if matches!(name, "." | "..") || !keep(name) {
                    continue;
                }
                if let Some(meta) = listed(name, || own_metadata(dir.fd()?, name))? {
                    entries.push(Entry {
                        meta,
                        name: name.to_owned(),
                    });
                }
            }
            Ok(entries)
        }

        pub(crate) fn is_empty_dir(&self) -> io::Result<bool> {
            let mut dir = Dir::new(self.open_folder()?)?;
            while let Some(entry) = dir.read() {
                if !matches!(entry?.file_name().to_bytes(), b"." | b"..") {
                    return Ok(false);
                }
            }
            Ok(true)
        }

        fn open_folder(&self) -> io::Result<OwnedFd> {
            let name = self.name.as_deref().unwrap_or(".");
            rustix::fs::openat(&self.parent, name, FOLDER, Mode::empty()).map_err(refused)
        }
    }

    /// `name`'s own metadata: an `O_PATH` descriptor neither follows a link nor blocks on a
    /// FIFO.
    #[cfg(target_os = "linux")]
    fn own_metadata(dir: impl AsFd, name: &str) -> io::Result<Metadata> {
        let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = rustix::fs::openat(dir, name, flags, Mode::empty())?;
        File::from(fd).metadata()
    }

    /// `name`'s own metadata, read through the folder's current path (no `O_PATH` to open it
    /// with) and kept only when it is the entry the descriptor sees, so a folder on the way
    /// swapped for a link in between is refused instead of reporting something outside.
    #[cfg(target_os = "macos")]
    fn own_metadata(dir: impl AsFd, name: &str) -> io::Result<Metadata> {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;
        use std::os::unix::fs::MetadataExt as _;

        let fd = dir.as_fd();
        let folder = PathBuf::from(OsString::from_vec(rustix::fs::getpath(fd)?.into_bytes()));
        let meta = std::fs::symlink_metadata(folder.join(name))?;
        let own = rustix::fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW)?;
        // `as u64` widens `dev_t` the way `MetadataExt::dev` does.
        if meta.dev() == own.st_dev as u64 && meta.ino() == own.st_ino {
            Ok(meta)
        } else {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }

    /// A link met by `O_NOFOLLOW` (`ELOOP`) is a refusal, not a filesystem fault.
    fn refused(errno: Errno) -> io::Error {
        if errno == Errno::LOOP {
            io::ErrorKind::PermissionDenied.into()
        } else {
            errno.into()
        }
    }
}

#[cfg(windows)]
mod handle {
    use std::fs::{File, Metadata, OpenOptions};
    use std::io;
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::path::{Path, PathBuf};

    use ironrdp_rdpdr::pdu::efs::NtStatus;
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ,
        FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_TRAVERSE, SYNCHRONIZE,
    };

    use super::super::windows::{self, open_at};
    use super::{
        Entry, OBJECT_PATH_NOT_FOUND, VolumeSpace, before_rename, listed, plain_names, status,
    };

    /// A folder on the way: only passed through.
    const WALK: u32 = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    /// A folder that is listed.
    const LIST: u32 = FILE_LIST_DIRECTORY | WALK;
    const ATTRIBUTES: u32 = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    const REMOVE: u32 = DELETE | ATTRIBUTES;

    /// The shared folder, held open: every server path is resolved beneath it.
    #[derive(Debug)]
    pub(crate) struct ConfinedRoot {
        path: PathBuf,
        dir: File,
    }

    /// What a server path names: the shared folder itself, or a name (existing or not) in one
    /// of its folders, which is held open.
    #[derive(Debug)]
    pub(crate) struct Location {
        parent: File,
        /// `None` for the shared folder itself (`parent` is then the folder).
        name: Option<String>,
    }

    impl ConfinedRoot {
        /// Opens `path`, the canonical shared folder.
        pub(crate) fn open(path: PathBuf) -> io::Result<Self> {
            let dir = OpenOptions::new()
                .access_mode(LIST)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&path)?;
            Ok(Self { path, dir })
        }

        pub(crate) fn path(&self) -> &Path {
            &self.path
        }

        /// The space of the volume the held folder is on (through its handle, no path).
        pub(crate) fn volume_space(&self) -> Option<VolumeSpace> {
            let (total, free) = windows::volume_bytes(&self.dir).ok()?;
            VolumeSpace::probed(total, free)
        }

        /// Where the plain names `parts` lead. A link (symbolic link, junction, mount point)
        /// anywhere before the last name is `STATUS_ACCESS_DENIED`, a missing folder
        /// `STATUS_OBJECT_PATH_NOT_FOUND`.
        pub(crate) fn locate<S: AsRef<str>>(&self, parts: &[S]) -> Result<Location, NtStatus> {
            plain_names(parts)?;
            let (name, parents) = match parts.split_last() {
                Some((last, parents)) => (Some(last.as_ref().to_owned()), parents),
                None => (None, parts),
            };
            let mut parent = self.dir.try_clone();
            for part in parents {
                parent = parent
                    .and_then(|dir| open_checked(&dir, part.as_ref(), WALK, FILE_DIRECTORY_FILE));
            }
            let parent = parent.map_err(|err| {
                if err.kind() == io::ErrorKind::NotFound {
                    status(OBJECT_PATH_NOT_FOUND)
                } else {
                    NtStatus::ACCESS_DENIED
                }
            })?;
            Ok(Location { parent, name })
        }
    }

    /// Opens the existing `name` in `dir` as itself and refuses a link (a name-surrogate
    /// reparse point: symbolic link, junction, mount point), then opens the checked object
    /// again through its handle (no name is looked up twice) with `access`. Another reparse
    /// point (compressed, cloud or deduplicated data) is reopened through its filter and must
    /// still be the same file.
    fn open_checked(dir: &File, name: &str, access: u32, options: u32) -> io::Result<File> {
        let checked = open_at(dir, name, ATTRIBUTES, FILE_OPEN, options, true)?;
        let meta = checked.metadata()?;
        if meta.is_symlink() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let plain = meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0;
        let file = open_at(&checked, "", access, FILE_OPEN, options, plain)?;
        if plain || windows::identity(&file)? == windows::identity(&checked)? {
            Ok(file)
        } else {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }

    impl Location {
        pub(crate) fn is_root(&self) -> bool {
            self.name.is_none()
        }

        fn name(&self) -> io::Result<&str> {
            self.name
                .as_deref()
                .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
        }

        /// The metadata of what is there, `None` when nothing is; a link is
        /// `STATUS_ACCESS_DENIED`, wherever it points.
        pub(crate) fn metadata(&self) -> Result<Option<Metadata>, NtStatus> {
            let meta = match &self.name {
                Some(name) => own_metadata(&self.parent, name),
                None => self.parent.metadata(),
            };
            match meta {
                Ok(meta) if meta.is_symlink() => Err(NtStatus::ACCESS_DENIED),
                Ok(meta) => Ok(Some(meta)),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(_) => Err(NtStatus::ACCESS_DENIED),
            }
        }

        /// Opens the existing file for reading, and writing when `write`, emptied when
        /// `truncate`.
        pub(crate) fn open_file(&self, write: bool, truncate: bool) -> io::Result<File> {
            let access = if write {
                FILE_GENERIC_READ | FILE_GENERIC_WRITE
            } else {
                FILE_GENERIC_READ
            };
            let file = open_checked(&self.parent, self.name()?, access, FILE_NON_DIRECTORY_FILE)?;
            if truncate {
                file.set_len(0)?;
            }
            Ok(file)
        }

        /// Creates the file, which must not exist yet, for reading and writing.
        pub(crate) fn create_file(&self) -> io::Result<File> {
            let access = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
            open_at(
                &self.parent,
                self.name()?,
                access,
                FILE_CREATE,
                FILE_NON_DIRECTORY_FILE,
                true,
            )
        }

        pub(crate) fn create_dir(&self) -> io::Result<()> {
            open_at(
                &self.parent,
                self.name()?,
                LIST,
                FILE_CREATE,
                FILE_DIRECTORY_FILE,
                true,
            )
            .map(drop)
        }

        /// Removes the file, or the empty folder when `dir`; never the shared folder. A link
        /// is removed itself.
        pub(crate) fn remove(&self, dir: bool) -> io::Result<()> {
            let kind = if dir {
                FILE_DIRECTORY_FILE
            } else {
                FILE_NON_DIRECTORY_FILE
            };
            let file = open_at(&self.parent, self.name()?, REMOVE, FILE_OPEN, kind, true)?;
            windows::delete(&file)
        }

        /// Moves what is here to `to`, replacing a file there only when `replace`; never the
        /// shared folder. Otherwise an existing `to` is `AlreadyExists`, refused by the file
        /// system in the rename itself. A link is moved itself.
        pub(crate) fn rename_to(&self, to: &Self, replace: bool) -> io::Result<()> {
            let (name, to_name) = (self.name()?, to.name()?);
            let file = open_at(&self.parent, name, REMOVE, FILE_OPEN, 0, true)?;
            before_rename();
            windows::rename(&file, &to.parent, to_name, replace)
        }

        /// The entries of this folder whose names `keep` accepts, unsorted. Names that are not
        /// valid Unicode cannot be sent and are skipped.
        pub(crate) fn list(&self, mut keep: impl FnMut(&str) -> bool) -> io::Result<Vec<Entry>> {
            let dir = self.open_folder()?;
            let mut entries = Vec::new();
            let mut failed = None;
            windows::for_each_name(&dir, |name| {
                if !keep(&name) {
                    return true;
                }
                match listed(&name, || own_metadata(&dir, &name)) {
                    Ok(Some(meta)) => entries.push(Entry { name, meta }),
                    Ok(None) => {}
                    // Gone as far as the folder is concerned, like an entry removed meanwhile.
                    Err(err) if windows::is_delete_pending(&err) => {}
                    Err(err) => failed = Some(err),
                }
                failed.is_none()
            })?;
            failed.map_or(Ok(entries), Err)
        }

        pub(crate) fn is_empty_dir(&self) -> io::Result<bool> {
            let mut empty = true;
            windows::for_each_name(&self.open_folder()?, |_| {
                empty = false;
                false
            })?;
            Ok(empty)
        }

        /// A fresh handle of this folder: a listing's position belongs to its handle.
        fn open_folder(&self) -> io::Result<File> {
            match &self.name {
                Some(name) => open_checked(&self.parent, name, LIST, FILE_DIRECTORY_FILE),
                None => open_at(&self.parent, "", LIST, FILE_OPEN, FILE_DIRECTORY_FILE, true),
            }
        }
    }

    /// `name`'s own metadata: opened as itself, a link is never followed.
    fn own_metadata(dir: &File, name: &str) -> io::Result<Metadata> {
        open_at(dir, name, ATTRIBUTES, FILE_OPEN, 0, true)?.metadata()
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod path {
    use std::fs::{self, File, Metadata, OpenOptions};
    use std::io;
    use std::path::{Path, PathBuf};

    use ironrdp_rdpdr::pdu::efs::NtStatus;

    use super::{
        Entry, OBJECT_PATH_NOT_FOUND, VolumeSpace, before_rename, found, listed, plain_names,
        status,
    };

    /// The shared folder: every server path is resolved inside it.
    #[derive(Debug)]
    pub(crate) struct ConfinedRoot {
        /// Canonical (links resolved), so containment checks compare like with like.
        path: PathBuf,
    }

    /// What a server path names: the canonical path of something inside the shared folder, or
    /// of a name (not existing yet) in one of its folders.
    #[derive(Debug)]
    pub(crate) struct Location {
        path: PathBuf,
        root: bool,
    }

    impl ConfinedRoot {
        /// Takes `path`, the canonical shared folder.
        #[expect(clippy::unnecessary_wraps, reason = "the same signature as on Linux")]
        pub(crate) fn open(path: PathBuf) -> io::Result<Self> {
            Ok(Self { path })
        }

        pub(crate) fn path(&self) -> &Path {
            &self.path
        }

        /// No volume probe on this platform: the drive reports its fixed size.
        pub(crate) fn volume_space(&self) -> Option<VolumeSpace> {
            None
        }

        /// Where the plain names `parts` lead. Anything that resolves outside the folder, or
        /// is a dangling link (creating through it would write wherever it points), is
        /// `STATUS_ACCESS_DENIED`; a missing folder `STATUS_OBJECT_PATH_NOT_FOUND`.
        pub(crate) fn locate<S: AsRef<str>>(&self, parts: &[S]) -> Result<Location, NtStatus> {
            plain_names(parts)?;
            let Some((last, parents)) = parts.split_last() else {
                return Ok(self.location(self.path.clone()));
            };
            let join = |parts: &[S]| {
                parts
                    .iter()
                    .fold(self.path.clone(), |path, part| path.join(part.as_ref()))
            };
            let joined = join(parts);
            match fs::canonicalize(&joined) {
                Ok(real) if self.contains(&real) => Ok(self.location(real)),
                Ok(_) => Err(NtStatus::ACCESS_DENIED),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    if fs::symlink_metadata(&joined).is_ok() {
                        return Err(NtStatus::ACCESS_DENIED);
                    }
                    match fs::canonicalize(join(parents)) {
                        Ok(real) if self.contains(&real) && real.is_dir() => {
                            Ok(self.location(real.join(last.as_ref())))
                        }
                        Ok(real) if self.contains(&real) => Err(status(OBJECT_PATH_NOT_FOUND)),
                        Ok(_) => Err(NtStatus::ACCESS_DENIED),
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            Err(status(OBJECT_PATH_NOT_FOUND))
                        }
                        Err(_) => Err(NtStatus::ACCESS_DENIED),
                    }
                }
                Err(_) => Err(NtStatus::ACCESS_DENIED),
            }
        }

        fn contains(&self, real: &Path) -> bool {
            real.starts_with(&self.path)
        }

        fn location(&self, path: PathBuf) -> Location {
            Location {
                root: path == self.path,
                path,
            }
        }
    }

    impl Location {
        pub(crate) fn is_root(&self) -> bool {
            self.root
        }

        fn not_root(&self) -> io::Result<&Path> {
            if self.root {
                Err(io::ErrorKind::PermissionDenied.into())
            } else {
                Ok(&self.path)
            }
        }

        /// The metadata of what is there, `None` when nothing is.
        pub(crate) fn metadata(&self) -> Result<Option<Metadata>, NtStatus> {
            match fs::metadata(&self.path) {
                Ok(meta) => Ok(Some(meta)),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(_) => Err(NtStatus::ACCESS_DENIED),
            }
        }

        /// Opens the existing file for reading, and writing when `write`, emptied when
        /// `truncate`.
        pub(crate) fn open_file(&self, write: bool, truncate: bool) -> io::Result<File> {
            OpenOptions::new()
                .read(true)
                .write(write)
                .truncate(truncate)
                .open(&self.path)
        }

        /// Creates the file, which must not exist yet, for reading and writing.
        pub(crate) fn create_file(&self) -> io::Result<File> {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&self.path)
        }

        pub(crate) fn create_dir(&self) -> io::Result<()> {
            fs::create_dir(&self.path)
        }

        /// Removes the file, or the empty folder when `dir`; never the shared folder.
        pub(crate) fn remove(&self, dir: bool) -> io::Result<()> {
            let path = self.not_root()?;
            if dir {
                fs::remove_dir(path)
            } else {
                fs::remove_file(path)
            }
        }

        /// Moves what is here to `to`, replacing a file there only when `replace`; never the
        /// shared folder. Otherwise an existing `to` is `AlreadyExists`, checked just before
        /// the rename (best effort: a file created in between is replaced).
        pub(crate) fn rename_to(&self, to: &Self, replace: bool) -> io::Result<()> {
            let (from, to) = (self.not_root()?, to.not_root()?);
            before_rename();
            if !replace && found(fs::symlink_metadata(to))?.is_some() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            fs::rename(from, to)
        }

        /// The entries of this folder whose names `keep` accepts, unsorted. Names that are not
        /// valid Unicode cannot be sent and are skipped.
        pub(crate) fn list(&self, mut keep: impl FnMut(&str) -> bool) -> io::Result<Vec<Entry>> {
            let mut entries = Vec::new();
            for entry in fs::read_dir(&self.path)? {
                let entry = entry?;
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if !keep(&name) {
                    continue;
                }
                if let Some(meta) = listed(&name, || fs::symlink_metadata(entry.path()))? {
                    entries.push(Entry { meta, name });
                }
            }
            Ok(entries)
        }

        pub(crate) fn is_empty_dir(&self) -> io::Result<bool> {
            Ok(fs::read_dir(&self.path)?.next().is_none())
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test helpers outside #[test] functions are not covered by the allow-in-tests clippy settings"
)]
mod tests {
    use std::fs;
    use std::io::{self, Read as _, Write as _};
    use std::os::unix::fs::symlink;
    use std::path::Path;

    use super::*;

    /// `share/dir/inside.txt` ("inside") next to `outside/inside.txt` ("outside"), resolved
    /// with `openat2` and then again walking folder by folder (both walk on macOS).
    fn each_mode(test: impl Fn(&Path, &ConfinedRoot)) {
        for walk_only in [false, true] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let share = tmp.path().join("share");
            let outside = tmp.path().join("outside");
            fs::create_dir_all(share.join("dir")).expect("share");
            fs::create_dir(&outside).expect("outside");
            fs::write(share.join("dir").join("inside.txt"), b"inside").expect("inside");
            fs::write(outside.join("inside.txt"), b"outside").expect("decoy");
            let share = fs::canonicalize(&share).expect("canonical");
            let root = ConfinedRoot::open(share).expect("open");
            if walk_only {
                root.walk_only();
            }
            test(tmp.path(), &root);
        }
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("read_dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .into_string()
                    .expect("name")
            })
            .collect();
        names.sort();
        names
    }

    /// The folder on the way is held open from the lookup on: swapping it for a link before
    /// the operation does not redirect it (a path resolved by `canonicalize` and used
    /// afterwards would be).
    #[test]
    fn a_folder_swapped_for_a_link_after_the_lookup_is_not_followed() {
        each_mode(|tmp, root| {
            let existing = root.locate(&["dir", "inside.txt"]).expect("existing");
            let new = root.locate(&["dir", "new.txt"]).expect("new");
            let folder = root.locate(&["dir", "made"]).expect("folder");
            let dir = tmp.join("share").join("dir");
            fs::rename(&dir, tmp.join("share").join("real")).expect("move aside");
            symlink(tmp.join("outside"), &dir).expect("symlink");

            let meta = existing.metadata().expect("metadata").expect("still there");
            assert_eq!(meta.len(), b"inside".len() as u64, "the decoy's metadata");
            let mut text = String::new();
            let mut file = existing.open_file(false, false).expect("open");
            file.read_to_string(&mut text).expect("read");
            assert_eq!(text, "inside");
            let mut file = new.create_file().expect("create");
            file.write_all(b"new").expect("write");
            folder.create_dir().expect("mkdir");
            existing.remove(false).expect("remove");

            assert_eq!(names(&tmp.join("outside")), ["inside.txt"]);
            let real = tmp.join("share").join("real");
            assert_eq!(names(&real), ["made", "new.txt"]);
            let decoy = fs::read(tmp.join("outside").join("inside.txt")).expect("decoy");
            assert_eq!(decoy, b"outside");
        });
    }

    /// The last name is never followed: swapped for a link after the lookup it is refused,
    /// and a rename or removal acts on the link itself.
    #[test]
    fn a_last_name_swapped_for_a_link_is_refused() {
        each_mode(|tmp, root| {
            let file = root.locate(&["dir", "inside.txt"]).expect("file");
            assert!(matches!(file.metadata(), Ok(Some(_))));
            let path = tmp.join("share").join("dir").join("inside.txt");
            fs::remove_file(&path).expect("remove");
            symlink(tmp.join("outside").join("inside.txt"), &path).expect("symlink");

            assert!(matches!(file.metadata(), Err(NtStatus::ACCESS_DENIED)));
            for write in [false, true] {
                let err = file.open_file(write, write).expect_err("followed");
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            }
            let folder = root.locate(&["dir"]).expect("folder");
            let real = tmp.join("share").join("real");
            fs::rename(tmp.join("share").join("dir"), &real).expect("move aside");
            symlink(tmp.join("outside"), tmp.join("share").join("dir")).expect("symlink");
            assert!(folder.list(|_| true).is_err());
            assert!(folder.is_empty_dir().is_err());

            let renamed = root.locate(&["renamed"]).expect("target");
            let link = root.locate(&["real", "inside.txt"]).expect("link");
            link.rename_to(&renamed, true).expect("rename the link");
            renamed.remove(false).expect("remove the link");
            let decoy = fs::read(tmp.join("outside").join("inside.txt")).expect("decoy");
            assert_eq!(decoy, b"outside");
        });
    }

    #[test]
    fn names_that_could_climb_out_are_refused_whoever_calls() {
        each_mode(|_, root| {
            let refused: [&[&str]; 8] = [
                &[".."],
                &["dir", ".."],
                &["/etc"],
                &["dir/../.."],
                &[""],
                &["."],
                &["dir\\..\\.."],
                &["nul\0"],
            ];
            for parts in refused {
                let located = root.locate(parts).map(|_| ());
                assert_eq!(located, Err(status(OBJECT_NAME_INVALID)), "{parts:?}");
            }
        });
    }

    /// A FIFO planted in the share is refused at once instead of blocking the session until a
    /// writer appears. (rustix has no `mknodat` on macOS to plant one.)
    #[cfg(target_os = "linux")]
    #[test]
    fn a_fifo_is_refused_without_blocking() {
        each_mode(|tmp, root| {
            let path = tmp.join("share").join("dir").join("fifo");
            let mode = rustix::fs::Mode::from_bits_truncate(0o600);
            rustix::fs::mknodat(rustix::fs::CWD, &path, rustix::fs::FileType::Fifo, mode, 0)
                .expect("mkfifo");
            let fifo = root.locate(&["dir", "fifo"]).expect("fifo");
            let err = fifo.open_file(false, false).expect_err("a FIFO was opened");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert!(
                fifo.open_file(true, false).is_err(),
                "a FIFO was opened for writing"
            );
        });
    }

    #[test]
    fn the_root_is_never_removed_or_renamed() {
        each_mode(|_, root| {
            let top = root.locate::<&str>(&[]).expect("root");
            assert!(top.is_root());
            assert!(matches!(top.metadata(), Ok(Some(meta)) if meta.is_dir()));
            let elsewhere = root.locate(&["elsewhere"]).expect("target");
            for result in [
                top.remove(true),
                top.rename_to(&elsewhere, true),
                elsewhere.rename_to(&top, true),
            ] {
                let err = result.expect_err("the root moved");
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            }
        });
    }

    /// An entry removed between reading the folder and reading its metadata is left out, the
    /// rest is still listed.
    #[test]
    fn an_entry_removed_while_listing_is_skipped() {
        each_mode(|tmp, root| {
            let dir = tmp.join("share").join("dir");
            fs::write(dir.join("gone.txt"), b"gone").expect("gone");
            let folder = root.locate(&["dir"]).expect("folder");
            let listed = folder
                .list(|name| {
                    if name == "gone.txt" {
                        fs::remove_file(dir.join(name)).expect("remove");
                    }
                    true
                })
                .expect("list");
            let names: Vec<&str> = listed.iter().map(|entry| entry.name.as_str()).collect();
            assert_eq!(names, ["inside.txt"]);
        });
    }

    /// Any other failure to read an entry still fails the listing, whoever runs the test: the
    /// failure is injected, not provoked with permissions that root ignores.
    #[test]
    fn an_entry_that_cannot_be_read_fails_the_listing() {
        each_mode(|_, root| {
            let folder = root.locate(&["dir"]).expect("folder");
            let fault = MetadataFault::inject("inside.txt", io::ErrorKind::PermissionDenied);

            let err = folder
                .list(|_| true)
                .expect_err("an unreadable entry was skipped");

            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            drop(fault);
            assert_eq!(folder.list(|_| true).expect("list").len(), 1);
        });
    }

    /// An entry that vanished between being listed and being read is skipped, not an error.
    #[test]
    fn an_entry_that_vanished_while_listing_is_skipped() {
        each_mode(|_, root| {
            let folder = root.locate(&["dir"]).expect("folder");
            let _fault = MetadataFault::inject("inside.txt", io::ErrorKind::NotFound);

            assert!(folder.list(|_| true).expect("list").is_empty());
        });
    }

    /// Without `replace` a name that exists is refused, however late it appeared, and both
    /// files stay as they were, also where the kernel lacks `RENAME_NOREPLACE`; with it the
    /// file there is replaced.
    #[test]
    fn a_rename_replaces_only_when_asked() {
        each_mode(|tmp, root| {
            let dir = tmp.join("share").join("dir");
            let from = root.locate(&["dir", "inside.txt"]).expect("from");
            let to = root.locate(&["dir", "late.txt"]).expect("to");
            assert!(matches!(to.metadata(), Ok(None)));
            fs::write(dir.join("late.txt"), b"late").expect("late");
            for refused in [from.rename_to(&to, false), from.rename_unless_found(&to)] {
                let err = refused.expect_err("replaced");
                assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
                assert_eq!(fs::read(dir.join("inside.txt")).expect("kept"), b"inside");
                assert_eq!(fs::read(dir.join("late.txt")).expect("untouched"), b"late");
            }

            from.rename_to(&to, true).expect("replace");
            assert_eq!(names(&dir), ["late.txt"]);
            assert_eq!(fs::read(dir.join("late.txt")).expect("replaced"), b"inside");
            let back = root.locate(&["dir", "back.txt"]).expect("back");
            to.rename_unless_found(&back)
                .expect("rename to a free name");
            assert_eq!(names(&dir), ["back.txt"]);
        });
    }
}

#[cfg(all(test, windows))]
#[allow(
    clippy::expect_used,
    reason = "test helpers outside #[test] functions are not covered by allow-expect-in-tests"
)]
mod windows_tests {
    use std::fs;
    use std::io::{self, Read as _, Write as _};
    use std::path::Path;

    use super::super::tests::link_dir;
    use super::super::tests::windows::Link;
    use super::super::windows;
    use super::*;

    /// `share/dir/inside.txt` ("inside") next to `outside/inside.txt` ("outside").
    fn fixture() -> (tempfile::TempDir, ConfinedRoot) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let share = tmp.path().join("share");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(share.join("dir")).expect("share");
        fs::create_dir(&outside).expect("outside");
        fs::write(share.join("dir").join("inside.txt"), b"inside").expect("inside");
        fs::write(outside.join("inside.txt"), b"outside").expect("decoy");
        let share = fs::canonicalize(&share).expect("canonical");
        (tmp, ConfinedRoot::open(share).expect("open"))
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("read_dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    fn decoy(tmp: &Path) -> Vec<u8> {
        fs::read(tmp.join("outside").join("inside.txt")).expect("decoy")
    }

    /// Any other failure to read an entry still fails the listing; one that vanished is skipped.
    #[test]
    fn an_entry_that_cannot_be_read_fails_the_listing() {
        let (_tmp, root) = fixture();
        let folder = root.locate(&["dir"]).expect("folder");

        let fault = MetadataFault::inject("inside.txt", io::ErrorKind::PermissionDenied);
        let err = folder
            .list(|_| true)
            .expect_err("an unreadable entry was skipped");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        drop(fault);

        let _fault = MetadataFault::inject("inside.txt", io::ErrorKind::NotFound);
        assert!(folder.list(|_| true).expect("list").is_empty());
    }

    /// A file that is waiting to be deleted (another handle is still open) cannot be opened;
    /// the listing skips it instead of failing as a whole.
    #[test]
    fn an_entry_waiting_to_be_deleted_is_left_out_of_the_listing() {
        use std::os::windows::fs::OpenOptionsExt as _;

        use windows_sys::Win32::Storage::FileSystem::DELETE;

        let (tmp, root) = fixture();
        let dir = tmp.path().join("share").join("dir");
        let gone = dir.join("gone.txt");
        fs::write(&gone, b"gone").expect("gone");
        let pending = fs::OpenOptions::new()
            .access_mode(DELETE)
            .share_mode(7)
            .open(&gone)
            .expect("open for delete");
        windows::delete_when_closed(&pending).expect("mark");
        assert_eq!(
            fs::File::open(&gone).expect_err("delete pending").kind(),
            io::ErrorKind::PermissionDenied,
            "the name is waiting to be deleted"
        );

        let folder = root.locate(&["dir"]).expect("folder");
        let mut listed: Vec<_> = folder
            .list(|_| true)
            .expect("list")
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        listed.sort();
        drop(pending);

        assert_eq!(listed, ["inside.txt"]);
    }

    /// The folder on the way is held open from the lookup on: swapping it for a junction
    /// before the operation does not redirect it.
    #[test]
    fn a_folder_swapped_for_a_link_after_the_lookup_is_not_followed() {
        let (tmp, root) = fixture();
        let tmp = tmp.path();
        let existing = root.locate(&["dir", "inside.txt"]).expect("existing");
        let new = root.locate(&["dir", "new.txt"]).expect("new");
        let folder = root.locate(&["dir", "made"]).expect("folder");
        let renamed = root.locate(&["dir", "renamed.txt"]).expect("renamed");
        let dir = tmp.join("share").join("dir");
        let real = tmp.join("share").join("real");
        fs::rename(&dir, &real).expect("move aside");
        link_dir(&tmp.join("outside"), &dir);

        let mut text = String::new();
        let mut file = existing.open_file(false, false).expect("open");
        file.read_to_string(&mut text).expect("read");
        assert_eq!(text, "inside");
        drop(file);
        let mut file = new.create_file().expect("create");
        file.write_all(b"new").expect("write");
        drop(file);
        folder.create_dir().expect("mkdir");
        new.rename_to(&renamed, true).expect("rename");
        existing.remove(false).expect("remove");
        assert!(folder.list(|_| true).expect("list").is_empty());

        assert_eq!(names(&tmp.join("outside")), ["inside.txt"]);
        assert_eq!(names(&real), ["made", "renamed.txt"]);
        assert_eq!(decoy(tmp), b"outside");
    }

    /// The last name is never followed: swapped for a link after the lookup it is refused,
    /// and a rename or removal acts on the link itself.
    #[test]
    fn a_last_name_swapped_for_a_link_is_refused() {
        for kind in Link::available() {
            let (tmp, root) = fixture();
            let tmp = tmp.path();
            let file = root.locate(&["dir", "inside.txt"]).expect("file");
            assert!(matches!(file.metadata(), Ok(Some(_))));
            let path = tmp.join("share").join("dir").join("inside.txt");
            fs::remove_file(&path).expect("remove");
            let target = match kind {
                Link::FileSymlink => tmp.join("outside").join("inside.txt"),
                _ => tmp.join("outside"),
            };
            kind.make(&target, &path);

            let meta = file.metadata();
            assert!(matches!(meta, Err(NtStatus::ACCESS_DENIED)), "{kind:?}");
            for write in [false, true] {
                let err = file.open_file(write, write).expect_err("followed");
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{kind:?}");
            }
            let renamed = root.locate(&["renamed"]).expect("target");
            file.rename_to(&renamed, true).expect("rename the link");
            let is_dir = !matches!(kind, Link::FileSymlink);
            renamed.remove(is_dir).expect("remove the link");
            assert_eq!(decoy(tmp), b"outside", "{kind:?}");
            assert_eq!(names(&tmp.join("outside")), ["inside.txt"]);
        }
    }

    #[test]
    fn a_listed_folder_swapped_for_a_link_is_refused() {
        let (tmp, root) = fixture();
        let share = tmp.path().join("share");
        let folder = root.locate(&["dir"]).expect("folder");
        fs::rename(share.join("dir"), share.join("real")).expect("move aside");
        link_dir(&tmp.path().join("outside"), &share.join("dir"));
        assert!(folder.list(|_| true).is_err());
        assert!(folder.is_empty_dir().is_err());
        assert!(matches!(folder.metadata(), Err(NtStatus::ACCESS_DENIED)));
    }

    /// A relative NT open takes streams, device names and names ending in a dot or space as
    /// they are, so the resolution refuses them itself, whoever calls it.
    #[test]
    fn names_that_could_climb_out_or_alias_are_refused_whoever_calls() {
        let (tmp, root) = fixture();
        let refused: [&[&str]; 16] = [
            &[".."],
            &["dir", ".."],
            &["C:"],
            &["dir\\..\\.."],
            &["dir/x"],
            &[""],
            &["."],
            &["nul\0"],
            &["dir", "inside.txt:secret"],
            &["dir", "inside.txt::$DATA"],
            &["dir::$INDEX_ALLOCATION"],
            &["CON"],
            &["dir", "com1.txt"],
            &["dir."],
            &["dir "],
            &["dir", "inside.txt."],
        ];
        for parts in refused {
            let located = root.locate(parts).map(|_| ());
            assert_eq!(located, Err(status(OBJECT_NAME_INVALID)), "{parts:?}");
        }
        assert_eq!(names(&tmp.path().join("share").join("dir")), ["inside.txt"]);
    }

    #[test]
    fn the_root_is_never_removed_or_renamed() {
        let (_tmp, root) = fixture();
        let top = root.locate::<&str>(&[]).expect("root");
        assert!(top.is_root());
        assert!(matches!(top.metadata(), Ok(Some(meta)) if meta.is_dir()));
        assert_eq!(top.list(|_| true).expect("list").len(), 1);
        assert_eq!(top.list(|_| true).expect("listed again").len(), 1);
        let elsewhere = root.locate(&["elsewhere"]).expect("target");
        for result in [
            top.remove(true),
            top.rename_to(&elsewhere, true),
            elsewhere.rename_to(&top, true),
        ] {
            let err = result.expect_err("the root moved");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    /// An entry removed between reading the folder and reading its metadata is left out, the
    /// rest is still listed.
    #[test]
    fn an_entry_removed_while_listing_is_skipped() {
        let (tmp, root) = fixture();
        let dir = tmp.path().join("share").join("dir");
        fs::write(dir.join("gone.txt"), b"gone").expect("gone");
        let folder = root.locate(&["dir"]).expect("folder");
        let listed = folder
            .list(|name| {
                if name == "gone.txt" {
                    fs::remove_file(dir.join(name)).expect("remove");
                }
                true
            })
            .expect("list");
        let names: Vec<&str> = listed.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, ["inside.txt"]);
    }

    /// Without `replace` a name that exists is refused, however late it appeared, and both
    /// files stay as they were; with it the file there is replaced.
    #[test]
    fn a_rename_replaces_only_when_asked() {
        let (tmp, root) = fixture();
        let dir = tmp.path().join("share").join("dir");
        let from = root.locate(&["dir", "inside.txt"]).expect("from");
        let to = root.locate(&["dir", "late.txt"]).expect("to");
        assert!(matches!(to.metadata(), Ok(None)));
        fs::write(dir.join("late.txt"), b"late").expect("late");
        let err = from.rename_to(&to, false).expect_err("replaced");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(dir.join("inside.txt")).expect("kept"), b"inside");
        assert_eq!(fs::read(dir.join("late.txt")).expect("untouched"), b"late");

        from.rename_to(&to, true).expect("replace");
        assert_eq!(names(&dir), ["late.txt"]);
        assert_eq!(fs::read(dir.join("late.txt")).expect("replaced"), b"inside");
    }
}
