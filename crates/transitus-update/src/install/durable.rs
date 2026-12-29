//! Putting the files of a portable update on disk: renaming a file that is only in the cache
//! can leave it empty or cut off after a power loss.

use std::io;
use std::path::Path;

use transitus_core::storage::sync_dir;

/// The flushes of a portable swap.
pub(super) struct Durability;

impl Durability {
    /// Flushes the renames into and out of `folders`, skipping those that do not exist.
    pub fn flush_renames(folders: &[&Path]) -> io::Result<()> {
        folders
            .iter()
            .try_for_each(|folder| match sync_dir(folder) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                synced => synced,
            })
    }
}

#[cfg(target_os = "linux")]
impl Durability {
    /// Flushes every file below `root`.
    pub fn flush_tree(root: &Path) -> io::Result<()> {
        Self::flush_filesystem(root)
    }

    /// Flushes the renames of the swap and the replaced `executable` in `install_dir`.
    pub fn flush_swapped(install_dir: &Path, _executable: &Path) -> io::Result<()> {
        Self::flush_filesystem(install_dir)
    }

    /// One call for all data and directory entries of the filesystem holding `path`.
    fn flush_filesystem(path: &Path) -> io::Result<()> {
        Ok(rustix::fs::syncfs(std::fs::File::open(path)?)?)
    }
}

/// Flushes run at the same time: a package has thousands of files, too slow one by one.
#[cfg(not(target_os = "linux"))]
const WORKERS: usize = 8;

#[cfg(not(target_os = "linux"))]
impl Durability {
    /// Flushes every file below `root`. Links are not followed.
    pub fn flush_tree(root: &Path) -> io::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut files = Vec::new();
        let mut folders = vec![root.to_path_buf()];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder)? {
                let entry = entry?;
                let kind = entry.file_type()?;
                if kind.is_dir() {
                    folders.push(entry.path());
                } else if kind.is_file() {
                    files.push(entry.path());
                }
            }
        }
        let next = AtomicUsize::new(0);
        let flush_rest = || -> io::Result<()> {
            while let Some(file) = files.get(next.fetch_add(1, Ordering::Relaxed)) {
                Self::flush_file(file)?;
            }
            Ok(())
        };
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..WORKERS).map(|_| scope.spawn(flush_rest)).collect();
            workers.into_iter().try_for_each(|worker| {
                worker
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
        })
    }

    /// Flushes the replaced `executable`; the renames are left to the filesystem journal.
    pub fn flush_swapped(_install_dir: &Path, executable: &Path) -> io::Result<()> {
        Self::flush_file(executable)
    }

    /// Windows only flushes through a handle with write access.
    fn flush_file(path: &Path) -> io::Result<()> {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)?
            .sync_all()
    }
}
