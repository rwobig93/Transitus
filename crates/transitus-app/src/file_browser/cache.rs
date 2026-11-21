//! Where files from a server wait to be opened.
//!
//! A remote file is downloaded into a cache folder of its browser first, and the copy is what
//! opens ([`CacheSession::reserve`]): `<root>/<browser>-<process>-<n>/<download>/<name>`. Every
//! download gets a folder of its own, so a name is never taken, and the copy is read-only: edits
//! are not sent back.
//!
//! The browser's folder goes with the browser ([`CacheSession`] removes it when it drops, on
//! every way a tab or drawer closes). A process that was killed leaves its folders behind, so
//! the app clears the root at start ([`FileCache::clear_stale`]). Each folder holds a lock file
//! the session keeps locked while it lives; only a folder whose lock nobody holds is removed, so
//! a second Transitus using the same data folder keeps its files.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The lock file in the folder of a live session.
const LOCK_NAME: &str = ".lock";

static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

/// The folder all caches live in.
#[derive(Clone, Debug)]
pub struct FileCache {
    root: PathBuf,
}

impl FileCache {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// A cache with no folder, for a host that was not given one: nothing can be downloaded to
    /// it, so no file from a server opens.
    pub fn unset() -> Self {
        Self::new(PathBuf::new())
    }

    #[cfg(test)]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The cache of one browser; `scope` (a tab or drawer id) only makes its folder readable.
    pub fn session(&self, scope: &str) -> CacheSession {
        CacheSession {
            root: self.root.clone(),
            name: format!(
                "{}-{}-{}",
                folder_part(scope),
                std::process::id(),
                NEXT_SESSION.fetch_add(1, Ordering::Relaxed)
            ),
            held: None,
            downloads: 0,
        }
    }

    /// Removes the folders of sessions nobody holds any more (a killed process left them).
    /// Best effort: what cannot be removed now is tried again at the next start.
    pub fn clear_stale(&self) {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return;
        };
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() || is_held(&dir) {
                continue;
            }
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

/// Whether another session holds `dir`: its lock file exists and is locked.
fn is_held(dir: &Path) -> bool {
    let Ok(lock) = OpenOptions::new().write(true).open(dir.join(LOCK_NAME)) else {
        return false;
    };
    match lock.try_lock() {
        Ok(()) => false,
        Err(fs::TryLockError::WouldBlock) => true,
        Err(fs::TryLockError::Error(_)) => false,
    }
}

/// `scope` as one folder name part: letters and digits only.
fn folder_part(scope: &str) -> String {
    let part: String = scope
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(32)
        .collect();
    if part.is_empty() {
        "browser".to_owned()
    } else {
        part
    }
}

/// The cache folder of one browser, locked while it lives and removed when it drops.
#[derive(Debug)]
pub struct CacheSession {
    root: PathBuf,
    name: String,
    /// The locked lock file, once the folder exists.
    held: Option<File>,
    downloads: u64,
}

impl CacheSession {
    pub fn dir(&self) -> PathBuf {
        self.root.join(&self.name)
    }

    /// A new folder for one download and the path of the file `name` in it (not created yet).
    /// `name` must be a single, already sanitized file name.
    pub fn reserve(&mut self, name: &str) -> io::Result<PathBuf> {
        self.hold()?;
        self.downloads += 1;
        let folder = self.dir().join(self.downloads.to_string());
        fs::create_dir(&folder)?;
        Ok(folder.join(name))
    }

    /// Whether `file` is one of this session's cached downloads.
    pub fn holds(&self, file: &Path) -> bool {
        file.starts_with(self.dir())
    }

    /// Removes the folder of the download that `file` belongs to.
    pub fn discard(&self, file: &Path) {
        if let Some(folder) = file
            .parent()
            .filter(|folder| folder.starts_with(self.dir()))
        {
            let _ = fs::remove_dir_all(folder);
        }
    }

    /// Creates the session folder and takes its lock, once.
    fn hold(&mut self) -> io::Result<()> {
        if self.held.is_some() {
            return Ok(());
        }
        if self.root.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no folder is set for downloads",
            ));
        }
        let dir = self.dir();
        fs::create_dir_all(&dir)?;
        let lock = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(dir.join(LOCK_NAME))?;
        lock.lock()?;
        self.held = Some(lock);
        Ok(())
    }
}

impl Drop for CacheSession {
    fn drop(&mut self) {
        if self.held.take().is_some() {
            let _ = fs::remove_dir_all(self.dir());
        }
    }
}

/// Marks a downloaded copy read-only.
pub fn protect(file: &Path) -> io::Result<()> {
    let mut permissions = fs::metadata(file)?.permissions();
    permissions.set_readonly(true);
    fs::set_permissions(file, permissions)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cache() -> (tempfile::TempDir, FileCache) {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = FileCache::new(dir.path().join("file-cache"));
        (dir, cache)
    }

    fn entries(path: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(path)
            .map(|dir| {
                dir.flatten()
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    #[test]
    fn every_download_gets_a_folder_of_its_own_and_the_same_name_never_collides() {
        let (_dir, cache) = cache();
        let mut session = cache.session("files-1");

        let first = session.reserve("a.txt").expect("first");
        let second = session.reserve("a.txt").expect("second");

        assert_ne!(first, second);
        assert_eq!(first.file_name(), second.file_name());
        assert!(first.parent().expect("folder").is_dir());
        assert!(
            !first.exists(),
            "the file itself is the download's to write"
        );
        assert!(first.starts_with(session.dir()));
        assert!(session.dir().starts_with(cache.root()));
    }

    #[test]
    fn dropping_the_session_removes_its_folder_with_read_only_copies_in_it() {
        let (_dir, cache) = cache();
        let mut session = cache.session("sftp:work");
        let file = session.reserve("doc.txt").expect("reserve");
        fs::write(&file, b"copy").expect("write");
        protect(&file).expect("protect");
        assert!(fs::metadata(&file).expect("meta").permissions().readonly());
        let folder = session.dir();
        assert!(folder.is_dir());

        drop(session);

        assert!(!folder.exists());
        assert!(
            entries(cache.root()).is_empty(),
            "nothing is left in the root"
        );
    }

    #[test]
    fn a_session_that_never_downloaded_creates_nothing() {
        let (_dir, cache) = cache();
        let session = cache.session("files-2");
        drop(session);
        assert!(!cache.root().exists());
    }

    #[test]
    fn a_failed_download_loses_only_its_own_folder() {
        let (_dir, cache) = cache();
        let mut session = cache.session("files-3");
        let kept = session.reserve("kept.txt").expect("kept");
        let failed = session.reserve("failed.txt").expect("failed");
        fs::write(&kept, b"k").expect("write");

        session.discard(&failed);

        assert!(kept.exists());
        assert!(!failed.parent().expect("folder").exists());
        session.discard(Path::new("elsewhere/file.txt"));
        assert!(kept.exists(), "only paths inside the session are touched");
    }

    #[test]
    fn startup_clears_folders_nobody_holds_but_keeps_the_ones_a_session_holds() {
        let (_dir, cache) = cache();
        let mut live = cache.session("files-live");
        let kept = live.reserve("open.txt").expect("reserve");
        fs::write(&kept, b"open").expect("write");

        // A killed process: its folder and a lock nobody holds.
        let stale = cache.root().join("files-dead-1-1");
        fs::create_dir_all(stale.join("1")).expect("stale");
        fs::write(stale.join("1").join("old.txt"), b"old").expect("old");
        fs::write(stale.join(LOCK_NAME), b"").expect("lock");
        // A folder from before locks existed, and a stray file.
        let bare = cache.root().join("bare");
        fs::create_dir_all(&bare).expect("bare");
        fs::write(cache.root().join("stray.txt"), b"x").expect("stray");

        cache.clear_stale();

        assert!(kept.exists(), "a live session keeps its files");
        assert!(!stale.exists());
        assert!(!bare.exists());
        assert!(
            cache.root().join("stray.txt").exists(),
            "only folders are cleared"
        );
        assert_eq!(
            entries(cache.root()),
            [live.name.clone(), "stray.txt".to_owned()]
        );
    }

    #[test]
    fn a_cache_without_a_folder_reserves_nothing_and_clears_nothing() {
        let cache = FileCache::unset();
        let mut session = cache.session("files-4");
        let error = session.reserve("a.txt").expect_err("no folder");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        cache.clear_stale();
    }

    #[test]
    fn clearing_a_cache_that_does_not_exist_is_a_no_op() {
        let (_dir, cache) = cache();
        cache.clear_stale();
        assert!(!cache.root().exists());
    }
}
