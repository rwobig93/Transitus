//! The local pane of the `sftp` scenario: a real folder of the staged profile shown under a
//! neutral location, so no user or machine path reaches a screenshot.

use std::io;
use std::path::{Path, PathBuf};

use transitus_ssh::BoxFuture;
use transitus_ssh::sftp::EntryKind;

use crate::file_browser::{Listing, LocalFs, OsFs};

/// The home folder the pane claims.
#[cfg(windows)]
const SHOWN_HOME: &str = r"C:\Users\demo";
#[cfg(not(windows))]
const SHOWN_HOME: &str = "/home/demo";

/// Serves the folder `real` as `<home>/Downloads`; paths outside it pass through to the disk.
pub struct NeutralFs {
    real: PathBuf,
    shown: PathBuf,
    home: PathBuf,
}

impl NeutralFs {
    pub fn new(real: PathBuf) -> Self {
        let home = PathBuf::from(SHOWN_HOME);
        Self {
            real,
            shown: home.join("Downloads"),
            home,
        }
    }

    /// The location the pane starts in.
    pub fn start(&self) -> PathBuf {
        self.shown.clone()
    }

    fn to_real(&self, path: &Path) -> PathBuf {
        match path.strip_prefix(&self.shown) {
            Ok(rest) => self.real.join(rest),
            Err(_) => path.to_owned(),
        }
    }

    fn to_shown(&self, path: &Path) -> PathBuf {
        match path.strip_prefix(&self.real) {
            Ok(rest) => self.shown.join(rest),
            Err(_) => path.to_owned(),
        }
    }
}

impl LocalFs for NeutralFs {
    fn home(&self) -> Option<PathBuf> {
        Some(self.home.clone())
    }

    fn canonicalize<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<PathBuf>> {
        Box::pin(async move {
            let real = OsFs.canonicalize(&self.to_real(path)).await?;
            Ok(self.to_shown(&real))
        })
    }

    fn list<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<Listing>> {
        Box::pin(async move {
            let mut listing = OsFs.list(&self.to_real(path)).await?;
            listing.path = self
                .to_shown(Path::new(&listing.path))
                .to_string_lossy()
                .into_owned();
            Ok(listing)
        })
    }

    fn folders<'a>(
        &'a self,
        path: &'a Path,
        limit: usize,
    ) -> BoxFuture<'a, io::Result<Vec<String>>> {
        Box::pin(async move { OsFs.folders(&self.to_real(path), limit).await })
    }

    fn kind<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<Option<EntryKind>>> {
        Box::pin(async move { OsFs.kind(&self.to_real(path)).await })
    }

    fn kinds(&self, paths: Vec<PathBuf>) -> BoxFuture<'_, Vec<io::Result<Option<EntryKind>>>> {
        let paths = paths.iter().map(|path| self.to_real(path)).collect();
        OsFs.kinds(paths)
    }

    fn followed_kinds(&self, paths: Vec<PathBuf>) -> BoxFuture<'_, Vec<Option<EntryKind>>> {
        let paths = paths.iter().map(|path| self.to_real(path)).collect();
        OsFs.followed_kinds(paths)
    }

    fn create_dir<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { OsFs.create_dir(&self.to_real(path)).await })
    }

    fn rename<'a>(&'a self, from: &'a Path, to: &'a Path) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { OsFs.rename(&self.to_real(from), &self.to_real(to)).await })
    }

    fn remove_file<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { OsFs.remove_file(&self.to_real(path)).await })
    }

    fn remove_dir<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { OsFs.remove_dir(&self.to_real(path)).await })
    }
}
