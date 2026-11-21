//! Fixtures shared by unit tests across modules.

use std::path::Path;

use tempfile::TempDir;
use transitus_core::paths::AppPaths;

/// A temp directory holding the `portable` marker, so every app path resolves below it and
/// nothing outside it is touched.
pub struct PortableDir {
    dir: TempDir,
}

impl PortableDir {
    pub fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    pub fn paths(&self) -> AppPaths {
        Self::paths_in(self.path())
    }

    /// Portable paths below an existing directory, which gets the marker written into it.
    pub fn paths_in(dir: &Path) -> AppPaths {
        std::fs::write(dir.join("portable"), b"").expect("marker");
        AppPaths::resolve_from(dir).expect("portable paths")
    }
}
