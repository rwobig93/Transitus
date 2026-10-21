//! The one directory copy the staging steps share: a tree copied without the bytecode caches a
//! local test run leaves behind, optionally keeping only the files a predicate accepts.

use anyhow::{Context, Result};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

/// A source tree to copy into the staging directory.
pub struct StageTree<'a> {
    source: &'a Path,
    keep: Box<dyn Fn(&Path) -> bool + 'a>,
}

impl<'a> StageTree<'a> {
    /// Every file below `source` except bytecode caches.
    pub fn new(source: &'a Path) -> Self {
        Self {
            source,
            keep: Box::new(|_| true),
        }
    }

    /// Keeps only the files for which `keep` is true; it gets the path relative to the source.
    pub fn only(mut self, keep: impl Fn(&Path) -> bool + 'a) -> Self {
        self.keep = Box::new(keep);
        self
    }

    /// Copies the tree to `dest`, creating `dest` even when nothing is copied.
    pub fn copy_to(&self, dest: &Path) -> Result<()> {
        fs::create_dir_all(dest)
            .with_context(|| format!("failed to create `{}`", dest.display()))?;
        let walk = WalkDir::new(self.source)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|entry| !is_cache(entry.path()));
        for entry in walk {
            let entry =
                entry.with_context(|| format!("failed to walk `{}`", self.source.display()))?;
            let relative = entry
                .path()
                .strip_prefix(self.source)
                .expect("WalkDir yields paths under its own root");
            let target = dest.join(relative);
            if entry.file_type().is_dir() {
                fs::create_dir_all(&target)
                    .with_context(|| format!("failed to create `{}`", target.display()))?;
            } else if (self.keep)(relative) {
                fs::copy(entry.path(), &target)
                    .with_context(|| format!("failed to copy `{}`", entry.path().display()))?;
            }
        }
        Ok(())
    }
}

fn is_cache(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name == "__pycache__")
        || path.extension().is_some_and(|ext| ext == "pyc")
}
