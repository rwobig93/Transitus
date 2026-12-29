//! The directory copies the packagers share: [`StageTree`] copies a source tree without the
//! bytecode caches a local test run leaves behind, optionally keeping only the files a predicate
//! accepts; [`copy_tree`] copies a staged tree as it is.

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

/// What [`copy_tree`] makes of a symlink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Links {
    /// A copy of the file it points to.
    Follow,
    /// The same symlink.
    Keep,
}

/// Copies every file of `src` into `dest` with its Unix permission bits, which keep the Python
/// interpreter executable.
pub fn copy_tree(src: &Path, dest: &Path, links: Links) -> Result<()> {
    for entry in WalkDir::new(src) {
        let entry = entry.with_context(|| format!("failed to walk `{}`", src.display()))?;
        let relative = entry
            .path()
            .strip_prefix(src)
            .expect("WalkDir yields paths under its own root");
        let target = dest.join(relative);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target)
                .with_context(|| format!("failed to create `{}`", target.display()))?;
        } else if links == Links::Keep && entry.path_is_symlink() {
            fs::read_link(entry.path())
                .and_then(|link| symlink(&link, &target))
                .with_context(|| format!("failed to copy the link `{}`", entry.path().display()))?;
        } else {
            fs::copy(entry.path(), &target)
                .with_context(|| format!("failed to copy `{}`", entry.path().display()))?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn symlink(link: &Path, target: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(link, target)
}

#[cfg(not(unix))]
fn symlink(_: &Path, _: &Path) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

fn is_cache(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name == "__pycache__")
        || path.extension().is_some_and(|ext| ext == "pyc")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tree_copy_keeps_bytecode_and_nested_files() {
        let src = tempfile::tempdir().unwrap();
        fs::create_dir_all(src.path().join("lib/__pycache__")).unwrap();
        fs::write(src.path().join("lib/__pycache__/os.pyc"), "code").unwrap();
        let dest = tempfile::tempdir().unwrap();
        let target = dest.path().join("new/runtime");

        copy_tree(src.path(), &target, Links::Follow).unwrap();

        assert_eq!(
            fs::read_to_string(target.join("lib/__pycache__/os.pyc")).unwrap(),
            "code"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_tree_copy_keeps_or_follows_links_as_asked() {
        use std::os::unix::fs::PermissionsExt;

        let src = tempfile::tempdir().unwrap();
        let python = src.path().join("python3.12");
        fs::write(&python, "elf").unwrap();
        fs::set_permissions(&python, fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("python3.12", src.path().join("python3")).unwrap();
        let dest = tempfile::tempdir().unwrap();
        let (kept, followed) = (dest.path().join("kept"), dest.path().join("followed"));

        copy_tree(src.path(), &kept, Links::Keep).unwrap();
        copy_tree(src.path(), &followed, Links::Follow).unwrap();

        assert_eq!(
            fs::read_link(kept.join("python3")).unwrap(),
            Path::new("python3.12")
        );
        let copy = fs::symlink_metadata(followed.join("python3")).unwrap();
        assert!(copy.is_file());
        for file in [kept.join("python3.12"), followed.join("python3")] {
            assert_eq!(
                fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o755,
                "{}",
                file.display()
            );
        }
    }
}
