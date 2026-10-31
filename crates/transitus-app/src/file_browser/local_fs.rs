//! This computer's file system as the local pane uses it: listing, creating, renaming and
//! deleting. [`OsFs`] runs every call on a blocking thread; the memory implementation lets tests
//! drive the same code without touching the disk.
//!
//! A delete is planned first ([`LocalDeletePlan::plan`]): the walk never follows links, is
//! bounded by [`DeleteLimits`] and refuses the home folder and anything holding it, the same
//! rules as a delete on the server. Transfers still read and write the disk directly (the
//! planners and backends of `transitus_ssh`).

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

use transitus_ssh::BoxFuture;
use transitus_ssh::sftp::{DeleteError, DeleteLimits, DeleteReport, EntryKind};
use transitus_ssh::transfer::CancelToken;
use transitus_ssh::transfer::paths::display_safe;

use super::browser::{self, Listing};

/// The operations the local pane needs. Paths are absolute.
pub trait LocalFs: Send + Sync {
    /// The user's home folder, if it can be told: where the pane starts when no folder is given,
    /// and what a delete refuses to remove.
    fn home(&self) -> Option<PathBuf>;

    /// The absolute form of `path` with links, `.` and `..` resolved.
    fn canonicalize<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<PathBuf>>;

    /// The folder at `path` (made absolute) and what is in it; links are listed as links.
    fn list<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<Listing>>;

    /// The names of the folders directly in `path`, a link to a folder included, in no
    /// particular order: at most `limit` of them, with no per-entry metadata, for completing a
    /// typed path.
    fn folders<'a>(
        &'a self,
        path: &'a Path,
        limit: usize,
    ) -> BoxFuture<'a, io::Result<Vec<String>>>;

    /// What is at `path` with links not followed, or `None` when nothing is.
    fn kind<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<Option<EntryKind>>>;

    /// [`kind`](Self::kind) of every path in one call: one answer per path, in order.
    fn kinds(&self, paths: Vec<PathBuf>) -> BoxFuture<'_, Vec<io::Result<Option<EntryKind>>>>;

    /// What is at each path with links followed, as a transfer plan sees it: one answer per path,
    /// in order, `None` when it cannot be told (missing, a broken link, no access).
    fn followed_kinds(&self, paths: Vec<PathBuf>) -> BoxFuture<'_, Vec<Option<EntryKind>>>;

    fn create_dir<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<()>>;

    /// Renames `from` to `to`. Like the OS call this may replace what is at `to`, so callers
    /// look first.
    fn rename<'a>(&'a self, from: &'a Path, to: &'a Path) -> BoxFuture<'a, io::Result<()>>;

    /// Removes the file or link at `path` (a link is removed, not what it points to).
    fn remove_file<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<()>>;

    /// Removes the empty folder at `path`.
    fn remove_dir<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<()>>;
}

/// The real file system, through `std::fs` on tokio's blocking threads.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsFs;

impl OsFs {
    fn stat(path: &Path) -> io::Result<Option<EntryKind>> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => Ok(Some(browser::local_kind(meta.file_type()))),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn blocking<'a, T: Send + 'static>(
        work: impl FnOnce() -> io::Result<T> + Send + 'static,
    ) -> BoxFuture<'a, io::Result<T>> {
        Box::pin(async move {
            tokio::task::spawn_blocking(work)
                .await
                .unwrap_or_else(|err| Err(io::Error::other(err)))
        })
    }
}

impl LocalFs for OsFs {
    fn home(&self) -> Option<PathBuf> {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .filter(|path| path.is_dir())
    }

    fn canonicalize<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<PathBuf>> {
        let path = path.to_owned();
        Self::blocking(move || std::fs::canonicalize(path))
    }

    fn list<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<Listing>> {
        let path = path.to_owned();
        Self::blocking(move || browser::list_local(&path))
    }

    fn folders<'a>(
        &'a self,
        path: &'a Path,
        limit: usize,
    ) -> BoxFuture<'a, io::Result<Vec<String>>> {
        let path = path.to_owned();
        Self::blocking(move || {
            let mut names = Vec::new();
            for item in std::fs::read_dir(&path)? {
                if names.len() >= limit {
                    break;
                }
                let Ok(item) = item else { continue };
                let Ok(kind) = item.file_type() else { continue };
                let folder = kind.is_dir()
                    || (kind.is_symlink()
                        && std::fs::metadata(item.path()).is_ok_and(|m| m.is_dir()));
                if let (true, Ok(name)) = (folder, item.file_name().into_string()) {
                    names.push(name);
                }
            }
            Ok(names)
        })
    }

    fn kind<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<Option<EntryKind>>> {
        let path = path.to_owned();
        Self::blocking(move || Self::stat(&path))
    }

    fn kinds(&self, paths: Vec<PathBuf>) -> BoxFuture<'_, Vec<io::Result<Option<EntryKind>>>> {
        Box::pin(async move {
            let count = paths.len();
            let look = move || paths.iter().map(|path| Self::stat(path)).collect();
            tokio::task::spawn_blocking(look)
                .await
                .unwrap_or_else(|err| {
                    let reason = err.to_string();
                    (0..count)
                        .map(|_| Err(io::Error::other(reason.clone())))
                        .collect()
                })
        })
    }

    fn followed_kinds(&self, paths: Vec<PathBuf>) -> BoxFuture<'_, Vec<Option<EntryKind>>> {
        Box::pin(async move {
            let count = paths.len();
            let look = move || {
                paths
                    .iter()
                    .map(|path| {
                        let meta = std::fs::metadata(path).ok()?;
                        Some(browser::local_kind(meta.file_type()))
                    })
                    .collect()
            };
            tokio::task::spawn_blocking(look)
                .await
                .unwrap_or_else(|_| vec![None; count])
        })
    }

    fn create_dir<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<()>> {
        let path = path.to_owned();
        Self::blocking(move || std::fs::create_dir(path))
    }

    fn rename<'a>(&'a self, from: &'a Path, to: &'a Path) -> BoxFuture<'a, io::Result<()>> {
        let (from, to) = (from.to_owned(), to.to_owned());
        Self::blocking(move || std::fs::rename(from, to))
    }

    fn remove_file<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<()>> {
        let path = path.to_owned();
        Self::blocking(move || match std::fs::remove_file(&path) {
            // Windows removes a link to a folder (or a junction) as a folder.
            Err(err)
                if cfg!(windows)
                    && std::fs::symlink_metadata(&path)
                        .is_ok_and(|m| m.file_type().is_symlink()) =>
            {
                std::fs::remove_dir(&path).map_err(|_| err)
            }
            other => other,
        })
    }

    fn remove_dir<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<()>> {
        let path = path.to_owned();
        Self::blocking(move || std::fs::remove_dir(path))
    }
}

/// An I/O failure as text that is safe to show.
pub fn io_message(err: &io::Error) -> String {
    display_safe(&err.to_string())
}

fn path_message(path: &Path, err: &io::Error) -> String {
    format!(
        "{}: {}",
        display_safe(&path.to_string_lossy()),
        io_message(err)
    )
}

/// A name that is one plain path component on any platform, so joining it cannot leave its
/// folder.
fn is_plain_name(name: &str) -> bool {
    !(name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']))
}

/// Everything a local delete removes, found by walking without following links.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalDeletePlan {
    /// Files and links, removed first. A link is removed, never what it points to.
    pub files: Vec<PathBuf>,
    /// Folders, each after everything inside it; the picked folder is last.
    pub dirs_deepest_first: Vec<PathBuf>,
    /// How many of `files` are links.
    pub symlinks: usize,
}

impl LocalDeletePlan {
    /// Items the plan removes, the picked one included.
    pub fn total(&self) -> usize {
        self.files.len() + self.dirs_deepest_first.len()
    }

    /// Adds what `other` removes after what this plan removes. Each folder tree stays whole, so
    /// the files of both go first and every folder still follows everything inside it.
    pub fn merge(&mut self, other: Self) {
        self.files.extend(other.files);
        self.dirs_deepest_first.extend(other.dirs_deepest_first);
        self.symlinks += other.symlinks;
    }

    /// Plans deleting every entry of `names` in `folder`, each walked on its own with `limits`
    /// and merged into one plan. The first entry that cannot be planned ends it with its error.
    pub async fn plan_many(
        fs: &dyn LocalFs,
        folder: &Path,
        names: &[String],
        limits: DeleteLimits,
        cancel: &CancelToken,
    ) -> Result<Self, String> {
        let mut merged = Self::default();
        for name in names {
            merged.merge(Self::plan(fs, folder, name, limits, cancel).await?);
        }
        Ok(merged)
    }

    /// Plans deleting the entry `name` of `folder`. `name` must be one plain component; the
    /// home folder and any folder holding it are refused; the entry is looked up in the
    /// folder's listing, so a link to a folder is deleted as the link. The walk stops with an
    /// error at `limits` and when `cancel` fires. Errors are safe to show.
    pub async fn plan(
        fs: &dyn LocalFs,
        folder: &Path,
        name: &str,
        limits: DeleteLimits,
        cancel: &CancelToken,
    ) -> Result<Self, String> {
        if !is_plain_name(name) {
            return Err(DeleteError::BadName(display_safe(name)).to_string());
        }
        let parent = fs
            .canonicalize(folder)
            .await
            .map_err(|err| path_message(folder, &err))?;
        let target = parent.join(name);
        let home = match fs.home() {
            Some(home) => Some(fs.canonicalize(&home).await.unwrap_or(home)),
            None => None,
        };
        if home.is_some_and(|home| home.starts_with(&target)) {
            let shown = display_safe(&target.to_string_lossy());
            return Err(DeleteError::Protected(shown).to_string());
        }
        let listing = fs
            .list(&parent)
            .await
            .map_err(|err| path_message(&parent, &err))?;
        let Some(entry) = listing.entries.into_iter().find(|entry| entry.name == name) else {
            return Err(path_message(&target, &io::ErrorKind::NotFound.into()));
        };
        let mut plan = Self::default();
        match entry.kind {
            EntryKind::Dir => plan.walk(fs, target, limits, cancel).await?,
            EntryKind::Symlink => {
                plan.symlinks += 1;
                plan.files.push(target);
            }
            EntryKind::File | EntryKind::Other => plan.files.push(target),
        }
        Ok(plan)
    }

    async fn walk(
        &mut self,
        fs: &dyn LocalFs,
        root: PathBuf,
        limits: DeleteLimits,
        cancel: &CancelToken,
    ) -> Result<(), String> {
        let mut dirs = Vec::new();
        let mut stack = vec![(root, 0usize)];
        let mut seen = 0usize;
        while let Some((dir, depth)) = stack.pop() {
            if cancel.is_cancelled() {
                return Err(DeleteError::Cancelled.to_string());
            }
            let listing = fs
                .list(&dir)
                .await
                .map_err(|err| path_message(&dir, &err))?;
            for entry in listing.entries {
                seen += 1;
                if seen > limits.max_entries {
                    return Err(DeleteError::TooMany(limits.max_entries).to_string());
                }
                if !is_plain_name(&entry.name) {
                    return Err(DeleteError::BadName(display_safe(&entry.name)).to_string());
                }
                let path = dir.join(&entry.name);
                match entry.kind {
                    EntryKind::Dir if depth + 1 > limits.max_depth => {
                        return Err(DeleteError::TooDeep(limits.max_depth).to_string());
                    }
                    EntryKind::Dir => stack.push((path, depth + 1)),
                    EntryKind::Symlink => {
                        self.symlinks += 1;
                        self.files.push(path);
                    }
                    EntryKind::File | EntryKind::Other => self.files.push(path),
                }
            }
            dirs.push(dir);
        }
        // A folder is visited before anything inside it, so the reverse puts the inside first.
        self.dirs_deepest_first = dirs.into_iter().rev().collect();
        Ok(())
    }

    /// Removes the files, then the folders deepest first, and stops at the first failure or when
    /// `cancel` fires. Nothing is removed unless every folder holding a planned item is still a
    /// plain folder, not a link put there since the walk.
    pub async fn execute(&self, fs: &dyn LocalFs, cancel: &CancelToken) -> DeleteReport {
        let mut report = DeleteReport {
            removed: 0,
            total: self.total(),
            stopped: None,
        };
        if let Err(reason) = self.recheck_folders(fs).await {
            report.stopped = Some(reason);
            return report;
        }
        let files = self.files.iter().map(|path| (path, false));
        let dirs = self.dirs_deepest_first.iter().map(|path| (path, true));
        for (path, is_dir) in files.chain(dirs) {
            if cancel.is_cancelled() {
                report.stopped = Some(DeleteError::Cancelled.to_string());
                break;
            }
            let result = if is_dir {
                fs.remove_dir(path).await
            } else {
                fs.remove_file(path).await
            };
            match result {
                Ok(()) => report.removed += 1,
                Err(err) => {
                    report.stopped = Some(path_message(path, &err));
                    break;
                }
            }
        }
        report
    }

    /// The outermost folder must still be its own canonical path and every folder inside it
    /// still a folder, not a link.
    async fn recheck_folders(&self, fs: &dyn LocalFs) -> Result<(), String> {
        let folders: BTreeSet<(usize, &Path)> = self
            .files
            .iter()
            .chain(&self.dirs_deepest_first)
            .filter_map(|path| path.parent())
            .map(|folder| (folder.components().count(), folder))
            .collect();
        let Some(&(depth, _)) = folders.first() else {
            return Ok(());
        };
        let changed = |folder: &Path| {
            DeleteError::Changed(display_safe(&folder.to_string_lossy())).to_string()
        };
        for &(level, folder) in &folders {
            let intact = if level == depth {
                fs.canonicalize(folder).await.ok().as_deref() == Some(folder)
            } else {
                matches!(fs.kind(folder).await, Ok(Some(EntryKind::Dir)))
            };
            if !intact {
                return Err(changed(folder));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub use memory::MemoryLocalFs;

#[cfg(test)]
mod memory {
    use std::collections::{BTreeMap, HashSet};
    use std::sync::{Arc, Mutex};

    use transitus_ssh::sftp::FileEntry;

    use super::*;

    #[derive(Default)]
    struct Tree {
        nodes: BTreeMap<PathBuf, EntryKind>,
        home: Option<PathBuf>,
        refused: HashSet<PathBuf>,
    }

    /// A local file system in memory: folders, files and links (which point nowhere), a home
    /// folder and paths whose removal fails.
    #[derive(Clone, Default)]
    pub struct MemoryLocalFs {
        tree: Arc<Mutex<Tree>>,
    }

    fn missing(path: &Path) -> io::Error {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("{} not found", path.display()),
        )
    }

    impl MemoryLocalFs {
        pub fn new() -> Self {
            Self::default()
        }

        fn add(&self, path: &Path, kind: EntryKind) {
            let mut tree = self.tree.lock().unwrap();
            for folder in path.ancestors().skip(1) {
                if !folder.as_os_str().is_empty() {
                    tree.nodes.insert(folder.to_owned(), EntryKind::Dir);
                }
            }
            tree.nodes.insert(path.to_owned(), kind);
        }

        pub fn add_dir(&self, path: impl AsRef<Path>) {
            self.add(path.as_ref(), EntryKind::Dir);
        }

        pub fn add_file(&self, path: impl AsRef<Path>) {
            self.add(path.as_ref(), EntryKind::File);
        }

        pub fn add_link(&self, path: impl AsRef<Path>) {
            self.add(path.as_ref(), EntryKind::Symlink);
        }

        pub fn set_home(&self, path: impl AsRef<Path>) {
            self.tree.lock().unwrap().home = Some(path.as_ref().to_owned());
        }

        /// Removing `path` fails from now on.
        pub fn refuse_removing(&self, path: impl AsRef<Path>) {
            let path = path.as_ref().to_owned();
            self.tree.lock().unwrap().refused.insert(path);
        }

        pub fn kind_of(&self, path: impl AsRef<Path>) -> Option<EntryKind> {
            self.tree.lock().unwrap().nodes.get(path.as_ref()).copied()
        }

        pub fn exists(&self, path: impl AsRef<Path>) -> bool {
            self.kind_of(path).is_some()
        }

        pub fn paths(&self) -> Vec<PathBuf> {
            self.tree.lock().unwrap().nodes.keys().cloned().collect()
        }

        fn now<T: Send + 'static>(result: io::Result<T>) -> BoxFuture<'static, io::Result<T>> {
            Box::pin(async move { result })
        }

        fn removable(&self, path: &Path, dir: bool) -> io::Result<()> {
            let mut tree = self.tree.lock().unwrap();
            if tree.refused.contains(path) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "permission denied",
                ));
            }
            let has_children = tree.nodes.keys().any(|p| p.parent() == Some(path));
            match tree.nodes.get(path).copied() {
                None => Err(missing(path)),
                Some(EntryKind::Dir) if !dir => Err(io::Error::other("is a folder")),
                Some(EntryKind::Dir) if has_children => Err(io::Error::other("folder not empty")),
                Some(kind) if dir && kind != EntryKind::Dir => {
                    Err(io::Error::other("not a folder"))
                }
                Some(_) => {
                    tree.nodes.remove(path);
                    Ok(())
                }
            }
        }
    }

    impl LocalFs for MemoryLocalFs {
        fn home(&self) -> Option<PathBuf> {
            self.tree.lock().unwrap().home.clone()
        }

        fn canonicalize<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<PathBuf>> {
            let mut out = PathBuf::new();
            for part in path.components() {
                match part {
                    std::path::Component::CurDir => {}
                    std::path::Component::ParentDir => {
                        out.pop();
                    }
                    other => out.push(other),
                }
            }
            let result = if self.exists(&out) {
                Ok(out)
            } else {
                Err(missing(path))
            };
            Self::now(result)
        }

        fn list<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<Listing>> {
            let tree = self.tree.lock().unwrap();
            let result = match tree.nodes.get(path) {
                Some(EntryKind::Dir) => Ok(Listing {
                    path: path.to_string_lossy().into_owned(),
                    entries: tree
                        .nodes
                        .iter()
                        .filter(|(child, _)| child.parent() == Some(path))
                        .map(|(child, kind)| FileEntry {
                            name: child
                                .file_name()
                                .map(|name| name.to_string_lossy().into_owned())
                                .unwrap_or_default(),
                            kind: *kind,
                            size: (*kind == EntryKind::File).then_some(0),
                            mode: Some(0o644),
                            modified: None,
                        })
                        .collect(),
                }),
                Some(_) => Err(io::Error::other("not a folder")),
                None => Err(missing(path)),
            };
            Self::now(result)
        }

        fn folders<'a>(
            &'a self,
            path: &'a Path,
            limit: usize,
        ) -> BoxFuture<'a, io::Result<Vec<String>>> {
            let tree = self.tree.lock().unwrap();
            let result = match tree.nodes.get(path) {
                Some(EntryKind::Dir) => Ok(tree
                    .nodes
                    .iter()
                    .filter(|(child, kind)| {
                        child.parent() == Some(path) && **kind == EntryKind::Dir
                    })
                    .filter_map(|(child, _)| child.file_name())
                    .map(|name| name.to_string_lossy().into_owned())
                    .take(limit)
                    .collect()),
                Some(_) => Err(io::Error::other("not a folder")),
                None => Err(missing(path)),
            };
            Self::now(result)
        }

        fn kind<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<Option<EntryKind>>> {
            Self::now(Ok(self.kind_of(path)))
        }

        fn kinds(&self, paths: Vec<PathBuf>) -> BoxFuture<'_, Vec<io::Result<Option<EntryKind>>>> {
            let kinds = paths.iter().map(|path| Ok(self.kind_of(path))).collect();
            Box::pin(async move { kinds })
        }

        fn followed_kinds(&self, paths: Vec<PathBuf>) -> BoxFuture<'_, Vec<Option<EntryKind>>> {
            let kinds = paths
                .iter()
                .map(|path| {
                    self.kind_of(path)
                        .filter(|kind| *kind != EntryKind::Symlink)
                })
                .collect();
            Box::pin(async move { kinds })
        }

        fn create_dir<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<()>> {
            let result = if self.exists(path) {
                Err(io::ErrorKind::AlreadyExists.into())
            } else if path.parent().and_then(|p| self.kind_of(p)) != Some(EntryKind::Dir) {
                Err(missing(path))
            } else {
                self.add_dir(path);
                Ok(())
            };
            Self::now(result)
        }

        /// Replaces what is at `to`, as the OS call may.
        fn rename<'a>(&'a self, from: &'a Path, to: &'a Path) -> BoxFuture<'a, io::Result<()>> {
            let mut tree = self.tree.lock().unwrap();
            if !tree.nodes.contains_key(from) {
                return Self::now(Err(missing(from)));
            }
            tree.nodes.retain(|path, _| !path.starts_with(to));
            let moved: Vec<_> = tree
                .nodes
                .keys()
                .filter(|path| path.starts_with(from))
                .cloned()
                .collect();
            for path in moved {
                let kind = tree.nodes.remove(&path).expect("listed");
                let rest = path.strip_prefix(from).expect("below from");
                tree.nodes.insert(to.join(rest), kind);
            }
            Self::now(Ok(()))
        }

        fn remove_file<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<()>> {
            Self::now(self.removable(path, false))
        }

        fn remove_dir<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<()>> {
            Self::now(self.removable(path, true))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> PathBuf {
        PathBuf::from("/work")
    }

    async fn plan(fs: &MemoryLocalFs, name: &str) -> Result<LocalDeletePlan, String> {
        let cancel = CancelToken::new();
        LocalDeletePlan::plan(fs, &root(), name, DeleteLimits::default(), &cancel).await
    }

    #[tokio::test]
    async fn a_folder_is_planned_inside_out_with_links_as_links() {
        let fs = MemoryLocalFs::new();
        fs.add_file(root().join("t/a.txt"));
        fs.add_file(root().join("t/sub/b.txt"));
        fs.add_link(root().join("t/link"));

        let plan = plan(&fs, "t").await.unwrap();

        assert_eq!(plan.total(), 5);
        assert_eq!(plan.symlinks, 1);
        assert_eq!(
            plan.dirs_deepest_first,
            [root().join("t/sub"), root().join("t")]
        );
        let report = plan.execute(&fs, &CancelToken::new()).await;
        assert_eq!((report.removed, report.total), (5, 5));
        assert_eq!(report.stopped, None);
        assert_eq!(fs.paths(), [PathBuf::from("/"), root()]);
    }

    #[tokio::test]
    async fn the_home_folder_and_folders_holding_it_are_refused() {
        let fs = MemoryLocalFs::new();
        fs.add_file(root().join("me/notes.txt"));
        fs.add_file(root().join("other.txt"));
        fs.set_home(root().join("me"));

        assert!(plan(&fs, "me").await.unwrap_err().contains("never deleted"));
        let cancel = CancelToken::new();
        let above = LocalDeletePlan::plan(
            &fs,
            Path::new("/"),
            "work",
            DeleteLimits::default(),
            &cancel,
        )
        .await;
        assert!(above.unwrap_err().contains("never deleted"));
        let dotted = LocalDeletePlan::plan(
            &fs,
            &root().join("me/.."),
            "me",
            DeleteLimits::default(),
            &cancel,
        )
        .await;
        assert!(dotted.unwrap_err().contains("never deleted"));
        assert!(plan(&fs, "other.txt").await.is_ok());
    }

    #[tokio::test]
    async fn names_that_are_not_one_component_and_big_trees_are_refused() {
        let fs = MemoryLocalFs::new();
        for i in 0..5 {
            fs.add_file(root().join(format!("t/f{i}")));
        }
        for name in ["", ".", "..", "a/b", "a\\b"] {
            assert!(plan(&fs, name).await.is_err(), "{name:?}");
        }
        let cancel = CancelToken::new();
        let limits = DeleteLimits {
            max_entries: 3,
            ..DeleteLimits::default()
        };
        let big = LocalDeletePlan::plan(&fs, &root(), "t", limits, &cancel).await;
        assert!(big.unwrap_err().contains("more than 3"));
    }

    #[tokio::test]
    async fn a_failure_stops_the_delete_and_a_swapped_folder_stops_it_before_anything_goes() {
        let fs = MemoryLocalFs::new();
        fs.add_file(root().join("t/a"));
        fs.add_file(root().join("t/b"));
        let plan_t = plan(&fs, "t").await.unwrap();
        fs.refuse_removing(root().join("t/b"));

        let report = plan_t.execute(&fs, &CancelToken::new()).await;
        assert_eq!((report.removed, report.total), (1, 3));
        assert!(report.stopped.unwrap().contains("permission denied"));

        fs.add_file(root().join("u/inner/c"));
        let plan_u = plan(&fs, "u").await.unwrap();
        fs.rename(&root().join("u/inner"), &root().join("moved"))
            .await
            .unwrap();
        fs.add_link(root().join("u/inner"));
        let report = plan_u.execute(&fs, &CancelToken::new()).await;
        assert_eq!(report.removed, 0);
        assert!(report.stopped.unwrap().contains("changed"));
        assert!(fs.exists(root().join("moved/c")));
    }

    #[tokio::test]
    async fn kinds_keep_the_order_and_report_nothing_for_a_missing_path() {
        let fs = MemoryLocalFs::new();
        fs.add_file(root().join("a"));
        fs.add_dir(root().join("d"));
        fs.add_link(root().join("l"));

        let kinds = fs
            .kinds(vec![
                root().join("d"),
                root().join("gone"),
                root().join("l"),
                root().join("a"),
            ])
            .await;

        let kinds: Vec<_> = kinds.into_iter().map(Result::unwrap).collect();
        assert_eq!(
            kinds,
            [
                Some(EntryKind::Dir),
                None,
                Some(EntryKind::Symlink),
                Some(EntryKind::File)
            ]
        );
        let real = tempfile::tempdir().unwrap();
        std::fs::write(real.path().join("f"), b"f").unwrap();
        let kinds = OsFs
            .kinds(vec![real.path().join("gone"), real.path().join("f")])
            .await;
        assert_eq!(kinds[0].as_ref().unwrap(), &None);
        assert_eq!(kinds[1].as_ref().unwrap(), &Some(EntryKind::File));
    }

    fn sorted(mut names: Vec<String>) -> Vec<String> {
        names.sort();
        names
    }

    #[tokio::test]
    async fn the_memory_folders_are_the_subfolders_only_capped_and_a_missing_one_fails() {
        let fs = MemoryLocalFs::new();
        fs.add_dir(root().join("b"));
        fs.add_dir(root().join("a/deep"));
        fs.add_file(root().join("file"));
        fs.add_link(root().join("link"));

        let all = fs.folders(&root(), 10).await.unwrap();
        let one = fs.folders(&root(), 1).await.unwrap();

        assert_eq!(sorted(all), ["a", "b"]);
        assert_eq!(one.len(), 1);
        assert!(fs.folders(&root().join("file"), 10).await.is_err());
        assert!(fs.folders(&root().join("gone"), 10).await.is_err());
    }

    #[tokio::test]
    async fn the_real_folders_are_the_subfolders_only_capped_and_a_missing_one_fails() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["b", "a", "c"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        std::fs::write(dir.path().join("file"), b"f").unwrap();

        let all = OsFs.folders(dir.path(), 10).await.unwrap();
        let capped = OsFs.folders(dir.path(), 2).await.unwrap();

        assert_eq!(sorted(all), ["a", "b", "c"]);
        assert_eq!(capped.len(), 2);
        assert!(OsFs.folders(&dir.path().join("gone"), 10).await.is_err());
        assert!(OsFs.folders(&dir.path().join("file"), 10).await.is_err());
    }

    #[tokio::test]
    async fn a_link_to_a_folder_is_a_folder_and_a_link_to_a_file_is_not() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("real")).unwrap();
        std::fs::write(dir.path().join("f"), b"f").unwrap();
        let link = |target: &str, name: &str, is_dir: bool| {
            let (target, link) = (dir.path().join(target), dir.path().join(name));
            #[cfg(unix)]
            let made = std::os::unix::fs::symlink(&target, &link);
            #[cfg(windows)]
            let made = if is_dir {
                std::os::windows::fs::symlink_dir(&target, &link)
            } else {
                std::os::windows::fs::symlink_file(&target, &link)
            };
            #[cfg(unix)]
            let _ = is_dir;
            made.is_ok()
        };
        // Making a link can need a privilege (Windows); without it there is nothing to look at.
        if !(link("real", "to-dir", true) && link("f", "to-file", false)) {
            return;
        }

        let found = OsFs.folders(dir.path(), 10).await.unwrap();

        assert_eq!(sorted(found), ["real", "to-dir"]);
    }

    #[tokio::test]
    async fn followed_kinds_cannot_tell_a_link_or_a_missing_path() {
        let fs = MemoryLocalFs::new();
        fs.add_file(root().join("a"));
        fs.add_link(root().join("l"));

        let kinds = fs
            .followed_kinds(vec![
                root().join("a"),
                root().join("l"),
                root().join("gone"),
            ])
            .await;

        assert_eq!(kinds, [Some(EntryKind::File), None, None]);
    }

    #[tokio::test]
    async fn followed_kinds_follow_a_real_link_and_give_none_for_a_broken_one() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f"), b"f").unwrap();
        std::fs::create_dir(dir.path().join("d")).unwrap();
        let link = |target: &str, name: &str, is_dir: bool| {
            let (target, link) = (dir.path().join(target), dir.path().join(name));
            #[cfg(unix)]
            let made = std::os::unix::fs::symlink(&target, &link);
            #[cfg(windows)]
            let made = if is_dir {
                std::os::windows::fs::symlink_dir(&target, &link)
            } else {
                std::os::windows::fs::symlink_file(&target, &link)
            };
            #[cfg(unix)]
            let _ = is_dir;
            made.is_ok()
        };
        // Making a link can need a privilege (Windows); without it there is nothing to look at.
        if !(link("f", "to-file", false)
            && link("d", "to-dir", true)
            && link("missing", "broken", false))
        {
            return;
        }

        let kinds = OsFs
            .followed_kinds(
                ["to-file", "to-dir", "broken", "f"]
                    .map(|name| dir.path().join(name))
                    .to_vec(),
            )
            .await;

        assert_eq!(
            kinds,
            [
                Some(EntryKind::File),
                Some(EntryKind::Dir),
                None,
                Some(EntryKind::File)
            ]
        );
    }

    #[tokio::test]
    async fn the_real_file_system_creates_renames_and_deletes() {
        let dir = tempfile::tempdir().unwrap();
        let fs = OsFs;
        let base = fs.canonicalize(dir.path()).await.unwrap();
        fs.create_dir(&base.join("made")).await.unwrap();
        std::fs::write(base.join("made/a.txt"), b"a").unwrap();
        fs.rename(&base.join("made"), &base.join("named"))
            .await
            .unwrap();
        assert_eq!(
            fs.kind(&base.join("named")).await.unwrap(),
            Some(EntryKind::Dir)
        );
        assert_eq!(fs.kind(&base.join("made")).await.unwrap(), None);

        let cancel = CancelToken::new();
        let plan = LocalDeletePlan::plan(&fs, &base, "named", DeleteLimits::default(), &cancel)
            .await
            .unwrap();
        assert_eq!(plan.total(), 2);
        let report = plan.execute(&fs, &cancel).await;
        assert_eq!((report.removed, report.stopped), (2, None));
        assert!(!base.join("named").exists());
    }

    #[tokio::test]
    async fn merging_plans_keeps_each_tree_inside_out_and_sums_the_counts() {
        let fs = MemoryLocalFs::new();
        fs.add_file(root().join("t1/a.txt"));
        fs.add_file(root().join("t1/sub/b.txt"));
        fs.add_file(root().join("t2/c.txt"));
        fs.add_link(root().join("link"));
        fs.add_file(root().join("keep.txt"));
        let cancel = CancelToken::new();
        let names: Vec<String> = ["t1", "t2", "link"].map(str::to_owned).into();

        let merged =
            LocalDeletePlan::plan_many(&fs, &root(), &names, DeleteLimits::default(), &cancel)
                .await
                .unwrap();

        assert_eq!(
            merged.files,
            [
                root().join("t1/a.txt"),
                root().join("t1/sub/b.txt"),
                root().join("t2/c.txt"),
                root().join("link"),
            ]
        );
        assert_eq!(
            merged.dirs_deepest_first,
            [root().join("t1/sub"), root().join("t1"), root().join("t2")]
        );
        assert_eq!(merged.symlinks, 1);
        assert_eq!(merged.total(), 7);
        let report = merged.execute(&fs, &cancel).await;
        assert_eq!((report.removed, report.total, report.stopped), (7, 7, None));
        assert!(fs.exists(root().join("keep.txt")));
        assert!(!fs.exists(root().join("t1")));
    }

    #[tokio::test]
    async fn one_entry_that_cannot_be_planned_ends_the_whole_plan() {
        let fs = MemoryLocalFs::new();
        fs.add_file(root().join("a.txt"));
        fs.add_file(root().join("me/notes.txt"));
        fs.set_home(root().join("me"));
        let names: Vec<String> = ["a.txt", "me"].map(str::to_owned).into();

        let outcome = LocalDeletePlan::plan_many(
            &fs,
            &root(),
            &names,
            DeleteLimits::default(),
            &CancelToken::new(),
        )
        .await;

        assert!(outcome.unwrap_err().contains("never deleted"));
        assert!(fs.exists(root().join("a.txt")));
    }
}
