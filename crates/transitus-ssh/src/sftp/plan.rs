//! Turning a picked file or folder into transfer requests.
//!
//! Planning a download is where untrusted remote names meet local paths: every name from a
//! listing goes through [`sanitize_component`], entries that fail are reported in
//! [`TransferPlan::skipped`] instead of transferred, and symbolic links are never followed (a
//! hostile server could point one out of the tree). Planning also creates the folders the files
//! will land in (locally for a download, on the server for an upload), so a job only ever writes
//! one file.
//!
//! The walk is bounded ([`MAX_PLAN_ENTRIES`], [`MAX_PLAN_DEPTH`]) so a huge or endlessly nested
//! remote tree cannot exhaust memory.
//!
//! [`plan_delete`] is the same walk for a recursive delete on the server, with the same rule for
//! links and tighter bounds ([`DeleteLimits`]), and [`DeletePlan::execute`] carries it out.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use super::{EntryKind, FileEntry, RemoteFs, SftpError};
use crate::transfer::paths::{
    display_safe, remote_file_name, remote_join, remote_parent, sanitize_component,
};
use crate::transfer::{
    CancelToken, TransferError, TransferOptions, TransferProtocol, TransferRequest,
};

/// Most entries one plan will look at.
pub const MAX_PLAN_ENTRIES: usize = 50_000;
/// Deepest folder nesting one plan will follow.
pub const MAX_PLAN_DEPTH: usize = 32;

/// An entry a plan left out, with the reason (both safe to show).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanSkip {
    pub name: String,
    pub reason: String,
}

/// The jobs to enqueue for one picked item, plus what was left out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransferPlan {
    pub requests: Vec<TransferRequest>,
    pub skipped: Vec<PlanSkip>,
}

impl TransferPlan {
    fn skip(&mut self, name: &str, reason: impl Into<String>) {
        self.skipped.push(PlanSkip {
            name: display_safe(name),
            reason: reason.into(),
        });
    }
}

fn too_many() -> TransferError {
    TransferError::Other(format!(
        "the folder has more than {MAX_PLAN_ENTRIES} entries; transfer it in parts"
    ))
}

/// Plans downloading the remote file or folder `remote_path` into `local_dir` (as
/// `local_dir/<name>`). A folder is walked and its files become one request each; empty folders
/// are created locally.
pub async fn plan_download(
    fs: &dyn RemoteFs,
    remote_path: &str,
    local_dir: &Path,
    options: TransferOptions,
) -> Result<TransferPlan, TransferError> {
    let name = remote_file_name(remote_path).ok_or(crate::transfer::PathError::Empty)?;
    let target = local_dir.join(sanitize_component(name)?);
    plan_download_to(fs, remote_path, &target, options).await
}

/// [`plan_download`] saving the item as `target` itself instead of `local_dir/<name>`, for a
/// download the user renamed. `target` must already be a safe local path.
pub async fn plan_download_to(
    fs: &dyn RemoteFs,
    remote_path: &str,
    target: &Path,
    options: TransferOptions,
) -> Result<TransferPlan, TransferError> {
    let entry = fs
        .stat(remote_path)
        .await?
        .ok_or_else(|| SftpError::NotFound(display_safe(remote_path)))?;

    let mut plan = TransferPlan::default();
    match entry.kind {
        EntryKind::File => plan.requests.push(download_request(
            remote_path.to_owned(),
            target.to_owned(),
            entry.size,
            options,
        )),
        EntryKind::Dir => walk_remote(fs, remote_path, target, options, &mut plan).await?,
        EntryKind::Symlink | EntryKind::Other => {
            return Err(TransferError::Remote(format!(
                "`{}` is neither a file nor a folder",
                display_safe(remote_path)
            )));
        }
    }
    Ok(plan)
}

fn download_request(
    remote: String,
    local: PathBuf,
    size: Option<u64>,
    options: TransferOptions,
) -> TransferRequest {
    let mut request =
        TransferRequest::download(TransferProtocol::Sftp, remote, local).with_options(options);
    request.bytes_total = size;
    request
}

async fn walk_remote(
    fs: &dyn RemoteFs,
    remote_root: &str,
    local_root: &Path,
    options: TransferOptions,
    plan: &mut TransferPlan,
) -> Result<(), TransferError> {
    let mut stack = vec![(remote_root.to_owned(), local_root.to_owned(), 0usize)];
    let mut seen_entries = 0usize;
    while let Some((remote_dir, local_dir, depth)) = stack.pop() {
        if let Err(reason) = ensure_local_dir(&local_dir).await {
            plan.skip(&remote_dir, reason);
            continue;
        }
        let mut entries = fs.list(&remote_dir).await?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let mut taken: HashSet<String> = HashSet::new();
        for entry in entries {
            seen_entries += 1;
            if seen_entries > MAX_PLAN_ENTRIES {
                return Err(too_many());
            }
            let Some((clean, remote)) = accept_entry(&entry, &remote_dir, &mut taken, plan) else {
                continue;
            };
            let local = local_dir.join(&clean);
            match entry.kind {
                EntryKind::File => plan
                    .requests
                    .push(download_request(remote, local, entry.size, options)),
                EntryKind::Dir if depth + 1 > MAX_PLAN_DEPTH => {
                    plan.skip(&entry.name, "the folders are nested too deeply");
                }
                EntryKind::Dir => stack.push((remote, local, depth + 1)),
                EntryKind::Symlink => plan.skip(&entry.name, "symbolic links are not followed"),
                EntryKind::Other => plan.skip(&entry.name, "not a regular file or folder"),
            }
        }
    }
    Ok(())
}

/// Sanitizes one listed name and rejects duplicates after sanitizing (case-insensitively, since
/// the local file system may be). Returns the local name and the remote path, or records why not.
fn accept_entry(
    entry: &FileEntry,
    remote_dir: &str,
    taken: &mut HashSet<String>,
    plan: &mut TransferPlan,
) -> Option<(String, String)> {
    let clean = match sanitize_component(&entry.name) {
        Ok(clean) => clean,
        Err(err) => {
            plan.skip(&entry.name, err.to_string());
            return None;
        }
    };
    if !taken.insert(clean.to_lowercase()) {
        plan.skip(
            &entry.name,
            "another entry has the same name once made safe for this computer",
        );
        return None;
    }
    Some((clean, remote_join(remote_dir, &entry.name)))
}

/// Creates `dir` (and parents) unless it is, or would go through, something that is not a plain
/// folder. Returns the reason to skip otherwise.
async fn ensure_local_dir(dir: &Path) -> Result<(), String> {
    match tokio::fs::symlink_metadata(dir).await {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err("a symbolic link is in the way".to_owned())
        }
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err("a file with that name is in the way".to_owned()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => tokio::fs::create_dir_all(dir)
            .await
            .map_err(|err| format!("cannot create the folder: {err}")),
        Err(err) => Err(format!("cannot inspect the folder: {err}")),
    }
}

/// Plans uploading the local file or folder `local_path` into the remote folder `remote_dir`.
/// A folder is walked and its files become one request each; the folders are created on the
/// server (existing ones are reused). Symbolic links are skipped.
pub async fn plan_upload(
    fs: &dyn RemoteFs,
    local_path: &Path,
    remote_dir: &str,
    options: TransferOptions,
) -> Result<TransferPlan, TransferError> {
    let name = local_name(local_path)
        .ok_or_else(|| TransferError::Other("the name is not valid text".to_owned()))?;
    plan_upload_to(fs, local_path, &remote_join(remote_dir, &name), options).await
}

/// [`plan_upload`] saving the item as the server path `target` itself instead of
/// `remote_dir/<name>`, for an upload the user renamed.
pub async fn plan_upload_to(
    fs: &dyn RemoteFs,
    local_path: &Path,
    target: &str,
    options: TransferOptions,
) -> Result<TransferPlan, TransferError> {
    let meta = tokio::fs::metadata(local_path)
        .await
        .map_err(|err| TransferError::local("cannot read the local item", &err))?;

    let mut plan = TransferPlan::default();
    if meta.is_file() {
        plan.requests.push(upload_request(
            local_path.to_owned(),
            target.to_owned(),
            meta.len(),
            options,
        ));
    } else if meta.is_dir() {
        walk_local(fs, local_path, target, options, &mut plan).await?;
    } else {
        return Err(TransferError::Local(
            "the item is neither a file nor a folder".to_owned(),
        ));
    }
    Ok(plan)
}

fn local_name(path: &Path) -> Option<String> {
    path.file_name()?.to_str().map(ToOwned::to_owned)
}

fn upload_request(
    local: PathBuf,
    remote: String,
    size: u64,
    options: TransferOptions,
) -> TransferRequest {
    TransferRequest::upload(TransferProtocol::Sftp, local, remote)
        .with_total(size)
        .with_options(options)
}

async fn ensure_remote_dir(fs: &dyn RemoteFs, path: &str) -> Result<(), TransferError> {
    match fs.stat(path).await? {
        Some(entry) if entry.kind == EntryKind::Dir => Ok(()),
        Some(_) => Err(TransferError::Remote(format!(
            "`{}` exists and is not a folder",
            display_safe(path)
        ))),
        None => Ok(fs.create_dir(path).await?),
    }
}

async fn walk_local(
    fs: &dyn RemoteFs,
    local_root: &Path,
    remote_root: &str,
    options: TransferOptions,
    plan: &mut TransferPlan,
) -> Result<(), TransferError> {
    let mut stack = vec![(local_root.to_owned(), remote_root.to_owned(), 0usize)];
    let mut seen_entries = 0usize;
    while let Some((local_dir, remote_dir, depth)) = stack.pop() {
        ensure_remote_dir(fs, &remote_dir).await?;
        let mut reader = tokio::fs::read_dir(&local_dir)
            .await
            .map_err(|err| TransferError::local("cannot list the local folder", &err))?;
        let mut children = Vec::new();
        while let Some(child) = reader
            .next_entry()
            .await
            .map_err(|err| TransferError::local("cannot list the local folder", &err))?
        {
            children.push(child);
        }
        children.sort_by_key(tokio::fs::DirEntry::file_name);
        for child in children {
            seen_entries += 1;
            if seen_entries > MAX_PLAN_ENTRIES {
                return Err(too_many());
            }
            let path = child.path();
            let Some(name) = local_name(&path) else {
                plan.skip(
                    &child.file_name().to_string_lossy(),
                    "the name is not valid text",
                );
                continue;
            };
            let remote = remote_join(&remote_dir, &name);
            let file_type = child
                .file_type()
                .await
                .map_err(|err| TransferError::local("cannot inspect the local item", &err))?;
            if file_type.is_symlink() {
                plan.skip(&name, "symbolic links are not followed");
            } else if file_type.is_file() {
                let size = child
                    .metadata()
                    .await
                    .map_err(|err| TransferError::local("cannot inspect the local file", &err))?
                    .len();
                plan.requests
                    .push(upload_request(path, remote, size, options));
            } else if file_type.is_dir() {
                if depth + 1 > MAX_PLAN_DEPTH {
                    plan.skip(&name, "the folders are nested too deeply");
                } else {
                    stack.push((path, remote, depth + 1));
                }
            } else {
                plan.skip(&name, "not a regular file or folder");
            }
        }
    }
    Ok(())
}

/// How far the walk that plans a recursive delete goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeleteLimits {
    /// Most entries below the picked folder.
    pub max_entries: usize,
    /// Deepest folder nesting below the picked folder.
    pub max_depth: usize,
}

impl Default for DeleteLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_depth: MAX_PLAN_DEPTH,
        }
    }
}

/// Why a delete was not planned.
#[derive(Debug, thiserror::Error)]
pub enum DeleteError {
    #[error(transparent)]
    Fs(#[from] SftpError),
    #[error("`{0}` is the root or the home folder, or holds it, and is never deleted")]
    Protected(String),
    #[error("`{0}` is not a name that can be deleted")]
    BadName(String),
    #[error("there are more than {0} items inside; delete it in parts")]
    TooMany(usize),
    #[error("the folders are nested more than {0} levels deep; delete from the inside out")]
    TooDeep(usize),
    #[error("`{0}` changed after the count and is no longer a plain folder")]
    Changed(String),
    #[error("the delete was cancelled")]
    Cancelled,
}

/// Everything a recursive delete removes, found by walking the folder without following links.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeletePlan {
    /// Files and links, removed first. A link is removed, never what it points to.
    pub files: Vec<String>,
    /// Folders, each after everything inside it; the picked folder is last.
    pub dirs_deepest_first: Vec<String>,
    /// How many of `files` are links.
    pub symlinks: usize,
}

/// What [`DeletePlan::execute`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteReport {
    pub removed: usize,
    pub total: usize,
    /// Why it stopped early (safe to show); nothing after that point was touched.
    pub stopped: Option<String>,
}

impl DeletePlan {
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

    /// Removes the files, then the folders deepest first, and stops at the first failure or when
    /// `cancel` fires. What was removed stays removed. Nothing is removed unless every folder
    /// holding a planned item is still a plain folder, not a link put there since the walk.
    pub async fn execute(&self, fs: &dyn RemoteFs, cancel: &CancelToken) -> DeleteReport {
        let mut report = DeleteReport {
            removed: 0,
            total: self.total(),
            stopped: None,
        };
        if let Err(err) = self.recheck_folders(fs).await {
            report.stopped = Some(display_safe(&err.to_string()));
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
                    report.stopped = Some(format!("{}: {err}", display_safe(path)));
                    break;
                }
            }
        }
        report
    }

    /// Looks again at every folder holding a planned item, outermost first. The outermost must
    /// still be its own canonical path and each one inside it still a folder (not a link) in its
    /// parent's listing, so no path in the plan runs through a link put there since the walk.
    async fn recheck_folders(&self, fs: &dyn RemoteFs) -> Result<(), DeleteError> {
        let folders: BTreeSet<(usize, String)> = self
            .files
            .iter()
            .chain(&self.dirs_deepest_first)
            .filter_map(|path| remote_parent(path))
            .map(|folder| (folder.len(), folder))
            .collect();
        let mut listings: HashMap<String, Vec<FileEntry>> = HashMap::new();
        for (_, folder) in &folders {
            let parent = remote_parent(folder).filter(|p| folders.contains(&(p.len(), p.clone())));
            let Some(parent) = parent else {
                if fs.canonicalize(folder).await? != *folder {
                    return Err(DeleteError::Changed(display_safe(folder)));
                }
                continue;
            };
            if !listings.contains_key(&parent) {
                listings.insert(parent.clone(), fs.list(&parent).await?);
            }
            let name = remote_file_name(folder);
            let intact = listings[&parent]
                .iter()
                .any(|entry| Some(entry.name.as_str()) == name && entry.kind == EntryKind::Dir);
            if !intact {
                return Err(DeleteError::Changed(display_safe(folder)));
            }
        }
        Ok(())
    }
}

/// Whether deleting `target` would remove `home` (or the root) with it.
fn holds_home(target: &str, home: &str) -> bool {
    let home = home.trim_end_matches('/');
    let target = target.trim_end_matches('/');
    home == target
        || home
            .strip_prefix(target)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// A name that is one plain path component, so joining it cannot leave its folder.
fn is_plain_name(name: &str) -> bool {
    !(name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']))
}

/// Plans deleting the file, link or folder `name` in `folder` on the server. A folder is walked
/// and everything below it is listed; links are listed as links and never followed.
///
/// `name` must be one plain component. The home folder and any folder holding it are refused,
/// and the picked item is looked up without following it, so a link to a folder is deleted as
/// the link. The walk stops with an error at [`DeleteLimits`] and when `cancel` fires.
pub async fn plan_delete(
    fs: &dyn RemoteFs,
    folder: &str,
    name: &str,
    limits: DeleteLimits,
    cancel: &CancelToken,
) -> Result<DeletePlan, DeleteError> {
    if !is_plain_name(name) {
        return Err(DeleteError::BadName(display_safe(name)));
    }
    let parent = fs.canonicalize(folder).await?;
    let target = remote_join(&parent, name);
    if holds_home(&target, &fs.canonicalize(".").await?) {
        return Err(DeleteError::Protected(display_safe(&target)));
    }
    let entry = fs
        .lstat(&target)
        .await?
        .ok_or_else(|| SftpError::NotFound(display_safe(&target)))?;

    let mut plan = DeletePlan::default();
    match entry.kind {
        EntryKind::Dir => walk_for_delete(fs, target, limits, cancel, &mut plan).await?,
        EntryKind::Symlink => {
            plan.symlinks += 1;
            plan.files.push(target);
        }
        EntryKind::File | EntryKind::Other => plan.files.push(target),
    }
    Ok(plan)
}

async fn walk_for_delete(
    fs: &dyn RemoteFs,
    root: String,
    limits: DeleteLimits,
    cancel: &CancelToken,
    plan: &mut DeletePlan,
) -> Result<(), DeleteError> {
    let mut dirs = Vec::new();
    let mut stack = vec![(root, 0usize)];
    let mut seen = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(DeleteError::Cancelled);
        }
        // The listing stops at what is left of the entry limit, so a huge folder is never read
        // in full only to be refused.
        let listing = fs
            .list_limited(&dir, limits.max_entries.saturating_sub(seen))
            .await?;
        if listing.truncated {
            return Err(DeleteError::TooMany(limits.max_entries));
        }
        let mut entries = listing.entries;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            seen += 1;
            if !is_plain_name(&entry.name) {
                return Err(DeleteError::BadName(display_safe(&entry.name)));
            }
            let path = remote_join(&dir, &entry.name);
            match entry.kind {
                EntryKind::Dir if depth + 1 > limits.max_depth => {
                    return Err(DeleteError::TooDeep(limits.max_depth));
                }
                EntryKind::Dir => stack.push((path, depth + 1)),
                EntryKind::Symlink => {
                    plan.symlinks += 1;
                    plan.files.push(path);
                }
                EntryKind::File | EntryKind::Other => plan.files.push(path),
            }
        }
        dirs.push(dir);
    }
    // A folder is visited before anything inside it, so the reverse puts the inside first.
    plan.dirs_deepest_first = dirs.into_iter().rev().collect();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sftp::MemoryFs;
    use crate::sftp::test_support::TestFs;

    fn options() -> TransferOptions {
        TransferOptions::default()
    }

    fn names(plan: &TransferPlan) -> Vec<String> {
        let mut out: Vec<_> = plan
            .requests
            .iter()
            .map(|r| r.remote_path.clone())
            .collect();
        out.sort();
        out
    }

    #[tokio::test]
    async fn a_single_remote_file_lands_in_the_chosen_folder() {
        let fs = MemoryFs::new();
        fs.add_file("/docs/a.txt", b"12345");
        let dir = tempfile::tempdir().unwrap();

        let plan = plan_download(&fs, "/docs/a.txt", dir.path(), options())
            .await
            .unwrap();

        assert_eq!(plan.requests.len(), 1);
        let request = &plan.requests[0];
        assert_eq!(request.local_path, dir.path().join("a.txt"));
        assert_eq!(request.bytes_total, Some(5));
        assert!(plan.skipped.is_empty());
    }

    #[tokio::test]
    async fn a_remote_folder_is_walked_and_its_folders_created_locally() {
        let fs = MemoryFs::new();
        fs.add_file("/t/one.txt", b"1");
        fs.add_file("/t/sub/two.txt", b"22");
        fs.add_dir("/t/empty");
        let dir = tempfile::tempdir().unwrap();

        let plan = plan_download(&fs, "/t", dir.path(), options())
            .await
            .unwrap();

        assert_eq!(names(&plan), ["/t/one.txt", "/t/sub/two.txt"]);
        let locals: Vec<_> = plan.requests.iter().map(|r| r.local_path.clone()).collect();
        assert!(locals.contains(&dir.path().join("t").join("sub").join("two.txt")));
        assert!(dir.path().join("t").join("empty").is_dir());
    }

    #[tokio::test]
    async fn a_download_to_a_target_saves_exactly_there_and_the_wrapper_still_derives_the_name() {
        let fs = MemoryFs::new();
        fs.add_file("/docs/a.txt", b"12345");
        fs.add_file("/t/one.txt", b"1");
        let dir = tempfile::tempdir().unwrap();

        let file = plan_download_to(&fs, "/docs/a.txt", &dir.path().join("a (2).txt"), options())
            .await
            .unwrap();
        let tree = plan_download_to(&fs, "/t", &dir.path().join("t (2)"), options())
            .await
            .unwrap();
        let derived = plan_download(&fs, "/docs/a.txt", dir.path(), options())
            .await
            .unwrap();

        assert_eq!(file.requests[0].local_path, dir.path().join("a (2).txt"));
        assert_eq!(
            tree.requests[0].local_path,
            dir.path().join("t (2)").join("one.txt")
        );
        assert!(dir.path().join("t (2)").is_dir());
        assert!(
            !dir.path().join("t").exists(),
            "the original name is not used"
        );
        assert_eq!(derived.requests[0].local_path, dir.path().join("a.txt"));
    }

    fn entry(name: &str, kind: EntryKind) -> FileEntry {
        FileEntry {
            name: name.to_owned(),
            kind,
            size: Some(1),
            mode: Some(0o777),
            modified: None,
        }
    }

    #[tokio::test]
    async fn hostile_remote_names_are_skipped_with_a_reason_and_never_written_outside() {
        let fs = TestFs::new();
        fs.inner.add_file("/t/fine.txt", b"ok");
        fs.list_also(
            [
                "..",
                "../../evil",
                "/etc/passwd",
                "a\\b",
                "C:evil",
                "CON",
                "nul.txt",
                "",
            ]
            .map(|name| entry(name, EntryKind::File)),
        );
        let dir = tempfile::tempdir().unwrap();
        let download = dir.path().join("dl");
        std::fs::create_dir(&download).unwrap();

        let plan = plan_download(&fs, "/t", &download, options())
            .await
            .unwrap();

        assert_eq!(names(&plan), ["/t/fine.txt"]);
        assert_eq!(plan.skipped.len(), 8, "{:?}", plan.skipped);
        assert!(plan.skipped.iter().all(|s| !s.reason.is_empty()));
        for request in &plan.requests {
            assert!(request.local_path.starts_with(&download));
        }
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1,
            "nothing appeared next to the download folder"
        );
    }

    #[tokio::test]
    async fn control_characters_in_names_are_replaced_locally_and_hidden_in_reports() {
        let inner = MemoryFs::new();
        inner.add_file("/t/\u{1b}[2Jgone", b"x");
        let dir = tempfile::tempdir().unwrap();

        let plan = plan_download(&inner, "/t", dir.path(), options())
            .await
            .unwrap();

        assert_eq!(plan.requests.len(), 1, "{:?}", plan.skipped);
        let name = plan.requests[0]
            .local_path
            .file_name()
            .unwrap()
            .to_string_lossy();
        assert!(!name.chars().any(char::is_control), "{name:?}");

        let hostile = TestFs::new();
        hostile.inner.add_dir("/t");
        hostile.list_also([entry("\u{1b}[31m/..", EntryKind::File)]);
        let plan = plan_download(&hostile, "/t", dir.path(), options())
            .await
            .unwrap();
        assert_eq!(plan.skipped.len(), 1);
        assert!(plan.skipped[0].name.chars().all(|c| !c.is_control()));
    }

    #[tokio::test]
    async fn symbolic_links_are_not_followed_and_colliding_names_are_reported() {
        let fs = MemoryFs::new();
        fs.add_file("/t/real.txt", b"1");
        fs.add_symlink("/t/link", "/etc");
        fs.add_file("/t/ab:c", b"1");
        fs.add_file("/t/ab_c", b"2");
        fs.add_file("/t/Name", b"3");
        fs.add_file("/t/name", b"4");
        let dir = tempfile::tempdir().unwrap();

        let plan = plan_download(&fs, "/t", dir.path(), options())
            .await
            .unwrap();

        assert_eq!(plan.requests.len(), 3, "{:?}", names(&plan));
        let reasons: Vec<_> = plan.skipped.iter().map(|s| s.reason.as_str()).collect();
        assert_eq!(reasons.iter().filter(|r| r.contains("symbolic")).count(), 1);
        assert_eq!(
            reasons.iter().filter(|r| r.contains("same name")).count(),
            2
        );
    }

    #[tokio::test]
    async fn a_download_whose_own_name_is_unsafe_is_an_error() {
        let fs = MemoryFs::new();
        let dir = tempfile::tempdir().unwrap();
        assert!(
            plan_download(&fs, "/", dir.path(), options())
                .await
                .is_err()
        );
        assert!(
            plan_download(&fs, "/missing", dir.path(), options())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn very_deep_remote_trees_are_cut_off() {
        let fs = MemoryFs::new();
        let mut path = String::from("/deep");
        for _ in 0..(MAX_PLAN_DEPTH + 4) {
            path.push_str("/d");
        }
        fs.add_file(&format!("{path}/file"), b"x");
        let dir = tempfile::tempdir().unwrap();

        let plan = plan_download(&fs, "/deep", dir.path(), options())
            .await
            .unwrap();

        assert!(plan.requests.is_empty());
        assert!(plan.skipped.iter().any(|s| s.reason.contains("deeply")));
    }

    #[tokio::test]
    async fn an_upload_of_a_file_names_it_in_the_remote_folder() {
        let fs = MemoryFs::new();
        fs.add_dir("/up");
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("data.bin");
        std::fs::write(&file, b"123456").unwrap();

        let plan = plan_upload(&fs, &file, "/up", options()).await.unwrap();

        assert_eq!(plan.requests.len(), 1);
        assert_eq!(plan.requests[0].remote_path, "/up/data.bin");
        assert_eq!(plan.requests[0].bytes_total, Some(6));
    }

    #[tokio::test]
    async fn an_upload_of_a_folder_creates_remote_folders_and_reuses_existing_ones() {
        let fs = MemoryFs::new();
        fs.add_dir("/up/tree");
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("tree");
        std::fs::create_dir_all(root.join("a").join("b")).unwrap();
        std::fs::write(root.join("top.txt"), b"1").unwrap();
        std::fs::write(root.join("a").join("b").join("deep.txt"), b"22").unwrap();

        let plan = plan_upload(&fs, &root, "/up", options()).await.unwrap();

        assert_eq!(names(&plan), ["/up/tree/a/b/deep.txt", "/up/tree/top.txt"]);
        assert!(fs.exists("/up/tree/a/b"));
    }

    #[tokio::test]
    async fn an_upload_to_a_target_lands_exactly_there_and_the_wrapper_still_derives_the_name() {
        let fs = MemoryFs::new();
        fs.add_dir("/up");
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("data.bin");
        std::fs::write(&file, b"123456").unwrap();
        let root = dir.path().join("tree");
        std::fs::create_dir_all(root.join("a")).unwrap();
        std::fs::write(root.join("a").join("deep.txt"), b"22").unwrap();

        let renamed_file = plan_upload_to(&fs, &file, "/up/data (2).bin", options())
            .await
            .unwrap();
        let renamed_tree = plan_upload_to(&fs, &root, "/up/tree (2)", options())
            .await
            .unwrap();
        let derived = plan_upload(&fs, &file, "/up", options()).await.unwrap();

        assert_eq!(renamed_file.requests[0].remote_path, "/up/data (2).bin");
        assert_eq!(names(&renamed_tree), ["/up/tree (2)/a/deep.txt"]);
        assert!(fs.exists("/up/tree (2)/a"));
        assert!(!fs.exists("/up/tree"), "the original name is not used");
        assert_eq!(derived.requests[0].remote_path, "/up/data.bin");
    }

    #[tokio::test]
    async fn an_upload_into_a_path_that_is_a_file_fails() {
        let fs = MemoryFs::new();
        fs.add_file("/up/tree", b"in the way");
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("tree");
        std::fs::create_dir_all(&root).unwrap();

        assert!(plan_upload(&fs, &root, "/up", options()).await.is_err());
    }

    /// Plans deleting the last component of `path` in the folder before it.
    async fn delete_plan(fs: &dyn RemoteFs, path: &str) -> Result<DeletePlan, DeleteError> {
        let folder = remote_parent(path).unwrap_or_else(|| ".".to_owned());
        let name = remote_file_name(path).unwrap_or("");
        plan_delete(
            fs,
            &folder,
            name,
            DeleteLimits::default(),
            &CancelToken::new(),
        )
        .await
    }

    async fn run(fs: &dyn RemoteFs, plan: &DeletePlan) -> DeleteReport {
        plan.execute(fs, &CancelToken::new()).await
    }

    #[tokio::test]
    async fn a_file_and_an_empty_folder_are_one_item_each() {
        let fs = MemoryFs::new();
        fs.add_file("/srv/a.txt", b"a");
        fs.add_dir("/srv/empty");

        let file = delete_plan(&fs, "/srv/a.txt").await.unwrap();
        let dir = delete_plan(&fs, "/srv/empty").await.unwrap();

        assert_eq!(file.files, ["/srv/a.txt"]);
        assert!(file.dirs_deepest_first.is_empty());
        assert_eq!(dir.dirs_deepest_first, ["/srv/empty"]);
        assert!(dir.files.is_empty());
        let report = run(&fs, &file).await;
        assert_eq!((report.removed, report.total, report.stopped), (1, 1, None));
        assert_eq!(run(&fs, &dir).await.removed, 1);
        assert!(!fs.exists("/srv/a.txt") && !fs.exists("/srv/empty"));
    }

    #[tokio::test]
    async fn a_tree_is_removed_inside_out() {
        let fs = MemoryFs::new();
        fs.add_file("/t/top.txt", b"1");
        fs.add_file("/t/a/b/deep.txt", b"2");
        fs.add_file("/t/a/mid.txt", b"3");
        fs.add_dir("/t/z");
        fs.add_file("/keep/other.txt", b"4");

        let plan = delete_plan(&fs, "/t").await.unwrap();

        assert_eq!(plan.files.len(), 3);
        let at = |dir: &str| {
            plan.dirs_deepest_first
                .iter()
                .position(|d| d == dir)
                .expect(dir)
        };
        assert_eq!(plan.dirs_deepest_first.len(), 4);
        assert!(at("/t/a/b") < at("/t/a") && at("/t/a") < at("/t"));
        assert!(at("/t/z") < at("/t"));
        assert_eq!(plan.dirs_deepest_first.last().unwrap(), "/t");
        assert_eq!(plan.total(), 7);
        let report = run(&fs, &plan).await;
        assert_eq!((report.removed, report.stopped), (7, None));
        assert_eq!(fs.paths(), ["/keep", "/keep/other.txt"]);
    }

    #[tokio::test]
    async fn a_link_inside_a_folder_is_removed_and_its_target_is_left_alone() {
        let fs = MemoryFs::new();
        fs.add_file("/t/own.txt", b"1");
        fs.add_symlink("/t/to-dir", "/elsewhere");
        fs.add_symlink("/t/to-file", "/elsewhere/keep.txt");
        fs.add_file("/elsewhere/keep.txt", b"keep");

        let plan = delete_plan(&fs, "/t").await.unwrap();

        assert_eq!(plan.symlinks, 2);
        assert_eq!(plan.files, ["/t/own.txt", "/t/to-dir", "/t/to-file"]);
        assert_eq!(plan.dirs_deepest_first, ["/t"]);
        assert_eq!(run(&fs, &plan).await.removed, 4);
        assert_eq!(fs.paths(), ["/elsewhere", "/elsewhere/keep.txt"]);
        assert_eq!(fs.contents("/elsewhere/keep.txt").unwrap(), b"keep");
    }

    #[tokio::test]
    async fn a_picked_link_to_a_folder_is_deleted_as_the_link() {
        let fs = MemoryFs::new();
        fs.add_file("/elsewhere/keep.txt", b"keep");
        fs.add_symlink("/srv/link", "/elsewhere");

        let plan = delete_plan(&fs, "/srv/link").await.unwrap();

        assert_eq!(plan.files, ["/srv/link"]);
        assert!(plan.dirs_deepest_first.is_empty());
        assert_eq!(plan.symlinks, 1);
        run(&fs, &plan).await;
        assert_eq!(fs.paths(), ["/elsewhere", "/elsewhere/keep.txt", "/srv"]);
    }

    #[tokio::test]
    async fn the_root_the_home_folder_and_folders_holding_it_are_refused() {
        let fs = TestFs::new();
        fs.set_home("/home/user");
        fs.inner.add_file("/home/user/docs/a.txt", b"a");
        fs.inner.add_file("/home/other/b.txt", b"b");
        let before = fs.inner.paths();

        for path in [
            "/home/user",
            "/home/user/",
            "/home",
            "/home/other/../user",
            "/home/user/docs/../../user",
        ] {
            let outcome = delete_plan(&fs, path).await;
            assert!(
                matches!(outcome, Err(DeleteError::Protected(_))),
                "{path:?}: {outcome:?}"
            );
        }
        for path in ["/", "", "//", "/home/user/.", "/home/user/..", ".", ".."] {
            let outcome = delete_plan(&fs, path).await;
            assert!(
                matches!(outcome, Err(DeleteError::BadName(_))),
                "{path:?}: {outcome:?}"
            );
        }
        assert!(delete_plan(&fs, "/home/user/docs").await.is_ok());
        assert!(delete_plan(&fs, "/home/other").await.is_ok());
        assert_eq!(fs.inner.paths(), before, "planning removes nothing");
    }

    #[tokio::test]
    async fn plan_delete_uses_lstat_for_the_picked_item() {
        let fs = TestFs::new();
        fs.inner.add_file("/srv/a.txt", b"a");
        fs.refuse_listing("/srv");

        let plan = delete_plan(&fs, "/srv/a.txt").await.unwrap();

        assert_eq!(plan.files, ["/srv/a.txt"]);
    }

    #[tokio::test]
    async fn a_missing_item_is_not_found() {
        let fs = MemoryFs::new();
        fs.add_dir("/srv");

        assert!(matches!(
            delete_plan(&fs, "/srv/gone").await,
            Err(DeleteError::Fs(SftpError::NotFound(_)))
        ));
        assert!(matches!(
            delete_plan(&fs, "/nowhere/x").await,
            Err(DeleteError::Fs(SftpError::NotFound(_)))
        ));
    }

    #[tokio::test]
    async fn listed_names_that_could_leave_the_folder_stop_the_plan() {
        for hostile in ["..", ".", "a/b", "/etc/passwd", "", "x\0y"] {
            let fs = TestFs::new();
            fs.inner.add_file("/t/fine.txt", b"ok");
            fs.list_also([entry(hostile, EntryKind::File)]);

            let outcome = delete_plan(&fs, "/t").await;

            assert!(
                matches!(outcome, Err(DeleteError::BadName(_))),
                "{hostile:?}: {outcome:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_entry_limit_stops_a_big_tree() {
        let fs = MemoryFs::new();
        for index in 0..4 {
            fs.add_file(&format!("/t/f{index}"), b"x");
        }
        let limits = |max_entries| DeleteLimits {
            max_entries,
            ..DeleteLimits::default()
        };

        let over = plan_delete(&fs, "/", "t", limits(3), &CancelToken::new()).await;
        let exact = plan_delete(&fs, "/", "t", limits(4), &CancelToken::new()).await;

        assert!(matches!(over, Err(DeleteError::TooMany(3))), "{over:?}");
        assert_eq!(exact.unwrap().files.len(), 4);
        assert_eq!(DeleteLimits::default().max_entries, 10_000);
    }

    #[tokio::test]
    async fn the_depth_limit_stops_a_nested_tree() {
        let fs = MemoryFs::new();
        fs.add_file("/t/a/b/c/file", b"x");
        let depth = |max_depth| DeleteLimits {
            max_depth,
            ..DeleteLimits::default()
        };

        let over = plan_delete(&fs, "/", "t", depth(2), &CancelToken::new()).await;
        let exact = plan_delete(&fs, "/", "t", depth(3), &CancelToken::new()).await;

        assert!(matches!(over, Err(DeleteError::TooDeep(2))), "{over:?}");
        assert_eq!(exact.unwrap().dirs_deepest_first.len(), 4);

        let mut deep = String::from("/deep");
        for _ in 0..=MAX_PLAN_DEPTH {
            deep.push_str("/d");
        }
        fs.add_file(&format!("{deep}/file"), b"x");
        assert!(matches!(
            delete_plan(&fs, "/deep").await,
            Err(DeleteError::TooDeep(MAX_PLAN_DEPTH))
        ));
    }

    #[tokio::test]
    async fn a_cancelled_plan_stops_before_listing_anything_below() {
        let fs = MemoryFs::new();
        fs.add_file("/t/a", b"x");
        let cancel = CancelToken::new();
        cancel.cancel();

        let outcome = plan_delete(&fs, "/", "t", DeleteLimits::default(), &cancel).await;

        assert!(
            matches!(outcome, Err(DeleteError::Cancelled)),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn a_failure_part_way_reports_the_count_and_leaves_the_rest() {
        let fs = TestFs::new();
        for name in ["a", "b", "c"] {
            fs.inner.add_file(&format!("/t/{name}"), b"x");
        }
        fs.inner.add_file("/t/sub/d", b"x");
        let plan = delete_plan(&fs, "/t").await.unwrap();
        assert_eq!(plan.total(), 6);
        fs.refuse_removing("/t/b", true);

        let report = run(&fs, &plan).await;

        assert_eq!((report.removed, report.total), (1, 6));
        let stopped = report.stopped.expect("it stopped");
        assert!(stopped.contains("/t/b"), "{stopped}");
        assert_eq!(
            fs.inner.paths(),
            ["/t", "/t/b", "/t/c", "/t/sub", "/t/sub/d"]
        );
    }

    #[tokio::test]
    async fn something_added_after_planning_is_never_removed() {
        let fs = MemoryFs::new();
        fs.add_file("/t/a", b"x");
        let plan = delete_plan(&fs, "/t").await.unwrap();
        fs.add_file("/t/late", b"new");

        let report = run(&fs, &plan).await;

        assert_eq!((report.removed, report.total), (1, 2));
        assert!(report.stopped.is_some(), "the folder is no longer empty");
        assert_eq!(fs.paths(), ["/t", "/t/late"]);
    }

    #[tokio::test]
    async fn a_cancelled_execution_removes_nothing_more() {
        let fs = MemoryFs::new();
        fs.add_file("/t/a", b"x");
        let plan = delete_plan(&fs, "/t").await.unwrap();
        let cancel = CancelToken::new();
        cancel.cancel();

        let report = plan.execute(&fs, &cancel).await;

        assert_eq!((report.removed, report.total), (0, 2));
        assert_eq!(report.stopped.as_deref(), Some("the delete was cancelled"));
        assert_eq!(fs.paths(), ["/t", "/t/a"]);
    }

    #[tokio::test]
    async fn a_picked_name_that_is_not_one_plain_component_is_refused() {
        let fs = MemoryFs::new();
        fs.add_file("/x", b"outside");
        fs.add_file("/srv/a/b", b"inside");
        fs.add_file("/srv/keep", b"keep");
        let before = fs.paths();

        for name in ["../x", "a/b", "a\\b", "", ".", "..", "/x", "x\0y"] {
            let outcome = plan_delete(
                &fs,
                "/srv",
                name,
                DeleteLimits::default(),
                &CancelToken::new(),
            )
            .await;

            assert!(
                matches!(outcome, Err(DeleteError::BadName(_))),
                "{name:?}: {outcome:?}"
            );
        }
        assert_eq!(fs.paths(), before);
    }

    #[tokio::test]
    async fn a_walk_cancelled_part_way_stops_before_the_next_folder() {
        let fs = TestFs::new();
        fs.inner.add_file("/t/a/x", b"1");
        fs.inner.add_file("/t/b/y", b"2");
        let cancel = CancelToken::new();
        // The first listing is the folder holding `t`, the second is `t` itself.
        fs.cancel_after_lists(&cancel, 2);

        let outcome = plan_delete(&fs, "/", "t", DeleteLimits::default(), &cancel).await;

        assert!(
            matches!(outcome, Err(DeleteError::Cancelled)),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn an_execution_cancelled_part_way_leaves_the_rest() {
        let fs = TestFs::new();
        for name in ["a", "b", "c"] {
            fs.inner.add_file(&format!("/t/{name}"), b"x");
        }
        let plan = delete_plan(&fs, "/t").await.unwrap();
        let cancel = CancelToken::new();
        fs.cancel_after_removals(&cancel, 1);

        let report = plan.execute(&fs, &cancel).await;

        assert_eq!((report.removed, report.total), (1, 4));
        assert_eq!(report.stopped.as_deref(), Some("the delete was cancelled"));
        assert_eq!(fs.inner.paths(), ["/t", "/t/b", "/t/c"]);
    }

    #[tokio::test]
    async fn a_folder_swapped_for_a_link_after_planning_stops_the_delete_untouched() {
        let fs = MemoryFs::new();
        fs.add_file("/t/a/f", b"x");
        fs.add_file("/t/g", b"x");
        fs.add_file("/elsewhere/f", b"keep");
        let plan = delete_plan(&fs, "/t").await.unwrap();
        fs.add_symlink("/t/a", "/elsewhere");
        let before = fs.paths();

        let report = run(&fs, &plan).await;

        assert_eq!((report.removed, report.total), (0, 4));
        let stopped = report.stopped.expect("it stopped");
        assert!(stopped.contains("/t/a"), "{stopped}");
        assert!(stopped.contains("no longer a plain folder"), "{stopped}");
        assert_eq!(fs.paths(), before);
    }

    #[tokio::test]
    async fn the_picked_folder_swapped_for_a_link_after_planning_stops_the_delete() {
        let fs = MemoryFs::new();
        fs.add_file("/t/f", b"x");
        fs.add_file("/elsewhere/f", b"keep");
        let plan = delete_plan(&fs, "/t").await.unwrap();
        fs.add_symlink("/t", "/elsewhere");
        let before = fs.paths();

        let report = run(&fs, &plan).await;

        assert_eq!(report.removed, 0);
        assert!(report.stopped.is_some_and(|s| s.contains("`/t`")));
        assert_eq!(fs.paths(), before);
    }

    #[tokio::test]
    async fn a_folder_that_now_runs_through_a_link_stops_the_delete_of_a_file_in_it() {
        let fs = TestFs::new();
        fs.inner.add_file("/srv/a.txt", b"x");
        fs.inner.add_file("/elsewhere/srv/a.txt", b"keep");
        let plan = delete_plan(&fs, "/srv/a.txt").await.unwrap();
        fs.resolve_to("/srv", "/elsewhere/srv");
        let before = fs.inner.paths();

        let report = plan.execute(&fs, &CancelToken::new()).await;

        assert_eq!((report.removed, report.total), (0, 1));
        assert!(report.stopped.is_some_and(|s| s.contains("`/srv`")));
        assert_eq!(fs.inner.paths(), before);
    }

    #[tokio::test]
    async fn merging_plans_keeps_each_tree_inside_out_and_sums_the_counts() {
        let fs = MemoryFs::new();
        fs.add_file("/srv/t1/a", b"a");
        fs.add_file("/srv/t1/sub/b", b"b");
        fs.add_file("/srv/t2/c", b"c");
        fs.add_symlink("/srv/link", "/srv/t1");
        fs.add_file("/srv/keep", b"k");
        let mut merged = delete_plan(&fs, "/srv/t1").await.unwrap();
        for path in ["/srv/t2", "/srv/link"] {
            merged.merge(delete_plan(&fs, path).await.unwrap());
        }

        assert_eq!(
            merged.files,
            ["/srv/t1/a", "/srv/t1/sub/b", "/srv/t2/c", "/srv/link"]
        );
        assert_eq!(
            merged.dirs_deepest_first,
            ["/srv/t1/sub", "/srv/t1", "/srv/t2"]
        );
        assert_eq!(merged.symlinks, 1);
        assert_eq!(merged.total(), 7);

        let report = run(&fs, &merged).await;
        assert_eq!((report.removed, report.total, report.stopped), (7, 7, None));
        assert_eq!(fs.paths(), ["/srv", "/srv/keep"]);
    }
}
