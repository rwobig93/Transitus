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

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use super::{EntryKind, FileEntry, RemoteFs, SftpError};
use crate::transfer::paths::{display_safe, remote_file_name, remote_join, sanitize_component};
use crate::transfer::{TransferError, TransferOptions, TransferProtocol, TransferRequest};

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
    let entry = fs
        .stat(remote_path)
        .await?
        .ok_or_else(|| SftpError::NotFound(display_safe(remote_path)))?;
    let name = remote_file_name(remote_path).ok_or(crate::transfer::PathError::Empty)?;
    let target = local_dir.join(sanitize_component(name)?);

    let mut plan = TransferPlan::default();
    match entry.kind {
        EntryKind::File => plan.requests.push(download_request(
            remote_path.to_owned(),
            target,
            entry.size,
            options,
        )),
        EntryKind::Dir => walk_remote(fs, remote_path, &target, options, &mut plan).await?,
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
    let meta = tokio::fs::metadata(local_path)
        .await
        .map_err(|err| TransferError::local("cannot read the local item", &err))?;
    let name = local_name(local_path)
        .ok_or_else(|| TransferError::Other("the name is not valid text".to_owned()))?;
    let target = remote_join(remote_dir, &name);

    let mut plan = TransferPlan::default();
    if meta.is_file() {
        plan.requests.push(upload_request(
            local_path.to_owned(),
            target,
            meta.len(),
            options,
        ));
    } else if meta.is_dir() {
        walk_local(fs, local_path, &target, options, &mut plan).await?;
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
    async fn an_upload_into_a_path_that_is_a_file_fails() {
        let fs = MemoryFs::new();
        fs.add_file("/up/tree", b"in the way");
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("tree");
        std::fs::create_dir_all(&root).unwrap();

        assert!(plan_upload(&fs, &root, "/up", options()).await.is_err());
    }
}
