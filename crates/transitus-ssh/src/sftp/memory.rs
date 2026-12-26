//! [`MemoryFs`]: a [`RemoteFs`] held in memory, for tests and demos of everything that works
//! against the trait (the transfer backend, the planner, the browser panel).
//!
//! It behaves like an SFTP v3 server where that matters to callers: `rename` fails when the
//! target exists, `list` reports symbolic links as links, a file being written is visible
//! (partially written) before it is closed, and a read-only file cannot be opened for writing.

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::SystemTime;

use tokio::io::{AsyncWrite, ReadBuf};

use super::mode::MODE_MASK;
use super::{
    EntryKind, FileEntry, LimitedListing, RemoteFs, RemoteRead, RemoteWrite, Replaced, SftpError,
    WriteMode,
};
use crate::BoxFuture;

#[derive(Clone, Debug)]
enum Node {
    File {
        data: Vec<u8>,
        mode: u32,
        modified: SystemTime,
    },
    Dir {
        mode: u32,
    },
    Symlink {
        target: String,
    },
}

#[derive(Debug)]
struct Tree {
    /// Absolute paths (`/a/b`); the root `/` is implicit.
    nodes: BTreeMap<String, Node>,
}

/// An in-memory file system with `/` as its start directory. Clones share the same tree.
#[derive(Clone, Debug)]
pub struct MemoryFs {
    tree: Arc<Mutex<Tree>>,
}

impl Default for MemoryFs {
    fn default() -> Self {
        Self::new()
    }
}

/// Resolves `.`, `..` and repeated slashes; relative paths start at the root.
fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    format!("/{}", parts.join("/"))
}

fn parent_of(path: &str) -> Option<&str> {
    match path.rfind('/') {
        Some(0) if path.len() > 1 => Some("/"),
        Some(index) if index > 0 => Some(&path[..index]),
        _ => None,
    }
}

fn name_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

impl Tree {
    fn dir_exists(&self, path: &str) -> bool {
        path == "/" || matches!(self.nodes.get(path), Some(Node::Dir { .. }))
    }

    /// Moves `from` (with everything below it) to `to`. An existing `to` is an error unless
    /// `replace` is set and it is a file or link, which then goes in the same step.
    fn move_node(&mut self, from: &str, to: &str, replace: bool) -> Result<(), SftpError> {
        let (from, to) = (normalize(from), normalize(to));
        match self.nodes.get(&to) {
            None => {}
            Some(Node::File { .. } | Node::Symlink { .. }) if replace => {}
            Some(_) => return Err(SftpError::Exists(to)),
        }
        if !parent_of(&to).is_some_and(|parent| self.dir_exists(parent)) {
            return Err(SftpError::NotFound(to));
        }
        if !self.nodes.contains_key(&from) {
            return Err(SftpError::NotFound(from));
        }
        let below = format!("{from}/");
        if to.starts_with(&below) {
            return Err(SftpError::Protocol(format!(
                "cannot move `{from}` into itself"
            )));
        }
        self.nodes.remove(&to);
        let keys: Vec<String> = self
            .nodes
            .keys()
            .filter(|key| **key == from || key.starts_with(&below))
            .cloned()
            .collect();
        for key in keys {
            if let Some(node) = self.nodes.remove(&key) {
                self.nodes
                    .insert(format!("{to}{}", &key[from.len()..]), node);
            }
        }
        Ok(())
    }

    /// Follows one level of symbolic link, like a shallow `stat`.
    fn resolve(&self, path: &str) -> String {
        match self.nodes.get(path) {
            Some(Node::Symlink { target }) => normalize(target),
            _ => path.to_owned(),
        }
    }

    fn entry(&self, path: &str) -> Option<FileEntry> {
        let name = if path == "/" {
            "/".to_owned()
        } else {
            name_of(path).to_owned()
        };
        if path == "/" {
            return Some(FileEntry {
                name,
                kind: EntryKind::Dir,
                size: Some(0),
                mode: Some(0o755),
                modified: None,
            });
        }
        Some(match self.nodes.get(path)? {
            Node::File {
                data,
                mode,
                modified,
            } => FileEntry {
                name,
                kind: EntryKind::File,
                size: Some(data.len() as u64),
                mode: Some(*mode),
                modified: Some(*modified),
            },
            Node::Dir { mode } => FileEntry {
                name,
                kind: EntryKind::Dir,
                size: Some(0),
                mode: Some(*mode),
                modified: None,
            },
            Node::Symlink { target } => FileEntry {
                name,
                kind: EntryKind::Symlink,
                size: Some(target.len() as u64),
                mode: Some(0o777),
                modified: None,
            },
        })
    }
}

impl MemoryFs {
    /// An empty file system: just the root directory.
    pub fn new() -> Self {
        Self {
            tree: Arc::new(Mutex::new(Tree {
                nodes: BTreeMap::new(),
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Tree> {
        self.tree.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds a directory (and any missing parents) with mode `0o755`.
    pub fn add_dir(&self, path: &str) {
        let path = normalize(path);
        let mut tree = self.lock();
        let mut current = String::new();
        for part in path.split('/').filter(|p| !p.is_empty()) {
            current.push('/');
            current.push_str(part);
            tree.nodes
                .entry(current.clone())
                .or_insert(Node::Dir { mode: 0o755 });
        }
    }

    /// Adds a file with mode `0o644`, creating its parent directories.
    pub fn add_file(&self, path: &str, data: &[u8]) {
        self.add_file_at(path, data, SystemTime::now());
    }

    /// [`add_file`](Self::add_file) with the modification time `modified`, for listings that
    /// must not change with the clock.
    pub fn add_file_at(&self, path: &str, data: &[u8], modified: SystemTime) {
        let path = normalize(path);
        if let Some(parent) = parent_of(&path) {
            self.add_dir(parent);
        }
        self.lock().nodes.insert(
            path,
            Node::File {
                data: data.to_vec(),
                mode: 0o644,
                modified,
            },
        );
    }

    /// Adds a symbolic link to `target`, creating its parent directories.
    pub fn add_symlink(&self, path: &str, target: &str) {
        let path = normalize(path);
        if let Some(parent) = parent_of(&path) {
            self.add_dir(parent);
        }
        self.lock().nodes.insert(
            path,
            Node::Symlink {
                target: target.to_owned(),
            },
        );
    }

    /// The content of a file, if there is one.
    pub fn contents(&self, path: &str) -> Option<Vec<u8>> {
        match self.lock().nodes.get(&normalize(path)) {
            Some(Node::File { data, .. }) => Some(data.clone()),
            _ => None,
        }
    }

    /// The permission bits of any entry.
    pub fn mode_of(&self, path: &str) -> Option<u32> {
        self.lock().entry(&normalize(path))?.mode
    }

    /// Every path in the tree except the root, sorted.
    pub fn paths(&self) -> Vec<String> {
        self.lock().nodes.keys().cloned().collect()
    }

    pub fn exists(&self, path: &str) -> bool {
        self.lock().nodes.contains_key(&normalize(path))
    }
}

/// Writes go straight into the tree, so a partially written file is observable.
struct MemoryWriter {
    tree: Arc<Mutex<Tree>>,
    path: String,
    position: usize,
}

impl AsyncWrite for MemoryWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut tree = this.tree.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(Node::File { data, modified, .. }) = tree.nodes.get_mut(&this.path) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the file was removed while it was open",
            )));
        };
        if data.len() < this.position {
            data.resize(this.position, 0);
        }
        let end = this.position + buf.len();
        if data.len() < end {
            data.resize(end, 0);
        }
        data[this.position..end].copy_from_slice(buf);
        this.position = end;
        *modified = SystemTime::now();
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A read of a snapshot taken when the file was opened.
struct MemoryReader {
    data: Vec<u8>,
    position: usize,
}

impl tokio::io::AsyncRead for MemoryReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let n = buf.remaining().min(this.data.len() - this.position);
        buf.put_slice(&this.data[this.position..this.position + n]);
        this.position += n;
        Poll::Ready(Ok(()))
    }
}

impl RemoteFs for MemoryFs {
    fn canonicalize<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<String, SftpError>> {
        Box::pin(async move { Ok(normalize(path)) })
    }

    fn list<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Vec<FileEntry>, SftpError>> {
        Box::pin(async move {
            let dir = normalize(path);
            let tree = self.lock();
            if !tree.dir_exists(&dir) {
                return Err(SftpError::NotFound(dir));
            }
            Ok(tree
                .nodes
                .keys()
                .filter(|candidate| parent_of(candidate) == Some(dir.as_str()))
                .filter_map(|candidate| tree.entry(candidate))
                .collect())
        })
    }

    fn list_limited<'a>(
        &'a self,
        path: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<LimitedListing, SftpError>> {
        Box::pin(async move {
            let dir = normalize(path);
            let tree = self.lock();
            if !tree.dir_exists(&dir) {
                return Err(SftpError::NotFound(dir));
            }
            let mut entries: Vec<FileEntry> = tree
                .nodes
                .keys()
                .filter(|candidate| parent_of(candidate) == Some(dir.as_str()))
                .filter_map(|candidate| tree.entry(candidate))
                .take(limit.saturating_add(1))
                .collect();
            let truncated = entries.len() > limit;
            entries.truncate(limit);
            Ok(LimitedListing { entries, truncated })
        })
    }

    fn stat<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Option<FileEntry>, SftpError>> {
        Box::pin(async move {
            let tree = self.lock();
            let path = normalize(path);
            let resolved = tree.resolve(&path);
            let mut entry = tree.entry(&resolved);
            if let Some(entry) = &mut entry {
                name_of(&path).clone_into(&mut entry.name);
            }
            Ok(entry)
        })
    }

    fn open_read<'a>(
        &'a self,
        path: &'a str,
        offset: u64,
    ) -> BoxFuture<'a, Result<Box<dyn RemoteRead>, SftpError>> {
        Box::pin(async move {
            let tree = self.lock();
            let resolved = tree.resolve(&normalize(path));
            match tree.nodes.get(&resolved) {
                Some(Node::File { data, .. }) => {
                    let position = usize::try_from(offset)
                        .unwrap_or(usize::MAX)
                        .min(data.len());
                    Ok(Box::new(MemoryReader {
                        data: data.clone(),
                        position,
                    }) as Box<dyn RemoteRead>)
                }
                _ => Err(SftpError::NotFound(path.to_owned())),
            }
        })
    }

    fn open_write<'a>(
        &'a self,
        path: &'a str,
        mode: WriteMode,
    ) -> BoxFuture<'a, Result<Box<dyn RemoteWrite>, SftpError>> {
        Box::pin(async move {
            let path = normalize(path);
            let mut tree = self.lock();
            if !parent_of(&path).is_some_and(|parent| tree.dir_exists(parent)) {
                return Err(SftpError::NotFound(path));
            }
            let position = match mode {
                WriteMode::Truncate | WriteMode::CreateNew { .. } => 0,
                WriteMode::At(offset) => usize::try_from(offset).unwrap_or(usize::MAX),
            };
            let bits = match mode {
                WriteMode::CreateNew { mode: Some(bits) } => bits & MODE_MASK,
                _ => 0o644,
            };
            match tree.nodes.get_mut(&path) {
                Some(_) if matches!(mode, WriteMode::CreateNew { .. }) => {
                    return Err(SftpError::Exists(path));
                }
                Some(Node::File { mode: bits, .. }) if *bits & 0o200 == 0 => {
                    return Err(SftpError::PermissionDenied(path));
                }
                Some(Node::File { data, .. }) => {
                    if mode == WriteMode::Truncate {
                        data.clear();
                    }
                }
                Some(_) => return Err(SftpError::Protocol(format!("`{path}` is not a file"))),
                None => {
                    tree.nodes.insert(
                        path.clone(),
                        Node::File {
                            data: Vec::new(),
                            mode: bits,
                            modified: SystemTime::now(),
                        },
                    );
                }
            }
            Ok(Box::new(MemoryWriter {
                tree: self.tree.clone(),
                path,
                position,
            }) as Box<dyn RemoteWrite>)
        })
    }

    fn create_dir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            let path = normalize(path);
            let mut tree = self.lock();
            if path == "/" || tree.nodes.contains_key(&path) {
                return Err(SftpError::Exists(path));
            }
            if !parent_of(&path).is_some_and(|parent| tree.dir_exists(parent)) {
                return Err(SftpError::NotFound(path));
            }
            tree.nodes.insert(path, Node::Dir { mode: 0o755 });
            Ok(())
        })
    }

    fn remove_file<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            let path = normalize(path);
            let mut tree = self.lock();
            match tree.nodes.get(&path) {
                Some(Node::File { .. } | Node::Symlink { .. }) => {
                    tree.nodes.remove(&path);
                    Ok(())
                }
                Some(Node::Dir { .. }) => {
                    Err(SftpError::Protocol(format!("`{path}` is a directory")))
                }
                None => Err(SftpError::NotFound(path)),
            }
        })
    }

    fn remove_dir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            let path = normalize(path);
            let mut tree = self.lock();
            match tree.nodes.get(&path) {
                Some(Node::Dir { .. }) => {}
                Some(_) => return Err(SftpError::Protocol(format!("`{path}` is not a directory"))),
                None => return Err(SftpError::NotFound(path)),
            }
            if tree
                .nodes
                .keys()
                .any(|child| parent_of(child) == Some(path.as_str()))
            {
                return Err(SftpError::Protocol(format!("`{path}` is not empty")));
            }
            tree.nodes.remove(&path);
            Ok(())
        })
    }

    fn rename<'a>(&'a self, from: &'a str, to: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move { self.lock().move_node(from, to, false) })
    }

    fn replace<'a>(
        &'a self,
        from: &'a str,
        to: &'a str,
    ) -> BoxFuture<'a, Result<Replaced, SftpError>> {
        Box::pin(async move {
            self.lock().move_node(from, to, true)?;
            Ok(Replaced::Atomic)
        })
    }

    fn set_permissions<'a>(
        &'a self,
        path: &'a str,
        bits: u32,
    ) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            let path = normalize(path);
            let mut tree = self.lock();
            match tree.nodes.get_mut(&path) {
                Some(Node::File { mode, .. } | Node::Dir { mode }) => {
                    *mode = bits & MODE_MASK;
                    Ok(())
                }
                Some(Node::Symlink { .. }) => Ok(()),
                None => Err(SftpError::NotFound(path)),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn listing_shows_direct_children_with_kinds() {
        let fs = MemoryFs::new();
        fs.add_file("/a/one.txt", b"1");
        fs.add_dir("/a/sub");
        fs.add_file("/a/sub/deep.txt", b"2");
        fs.add_symlink("/a/link", "/a/one.txt");

        let mut entries = fs.list("/a").await.unwrap();
        entries.sort_by(|x, y| x.name.cmp(&y.name));

        let seen: Vec<_> = entries.iter().map(|e| (e.name.as_str(), e.kind)).collect();
        assert_eq!(
            seen,
            [
                ("link", EntryKind::Symlink),
                ("one.txt", EntryKind::File),
                ("sub", EntryKind::Dir)
            ]
        );
        assert!(matches!(
            fs.list("/missing").await,
            Err(SftpError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn stat_follows_a_link_and_reports_none_for_a_missing_path() {
        let fs = MemoryFs::new();
        fs.add_file("/f", b"abc");
        fs.add_symlink("/l", "/f");

        let through = fs.stat("/l").await.unwrap().unwrap();

        assert_eq!((through.kind, through.size), (EntryKind::File, Some(3)));
        assert_eq!(through.name, "l");
        assert!(fs.stat("/nope").await.unwrap().is_none());
        assert_eq!(fs.stat("/").await.unwrap().unwrap().kind, EntryKind::Dir);
    }

    #[tokio::test]
    async fn written_bytes_are_visible_and_reads_start_at_the_offset() {
        let fs = MemoryFs::new();
        let mut writer = fs.open_write("/x", WriteMode::Truncate).await.unwrap();
        writer.write_all(b"hello world").await.unwrap();
        writer.shutdown().await.unwrap();

        let mut reader = fs.open_read("/x", 6).await.unwrap();
        let mut text = String::new();
        reader.read_to_string(&mut text).await.unwrap();
        assert_eq!(text, "world");

        let mut writer = fs.open_write("/x", WriteMode::At(5)).await.unwrap();
        writer.write_all(b", there").await.unwrap();
        assert_eq!(fs.contents("/x").unwrap(), b"hello, there");
    }

    #[tokio::test]
    async fn rename_refuses_to_replace_like_sftp_v3() {
        let fs = MemoryFs::new();
        fs.add_file("/a", b"1");
        fs.add_file("/b", b"2");

        assert!(matches!(
            fs.rename("/a", "/b").await,
            Err(SftpError::Exists(_))
        ));
        fs.remove_file("/b").await.unwrap();
        fs.rename("/a", "/b").await.unwrap();

        assert_eq!(fs.contents("/b").unwrap(), b"1");
        assert!(!fs.exists("/a"));
    }

    #[tokio::test]
    async fn a_limited_listing_cuts_at_the_limit_and_says_so() {
        let fs = MemoryFs::new();
        for index in 0..5 {
            fs.add_file(&format!("/d/f{index}"), b"x");
        }

        let cut = fs.list_limited("/d", 3).await.unwrap();
        let exact = fs.list_limited("/d", 5).await.unwrap();

        assert_eq!((cut.entries.len(), cut.truncated), (3, true));
        assert_eq!((exact.entries.len(), exact.truncated), (5, false));
        assert!(matches!(
            fs.list_limited("/none", 3).await,
            Err(SftpError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn replace_swaps_a_file_in_one_step_and_still_refuses_a_folder() {
        let fs = MemoryFs::new();
        fs.add_file("/a", b"1");
        fs.add_file("/b", b"2");
        fs.add_dir("/d");

        assert_eq!(fs.replace("/a", "/b").await.unwrap(), Replaced::Atomic);
        assert_eq!(fs.contents("/b").unwrap(), b"1");
        assert!(!fs.exists("/a"));

        fs.add_file("/c", b"3");
        assert!(matches!(
            fs.replace("/c", "/d").await,
            Err(SftpError::Exists(_))
        ));
        assert!(fs.exists("/c"));
    }

    #[tokio::test]
    async fn rename_moves_a_populated_folder_with_its_children() {
        let fs = MemoryFs::new();
        fs.add_file("/a/file.txt", b"1");
        fs.add_file("/a/sub/deep.txt", b"2");
        fs.add_file("/ab/sibling", b"3");

        fs.rename("/a", "/b").await.unwrap();

        assert_eq!(
            fs.paths(),
            [
                "/ab",
                "/ab/sibling",
                "/b",
                "/b/file.txt",
                "/b/sub",
                "/b/sub/deep.txt"
            ]
        );
        let mut names: Vec<_> = fs
            .list("/b")
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        names.sort();
        assert_eq!(names, ["file.txt", "sub"]);
        assert_eq!(fs.contents("/b/sub/deep.txt").unwrap(), b"2");
        for old in ["/a", "/a/file.txt", "/a/sub", "/a/sub/deep.txt"] {
            assert!(fs.stat(old).await.unwrap().is_none(), "{old}");
        }
    }

    #[tokio::test]
    async fn rename_refuses_to_move_a_folder_into_itself() {
        let fs = MemoryFs::new();
        fs.add_file("/a/one", b"1");

        assert!(matches!(
            fs.rename("/a", "/a/b").await,
            Err(SftpError::Protocol(_))
        ));

        assert_eq!(fs.paths(), ["/a", "/a/one"]);
        assert_eq!(fs.contents("/a/one").unwrap(), b"1");
    }

    #[tokio::test]
    async fn remove_dir_takes_only_empty_directories() {
        let fs = MemoryFs::new();
        fs.add_dir("/empty");
        fs.add_file("/full/inner", b"x");
        fs.add_file("/file", b"x");
        fs.add_symlink("/link", "/empty");

        fs.remove_dir("/empty").await.unwrap();

        assert!(!fs.exists("/empty"));
        for path in ["/full", "/file", "/link"] {
            assert!(
                matches!(fs.remove_dir(path).await, Err(SftpError::Protocol(_))),
                "{path}"
            );
        }
        assert!(matches!(
            fs.remove_dir("/missing").await,
            Err(SftpError::NotFound(_))
        ));
        assert_eq!(fs.paths(), ["/file", "/full", "/full/inner", "/link"]);
    }

    #[tokio::test]
    async fn remove_file_takes_a_link_and_leaves_its_target() {
        let fs = MemoryFs::new();
        fs.add_file("/target/data", b"x");
        fs.add_symlink("/link", "/target");

        fs.remove_file("/link").await.unwrap();

        assert!(!fs.exists("/link"));
        assert_eq!(fs.contents("/target/data").unwrap(), b"x");
    }

    #[tokio::test]
    async fn chmod_keeps_only_permission_bits_and_dirs_need_parents() {
        let fs = MemoryFs::new();
        fs.add_file("/f", b"");

        fs.set_permissions("/f", 0o100_755).await.unwrap();

        assert_eq!(fs.mode_of("/f"), Some(0o755));
        assert!(matches!(
            fs.set_permissions("/none", 0o600).await,
            Err(SftpError::NotFound(_))
        ));
        assert!(matches!(
            fs.create_dir("/no/parent").await,
            Err(SftpError::NotFound(_))
        ));
        fs.create_dir("/d").await.unwrap();
        assert!(matches!(
            fs.create_dir("/d").await,
            Err(SftpError::Exists(_))
        ));
    }

    #[test]
    fn paths_are_normalized() {
        assert_eq!(normalize("."), "/");
        assert_eq!(normalize("a//b/./c/.."), "/a/b");
        assert_eq!(normalize("/../.."), "/");
    }
}
