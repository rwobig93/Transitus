//! An in-memory SFTP v3 server (russh-sftp's server side) for the fixture SSH server's `sftp`
//! subsystem. It keeps the files and their POSIX modes in memory (a real directory could not
//! store modes on Windows hosts) and behaves like OpenSSH's `sftp-server` where clients notice:
//! `rename` does not replace, `readdir` ends with EOF, `setstat` applies `mode & 0o7777`.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Packet, SftpHandle, Status,
    StatusCode, Version,
};

#[derive(Clone, Debug)]
enum Node {
    File {
        data: Vec<u8>,
        mode: u32,
        mtime: u32,
    },
    Dir {
        mode: u32,
    },
    Link {
        target: String,
    },
}

/// The tree behind the server; clones share it, so a test can seed and inspect it.
#[derive(Clone, Default)]
pub struct SftpFiles(
    Arc<Mutex<BTreeMap<String, Node>>>,
    /// Slows reads and writes at file offsets from `.0` on by `.1` each.
    Arc<Mutex<Option<(u64, Duration)>>>,
    /// Whether the server advertises and serves `posix-rename@openssh.com`.
    Arc<AtomicBool>,
    /// Directory listing activity, for tests that stop a listing early.
    Arc<ListingStats>,
);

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

const POSIX_RENAME: &str = "posix-rename@openssh.com";

/// Entries per `readdir` reply.
const READDIR_PAGE: usize = 100;

#[derive(Default)]
pub struct ListingStats {
    reads: AtomicUsize,
    open: AtomicUsize,
}

/// Splits one length-prefixed SSH string off the front of `data`.
fn ssh_string(data: &[u8]) -> Option<(&str, &[u8])> {
    let (len, rest) = data.split_first_chunk::<4>()?;
    let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
    let (text, rest) = rest.split_at_checked(len)?;
    Some((std::str::from_utf8(text).ok()?, rest))
}

fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(index) => &path[..index],
    }
}

impl SftpFiles {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Node>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes every read and write at a file offset of `bytes` or more take `delay` longer, so a
    /// test can cancel a transfer while it is provably still running.
    pub fn slow_after(&self, bytes: u64, delay: Duration) {
        *self.1.lock().unwrap_or_else(PoisonError::into_inner) = Some((bytes, delay));
    }

    /// Makes the server advertise `posix-rename@openssh.com`, which replaces an existing
    /// target; without it a client has to remove the target before renaming.
    pub fn offer_posix_rename(&self) {
        self.2.store(true, Ordering::SeqCst);
    }

    async fn throttle(&self, offset: u64) {
        let slow = *self.1.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((after, delay)) = slow
            && offset >= after
        {
            tokio::time::sleep(delay).await;
        }
    }

    pub fn add_dir(&self, path: &str) {
        let path = normalize(path);
        let mut nodes = self.lock();
        let mut current = String::new();
        for part in path.split('/').filter(|p| !p.is_empty()) {
            current.push('/');
            current.push_str(part);
            nodes
                .entry(current.clone())
                .or_insert(Node::Dir { mode: 0o755 });
        }
    }

    pub fn add_file(&self, path: &str, data: &[u8]) {
        let path = normalize(path);
        self.add_dir(parent(&path));
        self.lock().insert(
            path,
            Node::File {
                data: data.to_vec(),
                mode: 0o644,
                mtime: 1_700_000_000,
            },
        );
    }

    /// A symbolic link to the absolute path `target`.
    pub fn add_symlink(&self, path: &str, target: &str) {
        let path = normalize(path);
        self.add_dir(parent(&path));
        let target = normalize(target);
        self.lock().insert(path, Node::Link { target });
    }

    pub fn contents(&self, path: &str) -> Option<Vec<u8>> {
        match self.lock().get(&normalize(path)) {
            Some(Node::File { data, .. }) => Some(data.clone()),
            _ => None,
        }
    }

    pub fn mode_of(&self, path: &str) -> Option<u32> {
        match self.lock().get(&normalize(path)) {
            Some(Node::File { mode, .. } | Node::Dir { mode }) => Some(*mode),
            Some(Node::Link { .. }) | None => None,
        }
    }

    pub fn exists(&self, path: &str) -> bool {
        self.lock().contains_key(&normalize(path))
    }

    /// How many `readdir` requests the server has answered.
    pub fn readdir_calls(&self) -> usize {
        self.3.reads.load(Ordering::SeqCst)
    }

    /// Directory handles opened and not yet closed.
    pub fn open_dir_handles(&self) -> usize {
        self.3.open.load(Ordering::SeqCst)
    }

    pub fn paths(&self) -> Vec<String> {
        self.lock().keys().cloned().collect()
    }
}

fn attrs_of(node: &Node) -> FileAttributes {
    match node {
        Node::File { data, mode, mtime } => FileAttributes {
            size: Some(data.len() as u64),
            uid: Some(1000),
            gid: Some(1000),
            permissions: Some(0o100_000 | mode),
            atime: Some(*mtime),
            mtime: Some(*mtime),
            ..FileAttributes::empty()
        },
        Node::Dir { mode } => FileAttributes {
            size: Some(0),
            uid: Some(1000),
            gid: Some(1000),
            permissions: Some(0o040_000 | mode),
            atime: Some(0),
            mtime: Some(0),
            ..FileAttributes::empty()
        },
        Node::Link { target } => FileAttributes {
            size: Some(target.len() as u64),
            uid: Some(1000),
            gid: Some(1000),
            permissions: Some(0o120_777),
            atime: Some(0),
            mtime: Some(0),
            ..FileAttributes::empty()
        },
    }
}

fn status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_owned(),
        language_tag: "en-US".to_owned(),
    }
}

enum Open {
    File(String),
    Dir { path: String, sent: usize },
}

/// One SFTP session's handler.
pub struct SftpHandler {
    files: SftpFiles,
    handles: HashMap<Vec<u8>, Open>,
    next: u64,
}

impl SftpHandler {
    pub fn new(files: SftpFiles) -> Self {
        Self {
            files,
            handles: HashMap::new(),
            next: 0,
        }
    }

    fn open_handle(&mut self, open: Open) -> String {
        self.next += 1;
        let handle = format!("h{}", self.next);
        self.handles.insert(handle.clone().into_bytes(), open);
        handle
    }

    fn file_path(&self, handle: &[u8]) -> Result<String, StatusCode> {
        match self.handles.get(handle) {
            Some(Open::File(path)) => Ok(path.clone()),
            _ => Err(StatusCode::Failure),
        }
    }

    fn set_attrs(&self, path: &str, attrs: &FileAttributes) -> Result<(), StatusCode> {
        let mut nodes = self.files.lock();
        match nodes.get_mut(&normalize(path)) {
            Some(Node::File { mode, mtime, .. }) => {
                if let Some(bits) = attrs.permissions {
                    *mode = bits & 0o7777;
                }
                if let Some(secs) = attrs.mtime {
                    *mtime = secs;
                }
                Ok(())
            }
            Some(Node::Dir { mode }) => {
                if let Some(bits) = attrs.permissions {
                    *mode = bits & 0o7777;
                }
                Ok(())
            }
            Some(Node::Link { .. }) => Err(StatusCode::OpUnsupported),
            None => Err(StatusCode::NoSuchFile),
        }
    }
}

impl russh_sftp::server::Handler for SftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        let mut version = Version::new();
        if self.files.2.load(Ordering::SeqCst) {
            version
                .extensions
                .insert(POSIX_RENAME.to_owned(), "1".to_owned());
        }
        Ok(version)
    }

    async fn extended(
        &mut self,
        id: u32,
        request: String,
        data: Vec<u8>,
    ) -> Result<Packet, Self::Error> {
        if request != POSIX_RENAME || !self.files.2.load(Ordering::SeqCst) {
            return Err(self.unimplemented());
        }
        let (old, rest) = ssh_string(&data).ok_or(StatusCode::BadMessage)?;
        let (new, _) = ssh_string(rest).ok_or(StatusCode::BadMessage)?;
        let (old, new) = (normalize(old), normalize(new));
        let mut nodes = self.files.lock();
        let node = nodes.remove(&old).ok_or(StatusCode::NoSuchFile)?;
        nodes.insert(new, node);
        Ok(Packet::Status(status(id)))
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let path = normalize(&filename);
        {
            let mut nodes = self.files.lock();
            match nodes.get_mut(&path) {
                Some(Node::Dir { .. }) => return Err(StatusCode::Failure),
                Some(Node::Link { .. }) => return Err(StatusCode::OpUnsupported),
                Some(Node::File { data, .. }) => {
                    if pflags.contains(OpenFlags::EXCLUDE) {
                        return Err(StatusCode::Failure);
                    }
                    if pflags.contains(OpenFlags::TRUNCATE) {
                        data.clear();
                    }
                }
                None => {
                    if !pflags.contains(OpenFlags::CREATE) {
                        return Err(StatusCode::NoSuchFile);
                    }
                    if !matches!(nodes.get(parent(&path)), Some(Node::Dir { .. }))
                        && parent(&path) != "/"
                    {
                        return Err(StatusCode::NoSuchFile);
                    }
                    // Like sftp-server: the client's mode if it sends one (masked by umask
                    // 022), else 0666 & ~022.
                    let mode = attrs
                        .permissions
                        .map_or(0o644, |bits| bits & 0o7777 & !0o022);
                    nodes.insert(
                        path.clone(),
                        Node::File {
                            data: Vec::new(),
                            mode,
                            mtime: 1_700_000_000,
                        },
                    );
                }
            }
        }
        let handle = self.open_handle(Open::File(path));
        Ok(Handle {
            id,
            handle: handle.into(),
        })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        let open = self
            .handles
            .remove(handle.as_bytes())
            .ok_or(StatusCode::Failure)?;
        if matches!(open, Open::Dir { .. }) {
            self.files.3.open.fetch_sub(1, Ordering::SeqCst);
        }
        Ok(status(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let path = self.file_path(handle.as_bytes())?;
        self.files.throttle(offset).await;
        let nodes = self.files.lock();
        let Some(Node::File { data, .. }) = nodes.get(&path) else {
            return Err(StatusCode::NoSuchFile);
        };
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= data.len() {
            return Err(StatusCode::Eof);
        }
        let end = start.saturating_add(len as usize).min(data.len());
        Ok(Data {
            id,
            data: data[start..end].to_vec(),
        })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        chunk: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let path = self.file_path(handle.as_bytes())?;
        self.files.throttle(offset).await;
        let mut nodes = self.files.lock();
        let Some(Node::File { data, .. }) = nodes.get_mut(&path) else {
            return Err(StatusCode::NoSuchFile);
        };
        let start = usize::try_from(offset).map_err(|_| StatusCode::Failure)?;
        let end = start + chunk.len();
        if data.len() < end {
            data.resize(end, 0);
        }
        data[start..end].copy_from_slice(&chunk);
        Ok(status(id))
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let path = normalize(&path);
        if path == "/" {
            return Ok(Attrs {
                id,
                attrs: attrs_of(&Node::Dir { mode: 0o755 }),
            });
        }
        let nodes = self.files.lock();
        let node = match nodes.get(&path) {
            Some(Node::Link { target }) => nodes.get(target),
            node => node,
        };
        match node {
            Some(node) => Ok(Attrs {
                id,
                attrs: attrs_of(node),
            }),
            None => Err(StatusCode::NoSuchFile),
        }
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let link = match self.files.lock().get(&normalize(&path)) {
            Some(node @ Node::Link { .. }) => Some(attrs_of(node)),
            _ => None,
        };
        match link {
            Some(attrs) => Ok(Attrs { id, attrs }),
            None => self.stat(id, path).await,
        }
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let path = self.file_path(handle.as_bytes())?;
        self.stat(id, path).await
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.set_attrs(&path, &attrs)?;
        Ok(status(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: SftpHandle,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let path = self.file_path(handle.as_bytes())?;
        self.set_attrs(&path, &attrs)?;
        Ok(status(id))
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let path = normalize(&path);
        if path != "/" && !matches!(self.files.lock().get(&path), Some(Node::Dir { .. })) {
            return Err(StatusCode::NoSuchFile);
        }
        self.files.3.open.fetch_add(1, Ordering::SeqCst);
        let handle = self.open_handle(Open::Dir { path, sent: 0 });
        Ok(Handle {
            id,
            handle: handle.into(),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let Some(Open::Dir { path, sent }) = self.handles.get_mut(handle.as_bytes()) else {
            return Err(StatusCode::Failure);
        };
        self.files.3.reads.fetch_add(1, Ordering::SeqCst);
        let nodes = self.files.lock();
        let mut files = vec![
            File::new(".", attrs_of(&Node::Dir { mode: 0o755 })),
            File::new("..", attrs_of(&Node::Dir { mode: 0o755 })),
        ];
        for (child, node) in nodes.iter() {
            if child != path && parent(child) == path {
                let name = child.rsplit('/').next().unwrap_or(child);
                files.push(File::new(name, attrs_of(node)));
            }
        }
        // Replies come in pages like a real server's, and the listing ends with EOF.
        if *sent >= files.len() {
            return Err(StatusCode::Eof);
        }
        let page: Vec<File> = files.into_iter().skip(*sent).take(READDIR_PAGE).collect();
        *sent += page.len();
        Ok(Name { id, files: page })
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        let path = normalize(&filename);
        let mut nodes = self.files.lock();
        match nodes.get(&path) {
            Some(Node::File { .. } | Node::Link { .. }) => {
                nodes.remove(&path);
                Ok(status(id))
            }
            Some(Node::Dir { .. }) => Err(StatusCode::Failure),
            None => Err(StatusCode::NoSuchFile),
        }
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let path = normalize(&path);
        let mut nodes = self.files.lock();
        if path == "/" || nodes.contains_key(&path) {
            return Err(StatusCode::Failure);
        }
        if parent(&path) != "/" && !matches!(nodes.get(parent(&path)), Some(Node::Dir { .. })) {
            return Err(StatusCode::NoSuchFile);
        }
        nodes.insert(path, Node::Dir { mode: 0o755 });
        Ok(status(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        let path = normalize(&path);
        let mut nodes = self.files.lock();
        if !matches!(nodes.get(&path), Some(Node::Dir { .. })) {
            return Err(StatusCode::NoSuchFile);
        }
        if nodes
            .keys()
            .any(|child| child != &path && parent(child) == path)
        {
            return Err(StatusCode::Failure);
        }
        nodes.remove(&path);
        Ok(status(id))
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        Ok(Name {
            id,
            files: vec![File::dummy(normalize(&path))],
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        let (old, new) = (normalize(&oldpath), normalize(&newpath));
        let mut nodes = self.files.lock();
        if nodes.contains_key(&new) {
            return Err(StatusCode::Failure);
        }
        let node = nodes.remove(&old).ok_or(StatusCode::NoSuchFile)?;
        nodes.insert(new, node);
        Ok(status(id))
    }
}
