//! Unix socket transport: `$XDG_RUNTIME_DIR/transitus/api.sock`, the directory 0700 and owned
//! by the current user, the socket 0600. Without `$XDG_RUNTIME_DIR` it fails closed; it never
//! falls back to the shared `/tmp`.

use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use tokio::net::{UnixListener, UnixStream};

use super::RpcError;

const DIR_NAME: &str = "transitus";
const SOCKET_NAME: &str = "api.sock";

/// Where the local API listens: a socket in a private directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    dir: PathBuf,
    socket: PathBuf,
}

impl Endpoint {
    /// The current user's endpoint under `$XDG_RUNTIME_DIR`.
    pub fn for_current_user() -> Result<Self, RpcError> {
        Self::in_runtime_dir(std::env::var_os("XDG_RUNTIME_DIR").as_deref())
    }

    /// The endpoint under `runtime_dir` (the value of `$XDG_RUNTIME_DIR`); unset, empty or
    /// relative is [`RpcError::NoRuntimeDir`].
    pub fn in_runtime_dir(runtime_dir: Option<&OsStr>) -> Result<Self, RpcError> {
        let runtime_dir = runtime_dir
            .map(Path::new)
            .filter(|dir| dir.is_absolute())
            .ok_or(RpcError::NoRuntimeDir)?;
        let dir = runtime_dir.join(DIR_NAME);
        let socket = dir.join(SOCKET_NAME);
        Ok(Self { dir, socket })
    }

    pub fn path(&self) -> &Path {
        &self.socket
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.socket.display().fmt(f)
    }
}

pub(crate) struct Listener {
    inner: UnixListener,
    socket: PathBuf,
}

impl Listener {
    pub(crate) fn bind(endpoint: &Endpoint) -> Result<Self, RpcError> {
        prepare_dir(&endpoint.dir)?;
        remove_stale_socket(endpoint)?;
        let inner = UnixListener::bind(&endpoint.socket)?;
        // The 0700 directory already keeps others out while the mode is set.
        fs::set_permissions(&endpoint.socket, Permissions::from_mode(0o600))?;
        Ok(Self {
            inner,
            socket: endpoint.socket.clone(),
        })
    }

    pub(crate) async fn accept(&mut self) -> io::Result<UnixStream> {
        self.inner.accept().await.map(|(stream, _)| stream)
    }

    /// Stops listening and removes the socket file.
    pub(crate) async fn close(self) {
        drop(self);
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket);
    }
}

/// Connects after checking the socket's directory is private to the current user, so nobody
/// else can have put the socket there.
pub(crate) async fn connect(endpoint: &Endpoint) -> Result<UnixStream, RpcError> {
    match fs::symlink_metadata(&endpoint.dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(RpcError::NotRunning(endpoint.to_string()));
        }
        Err(err) => return Err(err.into()),
        Ok(meta) => {
            if check_private_dir(&endpoint.dir, &meta).is_err() || meta.mode() & 0o077 != 0 {
                return Err(RpcError::UntrustedServer(endpoint.to_string()));
            }
        }
    }
    UnixStream::connect(&endpoint.socket)
        .await
        .map_err(|err| match err.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                RpcError::NotRunning(endpoint.to_string())
            }
            _ => err.into(),
        })
}

/// The id of the process that connected `stream`, where the platform reports one; a process
/// in another PID namespace has none.
pub(crate) fn peer_process(stream: &UnixStream) -> Option<u32> {
    let pid = stream.peer_cred().ok()?.pid()?;
    u32::try_from(pid).ok().filter(|pid| *pid != 0)
}

/// The executable process `pid` runs: `/proc/<pid>/exe` on Linux; elsewhere none is known.
pub(crate) fn process_image(pid: u32) -> io::Result<PathBuf> {
    if cfg!(target_os = "linux") {
        fs::read_link(format!("/proc/{pid}/exe"))
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("the executable of process {pid} is not known on this platform"),
        ))
    }
}

/// Creates the directory 0700 (not its parent), or checks an existing one is a real directory
/// of the current user and tightens its mode.
fn prepare_dir(dir: &Path) -> Result<(), RpcError> {
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err.into()),
    }
    let meta = fs::symlink_metadata(dir)?;
    check_private_dir(dir, &meta)?;
    if meta.mode() & 0o077 != 0 {
        fs::set_permissions(dir, Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn check_private_dir(dir: &Path, meta: &fs::Metadata) -> Result<(), RpcError> {
    let unsafe_path = |reason| RpcError::UnsafePath {
        path: dir.to_owned(),
        reason,
    };
    if !meta.file_type().is_dir() {
        return Err(unsafe_path("it is not a directory"));
    }
    if meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(unsafe_path("it belongs to another user"));
    }
    Ok(())
}

/// Removes a socket left by a crashed instance; a live one means another instance runs.
fn remove_stale_socket(endpoint: &Endpoint) -> Result<(), RpcError> {
    let meta = match fs::symlink_metadata(&endpoint.socket) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    if !meta.file_type().is_socket() {
        return Err(RpcError::UnsafePath {
            path: endpoint.socket.clone(),
            reason: "it exists and is not a socket",
        });
    }
    match std::os::unix::net::UnixStream::connect(&endpoint.socket) {
        Ok(_) => Err(RpcError::AlreadyRunning(endpoint.to_string())),
        Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
            fs::remove_file(&endpoint.socket).map_err(Into::into)
        }
        Err(err) => Err(err.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_runtime_dir_there_is_a_clear_error_and_no_tmp_fallback() {
        for missing in [None, Some(OsStr::new("")), Some(OsStr::new("relative/run"))] {
            let err = Endpoint::in_runtime_dir(missing).expect_err("no runtime dir");

            assert!(matches!(err, RpcError::NoRuntimeDir));
            assert!(err.to_string().contains("XDG_RUNTIME_DIR"));
        }
    }

    #[test]
    fn the_socket_lives_in_a_transitus_directory_of_the_runtime_dir() {
        let endpoint = Endpoint::in_runtime_dir(Some(OsStr::new("/run/user/1000"))).expect("ok");

        assert_eq!(
            endpoint.path(),
            Path::new("/run/user/1000/transitus/api.sock")
        );
    }

    #[test]
    fn an_existing_directory_with_open_permissions_is_tightened() {
        let runtime = tempfile::tempdir().expect("tempdir");
        let dir = runtime.path().join(DIR_NAME);
        fs::create_dir(&dir).expect("mkdir");
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).expect("chmod");

        prepare_dir(&dir).expect("prepare");

        let mode = fs::metadata(&dir).expect("meta").mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn a_file_or_symlink_in_place_of_the_directory_is_refused() {
        let runtime = tempfile::tempdir().expect("tempdir");
        let dir = runtime.path().join(DIR_NAME);
        fs::write(&dir, b"").expect("file");
        assert!(matches!(
            prepare_dir(&dir),
            Err(RpcError::UnsafePath { .. })
        ));

        let link = runtime.path().join("link");
        std::os::unix::fs::symlink(runtime.path(), &link).expect("symlink");
        assert!(matches!(
            prepare_dir(&link),
            Err(RpcError::UnsafePath { .. })
        ));
    }
}
