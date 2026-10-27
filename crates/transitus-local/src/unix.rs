//! Unix backend over `pty-process`: the shell becomes a session leader with
//! the pty as its controlling terminal; the application keeps only the
//! master side.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use nix::errno::Errno;
use pty_process::{Pty, Size};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, watch};

use crate::backend::{LocalError, PtyControl, PtyProcess, ShellExit};
use crate::shell::ShellLaunch;

/// The master side, shared by both halves and the control; `None` once hung up.
#[derive(Clone)]
struct Master(Arc<Mutex<Option<Pty>>>);

impl Master {
    fn lock(&self) -> MutexGuard<'_, Option<Pty>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn hung_up() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "terminal is closed")
}

fn pty_error(err: pty_process::Error) -> io::Error {
    match err {
        pty_process::Error::Io(err) => err,
        pty_process::Error::Rustix(errno) => errno.into(),
        other => io::Error::other(other.to_string()),
    }
}

pub(crate) fn spawn(launch: &ShellLaunch, cols: u16, rows: u16) -> Result<PtyProcess, LocalError> {
    let spawn_error = |source: io::Error| LocalError::Spawn {
        program: launch.choice.file_name(),
        source,
    };
    let (pty, pts) = pty_process::open().map_err(|err| spawn_error(pty_error(err)))?;
    pty.resize(Size::new(rows, cols))
        .map_err(|err| spawn_error(pty_error(err)))?;

    let mut command = pty_process::Command::new(&launch.choice.program)
        .args(&launch.choice.args)
        .env_clear()
        .envs(launch.env.iter().map(|(key, value)| (key, value)))
        .kill_on_drop(true);
    if let Some(cwd) = &launch.cwd {
        command = command.current_dir(cwd);
    }
    let mut child = command
        .spawn(pts)
        .map_err(|err| spawn_error(pty_error(err)))?;
    let pid = child.id().unwrap_or_default();

    let master = Master(Arc::new(Mutex::new(Some(pty))));
    let kill = Arc::new(Notify::new());
    let (exit_tx, exit_rx) = watch::channel(None);
    let kill_signal = kill.clone();
    tokio::spawn(async move {
        let status = tokio::select! {
            status = child.wait() => status,
            () = kill_signal.notified() => {
                let _ = child.start_kill();
                child.wait().await
            }
        };
        let exit = status.map(ShellExit::from).unwrap_or_default();
        exit_tx.send_replace(Some(exit));
    });

    Ok(PtyProcess::new(
        pid,
        Box::new(MasterHalf(master.clone())),
        Box::new(MasterHalf(master.clone())),
        Box::new(UnixControl { master, kill }),
        exit_rx,
    ))
}

struct UnixControl {
    master: Master,
    kill: Arc<Notify>,
}

impl PtyControl for UnixControl {
    fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        self.master
            .lock()
            .as_ref()
            .ok_or_else(hung_up)?
            .resize(Size::new(rows, cols))
            .map_err(pty_error)
    }

    fn hang_up(&self) {
        // Closing the last master descriptor makes the kernel send SIGHUP to
        // the shell's session.
        drop(self.master.lock().take());
    }

    fn kill(&self) {
        self.kill.notify_one();
    }
}

/// One direction of the master; the backend hands out one as reader and one
/// as writer.
struct MasterHalf(Master);

impl AsyncRead for MasterHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut guard = self.0.lock();
        let Some(pty) = guard.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match Pin::new(pty).poll_read(cx, buf) {
            // Linux reports EIO on the master once every slave descriptor is
            // closed (the shell is gone): that is end of output.
            Poll::Ready(Err(err)) if err.raw_os_error() == Some(Errno::EIO as i32) => {
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for MasterHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut guard = self.0.lock();
        let Some(pty) = guard.as_mut() else {
            return Poll::Ready(Err(hung_up()));
        };
        Pin::new(pty).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.0.lock();
        let Some(pty) = guard.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(pty).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
