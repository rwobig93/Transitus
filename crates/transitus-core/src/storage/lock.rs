//! Cross-process advisory locking so the GUI (`transitus-app`) and the
//! headless CLI (`transitus-cli`, phase 8) never write to the same store
//! directory at once. Built on `std::fs::File::lock`/`try_lock`, stable
//! since Rust 1.89 (this workspace pins 1.98.1, see `rust-toolchain.toml`),
//! so no external locking crate is needed.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const LOCK_FILE_NAME: &str = ".lock";
const POLL_INTERVAL: Duration = Duration::from_millis(20);

#[derive(Debug, thiserror::Error)]
pub enum LockError {
    #[error("timed out after {0:?} waiting for the store lock at `{1}`")]
    TimedOut(Duration, PathBuf),
    #[error("failed to acquire the store lock at `{path}`: {source}")]
    Io { path: PathBuf, source: io::Error },
}

/// An advisory lock on a store directory, held for as long as this value is
/// alive. Acquired right before a write and dropped immediately after, not
/// held for the app's lifetime. Releasing is automatic: dropping the
/// underlying `File` closes its descriptor/handle, which releases the OS
/// lock (`flock` on unix, `LockFileEx` on Windows).
pub struct FileLock {
    _file: File,
}

impl FileLock {
    /// Blocks until the lock on `dir`'s `.lock` file is acquired or
    /// `timeout` elapses.
    pub fn acquire_timeout(dir: &Path, timeout: Duration) -> Result<Self, LockError> {
        let path = dir.join(LOCK_FILE_NAME);
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|source| LockError::Io {
                path: path.clone(),
                source,
            })?;

        let deadline = Instant::now() + timeout;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(LockError::TimedOut(timeout, path));
                    }
                    std::thread::sleep(POLL_INTERVAL);
                }
                Err(std::fs::TryLockError::Error(source)) => {
                    return Err(LockError::Io { path, source });
                }
            }
        }
    }

    /// Non-blocking variant: fails immediately with
    /// [`LockError::TimedOut`] (zero-duration wait) if another handle holds
    /// the lock, instead of polling.
    pub fn try_acquire(dir: &Path) -> Result<Self, LockError> {
        Self::acquire_timeout(dir, Duration::ZERO)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_try_acquire_fails_while_first_lock_is_held() {
        let dir = tempfile::tempdir().expect("tempdir");

        let first = FileLock::try_acquire(dir.path()).expect("first lock acquires");
        let second = FileLock::try_acquire(dir.path());

        assert!(matches!(second, Err(LockError::TimedOut(..))));
        drop(first);

        FileLock::try_acquire(dir.path()).expect("lock is free again after drop");
    }

    /// Two threads contend for the same store directory's lock; each holds
    /// it long enough that, without real mutual exclusion, their writes to
    /// a shared file would interleave. Asserts the final file is exactly
    /// one writer's full content, never a torn mix of both.
    #[test]
    fn concurrent_writers_never_interleave_the_protected_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dir_path = dir.path().to_path_buf();
        let target = dir_path.join("shared.toml");

        let writer = |dir_path: PathBuf, target: PathBuf, payload: &'static str| {
            move || {
                for _ in 0..20 {
                    let _lock = FileLock::acquire_timeout(&dir_path, Duration::from_secs(5))
                        .expect("acquire lock");
                    std::fs::write(&target, payload).expect("write while holding lock");
                    std::thread::sleep(Duration::from_micros(200));
                    let seen = std::fs::read_to_string(&target).expect("read while holding lock");
                    assert_eq!(seen, payload, "no other writer touched the file under lock");
                }
            }
        };

        let a = std::thread::spawn(writer(
            dir_path.clone(),
            target.clone(),
            "AAAAAAAAAAAAAAAAAAAA",
        ));
        let b = std::thread::spawn(writer(dir_path, target, "BBBBBBBB"));

        a.join().expect("writer a");
        b.join().expect("writer b");
    }
}
