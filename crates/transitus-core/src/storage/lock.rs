//! Cross-process advisory locking so the GUI (`transitus-app`) and the
//! headless CLI (`transitus-cli`, phase 8) never write to the same store
//! directory at once. Built on `std::fs::File::lock`/`try_lock`, stable
//! since Rust 1.89 (this workspace pins 1.98.1, see `rust-toolchain.toml`),
//! so no external locking crate is needed.
//!
//! Waiting polls the OS lock, so on its own a thread that releases and at
//! once re-acquires would win nearly every race against a polling waiter.
//! Threads of one process therefore queue for a lock file in arrival order
//! ([`Turnstile`]) and only the thread at the front polls the OS lock.

use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError, Weak};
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
/// lock (`flock` on unix, `LockFileEx` on Windows), and then admits the next
/// queued thread of this process.
pub struct FileLock {
    // Declared first so the OS lock is released before the next thread is admitted.
    _file: File,
    _turn: Turn,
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
        let Some(turn) = Turnstile::for_path(&path).enter(deadline) else {
            return Err(LockError::TimedOut(timeout, path));
        };
        loop {
            match file.try_lock() {
                Ok(()) => {
                    return Ok(Self {
                        _file: file,
                        _turn: turn,
                    });
                }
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

/// A first-come, first-served queue of this process's threads for one lock
/// file, keyed by its path as given (two spellings of one directory still
/// exclude each other through the OS lock, they just do not queue fairly).
#[derive(Default)]
struct Turnstile {
    queue: Mutex<Queue>,
    changed: Condvar,
}

#[derive(Default)]
struct Queue {
    taken: bool,
    next_ticket: u64,
    waiting: VecDeque<u64>,
}

/// A thread's admission through a [`Turnstile`], given back on drop.
struct Turn(Arc<Turnstile>);

impl Turnstile {
    fn for_path(path: &Path) -> Arc<Self> {
        static ALL: LazyLock<Mutex<HashMap<PathBuf, Weak<Turnstile>>>> =
            LazyLock::new(Mutex::default);
        let mut all = ALL.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(turnstile) = all.get(path).and_then(Weak::upgrade) {
            return turnstile;
        }
        all.retain(|_, turnstile| turnstile.strong_count() > 0);
        let turnstile = Arc::new(Self::default());
        all.insert(path.to_path_buf(), Arc::downgrade(&turnstile));
        turnstile
    }

    /// Waits until every thread that arrived earlier has had its turn and
    /// given it back, or `None` once `deadline` passes.
    fn enter(self: Arc<Self>, deadline: Instant) -> Option<Turn> {
        let mut queue = self.queue();
        let ticket = queue.next_ticket;
        queue.next_ticket += 1;
        queue.waiting.push_back(ticket);
        loop {
            if !queue.taken && queue.waiting.front() == Some(&ticket) {
                queue.waiting.pop_front();
                queue.taken = true;
                drop(queue);
                return Some(Turn(self));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                queue.waiting.retain(|&waiting| waiting != ticket);
                drop(queue);
                self.changed.notify_all();
                return None;
            }
            queue = self
                .changed
                .wait_timeout(queue, remaining)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.0.queue().taken = false;
        self.0.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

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

    /// A holder that releases and at once re-acquires in a loop leaves the
    /// lock free only for an instant, which a polling waiter almost never
    /// hits. Each of the waiter's turns must instead come within about one
    /// of the holder's 50 ms holds, well inside its 500 ms timeout.
    #[test]
    fn a_holder_relocking_in_a_loop_does_not_starve_a_waiter() {
        let dir = tempfile::tempdir().expect("tempdir");
        let stop = Arc::new(AtomicBool::new(false));
        let holder = {
            let dir = dir.path().to_path_buf();
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _lock = FileLock::acquire_timeout(&dir, Duration::from_secs(5))
                        .expect("holder acquires");
                    std::thread::sleep(Duration::from_millis(50));
                }
            })
        };

        let mut waits = Vec::new();
        for _ in 0..5 {
            std::thread::sleep(Duration::from_millis(15));
            let started = Instant::now();
            let lock = FileLock::acquire_timeout(dir.path(), Duration::from_millis(500));
            waits.push(lock.map(|_| started.elapsed()));
        }
        stop.store(true, Ordering::Relaxed);
        holder.join().expect("holder");

        for wait in waits {
            assert!(wait.is_ok(), "waiter starved: {wait:?}");
        }
    }
}
