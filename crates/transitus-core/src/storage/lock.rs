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
    file: Option<File>,
    turn: Option<Turn>,
}

impl FileLock {
    /// Blocks until the lock on `dir`'s `.lock` file is acquired or
    /// `timeout` elapses.
    ///
    /// The calling thread sleeps while another thread or instance holds the lock, up to
    /// `timeout`, so async code must reach this (and every store, vault, pin file or
    /// known-hosts write that takes the lock) only through `spawn_blocking`.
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
        let Some(turn) = Turnstile::for_path(&queue_key(&path)).enter(deadline) else {
            return Err(LockError::TimedOut(timeout, path));
        };
        loop {
            match file.try_lock() {
                Ok(()) => {
                    return Ok(Self {
                        file: Some(file),
                        turn: Some(turn),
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

impl Drop for FileLock {
    fn drop(&mut self) {
        // The OS lock must be free before the next queued thread is admitted.
        drop(self.file.take());
        drop(self.turn.take());
    }
}

/// The queue key of an existing lock file: its canonical path, so every
/// spelling of one store directory shares a queue; the path as given when it
/// cannot be canonicalised.
fn queue_key(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// A first-come, first-served queue of this process's threads for one lock
/// file, keyed by [`queue_key`].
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

static ALL: LazyLock<Mutex<HashMap<PathBuf, Weak<Turnstile>>>> = LazyLock::new(Mutex::default);

/// A thread's admission through a [`Turnstile`], given back on drop.
struct Turn(Arc<Turnstile>);

impl Turnstile {
    fn for_path(path: &Path) -> Arc<Self> {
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

    #[cfg(test)]
    fn waiting(&self) -> usize {
        self.queue().waiting.len()
    }

    #[cfg(test)]
    fn tickets_issued(&self) -> u64 {
        self.queue().next_ticket
    }

    #[cfg(test)]
    fn is_registered(path: &Path) -> bool {
        ALL.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(path)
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

    /// Only a hang guard: the awaited state is reached as soon as the
    /// threads under test have run.
    const HANG_GUARD: Duration = Duration::from_secs(30);

    fn wait_for_tickets(turnstile: &Turnstile, issued: u64) {
        let deadline = Instant::now() + HANG_GUARD;
        while turnstile.tickets_issued() < issued {
            assert!(Instant::now() < deadline, "threads never queued");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn spawn_waiter(
        dir: &Path,
        timeout: Duration,
    ) -> std::thread::JoinHandle<Result<(), LockError>> {
        let dir = dir.to_path_buf();
        std::thread::spawn(move || FileLock::acquire_timeout(&dir, timeout).map(drop))
    }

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

    #[test]
    fn a_waiter_timing_out_in_the_queue_does_not_block_those_behind_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let holder = FileLock::try_acquire(dir.path()).expect("holder acquires");
        let turnstile = Turnstile::for_path(&queue_key(&dir.path().join(LOCK_FILE_NAME)));

        let first = spawn_waiter(dir.path(), HANG_GUARD);
        wait_for_tickets(&turnstile, 2);
        let middle = spawn_waiter(dir.path(), Duration::from_millis(100));
        wait_for_tickets(&turnstile, 3);
        let last = spawn_waiter(dir.path(), HANG_GUARD);
        wait_for_tickets(&turnstile, 4);

        let middle = middle.join().expect("middle waiter");
        assert!(matches!(middle, Err(LockError::TimedOut(..))), "{middle:?}");
        assert_eq!(turnstile.waiting(), 2, "timed-out ticket left in the queue");

        drop(holder);
        first.join().expect("first waiter").expect("first admitted");
        last.join().expect("last waiter").expect("last admitted");
    }

    #[test]
    fn a_panic_while_holding_the_lock_releases_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let panicking = {
            let dir = dir.path().to_path_buf();
            std::thread::spawn(move || {
                let _lock = FileLock::try_acquire(&dir).expect("lock acquires");
                panic!("panic while holding the lock");
            })
        };
        assert!(panicking.join().is_err());

        FileLock::try_acquire(dir.path()).expect("OS lock and turn are free after the panic");
    }

    #[test]
    fn try_acquire_returns_at_once_while_threads_are_queued() {
        let dir = tempfile::tempdir().expect("tempdir");
        let holder = FileLock::try_acquire(dir.path()).expect("holder acquires");
        let turnstile = Turnstile::for_path(&queue_key(&dir.path().join(LOCK_FILE_NAME)));
        let queued = spawn_waiter(dir.path(), HANG_GUARD);
        wait_for_tickets(&turnstile, 2);

        let started = Instant::now();
        let attempt = FileLock::try_acquire(dir.path());
        let elapsed = started.elapsed();

        assert!(matches!(attempt, Err(LockError::TimedOut(..))));
        assert!(
            elapsed < Duration::from_secs(1),
            "try_acquire took {elapsed:?}"
        );
        assert_eq!(turnstile.waiting(), 1, "try_acquire left a ticket behind");

        drop(holder);
        queued
            .join()
            .expect("queued waiter")
            .expect("queued admitted");
    }

    #[test]
    fn spellings_of_one_directory_share_a_queue_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("sub")).expect("sub");
        let key_of = |dir: PathBuf| {
            drop(FileLock::try_acquire(&dir).expect("lock acquires"));
            queue_key(&dir.join(LOCK_FILE_NAME))
        };

        let plain = key_of(dir.path().to_path_buf());

        assert_eq!(plain, key_of(dir.path().join(".")));
        assert_eq!(plain, key_of(dir.path().join("sub").join("..")));
    }

    #[cfg(windows)]
    #[test]
    fn a_case_variant_of_a_directory_shares_a_queue_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let upper = PathBuf::from(dir.path().to_string_lossy().to_uppercase());
        let lower = PathBuf::from(dir.path().to_string_lossy().to_lowercase());
        drop(FileLock::try_acquire(dir.path()).expect("lock acquires"));

        assert_eq!(
            queue_key(&upper.join(LOCK_FILE_NAME)),
            queue_key(&lower.join(LOCK_FILE_NAME))
        );
    }

    #[test]
    fn an_uncanonicalisable_path_is_its_own_queue_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing").join(LOCK_FILE_NAME);

        assert_eq!(queue_key(&missing), missing);
    }

    #[test]
    fn threads_entering_through_two_spellings_are_admitted_in_arrival_order() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dotted = dir.path().join(".");
        let holder = FileLock::try_acquire(dir.path()).expect("holder acquires");
        let turnstile = Turnstile::for_path(&queue_key(&dir.path().join(LOCK_FILE_NAME)));
        let order = Arc::new(Mutex::new(Vec::new()));
        let spawn = |dir: PathBuf, id: u8| {
            let order = Arc::clone(&order);
            std::thread::spawn(move || {
                let _lock = FileLock::acquire_timeout(&dir, HANG_GUARD).expect("waiter acquires");
                order.lock().expect("order").push(id);
            })
        };

        let first = spawn(dotted.clone(), 1);
        wait_for_tickets(&turnstile, 2);
        let second = spawn(dir.path().to_path_buf(), 2);
        wait_for_tickets(&turnstile, 3);
        let third = spawn(dotted, 3);
        wait_for_tickets(&turnstile, 4);

        drop(holder);
        for thread in [first, second, third] {
            thread.join().expect("waiter");
        }
        assert_eq!(*order.lock().expect("order"), [1, 2, 3]);
    }

    #[test]
    fn registry_entries_of_released_locks_are_pruned() {
        let dirs: Vec<_> = (0..5)
            .map(|_| tempfile::tempdir().expect("tempdir"))
            .collect();
        let mut paths = Vec::new();
        for dir in &dirs {
            drop(FileLock::try_acquire(dir.path()).expect("lock acquires"));
            paths.push(queue_key(&dir.path().join(LOCK_FILE_NAME)));
        }

        let live = tempfile::tempdir().expect("tempdir");
        let _held = FileLock::try_acquire(live.path()).expect("lock acquires");

        assert!(Turnstile::is_registered(&queue_key(
            &live.path().join(LOCK_FILE_NAME)
        )));
        for path in paths {
            assert!(
                !Turnstile::is_registered(&path),
                "`{}` kept",
                path.display()
            );
        }
    }
}
