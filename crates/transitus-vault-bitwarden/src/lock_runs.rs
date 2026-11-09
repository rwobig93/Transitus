//! Counts the `bw lock` calls still running, per source and for the whole process, so a
//! caller can wait for them: an unlock before it starts, a dropped source and the end of a
//! process before they leave the CLI's data directory unlocked.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// Every `bw lock` this process started and has not seen end.
static PROCESS: LockRuns = LockRuns::new();

/// A count of running `bw lock` calls that can be waited on.
pub(crate) struct LockRuns {
    running: Mutex<usize>,
    ended: Condvar,
}

impl Default for LockRuns {
    fn default() -> Self {
        Self::new()
    }
}

impl LockRuns {
    pub const fn new() -> Self {
        Self {
            running: Mutex::new(0),
            ended: Condvar::new(),
        }
    }

    /// The process-wide count.
    pub fn process() -> &'static Self {
        &PROCESS
    }

    /// Waits until no call runs, at most `within` when given; `true` when none runs.
    pub fn wait(&self, within: Option<Duration>) -> bool {
        let running = self.count();
        match within {
            None => {
                let running = self
                    .ended
                    .wait_while(running, |running| *running > 0)
                    .unwrap_or_else(PoisonError::into_inner);
                *running == 0
            }
            Some(within) => {
                let (running, _) = self
                    .ended
                    .wait_timeout_while(running, within, |running| *running > 0)
                    .unwrap_or_else(PoisonError::into_inner);
                *running == 0
            }
        }
    }

    fn count(&self) -> MutexGuard<'_, usize> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn start(&self) {
        *self.count() += 1;
    }

    fn end(&self) {
        let mut running = self.count();
        *running = running.saturating_sub(1);
        drop(running);
        self.ended.notify_all();
    }
}

/// One running `bw lock`, counted in its source's [`LockRuns`] and the process-wide one from
/// creation until dropped. The thread that runs the call owns it, so a call ends in the
/// counts also when the thread panics or never starts.
pub(crate) struct LockRun {
    source: Arc<LockRuns>,
}

impl LockRun {
    pub fn start(source: Arc<LockRuns>) -> Self {
        source.start();
        PROCESS.start();
        Self { source }
    }
}

impl Drop for LockRun {
    fn drop(&mut self) {
        self.source.end();
        PROCESS.end();
    }
}

#[cfg(test)]
mod tests {
    use std::thread;
    use std::time::Instant;

    use super::*;

    #[test]
    fn a_wait_ends_when_the_last_run_ends() {
        let source = Arc::new(LockRuns::new());
        assert!(source.wait(Some(Duration::ZERO)));
        let run = LockRun::start(Arc::clone(&source));
        assert!(!source.wait(Some(Duration::from_millis(50))));
        let ender = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            drop(run);
        });
        assert!(source.wait(Some(Duration::from_secs(10))));
        ender.join().expect("ender");
    }

    #[test]
    fn a_bounded_wait_returns_while_a_run_continues() {
        let source = Arc::new(LockRuns::new());
        let run = LockRun::start(Arc::clone(&source));
        let started = Instant::now();
        assert!(!source.wait(Some(Duration::from_millis(100))));
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(run);
        assert!(source.wait(None));
    }
}
