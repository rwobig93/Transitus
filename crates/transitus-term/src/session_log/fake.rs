//! [`FakeDisk`]: session logs for tests on a disk that can stall.

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use super::{
    Limits, SessionLogConfig, SessionLogError, SessionLogPolicy, SessionLogger, SessionMetadata,
};

/// A disk whose writes stop while it is stalled. Clones share the state.
#[derive(Clone)]
pub struct FakeDisk {
    stalled: Arc<(Mutex<bool>, Condvar)>,
    limits: Limits,
}

impl FakeDisk {
    /// A disk whose logs have a full queue at `queue_bytes` and stop when it stays full for
    /// `stall`.
    pub fn new(queue_bytes: usize, stall: Duration) -> Self {
        Self {
            stalled: Arc::default(),
            limits: Limits {
                queue_bytes,
                stall,
                ..Limits::default()
            },
        }
    }

    pub fn stall(&self) {
        self.set(true);
    }

    pub fn resume(&self) {
        self.set(false);
    }

    fn set(&self, stalled: bool) {
        *self
            .stalled
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = stalled;
        self.stalled.1.notify_all();
    }

    /// [`SessionLogger::start`] on this disk.
    pub fn start(
        &self,
        config: &SessionLogConfig,
        meta: &SessionMetadata,
        policy: SessionLogPolicy,
    ) -> Result<SessionLogger, SessionLogError> {
        let stalled = Arc::clone(&self.stalled);
        SessionLogger::start_writer(
            config,
            meta,
            policy,
            Box::new(SystemTime::now),
            self.limits,
            move || {
                let (state, changed) = &*stalled;
                drop(changed.wait_while(
                    state.lock().unwrap_or_else(PoisonError::into_inner),
                    |stalled| *stalled,
                ));
            },
        )
    }
}
