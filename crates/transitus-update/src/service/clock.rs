use std::sync::Arc;
use std::time::SystemTime;

use crate::schedule::{LocalClock, SystemLocalClock, WallClock};

/// Wall-clock time for the persisted state and local time of day for the install window.
pub trait ServiceClock: Send + Sync {
    fn now(&self) -> SystemTime;
    fn local_time(&self) -> WallClock;
}

/// The system clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemServiceClock;

impl ServiceClock for SystemServiceClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn local_time(&self) -> WallClock {
        SystemLocalClock.now()
    }
}

/// The service clock as the gate's [`LocalClock`].
pub(super) struct GateClock(pub(super) Arc<dyn ServiceClock>);

impl LocalClock for GateClock {
    fn now(&self) -> WallClock {
        self.0.local_time()
    }
}
