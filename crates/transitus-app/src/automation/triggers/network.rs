//! Network changes for the network change trigger.
//!
//! | Platform | Source |
//! | --- | --- |
//! | Windows | `NotifyIpInterfaceChange` (an interface or address added, removed or changed) |
//! | Linux | NetworkManager on the system D-Bus: its `StateChanged` signal and `PrimaryConnection` / `Connectivity` changes |
//! | other | no events |
//!
//! A [`NetworkWatcher`] reports every raw change; [`NetworkChanges`] turns a burst of them into
//! one change once the network has been quiet for [`NETWORK_SETTLE`], and runs the watcher only
//! while a script uses the trigger.

use std::time::{Duration, Instant};

use tokio::sync::mpsc::{self, error::TryRecvError};

#[cfg(all(unix, not(target_os = "macos")))]
mod linux;
#[cfg(windows)]
mod windows;

/// How long the network stays quiet before a burst of changes counts as one.
pub const NETWORK_SETTLE: Duration = Duration::from_secs(5);

/// One OS facility that reports network changes.
pub trait NetworkWatcher: Send {
    /// Starts watching without waiting for the OS. The receiver gets one message per raw
    /// change and closes if the source ends; `None` when this platform has no source.
    fn start(&mut self) -> Option<mpsc::UnboundedReceiver<()>>;

    /// Stops watching and releases the OS registration.
    fn stop(&mut self);
}

/// The source of platforms without one.
#[cfg(any(not(any(windows, all(unix, not(target_os = "macos")))), test))]
struct Unavailable;

#[cfg(any(not(any(windows, all(unix, not(target_os = "macos")))), test))]
impl NetworkWatcher for Unavailable {
    fn start(&mut self) -> Option<mpsc::UnboundedReceiver<()>> {
        None
    }

    fn stop(&mut self) {}
}

/// Collects raw changes into one that is reported after a quiet period.
#[derive(Debug)]
pub struct Debounce {
    settle: Duration,
    last: Option<Instant>,
}

impl Debounce {
    pub fn new(settle: Duration) -> Self {
        Self { settle, last: None }
    }

    /// A raw change happened at `now`.
    pub fn note(&mut self, now: Instant) {
        self.last = Some(now);
    }

    /// Whether a burst has ended by `now`; reporting it starts the next burst.
    pub fn take_settled(&mut self, now: Instant) -> bool {
        match self.last {
            Some(last) if now.saturating_duration_since(last) >= self.settle => {
                self.last = None;
                true
            }
            _ => false,
        }
    }

    pub fn clear(&mut self) {
        self.last = None;
    }
}

enum Watching {
    Off,
    On(mpsc::UnboundedReceiver<()>),
    /// The platform has no source or it ended; tried again after the trigger was off.
    Unavailable,
}

/// The debounced network changes of one watcher.
pub struct NetworkChanges {
    watcher: Box<dyn NetworkWatcher>,
    state: Watching,
    debounce: Debounce,
}

impl NetworkChanges {
    pub fn new(watcher: Box<dyn NetworkWatcher>) -> Self {
        Self {
            watcher,
            state: Watching::Off,
            debounce: Debounce::new(NETWORK_SETTLE),
        }
    }

    /// The watcher of this platform.
    pub fn system() -> Self {
        Self::new(Self::platform_watcher())
    }

    fn platform_watcher() -> Box<dyn NetworkWatcher> {
        #[cfg(windows)]
        {
            Box::new(windows::InterfaceWatcher::default())
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            Box::new(linux::NetworkManagerWatcher::default())
        }
        #[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
        {
            Box::new(Unavailable)
        }
    }

    /// Whether the OS watcher runs.
    #[cfg(test)]
    pub fn is_watching(&self) -> bool {
        matches!(self.state, Watching::On(_))
    }

    /// Looks at the watcher at `now`: it runs while `wanted` and is stopped otherwise. True once
    /// when a burst of changes has settled.
    pub fn poll(&mut self, wanted: bool, now: Instant) -> bool {
        if !wanted {
            if !matches!(self.state, Watching::Off) {
                self.watcher.stop();
                self.state = Watching::Off;
                self.debounce.clear();
            }
            return false;
        }
        if matches!(self.state, Watching::Off) {
            self.state = match self.watcher.start() {
                Some(events) => Watching::On(events),
                None => {
                    tracing::debug!("the network change trigger has no event source here");
                    Watching::Unavailable
                }
            };
        }
        if let Watching::On(events) = &mut self.state {
            loop {
                match events.try_recv() {
                    Ok(()) => self.debounce.note(now),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        tracing::debug!("the network change source ended");
                        self.watcher.stop();
                        self.state = Watching::Unavailable;
                        break;
                    }
                }
            }
        }
        self.debounce.take_settled(now)
    }
}

#[cfg(test)]
type SharedSender = std::sync::Arc<std::sync::Mutex<Option<mpsc::UnboundedSender<()>>>>;

/// A watcher whose changes the test sends itself.
#[cfg(test)]
pub struct FakeWatcher {
    sender: SharedSender,
    starts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(test)]
impl FakeWatcher {
    pub fn new() -> (Self, FakeSource) {
        let sender = SharedSender::default();
        let starts = std::sync::Arc::default();
        (
            Self {
                sender: std::sync::Arc::clone(&sender),
                starts: std::sync::Arc::clone(&starts),
            },
            FakeSource { sender, starts },
        )
    }
}

/// The test's end of a [`FakeWatcher`].
#[cfg(test)]
pub struct FakeSource {
    sender: SharedSender,
    starts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(test)]
impl FakeSource {
    /// A raw change, as the OS would report it; lost while the watcher is stopped.
    pub fn change(&self) {
        if let Some(sender) = self.sender.lock().expect("lock").as_ref() {
            let _ = sender.send(());
        }
    }

    pub fn is_running(&self) -> bool {
        self.sender.lock().expect("lock").is_some()
    }

    pub fn starts(&self) -> usize {
        self.starts.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The source ends by itself.
    fn end(&self) {
        self.sender.lock().expect("lock").take();
    }
}

#[cfg(test)]
impl NetworkWatcher for FakeWatcher {
    fn start(&mut self) -> Option<mpsc::UnboundedReceiver<()>> {
        let (sender, receiver) = mpsc::unbounded_channel();
        *self.sender.lock().expect("lock") = Some(sender);
        self.starts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Some(receiver)
    }

    fn stop(&mut self) {
        *self.sender.lock().expect("lock") = None;
    }
}

#[cfg(test)]
mod network_changes {
    use super::*;

    fn secs(base: Instant, seconds: u64) -> Instant {
        base + Duration::from_secs(seconds)
    }

    #[test]
    fn a_burst_of_changes_is_one_change_after_five_quiet_seconds() {
        let (watcher, source) = FakeWatcher::new();
        let mut changes = NetworkChanges::new(Box::new(watcher));
        let base = Instant::now();
        assert!(!changes.poll(true, base), "nothing happened yet");

        source.change();
        assert!(!changes.poll(true, secs(base, 1)));
        source.change();
        source.change();
        assert!(!changes.poll(true, secs(base, 4)), "the burst goes on");
        assert!(
            !changes.poll(true, secs(base, 8)),
            "only 4 s since the last change at 4 s"
        );
        assert!(changes.poll(true, secs(base, 9)), "5 s of quiet");
        assert!(!changes.poll(true, secs(base, 20)), "reported once");

        source.change();
        assert!(!changes.poll(true, secs(base, 21)));
        assert!(changes.poll(true, secs(base, 26)), "the next burst");
    }

    #[test]
    fn the_watcher_runs_only_while_a_script_uses_the_trigger() {
        let (watcher, source) = FakeWatcher::new();
        let mut changes = NetworkChanges::new(Box::new(watcher));
        let base = Instant::now();
        assert!(!changes.poll(false, base));
        assert!(
            !source.is_running() && source.starts() == 0,
            "off by default"
        );

        changes.poll(true, base);
        assert!(source.is_running() && changes.is_watching());
        changes.poll(true, secs(base, 1));
        assert_eq!(source.starts(), 1, "started once");

        source.change();
        changes.poll(true, secs(base, 2));
        assert!(!changes.poll(false, secs(base, 3)));
        assert!(!source.is_running() && !changes.is_watching());
        assert!(
            !changes.poll(true, secs(base, 20)),
            "a change before the stop is forgotten"
        );
        assert_eq!(source.starts(), 2);
    }

    #[test]
    fn a_platform_without_a_source_reports_nothing_and_is_not_retried_while_wanted() {
        let mut changes = NetworkChanges::new(Box::new(Unavailable));
        let base = Instant::now();
        for second in 0..3 {
            assert!(!changes.poll(true, secs(base, second)));
        }
        assert!(!changes.is_watching());
    }

    #[test]
    fn a_source_that_ends_is_left_alone() {
        let (watcher, source) = FakeWatcher::new();
        let mut changes = NetworkChanges::new(Box::new(watcher));
        let base = Instant::now();
        changes.poll(true, base);
        source.end();
        assert!(!changes.poll(true, secs(base, 1)));
        assert!(!changes.is_watching());
        assert!(!changes.poll(true, secs(base, 2)));
        assert_eq!(source.starts(), 1);
    }
}
