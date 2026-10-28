//! Screen lock and suspend as the operating system reports them, for the vault lock.
//!
//! | Platform | Screen lock | Suspend |
//! | --- | --- | --- |
//! | Windows | `WM_WTSSESSION_CHANGE` `WTS_SESSION_LOCK` (`WTSRegisterSessionNotification`) | `WM_POWERBROADCAST` `PBT_APMSUSPEND` (`RegisterSuspendResumeNotification`) |
//! | Linux | logind's session `Lock` signal and its `LockedHint` turning true | logind's `PrepareForSleep(true)` |
//! | other | not reported | not reported |
//!
//! iced 0.14 and winit 0.30 forward neither, so a [`SessionEventSource`] asks the OS itself.
//! A source that cannot start (no API on this platform, no system bus or logind, the OS
//! refused) reports itself unavailable once at debug level and the vault keeps relying on the
//! resume heuristic (`session_lock::ResumeDetector`) and the idle lock.

#[cfg(all(unix, not(target_os = "macos")))]
mod linux;
#[cfg(windows)]
mod windows;

use iced::Subscription;
use iced::futures::Stream;
use iced::futures::{StreamExt, stream};
use tokio::sync::{mpsc, oneshot};

/// What the OS reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(any(windows, all(unix, not(target_os = "macos")), test)),
    allow(
        dead_code,
        reason = "only the Windows and Linux sources construct them"
    )
)]
pub enum SessionEvent {
    /// The user's session or screen was locked.
    ScreenLocked,
    /// The machine is about to suspend or hibernate.
    Suspending,
}

/// One OS facility that reports [`SessionEvent`]s. Dropping the source stops it.
pub trait SessionEventSource: Send {
    /// Starts watching. The receiver yields events until the source is dropped; `None` when the
    /// OS cannot report them here.
    fn start(&mut self) -> Option<mpsc::UnboundedReceiver<SessionEvent>>;
}

/// A platform without a source of its own.
#[cfg(any(not(any(windows, all(unix, not(target_os = "macos")))), test))]
struct Unavailable;

#[cfg(any(not(any(windows, all(unix, not(target_os = "macos")))), test))]
impl SessionEventSource for Unavailable {
    fn start(&mut self) -> Option<mpsc::UnboundedReceiver<SessionEvent>> {
        None
    }
}

/// Where the app's session events come from.
pub struct SessionEvents;

impl SessionEvents {
    /// The source of this platform.
    pub fn system() -> Box<dyn SessionEventSource> {
        #[cfg(windows)]
        {
            Box::new(windows::WindowsSource::default())
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            Box::new(linux::LinuxSource::new(linux::Bus::System))
        }
        #[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
        {
            Box::new(Unavailable)
        }
    }

    /// The system source's events while the app runs.
    pub fn subscription() -> Subscription<SessionEvent> {
        Subscription::run(|| Self::watch(Self::system()))
    }

    /// The events of `source`, which lives as long as the stream; empty when it cannot start.
    pub fn watch(
        source: Box<dyn SessionEventSource>,
    ) -> impl Stream<Item = SessionEvent> + Send + 'static {
        stream::once(Self::started(source)).flat_map(|started| {
            stream::unfold(started, |state| async move {
                let (source, mut events) = state?;
                let event = events.recv().await?;
                Some((event, Some((source, events))))
            })
        })
    }

    /// Starts `source` on a thread of its own: a start may wait for the OS (the Linux source
    /// waits up to its timeout for the system bus), and a subscription is built on the UI thread.
    async fn started(
        mut source: Box<dyn SessionEventSource>,
    ) -> Option<(
        Box<dyn SessionEventSource>,
        mpsc::UnboundedReceiver<SessionEvent>,
    )> {
        let (sender, receiver) = oneshot::channel();
        let spawned = std::thread::Builder::new()
            .name("session-events-start".to_owned())
            .spawn(move || {
                let events = source.start();
                let _ = sender.send(events.map(|events| (source, events)));
            });
        let started = match spawned {
            Ok(_) => receiver.await.ok().flatten(),
            Err(_) => None,
        };
        if started.is_none() {
            tracing::debug!(
                "the OS reports no screen lock or suspend here; the vault relies on the resume check"
            );
        }
        started
    }
}

/// A source that sends a fixed list of events and then stays quiet until dropped.
#[cfg(test)]
pub struct ScriptedSource {
    events: Vec<SessionEvent>,
    sender: Option<mpsc::UnboundedSender<SessionEvent>>,
}

#[cfg(test)]
impl ScriptedSource {
    pub fn new(events: impl IntoIterator<Item = SessionEvent>) -> Self {
        Self {
            events: events.into_iter().collect(),
            sender: None,
        }
    }
}

#[cfg(test)]
impl SessionEventSource for ScriptedSource {
    fn start(&mut self) -> Option<mpsc::UnboundedReceiver<SessionEvent>> {
        let (sender, receiver) = mpsc::unbounded_channel();
        for event in self.events.drain(..) {
            sender.send(event).ok()?;
        }
        self.sender = Some(sender);
        Some(receiver)
    }
}

#[cfg(test)]
mod tests {
    use iced::futures::StreamExt;

    use super::*;

    #[tokio::test]
    async fn a_scripted_source_yields_its_events_in_order() {
        let source = ScriptedSource::new([SessionEvent::ScreenLocked, SessionEvent::Suspending]);
        let events: Vec<_> = SessionEvents::watch(Box::new(source))
            .take(2)
            .collect()
            .await;
        assert_eq!(
            events,
            [SessionEvent::ScreenLocked, SessionEvent::Suspending]
        );
    }

    #[tokio::test]
    async fn an_unavailable_source_ends_the_stream_at_once() {
        let mut events = Box::pin(SessionEvents::watch(Box::new(Unavailable)));
        assert_eq!(events.next().await, None);
    }

    /// A source whose sender is gone ends the stream instead of waiting forever.
    #[tokio::test]
    async fn a_source_that_stops_sending_ends_the_stream() {
        struct Closing;
        impl SessionEventSource for Closing {
            fn start(&mut self) -> Option<mpsc::UnboundedReceiver<SessionEvent>> {
                let (sender, receiver) = mpsc::unbounded_channel();
                sender.send(SessionEvent::Suspending).ok()?;
                Some(receiver)
            }
        }
        let events: Vec<_> = SessionEvents::watch(Box::new(Closing)).collect().await;
        assert_eq!(events, [SessionEvent::Suspending]);
    }
}
