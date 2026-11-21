//! One channel every connection of an integration reports through, tagged with its tab, read by
//! one iced task.

use std::fmt;

use iced::Task;
use tokio::sync::mpsc;

/// The sending end of an integration's hub, cloned into every connection task.
pub struct Hub<M>(mpsc::UnboundedSender<M>);

impl<M> Hub<M> {
    /// A hub and the reader the app listens on.
    pub fn new() -> (Self, HubReader<M>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Self(tx), HubReader(Some(rx)))
    }

    /// False when the app stopped listening.
    pub fn send(&self, message: M) -> bool {
        self.0.send(message).is_ok()
    }
}

impl<M> Clone for Hub<M> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<M> fmt::Debug for Hub<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Hub").field(&self.0).finish()
    }
}

/// The receiving end of a [`Hub`], read by the task the first connect starts.
pub struct HubReader<M>(Option<mpsc::UnboundedReceiver<M>>);

impl<M: Send + 'static> HubReader<M> {
    /// The task delivering what the hub receives; started once, `Task::none()` afterwards.
    pub fn listen(&mut self) -> Task<M> {
        match self.0.take() {
            Some(rx) => Task::run(
                iced::futures::stream::unfold(rx, |mut rx| async move {
                    let message = rx.recv().await?;
                    Some((message, rx))
                }),
                std::convert::identity,
            ),
            None => Task::none(),
        }
    }
}

#[cfg(test)]
impl<M> HubReader<M> {
    /// The receiver, for tests that deliver connection reports without iced.
    pub fn take(&mut self) -> mpsc::UnboundedReceiver<M> {
        self.0.take().expect("the hub is read once")
    }
}
