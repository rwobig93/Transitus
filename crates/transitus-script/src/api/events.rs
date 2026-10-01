use tokio::sync::broadcast;

use super::model::Event;

/// Events a slow subscriber may fall behind by before it misses some (it is told how many).
const CAPACITY: usize = 256;

/// The one event stream scripts, RPC clients and the GUI subscribe to. The API publishes the
/// store changes it makes; the host publishes tab events.
#[derive(Clone, Debug)]
pub struct Events {
    sender: broadcast::Sender<Event>,
}

impl Default for Events {
    fn default() -> Self {
        Self::new()
    }
}

impl Events {
    pub fn new() -> Self {
        Self {
            sender: broadcast::channel(CAPACITY).0,
        }
    }

    /// Delivers `event` to every current subscriber; without subscribers it is dropped.
    pub fn publish(&self, event: Event) {
        let _ = self.sender.send(event);
    }

    /// A receiver of every event published from now on.
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.sender.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::model::TabId;

    #[tokio::test]
    async fn every_subscriber_gets_each_event_published_after_it_subscribed() {
        let events = Events::new();
        events.publish(Event::TabClosed { tab: TabId(1) });
        let mut first = events.subscribe();
        let mut second = events.subscribe();

        events.publish(Event::TabClosed { tab: TabId(2) });

        assert_eq!(
            first.recv().await.expect("event"),
            Event::TabClosed { tab: TabId(2) }
        );
        assert_eq!(
            second.recv().await.expect("event"),
            Event::TabClosed { tab: TabId(2) }
        );
    }
}
