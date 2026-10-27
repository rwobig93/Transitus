//! The API's profile writes as a stream for the app: open tabs follow a profile a script or a
//! local API client changed, as after a save in the profile editors.

use iced::futures::Stream;
use tokio::sync::broadcast::{self, error::TryRecvError};
use transitus_script::api::Event;

/// Whether `event` is a profile write that open tabs must follow.
fn changes_profiles(event: &Event) -> bool {
    matches!(
        event,
        Event::ProfileChanged { .. } | Event::ProfileDefaultChanged { .. }
    )
}

/// One `()` per burst of profile writes: the events already waiting behind the one that woke
/// the stream are folded into it, and a subscriber that fell behind reapplies once too.
pub fn stream(events: broadcast::Receiver<Event>) -> impl Stream<Item = ()> + Send + 'static {
    iced::futures::stream::unfold(events, |mut events| async move {
        loop {
            match events.recv().await {
                Ok(event) if !changes_profiles(&event) => {}
                Err(broadcast::error::RecvError::Closed) => return None,
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => break,
            }
        }
        while let Ok(_) | Err(TryRecvError::Lagged(_)) = events.try_recv() {}
        Some(((), events))
    })
}

#[cfg(test)]
mod tests {
    use iced::futures::StreamExt;
    use transitus_script::api::{Events, ProfileKind};

    use super::*;

    fn changed() -> Event {
        Event::ProfileChanged {
            kind: ProfileKind::Color,
            id: uuid::Uuid::new_v4(),
        }
    }

    #[tokio::test]
    async fn a_burst_of_profile_writes_is_one_item_and_other_events_are_ignored() {
        let events = Events::new();
        let mut changes = Box::pin(stream(events.subscribe()));
        events.publish(Event::SessionCreated {
            session: transitus_core::model::SessionId::random(),
        });
        events.publish(changed());
        events.publish(changed());
        events.publish(Event::ProfileDefaultChanged {
            kind: ProfileKind::Color,
        });
        assert_eq!(changes.next().await, Some(()));

        events.publish(changed());
        assert_eq!(changes.next().await, Some(()));
        drop(events);
        assert_eq!(changes.next().await, None);
    }
}
