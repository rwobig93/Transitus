use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::broadcast;
use transitus_core::model::{Folder, FolderId, Session, SessionId};
use transitus_core::storage::StoredEntity;

use super::model::Event;

/// Events a slow subscriber may fall behind by before it misses some (it is told how many).
const CAPACITY: usize = 256;

/// How long an API write waits to be recognised when the GUI's store watcher notices the file.
const WRITE_TTL: Duration = Duration::from_secs(10);

/// The one event stream scripts, RPC clients and the GUI subscribe to. The API publishes the
/// store changes it makes; the GUI publishes the ones it sees made elsewhere (its own edits and
/// other processes'); the host publishes tab events.
#[derive(Clone, Debug)]
pub struct Events {
    sender: broadcast::Sender<Event>,
    writes: Arc<Mutex<PublishedWrites>>,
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
            writes: Arc::new(Mutex::new(PublishedWrites::new(WRITE_TTL))),
        }
    }

    /// Delivers `event` to every current subscriber; without subscribers it is dropped.
    pub fn publish(&self, event: Event) {
        let _ = self.sender.send(event);
    }

    /// Publishes the event for a store write the API just made under `root`, and remembers the
    /// file it left so [`publish_observed`](Self::publish_observed) does not announce it again.
    pub fn publish_write(&self, root: &Path, event: Event) {
        if let Some(entity) = Entity::of(&event) {
            let state = FileState::of(&entity.file(root));
            self.writes().record(entity, state, Instant::now());
        }
        self.publish(event);
    }

    /// Publishes the event for a store change noticed under `root` (made by the GUI or another
    /// process), unless it is the file state of an API write that was already announced. Returns
    /// whether it published.
    pub fn publish_observed(&self, root: &Path, event: Event) -> bool {
        if let Some(entity) = Entity::of(&event) {
            let state = FileState::of(&entity.file(root));
            if self.writes().take(entity, state, Instant::now()) {
                return false;
            }
        }
        self.publish(event);
        true
    }

    /// A receiver of every event published from now on.
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.sender.subscribe()
    }

    fn writes(&self) -> MutexGuard<'_, PublishedWrites> {
        self.writes.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A stored entity an event is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Entity {
    Session(SessionId),
    Folder(FolderId),
}

impl Entity {
    fn of(event: &Event) -> Option<Self> {
        match *event {
            Event::SessionCreated { session }
            | Event::SessionUpdated { session }
            | Event::SessionDeleted { session } => Some(Self::Session(session)),
            Event::FolderCreated { folder }
            | Event::FolderUpdated { folder }
            | Event::FolderDeleted { folder } => Some(Self::Folder(folder)),
            // The GUI's store watcher does not watch profiles, so nothing announces them twice.
            Event::ProfileChanged { .. }
            | Event::ProfileDefaultChanged { .. }
            | Event::TabOpened { .. }
            | Event::TabStateChanged { .. }
            | Event::TabClosed { .. } => None,
        }
    }

    fn file(self, root: &Path) -> PathBuf {
        let (dir, id) = match self {
            Self::Session(id) => (Session::KIND_DIR, id.0),
            Self::Folder(id) => (Folder::KIND_DIR, id.0),
        };
        root.join(dir).join(format!("{id}.toml"))
    }
}

/// What an entity's file looked like at one moment: a later write changes its modified time or
/// length, and a delete removes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FileState {
    Gone,
    Present {
        modified: Option<SystemTime>,
        len: u64,
    },
}

impl FileState {
    fn of(path: &Path) -> Self {
        match fs::metadata(path) {
            Ok(meta) => Self::Present {
                modified: meta.modified().ok(),
                len: meta.len(),
            },
            Err(_) => Self::Gone,
        }
    }
}

/// The file state each entity was left in by its latest API write, until the GUI notices it or
/// the entry expires. An older write's state cannot match the file any more, so one entry per
/// entity is enough and the set stays as small as the number of entities written.
#[derive(Debug)]
struct PublishedWrites {
    ttl: Duration,
    entries: HashMap<Entity, (FileState, Instant)>,
}

impl PublishedWrites {
    fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: HashMap::new(),
        }
    }

    fn record(&mut self, entity: Entity, state: FileState, now: Instant) {
        self.expire(now);
        self.entries.insert(entity, (state, now));
    }

    /// Removes and reports the entry for `entity` if it is `state`: each write is recognised once.
    fn take(&mut self, entity: Entity, state: FileState, now: Instant) -> bool {
        self.expire(now);
        match self.entries.get(&entity) {
            Some((recorded, _)) if *recorded == state => {
                self.entries.remove(&entity);
                true
            }
            _ => false,
        }
    }

    fn expire(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.entries
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < ttl);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::model::TabId;

    fn session_file(root: &Path, id: SessionId, text: &str) {
        let dir = root.join(Session::KIND_DIR);
        fs::create_dir_all(&dir).expect("dir");
        fs::write(dir.join(format!("{}.toml", id.0)), text).expect("write");
    }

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

    #[test]
    fn an_api_write_is_recognised_once_when_the_gui_notices_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let events = Events::new();
        let id = SessionId::random();
        session_file(dir.path(), id, "a = 1");
        let mut rx = events.subscribe();
        events.publish_write(dir.path(), Event::SessionCreated { session: id });

        assert!(!events.publish_observed(dir.path(), Event::SessionCreated { session: id }));
        assert!(
            events.publish_observed(dir.path(), Event::SessionCreated { session: id }),
            "the second sighting is a new change"
        );
        assert_eq!(
            rx.try_recv().expect("write"),
            Event::SessionCreated { session: id }
        );
        assert_eq!(
            rx.try_recv().expect("second sighting"),
            Event::SessionCreated { session: id }
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn a_later_write_by_someone_else_is_not_mistaken_for_the_api_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        let events = Events::new();
        let id = SessionId::random();
        session_file(dir.path(), id, "a = 1");
        events.publish_write(dir.path(), Event::SessionUpdated { session: id });

        session_file(dir.path(), id, "a = 1\nb = 2");

        assert!(events.publish_observed(dir.path(), Event::SessionUpdated { session: id }));
    }

    #[test]
    fn an_api_delete_is_recognised_by_the_missing_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let events = Events::new();
        let id = SessionId::random();
        events.publish_write(dir.path(), Event::SessionDeleted { session: id });

        assert!(!events.publish_observed(dir.path(), Event::SessionDeleted { session: id }));
    }

    #[test]
    fn an_entry_expires_after_its_time_to_live() {
        let id = Entity::Session(SessionId::random());
        let start = Instant::now();
        let mut writes = PublishedWrites::new(Duration::from_secs(10));
        writes.record(id, FileState::Gone, start);
        assert!(!writes.take(id, FileState::Gone, start + Duration::from_secs(10)));

        writes.record(id, FileState::Gone, start);
        assert!(writes.take(id, FileState::Gone, start + Duration::from_secs(9)));
    }

    #[test]
    fn tab_events_are_always_published() {
        let dir = tempfile::tempdir().expect("tempdir");
        let events = Events::new();

        assert!(events.publish_observed(dir.path(), Event::TabClosed { tab: TabId(3) }));
    }
}
