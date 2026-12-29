//! The save-time check that a write does not make a session connect through itself: a session,
//! profile or default change that would give some session a resolved connect-through chain that
//! loops, or that needs more than [`MAX_CHAIN_HOPS`] jump hosts, is refused.
//!
//! The connect path makes the same check when it walks a chain; this one names the problem
//! before anything is saved. Deleting a profile or a default is not checked: it can only make
//! sessions fall back to a lower layer, and the connect path still reports a loop as before.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::time::{Duration, SystemTime};

use super::resolve::{ProfileLayer, ProtocolProfileSet};
use crate::model::{
    ProfileProtocol, ProtocolProfileId, ProxyChoice, ProxyRef, Session, SessionId, Source,
};
use crate::storage::{FileStamp, Loaded, TypedStore, Volume};

/// The most jump hosts one chain may pass through; the same bound as the SSH engine's.
pub const MAX_CHAIN_HOPS: usize = 16;

/// A write about to be made.
#[derive(Clone, Debug)]
pub enum ConnectChange<'a> {
    /// A session saved, new or edited (including a switch of its protocol profile).
    Session(&'a Session),
    /// A protocol profile saved.
    Profile(&'a ProfileLayer),
    /// The default profile of a protocol set (`None` removes it).
    Default {
        protocol: ProfileProtocol,
        profile: Option<ProtocolProfileId>,
    },
    /// A session pointed at another protocol profile (`None`: the protocol default).
    SessionProfile {
        session: SessionId,
        profile: Option<ProtocolProfileId>,
    },
}

/// One session of a chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainStep {
    pub id: SessionId,
    pub name: String,
}

/// Why a write was refused; `path` starts at a session whose chain the write breaks.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConnectLoop {
    #[error("the connect-through chain loops: {}", Steps(.path))]
    Cycle {
        path: Vec<ChainStep>,
        /// The session that connects through itself by what it inherits, which "connect
        /// directly" on that session resolves.
        self_loop: Option<SessionId>,
    },
    #[error("the connect-through chain needs more than {limit} jump hosts: {}", Steps(.path))]
    TooManyHops { path: Vec<ChainStep>, limit: usize },
}

struct Steps<'a>(&'a [ChainStep]);

impl fmt::Display for Steps<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.0.iter().map(|step| step.name.as_str()).collect();
        f.write_str(&names.join(" -> "))
    }
}

/// Refuses `change` when, with it applied, a session whose resolved connect through it changes
/// takes part in a loop or in a chain of more than [`MAX_CHAIN_HOPS`] jump hosts. A loop or long
/// chain that exists without the change is not blamed on it. A session file that cannot be read
/// is left out (the connect path reports it).
pub fn check_connect_through(
    profiles: &ProtocolProfileSet,
    sessions: &TypedStore<Session>,
    change: ConnectChange<'_>,
) -> Result<(), ConnectLoop> {
    check_connect_through_in(profiles, &SessionSnapshot::read(sessions), change)
}

/// [`check_connect_through`] over sessions read once, for a caller that checks several writes in a
/// row and keeps the snapshot in step with the ones it makes ([`SessionSnapshot::record`]).
pub fn check_connect_through_in(
    profiles: &ProtocolProfileSet,
    sessions: &SessionSnapshot,
    change: ConnectChange<'_>,
) -> Result<(), ConnectLoop> {
    check_sessions(profiles, &sessions.0, change)
}

/// Every readable session as stored when it was read.
#[derive(Clone, Debug, Default)]
pub struct SessionSnapshot(HashMap<SessionId, Session>);

impl SessionSnapshot {
    /// Reads every session file of `sessions`; one that cannot be read is left out.
    pub fn read(sessions: &TypedStore<Session>) -> Self {
        Self(
            listed(sessions)
                .into_iter()
                .filter_map(|id| Some((id, loaded(sessions, id)?.into_value())))
                .collect(),
        )
    }

    pub(super) fn sessions(&self) -> &HashMap<SessionId, Session> {
        &self.0
    }

    /// Takes note of `session` as written, so the next check sees it.
    pub fn record(&mut self, session: &Session) {
        self.0.insert(session.id, session.clone());
    }
}

/// Reads the sessions of a store again and again and parses only the files that changed. Its
/// snapshots feed permission checks, so each one must be what [`SessionSnapshot::read`] would
/// return at that moment. Every read therefore lists the folder and asks the file system about
/// every file, and a session is kept only while all of this holds:
///
/// - the folder is on a local file system with exact stamps ([`Volume::with_exact_stamps`]), and
///   the file is on it too; anywhere else every read loads every file
/// - the file has the [`FileStamp`] it had right before and right after it was loaded
/// - its last change was 100 ms before that load, 3 s where the file system may store whole
///   seconds ([`FileStamp::settled`]), so that a later one has another time
/// - the file itself was loaded: a backup used in its place, or a failure, is tried again
///
/// Limit: a change made through a handle or mapping that is still open is seen once the system
/// updates the times of the file ([`FileStamp`]).
#[derive(Debug)]
pub struct SessionSnapshotCache {
    entries: HashMap<SessionId, (FileStamp, Session)>,
    settle: Duration,
    volume: fn(&Path) -> Option<Volume>,
    files_read: u64,
}

impl Default for SessionSnapshotCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionSnapshotCache {
    /// Longer than the step of the clock any of the file systems stamps a change with.
    const SETTLE: Duration = Duration::from_millis(100);

    pub fn new() -> Self {
        Self::with_settle(Self::SETTLE)
    }

    /// A cache that keeps a file whose last change is only `settle` old. Below the default it may
    /// miss a change that keeps the length; for tests.
    pub fn with_settle(settle: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            settle,
            volume: Volume::with_exact_stamps,
            files_read: 0,
        }
    }

    /// How many files all reads so far loaded.
    pub fn files_read(&self) -> u64 {
        self.files_read
    }

    /// [`SessionSnapshot::read`], loading only the files that are not known to be unchanged.
    pub fn read(&mut self, sessions: &TypedStore<Session>) -> SessionSnapshot {
        let volume = (self.volume)(sessions.dir());
        // Taken before any file is looked at: what changes during the read counts as later.
        let now = SystemTime::now();
        // What is not listed any more goes with the old entries.
        let mut known = std::mem::take(&mut self.entries);
        let mut snapshot = HashMap::new();
        for id in listed(sessions) {
            let stamp = || {
                sessions
                    .stamp(id)
                    .ok()
                    .flatten()
                    .filter(|stamp| volume.is_some_and(|volume| stamp.is_on(volume)))
            };
            let before = stamp();
            let kept = known.remove(&id).filter(|(old, _)| before == Some(*old));
            if let Some((old, session)) = kept {
                snapshot.insert(id, session.clone());
                self.entries.insert(id, (old, session));
                continue;
            }
            self.files_read += 1;
            let Some(loaded) = loaded(sessions, id) else {
                continue;
            };
            let lasting = before.filter(|before| {
                !loaded.used_backup()
                    && before.settled(now, self.settle)
                    && stamp() == Some(*before)
            });
            let session = loaded.into_value();
            if let Some(stamp) = lasting {
                self.entries.insert(id, (stamp, session.clone()));
            }
            snapshot.insert(id, session);
        }
        SessionSnapshot(snapshot)
    }
}

/// [`check_connect_through`] over the sessions as they are now.
fn check_sessions(
    profiles: &ProtocolProfileSet,
    stored: &HashMap<SessionId, Session>,
    change: ConnectChange<'_>,
) -> Result<(), ConnectLoop> {
    let before = Links::of(profiles, stored);
    let mut changed_profiles = profiles.clone();
    let mut changed_sessions = None;
    match change {
        ConnectChange::Session(session) => {
            let mut sessions = stored.clone();
            sessions.insert(session.id, session.clone());
            changed_sessions = Some(sessions);
        }
        ConnectChange::Profile(profile) => changed_profiles.insert(profile.clone()),
        ConnectChange::Default { protocol, profile } => {
            changed_profiles.set_default(protocol, profile);
        }
        ConnectChange::SessionProfile { session, profile } => {
            let mut sessions = stored.clone();
            if let Some(session) = sessions.get_mut(&session) {
                session.protocol_profile = profile;
            }
            changed_sessions = Some(sessions);
        }
    }
    let after = Links::of(
        &changed_profiles,
        changed_sessions.as_ref().unwrap_or(stored),
    );
    let changed: HashSet<SessionId> = after
        .links
        .iter()
        .filter(|(id, link)| before.links.get(id).map(|old| old.next) != Some(link.next))
        .map(|(id, _)| *id)
        .collect();
    if changed.is_empty() {
        return Ok(());
    }
    after.check(&changed)
}

fn listed(sessions: &TypedStore<Session>) -> Vec<SessionId> {
    sessions.list().unwrap_or_else(|err| {
        tracing::warn!(error = %err, "the sessions could not be listed for the loop check");
        Vec::new()
    })
}

fn loaded(sessions: &TypedStore<Session>, id: SessionId) -> Option<Loaded<Session>> {
    sessions
        .load(id)
        .inspect_err(|err| {
            tracing::debug!(?id, error = %err, "a session left out of the loop check");
        })
        .ok()
}

/// Where a session's resolved connect through leads.
struct Link {
    name: String,
    /// The session connected through; `None` for direct, a proxy or serial.
    next: Option<SessionId>,
    /// The session's own unit does not decide it.
    inherited: bool,
}

struct Links {
    links: HashMap<SessionId, Link>,
}

impl Links {
    fn of(profiles: &ProtocolProfileSet, sessions: &HashMap<SessionId, Session>) -> Self {
        let links = sessions
            .values()
            .map(|session| {
                let effective = profiles.resolve(session);
                let (next, inherited) = match effective.connect_through() {
                    Some((ProxyChoice::Via(ProxyRef::Session(next)), source)) => {
                        (Some(*next), source != Source::Session)
                    }
                    _ => (None, false),
                };
                let link = Link {
                    name: session.name.clone(),
                    next,
                    inherited,
                };
                (session.id, link)
            })
            .collect();
        Self { links }
    }

    /// Walks every chain, the changed sessions' first, and fails on the first loop that has a
    /// changed session in it or the first overlong chain that passes one.
    fn check(&self, changed: &HashSet<SessionId>) -> Result<(), ConnectLoop> {
        let mut starts: Vec<(&SessionId, &Link)> = self.links.iter().collect();
        starts.sort_by(|(a, link_a), (b, link_b)| {
            (!changed.contains(a), &link_a.name, a.0).cmp(&(
                !changed.contains(b),
                &link_b.name,
                b.0,
            ))
        });
        for (start, _) in starts {
            self.walk(*start, changed)?;
        }
        Ok(())
    }

    fn walk(&self, start: SessionId, changed: &HashSet<SessionId>) -> Result<(), ConnectLoop> {
        let mut path = vec![start];
        let mut current = start;
        while let Some(next) = self.links.get(&current).and_then(|link| link.next) {
            if let Some(at) = path.iter().position(|id| *id == next) {
                let cycle = &path[at..];
                if !cycle.iter().any(|id| changed.contains(id)) {
                    return Ok(());
                }
                let self_loop = (cycle.len() == 1 && self.links[&next].inherited).then_some(next);
                path.push(next);
                return Err(ConnectLoop::Cycle {
                    path: self.steps(&path),
                    self_loop,
                });
            }
            if path.len() > MAX_CHAIN_HOPS {
                path.push(next);
                if !path.iter().any(|id| changed.contains(id)) {
                    return Ok(());
                }
                return Err(ConnectLoop::TooManyHops {
                    path: self.steps(&path),
                    limit: MAX_CHAIN_HOPS,
                });
            }
            path.push(next);
            current = next;
        }
        Ok(())
    }

    fn steps(&self, path: &[SessionId]) -> Vec<ChainStep> {
        path.iter()
            .map(|id| ChainStep {
                id: *id,
                name: self
                    .links
                    .get(id)
                    .map_or_else(|| id.0.to_string(), |link| link.name.clone()),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
