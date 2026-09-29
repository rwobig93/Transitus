//! Live-resource accounting for leak/teardown tests (5-11's leak regression tests build on
//! this): every russh session task, [`SshClient`](crate::client::SshClient), session channel
//! and background task this crate creates holds a guard from a [`ResourceProbe`], so a test can
//! assert everything reached zero after a disconnect instead of trusting that it did.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Kinds of resource a [`ResourceProbe`] counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resource {
    /// A russh client session task (the task owning the socket). Released when russh drops
    /// the connection handler, i.e. when the session task has actually ended.
    Session,
    /// A connected [`SshClient`](crate::client::SshClient) (owner of a russh `Handle`).
    Client,
    /// A session channel: released once every part of it (reader, writer, control handle)
    /// has been dropped.
    Channel,
    /// A background task spawned by this crate (for example an agent-forwarding relay).
    Task,
}

#[derive(Default)]
struct Counters {
    sessions: AtomicUsize,
    clients: AtomicUsize,
    channels: AtomicUsize,
    tasks: AtomicUsize,
}

impl Counters {
    fn counter(&self, resource: Resource) -> &AtomicUsize {
        match resource {
            Resource::Session => &self.sessions,
            Resource::Client => &self.clients,
            Resource::Channel => &self.channels,
            Resource::Task => &self.tasks,
        }
    }
}

/// Shared counters of live resources; clones observe the same counts.
#[derive(Clone, Default)]
pub struct ResourceProbe(Arc<Counters>);

impl ResourceProbe {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of live resources of `resource`'s kind.
    pub fn count(&self, resource: Resource) -> usize {
        self.0.counter(resource).load(Ordering::SeqCst)
    }

    /// `true` when no resource of any kind is live.
    pub fn is_idle(&self) -> bool {
        [
            Resource::Session,
            Resource::Client,
            Resource::Channel,
            Resource::Task,
        ]
        .into_iter()
        .all(|resource| self.count(resource) == 0)
    }

    pub(crate) fn track(&self, resource: Resource) -> ResourceGuard {
        self.0.counter(resource).fetch_add(1, Ordering::SeqCst);
        ResourceGuard {
            probe: self.clone(),
            resource,
        }
    }
}

impl std::fmt::Debug for ResourceProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourceProbe")
            .field("sessions", &self.count(Resource::Session))
            .field("clients", &self.count(Resource::Client))
            .field("channels", &self.count(Resource::Channel))
            .field("tasks", &self.count(Resource::Task))
            .finish()
    }
}

/// RAII guard: decrements its counter on drop, including on panic or cancellation.
pub(crate) struct ResourceGuard {
    probe: ResourceProbe,
    resource: Resource,
}

impl Drop for ResourceGuard {
    fn drop(&mut self) {
        self.probe
            .0
            .counter(self.resource)
            .fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_counts_until_dropped() {
        let probe = ResourceProbe::new();
        let session = probe.track(Resource::Session);
        let channel = Arc::new(probe.track(Resource::Channel));
        let channel_clone = channel.clone();
        assert_eq!(probe.count(Resource::Session), 1);
        assert_eq!(probe.count(Resource::Channel), 1);
        assert!(!probe.is_idle());

        drop(session);
        drop(channel);
        assert_eq!(probe.count(Resource::Session), 0);
        assert_eq!(
            probe.count(Resource::Channel),
            1,
            "a shared channel guard stays live until its last clone drops"
        );
        drop(channel_clone);
        assert!(probe.is_idle());
    }
}
