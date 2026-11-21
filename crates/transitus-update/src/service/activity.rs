use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::schedule::SessionActivity;

/// The protocols whose sessions count as active while connected or connecting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionProtocol {
    Ssh,
    Telnet,
    Serial,
    LocalShell,
    Rdp,
    Vnc,
}

/// Where a session's connection is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkState {
    Connecting,
    Connected,
    Disconnected,
}

/// One thing open in the app, as the update service sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activity {
    /// A session tab and its connection.
    Session {
        protocol: SessionProtocol,
        link: LinkState,
    },
    /// A tab without a session (or with none any more).
    IdleTab,
    /// A script that is running.
    RunningScript,
    /// An SFTP transfer in progress.
    TransferInProgress,
}

impl Activity {
    /// The definition: a connected or connecting session, a running script or a transfer in
    /// progress is active; an idle or disconnected tab is not.
    pub fn is_active(&self) -> bool {
        match self {
            Self::Session { link, .. } => *link != LinkState::Disconnected,
            Self::IdleTab => false,
            Self::RunningScript | Self::TransferInProgress => true,
        }
    }
}

/// How a [`ActivitySnapshot::refresh`] changed the count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivityChange {
    pub before: usize,
    pub after: usize,
}

impl ActivityChange {
    /// The last active session just ended: time for [`UpdateService::sessions_changed`].
    pub fn became_idle(&self) -> bool {
        self.before > 0 && self.after == 0
    }
}

/// A shared count of active sessions the app refreshes from what is open, read by the service.
/// Clones share the count.
#[derive(Clone, Debug, Default)]
pub struct ActivitySnapshot {
    active: Arc<AtomicUsize>,
}

impl ActivitySnapshot {
    pub fn new() -> Self {
        Self::default()
    }

    /// Recounts from everything open now ([`Activity::is_active`]).
    pub fn refresh(&self, open: impl IntoIterator<Item = Activity>) -> ActivityChange {
        let after = open.into_iter().filter(Activity::is_active).count();
        let before = self.active.swap(after, Ordering::SeqCst);
        ActivityChange { before, after }
    }

    pub fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }
}

impl SessionActivity for ActivitySnapshot {
    fn any_session_active(&self) -> bool {
        self.active() > 0
    }

    fn active_sessions(&self) -> usize {
        self.active()
    }
}
