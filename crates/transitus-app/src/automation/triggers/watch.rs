//! Turns the connection states of the open tabs into session connect and disconnect changes.
//!
//! Every protocol shows its tabs through one state (terminal sessions, RDP, VNC and the file
//! tabs of SFTP, SCP and FTP), so this class watches the tabs and not a protocol. It compares each
//! snapshot with the one before:
//!
//! - a tab that reaches `Connected` is one connection; it reports it once, however often the
//!   connection reconnects by itself (`Reconnecting` and back is the same connection);
//! - a tab that goes `Down` (or starts connecting again, or closes) after it was connected
//!   reports the end of that connection once;
//! - a tab that never got connected reports nothing, and neither does a tab of a quick connect
//!   that is not a saved session.

use std::collections::BTreeMap;

use transitus_core::model::SessionId;
use transitus_script::api::{TabId, TabState};

/// How far a tab's connection is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkPhase {
    Connecting,
    Connected,
    /// Lost and being re-established by the connection itself.
    Reconnecting,
    /// Ended, failed or never established.
    Down,
}

/// One open tab of a saved session at one moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TabLink {
    pub tab: TabId,
    pub session: SessionId,
    pub phase: LinkPhase,
}

impl LinkPhase {
    pub fn of(state: &TabState) -> Self {
        match state {
            TabState::Connecting => Self::Connecting,
            TabState::Connected => Self::Connected,
            TabState::Reconnecting => Self::Reconnecting,
            TabState::Disconnected { .. } => Self::Down,
        }
    }
}

/// What changed for a saved session between two snapshots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionChange {
    Connected(SessionId),
    Disconnected(SessionId),
}

/// The tabs as the last snapshot saw them.
#[derive(Debug, Default)]
pub struct SessionWatch {
    /// Per tab: its session and whether its connection was reported as connected.
    seen: BTreeMap<u64, (SessionId, bool)>,
}

impl SessionWatch {
    /// The changes since the last snapshot, with `links` as the open tabs now.
    pub fn observe(&mut self, links: &[TabLink]) -> Vec<SessionChange> {
        let mut changes = Vec::new();
        let mut now = BTreeMap::new();
        for link in links {
            let mut connected = match self.seen.remove(&link.tab.0) {
                Some((session, connected)) if session == link.session => connected,
                Some((session, true)) => {
                    changes.push(SessionChange::Disconnected(session));
                    false
                }
                _ => false,
            };
            match link.phase {
                LinkPhase::Connected if !connected => {
                    changes.push(SessionChange::Connected(link.session));
                    connected = true;
                }
                LinkPhase::Connecting | LinkPhase::Down if connected => {
                    changes.push(SessionChange::Disconnected(link.session));
                    connected = false;
                }
                _ => {}
            }
            now.insert(link.tab.0, (link.session, connected));
        }
        for (session, connected) in std::mem::take(&mut self.seen).into_values() {
            if connected {
                changes.push(SessionChange::Disconnected(session));
            }
        }
        self.seen = now;
        changes
    }
}

#[cfg(test)]
mod session_watch {
    use super::*;

    fn link(tab: u64, session: SessionId, phase: LinkPhase) -> TabLink {
        TabLink {
            tab: TabId(tab),
            session,
            phase,
        }
    }

    #[test]
    fn a_connection_reports_once_and_its_end_once() {
        let (mut watch, id) = (SessionWatch::default(), SessionId::random());
        assert!(
            watch
                .observe(&[link(1, id, LinkPhase::Connecting)])
                .is_empty()
        );
        let up = [link(1, id, LinkPhase::Connected)];
        assert_eq!(watch.observe(&up), [SessionChange::Connected(id)]);
        assert!(watch.observe(&up).is_empty(), "a state seen twice");
        assert_eq!(
            watch.observe(&[link(1, id, LinkPhase::Down)]),
            [SessionChange::Disconnected(id)]
        );
        assert!(watch.observe(&[link(1, id, LinkPhase::Down)]).is_empty());
    }

    #[test]
    fn a_reconnect_of_the_same_connection_does_not_report_again() {
        let (mut watch, id) = (SessionWatch::default(), SessionId::random());
        watch.observe(&[link(1, id, LinkPhase::Connected)]);
        for phase in [
            LinkPhase::Reconnecting,
            LinkPhase::Reconnecting,
            LinkPhase::Connected,
        ] {
            assert!(watch.observe(&[link(1, id, phase)]).is_empty(), "{phase:?}");
        }
    }

    #[test]
    fn a_connection_that_gives_up_after_reconnecting_ends_once() {
        let (mut watch, id) = (SessionWatch::default(), SessionId::random());
        watch.observe(&[link(1, id, LinkPhase::Connected)]);
        assert!(
            watch
                .observe(&[link(1, id, LinkPhase::Reconnecting)])
                .is_empty()
        );
        assert_eq!(
            watch.observe(&[link(1, id, LinkPhase::Down)]),
            [SessionChange::Disconnected(id)]
        );
    }

    #[test]
    fn connecting_again_by_hand_is_an_end_and_a_new_connection() {
        let (mut watch, id) = (SessionWatch::default(), SessionId::random());
        watch.observe(&[link(1, id, LinkPhase::Connected)]);
        assert_eq!(
            watch.observe(&[link(1, id, LinkPhase::Connecting)]),
            [SessionChange::Disconnected(id)]
        );
        assert_eq!(
            watch.observe(&[link(1, id, LinkPhase::Connected)]),
            [SessionChange::Connected(id)]
        );
    }

    #[test]
    fn a_connect_that_fails_reports_nothing() {
        let (mut watch, id) = (SessionWatch::default(), SessionId::random());
        watch.observe(&[link(1, id, LinkPhase::Connecting)]);
        assert!(watch.observe(&[link(1, id, LinkPhase::Down)]).is_empty());
    }

    #[test]
    fn closing_a_connected_tab_ends_its_connection_and_a_down_tab_ends_nothing() {
        let (mut watch, up, down) = (
            SessionWatch::default(),
            SessionId::random(),
            SessionId::random(),
        );
        watch.observe(&[
            link(1, up, LinkPhase::Connected),
            link(2, down, LinkPhase::Down),
        ]);
        assert_eq!(watch.observe(&[]), [SessionChange::Disconnected(up)]);
    }

    #[test]
    fn two_tabs_of_one_session_are_two_connections() {
        let (mut watch, id) = (SessionWatch::default(), SessionId::random());
        let both = [
            link(1, id, LinkPhase::Connected),
            link(2, id, LinkPhase::Connected),
        ];
        assert_eq!(watch.observe(&both).len(), 2);
        assert_eq!(
            watch.observe(&[link(1, id, LinkPhase::Connected)]),
            [SessionChange::Disconnected(id)]
        );
    }
}
