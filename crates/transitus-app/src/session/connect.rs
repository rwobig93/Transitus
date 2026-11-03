//! The connect/reconnect/disconnect state machine of one session: [`SessionConnection`].
//!
//! It is driven only by what the transport side reports (lifecycle state changes, the
//! `Disconnected` event, the text of the error that ended a connect attempt, the SSH session's
//! own end reason) and by the user (disconnect, reconnect), and never looks at iced. Every
//! protocol (SSH, Telnet, serial) goes through the same states:
//!
//! ```text
//! Connecting --> Connected --> Reconnecting --> Connected ...
//!      \             \              \
//!       +-------------+--------------+--> Disconnected(reason)
//! ```
//!
//! `Reconnecting` only comes from a lifecycle whose reconnect policy is enabled (serial
//! unplug, 5-9); it is always visible, and the lifecycle's own attempt limit or the user ends
//! it. A failure never leaves the session silently in `Connecting` or `Connected`: the
//! lifecycle's `Failed` state (or `Closed`) always lands in `Disconnected` with a reason.
//!
//! While connecting it keeps a [`ConnectClock`] for the tab's connecting view
//! ([`SessionConnection::sync_clock`]): a fresh one for every `Connecting` or `Reconnecting`,
//! paused while a prompt waits on the user.

use std::time::{Duration, Instant};

use transitus_local::ShellExit;
use transitus_proto::transport::{ErrorKind, TransportEvent, TransportState};

use crate::strings;
use crate::widgets::connecting::ConnectClock;
use crate::widgets::failure_panel::{FailureReason, FailureReport, says_timed_out};

/// Why a session is disconnected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DisconnectReason {
    /// The user disconnected or closed the tab.
    ClosedByUser,
    /// The transport closed on its own without an error (`Closed` from the lifecycle).
    Closed,
    /// A connect attempt failed; `detail` is the transport's error text when it reported one.
    ConnectFailed { detail: Option<String> },
    /// An established connection was lost (server closed it, network error, unplug).
    ConnectionLost { detail: Option<String> },
    /// The protocol broke down.
    Protocol { detail: Option<String> },
    /// The protocol keepalive gave up.
    KeepaliveFailed { detail: Option<String> },
    /// The server refused the credentials or the account's access.
    AuthFailed { detail: Option<String> },
    /// The server's identity (host key) was refused.
    Untrusted { detail: Option<String> },
    /// The session could not be started at all (no runtime, bad configuration).
    NotStarted { detail: String },
    /// The local shell ended on its own; Enter starts a new one.
    ShellExited { exit: ShellExit },
}

impl DisconnectReason {
    /// The reason as the user sees it.
    pub fn text(&self) -> String {
        strings::disconnect_reason(self)
    }

    /// Whether the session went down on its own rather than closed by the user or ended
    /// cleanly: its tab shows the failure panel.
    pub fn is_failure(&self) -> bool {
        !matches!(
            self,
            Self::ClosedByUser | Self::Closed | Self::ShellExited { .. }
        )
    }

    fn from_failure(kind: ErrorKind, detail: Option<String>, was_connected: bool) -> Self {
        match kind {
            ErrorKind::Connect => Self::ConnectFailed { detail },
            ErrorKind::Io if was_connected => Self::ConnectionLost { detail },
            ErrorKind::Io => Self::ConnectFailed { detail },
            ErrorKind::Protocol => Self::Protocol { detail },
            ErrorKind::Keepalive => Self::KeepaliveFailed { detail },
            ErrorKind::Auth => Self::AuthFailed { detail },
            ErrorKind::Untrusted => Self::Untrusted { detail },
        }
    }
}

impl From<&DisconnectReason> for FailureReport {
    /// The detail is the transport's whole error text when there is one, else the reason.
    fn from(reason: &DisconnectReason) -> Self {
        let (kind, detail) = match reason {
            DisconnectReason::ClosedByUser
            | DisconnectReason::Closed
            | DisconnectReason::ShellExited { .. } => (FailureReason::Closed, None),
            DisconnectReason::ConnectFailed { detail } => {
                let timed_out = detail.as_deref().is_some_and(says_timed_out);
                let kind = if timed_out {
                    FailureReason::TimedOut
                } else {
                    FailureReason::ConnectFailed
                };
                (kind, detail.as_deref())
            }
            DisconnectReason::ConnectionLost { detail } => {
                (FailureReason::ConnectionLost, detail.as_deref())
            }
            DisconnectReason::Protocol { detail } => (FailureReason::Protocol, detail.as_deref()),
            DisconnectReason::KeepaliveFailed { detail } => {
                (FailureReason::KeepaliveFailed, detail.as_deref())
            }
            DisconnectReason::AuthFailed { detail } => {
                (FailureReason::SignInFailed, detail.as_deref())
            }
            DisconnectReason::Untrusted { detail } => (FailureReason::Untrusted, detail.as_deref()),
            DisconnectReason::NotStarted { detail } => {
                (FailureReason::NotStarted, Some(detail.as_str()))
            }
        };
        FailureReport::new(kind, detail.map_or_else(|| reason.text(), str::to_owned))
    }
}

/// The connection state shown for a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectionState {
    Connecting,
    Connected,
    Reconnecting,
    Disconnected(DisconnectReason),
}

impl ConnectionState {
    pub fn is_connected(&self) -> bool {
        matches!(self, Self::Connected)
    }

    pub fn is_disconnected(&self) -> bool {
        matches!(self, Self::Disconnected(_))
    }
}

/// One session's connection state machine. See the module docs.
#[derive(Clone, Debug)]
pub struct SessionConnection {
    state: ConnectionState,
    /// The connection reached `Connected` at least once since the last (re)connect request.
    was_connected: bool,
    /// Text of the error that ended the latest connect attempt.
    connect_error: Option<String>,
    /// Why the SSH session ended, as the SSH layer reported it.
    ended: Option<String>,
    /// How many times the state changed (tests and diagnostics).
    transitions: usize,
    /// The connect timeout the protocol enforces, shown against the clock.
    timeout: Option<Duration>,
    /// The clock of the connect in progress, and the transition count it started at.
    clock: Option<(usize, ConnectClock)>,
}

impl Default for SessionConnection {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionConnection {
    /// A session whose first connect attempt is starting.
    pub fn new() -> Self {
        Self {
            state: ConnectionState::Connecting,
            was_connected: false,
            connect_error: None,
            ended: None,
            transitions: 0,
            timeout: None,
            clock: None,
        }
    }

    /// The connect timeout the protocol enforces (`None`: it has none).
    pub fn with_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Keeps the connect clock in step with the state at `now`: a fresh one whenever the
    /// session entered `Connecting` (counted against the timeout) or `Reconnecting` (several
    /// attempts, so no single timeout), paused while `paused` (a prompt waits on the user),
    /// none otherwise. Returns whether the clock changed.
    pub fn sync_clock(&mut self, now: Instant, paused: bool) -> bool {
        let timeout = match self.state {
            ConnectionState::Connecting => self.timeout,
            ConnectionState::Reconnecting => None,
            ConnectionState::Connected | ConnectionState::Disconnected(_) => {
                return self.clock.take().is_some();
            }
        };
        match &mut self.clock {
            Some((since, clock)) if *since == self.transitions => clock.set_paused(paused, now),
            slot => {
                let mut clock = ConnectClock::start(now, timeout);
                clock.set_paused(paused, now);
                *slot = Some((self.transitions, clock));
                true
            }
        }
    }

    /// The clock of the connect in progress, as of the last [`sync_clock`](Self::sync_clock).
    pub fn clock(&self) -> Option<&ConnectClock> {
        self.clock.as_ref().map(|(_, clock)| clock)
    }

    pub fn state(&self) -> &ConnectionState {
        &self.state
    }

    pub fn transitions(&self) -> usize {
        self.transitions
    }

    fn set(&mut self, state: ConnectionState) -> bool {
        if self.state == state {
            return false;
        }
        self.state = state;
        self.transitions += 1;
        true
    }

    /// A lifecycle event. Returns whether the state changed.
    pub fn on_event(&mut self, event: &TransportEvent) -> bool {
        match event {
            TransportEvent::StateChanged(state) => self.on_state(*state),
            // The state change that follows says what happens next (reconnect or failure).
            TransportEvent::Disconnected | TransportEvent::KeepaliveTimeout => false,
        }
    }

    /// A lifecycle state, from an event or read directly. Returns whether the state changed.
    pub fn on_state(&mut self, state: TransportState) -> bool {
        if matches!(
            self.state,
            ConnectionState::Disconnected(DisconnectReason::ClosedByUser)
        ) {
            // Whatever the transport reports while it winds down, the user ended it.
            return false;
        }
        let next = match state {
            TransportState::Connecting => match self.state {
                // The lifecycle's retry passes through Connecting; the session is still
                // reconnecting until it is connected again.
                ConnectionState::Reconnecting => ConnectionState::Reconnecting,
                // The lifecycle never goes from Connected straight to Connecting (a retry
                // passes through Reconnecting), so this is a stale event that arrived after
                // the pump's initial state snapshot.
                ConnectionState::Connected => return false,
                _ => ConnectionState::Connecting,
            },
            TransportState::Connected => {
                self.was_connected = true;
                self.connect_error = None;
                ConnectionState::Connected
            }
            TransportState::Reconnecting => ConnectionState::Reconnecting,
            TransportState::Closed => ConnectionState::Disconnected(DisconnectReason::Closed),
            TransportState::Failed(kind) => ConnectionState::Disconnected(
                DisconnectReason::from_failure(kind, self.detail(), self.was_connected),
            ),
        };
        self.set(next)
    }

    /// The text of the error that ended a connect attempt (from the transport wrapper).
    pub fn set_connect_error(&mut self, detail: Option<String>) {
        if detail.is_some() {
            self.connect_error = detail;
        }
        // A reason already shown picks up the detail that arrived just after it.
        let detail = self.detail();
        if let ConnectionState::Disconnected(
            DisconnectReason::ConnectFailed { detail: shown }
            | DisconnectReason::ConnectionLost { detail: shown }
            | DisconnectReason::Protocol { detail: shown }
            | DisconnectReason::AuthFailed { detail: shown }
            | DisconnectReason::Untrusted { detail: shown },
        ) = &mut self.state
            && shown.is_none()
        {
            *shown = detail;
        }
    }

    /// Why the SSH layer says the session ended (`SshEvent::SessionEnded`).
    pub fn set_session_ended(&mut self, reason: String) {
        self.ended = Some(reason);
        self.set_connect_error(None);
    }

    fn detail(&self) -> Option<String> {
        self.connect_error.clone().or_else(|| self.ended.clone())
    }

    /// The local shell has ended with `exit`: a link that went down without the user closing it
    /// is the shell's own end.
    pub fn set_shell_exit(&mut self, exit: ShellExit) -> bool {
        match self.state {
            ConnectionState::Disconnected(
                DisconnectReason::Closed | DisconnectReason::ConnectionLost { .. },
            ) => self.set(ConnectionState::Disconnected(
                DisconnectReason::ShellExited { exit },
            )),
            _ => false,
        }
    }

    /// The user disconnected (or the tab closed). Final until [`reconnect`](Self::reconnect).
    pub fn disconnect_by_user(&mut self) -> bool {
        self.set(ConnectionState::Disconnected(
            DisconnectReason::ClosedByUser,
        ))
    }

    /// The session could not be started at all.
    pub fn not_started(&mut self, detail: String) -> bool {
        self.set(ConnectionState::Disconnected(
            DisconnectReason::NotStarted { detail },
        ))
    }

    /// A new connect attempt for the same session (manual reconnect, layout restore).
    pub fn reconnect(&mut self) -> bool {
        self.was_connected = false;
        self.connect_error = None;
        self.ended = None;
        self.set(ConnectionState::Connecting)
    }

    /// The pump ended (every transport channel closed) while the state still claims a live
    /// connection: that is a lost connection, never a silent hang.
    pub fn pump_ended(&mut self) -> bool {
        match self.state {
            ConnectionState::Disconnected(_) => false,
            _ => {
                let reason = if self.was_connected {
                    DisconnectReason::ConnectionLost {
                        detail: self.detail(),
                    }
                } else {
                    DisconnectReason::ConnectFailed {
                        detail: self.detail(),
                    }
                };
                self.set(ConnectionState::Disconnected(reason))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(kind: TransportState) -> TransportEvent {
        TransportEvent::StateChanged(kind)
    }

    #[test]
    fn a_session_goes_through_connecting_to_connected() {
        let mut c = SessionConnection::new();
        assert_eq!(c.state(), &ConnectionState::Connecting);

        assert!(!c.on_event(&state(TransportState::Connecting)));
        assert!(c.on_event(&state(TransportState::Connected)));

        assert_eq!(c.state(), &ConnectionState::Connected);
        assert_eq!(c.transitions(), 1);
    }

    #[test]
    fn a_lost_connection_is_disconnected_with_the_reason_the_ssh_layer_gave() {
        let mut c = SessionConnection::new();
        c.on_state(TransportState::Connected);
        c.set_session_ended("server closed the connection".into());

        c.on_event(&TransportEvent::Disconnected);
        c.on_event(&state(TransportState::Failed(ErrorKind::Io)));

        let ConnectionState::Disconnected(reason) = c.state() else {
            panic!("expected Disconnected, got {:?}", c.state());
        };
        assert_eq!(
            reason,
            &DisconnectReason::ConnectionLost {
                detail: Some("server closed the connection".into())
            }
        );
        assert!(reason.text().contains("server closed the connection"));
    }

    #[test]
    fn a_failed_connect_carries_the_error_text_even_when_it_arrives_second() {
        let mut c = SessionConnection::new();
        c.on_state(TransportState::Failed(ErrorKind::Connect));
        assert_eq!(
            c.state(),
            &ConnectionState::Disconnected(DisconnectReason::ConnectFailed { detail: None })
        );

        c.set_connect_error(Some("host key rejected: changed".into()));

        let ConnectionState::Disconnected(reason) = c.state() else {
            panic!("disconnected");
        };
        assert!(reason.text().contains("host key rejected"));
    }

    #[test]
    fn a_refused_sign_in_and_a_refused_host_key_are_their_own_failures() {
        for (kind, text) in [
            (ErrorKind::Auth, "authentication was cancelled"),
            (ErrorKind::Untrusted, "host key rejected: changed"),
        ] {
            let mut c = SessionConnection::new();
            c.on_state(TransportState::Failed(kind));
            c.set_connect_error(Some(text.into()));
            let ConnectionState::Disconnected(reason) = c.state() else {
                panic!("disconnected");
            };
            let report = FailureReport::from(reason);
            let expected = match kind {
                ErrorKind::Auth => FailureReason::SignInFailed,
                _ => FailureReason::Untrusted,
            };
            assert_eq!(report.reason, expected, "{kind:?}");
            assert!(report.detail.contains(text), "{kind:?}");
        }
    }

    #[test]
    fn io_before_any_connection_is_a_failed_connect_not_a_lost_one() {
        let mut c = SessionConnection::new();
        c.on_state(TransportState::Failed(ErrorKind::Io));
        assert!(matches!(
            c.state(),
            ConnectionState::Disconnected(DisconnectReason::ConnectFailed { .. })
        ));
    }

    #[test]
    fn reconnecting_stays_visible_through_the_lifecycles_retries() {
        let mut c = SessionConnection::new();
        c.on_state(TransportState::Connected);

        c.on_state(TransportState::Reconnecting);
        c.on_state(TransportState::Connecting);
        assert_eq!(c.state(), &ConnectionState::Reconnecting);

        c.on_state(TransportState::Connected);
        assert_eq!(c.state(), &ConnectionState::Connected);
    }

    #[test]
    fn a_stale_connecting_after_the_snapshot_does_not_flicker() {
        let mut c = SessionConnection::new();
        // Snapshot read after the lifecycle connected, then its queued events.
        c.on_state(TransportState::Connected);
        assert!(!c.on_state(TransportState::Connecting));
        assert!(!c.on_state(TransportState::Connected));
        assert_eq!(c.state(), &ConnectionState::Connected);
        assert_eq!(c.transitions(), 1);
    }

    #[test]
    fn the_user_disconnect_wins_over_what_the_transport_reports_while_closing() {
        let mut c = SessionConnection::new();
        c.on_state(TransportState::Connected);

        assert!(c.disconnect_by_user());
        c.on_state(TransportState::Closed);
        c.on_state(TransportState::Failed(ErrorKind::Io));

        assert_eq!(
            c.state(),
            &ConnectionState::Disconnected(DisconnectReason::ClosedByUser)
        );
    }

    #[test]
    fn a_link_that_ended_with_the_shell_says_how_the_shell_ended() {
        let exit = ShellExit::code(3);
        for end in [
            TransportState::Closed,
            TransportState::Failed(ErrorKind::Io),
        ] {
            let mut c = SessionConnection::new();
            c.on_state(TransportState::Connected);
            c.on_state(end);
            assert!(c.set_shell_exit(exit));
            let ConnectionState::Disconnected(reason) = c.state() else {
                panic!("expected Disconnected, got {:?}", c.state());
            };
            assert_eq!(reason, &DisconnectReason::ShellExited { exit });
            assert_eq!(reason.text(), "the shell exited (code 3)");
            assert!(!reason.is_failure());
        }
    }

    #[test]
    fn the_shell_exit_changes_neither_a_user_disconnect_nor_a_failed_connect() {
        let exit = ShellExit::code(1);
        let mut c = SessionConnection::new();
        c.on_state(TransportState::Connected);
        c.disconnect_by_user();
        assert!(!c.set_shell_exit(exit));
        assert_eq!(
            c.state(),
            &ConnectionState::Disconnected(DisconnectReason::ClosedByUser)
        );

        let mut c = SessionConnection::new();
        c.on_state(TransportState::Failed(ErrorKind::Connect));
        assert!(!c.set_shell_exit(exit));
        assert!(matches!(
            c.state(),
            ConnectionState::Disconnected(DisconnectReason::ConnectFailed { .. })
        ));
    }

    #[test]
    fn a_shell_ended_by_a_signal_names_the_signal() {
        let signalled = ShellExit {
            code: None,
            signal: Some(9),
        };
        assert_eq!(
            DisconnectReason::ShellExited { exit: signalled }.text(),
            "the shell exited (signal 9)"
        );
        assert_eq!(
            DisconnectReason::ShellExited {
                exit: ShellExit::default()
            }
            .text(),
            "the shell exited"
        );
    }

    #[test]
    fn a_manual_reconnect_starts_over_and_forgets_the_old_error() {
        let mut c = SessionConnection::new();
        c.set_connect_error(Some("refused".into()));
        c.on_state(TransportState::Failed(ErrorKind::Connect));

        assert!(c.reconnect());
        assert_eq!(c.state(), &ConnectionState::Connecting);
        c.on_state(TransportState::Failed(ErrorKind::Connect));
        assert_eq!(
            c.state(),
            &ConnectionState::Disconnected(DisconnectReason::ConnectFailed { detail: None })
        );
    }

    #[test]
    fn a_pump_that_ends_while_connected_is_a_lost_connection() {
        let mut c = SessionConnection::new();
        c.on_state(TransportState::Connected);

        assert!(c.pump_ended());

        assert!(matches!(
            c.state(),
            ConnectionState::Disconnected(DisconnectReason::ConnectionLost { .. })
        ));
        assert!(!c.pump_ended(), "only once");
    }

    #[test]
    fn the_clock_starts_with_each_connect_pauses_for_prompts_and_stops_once_connected() {
        let t0 = Instant::now();
        let secs = Duration::from_secs;
        let mut c = SessionConnection::new().with_timeout(Some(secs(20)));
        assert!(c.clock().is_none(), "not synced yet");

        assert!(c.sync_clock(t0, false));
        assert_eq!(c.clock().map(|clock| clock.timeout()), Some(Some(secs(20))));
        assert!(c.sync_clock(t0 + secs(3), true), "a prompt opened");
        assert!(!c.sync_clock(t0 + secs(50), true));
        c.sync_clock(t0 + secs(60), false);
        assert_eq!(
            c.clock().map(|clock| clock.elapsed(t0 + secs(61))),
            Some(secs(4))
        );

        c.on_state(TransportState::Connected);
        assert!(c.sync_clock(t0 + secs(62), false));
        assert!(c.clock().is_none());

        c.on_state(TransportState::Reconnecting);
        c.sync_clock(t0 + secs(70), false);
        assert_eq!(
            c.clock().map(|clock| clock.timeout()),
            Some(None),
            "a reconnect makes several attempts"
        );

        c.on_state(TransportState::Failed(ErrorKind::Io));
        c.sync_clock(t0 + secs(80), false);
        assert!(c.reconnect());
        c.sync_clock(t0 + secs(90), false);
        assert_eq!(
            c.clock().map(|clock| clock.elapsed(t0 + secs(91))),
            Some(secs(1)),
            "a manual reconnect starts the clock over"
        );
    }

    #[test]
    fn each_reason_maps_to_its_failure_report_with_the_whole_detail() {
        let long = format!("connecting to h:22 timed out after 20s {}", "x".repeat(500));
        let cases = [
            (
                DisconnectReason::ConnectFailed {
                    detail: Some(long.clone()),
                },
                FailureReason::TimedOut,
            ),
            (
                DisconnectReason::ConnectFailed {
                    detail: Some("refused".into()),
                },
                FailureReason::ConnectFailed,
            ),
            (
                DisconnectReason::ConnectFailed { detail: None },
                FailureReason::ConnectFailed,
            ),
            (
                DisconnectReason::ConnectionLost { detail: None },
                FailureReason::ConnectionLost,
            ),
            (
                DisconnectReason::Protocol { detail: None },
                FailureReason::Protocol,
            ),
            (
                DisconnectReason::KeepaliveFailed { detail: None },
                FailureReason::KeepaliveFailed,
            ),
            (
                DisconnectReason::AuthFailed { detail: None },
                FailureReason::SignInFailed,
            ),
            (
                DisconnectReason::Untrusted { detail: None },
                FailureReason::Untrusted,
            ),
            (
                DisconnectReason::NotStarted { detail: "y".into() },
                FailureReason::NotStarted,
            ),
            (DisconnectReason::Closed, FailureReason::Closed),
            (DisconnectReason::ClosedByUser, FailureReason::Closed),
        ];
        for (reason, expected) in cases {
            let report = FailureReport::from(&reason);
            assert_eq!(report.reason, expected, "{reason:?}");
            assert!(!report.detail.is_empty());
            assert_eq!(
                reason.is_failure(),
                expected != FailureReason::Closed,
                "{reason:?}"
            );
        }
        let timed_out = FailureReport::from(&DisconnectReason::ConnectFailed {
            detail: Some(long.clone()),
        });
        assert_eq!(timed_out.detail, long, "never truncated");
        assert!(timed_out.short.chars().count() < long.chars().count());
        assert_eq!(
            FailureReport::from(&DisconnectReason::ConnectFailed { detail: None }).detail,
            DisconnectReason::ConnectFailed { detail: None }.text()
        );
    }

    #[test]
    fn every_reason_has_text() {
        for reason in [
            DisconnectReason::ClosedByUser,
            DisconnectReason::Closed,
            DisconnectReason::ConnectFailed { detail: None },
            DisconnectReason::ConnectionLost {
                detail: Some("x".into()),
            },
            DisconnectReason::Protocol { detail: None },
            DisconnectReason::KeepaliveFailed { detail: None },
            DisconnectReason::NotStarted { detail: "y".into() },
        ] {
            assert!(!reason.text().is_empty());
        }
    }
}
