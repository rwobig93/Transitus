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
//! every attempt of the first connect and the start of signing in, paused while a prompt waits
//! on the user. Its limit is the one that can end the connect then: an attempt's connect
//! timeout, then the sign-in's own. A connect that gave up after several attempts says so in
//! its reason ([`AttemptSummary`]).

use std::time::{Duration, Instant};

use transitus_local::ShellExit;
use transitus_proto::attempts::{Attempt, AttemptSummary};
use transitus_proto::transport::{ErrorKind, TransportEvent, TransportState};

use crate::strings;
use crate::widgets::connecting::{ConnectClock, ConnectStage};
use crate::widgets::failure_panel::{FailureReason, FailureReport, says_timed_out};

/// Why a session is disconnected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DisconnectReason {
    /// The user disconnected or closed the tab.
    ClosedByUser,
    /// The transport closed on its own without an error (`Closed` from the lifecycle).
    Closed,
    /// The connect failed; `detail` is the transport's error text of the last attempt when it
    /// reported one, `attempts` what was tried when the connect made more than one attempt.
    ConnectFailed {
        detail: Option<String>,
        attempts: Option<AttemptSummary>,
    },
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

    /// A failed connect of `detail`, with `attempts` when it was tried more than once.
    pub fn connect_failed(detail: Option<String>, attempts: Option<AttemptSummary>) -> Self {
        Self::ConnectFailed {
            detail,
            attempts: attempts.filter(AttemptSummary::retried),
        }
    }

    fn from_failure(
        kind: ErrorKind,
        detail: Option<String>,
        was_connected: bool,
        attempts: Option<AttemptSummary>,
    ) -> Self {
        match kind {
            ErrorKind::Connect => Self::connect_failed(detail, attempts),
            ErrorKind::Io if was_connected => Self::ConnectionLost { detail },
            ErrorKind::Io => Self::connect_failed(detail, attempts),
            ErrorKind::Protocol => Self::Protocol { detail },
            ErrorKind::Keepalive => Self::KeepaliveFailed { detail },
            ErrorKind::Auth => Self::AuthFailed { detail },
            ErrorKind::Untrusted => Self::Untrusted { detail },
        }
    }
}

impl From<&DisconnectReason> for FailureReport {
    /// The detail is the transport's whole error text when there is one, else the reason. A
    /// connect that gave up after several attempts leads its panel line with them.
    fn from(reason: &DisconnectReason) -> Self {
        let (kind, detail) = match reason {
            DisconnectReason::ClosedByUser
            | DisconnectReason::Closed
            | DisconnectReason::ShellExited { .. } => (FailureReason::Closed, None),
            DisconnectReason::ConnectFailed { detail, attempts } => {
                let timed_out = detail.as_deref().is_some_and(says_timed_out);
                let kind = if timed_out {
                    FailureReason::TimedOut
                } else {
                    FailureReason::ConnectFailed
                };
                if let Some(attempts) = attempts {
                    let detail = detail.clone().unwrap_or_else(|| reason.text());
                    let line = strings::connect_failed_after(attempts, &detail);
                    return FailureReport::new(kind, detail).with_line(&line);
                }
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
    /// The connect timeout of one attempt the protocol enforces, shown against the clock.
    timeout: Option<Duration>,
    /// The attempt of the first connect in progress, as the lifecycle announced it.
    attempt: Option<Attempt>,
    /// Signing in started, with its own limit.
    signing_in: Option<Duration>,
    /// What the first connect tried, once it gave up.
    gave_up: Option<AttemptSummary>,
    /// Counts the attempts and stages that start a fresh clock without a state change.
    stages: usize,
    /// The clock of the connect in progress, and the transition and stage counts it started at.
    clock: Option<((usize, usize), ConnectClock)>,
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
            attempt: None,
            signing_in: None,
            gave_up: None,
            stages: 0,
            clock: None,
        }
    }

    /// The connect timeout of one attempt the protocol enforces (`None`: it has none).
    pub fn with_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Keeps the connect clock in step with the state at `now`: a fresh one whenever the
    /// session entered `Connecting`, an attempt started (counted against the attempt's
    /// timeout) or signing in started (counted against its own limit), or the session entered
    /// `Reconnecting` (several attempts, so no single timeout); paused while `paused` (a prompt
    /// waits on the user), none otherwise. Returns whether the clock changed.
    pub fn sync_clock(&mut self, now: Instant, paused: bool) -> bool {
        let (timeout, stage) = match self.state {
            ConnectionState::Connecting => match (self.signing_in, self.attempt) {
                (Some(limit), _) => (Some(limit), ConnectStage::SigningIn),
                (None, Some(Attempt { attempt, of, .. })) => {
                    (self.timeout, ConnectStage::Attempt { attempt, of })
                }
                (None, None) => (self.timeout, ConnectStage::Connecting),
            },
            ConnectionState::Reconnecting => (None, ConnectStage::Connecting),
            ConnectionState::Connected | ConnectionState::Disconnected(_) => {
                return self.clock.take().is_some();
            }
        };
        let key = (self.transitions, self.stages);
        match &mut self.clock {
            Some((since, clock)) if *since == key => clock.set_paused(paused, now),
            slot => {
                let mut clock = ConnectClock::start(now, timeout).at(stage);
                clock.set_paused(paused, now);
                *slot = Some((key, clock));
                true
            }
        }
    }

    /// Signing in to the session's destination started; it may take `limit`.
    pub fn signing_in(&mut self, limit: Duration) {
        if self.state == ConnectionState::Connecting {
            self.signing_in = Some(limit);
            self.stages += 1;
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
            TransportEvent::Attempt(attempt) => {
                self.attempt = Some(*attempt);
                self.signing_in = None;
                self.stages += 1;
                false
            }
            TransportEvent::ConnectGaveUp(summary) => {
                self.gave_up = Some(*summary);
                false
            }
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
            TransportState::Failed(kind) => {
                ConnectionState::Disconnected(DisconnectReason::from_failure(
                    kind,
                    self.detail(),
                    self.was_connected,
                    self.gave_up,
                ))
            }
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
            DisconnectReason::ConnectFailed { detail: shown, .. }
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
        self.attempt = None;
        self.signing_in = None;
        self.gave_up = None;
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
                    DisconnectReason::connect_failed(self.detail(), self.gave_up)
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
            &ConnectionState::Disconnected(DisconnectReason::connect_failed(None, None))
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
            &ConnectionState::Disconnected(DisconnectReason::connect_failed(None, None))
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
                DisconnectReason::connect_failed(Some(long.clone()), None),
                FailureReason::TimedOut,
            ),
            (
                DisconnectReason::connect_failed(Some("refused".into()), None),
                FailureReason::ConnectFailed,
            ),
            (
                DisconnectReason::connect_failed(None, None),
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
        let timed_out =
            FailureReport::from(&DisconnectReason::connect_failed(Some(long.clone()), None));
        assert_eq!(timed_out.detail, long, "never truncated");
        assert!(timed_out.short.chars().count() < long.chars().count());
        assert_eq!(
            FailureReport::from(&DisconnectReason::connect_failed(None, None)).detail,
            DisconnectReason::connect_failed(None, None).text()
        );
    }

    fn summary(made: u32, total_ms: u64) -> AttemptSummary {
        AttemptSummary {
            made,
            of: 3,
            per_attempt: Some(Duration::from_secs(10)),
            total: Duration::from_millis(total_ms),
        }
    }

    fn attempt(attempt: u32) -> TransportEvent {
        TransportEvent::Attempt(Attempt {
            attempt,
            of: 3,
            per_attempt: Some(Duration::from_secs(10)),
        })
    }

    #[test]
    fn each_attempt_and_the_sign_in_start_a_clock_against_the_limit_that_can_fire() {
        let t0 = Instant::now();
        let secs = Duration::from_secs;
        let mut c = SessionConnection::new().with_timeout(Some(secs(10)));
        let shown = |c: &SessionConnection, at| c.clock().map(|clock| clock.label(at));

        c.on_event(&attempt(1));
        c.sync_clock(t0, false);
        assert_eq!(
            shown(&c, t0 + secs(4)).as_deref(),
            Some("Attempt 1 of 3 - 4.0s / 10s")
        );

        c.on_event(&attempt(2));
        assert!(c.sync_clock(t0 + secs(12), false), "a fresh clock");
        assert_eq!(
            shown(&c, t0 + secs(13)).as_deref(),
            Some("Attempt 2 of 3 - 1.0s / 10s")
        );

        c.signing_in(secs(20));
        assert!(c.sync_clock(t0 + secs(14), false));
        let clock = c.clock().expect("a clock");
        assert_eq!(clock.timeout(), Some(secs(20)), "the sign-in's own limit");
        assert_eq!(clock.stage(), ConnectStage::SigningIn);
        assert_eq!(
            shown(&c, t0 + secs(17)).as_deref(),
            Some("Signing in - 3.0s / 20s")
        );

        c.on_event(&attempt(3));
        c.sync_clock(t0 + secs(30), false);
        let clock = c.clock().expect("a clock");
        assert_eq!(
            clock.timeout(),
            Some(secs(10)),
            "back to the attempt's limit"
        );
        assert_eq!(clock.stage(), ConnectStage::Attempt { attempt: 3, of: 3 });
    }

    #[test]
    fn a_connect_that_gave_up_after_several_attempts_says_so_and_keeps_the_last_error() {
        let error = "connecting to 10.100.0.144:22 timed out after 10s (opening the connection)";
        let mut c = SessionConnection::new();
        c.on_event(&TransportEvent::ConnectGaveUp(summary(3, 34_200)));
        c.set_connect_error(Some(error.into()));
        c.on_state(TransportState::Failed(ErrorKind::Connect));

        let ConnectionState::Disconnected(reason) = c.state() else {
            panic!("disconnected");
        };
        assert_eq!(
            reason,
            &DisconnectReason::connect_failed(Some(error.into()), Some(summary(3, 34_200)))
        );
        let report = FailureReport::from(reason);
        assert_eq!(report.reason, FailureReason::TimedOut);
        assert_eq!(
            report.short,
            format!("Could not connect after 3 attempts (10s each, 34s in total): {error}")
        );
        assert_eq!(report.detail, error, "the raw error, whole");
        assert!(reason.text().contains("after 3 attempts"));
    }

    #[test]
    fn one_attempt_or_a_refused_sign_in_reports_no_attempts() {
        let mut once = SessionConnection::new();
        once.on_event(&TransportEvent::ConnectGaveUp(summary(1, 0)));
        once.on_state(TransportState::Failed(ErrorKind::Connect));
        assert_eq!(
            once.state(),
            &ConnectionState::Disconnected(DisconnectReason::connect_failed(None, None))
        );

        let mut denied = SessionConnection::new();
        denied.on_event(&TransportEvent::ConnectGaveUp(summary(2, 12_000)));
        denied.on_state(TransportState::Failed(ErrorKind::Auth));
        assert_eq!(
            denied.state(),
            &ConnectionState::Disconnected(DisconnectReason::AuthFailed { detail: None })
        );
    }

    #[test]
    fn a_manual_reconnect_forgets_the_attempts_of_the_last_connect() {
        let mut c = SessionConnection::new();
        c.on_event(&attempt(3));
        c.signing_in(Duration::from_secs(20));
        c.on_event(&TransportEvent::ConnectGaveUp(summary(3, 34_000)));
        c.on_state(TransportState::Failed(ErrorKind::Connect));

        c.reconnect();
        c.sync_clock(Instant::now(), false);
        assert_eq!(
            c.clock().map(ConnectClock::stage),
            Some(ConnectStage::Connecting)
        );
        c.on_state(TransportState::Failed(ErrorKind::Connect));
        assert_eq!(
            c.state(),
            &ConnectionState::Disconnected(DisconnectReason::connect_failed(None, None))
        );
    }

    #[test]
    fn every_reason_has_text() {
        for reason in [
            DisconnectReason::ClosedByUser,
            DisconnectReason::Closed,
            DisconnectReason::connect_failed(None, None),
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
