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
//! unplug); it is always visible, and the lifecycle's own attempt limit or the user ends
//! it. A failure never leaves the session silently in `Connecting` or `Connected`: the
//! lifecycle's `Failed` state (or `Closed`) always lands in `Disconnected` with a reason.
//!
//! While connecting it keeps a [`ConnectClock`] for the tab's connecting view
//! ([`SessionConnection::sync_clock`]): a fresh one for every `Connecting` or `Reconnecting`,
//! every attempt of the first connect and the start of signing in, paused while a prompt waits
//! on the user. Its limit is the one that can end the connect then: an attempt's connect
//! timeout, then the sign-in's own. A connect that gave up after several attempts says so in
//! its reason ([`AttemptSummary`]).
//!
//! A failed session's panel report ([`SessionConnection::failure`]) puts the cause in plain
//! words ([`FailureCause`]) ahead of the error as it came; the reason and its status-line text
//! keep the raw error.

use std::time::{Duration, Instant};

use transitus_local::ShellExit;
use transitus_proto::attempts::{Attempt, AttemptSummary, Retrying};
use transitus_proto::restriction::Restriction;
use transitus_proto::transport::{ErrorKind, TransportError, TransportEvent, TransportState};
use transitus_ssh::SessionEnd;

use super::failure_cause::{Endpoint, FailureCause};
use crate::strings;
use crate::widgets::connecting::{ConnectClock, ConnectStage};
use crate::widgets::failure_panel::{FailureReason, FailureReport, says_timed_out};

/// The error that ended a connect attempt: its text, the kind of I/O error behind it, the
/// `host:port` that failed and the setting that refused it, when the transport says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectError {
    pub text: String,
    pub io: Option<std::io::ErrorKind>,
    pub at: Option<String>,
    pub restriction: Option<Restriction>,
    /// What brought the connect down, when the transport knows it better than the words say.
    pub cause: Option<FailureCause>,
    /// A short sentence the transport gives for the failure; it leads the panel ahead of `cause`.
    pub summary: Option<String>,
}

impl ConnectError {
    pub fn of(error: &TransportError) -> Self {
        Self {
            text: error.to_string(),
            io: error.io_kind(),
            at: error.failed_at().map(str::to_owned),
            restriction: error.restriction(),
            cause: None,
            summary: None,
        }
    }

    /// The kind, endpoint and restriction `error` carries, under the `text` the caller shows for it; `at`
    /// names the endpoint when the error does not.
    pub fn described(text: String, error: &TransportError, at: Option<&str>) -> Self {
        Self {
            text,
            io: error.io_kind(),
            at: error.failed_at().or(at).map(str::to_owned),
            restriction: error.restriction(),
            cause: None,
            summary: None,
        }
    }

    /// The cause the I/O kind names, when there is one.
    pub fn io_cause(&self) -> Option<FailureCause> {
        self.io.and_then(FailureCause::of_io)
    }

    /// The machine and port that failed, when the error says.
    pub fn endpoint(&self) -> Option<Endpoint> {
        self.at.as_deref().and_then(Endpoint::parse)
    }
}

impl From<String> for ConnectError {
    fn from(text: String) -> Self {
        Self {
            text,
            ..Self::default()
        }
    }
}

impl From<&str> for ConnectError {
    fn from(text: &str) -> Self {
        text.to_owned().into()
    }
}

/// Why a session is disconnected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DisconnectReason {
    /// The user disconnected or closed the tab.
    ClosedByUser,
    /// The user cancelled a first connect before it reached `Connected`.
    Cancelled,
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

    /// Whether the session went down on its own, or the user cancelled its connect, rather
    /// than closing a live session or ending cleanly: its tab shows the failure panel.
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
            DisconnectReason::Cancelled => (FailureReason::Cancelled, None),
            DisconnectReason::ConnectFailed { detail, attempts } => {
                let timed_out = detail.as_deref().is_some_and(says_timed_out);
                let kind = if timed_out {
                    FailureReason::TimedOut
                } else {
                    FailureReason::ConnectFailed
                };
                if let Some(attempts) = attempts {
                    let detail = detail.clone().unwrap_or_else(|| reason.text());
                    let line = strings::connect_failed_after(attempts, None);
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
    /// The error that ended the latest connect attempt.
    connect_error: Option<ConnectError>,
    /// Why the SSH session ended, as the SSH layer reported it.
    ended: Option<String>,
    /// What the SSH layer says brought the session down.
    ended_cause: Option<FailureCause>,
    /// The unanswered keepalive probes in a row that ended the connection.
    keepalive_missed: Option<u32>,
    /// How many times the state changed (tests and diagnostics).
    transitions: usize,
    /// The connect timeout of one attempt the protocol enforces, shown against the clock.
    timeout: Option<Duration>,
    /// The attempt of the first connect in progress, as the lifecycle announced it.
    attempt: Option<Attempt>,
    /// The pause after a failed attempt of the first connect, until the next attempt starts.
    retrying: Option<Retrying>,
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
            ended_cause: None,
            keepalive_missed: None,
            transitions: 0,
            timeout: None,
            attempt: None,
            retrying: None,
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
            ConnectionState::Connecting => match (&self.retrying, self.signing_in, self.attempt) {
                (Some(retrying), ..) => (
                    None,
                    ConnectStage::Retrying {
                        failed: retrying.failed,
                        of: retrying.of,
                        after: retrying.after,
                        reason: retrying.last_error.clone(),
                    },
                ),
                (None, Some(limit), _) => (Some(limit), ConnectStage::SigningIn),
                (None, None, Some(Attempt { attempt, of, .. })) => {
                    (self.timeout, ConnectStage::Attempt { attempt, of })
                }
                (None, None, None) => (self.timeout, ConnectStage::Connecting),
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
            // The pump sends the attempt it read on subscribing, which the events may repeat.
            TransportEvent::Attempt(attempt) if self.attempt == Some(*attempt) => false,
            TransportEvent::Attempt(attempt) => {
                self.attempt = Some(*attempt);
                self.retrying = None;
                self.signing_in = None;
                self.stages += 1;
                false
            }
            TransportEvent::Retrying(retrying) => {
                self.retrying = Some(retrying.clone());
                self.signing_in = None;
                self.stages += 1;
                false
            }
            TransportEvent::ConnectGaveUp(summary) => {
                self.retrying = None;
                self.gave_up = Some(*summary);
                false
            }
            TransportEvent::KeepaliveTimeout { missed } => {
                self.keepalive_missed = Some(*missed);
                false
            }
            // The state change that follows says what happens next (reconnect or failure).
            TransportEvent::Disconnected => false,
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
                let detail = match (kind, self.keepalive_missed) {
                    (ErrorKind::Keepalive, Some(missed)) => {
                        Some(strings::keepalive_limit_reached(missed))
                    }
                    _ => self.detail(),
                };
                ConnectionState::Disconnected(DisconnectReason::from_failure(
                    kind,
                    detail,
                    self.was_connected,
                    self.gave_up,
                ))
            }
        };
        self.set(next)
    }

    /// The error that ended a connect attempt (from the transport wrapper).
    pub fn set_connect_error(&mut self, error: Option<ConnectError>) {
        if error.is_some() {
            self.connect_error = error;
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
    pub fn set_session_ended(&mut self, end: &SessionEnd) {
        self.ended = Some(end.describe());
        self.ended_cause = FailureCause::of_end(end);
        self.set_connect_error(None);
    }

    fn detail(&self) -> Option<String> {
        self.connect_error
            .as_ref()
            .map(|error| error.text.clone())
            .or_else(|| self.ended.clone())
    }

    /// What brought the session down, when the failure says: typed from the SSH layer for a
    /// connection that was up, else read from the error text.
    fn cause(&self, reason: &DisconnectReason) -> Option<FailureCause> {
        let of_text = |detail: &Option<String>| detail.as_deref().and_then(FailureCause::of_text);
        let blocked = self
            .connect_error
            .as_ref()
            .and_then(|error| error.restriction)
            .map(FailureCause::BlockedBy);
        match reason {
            DisconnectReason::AuthFailed { .. } => Some(FailureCause::SignInFailed),
            DisconnectReason::Untrusted { .. } => blocked.or(Some(FailureCause::HostKeyRejected)),
            // The setting that refused it decides, then the error's I/O kind; its text is read
            // only for an error with neither.
            DisconnectReason::ConnectFailed { detail, .. } => blocked
                .or_else(|| self.connect_error.as_ref().and_then(ConnectError::io_cause))
                .or_else(|| of_text(detail))
                .or_else(|| self.ended_cause.clone()),
            DisconnectReason::ConnectionLost { detail } => self
                .ended_cause
                .clone()
                .or_else(|| of_text(detail))
                .or(Some(FailureCause::Lost)),
            DisconnectReason::Protocol { detail } => of_text(detail),
            DisconnectReason::KeepaliveFailed { .. } => Some(FailureCause::KeepaliveLimit),
            DisconnectReason::NotStarted { detail } => {
                FailureCause::of_text(detail).or(Some(FailureCause::NotStarted))
            }
            DisconnectReason::ClosedByUser
            | DisconnectReason::Cancelled
            | DisconnectReason::Closed
            | DisconnectReason::ShellExited { .. } => None,
        }
    }

    /// What the failure panel of a disconnected session reports: the reason's own report, with
    /// the cause in plain words (the error itself stays whole in the detail). `None` while the session is not disconnected.
    pub fn failure(&self) -> Option<FailureReport> {
        let ConnectionState::Disconnected(reason) = &self.state else {
            return None;
        };
        let report = FailureReport::from(reason);
        let cause = self.cause(reason);
        let summary = self
            .connect_error
            .as_ref()
            .and_then(|error| error.summary.clone());
        let endpoint = self.connect_error.as_ref().and_then(ConnectError::endpoint);
        let sentence = match (summary, &cause) {
            (Some(summary), _) => summary,
            (None, Some(cause)) => cause.sentence_at(endpoint.as_ref()),
            (None, None) => return Some(report),
        };
        let line = match reason {
            DisconnectReason::ConnectFailed {
                attempts: Some(attempts),
                ..
            } => strings::connect_failed_after(attempts, Some(&sentence)),
            _ => sentence,
        };
        let report = match cause {
            Some(FailureCause::BlockedBy(restriction)) => report.with_restriction(restriction),
            _ => report,
        };
        Some(report.with_line(&line))
    }

    /// The plain-words sentence for the kind of I/O error the latest connect error carries,
    /// naming the machine and port it failed at when the error says; none when the error has no
    /// kind or the kind names no cause.
    pub fn io_sentence(&self) -> Option<String> {
        let error = self.connect_error.as_ref()?;
        Some(error.io_cause()?.sentence_at(error.endpoint().as_ref()))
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

    /// The user disconnected from the tab: a first connect that never reached `Connected` is
    /// cancelled, anything else is a plain disconnect.
    pub fn cancel_by_user(&mut self) -> bool {
        if self.state == ConnectionState::Connecting && !self.was_connected {
            self.set(ConnectionState::Disconnected(DisconnectReason::Cancelled))
        } else {
            self.disconnect_by_user()
        }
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
        self.ended_cause = None;
        self.keepalive_missed = None;
        self.attempt = None;
        self.retrying = None;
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
    use transitus_ssh::EndCause;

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
        c.set_session_ended(&failed_end(EndCause::PeerClosed, "early eof"));

        c.on_event(&TransportEvent::Disconnected);
        c.on_event(&state(TransportState::Failed(ErrorKind::Io)));

        let ConnectionState::Disconnected(reason) = c.state() else {
            panic!("expected Disconnected, got {:?}", c.state());
        };
        assert_eq!(
            reason,
            &DisconnectReason::ConnectionLost {
                detail: Some("connection lost: early eof".into())
            }
        );
        assert!(reason.text().contains("early eof"));
    }

    #[test]
    fn a_keepalive_that_reached_its_limit_ends_the_session_naming_the_limit() {
        let mut c = SessionConnection::new();
        c.on_state(TransportState::Connected);

        c.on_event(&TransportEvent::KeepaliveTimeout { missed: 3 });
        assert!(
            c.state().is_connected(),
            "the failure follows with the state"
        );
        c.on_event(&TransportEvent::Disconnected);
        c.on_event(&state(TransportState::Failed(ErrorKind::Keepalive)));

        let ConnectionState::Disconnected(reason) = c.state() else {
            panic!("expected Disconnected, got {:?}", c.state());
        };
        assert_eq!(
            reason,
            &DisconnectReason::KeepaliveFailed {
                detail: Some(strings::keepalive_limit_reached(3))
            }
        );
        let report = c.failure().expect("disconnected");
        assert_eq!(report.reason, FailureReason::KeepaliveFailed);
        assert!(report.detail.contains("3 unanswered"), "{}", report.detail);

        c.reconnect();
        c.on_event(&state(TransportState::Failed(ErrorKind::Keepalive)));
        let report = c.failure().expect("disconnected");
        assert!(
            !report.detail.contains("unanswered"),
            "a new connection forgets the old count: {}",
            report.detail
        );
    }

    fn failed_end(cause: EndCause, error: &str) -> SessionEnd {
        SessionEnd::Failed {
            cause,
            error: error.into(),
        }
    }

    /// The failure report of a session that was up and whose SSH session ended as `end`.
    fn lost_with(end: &SessionEnd) -> FailureReport {
        let mut c = SessionConnection::new();
        c.on_state(TransportState::Connected);
        c.set_session_ended(end);
        c.on_event(&TransportEvent::Disconnected);
        c.on_state(TransportState::Failed(ErrorKind::Io));
        c.failure().expect("disconnected")
    }

    /// The failure report of a first connect that failed as `kind` with the error `text`.
    fn refused_with(kind: ErrorKind, text: &str) -> FailureReport {
        let mut c = SessionConnection::new();
        c.set_connect_error(Some(text.into()));
        c.on_state(TransportState::Failed(kind));
        c.failure().expect("disconnected")
    }

    #[test]
    fn a_server_that_closes_an_established_session_reads_as_a_closed_connection_with_the_raw_text()
    {
        let report = lost_with(&failed_end(EndCause::PeerClosed, "early eof"));

        assert_eq!(report.reason, FailureReason::ConnectionLost);
        assert_eq!(report.short, FailureCause::PeerClosed.sentence());
        assert!(report.short.starts_with("The server closed the connection"));
        assert_eq!(report.detail, "connection lost: early eof");
    }

    #[test]
    fn each_ssh_end_reads_as_its_own_cause() {
        let disconnected = SessionEnd::Disconnected {
            reason_code: Some(11),
            description: "maintenance in progress".into(),
        };
        let cases = [
            (
                failed_end(EndCause::PeerClosed, "early eof"),
                FailureCause::PeerClosed,
            ),
            (
                failed_end(EndCause::Reset, "Connection reset by peer"),
                FailureCause::Reset,
            ),
            (
                failed_end(EndCause::TimedOut, "Keepalive timeout"),
                FailureCause::Unresponsive,
            ),
            (
                disconnected,
                FailureCause::ServerDisconnected("maintenance in progress".into()),
            ),
        ];
        for (end, cause) in cases {
            let report = lost_with(&end);
            assert_eq!(report.short, cause.sentence(), "{end:?}");
            assert_eq!(report.detail, end.describe());
        }
        assert!(
            lost_with(&SessionEnd::Disconnected {
                reason_code: Some(11),
                description: "maintenance in progress".into(),
            })
            .short
            .contains("maintenance in progress")
        );
    }

    #[test]
    fn a_session_lost_without_a_known_cause_says_so() {
        let mut c = SessionConnection::new();
        c.on_state(TransportState::Connected);
        c.on_state(TransportState::Failed(ErrorKind::Io));

        let report = c.failure().expect("disconnected");
        assert_eq!(report.short, FailureCause::Lost.sentence());
    }

    #[test]
    fn a_failed_connect_reads_as_the_cause_its_error_text_names() {
        let refused = if cfg!(windows) {
            "10061"
        } else if cfg!(target_os = "macos") {
            "61"
        } else {
            "111"
        };
        let cases = [
            (
                format!("connect failed: network error: refused (os error {refused})"),
                FailureCause::Refused,
            ),
            (
                "h:23: No such host is known. (os error 11001)".to_owned(),
                FailureCause::NameNotFound,
            ),
            (
                "connecting to h:22 timed out after 20s (opening the connection)".to_owned(),
                FailureCause::TimedOut,
            ),
            (
                "ssh protocol error: Connection closed by the remote side".to_owned(),
                FailureCause::PeerClosed,
            ),
        ];
        for (text, cause) in cases {
            let report = refused_with(ErrorKind::Connect, &text);
            assert_eq!(report.short, cause.sentence(), "{text}");
            assert_eq!(report.detail, text);
        }
    }

    #[test]
    fn a_refused_sign_in_and_a_refused_host_key_keep_their_headings_and_add_a_cause() {
        let cases = [
            (
                ErrorKind::Auth,
                "no authentication method succeeded (password)",
                FailureReason::SignInFailed,
                FailureCause::SignInFailed,
            ),
            (
                ErrorKind::Untrusted,
                "host key rejected: changed",
                FailureReason::Untrusted,
                FailureCause::HostKeyRejected,
            ),
        ];
        for (kind, text, reason, cause) in cases {
            let report = refused_with(kind, text);
            assert_eq!(report.reason, reason);
            assert_eq!(report.short, cause.sentence());
        }
    }

    #[test]
    fn a_summary_from_the_transport_leads_the_panel_and_the_error_stays_in_the_detail() {
        let mut c = SessionConnection::new();
        c.set_connect_error(Some(ConnectError {
            text: "could not connect to h:3389: [io @ x.rs:1] os error 111".into(),
            io: Some(std::io::ErrorKind::ConnectionRefused),
            at: Some("h:3389".into()),
            summary: Some("Could not connect to h:3389".into()),
            ..ConnectError::default()
        }));
        c.on_state(TransportState::Failed(ErrorKind::Connect));
        let report = c.failure().expect("disconnected");
        assert_eq!(report.short, "Could not connect to h:3389");
        assert!(report.detail.contains("os error 111"));
    }

    #[test]
    fn a_connect_error_is_classified_by_its_io_kind_and_names_where_it_failed() {
        let failed = |error: ConnectError| {
            let mut c = SessionConnection::new();
            c.set_connect_error(Some(error));
            c.on_state(TransportState::Failed(ErrorKind::Connect));
            c.failure().expect("disconnected")
        };
        // The words say timed out, the kind says refused: the kind wins.
        let refused = failed(ConnectError {
            text: "h:22: timed out after 5s".into(),
            io: Some(std::io::ErrorKind::ConnectionRefused),
            at: Some("h:22".into()),
            restriction: None,
            cause: None,
            summary: None,
        });
        assert_eq!(
            refused.short,
            FailureCause::Refused.sentence_at(Endpoint::parse("h:22").as_ref())
        );
        assert!(refused.short.contains("port 22 of h"), "{}", refused.short);

        // Without a kind the words are read, and without an endpoint the sentence is plain.
        let text_only = failed("h:22: timed out after 5s".into());
        assert_eq!(text_only.short, FailureCause::TimedOut.sentence());
    }

    #[test]
    fn a_failure_a_setting_is_behind_leads_with_who_refused_and_keeps_the_raw_error() {
        use transitus_proto::restriction::{RestrictedSetting, Restriction};

        let raw = "no common host key algorithm: the server offers ssh-rsa; the \
                   SSH algorithm profile \"Legacy network gear\" allows ssh-rsa, but the global \
                   setting Legacy host keys blocks it";
        let failed = |kind: ErrorKind, by: Restriction| {
            let mut c = SessionConnection::new();
            c.set_connect_error(Some(ConnectError::of(&TransportError::Restricted {
                text: raw.into(),
                kind,
                by,
            })));
            c.on_state(TransportState::Failed(kind));
            c.failure().expect("disconnected")
        };
        let user = Restriction::user(RestrictedSetting::LegacyHostKeys);
        let report = failed(ErrorKind::Connect, user);
        assert_eq!(report.reason, FailureReason::ConnectFailed);
        assert_eq!(report.short, strings::restriction_sentence(&user));
        assert!(report.short.contains("the global setting Legacy host keys"));
        assert_eq!(report.blocked_by, Some(user));
        assert_eq!(
            report.settings_row(),
            Some(crate::settings_screen::RowId::HostKeyLegacy)
        );

        let admin = Restriction::admin(RestrictedSetting::LegacyHostKeys);
        let report = failed(ErrorKind::Connect, admin);
        assert!(
            report.short.contains("the administrator policy"),
            "{}",
            report.short
        );
        assert_eq!(report.blocked_by, Some(admin));
        assert_eq!(report.settings_row(), None, "the user cannot lift it");

        let tofu = Restriction::user(RestrictedSetting::ConfirmNewHosts);
        let report = failed(ErrorKind::Untrusted, tofu);
        assert_eq!(report.reason, FailureReason::Untrusted);
        assert_eq!(report.short, strings::restriction_sentence(&tofu));
        assert_eq!(
            report.settings_row(),
            Some(crate::settings_screen::RowId::HostKeyTofu)
        );

        let unrelated = refused_with(ErrorKind::Connect, "connection refused (os error 111)");
        assert_eq!(unrelated.blocked_by, None);
        assert_eq!(unrelated.settings_row(), None);
    }

    #[test]
    fn an_error_that_names_no_cause_gets_the_generic_sentence_and_keeps_the_error_in_the_detail() {
        let report = refused_with(ErrorKind::Connect, "something odd happened");
        assert_eq!(
            report.short,
            strings::failure_generic(FailureReason::ConnectFailed)
        );
        assert!(!report.short.contains("odd"));
        assert!(report.detail.contains("something odd happened"));

        let mut c = SessionConnection::new();
        c.set_connect_error(Some("bad packet".into()));
        c.on_state(TransportState::Failed(ErrorKind::Protocol));
        let report = c.failure().expect("disconnected");
        assert_eq!(
            report.short,
            strings::failure_generic(FailureReason::Protocol)
        );
        assert!(report.detail.contains("bad packet"));
    }

    #[test]
    fn terminal_and_file_failures_get_their_own_sentence_and_keep_the_raw_error_in_the_detail() {
        let cases = [
            (
                ErrorKind::Connect,
                "no common cipher algorithm: the server offers 3des-cbc; this client offers \
                 aes256-gcm (os error 1)",
                FailureCause::NoCommonAlgorithm,
            ),
            (
                ErrorKind::Protocol,
                "protocol error: ssh protocol error: Inconsistent state [x @ a.rs:1]",
                FailureCause::ProtocolError,
            ),
            (
                ErrorKind::Keepalive,
                "keepalive hook failed: 3 unanswered",
                FailureCause::KeepaliveLimit,
            ),
            (
                ErrorKind::Connect,
                "TLS: handshake failed [x @ a.rs:1]",
                FailureCause::TlsFailed,
            ),
            (
                ErrorKind::Connect,
                "serial port COM9 not found - the device may be unplugged",
                FailureCause::SerialMissing,
            ),
            (
                ErrorKind::Connect,
                "connect failed: could not start zsh: not found",
                FailureCause::ShellFailedToStart,
            ),
        ];
        for (kind, raw, cause) in cases {
            let mut c = SessionConnection::new();
            c.set_connect_error(Some(raw.into()));
            c.on_state(TransportState::Failed(kind));
            let report = c.failure().expect("disconnected");
            assert_eq!(report.short, cause.sentence(), "{raw}");
            assert!(!report.short.contains("os error"), "{raw}");
            assert!(!report.short.contains('['), "{raw}");
            assert!(report.short.len() < 200, "{raw}");
            assert!(report.detail.contains(raw), "{raw}");
        }

        let mut c = SessionConnection::new();
        assert!(c.not_started("no runtime".into()));
        let report = c.failure().expect("disconnected");
        assert_eq!(report.short, FailureCause::NotStarted.sentence());
        assert_eq!(report.detail, "no runtime");
    }

    #[test]
    fn a_connect_that_gave_up_names_the_attempts_the_cause_and_keeps_the_raw_error() {
        let error = "connecting to 10.100.0.144:22 timed out after 10s (opening the connection)";
        let mut c = SessionConnection::new();
        c.on_event(&TransportEvent::ConnectGaveUp(summary(3, 34_200)));
        c.set_connect_error(Some(error.into()));
        c.on_state(TransportState::Failed(ErrorKind::Connect));

        let report = c.failure().expect("disconnected");
        assert_eq!(report.reason, FailureReason::TimedOut);
        assert_eq!(
            report.short,
            strings::connect_failed_after(
                &summary(3, 34_200),
                Some(&FailureCause::TimedOut.sentence())
            )
        );
        assert!(
            report
                .short
                .starts_with("Could not connect after 3 attempts")
        );
        assert_eq!(report.detail, error);
    }

    #[test]
    fn remote_text_is_cleaned_on_the_panel_and_the_detail_keeps_it_whole() {
        let description = "bye\u{1b}[2J\nnow";
        let report = lost_with(&SessionEnd::Disconnected {
            reason_code: None,
            description: description.into(),
        });

        assert!(
            !report.short.chars().any(char::is_control),
            "{:?}",
            report.short
        );
        assert!(
            report.detail.contains(description),
            "the detail is as it came"
        );
    }

    #[test]
    fn a_long_error_stays_whole_in_the_detail_and_off_the_panel() {
        let long = format!("connection lost: {}", "x".repeat(900));
        let report = lost_with(&failed_end(EndCause::Reset, &"x".repeat(900)));

        assert_eq!(report.detail, long);
        assert_eq!(report.short, FailureCause::Reset.sentence());
    }

    #[test]
    fn a_connect_that_gave_up_without_a_known_cause_shows_only_the_attempts() {
        let error = "obscure failure (os error 99999) [context @ file:12]";
        let mut c = SessionConnection::new();
        c.on_event(&TransportEvent::ConnectGaveUp(summary(3, 34_200)));
        c.set_connect_error(Some(error.into()));
        c.on_state(TransportState::Failed(ErrorKind::Connect));

        let report = c.failure().expect("disconnected");
        assert_eq!(
            report.short,
            strings::connect_failed_after(&summary(3, 34_200), None)
        );
        assert!(!report.short.contains("os error"), "{}", report.short);
        assert!(report.detail.contains(error));
    }

    #[test]
    fn a_new_connect_forgets_how_the_last_session_ended() {
        let mut c = SessionConnection::new();
        c.on_state(TransportState::Connected);
        c.set_session_ended(&failed_end(EndCause::PeerClosed, "early eof"));
        c.reconnect();
        c.on_state(TransportState::Connected);
        c.on_state(TransportState::Failed(ErrorKind::Io));

        assert_eq!(
            c.failure().expect("disconnected").short,
            FailureCause::Lost.sentence()
        );
    }

    #[test]
    fn a_session_that_is_not_disconnected_has_no_failure() {
        assert_eq!(SessionConnection::new().failure(), None);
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
        assert_eq!(timed_out.short, strings::failure_generic(timed_out.reason));
        assert!(!timed_out.short.contains(&long));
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
            slowest: Duration::from_secs(10),
            total: Duration::from_millis(total_ms),
        }
    }

    fn retrying(failed: u32) -> TransportEvent {
        TransportEvent::Retrying(Retrying {
            failed,
            of: 3,
            after: Duration::from_secs(2),
            last_error: "refused".to_owned(),
        })
    }

    #[test]
    fn a_pause_between_attempts_counts_down_until_the_next_attempt_starts() {
        let t0 = Instant::now();
        let secs = Duration::from_secs;
        let mut c = SessionConnection::new().with_timeout(Some(secs(10)));
        let shown = |c: &SessionConnection, at| c.clock().map(|clock| clock.label(at));

        c.on_event(&attempt(1));
        c.sync_clock(t0, false);
        c.on_event(&retrying(1));
        assert!(c.sync_clock(t0 + secs(1), false), "a fresh clock");
        assert_eq!(
            shown(&c, t0 + secs(2)).as_deref(),
            Some("Attempt 1 of 3 failed: refused - retrying in 1.0s")
        );

        c.on_event(&attempt(2));
        assert!(c.sync_clock(t0 + secs(3), false));
        assert_eq!(
            shown(&c, t0 + secs(4)).as_deref(),
            Some("Attempt 2 of 3 - 1.0s / 10s")
        );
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
    fn an_attempt_received_again_keeps_its_clock_and_the_sign_in() {
        let t0 = Instant::now();
        let secs = Duration::from_secs;
        let mut c = SessionConnection::new().with_timeout(Some(secs(10)));
        c.on_event(&attempt(1));
        c.sync_clock(t0, false);

        c.on_event(&attempt(1));
        assert!(!c.sync_clock(t0 + secs(2), false), "the same clock");
        assert_eq!(
            c.clock().map(|clock| clock.label(t0 + secs(3))).as_deref(),
            Some("Attempt 1 of 3 - 3.0s / 10s")
        );

        c.signing_in(secs(20));
        c.on_event(&attempt(1));
        c.sync_clock(t0 + secs(4), false);
        assert_eq!(
            c.clock().map(|clock| clock.stage()),
            Some(ConnectStage::SigningIn)
        );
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
            "Could not connect after 3 attempts (10s each, 34s in total)"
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
