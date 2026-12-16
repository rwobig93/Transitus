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
            // The pump sends the attempt and pause it read on subscribing, which the events may
            // repeat.
            TransportEvent::Attempt(attempt) if self.attempt == Some(*attempt) => false,
            TransportEvent::Retrying(retrying) if self.retrying.as_ref() == Some(retrying) => false,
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
            DisconnectReason::AuthFailed { detail } => match of_text(detail) {
                Some(cause @ FailureCause::SignInDisconnected(_)) => Some(cause),
                _ => Some(FailureCause::SignInFailed),
            },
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
mod tests;
