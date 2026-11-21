//! The [`Transport`] trait every protocol crate (SSH, Telnet, Serial, and
//! RDP/VNC via `transitus-display`) implements against.

use std::fmt;
use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::broadcast;
use transitus_core::sync::MutexExt;

use crate::attempts::{Attempt, AttemptSummary, Retrying};
use crate::restriction::Restriction;

/// Address/target passed to [`Transport::connect`]: `host:port`, a serial
/// device path, a URI, ... kept as an opaque string since parsing and
/// validating a concrete target is protocol-specific.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectTarget(pub String);

impl ConnectTarget {
    pub fn new(target: impl Into<String>) -> Self {
        Self(target.into())
    }
}

impl fmt::Display for ConnectTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Coarse classification of a [`TransportError`], carried by
/// [`TransportState::Failed`] so the state itself stays `Copy` (the error
/// that produced it is not).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Connect,
    Io,
    Protocol,
    Keepalive,
    /// The server refused the credentials or the account's access; never retried
    /// automatically, so a wrong password cannot lock the account.
    Auth,
    /// The server's identity (host key, certificate) was refused; never retried automatically.
    Untrusted,
}

/// Error produced by a [`Transport`] operation.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("connect failed: {0}")]
    Connect(String),
    /// A connect failure a later attempt may not repeat (refused, unreachable, timed out
    /// before sign-in, hung up during the handshake).
    #[error("connect failed: {0}")]
    Transient(String),
    /// A connect failure of the network (refused, unreachable, a failed lookup, timed out),
    /// with the kind of I/O error behind it and, when known, the `host:port` that failed (a
    /// jump host, or the destination).
    #[error("connect failed: {text}")]
    Network {
        text: String,
        kind: io::ErrorKind,
        at: Option<String>,
    },
    /// The server refused the credentials or the account.
    #[error("connect failed: {0}")]
    Auth(String),
    /// The server's identity was refused (changed or rejected host key).
    #[error("connect failed: {0}")]
    Untrusted(String),
    /// A connect a setting refused: `by` names the layer and the setting, `kind` is how the
    /// failure reads ([`ErrorKind::Connect`], or [`ErrorKind::Untrusted`] for a refused server
    /// identity). Never retried: the next attempt meets the same setting.
    #[error("connect failed: {text}")]
    Restricted {
        text: String,
        kind: ErrorKind,
        by: Restriction,
    },
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("keepalive hook failed: {0}")]
    Keepalive(String),
    #[error("transport already closed")]
    Closed,
}

impl TransportError {
    /// A network connect failure at `addr` (`host:port`) with the I/O error behind it.
    pub fn unreachable(addr: &str, error: &io::Error) -> Self {
        TransportError::Network {
            text: format!("{addr}: {error}"),
            kind: error.kind(),
            at: Some(addr.to_owned()),
        }
    }

    /// A network connect failure at `addr` (`host:port`) that gave no answer within `after`.
    pub fn timed_out(addr: &str, after: std::time::Duration) -> Self {
        TransportError::Network {
            text: format!("{addr}: timed out after {after:?}"),
            kind: io::ErrorKind::TimedOut,
            at: Some(addr.to_owned()),
        }
    }

    /// The [`ErrorKind`] this error maps to, for [`TransportState::Failed`].
    pub fn kind(&self) -> ErrorKind {
        match self {
            TransportError::Connect(_)
            | TransportError::Transient(_)
            | TransportError::Network { .. } => ErrorKind::Connect,
            TransportError::Auth(_) => ErrorKind::Auth,
            TransportError::Untrusted(_) => ErrorKind::Untrusted,
            TransportError::Restricted { kind, .. } => *kind,
            TransportError::Io(_) | TransportError::Closed => ErrorKind::Io,
            TransportError::Protocol(_) => ErrorKind::Protocol,
            TransportError::Keepalive(_) => ErrorKind::Keepalive,
        }
    }

    /// Whether another connect attempt may succeed where this one failed. Auth and trust
    /// failures never do, so a wrong password cannot lock the account.
    pub fn retryable(&self) -> bool {
        match self {
            TransportError::Transient(_) => true,
            TransportError::Io(err) => Self::io_retryable(err),
            TransportError::Network { kind, .. } => Self::kind_retryable(*kind),
            _ => false,
        }
    }

    /// Wraps the error in an I/O error of its kind (`Other` without one) that a dialer returns,
    /// so the connect that fails on it still reports the kind and where it failed
    /// ([`Self::in_io`]).
    pub fn into_io(self) -> io::Error {
        io::Error::new(self.io_kind().unwrap_or(io::ErrorKind::Other), self)
    }

    /// The error a dialer wrapped with [`Self::into_io`], when `error` carries one.
    pub fn in_io(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }

    /// The kind of I/O error behind the failure, when there is one.
    pub fn io_kind(&self) -> Option<io::ErrorKind> {
        match self {
            TransportError::Network { kind, .. } => Some(*kind),
            TransportError::Io(err) => Some(err.kind()),
            _ => None,
        }
    }

    /// The setting that refused the connect, when one did.
    pub fn restriction(&self) -> Option<Restriction> {
        match self {
            TransportError::Restricted { by, .. } => Some(*by),
            _ => None,
        }
    }

    /// The `host:port` that failed, when the error says.
    pub fn failed_at(&self) -> Option<&str> {
        match self {
            TransportError::Network { at, .. } => at.as_deref(),
            _ => None,
        }
    }

    /// Whether an I/O error from opening a connection (refused, unreachable, reset, a failed
    /// lookup) may pass; a refused permission or a malformed request will not.
    pub fn io_retryable(err: &io::Error) -> bool {
        Self::kind_retryable(err.kind())
    }

    /// [`io_retryable`](Self::io_retryable) for the kind of the error alone.
    pub fn kind_retryable(kind: io::ErrorKind) -> bool {
        !matches!(
            kind,
            io::ErrorKind::PermissionDenied
                | io::ErrorKind::InvalidInput
                | io::ErrorKind::InvalidData
                | io::ErrorKind::Unsupported
                | io::ErrorKind::NotFound
        )
    }
}

/// Connection state of a [`Transport`], mirrored by
/// [`TransportEvent::StateChanged`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportState {
    Connecting,
    Connected,
    Reconnecting,
    Closed,
    Failed(ErrorKind),
}

/// State-change and health notifications delivered through
/// [`Transport::subscribe_events`] (and [`ConnectionLifecycle`]'s own event
/// stream), letting phase-4 UI reflect connection health without polling.
///
/// [`ConnectionLifecycle`]: crate::lifecycle::ConnectionLifecycle
#[derive(Clone, Debug, PartialEq)]
pub enum TransportEvent {
    StateChanged(TransportState),
    /// The protocol-native keepalive missed `missed` replies in a row, its limit
    /// (`protocol_keepalive_count_max`). The lifecycle ends the connection with
    /// [`ErrorKind::Keepalive`] right after; a keepalive of a file session without a
    /// lifecycle leaves the response to its owner.
    KeepaliveTimeout {
        missed: u32,
    },
    /// The transport's read side observed a disconnect (EOF or I/O error).
    Disconnected,
    /// An attempt of a lifecycle's first connect starts.
    Attempt(Attempt),
    /// An attempt of a lifecycle's first connect failed and the next starts after a pause.
    Retrying(Retrying),
    /// A lifecycle's first connect gave up after these attempts; the `Failed` state follows.
    ConnectGaveUp(AttemptSummary),
}

/// Default capacity of a transport's [`TransportEvent`] channel.
pub const EVENTS_CAPACITY: usize = 16;

/// A transport's [`TransportState`] plus its [`TransportEvent`] stream, for
/// sharing with the tasks and I/O halves that report a disconnect. Clones
/// share the same state and channel.
#[derive(Clone, Debug)]
pub struct StateCell {
    state: Arc<Mutex<TransportState>>,
    events: broadcast::Sender<TransportEvent>,
}

impl Default for StateCell {
    fn default() -> Self {
        Self::new()
    }
}

impl StateCell {
    /// A `Closed` cell with an [`EVENTS_CAPACITY`] channel.
    pub fn new() -> Self {
        Self::with_capacity(EVENTS_CAPACITY)
    }

    /// A `Closed` cell whose event channel holds `capacity` events.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(TransportState::Closed)),
            events: broadcast::channel(capacity).0,
        }
    }

    pub fn get(&self) -> TransportState {
        *self.state.lock_recover()
    }

    /// Sets the state and emits [`TransportEvent::StateChanged`] if it
    /// actually changed.
    pub fn set(&self, new_state: TransportState) {
        if self.replace(new_state) != new_state {
            self.emit(TransportEvent::StateChanged(new_state));
        }
    }

    /// Sets the state without emitting anything and returns the previous
    /// one, for callers that decide on or delay the event themselves.
    pub fn replace(&self, new_state: TransportState) -> TransportState {
        std::mem::replace(&mut *self.state.lock_recover(), new_state)
    }

    /// Sends `event` to the current subscribers, if any.
    pub fn emit(&self, event: TransportEvent) {
        let _ = self.events.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<TransportEvent> {
        self.events.subscribe()
    }
}

/// Owned read/write halves returned by [`Transport::split`]. Boxed rather
/// than exposed as associated types so callers generic over `T: Transport`
/// (such as [`ConnectionLifecycle`]) do not also need to be generic over
/// each implementor's concrete I/O types. The byte stream is a direct
/// `AsyncRead`/`AsyncWrite` passthrough with no internal unbounded
/// buffering, so backpressure comes from the underlying transport (socket,
/// duplex, serial port, ...) itself.
///
/// [`ConnectionLifecycle`]: crate::lifecycle::ConnectionLifecycle
pub struct TransportHalves {
    pub reader: Box<dyn AsyncRead + Send + Unpin>,
    pub writer: Box<dyn AsyncWrite + Send + Unpin>,
}

/// Common transport abstraction every protocol crate implements against.
///
/// ## Split, not `reader()`/`writer()`
/// An earlier shape of this trait had `fn reader(&mut self) -> impl
/// AsyncRead` and `fn writer(&mut self) -> impl AsyncWrite`, both borrowing
/// `&mut self`; that cannot be held simultaneously (two live `&mut self`
/// borrows), so a caller could never read and write at once. [`split`]
/// instead hands out owned read/write halves together, mirroring
/// `tokio::io::split`: implementors typically split their own connection
/// once inside `split` and box the resulting halves.
///
/// ## async-trait mechanism
/// Every async method is declared as `fn foo(&mut self, ..) -> impl
/// Future<Output = ..> + Send` rather than using `async fn` sugar directly
/// in the trait. Edition 2024 supports native `async fn` in traits, but a
/// plain `async fn` trait method does not add a `Send` bound to its
/// returned future, and [`ConnectionLifecycle`] must `tokio::spawn` futures
/// built from `T::connect`/`T::resize`/etc. onto a multi-thread runtime,
/// which requires `Send + 'static`. The `async-trait` crate is not used
/// either: `Transport` is never boxed as `dyn Transport` (callers are
/// generic over `T: Transport` instead), so trait-object dyn-compatibility
/// does not apply and the extra allocation `async-trait` introduces would
/// be pure overhead. Implementations may still write ordinary `async fn`
/// bodies - the compiler accepts an `async fn` impl for a trait method
/// spelled `impl Future<..> + Send` as long as the produced future actually
/// is `Send` (see [`mock::MockTransport`](crate::mock::MockTransport)).
///
/// [`split`]: Transport::split
/// [`ConnectionLifecycle`]: crate::lifecycle::ConnectionLifecycle
pub trait Transport: Send + 'static {
    /// Establishes the connection. Must be called (and succeed) before
    /// [`split`](Transport::split).
    fn connect(
        &mut self,
        target: ConnectTarget,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Hands out the owned read/write halves for the current connection.
    /// Panics if called before a successful `connect`, or more than once
    /// per connection (matching `tokio::io::split`'s own contract).
    fn split(&mut self) -> TransportHalves;

    /// Resizes the remote pty/display, where applicable. A no-op for
    /// transports without a resizable surface (e.g. serial).
    fn resize(
        &mut self,
        cols: u16,
        rows: u16,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Tears down the connection. Idempotent.
    fn close(&mut self) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// The transport's current state.
    fn state(&self) -> TransportState;

    /// Subscribes to state-change and health events; each call returns an
    /// independent receiver.
    fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::restriction::RestrictedSetting;

    #[test]
    fn a_dialer_error_keeps_its_kind_and_where_it_failed_through_an_io_error() {
        let wrapped = TransportError::Network {
            text: "hop 1 (jump:22): refused".into(),
            kind: io::ErrorKind::ConnectionRefused,
            at: Some("jump:22".into()),
        }
        .into_io();
        assert_eq!(wrapped.kind(), io::ErrorKind::ConnectionRefused);
        let carried = TransportError::in_io(&wrapped).expect("carried");
        assert_eq!(carried.failed_at(), Some("jump:22"));

        let plain = TransportError::Connect("x".into()).into_io();
        assert_eq!(plain.kind(), io::ErrorKind::Other);
        assert!(TransportError::in_io(&io::Error::other("x")).is_none());
    }

    fn restricted(kind: ErrorKind) -> TransportError {
        TransportError::Restricted {
            text: "x".into(),
            kind,
            by: Restriction::admin(RestrictedSetting::StrictKex),
        }
    }

    #[test]
    fn each_error_maps_to_its_kind_and_says_whether_a_retry_may_help() {
        let refused = || io::Error::from(io::ErrorKind::ConnectionRefused);
        let cases = [
            (
                TransportError::Connect("x".into()),
                ErrorKind::Connect,
                false,
            ),
            (
                TransportError::Transient("x".into()),
                ErrorKind::Connect,
                true,
            ),
            (
                TransportError::Network {
                    text: "x".into(),
                    kind: io::ErrorKind::ConnectionRefused,
                    at: None,
                },
                ErrorKind::Connect,
                true,
            ),
            (
                TransportError::Network {
                    text: "x".into(),
                    kind: io::ErrorKind::PermissionDenied,
                    at: None,
                },
                ErrorKind::Connect,
                false,
            ),
            (TransportError::Auth("x".into()), ErrorKind::Auth, false),
            (
                TransportError::Untrusted("x".into()),
                ErrorKind::Untrusted,
                false,
            ),
            (TransportError::Io(refused()), ErrorKind::Io, true),
            (
                TransportError::Io(io::Error::from(io::ErrorKind::PermissionDenied)),
                ErrorKind::Io,
                false,
            ),
            (
                TransportError::Protocol("x".into()),
                ErrorKind::Protocol,
                false,
            ),
            (
                TransportError::Keepalive("x".into()),
                ErrorKind::Keepalive,
                false,
            ),
            (TransportError::Closed, ErrorKind::Io, false),
            (restricted(ErrorKind::Connect), ErrorKind::Connect, false),
            (
                restricted(ErrorKind::Untrusted),
                ErrorKind::Untrusted,
                false,
            ),
        ];
        for (error, kind, retryable) in cases {
            assert_eq!(error.kind(), kind, "{error}");
            assert_eq!(error.retryable(), retryable, "{error}");
        }
    }

    #[test]
    fn every_connect_flavour_reads_the_same() {
        for error in [
            TransportError::Connect("down".into()),
            TransportError::Transient("down".into()),
            TransportError::Network {
                text: "down".into(),
                kind: io::ErrorKind::HostUnreachable,
                at: None,
            },
            TransportError::Auth("down".into()),
            TransportError::Untrusted("down".into()),
            TransportError::Restricted {
                text: "down".into(),
                kind: ErrorKind::Connect,
                by: Restriction::user(RestrictedSetting::LegacyHostKeys),
            },
        ] {
            assert_eq!(error.to_string(), "connect failed: down");
        }
    }

    #[test]
    fn a_network_failure_and_an_io_error_carry_their_io_kind_and_the_rest_do_not() {
        let network = TransportError::Network {
            text: "x".into(),
            kind: io::ErrorKind::ConnectionRefused,
            at: Some("h:22".into()),
        };
        assert_eq!(network.io_kind(), Some(io::ErrorKind::ConnectionRefused));
        assert_eq!(network.failed_at(), Some("h:22"));
        assert_eq!(
            TransportError::Io(io::Error::from(io::ErrorKind::TimedOut)).io_kind(),
            Some(io::ErrorKind::TimedOut)
        );
        assert_eq!(TransportError::Transient("x".into()).io_kind(), None);
    }

    #[test]
    fn only_a_restricted_failure_names_the_setting_behind_it() {
        assert_eq!(
            restricted(ErrorKind::Connect).restriction(),
            Some(Restriction::admin(RestrictedSetting::StrictKex))
        );
        assert_eq!(TransportError::Connect("x".into()).restriction(), None);
        assert_eq!(restricted(ErrorKind::Connect).io_kind(), None);
    }

    #[test]
    fn a_state_cell_reports_only_real_changes_and_replace_stays_silent() {
        let cell = StateCell::new();
        let mut events = cell.clone().subscribe();
        cell.set(TransportState::Connecting);
        cell.set(TransportState::Connecting);
        assert_eq!(
            cell.replace(TransportState::Connected),
            TransportState::Connecting
        );
        cell.emit(TransportEvent::Disconnected);
        assert_eq!(cell.get(), TransportState::Connected);
        assert_eq!(
            events.try_recv().unwrap(),
            TransportEvent::StateChanged(TransportState::Connecting)
        );
        assert_eq!(events.try_recv().unwrap(), TransportEvent::Disconnected);
        assert!(events.try_recv().is_err());
    }
}
