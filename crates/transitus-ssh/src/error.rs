//! Crate-level error type and its mapping onto `transitus_proto`'s [`TransportError`].

use std::fmt;
use std::time::Duration;

use transitus_proto::restriction::Restriction;
use transitus_proto::transport::{ErrorKind, TransportError};

use crate::algorithms::AlgorithmKind;
use crate::auth::AuthError;
use crate::profile::WithheldAlgorithms;

/// Which stage of opening a connection ran out of time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectPhase {
    /// Opening the TCP connection.
    Tcp,
    /// The version and key exchange.
    Handshake,
    /// Signing in.
    SignIn,
}

impl ConnectPhase {
    fn describe(self) -> &'static str {
        match self {
            ConnectPhase::Tcp => "opening the connection",
            ConnectPhase::Handshake => "waiting for the server's greeting",
            ConnectPhase::SignIn => "waiting for the sign-in to finish",
        }
    }
}

fn phase_note(phase: &Option<ConnectPhase>) -> String {
    phase.map_or_else(String::new, |phase| format!(" ({})", phase.describe()))
}

/// Why the host key or the key exchange was refused, and the setting behind it when a policy
/// value refused it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub reason: String,
    pub by: Option<Restriction>,
}

impl Refusal {
    pub fn new(reason: impl Into<String>, by: Option<Restriction>) -> Self {
        Self {
            reason: reason.into(),
            by,
        }
    }
}

impl From<String> for Refusal {
    fn from(reason: String) -> Self {
        Self::new(reason, None)
    }
}

impl From<&str> for Refusal {
    fn from(reason: &str) -> Self {
        Self::new(reason, None)
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

fn no_common_text(
    kind: AlgorithmKind,
    ours: &[String],
    theirs: &[String],
    blocked: Option<&WithheldAlgorithms>,
) -> String {
    let theirs = theirs.join(", ");
    match blocked {
        Some(blocked) => {
            let it = if blocked.names.len() == 1 {
                "it"
            } else {
                "them"
            };
            format!(
                "no common {kind} algorithm: the server offers {theirs}; the SSH algorithm \
                 profile \"{}\" allows {}, but {} blocks {it}",
                blocked.profile,
                blocked.names.join(", "),
                blocked.by
            )
        }
        None => format!(
            "no common {kind} algorithm: the server offers {theirs}; this client offers {}",
            ours.join(", ")
        ),
    }
}

/// Errors from connecting, authenticating and running SSH sessions. Never carries secrets.
#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("invalid connect target `{0}`")]
    InvalidTarget(String),
    /// A wait ran out. `phase` names the connect stage; it is `None` for waits that are not part
    /// of opening a connection (a keepalive, a tunnel channel).
    #[error("connecting to {target} timed out after {timeout:?}{}", phase_note(.phase))]
    Timeout {
        target: String,
        timeout: Duration,
        phase: Option<ConnectPhase>,
    },
    /// The port knock did not run: an invalid sequence or an unresolvable host. Never names a
    /// port.
    #[error("port knock failed: {0}")]
    Knock(String),
    #[error("network error: {0}")]
    Io(#[from] std::io::Error),
    #[error("host key rejected: {0}")]
    HostKeyRejected(Refusal),
    /// The initial key exchange negotiated algorithms the host key policy refuses (missing
    /// strict KEX when it is required, a legacy host key algorithm).
    #[error("key exchange refused: {0}")]
    KexRefused(Refusal),
    /// The server and this client have no algorithm of `kind` in common. `blocked` is what the
    /// profile lists and the server offers but a setting kept out of the offer.
    #[error("{}", no_common_text(*.kind, .ours, .theirs, .blocked.as_deref()))]
    NoCommonAlgo {
        kind: AlgorithmKind,
        ours: Vec<String>,
        theirs: Vec<String>,
        blocked: Option<Box<WithheldAlgorithms>>,
    },
    #[error("ssh protocol error: {0}")]
    Protocol(#[from] russh::Error),
    /// The server hung up or the link dropped during the handshake.
    #[error("ssh protocol error: {0}")]
    HandshakeClosed(russh::Error),
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error("the connection is not authenticated")]
    NotAuthenticated,
    #[error("the server refused the `{0}` channel request")]
    ChannelRequestRefused(&'static str),
    #[error("the server did not answer the `{0}` channel request in time")]
    ChannelRequestTimeout(&'static str),
    #[error("the session channel is closed")]
    ChannelClosed,
    #[error("the connection is closed")]
    Closed,
    /// An [`ExecCapture`](crate::exec::ExecCapture) already has its maximum of concurrent runs.
    #[error("too many commands are running on this connection")]
    ExecBusy,
    #[error("the command did not finish within {after:?}")]
    ExecTimeout { after: Duration },
    #[error(
        "the connection is shared with a port forward manager; authenticate before creating one"
    )]
    HandleShared,
}

impl SshError {
    /// Whether another attempt at opening the connection may succeed where this one failed.
    /// Only meaningful for an error that ended a connect attempt. Sign-in problems (refused,
    /// cancelled, timed out) and policy refusals never are.
    pub fn retryable(&self) -> bool {
        match self {
            SshError::Timeout { phase, .. } => *phase != Some(ConnectPhase::SignIn),
            SshError::Io(err) => TransportError::io_retryable(err),
            SshError::HandshakeClosed(_) => true,
            SshError::InvalidTarget(_)
            | SshError::Knock(_)
            | SshError::HostKeyRejected(_)
            | SshError::KexRefused(_)
            | SshError::NoCommonAlgo { .. }
            | SshError::Protocol(_)
            | SshError::Auth(_)
            | SshError::NotAuthenticated
            | SshError::ChannelRequestRefused(_)
            | SshError::ChannelRequestTimeout(_)
            | SshError::ChannelClosed
            | SshError::Closed
            | SshError::ExecBusy
            | SshError::ExecTimeout { .. }
            | SshError::HandleShared => false,
        }
    }

    /// The setting that refused the connection, when a policy value did.
    pub fn restriction(&self) -> Option<Restriction> {
        match self {
            SshError::HostKeyRejected(refusal) | SshError::KexRefused(refusal) => refusal.by,
            SshError::NoCommonAlgo { blocked, .. } => blocked.as_ref().map(|blocked| blocked.by),
            _ => None,
        }
    }

    /// The transport error for a failure to open the connection, carrying `text` as its message.
    /// `at` is the `host:port` the attempt was made to, when the caller knows it. A failure a
    /// setting is behind carries that setting.
    pub(crate) fn connect_failure(&self, text: String, at: Option<String>) -> TransportError {
        if let Some(by) = self.restriction() {
            let kind = match self {
                SshError::HostKeyRejected(_) => ErrorKind::Untrusted,
                _ => ErrorKind::Connect,
            };
            return TransportError::Restricted { text, kind, by };
        }
        match self {
            SshError::Auth(_) => TransportError::Auth(text),
            SshError::HostKeyRejected(_) => TransportError::Untrusted(text),
            SshError::Io(err) => TransportError::Network {
                text,
                kind: err.kind(),
                at,
            },
            SshError::Timeout { target, phase, .. } if *phase != Some(ConnectPhase::SignIn) => {
                TransportError::Network {
                    text,
                    kind: std::io::ErrorKind::TimedOut,
                    at: at.or_else(|| Some(target.clone())),
                }
            }
            _ if self.retryable() => TransportError::Transient(text),
            _ => TransportError::Connect(text),
        }
    }
}

impl From<SshError> for TransportError {
    fn from(err: SshError) -> Self {
        match err {
            SshError::Io(io) => TransportError::Io(io),
            SshError::Closed | SshError::ChannelClosed => TransportError::Closed,
            SshError::Protocol(_)
            | SshError::ChannelRequestRefused(_)
            | SshError::ChannelRequestTimeout(_)
            | SshError::ExecBusy
            | SshError::ExecTimeout { .. } => TransportError::Protocol(err.to_string()),
            SshError::InvalidTarget(_)
            | SshError::Timeout { .. }
            | SshError::Knock(_)
            | SshError::HostKeyRejected(_)
            | SshError::KexRefused(_)
            | SshError::NoCommonAlgo { .. }
            | SshError::HandshakeClosed(_)
            | SshError::Auth(_)
            | SshError::NotAuthenticated
            | SshError::HandleShared => err.connect_failure(err.to_string(), None),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    fn timeout(phase: Option<ConnectPhase>) -> SshError {
        SshError::Timeout {
            target: "h:22".into(),
            timeout: Duration::from_secs(10),
            phase,
        }
    }

    fn io_error(kind: io::ErrorKind) -> SshError {
        SshError::Io(io::Error::from(kind))
    }

    #[test]
    fn each_error_says_whether_another_attempt_may_help() {
        let retryable = [
            timeout(Some(ConnectPhase::Tcp)),
            timeout(Some(ConnectPhase::Handshake)),
            timeout(None),
            io_error(io::ErrorKind::ConnectionRefused),
            io_error(io::ErrorKind::ConnectionReset),
            io_error(io::ErrorKind::HostUnreachable),
            io_error(io::ErrorKind::Other),
            SshError::HandshakeClosed(russh::Error::Disconnect),
        ];
        for error in retryable {
            assert!(error.retryable(), "{error}");
        }
        let permanent = [
            timeout(Some(ConnectPhase::SignIn)),
            io_error(io::ErrorKind::PermissionDenied),
            io_error(io::ErrorKind::InvalidInput),
            SshError::InvalidTarget("x".into()),
            SshError::Knock("no address".into()),
            SshError::HostKeyRejected("changed".into()),
            SshError::KexRefused("legacy".into()),
            SshError::NoCommonAlgo {
                kind: AlgorithmKind::HostKey,
                ours: vec!["ssh-ed25519".into()],
                theirs: vec!["ssh-rsa".into()],
                blocked: None,
            },
            SshError::Protocol(russh::Error::Kex),
            SshError::Auth(AuthError::Cancelled),
            SshError::Auth(AuthError::Exhausted { attempts: vec![] }),
            SshError::NotAuthenticated,
            SshError::ChannelRequestRefused("pty-req"),
            SshError::ChannelRequestTimeout("shell"),
            SshError::ChannelClosed,
            SshError::Closed,
            SshError::ExecBusy,
            SshError::ExecTimeout {
                after: Duration::from_secs(1),
            },
            SshError::HandleShared,
        ];
        for error in permanent {
            assert!(!error.retryable(), "{error}");
        }
    }

    #[test]
    fn a_timeout_names_its_phase_and_keeps_the_literal_the_app_matches() {
        for (phase, note) in [
            (ConnectPhase::Tcp, "opening the connection"),
            (ConnectPhase::Handshake, "waiting for the server's greeting"),
            (ConnectPhase::SignIn, "waiting for the sign-in to finish"),
        ] {
            assert_eq!(
                timeout(Some(phase)).to_string(),
                format!("connecting to h:22 timed out after 10s ({note})")
            );
        }
        assert_eq!(
            timeout(None).to_string(),
            "connecting to h:22 timed out after 10s"
        );
    }

    #[test]
    fn maps_onto_transport_error_kinds() {
        let kind = |error: SshError| TransportError::from(error).kind();
        assert_eq!(kind(timeout(Some(ConnectPhase::Tcp))), ErrorKind::Connect);
        assert_eq!(
            kind(timeout(Some(ConnectPhase::SignIn))),
            ErrorKind::Connect
        );
        assert_eq!(
            kind(SshError::HostKeyRejected("x".into())),
            ErrorKind::Untrusted
        );
        assert_eq!(kind(SshError::Auth(AuthError::Cancelled)), ErrorKind::Auth);
        assert_eq!(kind(SshError::KexRefused("x".into())), ErrorKind::Connect);
        assert_eq!(
            kind(SshError::ChannelRequestRefused("pty-req")),
            ErrorKind::Protocol
        );
        assert_eq!(
            kind(SshError::Knock("no address".into())),
            ErrorKind::Connect
        );
        assert_eq!(
            kind(SshError::HandshakeClosed(russh::Error::HUP)),
            ErrorKind::Connect
        );
        assert!(matches!(
            TransportError::from(SshError::Closed),
            TransportError::Closed
        ));
    }

    #[test]
    fn a_failure_a_setting_is_behind_carries_the_setting_to_the_transport_error() {
        use transitus_proto::restriction::RestrictedSetting;

        let user = Restriction::user(RestrictedSetting::LegacyHostKeys);
        let admin = Restriction::admin(RestrictedSetting::ConfirmNewHosts);
        let blocked = SshError::NoCommonAlgo {
            kind: AlgorithmKind::HostKey,
            ours: vec!["ssh-ed25519".into()],
            theirs: vec!["ssh-rsa".into()],
            blocked: Some(Box::new(WithheldAlgorithms {
                kind: AlgorithmKind::HostKey,
                names: vec!["ssh-rsa".into()],
                profile: "Legacy network gear".into(),
                by: user,
            })),
        };
        let text = blocked.to_string();
        let error = TransportError::from(blocked);
        assert_eq!(error.restriction(), Some(user));
        assert_eq!(error.kind(), ErrorKind::Connect);
        assert!(!error.retryable());
        assert_eq!(error.to_string(), format!("connect failed: {text}"));

        let untrusted = TransportError::from(SshError::HostKeyRejected(Refusal::new(
            "unknown",
            Some(admin),
        )));
        assert_eq!(untrusted.restriction(), Some(admin));
        assert_eq!(untrusted.kind(), ErrorKind::Untrusted);

        let plain = TransportError::from(SshError::KexRefused("x".into()));
        assert_eq!(plain.restriction(), None);
        assert!(matches!(plain, TransportError::Connect(_)));
    }

    #[test]
    fn the_transport_error_carries_retryability_and_keeps_the_text() {
        assert!(TransportError::from(io_error(io::ErrorKind::ConnectionRefused)).retryable());
        assert!(TransportError::from(timeout(Some(ConnectPhase::Tcp))).retryable());
        let sign_in = TransportError::from(timeout(Some(ConnectPhase::SignIn)));
        assert!(!sign_in.retryable());
        assert!(sign_in.to_string().contains("timed out after"));
        let auth = TransportError::from(SshError::Auth(AuthError::Cancelled));
        assert!(!auth.retryable());
        assert_eq!(
            auth.to_string(),
            "connect failed: authentication was cancelled by the user"
        );
        assert!(!TransportError::from(SshError::HostKeyRejected("x".into())).retryable());
        assert!(TransportError::from(SshError::HandshakeClosed(russh::Error::HUP)).retryable());
    }
}
