//! Crate-level error type and its mapping onto `transitus_proto`'s [`TransportError`].

use std::time::Duration;

use transitus_proto::transport::TransportError;

use crate::auth::AuthError;

/// Errors from connecting, authenticating and running SSH sessions. Never carries secrets.
#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("invalid connect target `{0}`")]
    InvalidTarget(String),
    #[error("connecting to {target} timed out after {timeout:?}")]
    Timeout { target: String, timeout: Duration },
    /// The port knock did not run: an invalid sequence or an unresolvable host. Never names a
    /// port.
    #[error("port knock failed: {0}")]
    Knock(String),
    #[error("network error: {0}")]
    Io(#[from] std::io::Error),
    #[error("host key rejected: {0}")]
    HostKeyRejected(String),
    /// The initial key exchange negotiated algorithms the host key policy refuses (missing
    /// strict KEX when it is required, a legacy host key algorithm).
    #[error("key exchange refused: {0}")]
    KexRefused(String),
    #[error("ssh protocol error: {0}")]
    Protocol(#[from] russh::Error),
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
            | SshError::Auth(_)
            | SshError::NotAuthenticated
            | SshError::HandleShared => TransportError::Connect(err.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use transitus_proto::transport::ErrorKind;

    use super::*;

    #[test]
    fn maps_onto_transport_error_kinds() {
        let timeout = SshError::Timeout {
            target: "h:22".into(),
            timeout: Duration::from_secs(1),
        };
        assert_eq!(TransportError::from(timeout).kind(), ErrorKind::Connect);
        assert_eq!(
            TransportError::from(SshError::HostKeyRejected("x".into())).kind(),
            ErrorKind::Connect
        );
        assert_eq!(
            TransportError::from(SshError::Auth(AuthError::Cancelled)).kind(),
            ErrorKind::Connect
        );
        assert_eq!(
            TransportError::from(SshError::ChannelRequestRefused("pty-req")).kind(),
            ErrorKind::Protocol
        );
        assert_eq!(
            TransportError::from(SshError::Knock("no address".into())).kind(),
            ErrorKind::Connect
        );
        assert!(matches!(
            TransportError::from(SshError::Closed),
            TransportError::Closed
        ));
    }
}
