//! [`FtpError`] and how it reaches the shared file layer ([`SftpError`]) and the transfer queue.

use std::io;

use transitus_core::model::FtpConfigError;
use transitus_proto::transport::TransportError;
use transitus_ssh::jump::ChainError;
use transitus_ssh::sftp::SftpError;
use transitus_ssh::transfer::paths::display_safe;

use crate::listing::ListingError;
use crate::reply::{Reply, ReplyError};
use crate::tls::UntrustedCertificate;

/// Errors from FTP connections and operations. Server-supplied text in them has control
/// characters replaced, so they are safe to show.
#[derive(Debug, thiserror::Error)]
pub enum FtpError {
    #[error(transparent)]
    Config(#[from] FtpConfigError),
    /// A line break in a password would end the `PASS` command and start another one.
    #[error("the password contains a line break")]
    PasswordControl,
    /// A path or argument with a line break would smuggle a second command.
    #[error("`{0}` contains a line break or NUL and cannot be sent")]
    LineBreak(String),
    #[error("cannot connect to {endpoint}: {source}")]
    Connect {
        endpoint: String,
        #[source]
        source: io::Error,
    },
    #[error("connection error: {0}")]
    Io(#[from] io::Error),
    #[error("the server did not answer in time ({stage})")]
    Timeout {
        stage: &'static str,
        /// The `host:port` being connected to, when the timeout is part of a connect.
        endpoint: Option<String>,
    },
    #[error("the server closed the connection")]
    Closed,
    #[error("TLS: {0}")]
    Tls(String),
    #[error("the server certificate is not trusted")]
    Untrusted(Box<UntrustedCertificate>),
    #[error("the server certificate was rejected")]
    CertificateRejected,
    #[error("the certificate question was not answered in time")]
    CertificatePromptTimedOut,
    #[error("certificate pins: {0}")]
    Pins(String),
    #[error("sign-in failed: {0}")]
    Login(String),
    /// Explicit FTPS was asked for and the server refused `AUTH TLS`; there is no fallback to
    /// an unencrypted sign-in.
    #[error("the server refused TLS: {0}")]
    TlsRefused(String),
    #[error("the server replied {code} {text}")]
    Reply { code: u16, text: String },
    #[error("ftp: {0}")]
    Protocol(String),
    #[error("this server does not support {0}")]
    Unsupported(&'static str),
    #[error("active mode needs a direct connection; use passive mode through a proxy")]
    ActiveNeedsDirect,
    #[error(transparent)]
    Listing(#[from] ListingError),
    #[error("`{0}` already exists")]
    Exists(String),
}

impl FtpError {
    pub(crate) fn reply(reply: &Reply) -> Self {
        Self::Reply {
            code: reply.code,
            text: reply.text(),
        }
    }

    /// The server certificate was not trusted: unknown or changed with no one to vouch for it,
    /// rejected by the user, or the question went unanswered.
    pub fn is_untrusted(&self) -> bool {
        matches!(
            self,
            Self::Untrusted(_) | Self::CertificateRejected | Self::CertificatePromptTimedOut
        )
    }

    /// The server refused the user name or password (ask for other credentials).
    pub fn is_auth(&self) -> bool {
        matches!(self, Self::Login(_))
    }

    /// Whether another attempt at opening the session may succeed where this one failed: the
    /// server could not be reached, timed out or hung up. A refused sign-in, a certificate or
    /// TLS problem and a hop of a chain that refused the sign-in or host key never are.
    pub fn retryable(&self) -> bool {
        match self {
            Self::Connect { source, .. } | Self::Io(source) => {
                match source
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<ChainError>())
                {
                    Some(chain) => chain.retryable(),
                    None => TransportError::io_retryable(source),
                }
            }
            Self::Timeout { .. } | Self::Closed => true,
            _ => false,
        }
    }

    /// The kind of I/O error behind a failure to reach the server, when there is one. For a
    /// hop of a chain that failed it is the hop's kind, when the hop has one.
    pub fn io_kind(&self) -> Option<io::ErrorKind> {
        match self {
            Self::Connect { source, .. } | Self::Io(source) => match Self::chain_error(source) {
                Some(chain) => chain.io_kind(),
                None => Some(source.kind()),
            },
            Self::Timeout { .. } => Some(io::ErrorKind::TimedOut),
            _ => None,
        }
    }

    /// The `host:port` a failed connect was made to; the hop that failed when a chain's did,
    /// none when that hop is not known.
    pub fn failed_at(&self) -> Option<&str> {
        match self {
            Self::Connect { endpoint, source } => match Self::chain_error(source) {
                Some(chain) => chain.failed_at(),
                None => Some(endpoint),
            },
            Self::Timeout { endpoint, .. } => endpoint.as_deref(),
            _ => None,
        }
    }

    /// The chain error `source` carries: a hop of the route failed.
    fn chain_error(source: &io::Error) -> Option<&ChainError> {
        source.get_ref()?.downcast_ref()
    }

    /// A timeout of `stage` of the work with the server.
    pub(crate) fn timeout(stage: &'static str) -> Self {
        Self::Timeout {
            stage,
            endpoint: None,
        }
    }

    /// This error with the `endpoint` a timeout belongs to, when it is one that has none yet.
    pub(crate) fn at_endpoint(self, at: &str) -> Self {
        match self {
            Self::Timeout {
                stage,
                endpoint: None,
            } => Self::Timeout {
                stage,
                endpoint: Some(at.to_owned()),
            },
            other => other,
        }
    }

    /// Whether a failed new sign-in means the server is gone for this session: it cannot be
    /// reached, or it refuses the credentials (the session cannot recover without new ones).
    /// Certificate and TLS errors are not included: the server answered.
    pub(crate) fn is_connection_lost(&self) -> bool {
        matches!(
            self,
            Self::Connect { .. }
                | Self::Io(_)
                | Self::Timeout { .. }
                | Self::Closed
                | Self::Login(_)
        )
    }

    /// Whether the control connection is still in a known state after this error; if not it is
    /// closed instead of reused. After a `421` reply the server closes it.
    pub(crate) fn keeps_connection(&self) -> bool {
        match self {
            Self::Reply { code, .. } => *code != 421,
            Self::Unsupported(_) | Self::LineBreak(_) | Self::Exists(_) => true,
            _ => false,
        }
    }
}

impl From<ReplyError> for FtpError {
    fn from(err: ReplyError) -> Self {
        Self::Protocol(err.to_string())
    }
}

impl From<FtpError> for SftpError {
    fn from(err: FtpError) -> Self {
        match err {
            FtpError::Io(err) => Self::Io(err),
            FtpError::Unsupported(what) => Self::Unsupported(what),
            FtpError::Exists(path) => Self::Exists(path),
            other => Self::Protocol(display_safe(&other.to_string())),
        }
    }
}

impl From<FtpError> for io::Error {
    fn from(err: FtpError) -> Self {
        match err {
            FtpError::Io(err) => err,
            other => io::Error::other(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use transitus_ssh::auth::AuthError;
    use transitus_ssh::error::SshError;
    use transitus_ssh::jump::HopFailure;

    use super::*;

    fn connect(source: io::Error) -> FtpError {
        FtpError::Connect {
            endpoint: "h:21".into(),
            source,
        }
    }

    fn through_chain(failure: HopFailure) -> FtpError {
        connect(io::Error::other(ChainError::Hop {
            index: 0,
            endpoint: "jump:22".into(),
            source: Box::new(failure),
        }))
    }

    #[test]
    fn a_failure_to_reach_the_server_carries_its_io_kind_and_endpoint() {
        let refused = connect(io::ErrorKind::ConnectionRefused.into());
        assert_eq!(refused.io_kind(), Some(io::ErrorKind::ConnectionRefused));
        assert_eq!(refused.failed_at(), Some("h:21"));
        assert_eq!(
            FtpError::timeout("login").io_kind(),
            Some(io::ErrorKind::TimedOut)
        );
        assert_eq!(FtpError::timeout("login").failed_at(), None);
        let timed_out = FtpError::timeout("connecting").at_endpoint("h:21");
        assert_eq!(timed_out.failed_at(), Some("h:21"));
        let kept = timed_out.at_endpoint("other:1");
        assert_eq!(kept.failed_at(), Some("h:21"), "the first endpoint stays");

        let hop = through_chain(HopFailure::Timeout(Duration::from_secs(1)));
        assert_eq!(hop.io_kind(), Some(io::ErrorKind::TimedOut));
        assert_eq!(
            hop.failed_at(),
            Some("jump:22"),
            "the hop failed, not the server"
        );
        let refused = through_chain(HopFailure::Io(io::ErrorKind::ConnectionRefused.into()));
        assert_eq!(refused.io_kind(), Some(io::ErrorKind::ConnectionRefused));
        let sign_in = through_chain(HopFailure::Ssh(SshError::Auth(AuthError::Cancelled)));
        assert_eq!((sign_in.io_kind(), sign_in.failed_at()), (None, None));
        assert_eq!(FtpError::Login("530".into()).io_kind(), None);
    }

    #[test]
    fn only_a_certificate_problem_is_untrusted() {
        for untrusted in [
            FtpError::CertificateRejected,
            FtpError::CertificatePromptTimedOut,
        ] {
            assert!(untrusted.is_untrusted(), "{untrusted}");
        }
        for other in [FtpError::Tls("bad".into()), FtpError::Login("530".into())] {
            assert!(!other.is_untrusted(), "{other}");
        }
    }

    #[test]
    fn only_a_server_that_could_not_be_reached_is_tried_again() {
        for retryable in [
            connect(io::ErrorKind::ConnectionRefused.into()),
            FtpError::Io(io::ErrorKind::ConnectionReset.into()),
            FtpError::timeout("connecting"),
            FtpError::Closed,
            through_chain(HopFailure::Timeout(Duration::from_secs(1))),
        ] {
            assert!(retryable.retryable(), "{retryable}");
        }
        for permanent in [
            FtpError::Login("530 no".into()),
            FtpError::CertificateRejected,
            FtpError::Tls("bad".into()),
            FtpError::TlsRefused("502".into()),
            connect(io::ErrorKind::PermissionDenied.into()),
            through_chain(HopFailure::Ssh(SshError::Auth(AuthError::Cancelled))),
            connect(io::Error::other(ChainError::TooManyHops { limit: 1 })),
        ] {
            assert!(!permanent.retryable(), "{permanent}");
        }
    }
}
