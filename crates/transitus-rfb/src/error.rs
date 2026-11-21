//! Error types for the RFB protocol engine.
//!
//! Every parsing path in this crate returns [`RfbError`] instead of
//! panicking: malformed or hostile input from a remote server is an
//! expected, recoverable condition here, never a programming bug that
//! should abort the process.

/// Errors that can occur while negotiating or driving an RFB/VNC session.
#[derive(Debug, thiserror::Error)]
pub enum RfbError {
    /// The transport returned an I/O error (including unexpected EOF).
    #[error("rfb transport I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The server's initial version line was not a well-formed
    /// `RFB xxx.yyy\n` greeting (RFC 6143 section 7.1.1).
    #[error("malformed RFB version string: {0:?}")]
    MalformedVersion([u8; 12]),

    /// The server advertised a protocol version this crate does not speak.
    #[error("unsupported RFB protocol version {major}.{minor}")]
    UnsupportedVersion { major: u16, minor: u16 },

    /// A handshake/session method was called out of order relative to the
    /// state machine's valid transitions.
    #[error("invalid RFB handshake transition: {0}")]
    InvalidTransition(&'static str),

    /// The server did not offer any security type this client has
    /// registered support for.
    #[error("{}", no_common_security_text(.offered, .left_out))]
    NoCommonSecurityType {
        /// The security-type ids the server offered.
        offered: Vec<u8>,
        /// Why each offered type was left out of the choice, when the negotiator knows.
        left_out: Vec<LeftOut>,
    },

    /// The server's security handshake (type selection or `SecurityResult`)
    /// failed.
    #[error("RFB security handshake failed: {0}")]
    SecurityHandshakeFailed(String),

    /// The server only offers authentication that needs a password and none was given.
    #[error("{}", RfbError::CREDENTIALS_REQUIRED_TEXT)]
    CredentialsRequired,

    /// A security-type-specific authentication exchange (e.g. VNC auth's
    /// DES challenge-response) failed or received malformed data.
    #[error("VNC authentication error: {0}")]
    Authentication(String),

    /// The server's TLS certificate or RA2 public key was not trusted: changed from the
    /// pinned fingerprint, rejected by the user, or unknown with no one to confirm it.
    #[error("untrusted server identity: {0}")]
    UntrustedServer(Box<crate::security::UntrustedServer>),

    /// A server whose TLS certificate or RA2 key is pinned offered only security types that do
    /// not check that identity (a possible downgrade), under a negotiation that guards against
    /// it.
    #[error("the server no longer offers secure authentication")]
    DowngradeRefused,

    /// The user did not agree to send the password over a security type that does not check
    /// the server's identity.
    #[error("the password was not sent: the server does not prove its identity")]
    PasswordWithheld,

    /// A `FramebufferUpdate` rectangle used an encoding with no registered
    /// decoder.
    #[error("no decoder registered for encoding {0}")]
    UnregisteredEncoding(i32),

    /// The connect did not finish within the connect timeout.
    #[error("connecting timed out after {} s", .0.as_secs())]
    TimedOut(std::time::Duration),

    /// A generic malformed-message error carrying a human-readable reason,
    /// used for wire-format violations not covered by a more specific
    /// variant (oversized length-prefixed fields, truncated fixed-size
    /// structures interpreted as invalid, etc).
    #[error("malformed RFB message: {0}")]
    Protocol(String),
}

impl RfbError {
    /// The text of [`RfbError::CredentialsRequired`]: a closed link carries errors as text, so
    /// an owner that wants to ask for the password compares against this.
    pub const CREDENTIALS_REQUIRED_TEXT: &'static str = "the server needs a password";

    /// One short sentence for the user; the full text is the [`Display`](std::fmt::Display) of
    /// the error, kept as its detail.
    pub fn summary(&self) -> &'static str {
        match self {
            Self::Io(_) => "Connection lost",
            Self::TimedOut(_) => "Connecting timed out",
            Self::UntrustedServer(_) => "Server identity not trusted",
            Self::DowngradeRefused => "Secure authentication not offered",
            Self::PasswordWithheld => "Password not sent",
            Self::Authentication(_) | Self::SecurityHandshakeFailed(_) => "Sign-in failed",
            Self::CredentialsRequired => "A password is needed",
            Self::NoCommonSecurityType { .. } => "No supported security type",
            Self::MalformedVersion(_)
            | Self::UnsupportedVersion { .. }
            | Self::InvalidTransition(_)
            | Self::UnregisteredEncoding(_)
            | Self::Protocol(_) => "Server sent something unexpected",
        }
    }

    /// What kind of trouble the error is.
    pub fn kind(&self) -> FailureKind {
        match self {
            Self::Io(_) => FailureKind::Transport,
            Self::TimedOut(_) => FailureKind::TimedOut,
            Self::UntrustedServer(_) | Self::DowngradeRefused | Self::PasswordWithheld => {
                FailureKind::Untrusted
            }
            Self::Authentication(_) | Self::SecurityHandshakeFailed(_) => FailureKind::SignIn,
            Self::CredentialsRequired => FailureKind::CredentialsRequired,
            Self::NoCommonSecurityType { .. }
            | Self::MalformedVersion(_)
            | Self::UnsupportedVersion { .. }
            | Self::InvalidTransition(_)
            | Self::UnregisteredEncoding(_)
            | Self::Protocol(_) => FailureKind::Protocol,
        }
    }

    /// The kind of I/O error behind a transport failure.
    pub fn io_kind(&self) -> Option<std::io::ErrorKind> {
        match self {
            Self::Io(error) => Some(error.kind()),
            Self::TimedOut(_) => Some(std::io::ErrorKind::TimedOut),
            _ => None,
        }
    }

    /// The `host:port` a failed connect went to when the dialer says: the jump host that
    /// refused. A direct connect carries none.
    pub fn failed_at(&self) -> Option<&str> {
        match self {
            Self::Io(error) => {
                transitus_proto::transport::TransportError::in_io(error)?.failed_at()
            }
            _ => None,
        }
    }
}

/// What kind of trouble ended a connection, for an owner that words it for the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    /// The transport failed: the connect, or a link that was up.
    Transport,
    /// A connect did not finish in time.
    TimedOut,
    /// The server's identity was not trusted.
    Untrusted,
    /// The server refused the sign-in.
    SignIn,
    /// The server needs a password and none was given.
    CredentialsRequired,
    /// The server said something this client cannot work with.
    Protocol,
    /// The owner ended the reconnects with its own reason.
    Stopped,
}

/// How a connection reports why it went down: the kind, one short sentence for the user and
/// the whole error text for a detail view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RfbFailure {
    pub kind: FailureKind,
    /// One short sentence, free of the error chain.
    pub summary: String,
    /// The error as it came (its `Display`).
    pub detail: String,
}

impl RfbFailure {
    /// The failure of `error`; `connected` tells a transport error of a link that was up from
    /// one of a connect that never came up.
    pub fn of(error: &RfbError, connected: bool) -> Self {
        let summary = match error {
            RfbError::Io(_) if !connected => "Could not connect",
            _ => error.summary(),
        };
        Self {
            kind: error.kind(),
            summary: summary.to_owned(),
            detail: error.to_string(),
        }
    }

    /// A message that is its own summary, such as the reason an owner ends the reconnects.
    pub fn message(kind: FailureKind, text: impl Into<String>) -> Self {
        let text = text.into();
        Self {
            kind,
            summary: text.clone(),
            detail: text,
        }
    }

    /// The same failure with `detail` as its text.
    pub fn with_detail(mut self, detail: String) -> Self {
        self.detail = detail;
        self
    }
}

impl std::fmt::Display for RfbFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

/// Why the client left a security type the server offered out of its choice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeftOutBecause {
    /// The session's security type setting does not include it.
    NotSelected,
    /// It needs a password and the session has none.
    NoPassword,
    /// It needs a user name and a password and the session lacks one of them.
    NoLogin,
    /// This client does not implement it.
    Unsupported,
}

/// One offered security type the client did not choose, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeftOut {
    pub id: u8,
    pub because: LeftOutBecause,
}

impl std::fmt::Display for LeftOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match crate::security::security_type_name(self.id) {
            Some(name) => write!(f, "{name} ({})", self.id)?,
            None => write!(f, "type {}", self.id)?,
        }
        f.write_str(match self.because {
            LeftOutBecause::NotSelected => " is not the session's security type",
            LeftOutBecause::NoPassword => " needs a password the session does not have",
            LeftOutBecause::NoLogin => {
                " needs a user name and a password, and the session does not have both"
            }
            LeftOutBecause::Unsupported => " is not supported",
        })
    }
}

fn no_common_security_text(offered: &[u8], left_out: &[LeftOut]) -> String {
    if left_out.is_empty() {
        return format!("server offered no security type this client supports: {offered:?}");
    }
    let reasons: Vec<String> = left_out.iter().map(ToString::to_string).collect();
    format!(
        "server offered no security type this client can use: {}",
        reasons.join("; ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn every_error() -> Vec<RfbError> {
        use crate::security::{
            Fingerprint, IdentityKind, PresentedIdentity, UntrustedReason, UntrustedServer,
        };
        let raw = "[io @ src/x.rs:9] os error 10061";
        vec![
            RfbError::Io(std::io::Error::other(raw)),
            RfbError::TimedOut(std::time::Duration::from_secs(30)),
            RfbError::UntrustedServer(Box::new(UntrustedServer {
                identity: PresentedIdentity {
                    host: "kvm".into(),
                    port: 5901,
                    kind: IdentityKind::TlsCertificate,
                    fingerprint: Fingerprint::of(b"cert"),
                    display_fingerprint: "ab:cd".into(),
                    chain_error: None,
                },
                reason: UntrustedReason::PromptTimedOut,
            })),
            RfbError::DowngradeRefused,
            RfbError::PasswordWithheld,
            RfbError::SecurityHandshakeFailed(raw.into()),
            RfbError::CredentialsRequired,
            RfbError::Authentication(raw.into()),
            RfbError::MalformedVersion([0; 12]),
            RfbError::UnsupportedVersion { major: 4, minor: 0 },
            RfbError::InvalidTransition("init"),
            RfbError::NoCommonSecurityType {
                offered: vec![99],
                left_out: Vec::new(),
            },
            RfbError::UnregisteredEncoding(42),
            RfbError::Protocol(raw.into()),
        ]
    }

    #[test]
    fn every_kind_has_a_short_plain_summary_apart_from_its_detail() {
        for error in every_error() {
            for connected in [false, true] {
                let failure = RfbFailure::of(&error, connected);
                let summary = &failure.summary;
                assert!(!summary.is_empty() && summary.len() <= 40, "{summary}");
                assert!(!summary.contains('['), "{summary}");
                assert!(!summary.contains("os error"), "{summary}");
                assert_eq!(failure.detail, error.to_string());
                assert_eq!(failure.kind, error.kind());
            }
        }
    }

    #[test]
    fn a_transport_error_is_a_failed_connect_until_the_link_has_been_up() {
        let error = RfbError::Io(std::io::ErrorKind::ConnectionRefused.into());
        assert_eq!(RfbFailure::of(&error, false).summary, "Could not connect");
        assert_eq!(RfbFailure::of(&error, true).summary, "Connection lost");
    }

    #[test]
    fn kinds_follow_what_the_user_can_do_about_them() {
        let kinds: Vec<_> = every_error().iter().map(RfbError::kind).collect();
        assert_eq!(
            kinds,
            [
                FailureKind::Transport,
                FailureKind::TimedOut,
                FailureKind::Untrusted,
                FailureKind::Untrusted,
                FailureKind::Untrusted,
                FailureKind::SignIn,
                FailureKind::CredentialsRequired,
                FailureKind::SignIn,
                FailureKind::Protocol,
                FailureKind::Protocol,
                FailureKind::Protocol,
                FailureKind::Protocol,
                FailureKind::Protocol,
                FailureKind::Protocol,
            ]
        );
    }
}
