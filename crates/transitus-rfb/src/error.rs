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
