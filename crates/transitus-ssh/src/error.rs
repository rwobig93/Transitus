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

/// The name RFC 4253 section 11.1 gives a disconnect reason code.
fn disconnect_code_name(code: u32) -> Option<&'static str> {
    Some(match code {
        1 => "host not allowed to connect",
        2 => "protocol error",
        3 => "key exchange failed",
        5 => "MAC error",
        6 => "compression error",
        7 => "service not available",
        8 => "protocol version not supported",
        9 => "host key not verifiable",
        10 => "connection lost",
        11 => "by application",
        12 => "too many connections",
        13 => "auth cancelled by user",
        14 => "no more auth methods available",
        15 => "illegal user name",
        _ => return None,
    })
}

/// Longest server message kept in the error text.
const DISCONNECT_MESSAGE_CHARS: usize = 300;

/// `the server closed the connection during sign-in: disconnect 2 (protocol error): <message>`;
/// the code part is left out when the server sent none. The message is the server's own, so
/// control characters are dropped and its length is capped.
fn disconnect_text(
    phase: ConnectPhase,
    code: Option<u32>,
    description: &str,
    banner: Option<&str>,
) -> String {
    let during = match phase {
        ConnectPhase::SignIn => "sign-in",
        ConnectPhase::Handshake | ConnectPhase::Tcp => "the handshake",
    };
    let message: String = description
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(DISCONNECT_MESSAGE_CHARS)
        .collect();
    let message = message.trim();
    let code = code.map(|code| match disconnect_code_name(code) {
        Some(name) => format!("disconnect {code} ({name})"),
        None => format!("disconnect {code}"),
    });
    let tail = match (code, message.is_empty()) {
        (Some(code), false) => format!(": {code}: {message}"),
        (Some(code), true) => format!(": {code}"),
        (None, false) => format!(": {message}"),
        (None, true) => String::new(),
    };
    let text = format!("the server closed the connection during {during}{tail}");
    // The banner leads, as OpenSSH prints it before the failure.
    match banner
        .map(sanitised_banner)
        .filter(|banner| !banner.is_empty())
    {
        Some(banner) => format!("server banner: {banner}\n{text}"),
        None => text,
    }
}

/// The server's banner as one line without control characters, capped at
/// [`DISCONNECT_MESSAGE_CHARS`].
fn sanitised_banner(banner: &str) -> String {
    let line: String = banner
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(DISCONNECT_MESSAGE_CHARS)
        .collect();
    line.split_whitespace().collect::<Vec<_>>().join(" ")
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
    /// The server sent `SSH_MSG_DISCONNECT` while the connection was being opened. `phase` is
    /// [`ConnectPhase::Handshake`] or [`ConnectPhase::SignIn`].
    #[error("{}", disconnect_text(*.phase, *.code, .description, .banner.as_deref()))]
    ServerDisconnected {
        code: Option<u32>,
        description: String,
        phase: ConnectPhase,
        /// The last pre-authentication banner the server sent, raw; bounded when shown.
        banner: Option<String>,
    },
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
            SshError::ServerDisconnected { phase, .. } => *phase != ConnectPhase::SignIn,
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
            SshError::ServerDisconnected {
                phase: ConnectPhase::SignIn,
                ..
            } => TransportError::Auth(text),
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
            | SshError::ServerDisconnected { .. }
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
    fn a_server_disconnect_names_the_phase_code_and_message() {
        let sign_in = SshError::ServerDisconnected {
            code: Some(2),
            description: "Too many authentication failures".into(),
            phase: ConnectPhase::SignIn,
            banner: None,
        };
        assert_eq!(
            sign_in.to_string(),
            "the server closed the connection during sign-in: disconnect 2 (protocol error): \
             Too many authentication failures"
        );
        assert!(!sign_in.retryable());
        let transport = TransportError::from(sign_in);
        assert_eq!(transport.kind(), ErrorKind::Auth);
        assert!(!transport.retryable());

        let handshake = SshError::ServerDisconnected {
            code: Some(99),
            description: "a\u{1b}[2Jb\n".into(),
            phase: ConnectPhase::Handshake,
            banner: None,
        };
        assert_eq!(
            handshake.to_string(),
            "the server closed the connection during the handshake: disconnect 99: a [2Jb"
        );
        assert!(handshake.retryable());
        assert_eq!(TransportError::from(handshake).kind(), ErrorKind::Connect);

        let bare = SshError::ServerDisconnected {
            code: None,
            description: String::new(),
            phase: ConnectPhase::SignIn,
            banner: None,
        };
        assert_eq!(
            bare.to_string(),
            "the server closed the connection during sign-in"
        );
    }

    #[test]
    fn a_banner_leads_the_disconnect_text_sanitised_and_capped() {
        let with = |banner: &str| SshError::ServerDisconnected {
            code: Some(2),
            description: "bye".into(),
            phase: ConnectPhase::SignIn,
            banner: Some(banner.to_owned()),
        };
        assert_eq!(
            with("Authorised\u{1b}[2J use only\r\n").to_string(),
            "server banner: Authorised [2J use only\n\
             the server closed the connection during sign-in: disconnect 2 (protocol error): bye"
        );
        let long = with(&"x".repeat(5000)).to_string();
        let banner_line = long.lines().next().unwrap();
        assert_eq!(
            banner_line.chars().count(),
            "server banner: ".len() + DISCONNECT_MESSAGE_CHARS
        );
        assert!(!with(" \n ").to_string().contains("server banner"));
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
