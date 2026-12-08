//! What brought a connection down, in terms a user can act on ([`FailureCause`]).
//!
//! An SSH session that ended reports it typed ([`SessionEnd`]); every other failure reaches the
//! app as the error's text, so [`FailureCause::of_text`] reads it: the platform's OS error
//! number first (the words of an OS message follow the system language, its number does not),
//! then the wording of the errors the protocol crates raise themselves. A failure a setting is
//! behind arrives typed ([`FailureCause::BlockedBy`]) and is never read from its text.

use std::io;

use transitus_proto::restriction::Restriction;
use transitus_ssh::{EndCause, SessionEnd};

use crate::strings;
use crate::widgets::failure_panel::says_timed_out;

/// Windows Sockets codes of a failed host name lookup (`WSAHOST_NOT_FOUND`, `WSATRY_AGAIN`,
/// `WSANO_DATA`); `io::ErrorKind` has no kind for them.
const NAME_LOOKUP_CODES: [i32; 3] = [11001, 11002, 11004];

/// Wording of a failed host name lookup on the platforms that report it as plain text.
const NAME_LOOKUP_WORDS: [&str; 5] = [
    "failed to lookup address information",
    "name or service not known",
    "nodename nor servname provided",
    "no address associated with hostname",
    "temporary failure in name resolution",
];

/// Wording of a peer that ended the stream.
const PEER_CLOSED_WORDS: [&str; 6] = [
    "early eof",
    "failed to fill whole buffer",
    "unexpected end of file",
    "the server closed the connection",
    "connection closed by the remote",
    "ssh protocol error: disconnected",
];

/// Wording of a refused sign-in.
const SIGN_IN_WORDS: [&str; 3] = [
    "no authentication method succeeded",
    "sign-in failed",
    "the server replied 530",
];

/// Wording of a serial port that another program uses or that refused to open.
const SERIAL_BUSY_WORDS: [&str; 3] = [
    "already be in use",
    "resource busy",
    "access denied opening",
];

/// Wording of a serial port the account may not open (Linux).
const SERIAL_PERMISSION_WORDS: [&str; 1] = ["permission denied opening"];

/// Start of the text of a local shell that did not start.
const SHELL_START_TEXTS: [&str; 2] = [
    "could not start ",
    "local shells are not supported on this platform",
];

/// The machine and port a connect failed at: the destination, or a jump host on the way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    /// Reads `host:port`, `[v6]:port` included.
    pub fn parse(at: &str) -> Option<Self> {
        let (host, port) = at.rsplit_once(':')?;
        Some(Self {
            host: host.trim_matches(['[', ']']).to_owned(),
            port: port.parse().ok()?,
        })
    }
}

/// Why a session or connect attempt ended, as far as its error says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FailureCause {
    /// The server closed the stream without saying why (a restart, a crash).
    PeerClosed,
    /// The link was reset or aborted.
    Reset,
    /// Nothing listens on the port.
    Refused,
    /// The host name has no address.
    NameNotFound,
    /// There is no route to the host.
    Unreachable,
    /// The server did not answer in time.
    TimedOut,
    SignInFailed,
    HostKeyRejected,
    /// The server certificate was not trusted: unknown or changed, rejected or never answered.
    CertificateUntrusted,
    /// The server ended the session and said why (possibly nothing).
    ServerDisconnected(String),
    /// The server ended the connection while signing in and said why (possibly nothing).
    SignInDisconnected(String),
    /// An established connection stopped answering.
    Unresponsive,
    /// An established connection ended and nothing says how.
    Lost,
    /// A setting refused the connection; the user or the administrator has to change it.
    BlockedBy(Restriction),
    /// The server sent something the SSH layer could not use.
    ProtocolError,
    /// The server and this app share no key exchange, cipher, host key or MAC algorithm.
    NoCommonAlgorithm,
    /// The server missed as many keepalive checks as the session allows.
    KeepaliveLimit,
    /// The session could not be started at all (bad configuration, no runtime).
    NotStarted,
    /// The TLS part of an FTP connection failed or the server refused TLS.
    TlsFailed,
    /// The serial port is in use by another program or refused access.
    SerialBusy,
    /// The account may not open the serial port (Linux group membership).
    SerialPermission,
    /// The serial port does not exist, for instance because the device is unplugged.
    SerialMissing,
    /// The local shell program did not start.
    ShellFailedToStart,
    /// The server refused or failed the `sftp` subsystem.
    SftpUnavailable,
    /// The SCP client could not be set up.
    ScpUnavailable,
}

impl FailureCause {
    /// The cause behind the error `text`, when it names one.
    pub fn of_text(text: &str) -> Option<Self> {
        let lower = text.to_lowercase();
        let has = |words: &[&str]| words.iter().any(|word| lower.contains(word));
        let bare = lower.strip_prefix("connect failed: ").unwrap_or(&lower);
        if let Some(cause) = Self::os_error_in(&lower) {
            return Some(cause);
        }
        if has(&NAME_LOOKUP_WORDS) {
            Some(Self::NameNotFound)
        } else if lower.contains("host key rejected") {
            Some(Self::HostKeyRejected)
        } else if let Some(reason) = Self::sign_in_disconnect_in(text) {
            Some(Self::SignInDisconnected(reason))
        } else if has(&SIGN_IN_WORDS) {
            Some(Self::SignInFailed)
        } else if says_timed_out(&lower) || lower.contains("did not answer in time") {
            Some(Self::TimedOut)
        } else if has(&PEER_CLOSED_WORDS) {
            Some(Self::PeerClosed)
        } else if lower.contains("no common ") && lower.contains(" algorithm") {
            Some(Self::NoCommonAlgorithm)
        } else if lower.contains("ssh protocol error") {
            Some(Self::ProtocolError)
        } else if lower.contains("tls: ") || lower.contains("the server refused tls") {
            Some(Self::TlsFailed)
        } else if lower.contains("serial port") && lower.contains("not found") {
            Some(Self::SerialMissing)
        } else if has(&SERIAL_PERMISSION_WORDS) {
            Some(Self::SerialPermission)
        } else if has(&SERIAL_BUSY_WORDS) {
            Some(Self::SerialBusy)
        } else if SHELL_START_TEXTS
            .iter()
            .any(|start| bare.starts_with(start))
        {
            Some(Self::ShellFailedToStart)
        } else {
            None
        }
    }

    /// The cause behind an I/O error of `kind`.
    pub fn of_io(kind: io::ErrorKind) -> Option<Self> {
        use io::ErrorKind;
        match kind {
            ErrorKind::ConnectionRefused => Some(Self::Refused),
            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe => {
                Some(Self::Reset)
            }
            ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable | ErrorKind::NetworkDown => {
                Some(Self::Unreachable)
            }
            ErrorKind::TimedOut => Some(Self::TimedOut),
            ErrorKind::UnexpectedEof => Some(Self::PeerClosed),
            _ => None,
        }
    }

    /// The cause of an SSH session's end.
    pub fn of_end(end: &SessionEnd) -> Option<Self> {
        match end {
            SessionEnd::Disconnected { description, .. } => {
                Some(Self::ServerDisconnected(description.clone()))
            }
            SessionEnd::Failed { cause, error } => match cause {
                EndCause::PeerClosed => Some(Self::PeerClosed),
                EndCause::Reset => Some(Self::Reset),
                EndCause::TimedOut => Some(Self::Unresponsive),
                EndCause::Other => Self::of_text(error),
            },
        }
    }

    /// The server's message in `...closed the connection during sign-in: disconnect 2 (protocol
    /// error): <message>`, empty when the text carries none.
    fn sign_in_disconnect_in(text: &str) -> Option<String> {
        const MARKER: &str = "the server closed the connection during sign-in";
        let start = text.find(MARKER)? + MARKER.len();
        let rest = text[start..].strip_prefix(": ").unwrap_or_default();
        let Some(coded) = rest.strip_prefix("disconnect ") else {
            return Some(rest.to_owned());
        };
        let coded = coded.trim_start_matches(|c: char| c.is_ascii_digit());
        let coded = match coded.strip_prefix(" (") {
            Some(named) => named.split_once(')').map_or("", |(_, after)| after),
            None => coded,
        };
        Some(coded.strip_prefix(": ").unwrap_or_default().to_owned())
    }

    /// The cause named by the `(os error N)` an I/O error's text ends with.
    fn os_error_in(lower: &str) -> Option<Self> {
        let (_, tail) = lower.rsplit_once("(os error ")?;
        let code: i32 = tail.split(')').next()?.trim().parse().ok()?;
        if NAME_LOOKUP_CODES.contains(&code) {
            return Some(Self::NameNotFound);
        }
        Self::of_io(io::Error::from_raw_os_error(code).kind())
    }

    /// The plain-words sentence for the user.
    pub fn sentence(&self) -> String {
        strings::failure_cause(self)
    }

    /// The sentence naming the machine and port the connect failed at, for the causes it
    /// helps; the plain sentence without an endpoint.
    pub fn sentence_at(&self, endpoint: Option<&Endpoint>) -> String {
        match endpoint {
            Some(endpoint) => strings::failure_cause_at(self, endpoint),
            None => self.sentence(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `(os error N)` suffix of a refused connection on this platform.
    fn refused_text() -> String {
        let code = if cfg!(windows) {
            10061
        } else if cfg!(target_os = "macos") {
            61
        } else {
            111
        };
        format!("h:23: connection failed (os error {code})")
    }

    fn os_text(kind_code: (i32, i32, i32)) -> String {
        let code = if cfg!(windows) {
            kind_code.0
        } else if cfg!(target_os = "macos") {
            kind_code.1
        } else {
            kind_code.2
        };
        format!("x (os error {code})")
    }

    #[test]
    fn text_names_the_cause_of_each_kind_of_connect_error() {
        let cases = [
            (refused_text(), FailureCause::Refused),
            (
                // WSAECONNRESET, ECONNRESET (macOS), ECONNRESET (Linux)
                os_text((10054, 54, 104)),
                FailureCause::Reset,
            ),
            (
                // WSAEHOSTUNREACH, EHOSTUNREACH
                os_text((10065, 65, 113)),
                FailureCause::Unreachable,
            ),
            (
                // WSAETIMEDOUT, ETIMEDOUT
                os_text((10060, 60, 110)),
                FailureCause::TimedOut,
            ),
            (
                "No such host is known. (os error 11001)".into(),
                FailureCause::NameNotFound,
            ),
            (
                "failed to lookup address information: Name or service not known".into(),
                FailureCause::NameNotFound,
            ),
            (
                "connecting to h:22 timed out after 20s (opening the connection)".into(),
                FailureCause::TimedOut,
            ),
            (
                "the server did not answer in time (login)".into(),
                FailureCause::TimedOut,
            ),
            (
                "host key rejected: changed".into(),
                FailureCause::HostKeyRejected,
            ),
            (
                "no authentication method succeeded (password)".into(),
                FailureCause::SignInFailed,
            ),
            (
                "sign-in failed: 530 Login incorrect".into(),
                FailureCause::SignInFailed,
            ),
            (
                "connect failed: the server closed the connection during sign-in: disconnect 2 \
                 (protocol error): Too many authentication failures"
                    .into(),
                FailureCause::SignInDisconnected("Too many authentication failures".into()),
            ),
            (
                "the server closed the connection during sign-in: disconnect 99: bye (now)".into(),
                FailureCause::SignInDisconnected("bye (now)".into()),
            ),
            (
                "the server closed the connection during sign-in: disconnect 2 (protocol error)"
                    .into(),
                FailureCause::SignInDisconnected(String::new()),
            ),
            (
                "the server closed the connection during sign-in".into(),
                FailureCause::SignInDisconnected(String::new()),
            ),
            (
                "connection lost: early eof".into(),
                FailureCause::PeerClosed,
            ),
            (
                "ssh protocol error: Connection closed by the remote side".into(),
                FailureCause::PeerClosed,
            ),
            (
                "the server closed the connection".into(),
                FailureCause::PeerClosed,
            ),
            (
                "no common key exchange algorithm: the server offers diffie-hellman-group1-sha1; \
                 this client offers curve25519-sha256"
                    .into(),
                FailureCause::NoCommonAlgorithm,
            ),
            (
                "no common MAC algorithm: the server offers hmac-md5".into(),
                FailureCause::NoCommonAlgorithm,
            ),
            (
                "ssh protocol error: Inconsistent state".into(),
                FailureCause::ProtocolError,
            ),
            (
                "the server replied 530 Login incorrect".into(),
                FailureCause::SignInFailed,
            ),
            (
                "TLS: handshake failed: received fatal alert".into(),
                FailureCause::TlsFailed,
            ),
            (
                "the server refused TLS: 534 Policy requires SSL".into(),
                FailureCause::TlsFailed,
            ),
            (
                "serial port COM9 not found - the device may be unplugged".into(),
                FailureCause::SerialMissing,
            ),
            (
                "access denied opening COM3 - the port may already be in use by another \
                 application, or your account may lack permission to use it"
                    .into(),
                FailureCause::SerialBusy,
            ),
            (
                "permission denied opening /dev/ttyUSB0 - add your user to the `dialout` group"
                    .into(),
                FailureCause::SerialPermission,
            ),
            (
                "failed to open serial port /dev/ttyUSB0: Device or resource busy".into(),
                FailureCause::SerialBusy,
            ),
            (
                "connect failed: could not start /bin/zsh: No such file or directory".into(),
                FailureCause::ShellFailedToStart,
            ),
            (
                "local shells are not supported on this platform".into(),
                FailureCause::ShellFailedToStart,
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(FailureCause::of_text(&text), Some(expected), "{text}");
        }
    }

    #[test]
    fn text_that_names_nothing_has_no_cause() {
        for text in [
            "",
            "something odd happened",
            "protocol error: bad packet",
            "the RDP session could not start (no display)",
        ] {
            assert_eq!(FailureCause::of_text(text), None, "{text}");
        }
    }

    #[test]
    fn the_os_error_number_wins_over_the_words_around_it() {
        let text = format!("{} - the connection timed out after 5s", refused_text());
        assert_eq!(FailureCause::of_text(&text), Some(FailureCause::Refused));
    }

    #[test]
    fn io_kinds_map_to_causes() {
        use io::ErrorKind;
        let cases = [
            (ErrorKind::ConnectionRefused, Some(FailureCause::Refused)),
            (ErrorKind::ConnectionReset, Some(FailureCause::Reset)),
            (ErrorKind::ConnectionAborted, Some(FailureCause::Reset)),
            (ErrorKind::BrokenPipe, Some(FailureCause::Reset)),
            (ErrorKind::HostUnreachable, Some(FailureCause::Unreachable)),
            (
                ErrorKind::NetworkUnreachable,
                Some(FailureCause::Unreachable),
            ),
            (ErrorKind::TimedOut, Some(FailureCause::TimedOut)),
            (ErrorKind::UnexpectedEof, Some(FailureCause::PeerClosed)),
            (ErrorKind::PermissionDenied, None),
        ];
        for (kind, expected) in cases {
            assert_eq!(FailureCause::of_io(kind), expected, "{kind:?}");
        }
    }

    #[test]
    fn an_endpoint_reads_host_and_port_and_the_sentence_names_them() {
        assert_eq!(
            Endpoint::parse("[::1]:2222"),
            Some(Endpoint {
                host: "::1".into(),
                port: 2222
            })
        );
        assert_eq!(Endpoint::parse("no-port"), None);

        let endpoint = Endpoint::parse("files.lan:22").expect("an endpoint");
        let refused = FailureCause::Refused.sentence_at(Some(&endpoint));
        assert!(refused.contains("port 22 of files.lan"), "{refused}");
        for cause in [
            FailureCause::NameNotFound,
            FailureCause::Unreachable,
            FailureCause::TimedOut,
        ] {
            assert!(
                cause.sentence_at(Some(&endpoint)).contains("files.lan"),
                "{cause:?}"
            );
        }
        assert_eq!(
            FailureCause::SignInFailed.sentence_at(Some(&endpoint)),
            FailureCause::SignInFailed.sentence(),
            "causes that are not about reaching it stay as they are"
        );
        assert_eq!(
            FailureCause::Refused.sentence_at(None),
            FailureCause::Refused.sentence()
        );
    }

    #[test]
    fn an_ssh_end_is_classified_by_what_the_ssh_layer_saw() {
        let failed = |cause, error: &str| SessionEnd::Failed {
            cause,
            error: error.into(),
        };
        let cases = [
            (
                failed(EndCause::PeerClosed, "early eof"),
                Some(FailureCause::PeerClosed),
            ),
            (
                failed(EndCause::Reset, "Connection reset by peer"),
                Some(FailureCause::Reset),
            ),
            (
                failed(EndCause::TimedOut, "Keepalive timeout"),
                Some(FailureCause::Unresponsive),
            ),
            (failed(EndCause::Other, "bad packet"), None),
            (
                failed(EndCause::Other, "the server closed the connection"),
                Some(FailureCause::PeerClosed),
            ),
            (
                SessionEnd::Disconnected {
                    reason_code: Some(2),
                    description: "too many tries".into(),
                },
                Some(FailureCause::ServerDisconnected("too many tries".into())),
            ),
        ];
        for (end, expected) in cases {
            assert_eq!(FailureCause::of_end(&end), expected, "{end:?}");
        }
    }

    #[test]
    fn every_cause_has_a_sentence_and_the_server_text_is_cleaned() {
        let causes = [
            FailureCause::PeerClosed,
            FailureCause::Reset,
            FailureCause::Refused,
            FailureCause::NameNotFound,
            FailureCause::Unreachable,
            FailureCause::TimedOut,
            FailureCause::SignInFailed,
            FailureCause::HostKeyRejected,
            FailureCause::CertificateUntrusted,
            FailureCause::ServerDisconnected(String::new()),
            FailureCause::SignInDisconnected(String::new()),
            FailureCause::Unresponsive,
            FailureCause::Lost,
            FailureCause::ProtocolError,
            FailureCause::NoCommonAlgorithm,
            FailureCause::KeepaliveLimit,
            FailureCause::NotStarted,
            FailureCause::TlsFailed,
            FailureCause::SerialBusy,
            FailureCause::SerialPermission,
            FailureCause::SerialMissing,
            FailureCause::ShellFailedToStart,
        ];
        let sentences: std::collections::BTreeSet<_> =
            causes.iter().map(FailureCause::sentence).collect();
        assert_eq!(sentences.len(), causes.len(), "each is worded on its own");

        let said = FailureCause::ServerDisconnected("bye\u{1b}[2J\nnow".into()).sentence();
        assert!(!said.chars().any(char::is_control), "{said:?}");
        assert!(said.contains("bye"), "{said:?}");

        let said = FailureCause::SignInDisconnected("Too many\u{1b}[2J tries".into()).sentence();
        assert!(!said.chars().any(char::is_control), "{said:?}");
        assert!(said.contains("while signing in"), "{said:?}");
        assert!(said.contains("Too many"), "{said:?}");
    }
}
