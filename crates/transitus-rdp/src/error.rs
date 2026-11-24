//! [`RdpError`]: why a connection attempt or a session ended, sorted into what auto-reconnect
//! may retry ([`RdpError::is_transient`]) and what needs the user.

use std::io;

use ironrdp_connector::{ConnectorError, ConnectorErrorKind};
use ironrdp_pdu::rdp::server_error_info::{ErrorInfo, ProtocolIndependentCode};
use ironrdp_session::SessionError;
use transitus_proto::transport::{ErrorKind, TransportError};

use crate::gateway::GatewayFailure;
use crate::tls::{CertificateRole, UntrustedCertificate};

/// How IronRDP starts the description of every licensing `ServerSetErrorInfo` code.
const LICENSING_PREFIX: &str = "[Protocol independent licensing error] ";

/// How IronRDP words the context of a PDU that failed to decode during the licence exchange.
const LICENSE_DECODE_CONTEXT: &str = "decode during LicenseExchangeState::";

/// A failure as the session reports it: what the user is told and the whole text for the
/// detail view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RdpFailure {
    pub kind: ErrorKind,
    /// One short sentence, free of the error chain.
    pub summary: String,
    /// The error as it came (its `Display`).
    pub detail: String,
}

impl RdpFailure {
    /// A message that is its own summary, such as the server's reason for ending a session.
    pub fn message(kind: ErrorKind, text: impl Into<String>) -> Self {
        let text = text.into();
        Self {
            kind,
            summary: text.clone(),
            detail: text,
        }
    }
}

impl From<&RdpError> for RdpFailure {
    fn from(error: &RdpError) -> Self {
        Self {
            kind: error.kind(),
            summary: error.summary(),
            detail: error.to_string(),
        }
    }
}

impl From<&str> for RdpFailure {
    fn from(text: &str) -> Self {
        Self::message(ErrorKind::Protocol, text)
    }
}

impl std::fmt::Display for RdpFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RdpError {
    /// The TCP connection (or tunnel, or RD Gateway) could not be opened.
    #[error("could not connect to {endpoint}: {source}")]
    Connect { endpoint: String, source: io::Error },
    /// The connect did not reach the active stage within the connect timeout.
    #[error("connecting timed out after {} s", .0.as_secs())]
    ConnectTimedOut(std::time::Duration),
    /// Neither the OS trust store nor a pin vouches for the server (or RD Gateway) certificate.
    /// The session asks its prompter; only an explicit acceptance lets a retry through.
    #[error("the {} certificate of {} is not trusted", .0.role.noun(), .0.info.endpoint)]
    Untrusted(Box<UntrustedCertificate>),
    /// The user rejected the server (or RD Gateway) certificate, or nothing could keep the
    /// decision.
    #[error("the {} certificate was rejected", .0.noun())]
    CertificateRejected(CertificateRole),
    /// Nobody answered the certificate question in time; the certificate stays untrusted.
    #[error("the certificate question timed out")]
    CertificatePromptTimedOut,
    /// The TLS handshake failed for another reason.
    #[error("TLS handshake failed: {0}")]
    Tls(String),
    /// The server refused the security protocol, for example NLA against a server without it.
    #[error("security negotiation failed: {0}")]
    Negotiation(String),
    /// The credentials were refused.
    #[error("authentication failed: {0}")]
    Authentication(String),
    /// The RD Gateway refused the gateway account or its policies refused the connection; the
    /// gateway account needs attention, not the server's.
    #[error("the RD Gateway refused the sign-in: {0}")]
    GatewayAuthentication(String),
    /// The connection broke.
    #[error("connection lost: {0}")]
    Io(String),
    /// The server sent something the client could not handle.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// The server answered the licence exchange with something that is not a licensing PDU. The
    /// text is the raw decode error, kept for the log; the message is plain.
    #[error("the server sent an unexpected response during licensing")]
    Licensing(String),
    /// The graphics pipeline refused a message of the server. The session reconnects once with
    /// the classic codecs only (`crate::graphics::GraphicsFallback`).
    #[error("the graphics pipeline failed: {0}")]
    GraphicsPipeline(String),
    /// The certificate pin could not be saved.
    #[error("the certificate decision could not be saved: {0}")]
    Pins(String),
}

impl RdpError {
    /// Whether an established session that ended with this error may be reconnected
    /// automatically: network trouble only, never a trust, security or authentication failure.
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::Connect { .. } | Self::ConnectTimedOut(_) | Self::Io(_)
        )
    }

    /// Whether a first connect that ended with this error is worth one more attempt: network
    /// trouble, or a licence exchange that went wrong once ([`Self::Licensing`], which is
    /// intermittent on some servers).
    pub fn is_connect_retryable(&self) -> bool {
        self.is_transient() || matches!(self, Self::Licensing(_))
    }

    /// The kind of I/O error behind a failure to open the connection, when there is one.
    pub fn io_kind(&self) -> Option<io::ErrorKind> {
        match self {
            Self::Connect { source, .. } => Some(source.kind()),
            Self::ConnectTimedOut(_) => Some(io::ErrorKind::TimedOut),
            _ => None,
        }
    }

    /// The `host:port` a failed connect went to; the failing hop when it went through a jump
    /// host, none when the hop is not known or it went through an RD Gateway, which words its
    /// own route.
    pub fn failed_at(&self) -> Option<&str> {
        match self {
            Self::Connect { endpoint, source } => match TransportError::in_io(source) {
                Some(route) => route.failed_at(),
                None => Some(endpoint.as_str()).filter(|at| !at.contains(char::is_whitespace)),
            },
            _ => None,
        }
    }

    /// One short sentence for the user; the full text is the [`Display`](std::fmt::Display) of
    /// the error, kept as its detail.
    pub fn summary(&self) -> String {
        match self {
            // A route through an RD Gateway has whitespace in it and no single endpoint to name.
            Self::Connect { endpoint, .. } if endpoint.contains(char::is_whitespace) => {
                "Gateway unreachable".to_owned()
            }
            Self::Connect { endpoint, .. } => format!("Could not connect to {endpoint}"),
            Self::ConnectTimedOut(_) => "Connecting timed out".to_owned(),
            Self::Untrusted(_) => "Certificate not trusted".to_owned(),
            Self::CertificateRejected(_) => "Certificate rejected".to_owned(),
            Self::CertificatePromptTimedOut => "Certificate question timed out".to_owned(),
            Self::Tls(_) => "Secure connection failed".to_owned(),
            Self::Negotiation(_) => "Security settings not accepted by the server".to_owned(),
            Self::Authentication(_) => "Sign-in failed".to_owned(),
            Self::GatewayAuthentication(_) => "The RD Gateway refused the sign-in".to_owned(),
            Self::Io(_) => "Connection lost".to_owned(),
            Self::Protocol(_) => "Server sent something unexpected".to_owned(),
            Self::Licensing(_) => {
                "The server sent an unexpected response during licensing".to_owned()
            }
            Self::Pins(_) => "Certificate decision could not be saved".to_owned(),
            Self::GraphicsPipeline(_) => "The graphics pipeline failed".to_owned(),
        }
    }

    /// The lifecycle classification (`transitus_proto`), for the shared session state machine.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Connect { .. } | Self::ConnectTimedOut(_) => ErrorKind::Connect,
            Self::Io(_) => ErrorKind::Io,
            Self::Protocol(_) | Self::Licensing(_) | Self::GraphicsPipeline(_) => {
                ErrorKind::Protocol
            }
            Self::Authentication(_) | Self::GatewayAuthentication(_) => ErrorKind::Auth,
            Self::Untrusted(_) | Self::CertificateRejected(_) | Self::CertificatePromptTimedOut => {
                ErrorKind::Untrusted
            }
            Self::Tls(_) | Self::Negotiation(_) | Self::Pins(_) => ErrorKind::Connect,
        }
    }

    /// The server's reason for ending a session as an [`RdpError::Authentication`] when it
    /// refuses the account instead of ending a session: a denied connection, missing
    /// privileges, fresh credentials required, or a licensing refusal. IronRDP passes on only
    /// the `ServerSetErrorInfo` description, not its code.
    pub fn denial_from_reason(reason: &str) -> Option<Self> {
        let refused = [
            ProtocolIndependentCode::ServerDeniedConnection,
            ProtocolIndependentCode::ServerInsufficientPrivileges,
            ProtocolIndependentCode::ServerFreshCredentialsRequired,
        ]
        .into_iter()
        .any(|code| ErrorInfo::ProtocolIndependentCode(code).description() == reason);
        (refused || reason.starts_with(LICENSING_PREFIX))
            .then(|| Self::Authentication(reason.to_owned()))
    }

    /// A Server Redirection PDU (MS-RDPBCGR 2.2.13) the connection's [`crate::Dialer`] cannot
    /// follow, because it opens a stream to one fixed destination.
    pub(crate) fn redirect_not_routable() -> Self {
        Self::Protocol("this connection's route cannot follow a server redirection".into())
    }

    /// A [`crate::Dialer`] failure toward `endpoint`; an RD Gateway dialer has classified its own
    /// failures already ([`GatewayFailure`]).
    pub(crate) fn from_dial(endpoint: String, source: io::Error) -> Self {
        match source.downcast::<GatewayFailure>() {
            Ok(failure) => failure.into_error(),
            Err(source) => Self::Connect { endpoint, source },
        }
    }

    pub(crate) fn from_connector(error: &ConnectorError) -> Self {
        let text = describe(error);
        match error.kind() {
            ConnectorErrorKind::Negotiation(_) => Self::Negotiation(text),
            ConnectorErrorKind::AccessDenied | ConnectorErrorKind::Credssp(_) => {
                Self::Authentication(text)
            }
            _ if has_io_source(error) => Self::Io(text),
            _ if text.contains("server selected") => Self::Negotiation(text),
            _ if text.starts_with(LICENSE_DECODE_CONTEXT) => {
                tracing::warn!(error = %text, "RDP licence exchange received an unexpected PDU");
                Self::Licensing(text)
            }
            _ => Self::Protocol(text),
        }
    }

    /// [`Self::from_connector`] for an error raised while CredSSP runs. A server that refuses
    /// the account of an NLA connection closes the socket without a CredSSP error (FreeRDP),
    /// which only shows as a closed connection, so on an NLA connection a connection closed by
    /// the peer counts as the sign-in being refused. Errors of later steps use
    /// [`Self::from_connector`].
    pub(crate) fn from_credssp(error: &ConnectorError, nla: bool) -> Self {
        Self::closed_during_sign_in(error, nla)
    }

    /// [`Self::from_connector`] for an error raised after the security upgrade (and CredSSP)
    /// until the connection is up. On a connection that sends its password in the Client Info
    /// PDU of this step ([`crate::RdpConfig::sends_password_on_connect`]), a connection closed
    /// by the peer counts as the sign-in being refused, as in [`Self::from_credssp`]: a retry
    /// would send the same password again and could lock the account. Without that password a
    /// close is a lost connection.
    pub(crate) fn from_finalize(error: &ConnectorError, password_sent: bool) -> Self {
        Self::closed_during_sign_in(error, password_sent)
    }

    fn closed_during_sign_in(error: &ConnectorError, signing_in: bool) -> Self {
        let classified = Self::from_connector(error);
        if signing_in && matches!(classified, Self::Io(_)) && closed_by_peer(error) {
            return Self::Authentication(format!(
                "the server closed the connection during sign-in, check the account: {}",
                describe(error)
            ));
        }
        classified
    }

    pub(crate) fn from_session(error: &SessionError) -> Self {
        let text = describe(error);
        if has_io_source(error) {
            Self::Io(text)
        } else {
            Self::Protocol(text)
        }
    }
}

/// The error's context, kind and causes, without the source location IronRDP puts in its
/// `Display` (`[context @ file:line] kind`).
pub(crate) fn describe(error: &dyn std::error::Error) -> String {
    let display = error.to_string();
    let mut text = match display
        .strip_prefix('[')
        .and_then(|rest| rest.split_once("] "))
    {
        Some((location, kind)) => {
            let context = location.split(" @ ").next().unwrap_or_default();
            match kind {
                "custom error" | "general error" => context.to_owned(),
                _ => format!("{context}: {kind}"),
            }
        }
        None => display,
    };
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

fn has_io_source(error: &dyn std::error::Error) -> bool {
    let mut source = error.source();
    while let Some(cause) = source {
        if cause.is::<io::Error>() {
            return true;
        }
        source = cause.source();
    }
    false
}

/// Whether the peer ended the connection (an end of stream or a reset) rather than the network
/// failing some other way.
fn closed_by_peer(error: &dyn std::error::Error) -> bool {
    let mut source = error.source();
    while let Some(cause) = source {
        if let Some(io) = cause.downcast_ref::<io::Error>() {
            return matches!(
                io.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            );
        }
        source = cause.source();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_connect_carries_its_io_kind_and_the_endpoint_it_went_to() {
        let refused = RdpError::Connect {
            endpoint: "h:3389".into(),
            source: io::Error::from(io::ErrorKind::ConnectionRefused),
        };
        assert_eq!(refused.io_kind(), Some(io::ErrorKind::ConnectionRefused));
        assert_eq!(refused.failed_at(), Some("h:3389"));

        let gateway = RdpError::Connect {
            endpoint: "h:3389 through the RD Gateway g".into(),
            source: io::Error::other("x"),
        };
        assert_eq!(gateway.failed_at(), None, "a route is not an endpoint");

        let timed_out = RdpError::ConnectTimedOut(std::time::Duration::from_secs(5));
        assert_eq!(timed_out.io_kind(), Some(io::ErrorKind::TimedOut));
        assert_eq!(RdpError::Io("x".into()).io_kind(), None);
    }

    #[test]
    fn a_failed_jump_host_names_the_hop_and_its_io_kind() {
        let hop = RdpError::Connect {
            endpoint: "h:3389".into(),
            source: TransportError::Network {
                text: "hop 1 (jump:22): refused".into(),
                kind: io::ErrorKind::ConnectionRefused,
                at: Some("jump:22".into()),
            }
            .into_io(),
        };
        assert_eq!(hop.io_kind(), Some(io::ErrorKind::ConnectionRefused));
        assert_eq!(hop.failed_at(), Some("jump:22"));

        let unknown = RdpError::Connect {
            endpoint: "h:3389".into(),
            source: TransportError::Connect("hop setup".into()).into_io(),
        };
        assert_eq!(unknown.failed_at(), None, "the destination did not fail");
    }

    #[test]
    fn every_kind_has_a_short_plain_summary_apart_from_its_detail() {
        use crate::pins::Fingerprint;
        use crate::tls::{CertificateInfo, TrustProblem};

        let raw = "[connect @ src/x.rs:9] kind: os error 10061";
        let errors = [
            RdpError::Connect {
                endpoint: "h:3389".into(),
                source: io::Error::other(raw),
            },
            RdpError::Connect {
                endpoint: "h:3389 through the RD Gateway g".into(),
                source: io::Error::other(raw),
            },
            RdpError::ConnectTimedOut(std::time::Duration::from_secs(5)),
            RdpError::Untrusted(Box::new(UntrustedCertificate {
                info: CertificateInfo {
                    endpoint: "h:3389".into(),
                    fingerprint: Fingerprint::of(b"cert"),
                    subject: "CN=h".into(),
                    issuer: "CN=h".into(),
                    not_after: "2030".into(),
                },
                problem: TrustProblem::Unknown { reason: raw.into() },
                role: CertificateRole::Server,
            })),
            RdpError::CertificateRejected(CertificateRole::Gateway),
            RdpError::CertificatePromptTimedOut,
            RdpError::Tls(raw.into()),
            RdpError::Negotiation(raw.into()),
            RdpError::Authentication(raw.into()),
            RdpError::GatewayAuthentication(raw.into()),
            RdpError::Io(raw.into()),
            RdpError::Protocol(raw.into()),
            RdpError::Licensing(raw.into()),
            RdpError::Pins(raw.into()),
        ];
        for error in errors {
            let summary = error.summary();
            assert!(!summary.is_empty() && summary.len() <= 60, "{summary}");
            assert!(!summary.contains('['), "{summary}");
            assert!(!summary.contains("os error"), "{summary}");
        }
        let connect = RdpError::Connect {
            endpoint: "h:3389".into(),
            source: io::Error::other(raw),
        };
        assert_eq!(connect.summary(), "Could not connect to h:3389");
        assert!(connect.to_string().contains("os error 10061"));
        assert_eq!(
            RdpError::Authentication("x".into()).summary(),
            "Sign-in failed"
        );
    }

    #[test]
    fn only_network_trouble_is_retried() {
        let connect = RdpError::Connect {
            endpoint: "h:3389".into(),
            source: io::Error::from(io::ErrorKind::ConnectionRefused),
        };
        assert!(connect.is_transient());
        assert!(RdpError::Io("reset".into()).is_transient());
        for fatal in [
            RdpError::CertificateRejected(CertificateRole::Server),
            RdpError::CertificatePromptTimedOut,
            RdpError::Negotiation("no NLA".into()),
            RdpError::Authentication("denied".into()),
            RdpError::Protocol("bad PDU".into()),
            RdpError::Tls("alert".into()),
        ] {
            assert!(!fatal.is_transient(), "{fatal}");
        }
    }

    #[test]
    fn a_licence_exchange_decode_error_is_a_plain_message_and_retried_on_connect_only() {
        let reported = ConnectorError::new(
            "decode during LicenseExchangeState::PlatformChallenge",
            ConnectorErrorKind::Custom,
        )
        .with_source(io::Error::other(
            "LicenseHeader: invalid securityHeaderFlags at offset 4",
        ));
        let error = RdpError::from_connector(&ConnectorError::new(
            "decode during LicenseExchangeState::PlatformChallenge",
            ConnectorErrorKind::Custom,
        ));
        let RdpError::Licensing(raw) = &error else {
            panic!("a licence exchange decode error has its own kind: {error}");
        };
        assert!(raw.contains("PlatformChallenge"), "{raw}");
        assert_eq!(
            error.to_string(),
            "the server sent an unexpected response during licensing"
        );
        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(error.is_connect_retryable());
        assert!(!error.is_transient(), "a live session is not reconnected");
        // A cause that is an I/O error is still a lost connection.
        assert!(matches!(
            RdpError::from_connector(&reported),
            RdpError::Io(_)
        ));
        assert!(!RdpError::Protocol("bad PDU".into()).is_connect_retryable());
    }

    #[test]
    fn connector_errors_are_classified_by_kind_and_cause() {
        let negotiation = ConnectorError::new(
            "nego",
            ConnectorErrorKind::Negotiation(
                ironrdp_pdu::nego::FailureCode::HYBRID_REQUIRED_BY_SERVER.into(),
            ),
        );
        assert!(matches!(
            RdpError::from_connector(&negotiation),
            RdpError::Negotiation(_)
        ));
        let denied = ConnectorError::new("CredSSP", ConnectorErrorKind::AccessDenied);
        assert!(matches!(
            RdpError::from_connector(&denied),
            RdpError::Authentication(_)
        ));
        let io = ConnectorError::new("read", ConnectorErrorKind::Custom)
            .with_source(io::Error::from(io::ErrorKind::ConnectionReset));
        let RdpError::Io(text) = RdpError::from_connector(&io) else {
            panic!("an I/O cause is a lost connection");
        };
        assert!(!text.contains(".rs"), "no source locations: {text}");
    }

    #[test]
    fn a_connection_closed_during_credssp_of_an_nla_session_is_a_refused_sign_in_but_a_later_close_is_a_lost_connection()
     {
        let closed = |kind| {
            ConnectorError::new("read frame by hint", ConnectorErrorKind::Custom)
                .with_source(io::Error::new(kind, "not enough bytes"))
        };
        for kind in [
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::BrokenPipe,
        ] {
            let error = RdpError::from_credssp(&closed(kind), true);
            assert!(
                matches!(&error, RdpError::Authentication(text) if text.contains("check the account")),
                "{kind:?}: {error}"
            );
            assert_eq!(error.kind(), ErrorKind::Auth);
            assert!(
                matches!(RdpError::from_connector(&closed(kind)), RdpError::Io(_)),
                "{kind:?} after CredSSP is a lost connection"
            );
        }
        assert!(matches!(
            RdpError::from_credssp(&closed(io::ErrorKind::UnexpectedEof), false),
            RdpError::Io(_)
        ));
        assert!(matches!(
            RdpError::from_credssp(&closed(io::ErrorKind::TimedOut), true),
            RdpError::Io(_)
        ));
        let protocol = ConnectorError::new("caps", ConnectorErrorKind::Custom);
        assert!(matches!(
            RdpError::from_credssp(&protocol, true),
            RdpError::Protocol(_)
        ));
    }

    #[test]
    fn a_connection_closed_after_a_tls_only_connect_sent_the_password_is_a_refused_sign_in_never_retried()
     {
        let closed = |kind| {
            ConnectorError::new("read frame by hint", ConnectorErrorKind::Custom)
                .with_source(io::Error::new(kind, "not enough bytes"))
        };
        for kind in [
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::BrokenPipe,
        ] {
            let error = RdpError::from_finalize(&closed(kind), true);
            assert!(
                matches!(&error, RdpError::Authentication(text) if text.contains("sign-in")),
                "{kind:?}: {error}"
            );
            assert_eq!(error.kind(), ErrorKind::Auth);
            assert!(!error.is_connect_retryable(), "{kind:?}");
            assert!(!error.is_transient(), "{kind:?}");

            let lost = RdpError::from_finalize(&closed(kind), false);
            assert!(
                matches!(lost, RdpError::Io(_)),
                "{kind:?} without a password"
            );
            assert!(lost.is_connect_retryable());
        }
        let timed_out = RdpError::from_finalize(&closed(io::ErrorKind::TimedOut), true);
        assert!(
            matches!(timed_out, RdpError::Io(_)),
            "the peer did not close"
        );
        let licensing = ConnectorError::new(
            "decode during LicenseExchangeState::PlatformChallenge",
            ConnectorErrorKind::Custom,
        );
        assert!(matches!(
            RdpError::from_finalize(&licensing, true),
            RdpError::Licensing(_)
        ));
    }

    #[test]
    fn a_refused_sign_in_is_its_own_kind_and_never_retried() {
        let refused = RdpError::Authentication("denied".into());
        assert_eq!(refused.kind(), ErrorKind::Auth);
        assert!(!refused.is_transient());
        assert_eq!(
            RdpError::CertificateRejected(CertificateRole::Server).kind(),
            ErrorKind::Untrusted
        );
        assert_eq!(
            RdpError::CertificatePromptTimedOut.kind(),
            ErrorKind::Untrusted
        );
        assert_eq!(RdpError::Negotiation("x".into()).kind(), ErrorKind::Connect);
    }

    #[test]
    fn a_rejected_certificate_names_whose_it_was() {
        assert_eq!(
            RdpError::CertificateRejected(CertificateRole::Server).to_string(),
            "the server certificate was rejected"
        );
        assert_eq!(
            RdpError::CertificateRejected(CertificateRole::Gateway).to_string(),
            "the RD Gateway certificate was rejected"
        );
    }

    #[test]
    fn server_denials_are_told_from_other_session_ends_by_their_real_descriptions() {
        use ironrdp_pdu::rdp::server_error_info::ProtocolIndependentLicensingCode as Licensing;

        let reason = |info: ErrorInfo| info.description();
        for denial in [
            reason(ErrorInfo::ProtocolIndependentCode(
                ProtocolIndependentCode::ServerDeniedConnection,
            )),
            reason(ErrorInfo::ProtocolIndependentCode(
                ProtocolIndependentCode::ServerInsufficientPrivileges,
            )),
            reason(ErrorInfo::ProtocolIndependentCode(
                ProtocolIndependentCode::ServerFreshCredentialsRequired,
            )),
            reason(ErrorInfo::ProtocolIndependentLicensingCode(
                Licensing::NoLicense,
            )),
            reason(ErrorInfo::ProtocolIndependentLicensingCode(
                Licensing::NoRemoteConnections,
            )),
        ] {
            let error = RdpError::denial_from_reason(&denial);
            assert!(
                matches!(&error, Some(RdpError::Authentication(text)) if *text == denial),
                "{denial}"
            );
        }
        for ended in [
            reason(ErrorInfo::ProtocolIndependentCode(
                ProtocolIndependentCode::LogoffByUser,
            )),
            reason(ErrorInfo::ProtocolIndependentCode(
                ProtocolIndependentCode::DisconnectedByOtherconnection,
            )),
            reason(ErrorInfo::ProtocolIndependentCode(
                ProtocolIndependentCode::IdleTimeout,
            )),
            "server initiated disconnect".to_owned(),
            "logged off".to_owned(),
        ] {
            assert!(RdpError::denial_from_reason(&ended).is_none(), "{ended}");
        }
    }
}
