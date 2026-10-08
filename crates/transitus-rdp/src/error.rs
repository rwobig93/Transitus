//! [`RdpError`]: why a connection attempt or a session ended, sorted into what auto-reconnect
//! may retry ([`RdpError::is_transient`]) and what needs the user.

use std::io;

use ironrdp_connector::{ConnectorError, ConnectorErrorKind};
use ironrdp_session::SessionError;
use transitus_proto::transport::ErrorKind;

use crate::tls::UntrustedCertificate;

#[derive(Debug, thiserror::Error)]
pub enum RdpError {
    /// The TCP connection (or tunnel) could not be opened.
    #[error("could not connect to {endpoint}: {source}")]
    Connect { endpoint: String, source: io::Error },
    /// Neither the OS trust store nor a pin vouches for the server certificate. The session
    /// asks its prompter; only an explicit acceptance lets a retry through.
    #[error("the server certificate of {} is not trusted", .0.info.endpoint)]
    Untrusted(Box<UntrustedCertificate>),
    /// The user rejected the server certificate.
    #[error("the server certificate was rejected")]
    CertificateRejected,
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
    /// The connection broke.
    #[error("connection lost: {0}")]
    Io(String),
    /// The server sent something the client could not handle.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// The certificate pin could not be saved.
    #[error("the certificate decision could not be saved: {0}")]
    Pins(String),
}

impl RdpError {
    /// Whether an established session that ended with this error may be reconnected
    /// automatically: network trouble only, never a trust, security or authentication failure.
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Connect { .. } | Self::Io(_))
    }

    /// The lifecycle classification (`transitus_proto`), for the shared session state machine.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Connect { .. } => ErrorKind::Connect,
            Self::Io(_) => ErrorKind::Io,
            Self::Protocol(_) => ErrorKind::Protocol,
            Self::Untrusted(_)
            | Self::CertificateRejected
            | Self::CertificatePromptTimedOut
            | Self::Tls(_)
            | Self::Negotiation(_)
            | Self::Authentication(_)
            | Self::Pins(_) => ErrorKind::Connect,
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
            _ => Self::Protocol(text),
        }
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
fn describe(error: &dyn std::error::Error) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_network_trouble_is_retried() {
        let connect = RdpError::Connect {
            endpoint: "h:3389".into(),
            source: io::Error::from(io::ErrorKind::ConnectionRefused),
        };
        assert!(connect.is_transient());
        assert!(RdpError::Io("reset".into()).is_transient());
        for fatal in [
            RdpError::CertificateRejected,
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
}
