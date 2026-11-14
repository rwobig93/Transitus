//! Connection settings for [`TelnetTransport`](crate::TelnetTransport).

use std::time::Duration;

use transitus_core::model::TelnetSessionConfig;
use transitus_proto::transport::ConnectTarget;

use crate::negotiate::FALLBACK_TERMINAL_TYPE;

/// Default Telnet port.
pub const DEFAULT_PORT: u16 = 23;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TelnetConfig {
    /// Reported in reply to `TTYPE SEND` (the session's `TERM` value).
    pub terminal_type: String,
    /// Initial window size reported once `NAWS` is negotiated.
    pub cols: u16,
    pub rows: u16,
    /// Also ask the server for 8-bit clean `BINARY` in both directions at
    /// connect time. Off by default: `BINARY` is still accepted whenever
    /// the server asks for it.
    pub request_binary: bool,
    /// Upper bound on the TCP connect.
    pub connect_timeout: Duration,
    /// Idle time before kernel TCP keepalive probes start; `None` leaves
    /// the socket at OS defaults.
    pub tcp_keepalive: Option<Duration>,
}

impl Default for TelnetConfig {
    fn default() -> Self {
        Self {
            terminal_type: FALLBACK_TERMINAL_TYPE.to_owned(),
            cols: 80,
            rows: 24,
            request_binary: false,
            connect_timeout: Duration::from_secs(15),
            tcp_keepalive: None,
        }
    }
}

impl TelnetConfig {
    /// Settings for a saved Telnet session (its resolved `terminal_type`, and the limit of one
    /// connect attempt as its connect timeout).
    pub fn from_session(session: &TelnetSessionConfig) -> Self {
        Self {
            terminal_type: session.settings().terminal_type,
            connect_timeout: session.connect_settings().per_attempt(),
            ..Self::default()
        }
    }
}

/// The [`ConnectTarget`] for a saved Telnet session.
pub fn connect_target(session: &TelnetSessionConfig) -> ConnectTarget {
    if session.host.contains(':') {
        ConnectTarget::new(format!("[{}]:{}", session.host, session.dial_port()))
    } else {
        ConnectTarget::new(format!("{}:{}", session.host, session.dial_port()))
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::ConnectAttemptsSettings;

    use super::*;

    fn session(host: &str) -> TelnetSessionConfig {
        TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: host.into(),
            port: Some(2323),
            terminal_type: Some("vt220".into()),
            credential: None,
            proxy: None,
            allow_cleartext_credential: None,
        }
    }

    #[test]
    fn config_takes_terminal_type_from_the_session() {
        let config = TelnetConfig::from_session(&session("h"));
        assert_eq!(config.terminal_type, "vt220");
        assert_eq!((config.cols, config.rows), (80, 24));
    }

    #[test]
    fn the_connect_timeout_is_the_limit_of_one_attempt() {
        assert_eq!(
            TelnetConfig::from_session(&session("h")).connect_timeout,
            ConnectAttemptsSettings::TELNET.per_attempt(),
            "the Telnet baseline"
        );
        let own = TelnetSessionConfig {
            connect_timeout_secs: Some(7),
            ..session("h")
        };
        assert_eq!(
            TelnetConfig::from_session(&own).connect_timeout,
            Duration::from_secs(7)
        );
    }

    #[test]
    fn connect_target_brackets_ipv6_hosts_only() {
        assert_eq!(connect_target(&session("router.lan")).0, "router.lan:2323");
        assert_eq!(connect_target(&session("10.0.0.1")).0, "10.0.0.1:2323");
        assert_eq!(connect_target(&session("fe80::1")).0, "[fe80::1]:2323");
    }
}
