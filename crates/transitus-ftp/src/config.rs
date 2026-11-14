//! [`FtpConnectConfig`]: everything one FTP session needs to open its connections, built from
//! a saved [`FtpSessionConfig`] and the resolved credential.

use std::time::Duration;

use transitus_core::logging::Secret;
use transitus_core::model::{FtpSecurity, FtpSessionConfig};

use crate::error::FtpError;

/// How long a connect, a reply, a data connection or a TLS handshake may take.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Control connections one session keeps at most: the transfer queue's two plus browsing.
pub const DEFAULT_MAX_CONNECTIONS: usize = 3;
/// The user name signed in with when neither the session nor the credential names one.
pub const ANONYMOUS: &str = "anonymous";

/// Who opens the data connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DataMode {
    /// The client connects to a port the server opened (`EPSV`, then `PASV`); works through NAT,
    /// firewalls and proxies.
    #[default]
    Passive,
    /// The server connects back to a port this machine opened (`PORT`/`EPRT`); direct
    /// connections only.
    Active,
}

/// The settings of one FTP or FTPS session.
pub struct FtpConnectConfig {
    pub host: String,
    pub port: u16,
    pub security: FtpSecurity,
    pub username: String,
    pub password: Secret<String>,
    pub data_mode: DataMode,
    /// How long a reply, a data connection or a TLS handshake may take.
    pub timeout: Duration,
    /// How long one attempt at reaching the server may take: the direct connect, then the
    /// implicit TLS handshake and the greeting. A dialer through a chain bounds its own hops.
    pub connect_timeout: Duration,
    pub max_connections: usize,
}

impl std::fmt::Debug for FtpConnectConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FtpConnectConfig")
            .field("endpoint", &self.endpoint())
            .field("security", &self.security)
            .field("username", &self.username)
            .field("data_mode", &self.data_mode)
            .finish_non_exhaustive()
    }
}

impl FtpConnectConfig {
    pub fn new(
        host: impl Into<String>,
        port: u16,
        security: FtpSecurity,
        username: impl Into<String>,
        password: Secret<String>,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            security,
            username: username.into(),
            password,
            data_mode: DataMode::Passive,
            timeout: DEFAULT_TIMEOUT,
            connect_timeout: DEFAULT_TIMEOUT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
        }
    }

    /// The settings of a saved session. The user name is the session's, else
    /// `credential_username` (the vault entry's), else [`ANONYMOUS`]; `password` is the
    /// credential's secret (empty when there is none); the connect timeout is the limit of one
    /// connect attempt of the session. Fails on anything
    /// [`FtpSessionConfig::validate`] refuses, including a resolved user name with a control
    /// character.
    pub fn from_session(
        session: &FtpSessionConfig,
        credential_username: Option<&str>,
        password: Option<Secret<String>>,
    ) -> Result<Self, FtpError> {
        session.validate()?;
        let username = session
            .username
            .as_deref()
            .filter(|name| !name.is_empty())
            .or(credential_username.filter(|name| !name.is_empty()))
            .unwrap_or(ANONYMOUS);
        FtpSessionConfig::validate_username(username)?;
        let settings = session.settings();
        let mut config = Self::new(
            session.host.trim(),
            session.dial_port(),
            settings.security,
            username,
            password.unwrap_or_else(|| Secret::new(String::new())),
        );
        config.data_mode = if settings.passive {
            DataMode::Passive
        } else {
            DataMode::Active
        };
        config.connect_timeout = session.connect_settings().per_attempt();
        config.check()?;
        Ok(config)
    }

    #[must_use]
    pub fn with_data_mode(mut self, mode: DataMode) -> Self {
        self.data_mode = mode;
        self
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    #[must_use]
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    #[must_use]
    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.max_connections = max.max(1);
        self
    }

    /// `host:port` (`[v6]:port`), the key of certificate pins.
    pub fn endpoint(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Refuses what would break the command lines: control characters in the user name, a
    /// line break or NUL in the password.
    pub(crate) fn check(&self) -> Result<(), FtpError> {
        FtpSessionConfig::validate_username(&self.username)?;
        if self.password.expose_secret().contains(['\r', '\n', '\0']) {
            return Err(FtpError::PasswordControl);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{ConnectAttemptsSettings, FtpConfigError};

    use super::*;

    fn session() -> FtpSessionConfig {
        FtpSessionConfig {
            host: " files.example ".into(),
            ..FtpSessionConfig::default()
        }
    }

    #[test]
    fn the_user_name_comes_from_the_session_then_the_credential_then_anonymous() {
        let from_session = FtpSessionConfig {
            username: Some("ops".into()),
            ..session()
        };
        let config =
            FtpConnectConfig::from_session(&from_session, Some("vault"), None).expect("ok");
        assert_eq!(config.username, "ops");
        assert_eq!(config.host, "files.example");
        assert_eq!(config.security, FtpSecurity::ExplicitTls);
        assert_eq!(config.data_mode, DataMode::Passive);
        let config = FtpConnectConfig::from_session(&session(), Some("vault"), None).expect("ok");
        assert_eq!(config.username, "vault");
        let config = FtpConnectConfig::from_session(&session(), None, None).expect("ok");
        assert_eq!(config.username, ANONYMOUS);
        assert_eq!(config.password.expose_secret(), "");
        let active = FtpSessionConfig {
            passive: Some(false),
            ..session()
        };
        let config = FtpConnectConfig::from_session(&active, None, None).expect("ok");
        assert_eq!(config.data_mode, DataMode::Active);
    }

    #[test]
    fn a_connect_attempt_takes_the_sessions_limit_and_replies_keep_theirs() {
        let config = FtpConnectConfig::from_session(&session(), None, None).expect("ok");
        assert_eq!(
            config.connect_timeout,
            ConnectAttemptsSettings::FTP.per_attempt(),
            "baseline"
        );
        assert_eq!(config.timeout, DEFAULT_TIMEOUT);
        let own = FtpSessionConfig {
            connect_timeout_secs: Some(4),
            ..session()
        };
        let config = FtpConnectConfig::from_session(&own, None, None).expect("ok");
        assert_eq!(config.connect_timeout, Duration::from_secs(4));
        assert_eq!(config.timeout, DEFAULT_TIMEOUT);
    }

    #[test]
    fn line_breaks_never_reach_the_command_lines() {
        let injected = FtpSessionConfig {
            username: Some("a\r\nDELE x".into()),
            ..session()
        };
        assert!(matches!(
            FtpConnectConfig::from_session(&injected, None, None),
            Err(FtpError::Config(FtpConfigError::UsernameControl))
        ));
        assert!(matches!(
            FtpConnectConfig::from_session(&session(), Some("v\nx"), None),
            Err(FtpError::Config(FtpConfigError::UsernameControl))
        ));
        assert!(matches!(
            FtpConnectConfig::from_session(&session(), None, Some(Secret::new("p\r\nx".into()))),
            Err(FtpError::PasswordControl)
        ));
        let empty_host = FtpSessionConfig::default();
        assert!(matches!(
            FtpConnectConfig::from_session(&empty_host, None, None),
            Err(FtpError::Config(FtpConfigError::EmptyHost))
        ));
    }

    #[test]
    fn endpoints_bracket_ipv6_hosts() {
        let config = FtpConnectConfig::new(
            "::1",
            990,
            FtpSecurity::ImplicitTls,
            "u",
            Secret::new(String::new()),
        );
        assert_eq!(config.endpoint(), "[::1]:990");
    }
}
