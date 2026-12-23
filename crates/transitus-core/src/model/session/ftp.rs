use serde::{Deserialize, Serialize};

use crate::model::{
    CredentialChoice, EndpointOverrides, EndpointSettings, FtpOverrides, FtpSettings, ProxyChoice,
    TransferLimit, TransferOverrides,
};

/// How an FTP session protects its connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum FtpSecurity {
    /// No encryption: the password and the files cross the network readable by anyone on the
    /// way.
    Plain,
    /// FTPS: the connection switches to TLS (`AUTH TLS`) before signing in. The default.
    #[default]
    ExplicitTls,
    /// FTPS: TLS from the first byte, usually on port 990.
    ImplicitTls,
}

impl FtpSecurity {
    /// The port a session with this security uses unless it names one.
    pub const fn default_port(self) -> u16 {
        match self {
            Self::ImplicitTls => 990,
            Self::Plain | Self::ExplicitTls => 21,
        }
    }

    pub const fn is_tls(self) -> bool {
        !matches!(self, Self::Plain)
    }
}

/// Longest FTP user name, in bytes.
pub const MAX_FTP_USERNAME_LEN: usize = 255;

/// Why a [`FtpSessionConfig`] cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FtpConfigError {
    #[error("the host is empty")]
    EmptyHost,
    #[error("the port is 0")]
    ZeroPort,
    #[error("the user name is longer than {MAX_FTP_USERNAME_LEN} bytes")]
    UsernameTooLong,
    /// A line break would end the `USER` command and start another one.
    #[error("the user name contains a control character")]
    UsernameControl,
}

/// FTP and FTPS session settings. A port left out of a file or an API call inherits: the default
/// port of the security (21, or 990 for implicit TLS).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct FtpSessionConfig {
    pub host: String,
    /// The port; absent inherits (the default port of the security).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// How the connections are protected; absent inherits (explicit TLS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<FtpSecurity>,
    /// The sign-in name; without one the user name of the credential is used. Absent inherits
    /// (none) and an empty name is "explicitly none".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The vault entry the session signs in with; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialChoice>,
    /// Passive mode (the client opens the data connections), which works through NAT and
    /// firewalls; absent inherits (on).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passive: Option<bool>,
    /// Transfers that run at once, uploads and downloads together; absent inherits (5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_limit: Option<TransferLimit>,
    /// The jump host or proxy the session connects through; absent inherits (direct).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyChoice>,
    /// Whether a credential inherited from a profile may be sent over plain FTP, which encrypts
    /// nothing; absent inherits (off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_cleartext_credential: Option<bool>,
    /// Seconds one connect attempt may take; absent inherits (5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_secs: Option<u16>,
    /// Total connect attempts, the first included; absent inherits (3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_attempts: Option<u8>,
}

impl Default for FtpSessionConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: Some(FtpSettings::builtin().security.default_port()),
            security: Some(FtpSecurity::default()),
            username: None,
            credential: None,
            passive: Some(true),
            transfer_limit: None,
            proxy: None,
            allow_cleartext_credential: None,
            connect_timeout_secs: None,
            connect_attempts: None,
        }
    }
}

impl FtpSessionConfig {
    pub fn overrides(&self) -> FtpOverrides {
        FtpOverrides {
            security: self.security,
            passive: self.passive,
        }
    }

    /// The session's own transfer limit unit.
    pub fn transfer_overrides(&self) -> TransferOverrides {
        TransferOverrides {
            transfer_limit: self.transfer_limit,
        }
    }

    /// The connection protection and data mode: the session's own units over the built-in
    /// baseline.
    pub fn settings(&self) -> FtpSettings {
        self.overrides().effective()
    }

    /// This config with every unit set to `settings` (a connection's resolved values).
    pub fn with_settings(&self, settings: FtpSettings) -> Self {
        Self {
            security: Some(settings.security),
            passive: Some(settings.passive),
            ..self.clone()
        }
    }

    /// The port a connection dials: the session's own, else the default port of the resolved
    /// security.
    pub fn dial_port(&self) -> u16 {
        EndpointOverrides { port: self.port }
            .effective(&EndpointSettings::FTP)
            .port_or(self.settings().security)
    }

    /// Checks what the connection would send: a host, a port and a user name of at most 255
    /// bytes without control characters.
    pub fn validate(&self) -> Result<(), FtpConfigError> {
        if self.host.trim().is_empty() {
            return Err(FtpConfigError::EmptyHost);
        }
        if self.dial_port() == 0 {
            return Err(FtpConfigError::ZeroPort);
        }
        self.username
            .as_deref()
            .map_or(Ok(()), Self::validate_username)
    }

    /// Checks a sign-in name: at most 255 bytes, no control characters. An empty name
    /// ("explicitly none") passes.
    pub fn validate_username(name: &str) -> Result<(), FtpConfigError> {
        if name.len() > MAX_FTP_USERNAME_LEN {
            Err(FtpConfigError::UsernameTooLong)
        } else if name.chars().any(char::is_control) {
            Err(FtpConfigError::UsernameControl)
        } else {
            Ok(())
        }
    }
}
