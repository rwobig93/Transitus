use serde::{Deserialize, Serialize};

use super::ftp::{FtpConfigError, FtpSessionConfig};
use crate::model::{
    AlgorithmChoice, CredentialChoice, ProxyChoice, SSH_PORT, SshConnectionOverrides,
    SshConnectionSettings, SshExtrasOverrides, SshExtrasSettings, TransferLimit, TransferOverrides,
    ssh_options::SshSessionOptions,
};

/// SSH authentication method. Concrete auth modules (FIDO, Kerberos,
/// PKCS#11, agent forwarding) are implemented in their own crates; this only
/// selects which one a session uses.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum SshAuthMethod {
    Password,
    PublicKey,
    Agent,
    KeyboardInteractive,
}

/// Which protocol carries file transfers for an SSH session. An explicit per-session
/// choice: the client never negotiates between the two on its own, so a server that has no
/// SFTP is never quietly switched to legacy SCP.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum TransferMode {
    /// SFTP only. A server without the `sftp` subsystem fails instead of falling back.
    #[default]
    Sftp,
    /// Legacy SCP over an exec channel only, for devices that have no SFTP subsystem.
    Scp,
    /// SFTP, and legacy SCP when (and only when) the server refuses the `sftp` subsystem.
    SftpWithScpFallback,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct SshSessionConfig {
    pub host: String,
    /// The port; absent inherits (22).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// How the session signs in; absent inherits (public key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<SshAuthMethod>,
    /// Reference to the [`crate::model::SshConfigProfile`] governing
    /// KEX/cipher/MAC/host-key algorithm selection (the algorithm profile fills it out,
    /// resolved via [`crate::model::resolve`]). With `options.algorithm_override` one
    /// algorithms unit ([`Self::algorithms`]).
    pub algorithm_profile: Option<crate::model::SshConfigProfileId>,
    /// The vault entry the session signs in with; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialChoice>,
    /// The jump host or proxy the session connects through; absent inherits (direct).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyChoice>,
    /// The login name; used before the credential's name and the prompt, also when this session
    /// is a jump host. Shared by SSH, SFTP and SCP sessions; absent inherits (none, asked at
    /// connect) and an empty name is "explicitly none".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// File transfer protocol; absent inherits (SFTP), as in sessions saved before it
    /// existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_mode: Option<TransferMode>,
    /// Transfers that run at once, uploads and downloads together; absent inherits (5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_limit: Option<TransferLimit>,
    /// Forwards, agent and X11 forwarding, inline algorithms, Kerberos delegation and smart card
    /// key; absent in sessions saved before they existed.
    #[serde(default, skip_serializing_if = "SshSessionOptions::is_default")]
    pub options: SshSessionOptions,
    /// Seconds one connect attempt may take; absent inherits (5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_secs: Option<u16>,
    /// Total connect attempts, the first included; absent inherits (3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_attempts: Option<u8>,
}

impl Default for SshSessionConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: Some(SSH_PORT),
            auth_method: Some(SshAuthMethod::Password),
            algorithm_profile: None,
            credential: None,
            proxy: None,
            username: None,
            transfer_mode: Some(TransferMode::default()),
            transfer_limit: None,
            options: SshSessionOptions::default(),
            connect_timeout_secs: None,
            connect_attempts: None,
        }
    }
}

impl SshSessionConfig {
    /// The saved login name, trimmed; `None` when unset, blank or explicitly none.
    pub fn login_name(&self) -> Option<&str> {
        self.username
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
    }

    /// Checks a login name by the FTP rules: at most 255 bytes, no control characters. An empty
    /// name ("explicitly none") passes.
    pub fn validate_username(name: &str) -> Result<(), FtpConfigError> {
        FtpSessionConfig::validate_username(name)
    }

    /// The port a connection dials: the session's own, else 22.
    pub fn dial_port(&self) -> u16 {
        self.port.unwrap_or(SSH_PORT)
    }

    /// The algorithms unit over the two stored keys: the inline lists win over the profile id.
    pub fn algorithms(&self) -> Option<AlgorithmChoice> {
        AlgorithmChoice::from_parts(
            self.algorithm_profile,
            self.options.algorithm_override.clone(),
        )
    }

    /// The session's own units of the SSH connection group.
    pub fn connection_overrides(&self) -> SshConnectionOverrides {
        SshConnectionOverrides {
            auth_method: self.auth_method.clone(),
            algorithms: self.algorithms(),
            delegate_credentials: self.options.delegate_credentials,
            smartcard_key: self.options.smartcard_key.clone(),
            knock: self.options.knock.clone(),
        }
    }

    /// The session's own units of the SSH extras group; the forwards are one unit, the whole
    /// list.
    pub fn extras_overrides(&self) -> SshExtrasOverrides {
        SshExtrasOverrides {
            transfer_mode: self.transfer_mode,
            agent_forwarding: self.options.agent_forwarding,
            x11: self.options.x11.clone(),
            forwards: self.options.forwards.clone(),
        }
    }

    /// The session's own transfer limit unit.
    pub fn transfer_overrides(&self) -> TransferOverrides {
        TransferOverrides {
            transfer_limit: self.transfer_limit,
        }
    }

    /// How the session authenticates and negotiates: its own units over the built-in baseline.
    pub fn connection_settings(&self) -> SshConnectionSettings {
        self.connection_overrides().effective()
    }

    /// What an SSH terminal session asks for beyond connecting: its own units over the
    /// built-in baseline.
    pub fn extras_settings(&self) -> SshExtrasSettings {
        self.extras_overrides().effective()
    }
}
