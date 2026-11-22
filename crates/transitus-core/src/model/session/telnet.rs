use serde::{Deserialize, Serialize};

use crate::model::{CredentialChoice, ProxyChoice, TELNET_PORT, TelnetOverrides, TelnetSettings};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct TelnetSessionConfig {
    pub host: String,
    /// The port; absent inherits (23).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The terminal type sent to the server; absent inherits (`xterm-256color`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_type: Option<String>,
    /// The vault entry of the device login; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialChoice>,
    /// The jump host or proxy the session connects through; absent inherits (direct).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyChoice>,
    /// Whether a credential inherited from a profile may be sent over Telnet, which encrypts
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

impl TelnetSessionConfig {
    /// The port a connection dials: the session's own, else 23.
    pub fn dial_port(&self) -> u16 {
        self.port.unwrap_or(TELNET_PORT)
    }

    pub fn overrides(&self) -> TelnetOverrides {
        TelnetOverrides {
            terminal_type: self.terminal_type.clone(),
        }
    }

    /// The Telnet negotiation: the session's own units over the built-in baseline.
    pub fn settings(&self) -> TelnetSettings {
        self.overrides().effective()
    }

    /// This config with every unit set to `settings` (a connection's resolved values).
    pub fn with_settings(&self, settings: TelnetSettings) -> Self {
        Self {
            terminal_type: Some(settings.terminal_type),
            ..self.clone()
        }
    }
}
