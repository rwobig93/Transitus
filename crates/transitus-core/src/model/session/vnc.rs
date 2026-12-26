use serde::{Deserialize, Serialize};

use super::is_default;
use crate::model::{
    CredentialChoice, ProxyChoice, RemoteDesktopUiOverrides, RemoteDesktopUiSettings, VNC_PORT,
    VncOverrides, VncSettings,
};

/// VNC session settings as a session stores them; a unit left out inherits. The username
/// is the session's own. Multi-monitor layout is VNC multi-monitor's.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct VncDisplayOverrides {
    /// Which RFB security type to negotiate; absent inherits (the strongest both sides offer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<VncSecurityPreference>,
    /// VeNCrypt Plain (no TLS) sends the password in cleartext; absent inherits (off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_plaintext_credentials: Option<bool>,
    /// Username for the types that take one (VeNCrypt Plain, Apple ARD, RA2) and for SSH jump
    /// hosts on the way; the password comes from the session's vault credential.
    #[serde(default)]
    pub username: Option<String>,
    /// Open the session in view-only mode; absent inherits (off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_only: Option<bool>,
    /// How the remote desktop is scaled into the tab; absent inherits (fit to tab).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale: Option<VncScaleMode>,
    /// Which clipboard directions are enabled; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clipboard: Option<VncClipboard>,
}

/// The units a file that stores `settings` loads as (every value set), as it was written before
/// field-level inheritance.
impl From<VncDisplaySettings> for VncDisplayOverrides {
    fn from(settings: VncDisplaySettings) -> Self {
        Self {
            security: Some(settings.security),
            allow_plaintext_credentials: Some(settings.allow_plaintext_credentials),
            username: settings.username,
            view_only: Some(settings.view_only),
            scale: Some(settings.scale),
            clipboard: Some(settings.clipboard),
        }
    }
}

/// VNC session settings, resolved: what a connection uses. Its table is the one sessions
/// stored before field-level inheritance.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VncDisplaySettings {
    /// Which RFB security type to negotiate.
    pub security: VncSecurityPreference,
    /// VeNCrypt Plain (no TLS) sends the password in cleartext; off unless opted in.
    pub allow_plaintext_credentials: bool,
    /// Username for the types that take one (VeNCrypt Plain, Apple ARD, RA2) and for SSH jump
    /// hosts on the way; the password comes from the session's vault credential.
    pub username: Option<String>,
    /// Open the session in view-only mode (no keyboard, pointer or clipboard sent).
    pub view_only: bool,
    pub scale: VncScaleMode,
    /// Which clipboard directions are enabled; none by default.
    pub clipboard: VncClipboard,
}

/// How a VNC session picks its security type: the strongest both sides support, or one pinned
/// type (the connection fails if the server does not offer it).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum VncSecurityPreference {
    #[default]
    Auto,
    None,
    VncAuth,
    VeNCrypt,
    Tight,
    /// RealVNC RA2/RA2ne (128 and 256 bit).
    Ra2,
    /// Apple Remote Desktop.
    Ard,
    /// UltraVNC MS-Logon II.
    MsLogonIi,
}

impl VncSecurityPreference {
    pub const ALL: [Self; 8] = [
        Self::Auto,
        Self::None,
        Self::VncAuth,
        Self::VeNCrypt,
        Self::Tight,
        Self::Ra2,
        Self::Ard,
        Self::MsLogonIi,
    ];

    /// Whether every security type a session with this preference may negotiate checks the
    /// server's identity before credentials cross: VeNCrypt over TLS (its certificate) and RA2
    /// (its key). VeNCrypt Plain, allowed by `allow_plaintext_credentials`, does not.
    pub fn authenticates_server(self, allow_plaintext_credentials: bool) -> bool {
        match self {
            Self::Ra2 => true,
            Self::VeNCrypt => !allow_plaintext_credentials,
            Self::Auto | Self::None | Self::VncAuth | Self::Tight | Self::Ard | Self::MsLogonIi => {
                false
            }
        }
    }
}

/// How the remote desktop is scaled into the tab.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum VncScaleMode {
    /// Blur-free whole factors, falling back to fit.
    #[default]
    Smart,
    Fit,
    /// One remote pixel per screen pixel.
    Actual,
}

/// Clipboard directions a VNC session allows (deny by default, like OSC 52).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum VncClipboard {
    #[default]
    Off,
    ToRemote,
    FromRemote,
    Both,
}

impl VncClipboard {
    pub fn to_remote(self) -> bool {
        matches!(self, Self::ToRemote | Self::Both)
    }

    pub fn from_remote(self) -> bool {
        matches!(self, Self::FromRemote | Self::Both)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct VncSessionConfig {
    pub host: String,
    /// The port; absent inherits (5900).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Security and display; a unit left out, or the whole table, inherits.
    #[serde(default, skip_serializing_if = "is_default")]
    pub display: VncDisplayOverrides,
    /// The vault entry holding the password; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialChoice>,
    /// The jump host or proxy the session connects through; absent inherits (direct).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyChoice>,
    /// Show the action bar over the remote desktop; absent inherits (shown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_bar: Option<bool>,
    /// Whether a credential inherited from a profile may be sent over a connection that does
    /// not authenticate and encrypt it; absent inherits (off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_cleartext_credential: Option<bool>,
    /// Seconds one connect attempt may take; absent inherits (30).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_secs: Option<u16>,
    /// Total connect attempts, the first included, which also bound the reconnects of a lost
    /// connection; absent inherits (5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_attempts: Option<u8>,
}

impl VncSessionConfig {
    /// The port a connection dials: the session's own, else 5900.
    pub fn dial_port(&self) -> u16 {
        self.port.unwrap_or(VNC_PORT)
    }

    /// The session's own units of the VNC group.
    pub fn overrides(&self) -> VncOverrides {
        let display = &self.display;
        VncOverrides {
            security: display.security,
            allow_plaintext_credentials: display.allow_plaintext_credentials,
            view_only: display.view_only,
            scale: display.scale,
            clipboard: display.clipboard,
        }
    }

    /// Security and display: the session's own units over the built-in baseline.
    pub fn settings(&self) -> VncSettings {
        self.overrides().effective()
    }

    /// What a connection uses: [`Self::settings`] and the session's username.
    pub fn display_settings(&self) -> VncDisplaySettings {
        let settings = self.settings();
        VncDisplaySettings {
            security: settings.security,
            allow_plaintext_credentials: settings.allow_plaintext_credentials,
            username: self.display.username.clone(),
            view_only: settings.view_only,
            scale: settings.scale,
            clipboard: settings.clipboard,
        }
    }

    /// The tab around the remote desktop: the session's own units over the built-in baseline.
    pub fn ui(&self) -> RemoteDesktopUiSettings {
        RemoteDesktopUiOverrides {
            action_bar: self.action_bar,
        }
        .effective()
    }
}

#[cfg(test)]
mod tests;
