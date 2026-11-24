use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize};

use super::is_default;
use super::rdp_channels::RdpChannelOverrides;
use crate::model::{
    ConnectAttemptsSettings, CredentialChoice, ProxyChoice, RDP_PORT, RdpGatewayChoice,
    RdpOverrides, RdpScale, RdpSettings, RemoteDesktopUiOverrides, RemoteDesktopUiSettings,
};

/// RDP display negotiation as a session stores it; a unit left out inherits. The
/// resolution always follows the window.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct RdpDisplayOverrides {
    /// Desktop scale factor to ask the server for, in percent (100-500), overriding the OS
    /// scale of the window (known-issues.md, HiDPI blur); absent inherits (follow the OS scale).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale_percent: Option<RdpScale>,
    /// Which local monitors the session uses; absent inherits (a window, the tab).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitors: Option<RdpMonitorChoice>,
}

/// Most monitors a [`RdpMonitorChoice`] may leave out.
pub const MAX_LEFT_OUT_MONITORS: usize = 32;
/// Longest monitor name, in characters, a [`RdpMonitorChoice`] may carry.
pub const MAX_MONITOR_NAME_LEN: usize = 128;

/// The local monitors an RDP session uses. Monitors are remembered by OS name and the ones
/// left out are stored, so a monitor plugged in later starts selected.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct RdpMonitorChoice {
    /// Full screen on the selected monitors instead of a tab.
    pub on_monitors: bool,
    /// Names of the monitors not used for full screen.
    pub left_out: BTreeSet<String>,
    /// One desktop spanning the selected monitors instead of one per monitor.
    pub span: bool,
}

/// Why a [`RdpMonitorChoice`] cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RdpMonitorChoiceError {
    #[error("more than {MAX_LEFT_OUT_MONITORS} monitors are left out")]
    TooManyMonitors,
    #[error("a monitor name is longer than {MAX_MONITOR_NAME_LEN} characters")]
    NameTooLong,
    #[error("a monitor name contains a control character")]
    NameControl,
}

impl RdpMonitorChoice {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Checks the left-out list (at most 32 names, each at most 128 characters, no control
    /// characters).
    pub fn validate(&self) -> Result<(), RdpMonitorChoiceError> {
        if self.left_out.len() > MAX_LEFT_OUT_MONITORS {
            return Err(RdpMonitorChoiceError::TooManyMonitors);
        }
        for name in &self.left_out {
            if name.chars().count() > MAX_MONITOR_NAME_LEN {
                return Err(RdpMonitorChoiceError::NameTooLong);
            }
            if name.chars().any(char::is_control) {
                return Err(RdpMonitorChoiceError::NameControl);
            }
        }
        Ok(())
    }
}

/// How an RDP session authenticates before the desktop is shown (security.md section 4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum RdpSecurity {
    /// Network Level Authentication (CredSSP over TLS, NTLM or Kerberos); the server must
    /// support it or the connection fails. The default.
    #[default]
    Nla,
    /// Legacy opt-out: TLS only, the server's own logon screen after connecting. A standing
    /// warning is shown for the life of the session.
    TlsOnly,
}

/// The edge of the remote desktop the remote action bar sits on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum RdpBarPosition {
    /// A column on the left edge. The default.
    #[default]
    Left,
    /// A row along the top edge.
    Top,
    /// A column on the right edge.
    Right,
    /// A row along the bottom edge.
    Bottom,
}

impl RdpBarPosition {
    pub const ALL: [Self; 4] = [Self::Left, Self::Top, Self::Right, Self::Bottom];

    /// Whether the bar is a column (left or right edge) rather than a row.
    pub const fn is_vertical(self) -> bool {
        matches!(self, Self::Left | Self::Right)
    }
}

/// Reads the connect attempts of a stored session: a whole number held to
/// [`ConnectAttemptsSettings::ATTEMPTS`].
fn attempts_from_wire<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u8>, D::Error> {
    Ok(Option::<u32>::deserialize(deserializer)?.map(ConnectAttemptsSettings::clamp_attempts))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct RdpSessionConfig {
    pub host: String,
    /// The port; absent inherits (3389).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Scale and monitors; a unit left out, or the whole table, inherits.
    #[serde(default, skip_serializing_if = "is_default")]
    pub display: RdpDisplayOverrides,
    /// The vault entry the session signs in with; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialChoice>,
    /// The jump host or proxy the session connects through; absent inherits (direct).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyChoice>,
    /// How the session authenticates; absent inherits (NLA), as in sessions saved before RDP support.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<RdpSecurity>,
    /// Seconds one connect attempt may take; absent inherits (30).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_secs: Option<u16>,
    /// Total connect attempts, the first included, which also bound the reconnects of a lost
    /// connection; absent inherits (5). Sessions saved before this read the `reconnect_attempts`
    /// they stored (0, which turned reconnecting off, reads as one attempt).
    #[serde(
        default,
        alias = "reconnect_attempts",
        deserialize_with = "attempts_from_wire",
        skip_serializing_if = "Option::is_none"
    )]
    pub connect_attempts: Option<u8>,
    /// Virtual channels; units left out inherit (the clipboard both ways, nothing else).
    #[serde(default, skip_serializing_if = "is_default")]
    pub channels: RdpChannelOverrides,
    /// Show the action bar over the remote desktop; absent inherits (shown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_bar: Option<bool>,
    /// The edge the action bar sits on; absent inherits (left).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_bar_position: Option<RdpBarPosition>,
    /// The RD Gateway the session reaches the server through; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<RdpGatewayChoice>,
}

impl RdpSessionConfig {
    /// The port a connection dials: the session's own, else 3389.
    pub fn dial_port(&self) -> u16 {
        self.port.unwrap_or(RDP_PORT)
    }

    /// The session's own units of the RDP group.
    pub fn overrides(&self) -> RdpOverrides {
        RdpOverrides {
            security: self.security,
            scale: self.display.scale_percent,
            monitors: self.display.monitors.clone(),
            clipboard: self.channels.clipboard,
            drive: self.channels.drive.clone(),
            smartcard: self.channels.smartcard.clone(),
            webauthn: self.channels.webauthn,
            webauthn_prompt: self.channels.webauthn_prompt,
            audio_output: self.channels.audio_output,
            h264: self.channels.h264,
            graphics_pipeline: self.channels.graphics_pipeline,
            action_bar_position: self.action_bar_position,
            gateway: self.gateway.clone(),
        }
    }

    /// Security, display and channels: the session's own units over the built-in baseline.
    pub fn settings(&self) -> RdpSettings {
        self.overrides().effective()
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
