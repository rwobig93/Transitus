use serde::{Deserialize, Serialize};

use super::{rdp::RdpSecurity, vnc::VncClipboard};
use crate::model::RdpShare;

/// The channels an RDP session stores; a unit left out inherits.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct RdpChannelOverrides {
    /// Clipboard text directions; absent inherits (both).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clipboard: Option<ClipboardSharing>,
    /// The one local folder the server may use as a drive; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive: Option<RdpShare<RdpDriveShare>>,
    /// The one local smart card reader the server may use; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smartcard: Option<RdpShare<RdpSmartCardShare>>,
    /// Redirect WebAuthn requests of the server to this computer's Windows Hello or security
    /// keys; absent inherits (off). The admin policy can forbid it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn: Option<bool>,
    /// Ask the user to allow or deny every redirected WebAuthn request; absent inherits (on).
    /// The admin policy can force it on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn_prompt: Option<bool>,
    /// Play the server's sound on this computer's default output device; absent inherits (off).
    /// The admin policy can forbid it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_output: Option<bool>,
    /// Draw through the graphics pipeline with H.264 when Cisco's OpenH264 library is present;
    /// absent inherits (off). The admin policy can forbid it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h264: Option<bool>,
    /// Draw through the graphics pipeline even without H.264; absent inherits (off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graphics_pipeline: Option<bool>,
}

/// The units a file that stores `settings` loads as (every value set, a missing share unset),
/// as it was written before field-level inheritance.
impl From<RdpChannelSettings> for RdpChannelOverrides {
    fn from(settings: RdpChannelSettings) -> Self {
        Self {
            clipboard: Some(settings.clipboard),
            drive: settings.drive.map(RdpShare::On),
            smartcard: settings.smartcard.map(RdpShare::On),
            webauthn: Some(settings.webauthn),
            webauthn_prompt: Some(settings.webauthn_prompt),
            audio_output: Some(settings.audio_output),
            h264: Some(settings.h264),
            graphics_pipeline: Some(settings.graphics_pipeline),
        }
    }
}

/// The clipboard directions a session shares. VNC and RDP offer the same choice.
pub type ClipboardSharing = VncClipboard;

/// What an RDP session shares with the server over virtual channels, resolved. By
/// default only the clipboard, in both directions (the admin policy can turn it off); no local
/// folder or smart card reader. Its table is the one sessions stored before field-level
/// inheritance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RdpChannelSettings {
    /// Clipboard text directions.
    pub clipboard: ClipboardSharing,
    /// The one local folder the server may use as a drive; `None` shares no files. Only this
    /// folder and what is inside it is visible to the server, never the rest of the disk.
    pub drive: Option<RdpDriveShare>,
    /// The one local smart card reader the server may use; `None` redirects none.
    /// Other local readers stay hidden from the server.
    pub smartcard: Option<RdpSmartCardShare>,
    /// Whether the server's WebAuthn requests (web and app sign-ins inside the remote session)
    /// reach this computer's Windows Hello or security keys. Off by default; the admin policy
    /// wins.
    pub webauthn: bool,
    /// Whether the user must allow or deny each WebAuthn request before it reaches a key. The
    /// prompt shows the site and the remote host; a timeout denies. On by default, and the admin
    /// policy can force it. Read only while `webauthn` is on.
    pub webauthn_prompt: bool,
    /// Whether the server's sound plays on this computer's default output device. Off by
    /// default; the admin policy wins.
    pub audio_output: bool,
    /// Whether the server may draw through the graphics pipeline with H.264, decoded by Cisco's
    /// OpenH264 library when it is present. Off by default; the admin policy wins.
    pub h264: bool,
    /// Whether the server may draw through the graphics pipeline (progressive, ClearCodec)
    /// even without H.264. Off by default; no admin policy.
    pub graphics_pipeline: bool,
}

impl Default for RdpChannelSettings {
    fn default() -> Self {
        Self {
            clipboard: ClipboardSharing::Both,
            drive: None,
            smartcard: None,
            webauthn: false,
            webauthn_prompt: true,
            audio_output: false,
            h264: false,
            graphics_pipeline: false,
        }
    }
}

/// A local folder shared with an RDP server as a drive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct RdpDriveShare {
    pub path: std::path::PathBuf,
    /// The server may read the folder but not change it. Off for shares saved before this
    /// existed, which stay read and write.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_only: bool,
}

impl RdpDriveShare {
    /// A read and write share of `path`.
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            path: path.into(),
            read_only: false,
        }
    }
}

/// A local smart card reader redirected to an RDP server, by its PC/SC name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct RdpSmartCardShare {
    pub reader: String,
    /// Fallback for smart card NLA (a no-go): turn NLA off for this session only so the
    /// card signs in at the server's own sign-in screen. Off by default and for sessions saved
    /// before smart card sign-in without NLA; the admin policy can forbid it ([`RdpChannelGate::smartcard_nla_fallback`]).
    #[serde(default)]
    pub sign_in_without_nla: bool,
}

/// The administrator's switches for RDP virtual channels (security.md section 10): a
/// channel turned off here is off in every session, whatever the session asks for. Both are
/// allowed unless an admin policy says otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RdpChannelGate {
    pub clipboard: bool,
    pub drive_redirection: bool,
    /// Smart card redirection.
    pub smartcard_redirection: bool,
    /// A session may turn NLA off to sign in with its redirected smart card. Forbidding it
    /// only blocks that per-session sign-in; a session whose own security is TLS-only keeps its
    /// reader (redirection itself is `smartcard_redirection`).
    pub smartcard_nla_fallback: bool,
    /// WebAuthn redirection is allowed.
    pub webauthn_redirection: bool,
    /// Every WebAuthn request asks the user first, whatever the session says.
    pub webauthn_prompt_forced: bool,
    /// A session may run without NLA (TLS only). When `false` the editor and the automation API
    /// refuse a TLS-only session and the connect path refuses one already stored.
    pub tls_only: bool,
    /// Audio output is allowed.
    pub audio_output: bool,
    /// The graphics pipeline with H.264 is allowed.
    pub h264: bool,
    /// Every RDP session must connect through an RD Gateway, whatever its gateway usage says.
    pub gateway_required: bool,
}

impl Default for RdpChannelGate {
    fn default() -> Self {
        Self {
            clipboard: true,
            drive_redirection: true,
            smartcard_redirection: true,
            smartcard_nla_fallback: true,
            webauthn_redirection: true,
            webauthn_prompt_forced: false,
            tls_only: true,
            audio_output: true,
            h264: true,
            gateway_required: false,
        }
    }
}

impl RdpChannelGate {
    /// `settings` with every channel this gate forbids turned off.
    pub fn apply(&self, settings: &RdpChannelSettings) -> RdpChannelSettings {
        RdpChannelSettings {
            clipboard: if self.clipboard {
                settings.clipboard
            } else {
                ClipboardSharing::Off
            },
            drive: settings.drive.clone().filter(|_| self.drive_redirection),
            smartcard: settings
                .smartcard
                .clone()
                .filter(|_| self.smartcard_redirection)
                .map(|share| RdpSmartCardShare {
                    sign_in_without_nla: share.sign_in_without_nla && self.smartcard_nla_fallback,
                    ..share
                }),
            webauthn: settings.webauthn && self.webauthn_redirection,
            webauthn_prompt: settings.webauthn_prompt || self.webauthn_prompt_forced,
            audio_output: settings.audio_output && self.audio_output,
            h264: settings.h264 && self.h264,
            graphics_pipeline: settings.graphics_pipeline,
        }
    }

    /// Whether a session with `settings` signs in with its smart card, NLA off.
    pub fn signs_in_with_card(&self, settings: &RdpChannelSettings) -> bool {
        self.apply(settings)
            .smartcard
            .is_some_and(|share| share.sign_in_without_nla)
    }

    /// Whether a session with `security` may connect: TLS only needs [`Self::tls_only`].
    pub fn permits(&self, security: RdpSecurity) -> bool {
        security == RdpSecurity::Nla || self.tls_only
    }

    /// Whether a session may connect with or without a gateway (`has_gateway`).
    pub fn permits_route(&self, has_gateway: bool) -> bool {
        has_gateway || !self.gateway_required
    }
}

#[cfg(test)]
mod tests;
