//! Domain model: sessions, folders, profiles, button bars, broadcast
//! groups, and the generic profile resolver shared between them.
//!
//! This module defines pure data - no storage I/O, no settings/policy,
//! no vault contents, no transport.

mod accent;
mod broadcast_group;
mod button_bar;
mod color_profile;
mod credential_ref;
mod credential_source;
mod highlight_profile;
mod inherit;
mod keepalive_profile;
mod key_mapping_profile;
mod port_knock;
mod protocol_profile;
mod protocol_settings;
mod proxy_ref;
mod rdp_gateway;
mod resolve;
mod script_secret;
mod script_settings;
mod script_triggers;
mod session;
mod ssh_config_profile;
mod ssh_options;
mod tags;
mod terminal_settings;
mod transfer_limit;

pub use crate::tab_title::{TabTitle, TabTitleMode};
pub use accent::SessionAccent;
pub use broadcast_group::{BroadcastGroup, BroadcastGroupId};
pub use button_bar::{Button, ButtonBar, ButtonBarId};
pub use color_profile::{ColorProfile, ColorProfileId, Rgb};
pub use credential_ref::CredentialRef;
pub use credential_source::{
    BitwardenDataDir, CredentialSourceError, CredentialSources, SourceConfig, SourceKind,
    SourceUnlock,
};
pub use highlight_profile::{
    HighlightColor, HighlightProfile, HighlightProfileId, HighlightRole, HighlightRule, TextStyle,
};
pub(crate) use inherit::inheritable;
pub use inherit::{
    AlgorithmChoice, CredentialChoice, InheritUnit, ProfileChoice, RdpScale, RdpShare,
    SmartCardKey, Source,
};
pub use keepalive_profile::{
    CustomKeepalive, KeepaliveProfile, KeepaliveProfileId, KeepaliveSequence, KeyNameError,
};
pub use key_mapping_profile::{
    ChordError, ChordKey, KeyAction, KeyBinding, KeyChord, KeyMappingProfile, KeyMappingProfileId,
};
pub use port_knock::{
    KNOCK_TCP_WAIT, KnockError, KnockProtocol, KnockSequence, KnockStep, MAX_KNOCK_DELAY_MS,
    MAX_KNOCK_STEPS, MAX_KNOCK_TOTAL_DELAY_MS,
};
pub use protocol_profile::{
    BuiltinOverlay, FtpProtocolProfile, LocalShellProtocolProfile, OverlayCheck, ProfileProtocol,
    ProtocolProfile, ProtocolProfileId, RDP_MAX_SCALE_PERCENT, RDP_MIN_SCALE_PERCENT,
    RdpProtocolProfile, ScpProtocolProfile, SerialProtocolProfile, SftpProtocolProfile,
    SshProtocolProfile, TelnetProtocolProfile, VncProtocolProfile, adopt_legacy_reconnect_attempts,
};
pub use protocol_settings::{
    CleartextOverrides, CleartextSettings, CleartextSources, RDP_PORT, SSH_PORT, TELNET_PORT,
    TransferOverrides, TransferSettings, TransferSources, VNC_PORT,
};
pub use protocol_settings::{
    ConnectAttemptsOverrides, ConnectAttemptsSettings, ConnectAttemptsSources,
    ConnectThroughOverrides, ConnectThroughSettings, ConnectThroughSources, EndpointOverrides,
    EndpointSettings, EndpointSources, FtpOverrides, FtpSettings, FtpSources, KeepaliveOverrides,
    KeepaliveSettings, KeepaliveSources, LoginOverrides, LoginSettings, LoginSources, RdpOverrides,
    RdpSettings, RdpSources, RemoteDesktopUiOverrides, RemoteDesktopUiSettings,
    RemoteDesktopUiSources, SerialLineOverrides, SerialLineSettings, SerialLineSources,
    SshConnectionOverrides, SshConnectionSettings, SshConnectionSources, SshExtrasOverrides,
    SshExtrasSettings, SshExtrasSources, TabTitleOverrides, TabTitleSettings, TabTitleSources,
    TelnetOverrides, TelnetSettings, TelnetSources, TerminalGroupSettings, TerminalOverrides,
    TerminalSources, TypographyGroupSettings, TypographyOverrides, TypographySources, VncOverrides,
    VncSettings, VncSources,
};
pub use protocol_settings::{
    DEFAULT_WORD_DELIMITERS, FontFamily, SCROLLBACK_DEFAULT_LINES, SCROLLBACK_MAX_LINES,
    WordDelimiters,
};
pub use proxy_ref::{MAX_PROXY_USERNAME_LEN, ProxyChoice, ProxyRef, ProxyRefError, SocksVersion};
pub use rdp_gateway::{
    GatewayCredential, GatewayRoute, LocalAddress, MAX_RDP_GATEWAY_HOST_LEN, RDP_GATEWAY_PORT,
    RdpGateway, RdpGatewayChoice, RdpGatewayError, RdpGatewayTransport, RdpGatewayUsage,
};
pub use resolve::{ProfileResolver, resolve};
pub use script_secret::{
    ScriptIdentity, ScriptSecretError, ScriptSecretName, ScriptSecretValueRule,
};
pub use script_settings::{
    AskSetting, ChangeRefused, DefaultValue, EffectiveDefault, EntryProblem, LoadedSettings,
    ParamOverride, RunScope, ScopeTarget, ScriptEntry, ScriptResultWindow, ScriptScope,
    ScriptSettings, ScriptSettingsError, ScriptTableProblem, SettingsProblem, SettingsStamp,
    VaultField, VaultRef,
};
pub use script_triggers::{
    CronError, CronSchedule, ScriptTriggers, SessionScope, TriggerKind, TriggerKindId, TriggerSpec,
    TriggersError,
};
pub use session::{
    ClipboardSharing, RdpChannelGate, RdpChannelOverrides, RdpChannelSettings, RdpDriveShare,
    RdpMonitorChoice, RdpMonitorChoiceError, RdpSmartCardShare,
};
pub use session::{
    ConnectionSettings, DataBits, FlowControl, Folder, FolderId, FtpConfigError, FtpSecurity,
    FtpSessionConfig, LocalShellConfig, MAX_FTP_USERNAME_LEN, Parity, ProtocolConfig,
    RdpBarPosition, RdpDisplayOverrides, RdpSecurity, RdpSessionConfig, SerialSessionConfig,
    Session, SessionId, SshAuthMethod, SshSessionConfig, StopBits, TelnetSessionConfig,
    TransferMode, Units, VncDisplayOverrides, VncDisplaySettings, VncSessionConfig,
};
pub use session::{VncClipboard, VncScaleMode, VncSecurityPreference};
pub use ssh_config_profile::{SshConfigProfile, SshConfigProfileId};
pub use ssh_options::{
    ForwardingFeature, InlineAlgorithms, InlineCompression, PortForwardSpec, SmartCardKeyChoice,
    SmartCardKeyId, SmartCardKeyIdError, SpecError, SshForwardingGate, SshOptionSettings,
    SshSessionOptions, X11Mode, X11Settings,
};
pub use tags::{TagError, Tags};
pub use terminal_settings::{SessionLogging, TerminalSettings};
pub use transfer_limit::TransferLimit;

/// Defines a `Copy` newtype wrapping a random [`uuid::Uuid`] with transparent
/// serde support, used for every opaque entity id and reference in the model
/// (sessions, folders, profiles, credentials).
macro_rules! id_type {
    (@type $name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(
            Clone, Copy, Debug, PartialEq, Eq, Hash, ::serde::Serialize, ::serde::Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub ::uuid::Uuid);

        impl $name {
            /// Generates a new random id.
            pub fn random() -> Self {
                Self(::uuid::Uuid::new_v4())
            }
        }
    };
    ($name:ident, $doc:literal) => {
        $crate::model::id_type!(@type $name, $doc);

        // Inline, so a profile's `id` is a plain UUID string and its schema defines no type of
        // its own next to the API's own id types.
        #[cfg(feature = "jsonschema")]
        impl ::schemars::JsonSchema for $name {
            fn inline_schema() -> bool {
                true
            }

            fn schema_name() -> ::std::borrow::Cow<'static, str> {
                stringify!($name).into()
            }

            fn json_schema(_: &mut ::schemars::SchemaGenerator) -> ::schemars::Schema {
                ::schemars::json_schema!({ "type": "string", "format": "uuid" })
            }
        }
    };
    // Named in the schema as `$schema_name` with a description, so typings share one alias.
    ($name:ident, $doc:literal, schema $schema_name:literal, $schema_doc:literal) => {
        $crate::model::id_type!(@type $name, $doc);

        #[cfg(feature = "jsonschema")]
        impl ::schemars::JsonSchema for $name {
            fn schema_name() -> ::std::borrow::Cow<'static, str> {
                $schema_name.into()
            }

            fn json_schema(_: &mut ::schemars::SchemaGenerator) -> ::schemars::Schema {
                ::schemars::json_schema!({
                    "description": $schema_doc,
                    "type": "string",
                    "format": "uuid"
                })
            }
        }
    };
}
pub(crate) use id_type;
