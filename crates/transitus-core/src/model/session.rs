use serde::{Deserialize, Serialize};

use crate::model::{
    credential_ref::CredentialRef, id_type, proxy_ref::ProxyRef, ssh_options::SshSessionOptions,
    terminal_settings::TerminalSettings,
};

id_type!(SessionId, "Unique id of a [`Session`].");
id_type!(FolderId, "Unique id of a [`Folder`].");

/// A folder in the session tree. Membership is by [`Folder::parent`]
/// reference rather than nested structs, so folders stay flat and
/// per-file-diffable when stored one file per entity (2-2).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Folder {
    pub id: FolderId,
    pub name: String,
    pub parent: Option<FolderId>,
    pub schema_version: u32,
    /// Position among the siblings of one parent: lower first. `None` sorts after every ordered
    /// sibling, then by the usual name rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<u32>,
}

impl Folder {
    /// Current schema version for [`Folder`], consumed by storage
    /// migrations (2-2).
    pub const SCHEMA_VERSION: u32 = 1;
}

/// A saved connection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub id: SessionId,
    pub name: String,
    pub folder: FolderId,
    pub tags: Vec<String>,
    pub protocol: ProtocolConfig,
    pub schema_version: u32,
    /// Terminal profile and logging choices; applies to SSH, Telnet and serial sessions.
    #[serde(default)]
    pub terminal: TerminalSettings,
    /// Position among the siblings of one parent: lower first. `None` sorts after every ordered
    /// sibling, then by the usual name rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<u32>,
}

impl Session {
    /// Current schema version for [`Session`], consumed by storage
    /// migrations (2-2).
    pub const SCHEMA_VERSION: u32 = 1;
}

/// Per-protocol session configuration. Every variant carries an optional
/// [`CredentialRef`]; network protocols also carry an optional
/// [`ProxyRef`] (not applicable to [`SerialSessionConfig`], a local port).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "protocol")]
pub enum ProtocolConfig {
    Ssh(SshSessionConfig),
    Telnet(TelnetSessionConfig),
    Serial(SerialSessionConfig),
    Rdp(RdpSessionConfig),
    Vnc(VncSessionConfig),
}

impl ProtocolConfig {
    /// The credential referenced by this protocol config, if any.
    pub fn credential(&self) -> Option<CredentialRef> {
        match self {
            ProtocolConfig::Ssh(c) => c.credential,
            ProtocolConfig::Telnet(c) => c.credential,
            ProtocolConfig::Serial(c) => c.credential,
            ProtocolConfig::Rdp(c) => c.credential,
            ProtocolConfig::Vnc(c) => c.credential,
        }
    }

    /// The proxy referenced by this protocol config, if any. Always `None`
    /// for [`ProtocolConfig::Serial`], which has no proxy concept.
    pub fn proxy(&self) -> Option<&ProxyRef> {
        match self {
            ProtocolConfig::Ssh(c) => c.proxy.as_ref(),
            ProtocolConfig::Telnet(c) => c.proxy.as_ref(),
            ProtocolConfig::Serial(_) => None,
            ProtocolConfig::Rdp(c) => c.proxy.as_ref(),
            ProtocolConfig::Vnc(c) => c.proxy.as_ref(),
        }
    }
}

/// SSH authentication method. Concrete auth modules (FIDO, Kerberos,
/// PKCS#11, agent forwarding) are implemented in phase 5 (D9); this only
/// selects which one a session uses.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum SshAuthMethod {
    Password,
    PublicKey,
    Agent,
    KeyboardInteractive,
}

/// Which protocol carries file transfers for an SSH session (5-12). An explicit per-session
/// choice: the client never negotiates between the two on its own, so a server that has no
/// SFTP is never quietly switched to legacy SCP.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
pub struct SshSessionConfig {
    pub host: String,
    pub port: u16,
    pub auth_method: SshAuthMethod,
    /// Reference to the [`crate::model::SshConfigProfile`] governing
    /// KEX/cipher/MAC/host-key algorithm selection (5-3 fills it out,
    /// resolved via [`crate::model::resolve`]).
    pub algorithm_profile: Option<crate::model::SshConfigProfileId>,
    pub credential: Option<CredentialRef>,
    pub proxy: Option<ProxyRef>,
    /// File transfer protocol (5-12); sessions saved before it existed have none and get SFTP.
    #[serde(default)]
    pub transfer_mode: TransferMode,
    /// Forwards, agent and X11 forwarding, inline algorithms, Kerberos delegation and smart card
    /// key; absent in sessions saved before they existed.
    #[serde(default, skip_serializing_if = "SshSessionOptions::is_default")]
    pub options: SshSessionOptions,
}

impl Default for SshSessionConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 22,
            auth_method: SshAuthMethod::Password,
            algorithm_profile: None,
            credential: None,
            proxy: None,
            transfer_mode: TransferMode::default(),
            options: SshSessionOptions::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TelnetSessionConfig {
    pub host: String,
    pub port: u16,
    pub terminal_type: String,
    pub credential: Option<CredentialRef>,
    pub proxy: Option<ProxyRef>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DataBits {
    Five,
    Six,
    Seven,
    Eight,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Parity {
    None,
    Odd,
    Even,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StopBits {
    One,
    Two,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlowControl {
    None,
    Software,
    Hardware,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SerialSessionConfig {
    pub port: String,
    pub baud_rate: u32,
    pub data_bits: DataBits,
    pub parity: Parity,
    pub stop_bits: StopBits,
    pub flow_control: FlowControl,
    /// No proxy field: a serial port is a local device, not reachable via
    /// an HTTP/SOCKS/session proxy.
    pub credential: Option<CredentialRef>,
}

/// RDP display negotiation (7-2). The resolution always follows the window; multi-monitor
/// layout is 7-3's.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RdpDisplaySettings {
    /// Desktop scale factor to ask the server for, in percent (100-500), overriding the OS
    /// scale of the window (known-issues.md, HiDPI blur). `None` follows the OS scale.
    #[serde(default)]
    pub scale_percent: Option<u32>,
}

/// How an RDP session authenticates before the desktop is shown (security.md section 4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RdpSecurity {
    /// Network Level Authentication (CredSSP over TLS, NTLM or Kerberos); the server must
    /// support it or the connection fails. The default.
    #[default]
    Nla,
    /// Legacy opt-out: TLS only, the server's own logon screen after connecting. A standing
    /// warning is shown for the life of the session.
    TlsOnly,
}

/// Auto-reconnect attempts after a lost connection when a session saved before 7-2 has none.
pub const RDP_DEFAULT_RECONNECT_ATTEMPTS: u32 = 5;

fn rdp_default_reconnect_attempts() -> u32 {
    RDP_DEFAULT_RECONNECT_ATTEMPTS
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RdpSessionConfig {
    pub host: String,
    pub port: u16,
    pub display: RdpDisplaySettings,
    pub credential: Option<CredentialRef>,
    pub proxy: Option<ProxyRef>,
    /// Sessions saved before 7-2 have none and get NLA.
    #[serde(default)]
    pub security: RdpSecurity,
    /// How many times a lost connection is retried with backoff before giving up; 0 turns
    /// auto-reconnect off.
    #[serde(default = "rdp_default_reconnect_attempts")]
    pub reconnect_attempts: u32,
    /// Virtual channels (7-4); sessions saved before 7-4 have none and share nothing.
    #[serde(default)]
    pub channels: RdpChannelSettings,
}

/// The clipboard directions a session shares. VNC (7-9) and RDP (7-4) offer the same choice.
pub type ClipboardSharing = VncClipboard;

/// What an RDP session shares with the server over virtual channels (7-4). Everything is off
/// by default: the clipboard in both directions and every local folder.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RdpChannelSettings {
    /// Clipboard text directions.
    pub clipboard: ClipboardSharing,
    /// The one local folder the server may use as a drive; `None` shares no files. Only this
    /// folder and what is inside it is visible to the server, never the rest of the disk.
    pub drive: Option<RdpDriveShare>,
    /// The one local smart card reader the server may use (7-11); `None` redirects none.
    /// Other local readers stay hidden from the server.
    pub smartcard: Option<RdpSmartCardShare>,
}

/// A local folder shared with an RDP server as a drive (7-4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpDriveShare {
    pub path: std::path::PathBuf,
}

/// A local smart card reader redirected to an RDP server (7-11), by its PC/SC name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpSmartCardShare {
    pub reader: String,
    /// 7-12 fallback for smart card NLA (a no-go): turn NLA off for this session only so the
    /// card signs in at the server's own sign-in screen. Off by default and for sessions saved
    /// before 7-12; the admin policy can forbid it ([`RdpChannelGate::smartcard_nla_fallback`]).
    #[serde(default)]
    pub sign_in_without_nla: bool,
}

/// The administrator's switches for RDP virtual channels (7-4, security.md section 10): a
/// channel turned off here is off in every session, whatever the session asks for. Both are
/// allowed unless an admin policy says otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RdpChannelGate {
    pub clipboard: bool,
    pub drive_redirection: bool,
    /// Smart card redirection (7-11).
    pub smartcard_redirection: bool,
    /// 7-12: a session may turn NLA off to sign in with its redirected smart card. Forbidding it
    /// only blocks that per-session sign-in; a session whose own security is TLS-only keeps its
    /// reader (redirection itself is `smartcard_redirection`).
    pub smartcard_nla_fallback: bool,
}

impl Default for RdpChannelGate {
    fn default() -> Self {
        Self {
            clipboard: true,
            drive_redirection: true,
            smartcard_redirection: true,
            smartcard_nla_fallback: true,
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
        }
    }

    /// Whether a session with `settings` signs in with its smart card, NLA off (7-12).
    pub fn signs_in_with_card(&self, settings: &RdpChannelSettings) -> bool {
        self.apply(settings)
            .smartcard
            .is_some_and(|share| share.sign_in_without_nla)
    }
}

/// VNC session settings (7-9). Every field defaults, so sessions saved before a field existed
/// load unchanged. Multi-monitor layout is 7-6's.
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
}

/// How the remote desktop is scaled into the tab.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
pub struct VncSessionConfig {
    pub host: String,
    pub port: u16,
    pub display: VncDisplaySettings,
    pub credential: Option<CredentialRef>,
    pub proxy: Option<ProxyRef>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        ColorProfileId, HighlightProfileId, InlineAlgorithms, KeepaliveProfileId, PortForwardSpec,
        SessionLogging, SmartCardKeyChoice, X11Mode, X11Settings,
    };

    fn sample_session() -> Session {
        Session {
            id: SessionId::random(),
            name: "core-sw-1".into(),
            folder: FolderId::random(),
            tags: vec!["core".into(), "datacenter-a".into()],
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                host: "10.0.0.1".into(),
                port: 22,
                auth_method: SshAuthMethod::PublicKey,
                algorithm_profile: None,
                credential: Some(CredentialRef::random()),
                proxy: None,
                transfer_mode: TransferMode::default(),
                ..Default::default()
            }),
            schema_version: Session::SCHEMA_VERSION,
            terminal: TerminalSettings::default(),
            order: None,
        }
    }

    fn populated_session() -> Session {
        Session {
            terminal: TerminalSettings {
                color_profile: Some(ColorProfileId::random()),
                highlight_profile: Some(HighlightProfileId::random()),
                keepalive_profile: Some(KeepaliveProfileId::random()),
                logging: SessionLogging::On,
            },
            order: Some(3),
            ..sample_session()
        }
    }

    #[test]
    fn a_session_saved_before_terminal_settings_and_order_loads_with_defaults() {
        let mut value = serde_json::to_value(sample_session()).expect("serialize");
        let object = value.as_object_mut().expect("session object");
        assert!(object.remove("terminal").is_some(), "the field is written");
        assert!(
            !object.contains_key("order"),
            "an unset order is not written"
        );
        let session: Session = serde_json::from_value(value).expect("an older session loads");

        assert_eq!(session.terminal, TerminalSettings::default());
        assert_eq!(session.terminal.logging, SessionLogging::Inherit);
        assert_eq!(session.order, None);

        let toml = toml::to_string(&session).expect("serialize");
        assert!(
            !toml.contains("order"),
            "an unset order stays out of the file"
        );
    }

    fn ssh_mut(session: &mut Session) -> &mut SshSessionConfig {
        match &mut session.protocol {
            ProtocolConfig::Ssh(ssh) => ssh,
            other => panic!("not an ssh session: {other:?}"),
        }
    }

    #[test]
    fn an_ssh_session_saved_before_options_loads_with_defaults_and_stays_without_them() {
        let text = toml::to_string(&sample_session()).expect("serialize");
        assert!(
            !text.contains("options"),
            "untouched options are not written: {text}"
        );
        let mut older: Session = toml::from_str(&text).expect("an older file loads");
        assert!(ssh_mut(&mut older).options.is_default());

        let resaved = toml::to_string(&older).expect("serialize");
        assert_eq!(resaved, text);

        ssh_mut(&mut older).options.agent_forwarding = true;
        assert!(
            toml::to_string(&older)
                .expect("serialize")
                .contains("agent_forwarding")
        );
    }

    #[test]
    fn fully_populated_ssh_options_round_trip_through_toml_and_json() {
        let mut original = sample_session();
        ssh_mut(&mut original).options = SshSessionOptions {
            forwards: vec![
                PortForwardSpec::Local {
                    bind_addr: "0.0.0.0".into(),
                    bind_port: 8080,
                    remote_host: "db".into(),
                    remote_port: 5432,
                    allow_non_loopback_bind: true,
                },
                PortForwardSpec::Remote {
                    remote_bind_addr: String::new(),
                    remote_bind_port: 9000,
                    local_host: "web".into(),
                    local_port: 80,
                    allow_non_loopback_bind: false,
                },
                PortForwardSpec::Dynamic {
                    bind_addr: "::1".into(),
                    bind_port: 1080,
                    allow_non_loopback_bind: false,
                    socks_auth_required: true,
                },
            ],
            agent_forwarding: true,
            x11: X11Settings {
                mode: X11Mode::Trusted,
                screen: 1,
                display_override: Some("localhost:0".into()),
            },
            algorithm_override: Some(InlineAlgorithms {
                kex: vec!["curve25519-sha256".into()],
                host_key_algorithms: vec!["ssh-ed25519".into()],
                ciphers: vec!["aes256-gcm@openssh.com".into()],
                macs: vec!["hmac-sha2-256-etm@openssh.com".into()],
                compression: true,
                allow_legacy: false,
            }),
            delegate_credentials: true,
            smartcard_key: Some(SmartCardKeyChoice {
                token_label: Some("token".into()),
                key_label: None,
                fingerprint: Some("SHA256:abc".into()),
            }),
        };

        let text = toml::to_string(&original).expect("serialize");
        assert!(text.contains("kind = \"dynamic\""), "{text}");
        assert!(text.contains("mode = \"trusted\""), "{text}");
        assert_eq!(original, toml::from_str::<Session>(&text).expect("toml"));

        let json = serde_json::to_string(&original).expect("serialize");
        assert_eq!(
            original,
            serde_json::from_str::<Session>(&json).expect("json")
        );
    }

    #[test]
    fn a_folder_saved_before_order_loads_unordered_and_stays_without_it() {
        let id = serde_json::to_value(FolderId::random()).expect("id");
        let older =
            serde_json::json!({ "id": id, "name": "Lab", "parent": null, "schema_version": 1 });
        let folder: Folder = serde_json::from_value(older).expect("an older folder loads");

        assert_eq!(folder.order, None);
        let toml = toml::to_string(&folder).expect("serialize");
        assert!(!toml.contains("order"), "{toml}");
    }

    #[test]
    fn a_populated_session_round_trips_through_toml_and_json() {
        let original = populated_session();

        let toml = toml::to_string(&original).expect("serialize");
        assert!(toml.contains("logging = \"on\""), "{toml}");
        assert!(toml.contains("order = 3"), "{toml}");
        assert_eq!(original, toml::from_str::<Session>(&toml).expect("toml"));

        let json = serde_json::to_string(&original).expect("serialize");
        assert_eq!(
            original,
            serde_json::from_str::<Session>(&json).expect("json")
        );
    }

    #[test]
    fn session_logging_names_are_a_stable_file_format() {
        for (logging, name) in [
            (SessionLogging::Inherit, "inherit"),
            (SessionLogging::Off, "off"),
            (SessionLogging::On, "on"),
        ] {
            let settings = TerminalSettings {
                logging,
                ..TerminalSettings::default()
            };
            let toml = toml::to_string(&settings).expect("serialize");
            assert!(toml.contains(&format!("logging = \"{name}\"")), "{toml}");
        }
    }

    #[test]
    fn session_round_trips_through_json() {
        let original = sample_session();

        let json = serde_json::to_string(&original).expect("serialize");
        let reconstructed: Session = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(original, reconstructed);
    }

    #[test]
    fn folder_round_trips_through_toml() {
        let original = Folder {
            id: FolderId::random(),
            name: "Datacenter A".into(),
            parent: Some(FolderId::random()),
            schema_version: Folder::SCHEMA_VERSION,
            order: Some(2),
        };

        let toml = toml::to_string(&original).expect("serialize");
        let reconstructed: Folder = toml::from_str(&toml).expect("deserialize");

        assert_eq!(original, reconstructed);
    }

    #[test]
    fn the_transfer_mode_defaults_to_sftp_and_sessions_saved_without_it_still_load() {
        assert_eq!(TransferMode::default(), TransferMode::Sftp);

        let mut value = serde_json::to_value(sample_session()).expect("serialize");
        let ssh = value
            .get_mut("protocol")
            .and_then(|protocol| protocol.as_object_mut())
            .expect("protocol");
        assert!(
            ssh.remove("transfer_mode").is_some(),
            "the field is written"
        );
        let session: Session = serde_json::from_value(value).expect("an older session loads");

        let ProtocolConfig::Ssh(config) = session.protocol else {
            panic!("ssh session");
        };
        assert_eq!(config.transfer_mode, TransferMode::Sftp);
    }

    #[test]
    fn every_transfer_mode_round_trips_through_toml() {
        for mode in [
            TransferMode::Sftp,
            TransferMode::Scp,
            TransferMode::SftpWithScpFallback,
        ] {
            let mut session = sample_session();
            let ProtocolConfig::Ssh(config) = &mut session.protocol else {
                panic!("ssh session");
            };
            config.transfer_mode = mode;

            let text = toml::to_string(&session).expect("serialize");
            let back: Session = toml::from_str(&text).expect("deserialize");

            assert_eq!(back, session, "{mode:?}");
        }
    }

    #[test]
    fn vnc_settings_saved_before_they_existed_load_as_safe_defaults_and_round_trip() {
        let old: VncSessionConfig =
            toml::from_str("host = \"kvm\"\nport = 5900\n[display]\n").expect("old session");
        assert_eq!(old.display, VncDisplaySettings::default());
        assert_eq!(old.display.clipboard, VncClipboard::Off);
        assert!(!old.display.allow_plaintext_credentials && !old.display.view_only);

        let config = VncSessionConfig {
            host: "kvm".into(),
            port: 5901,
            display: VncDisplaySettings {
                security: VncSecurityPreference::VeNCrypt,
                allow_plaintext_credentials: false,
                username: Some("ops".into()),
                view_only: true,
                scale: VncScaleMode::Fit,
                clipboard: VncClipboard::FromRemote,
            },
            credential: None,
            proxy: None,
        };
        let text = toml::to_string(&config).expect("serialize");
        assert_eq!(toml::from_str::<VncSessionConfig>(&text).unwrap(), config);
        assert!(config.display.clipboard.from_remote() && !config.display.clipboard.to_remote());
    }

    #[test]
    fn an_rdp_session_saved_before_7_2_loads_with_nla_and_default_reconnects() {
        let text = r#"
            id = "6f1f0c4e-2b6a-4a57-9a0e-8d8f0f6f1a11"
            name = "win"
            folder = "0b8c1c52-5a0e-4a8e-9e55-4d0ad4c0e0a1"
            tags = []
            schema_version = 1
            [protocol]
            protocol = "Rdp"
            host = "win.example"
            port = 3389
            [protocol.display]
        "#;
        let session: Session = toml::from_str(text).expect("an older RDP session loads");
        let ProtocolConfig::Rdp(config) = session.protocol else {
            panic!("rdp session");
        };
        assert_eq!(config.security, RdpSecurity::Nla);
        assert_eq!(config.reconnect_attempts, RDP_DEFAULT_RECONNECT_ATTEMPTS);
        assert_eq!(config.display.scale_percent, None);
        assert_eq!(config.channels, RdpChannelSettings::default());
        assert_eq!(config.channels.clipboard, ClipboardSharing::Off);
        assert_eq!(config.channels.drive, None);
        assert_eq!(config.channels.smartcard, None);
    }

    #[test]
    fn rdp_channels_round_trip_and_the_gate_turns_off_what_policy_forbids() {
        let channels = RdpChannelSettings {
            clipboard: ClipboardSharing::Both,
            drive: Some(RdpDriveShare {
                path: std::path::PathBuf::from("/home/me/share"),
            }),
            smartcard: Some(RdpSmartCardShare {
                reader: "Yubico YubiKey OTP+FIDO+CCID 0".into(),
                sign_in_without_nla: false,
            }),
        };
        let text = toml::to_string(&channels).expect("serialize");
        assert_eq!(
            toml::from_str::<RdpChannelSettings>(&text).expect("deserialize"),
            channels
        );

        assert_eq!(RdpChannelGate::default().apply(&channels), channels);
        let no_clipboard = RdpChannelGate {
            clipboard: false,
            ..RdpChannelGate::default()
        }
        .apply(&channels);
        assert_eq!(no_clipboard.clipboard, ClipboardSharing::Off);
        assert_eq!(no_clipboard.drive, channels.drive);
        let no_drive = RdpChannelGate {
            drive_redirection: false,
            ..RdpChannelGate::default()
        }
        .apply(&channels);
        assert_eq!(no_drive.drive, None);
        assert_eq!(no_drive.clipboard, ClipboardSharing::Both);
        assert_eq!(no_drive.smartcard, channels.smartcard);
        // 7-11: the smart card switch turns off the smart card and nothing else.
        let no_smartcard = RdpChannelGate {
            smartcard_redirection: false,
            ..RdpChannelGate::default()
        }
        .apply(&channels);
        assert_eq!(no_smartcard.smartcard, None);
        assert_eq!(no_smartcard.drive, channels.drive);
    }

    /// 7-12: smart card sign-in without NLA is per session, off for sessions saved before it,
    /// and the admin policy turns it off without taking the reader from a TLS-only session.
    #[test]
    fn the_smart_card_nla_fallback_is_per_session_and_the_policy_forbids_it() {
        let text = "[smartcard]\nreader = \"Reader 0\"\n";
        let older: RdpChannelSettings = toml::from_str(text).expect("a 7-11 share loads");
        assert_eq!(
            older.smartcard.as_ref().map(|s| s.sign_in_without_nla),
            Some(false)
        );
        let allowed = RdpChannelGate::default();
        assert!(!allowed.signs_in_with_card(&older));

        let signing_in = RdpChannelSettings {
            smartcard: Some(RdpSmartCardShare {
                reader: "Reader 0".into(),
                sign_in_without_nla: true,
            }),
            ..RdpChannelSettings::default()
        };
        let text = toml::to_string(&signing_in).expect("serialize");
        assert_eq!(
            toml::from_str::<RdpChannelSettings>(&text).expect("deserialize"),
            signing_in
        );
        assert!(allowed.signs_in_with_card(&signing_in));
        assert_eq!(allowed.apply(&signing_in), signing_in);
        assert_eq!(allowed.apply(&older), older);

        let forbidden = RdpChannelGate {
            smartcard_nla_fallback: false,
            ..RdpChannelGate::default()
        };
        assert!(!forbidden.signs_in_with_card(&signing_in));
        assert_eq!(
            forbidden.apply(&signing_in),
            older,
            "the reader stays, without the sign-in: the session keeps NLA"
        );
        // The gate does not see the session's security, so a TLS-only session (NLA off by its
        // own setting) keeps its reader exactly like any other.
        assert_eq!(
            forbidden.apply(&older),
            older,
            "the policy does not take the reader from a session without sign-in"
        );
    }

    /// Constructs one of every [`ProtocolConfig`] variant and checks that
    /// `credential` (all variants) and `proxy` (all but serial) round-trip
    /// through the accessor methods, proving every variant actually carries
    /// those fields rather than just compiling by accident.
    #[test]
    fn every_protocol_variant_carries_credential_and_applicable_proxy() {
        let credential = CredentialRef::random();
        let proxy = ProxyRef::Http {
            host: "proxy.example".into(),
            port: 3128,
            credential: None,
        };

        let variants = [
            ProtocolConfig::Ssh(SshSessionConfig {
                host: "host".into(),
                port: 22,
                auth_method: SshAuthMethod::Password,
                algorithm_profile: None,
                credential: Some(credential),
                proxy: Some(proxy.clone()),
                transfer_mode: TransferMode::default(),
                ..Default::default()
            }),
            ProtocolConfig::Telnet(TelnetSessionConfig {
                host: "host".into(),
                port: 23,
                terminal_type: "vt100".into(),
                credential: Some(credential),
                proxy: Some(proxy.clone()),
            }),
            ProtocolConfig::Serial(SerialSessionConfig {
                port: "COM1".into(),
                baud_rate: 9600,
                data_bits: DataBits::Eight,
                parity: Parity::None,
                stop_bits: StopBits::One,
                flow_control: FlowControl::None,
                credential: Some(credential),
            }),
            ProtocolConfig::Rdp(RdpSessionConfig {
                host: "host".into(),
                port: 3389,
                display: RdpDisplaySettings::default(),
                credential: Some(credential),
                proxy: Some(proxy.clone()),
                security: RdpSecurity::default(),
                reconnect_attempts: RDP_DEFAULT_RECONNECT_ATTEMPTS,
                channels: RdpChannelSettings::default(),
            }),
            ProtocolConfig::Vnc(VncSessionConfig {
                host: "host".into(),
                port: 5900,
                display: VncDisplaySettings::default(),
                credential: Some(credential),
                proxy: Some(proxy.clone()),
            }),
        ];

        for variant in &variants {
            assert_eq!(variant.credential(), Some(credential));
            match variant {
                ProtocolConfig::Serial(_) => assert_eq!(variant.proxy(), None),
                _ => assert_eq!(variant.proxy(), Some(&proxy)),
            }
        }
    }
}
