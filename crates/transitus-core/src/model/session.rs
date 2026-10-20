use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::model::inherit::v1_wire;
use crate::model::{
    AlgorithmChoice, FtpOverrides, FtpSettings, ProtocolProfileId, RdpOverrides, RdpScale,
    RdpSettings, RdpShare, RemoteDesktopUiOverrides, RemoteDesktopUiSettings, SerialLineOverrides,
    SerialLineSettings, SmartCardKey, SshConnectionOverrides, SshConnectionSettings,
    SshExtrasOverrides, SshExtrasSettings, TelnetOverrides, TelnetSettings, VncOverrides,
    VncSettings, credential_ref::CredentialRef, id_type, proxy_ref::ProxyRef,
    ssh_options::SshSessionOptions, terminal_settings::TerminalSettings,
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
    /// The folder holding the session; `None` puts it at the top level of the session tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<FolderId>,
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
    /// A one-line summary shown in the session panel tooltip; never contains a line break.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Free-form notes; may span several lines.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    /// The protocol profile this session inherits from; `None` is the protocol default profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_profile: Option<ProtocolProfileId>,
}

impl Session {
    /// Current schema version for [`Session`], consumed by storage
    /// migrations (2-2).
    pub const SCHEMA_VERSION: u32 = 1;

    /// Sets the one-line description: line breaks become single spaces and the ends are trimmed.
    pub fn set_description(&mut self, text: &str) {
        let lines: Vec<&str> = text
            .split(['\r', '\n'])
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        self.description = lines.join(" ");
    }
}

/// Per-protocol session configuration. Every variant carries an optional
/// [`CredentialRef`]; network protocols also carry an optional
/// [`ProxyRef`] (not applicable to [`SerialSessionConfig`], a local port).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(tag = "protocol")]
pub enum ProtocolConfig {
    Ssh(SshSessionConfig),
    Telnet(TelnetSessionConfig),
    Serial(SerialSessionConfig),
    Rdp(RdpSessionConfig),
    Vnc(VncSessionConfig),
    /// A file session over SFTP. It connects like [`Self::Ssh`] (same settings, jump hosts and
    /// admin locks); the terminal-only settings and `transfer_mode` are not used.
    Sftp(SshSessionConfig),
    /// A file session over legacy SCP, otherwise like [`Self::Sftp`].
    Scp(SshSessionConfig),
    /// A file session over FTP or FTPS.
    Ftp(FtpSessionConfig),
}

impl ProtocolConfig {
    /// The credential referenced by this protocol config, if any.
    pub fn credential(&self) -> Option<CredentialRef> {
        match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                c.credential
            }
            ProtocolConfig::Telnet(c) => c.credential,
            ProtocolConfig::Serial(c) => c.credential,
            ProtocolConfig::Rdp(c) => c.credential,
            ProtocolConfig::Vnc(c) => c.credential,
            ProtocolConfig::Ftp(c) => c.credential,
        }
    }

    /// The credential slot of this protocol config.
    pub fn credential_mut(&mut self) -> &mut Option<CredentialRef> {
        match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                &mut c.credential
            }
            ProtocolConfig::Telnet(c) => &mut c.credential,
            ProtocolConfig::Serial(c) => &mut c.credential,
            ProtocolConfig::Rdp(c) => &mut c.credential,
            ProtocolConfig::Vnc(c) => &mut c.credential,
            ProtocolConfig::Ftp(c) => &mut c.credential,
        }
    }

    /// The proxy referenced by this protocol config, if any. Always `None`
    /// for [`ProtocolConfig::Serial`], which has no proxy concept.
    pub fn proxy(&self) -> Option<&ProxyRef> {
        match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                c.proxy.as_ref()
            }
            ProtocolConfig::Telnet(c) => c.proxy.as_ref(),
            ProtocolConfig::Serial(_) => None,
            ProtocolConfig::Rdp(c) => c.proxy.as_ref(),
            ProtocolConfig::Vnc(c) => c.proxy.as_ref(),
            ProtocolConfig::Ftp(c) => c.proxy.as_ref(),
        }
    }

    /// The proxy slot of this protocol config; `None` for [`ProtocolConfig::Serial`].
    pub fn proxy_mut(&mut self) -> Option<&mut Option<ProxyRef>> {
        match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                Some(&mut c.proxy)
            }
            ProtocolConfig::Telnet(c) => Some(&mut c.proxy),
            ProtocolConfig::Serial(_) => None,
            ProtocolConfig::Rdp(c) => Some(&mut c.proxy),
            ProtocolConfig::Vnc(c) => Some(&mut c.proxy),
            ProtocolConfig::Ftp(c) => Some(&mut c.proxy),
        }
    }

    /// The SSH connection settings of an SSH, SFTP or SCP session. They connect the same way,
    /// so the connection, jump host and admin lock rules read them through this.
    pub fn ssh(&self) -> Option<&SshSessionConfig> {
        match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => Some(c),
            _ => None,
        }
    }

    /// Mutable [`Self::ssh`].
    pub fn ssh_mut(&mut self) -> Option<&mut SshSessionConfig> {
        match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => Some(c),
            _ => None,
        }
    }

    /// The host name or address and port of a network session; `None` for serial.
    pub fn endpoint(&self) -> Option<(&str, u16)> {
        match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                Some((&c.host, c.port))
            }
            ProtocolConfig::Telnet(c) => Some((&c.host, c.port)),
            ProtocolConfig::Serial(_) => None,
            ProtocolConfig::Rdp(c) => Some((&c.host, c.port)),
            ProtocolConfig::Vnc(c) => Some((&c.host, c.port)),
            ProtocolConfig::Ftp(c) => Some((&c.host, c.port)),
        }
    }

    /// Whether this is a file session (SFTP, SCP, FTP) rather than a terminal or remote desktop.
    pub const fn is_file_session(&self) -> bool {
        matches!(
            self,
            ProtocolConfig::Sftp(_) | ProtocolConfig::Scp(_) | ProtocolConfig::Ftp(_)
        )
    }

    /// The short name of the session type shown to users (`SSH`, `SFTP`, ...); an FTP session
    /// that uses TLS is `FTPS`.
    pub fn kind_label(&self) -> &'static str {
        match self {
            ProtocolConfig::Ssh(_) => "SSH",
            ProtocolConfig::Telnet(_) => "Telnet",
            ProtocolConfig::Serial(_) => "Serial",
            ProtocolConfig::Rdp(_) => "RDP",
            ProtocolConfig::Vnc(_) => "VNC",
            ProtocolConfig::Sftp(_) => "SFTP",
            ProtocolConfig::Scp(_) => "SCP",
            ProtocolConfig::Ftp(c) if c.settings().security.is_tls() => "FTPS",
            ProtocolConfig::Ftp(_) => "FTP",
        }
    }

    /// The resolved SSH connection settings of an SSH, SFTP or SCP session.
    pub fn ssh_connection(&self) -> Option<SshConnectionSettings> {
        self.ssh().map(SshSessionConfig::connection_settings)
    }

    /// The resolved SSH extras (transfer mode, forwarding) of an SSH, SFTP or SCP session.
    pub fn ssh_extras(&self) -> Option<SshExtrasSettings> {
        self.ssh().map(SshSessionConfig::extras_settings)
    }

    /// The resolved Telnet settings of a Telnet session.
    pub fn telnet(&self) -> Option<TelnetSettings> {
        match self {
            ProtocolConfig::Telnet(c) => Some(c.settings()),
            _ => None,
        }
    }

    /// The resolved line settings of a serial session.
    pub fn serial_line(&self) -> Option<SerialLineSettings> {
        match self {
            ProtocolConfig::Serial(c) => Some(c.line()),
            _ => None,
        }
    }

    /// The resolved FTP settings of an FTP session.
    pub fn ftp(&self) -> Option<FtpSettings> {
        match self {
            ProtocolConfig::Ftp(c) => Some(c.settings()),
            _ => None,
        }
    }

    /// The resolved RDP settings of an RDP session.
    pub fn rdp(&self) -> Option<RdpSettings> {
        match self {
            ProtocolConfig::Rdp(c) => Some(c.settings()),
            _ => None,
        }
    }
}

/// SSH authentication method. Concrete auth modules (FIDO, Kerberos,
/// PKCS#11, agent forwarding) are implemented in phase 5 (D9); this only
/// selects which one a session uses.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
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
    pub port: u16,
    /// How the session signs in; absent inherits (public key).
    #[serde(default, serialize_with = "v1_wire::auth_method")]
    pub auth_method: Option<SshAuthMethod>,
    /// Reference to the [`crate::model::SshConfigProfile`] governing
    /// KEX/cipher/MAC/host-key algorithm selection (5-3 fills it out,
    /// resolved via [`crate::model::resolve`]).
    pub algorithm_profile: Option<crate::model::SshConfigProfileId>,
    pub credential: Option<CredentialRef>,
    pub proxy: Option<ProxyRef>,
    /// The login name; used before the credential's name and the prompt, also when this session
    /// is a jump host. Shared by SSH, SFTP and SCP sessions; absent in sessions saved before it
    /// existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// File transfer protocol (5-12); absent inherits (SFTP), as in sessions saved before it
    /// existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_mode: Option<TransferMode>,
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
            auth_method: Some(SshAuthMethod::Password),
            algorithm_profile: None,
            credential: None,
            proxy: None,
            username: None,
            transfer_mode: Some(TransferMode::default()),
            options: SshSessionOptions::default(),
        }
    }
}

impl SshSessionConfig {
    /// The saved login name, trimmed; `None` when unset or blank.
    pub fn login_name(&self) -> Option<&str> {
        self.username
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
    }

    /// Checks a login name by the FTP rules: at most 255 bytes, no control characters.
    pub fn validate_username(name: &str) -> Result<(), FtpConfigError> {
        FtpSessionConfig::validate_username(name)
    }

    /// The session's own units of the SSH connection group. The algorithm profile, inline
    /// algorithms and smart card key keep their single-layer form here: a smart card key of
    /// `None` reads as unset (the signer chooses).
    pub fn connection_overrides(&self) -> SshConnectionOverrides {
        SshConnectionOverrides {
            auth_method: self.auth_method.clone(),
            algorithms: AlgorithmChoice::from_parts(
                self.algorithm_profile,
                self.options.algorithm_override.clone(),
            ),
            delegate_credentials: self.options.delegate_credentials,
            smartcard_key: self.options.smartcard_key.clone().map(SmartCardKey::Key),
        }
    }

    /// The session's own units of the SSH extras group; the forwards list is the session's.
    pub fn extras_overrides(&self) -> SshExtrasOverrides {
        SshExtrasOverrides {
            transfer_mode: self.transfer_mode,
            agent_forwarding: self.options.agent_forwarding,
            x11: self.options.x11.clone(),
            forwards: Some(self.options.forwards.clone()),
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

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct TelnetSessionConfig {
    pub host: String,
    pub port: u16,
    /// The terminal type sent to the server; absent inherits (`xterm-256color`).
    #[serde(default, serialize_with = "v1_wire::terminal_type")]
    pub terminal_type: Option<String>,
    pub credential: Option<CredentialRef>,
    pub proxy: Option<ProxyRef>,
}

impl TelnetSessionConfig {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum DataBits {
    Five,
    Six,
    Seven,
    Eight,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum Parity {
    None,
    Odd,
    Even,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum StopBits {
    One,
    Two,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum FlowControl {
    None,
    Software,
    Hardware,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct SerialSessionConfig {
    pub port: String,
    /// The line settings; absent ones inherit (115200 baud, 8 data bits, no parity, 1 stop bit,
    /// no flow control).
    #[serde(default, serialize_with = "v1_wire::baud_rate")]
    pub baud_rate: Option<u32>,
    #[serde(default, serialize_with = "v1_wire::data_bits")]
    pub data_bits: Option<DataBits>,
    #[serde(default, serialize_with = "v1_wire::parity")]
    pub parity: Option<Parity>,
    #[serde(default, serialize_with = "v1_wire::stop_bits")]
    pub stop_bits: Option<StopBits>,
    #[serde(default, serialize_with = "v1_wire::flow_control")]
    pub flow_control: Option<FlowControl>,
    /// No proxy field: a serial port is a local device, not reachable via
    /// an HTTP/SOCKS/session proxy.
    pub credential: Option<CredentialRef>,
}

impl SerialSessionConfig {
    pub fn line_overrides(&self) -> SerialLineOverrides {
        SerialLineOverrides {
            baud_rate: self.baud_rate,
            data_bits: self.data_bits,
            parity: self.parity,
            stop_bits: self.stop_bits,
            flow_control: self.flow_control,
        }
    }

    /// The line settings: the session's own units over the built-in baseline.
    pub fn line(&self) -> SerialLineSettings {
        self.line_overrides().effective()
    }

    /// This config with every line unit set to `line` (a connection's resolved values).
    pub fn with_line(&self, line: SerialLineSettings) -> Self {
        Self {
            baud_rate: Some(line.baud_rate),
            data_bits: Some(line.data_bits),
            parity: Some(line.parity),
            stop_bits: Some(line.stop_bits),
            flow_control: Some(line.flow_control),
            ..self.clone()
        }
    }
}

/// RDP display negotiation as a session stores it (7-2); a unit left out inherits. The
/// resolution always follows the window.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct RdpDisplayOverrides {
    /// Desktop scale factor to ask the server for, in percent (100-500), overriding the OS
    /// scale of the window (known-issues.md, HiDPI blur); absent inherits (follow the OS scale).
    #[serde(default, serialize_with = "v1_wire::rdp_scale")]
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

/// Auto-reconnect attempts after a lost connection when nothing else chooses.
pub const RDP_DEFAULT_RECONNECT_ATTEMPTS: u32 = 5;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct RdpSessionConfig {
    pub host: String,
    pub port: u16,
    pub display: RdpDisplayOverrides,
    pub credential: Option<CredentialRef>,
    pub proxy: Option<ProxyRef>,
    /// How the session authenticates; absent inherits (NLA), as in sessions saved before 7-2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<RdpSecurity>,
    /// How many times a lost connection is retried with backoff before giving up; 0 turns
    /// auto-reconnect off. Absent inherits (5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconnect_attempts: Option<u32>,
    /// Virtual channels (7-4); units left out inherit (the clipboard both ways, nothing else).
    #[serde(default)]
    pub channels: RdpChannelOverrides,
    /// Show the action bar over the remote desktop; absent inherits (shown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_bar: Option<bool>,
}

impl RdpSessionConfig {
    /// The session's own units of the RDP group.
    pub fn overrides(&self) -> RdpOverrides {
        RdpOverrides {
            security: self.security,
            reconnect_attempts: self.reconnect_attempts,
            scale: self.display.scale_percent,
            monitors: self.display.monitors.clone(),
            clipboard: self.channels.clipboard,
            drive: self.channels.drive.clone(),
            smartcard: self.channels.smartcard.clone(),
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

/// The channels an RDP session stores (7-4); a unit left out inherits.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct RdpChannelOverrides {
    /// Clipboard text directions; absent inherits (both).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clipboard: Option<ClipboardSharing>,
    /// The one local folder the server may use as a drive; absent inherits (none).
    #[serde(default, serialize_with = "v1_wire::rdp_share")]
    pub drive: Option<RdpShare<RdpDriveShare>>,
    /// The one local smart card reader the server may use (7-11); absent inherits (none).
    #[serde(default, serialize_with = "v1_wire::rdp_share")]
    pub smartcard: Option<RdpShare<RdpSmartCardShare>>,
}

/// The units a file that stores `settings` loads as (every value set, a missing share unset),
/// as it was written before field-level inheritance.
impl From<RdpChannelSettings> for RdpChannelOverrides {
    fn from(settings: RdpChannelSettings) -> Self {
        Self {
            clipboard: Some(settings.clipboard),
            drive: settings.drive.map(RdpShare::On),
            smartcard: settings.smartcard.map(RdpShare::On),
        }
    }
}

/// The clipboard directions a session shares. VNC (7-9) and RDP (7-4) offer the same choice.
pub type ClipboardSharing = VncClipboard;

/// What an RDP session shares with the server over virtual channels (7-4), resolved. By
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
    /// The one local smart card reader the server may use (7-11); `None` redirects none.
    /// Other local readers stay hidden from the server.
    pub smartcard: Option<RdpSmartCardShare>,
}

impl Default for RdpChannelSettings {
    fn default() -> Self {
        Self {
            clipboard: ClipboardSharing::Both,
            drive: None,
            smartcard: None,
        }
    }
}

/// A local folder shared with an RDP server as a drive (7-4).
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

/// A local smart card reader redirected to an RDP server (7-11), by its PC/SC name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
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
    /// A session may run without NLA (TLS only). When `false` the editor and the automation API
    /// refuse a TLS-only session and the connect path refuses one already stored.
    pub tls_only: bool,
}

impl Default for RdpChannelGate {
    fn default() -> Self {
        Self {
            clipboard: true,
            drive_redirection: true,
            smartcard_redirection: true,
            smartcard_nla_fallback: true,
            tls_only: true,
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

    /// Whether a session with `security` may connect: TLS only needs [`Self::tls_only`].
    pub fn permits(&self, security: RdpSecurity) -> bool {
        security == RdpSecurity::Nla || self.tls_only
    }
}

/// VNC session settings as a session stores them (7-9); a unit left out inherits. The username
/// is the session's own. Multi-monitor layout is 7-6's.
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
    /// How the remote desktop is scaled into the tab; absent inherits (smart).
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

/// VNC session settings (7-9), resolved: what a connection uses. Its table is the one sessions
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
    pub port: u16,
    pub display: VncDisplayOverrides,
    pub credential: Option<CredentialRef>,
    pub proxy: Option<ProxyRef>,
    /// Show the action bar over the remote desktop; absent inherits (shown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_bar: Option<bool>,
}

impl VncSessionConfig {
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

/// FTP and FTPS session settings. A port left out of a file or an API call is the default of
/// the security (21, or 990 for implicit TLS).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct FtpSessionConfig {
    pub host: String,
    #[serde(default = "ftp_default_port")]
    pub port: u16,
    /// How the connections are protected; absent inherits (explicit TLS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<FtpSecurity>,
    /// The sign-in name; without one the user name of the credential is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default)]
    pub credential: Option<CredentialRef>,
    /// Passive mode (the client opens the data connections), which works through NAT and
    /// firewalls; absent inherits (on).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passive: Option<bool>,
    #[serde(default)]
    pub proxy: Option<ProxyRef>,
}

fn ftp_default_port() -> u16 {
    FtpSettings::builtin().security.default_port()
}

impl Default for FtpSessionConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: ftp_default_port(),
            security: Some(FtpSecurity::default()),
            username: None,
            credential: None,
            passive: Some(true),
            proxy: None,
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

    /// Checks what the connection would send: a host, a port and a user name of at most 255
    /// bytes without control characters.
    pub fn validate(&self) -> Result<(), FtpConfigError> {
        if self.host.trim().is_empty() {
            return Err(FtpConfigError::EmptyHost);
        }
        if self.port == 0 {
            return Err(FtpConfigError::ZeroPort);
        }
        self.username
            .as_deref()
            .map_or(Ok(()), Self::validate_username)
    }

    /// Checks a sign-in name: at most 255 bytes, no control characters.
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

/// [`FtpSessionConfig`] as read: the port may be missing, its default then follows the security.
#[derive(Deserialize)]
struct FtpSessionFields {
    host: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    security: Option<FtpSecurity>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    credential: Option<CredentialRef>,
    #[serde(default)]
    passive: Option<bool>,
    #[serde(default)]
    proxy: Option<ProxyRef>,
}

impl<'de> Deserialize<'de> for FtpSessionConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let fields = FtpSessionFields::deserialize(deserializer)?;
        let security = FtpOverrides {
            security: fields.security,
            passive: None,
        }
        .effective()
        .security;
        Ok(Self {
            host: fields.host,
            port: fields.port.unwrap_or_else(|| security.default_port()),
            security: fields.security,
            username: fields.username,
            credential: fields.credential,
            passive: fields.passive,
            proxy: fields.proxy,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        ColorProfileId, HighlightProfileId, InlineAlgorithms, InlineCompression,
        KeepaliveProfileId, PortForwardSpec, ProfileChoice, SessionLogging, SmartCardKeyChoice,
        TabTitle, TabTitleMode, X11Mode, X11Settings,
    };

    fn sample_session() -> Session {
        Session {
            id: SessionId::random(),
            name: "core-sw-1".into(),
            folder: Some(FolderId::random()),
            tags: vec!["core".into(), "datacenter-a".into()],
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                host: "10.0.0.1".into(),
                port: 22,
                auth_method: Some(SshAuthMethod::PublicKey),
                algorithm_profile: None,
                credential: Some(CredentialRef::random()),
                proxy: None,
                transfer_mode: Some(TransferMode::default()),
                ..Default::default()
            }),
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        }
    }

    fn populated_session() -> Session {
        Session {
            terminal: TerminalSettings {
                color_profile: Some(ProfileChoice::Use(ColorProfileId::random())),
                highlight_profile: Some(ProfileChoice::Use(HighlightProfileId::random())),
                keepalive_profile: Some(ProfileChoice::Use(KeepaliveProfileId::random())),
                logging: SessionLogging::On,
                tab_title: TabTitle {
                    mode: TabTitleMode::Template,
                    template: "{user}@{host}:{port}".into(),
                },
                ..TerminalSettings::default()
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
        assert!(
            !toml.contains("tab_title"),
            "an unchosen tab title stays out of the file: {toml}"
        );
    }

    #[test]
    fn a_session_saved_before_description_and_notes_loads_empty_and_stays_without_them() {
        let text = toml::to_string(&sample_session()).expect("serialize");
        assert!(
            !text.contains("description") && !text.contains("notes"),
            "empty text is not written: {text}"
        );
        let older: Session = toml::from_str(&text).expect("an older file loads");

        assert_eq!((older.description.as_str(), older.notes.as_str()), ("", ""));
        assert_eq!(toml::to_string(&older).expect("serialize"), text);
    }

    #[test]
    fn a_description_and_notes_round_trip_through_toml_and_json() {
        let original = Session {
            description: "Core switch".into(),
            notes: "Rack 4\nvia the lab jump\n".into(),
            ..sample_session()
        };

        let text = toml::to_string(&original).expect("serialize");
        assert_eq!(original, toml::from_str::<Session>(&text).expect("toml"));
        let json = serde_json::to_string(&original).expect("serialize");
        assert_eq!(
            original,
            serde_json::from_str::<Session>(&json).expect("json")
        );
    }

    #[test]
    fn the_description_is_set_as_one_trimmed_line() {
        let mut session = sample_session();

        session.set_description("  Core switch \r\n\n rack 4 \rspare ");
        assert_eq!(session.description, "Core switch rack 4 spare");

        session.set_description("\n \r\n");
        assert_eq!(session.description, "");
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

        ssh_mut(&mut older).options.agent_forwarding = Some(true);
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
                    credential: Some(CredentialRef::random()),
                },
            ],
            agent_forwarding: Some(true),
            x11: Some(X11Settings {
                mode: X11Mode::Trusted,
                screen: 1,
                display_override: Some("localhost:0".into()),
            }),
            algorithm_override: Some(InlineAlgorithms {
                kex: vec!["curve25519-sha256".into()],
                host_key_algorithms: vec!["ssh-ed25519".into()],
                ciphers: vec!["aes256-gcm@openssh.com".into()],
                macs: vec!["hmac-sha2-256-etm@openssh.com".into()],
                compression: InlineCompression::Both,
                allow_legacy: false,
            }),
            delegate_credentials: Some(true),
            smartcard_key: Some(SmartCardKeyChoice {
                token_label: Some("token".into()),
                key_label: None,
                key_id: None,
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
        assert!(toml.contains("mode = \"template\""), "{toml}");
        assert!(
            toml.contains("template = \"{user}@{host}:{port}\""),
            "{toml}"
        );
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
        assert_eq!(config.transfer_mode, None, "unset");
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
            config.transfer_mode = Some(mode);

            let text = toml::to_string(&session).expect("serialize");
            let back: Session = toml::from_str(&text).expect("deserialize");

            assert_eq!(back, session, "{mode:?}");
        }
    }

    #[test]
    fn vnc_settings_saved_before_they_existed_load_as_safe_defaults_and_round_trip() {
        let old: VncSessionConfig =
            toml::from_str("host = \"kvm\"\nport = 5900\n[display]\n").expect("old session");
        let display = old.display_settings();
        assert_eq!(display, VncDisplaySettings::default());
        assert_eq!(display.clipboard, VncClipboard::Off);
        assert!(!display.allow_plaintext_credentials && !display.view_only);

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
            }
            .into(),
            credential: None,
            proxy: None,
            action_bar: None,
        };
        let text = toml::to_string(&config).expect("serialize");
        assert_eq!(toml::from_str::<VncSessionConfig>(&text).unwrap(), config);
        let clipboard = config.display_settings().clipboard;
        assert!(clipboard.from_remote() && !clipboard.to_remote());
    }

    #[test]
    fn a_session_without_a_folder_loads_at_the_top_level_and_stays_without_the_key() {
        let text = r#"
            id = "6f1f0c4e-2b6a-4a57-9a0e-8d8f0f6f1a11"
            name = "top"
            tags = []
            schema_version = 1
            [protocol]
            protocol = "Telnet"
            host = "switch.example"
            port = 23
            terminal_type = "xterm"
        "#;
        let session: Session = toml::from_str(text).expect("a top-level session loads");
        assert_eq!(session.folder, None);

        let resaved = toml::to_string(&session).expect("serialize");
        assert!(!resaved.contains("folder"), "{resaved}");
        assert_eq!(session, toml::from_str::<Session>(&resaved).expect("toml"));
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
        assert_eq!(
            session.folder,
            Some(FolderId(
                uuid::Uuid::parse_str("0b8c1c52-5a0e-4a8e-9e55-4d0ad4c0e0a1").expect("id")
            ))
        );
        let ProtocolConfig::Rdp(config) = session.protocol else {
            panic!("rdp session");
        };
        let settings = config.settings();
        assert_eq!(settings.security, RdpSecurity::Nla);
        assert_eq!(settings.reconnect_attempts, RDP_DEFAULT_RECONNECT_ATTEMPTS);
        assert_eq!(settings.scale.percent(), None);
        let channels = settings.channels();
        assert_eq!(channels, RdpChannelSettings::default());
        assert_eq!(channels.clipboard, ClipboardSharing::Both);
        assert_eq!(channels.drive, None);
        assert_eq!(channels.smartcard, None);
        assert_eq!(settings.monitors, RdpMonitorChoice::default());
        assert!(!settings.monitors.on_monitors && !settings.monitors.span);
        assert_eq!(
            config.overrides(),
            RdpOverrides::default(),
            "every unit inherits"
        );

        let resaved = toml::to_string(&config).expect("serialize");
        assert!(!resaved.contains("monitors"), "{resaved}");
    }

    #[test]
    fn a_drive_share_saved_before_the_read_only_flag_stays_read_and_write() {
        let older: RdpChannelSettings =
            toml::from_str("[drive]\npath = \"/home/me/share\"\n").expect("an older share loads");
        let share = older.drive.clone().expect("share");
        assert!(!share.read_only);
        assert_eq!(share, RdpDriveShare::new("/home/me/share"));
        let resaved = toml::to_string(&older).expect("serialize");
        assert!(!resaved.contains("read_only"), "{resaved}");

        let read_only = RdpDriveShare {
            read_only: true,
            ..share
        };
        let text = toml::to_string(&read_only).expect("serialize");
        assert!(text.contains("read_only = true"), "{text}");
        assert_eq!(toml::from_str::<RdpDriveShare>(&text).unwrap(), read_only);
    }

    #[test]
    fn a_populated_rdp_monitor_choice_round_trips_through_toml_and_json() {
        let config = RdpSessionConfig {
            host: "win.example".into(),
            port: 3389,
            display: RdpDisplayOverrides {
                scale_percent: Some(RdpScale::Percent(150)),
                monitors: Some(RdpMonitorChoice {
                    on_monitors: true,
                    left_out: ["DELL U2720Q".to_string(), "\\\\.\\DISPLAY2".to_string()].into(),
                    span: true,
                }),
            },
            credential: None,
            proxy: None,
            security: Some(RdpSecurity::default()),
            reconnect_attempts: Some(RDP_DEFAULT_RECONNECT_ATTEMPTS),
            channels: RdpChannelSettings {
                drive: Some(RdpDriveShare {
                    read_only: true,
                    ..RdpDriveShare::new("/home/me/share")
                }),
                ..RdpChannelSettings::default()
            }
            .into(),
            action_bar: None,
        };
        let text = toml::to_string(&config).expect("serialize");
        assert_eq!(toml::from_str::<RdpSessionConfig>(&text).unwrap(), config);
        let json = serde_json::to_string(&config).expect("serialize");
        assert_eq!(
            serde_json::from_str::<RdpSessionConfig>(&json).unwrap(),
            config
        );
    }

    #[test]
    fn rdp_monitor_choice_validate_enforces_its_limits() {
        let choice = |names: Vec<String>| RdpMonitorChoice {
            left_out: names.into_iter().collect(),
            ..RdpMonitorChoice::default()
        };
        assert_eq!(RdpMonitorChoice::default().validate(), Ok(()));
        assert!(RdpMonitorChoice::default().is_default());
        let many = |count: usize| choice((0..count).map(|n| format!("M{n}")).collect());
        assert_eq!(many(MAX_LEFT_OUT_MONITORS).validate(), Ok(()));
        assert_eq!(
            many(MAX_LEFT_OUT_MONITORS + 1).validate(),
            Err(RdpMonitorChoiceError::TooManyMonitors)
        );
        assert_eq!(
            choice(vec!["m".repeat(MAX_MONITOR_NAME_LEN)]).validate(),
            Ok(())
        );
        assert_eq!(
            choice(vec!["m".repeat(MAX_MONITOR_NAME_LEN + 1)]).validate(),
            Err(RdpMonitorChoiceError::NameTooLong)
        );
        assert_eq!(
            choice(vec!["mon\nitor".into()]).validate(),
            Err(RdpMonitorChoiceError::NameControl)
        );
    }

    /// Owner decision: an RDP session without an explicit clipboard choice shares both ways; a
    /// saved choice, Off included, is kept.
    #[test]
    fn rdp_clipboard_defaults_to_both_unless_the_session_saved_a_choice() {
        let unset = toml::from_str::<RdpChannelSettings>("[drive]\npath = \"/srv\"\n")
            .expect("channels without a clipboard");
        assert_eq!(unset.clipboard, ClipboardSharing::Both);
        assert_eq!(unset.drive, Some(RdpDriveShare::new("/srv")));
        let off = toml::from_str::<RdpChannelSettings>("clipboard = \"Off\"\n").expect("off");
        assert_eq!(off.clipboard, ClipboardSharing::Off);
        assert_eq!(VncClipboard::default(), VncClipboard::Off, "VNC stays off");
    }

    #[test]
    fn rdp_channels_round_trip_and_the_gate_turns_off_what_policy_forbids() {
        let channels = RdpChannelSettings {
            clipboard: ClipboardSharing::Both,
            drive: Some(RdpDriveShare::new("/home/me/share")),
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

    #[test]
    fn the_gate_permits_tls_only_unless_the_policy_forbids_it() {
        assert!(RdpChannelGate::default().permits(RdpSecurity::TlsOnly));
        let forbidden = RdpChannelGate {
            tls_only: false,
            ..RdpChannelGate::default()
        };
        assert!(forbidden.permits(RdpSecurity::Nla));
        assert!(!forbidden.permits(RdpSecurity::TlsOnly));
    }

    /// Every gate acts on the resolved channels: a unit the session leaves unset is restricted
    /// as its baseline value would be.
    #[test]
    fn each_gate_restricts_the_baseline_of_an_unset_unit() {
        let unset = RdpSessionConfig {
            host: "win.example".into(),
            port: 3389,
            display: RdpDisplayOverrides::default(),
            credential: None,
            proxy: None,
            security: None,
            reconnect_attempts: None,
            channels: RdpChannelOverrides::default(),
            action_bar: None,
        }
        .settings();
        let channels = unset.channels();
        assert_eq!(channels, RdpChannelSettings::default());

        let allowed = RdpChannelGate::default();
        assert_eq!(allowed.apply(&channels).clipboard, ClipboardSharing::Both);
        let no_clipboard = RdpChannelGate {
            clipboard: false,
            ..allowed
        };
        assert_eq!(
            no_clipboard.apply(&channels).clipboard,
            ClipboardSharing::Off
        );
        for gate in [
            RdpChannelGate {
                drive_redirection: false,
                ..allowed
            },
            RdpChannelGate {
                smartcard_redirection: false,
                ..allowed
            },
            RdpChannelGate {
                smartcard_nla_fallback: false,
                ..allowed
            },
        ] {
            let applied = gate.apply(&channels);
            assert_eq!((applied.drive, applied.smartcard), (None, None), "{gate:?}");
            assert!(!gate.signs_in_with_card(&channels), "{gate:?}");
        }
        let no_tls_only = RdpChannelGate {
            tls_only: false,
            ..allowed
        };
        assert!(no_tls_only.permits(unset.security));
    }

    /// Constructs one of every [`ProtocolConfig`] variant and checks that
    /// `credential` (all variants) and `proxy` (all but serial) round-trip
    /// through the accessor methods, proving every variant actually carries
    /// those fields rather than just compiling by accident.
    #[test]
    fn every_protocol_variant_carries_credential_and_applicable_proxy() {
        let credential = CredentialRef::random();
        let proxy = ProxyRef::http("proxy.example", 3128, None);

        let variants = [
            ProtocolConfig::Ssh(SshSessionConfig {
                host: "host".into(),
                port: 22,
                auth_method: Some(SshAuthMethod::Password),
                algorithm_profile: None,
                credential: Some(credential),
                proxy: Some(proxy.clone()),
                transfer_mode: Some(TransferMode::default()),
                ..Default::default()
            }),
            ProtocolConfig::Telnet(TelnetSessionConfig {
                host: "host".into(),
                port: 23,
                terminal_type: Some("vt100".into()),
                credential: Some(credential),
                proxy: Some(proxy.clone()),
            }),
            ProtocolConfig::Serial(SerialSessionConfig {
                port: "COM1".into(),
                baud_rate: Some(9600),
                data_bits: Some(DataBits::Eight),
                parity: Some(Parity::None),
                stop_bits: Some(StopBits::One),
                flow_control: Some(FlowControl::None),
                credential: Some(credential),
            }),
            ProtocolConfig::Rdp(RdpSessionConfig {
                host: "host".into(),
                port: 3389,
                display: RdpDisplayOverrides::default(),
                credential: Some(credential),
                proxy: Some(proxy.clone()),
                security: Some(RdpSecurity::default()),
                reconnect_attempts: Some(RDP_DEFAULT_RECONNECT_ATTEMPTS),
                channels: RdpChannelSettings::default().into(),
                action_bar: None,
            }),
            ProtocolConfig::Vnc(VncSessionConfig {
                host: "host".into(),
                port: 5900,
                display: VncDisplaySettings::default().into(),
                credential: Some(credential),
                proxy: Some(proxy.clone()),
                action_bar: None,
            }),
            ProtocolConfig::Sftp(SshSessionConfig {
                host: "host".into(),
                credential: Some(credential),
                proxy: Some(proxy.clone()),
                ..Default::default()
            }),
            ProtocolConfig::Scp(SshSessionConfig {
                host: "host".into(),
                credential: Some(credential),
                proxy: Some(proxy.clone()),
                ..Default::default()
            }),
            ProtocolConfig::Ftp(FtpSessionConfig {
                host: "host".into(),
                credential: Some(credential),
                proxy: Some(proxy.clone()),
                ..Default::default()
            }),
        ];

        for mut variant in variants {
            assert_eq!(variant.credential(), Some(credential));
            if matches!(variant, ProtocolConfig::Serial(_)) {
                assert_eq!(variant.proxy(), None);
                assert_eq!(variant.endpoint(), None);
                assert!(variant.proxy_mut().is_none());
            } else {
                assert_eq!(variant.proxy(), Some(&proxy));
                assert_eq!(variant.endpoint().map(|(host, _)| host), Some("host"));
                *variant.proxy_mut().expect("a proxy slot") = None;
                assert_eq!(variant.proxy(), None);
            }
        }
    }

    fn file_sessions() -> [ProtocolConfig; 3] {
        let ssh = SshSessionConfig {
            host: "files.example".into(),
            port: 2222,
            algorithm_profile: Some(crate::model::SshConfigProfileId::random()),
            ..Default::default()
        };
        [
            ProtocolConfig::Sftp(ssh.clone()),
            ProtocolConfig::Scp(ssh),
            ProtocolConfig::Ftp(FtpSessionConfig {
                host: "ftp.example".into(),
                username: Some("ops".into()),
                ..Default::default()
            }),
        ]
    }

    #[test]
    fn file_sessions_round_trip_through_toml_and_json_under_their_own_tag() {
        for (protocol, tag) in file_sessions().into_iter().zip(["Sftp", "Scp", "Ftp"]) {
            let original = Session {
                protocol,
                ..sample_session()
            };

            let text = toml::to_string(&original).expect("serialize");
            assert!(text.contains(&format!("protocol = \"{tag}\"")), "{text}");
            assert_eq!(original, toml::from_str::<Session>(&text).expect("toml"));
            let json = serde_json::to_string(&original).expect("serialize");
            assert_eq!(
                original,
                serde_json::from_str::<Session>(&json).expect("json")
            );
        }
    }

    #[test]
    fn an_ftp_config_without_a_port_gets_the_default_of_its_security() {
        let read = |text: &str| toml::from_str::<FtpSessionConfig>(text).expect("loads");

        let plain = read("host = \"f\"\nsecurity = \"Plain\"\n");
        assert_eq!(
            (plain.port, plain.passive, plain.username.clone()),
            (21, None, None)
        );
        assert!(plain.settings().passive);
        assert_eq!(read("host = \"f\"\n").security, None, "unset");
        assert_eq!(
            read("host = \"f\"\n").settings().security,
            FtpSecurity::ExplicitTls
        );
        assert_eq!(read("host = \"f\"\n").port, 21);
        assert_eq!(read("host = \"f\"\nsecurity = \"ImplicitTls\"\n").port, 990);
        assert_eq!(
            read("host = \"f\"\nsecurity = \"ImplicitTls\"\nport = 2990\n").port,
            2990
        );
        assert_eq!(FtpSessionConfig::default().port, 21);
    }

    #[test]
    fn ssh_settings_are_shared_by_ssh_sftp_and_scp_only() {
        let ssh = sample_session().protocol;
        let shared = ssh.ssh().cloned().expect("ssh settings");
        for mut protocol in [
            ssh,
            ProtocolConfig::Sftp(shared.clone()),
            ProtocolConfig::Scp(shared.clone()),
        ] {
            assert_eq!(protocol.ssh(), Some(&shared));
            protocol.ssh_mut().expect("ssh settings").port = 2200;
            assert_eq!(protocol.endpoint(), Some(("10.0.0.1", 2200)));
        }
        let [_, _, ftp] = file_sessions();
        assert!(ftp.ssh().is_none());
        assert!(!ProtocolConfig::Ssh(shared.clone()).is_file_session());
        assert!(file_sessions().iter().all(ProtocolConfig::is_file_session));
    }

    #[test]
    fn each_session_type_has_its_label_and_tls_makes_ftp_ftps() {
        let [sftp, scp, ftp] = file_sessions();
        let labels =
            [&sample_session().protocol, &sftp, &scp, &ftp].map(ProtocolConfig::kind_label);
        assert_eq!(labels, ["SSH", "SFTP", "SCP", "FTPS"]);

        let plain = ProtocolConfig::Ftp(FtpSessionConfig {
            security: Some(FtpSecurity::Plain),
            ..Default::default()
        });
        assert_eq!(plain.kind_label(), "FTP");
        let implicit = ProtocolConfig::Ftp(FtpSessionConfig {
            security: Some(FtpSecurity::ImplicitTls),
            ..Default::default()
        });
        assert_eq!(implicit.kind_label(), "FTPS");
    }

    #[test]
    fn an_ftp_config_needs_a_host_a_port_and_a_user_name_without_control_characters() {
        let valid = FtpSessionConfig {
            host: "f".into(),
            username: Some("ops@example".into()),
            ..Default::default()
        };
        assert_eq!(valid.validate(), Ok(()));
        let with = |change: fn(&mut FtpSessionConfig)| {
            let mut config = valid.clone();
            change(&mut config);
            config.validate()
        };
        assert_eq!(
            with(|c| c.host = " ".into()),
            Err(FtpConfigError::EmptyHost)
        );
        assert_eq!(with(|c| c.port = 0), Err(FtpConfigError::ZeroPort));
        assert_eq!(
            with(|c| c.username = Some("ops\r\nDELE x".into())),
            Err(FtpConfigError::UsernameControl)
        );
        assert_eq!(
            with(|c| c.username = Some("u".repeat(MAX_FTP_USERNAME_LEN + 1))),
            Err(FtpConfigError::UsernameTooLong)
        );
        assert_eq!(
            with(|c| c.username = Some("u".repeat(MAX_FTP_USERNAME_LEN))),
            Ok(())
        );
    }

    #[test]
    fn an_ssh_login_name_round_trips_and_an_older_file_loads_without_it() {
        for protocol in file_sessions()
            .into_iter()
            .take(2)
            .chain([ProtocolConfig::Ssh(SshSessionConfig::default())])
        {
            let mut original = Session {
                protocol,
                ..sample_session()
            };
            let plain = toml::to_string(&original).expect("serialize");
            assert!(!plain.contains("username"), "none is not written: {plain}");
            let older: Session = toml::from_str(&plain).expect("an older file loads");
            assert_eq!(older.protocol.ssh().expect("ssh").username, None);
            assert_eq!(toml::to_string(&older).expect("serialize"), plain);

            original.protocol.ssh_mut().expect("ssh").username = Some("ops".into());
            let text = toml::to_string(&original).expect("serialize");
            assert!(text.contains("username = \"ops\""), "{text}");
            assert_eq!(original, toml::from_str::<Session>(&text).expect("toml"));
            let json = serde_json::to_string(&original).expect("serialize");
            assert_eq!(
                original,
                serde_json::from_str::<Session>(&json).expect("json")
            );
        }
    }

    #[test]
    fn an_ssh_login_name_is_at_most_255_bytes_without_control_characters() {
        assert_eq!(SshSessionConfig::validate_username("ops@example"), Ok(()));
        assert_eq!(
            SshSessionConfig::validate_username(&"u".repeat(MAX_FTP_USERNAME_LEN)),
            Ok(())
        );
        assert_eq!(
            SshSessionConfig::validate_username(&"u".repeat(MAX_FTP_USERNAME_LEN + 1)),
            Err(FtpConfigError::UsernameTooLong)
        );
        assert_eq!(
            SshSessionConfig::validate_username("ops\nroot"),
            Err(FtpConfigError::UsernameControl)
        );
    }
}
