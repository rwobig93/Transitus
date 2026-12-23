//! The overlay groups sessions and protocol profiles share, one per kind of setting, each with
//! the built-in baseline that ends every inheritance chain.
//!
//! A protocol uses the groups that apply to it (SSH: endpoint, SSH connection, SSH extras, login,
//! connect through, terminal, typography, keepalive, tab title; serial: serial line, login,
//! terminal, typography, tab title; and so on). Host, name, description, notes and the serial
//! device stay per session and are not part of any group.

use std::{ops::RangeInclusive, time::Duration};

use serde::{Deserialize, Deserializer, Serialize};

use crate::model::inheritable;
use crate::model::{
    AlgorithmChoice, ClipboardSharing, ColorProfileId, CredentialChoice, DataBits, FlowControl,
    FtpSecurity, HighlightProfileId, InheritUnit, KeepaliveProfileId, KeyMappingProfileId,
    KnockSequence, Parity, PortForwardSpec, ProfileChoice, ProfileProtocol, ProxyChoice,
    RdpBarPosition, RdpChannelSettings, RdpDriveShare, RdpGatewayChoice, RdpMonitorChoice,
    RdpScale, RdpSecurity, RdpShare, RdpSmartCardShare, SessionLogging, SmartCardKey, Source,
    SshAuthMethod, StopBits, TabTitle, TransferLimit, TransferMode, VncClipboard, VncScaleMode,
    VncSecurityPreference, X11Settings,
};
use crate::settings::TypographySettings;

inheritable! {
    /// How an SSH, SFTP or SCP session authenticates and negotiates.
    pub struct SshConnectionOverrides, SshConnectionSettings, SshConnectionSources {
        auth_method: plain SshAuthMethod,
        /// Resolves to nothing when no layer chooses, so the engine applies its default profile.
        algorithms: optional AlgorithmChoice,
        /// Delegate the Kerberos credential to the server (GSSAPI delegation).
        delegate_credentials: plain bool,
        smartcard_key: plain SmartCardKey,
        /// Sent before the server is dialled; an empty sequence is "explicitly no knock".
        knock: plain KnockSequence,
    }
}

impl SshConnectionSettings {
    pub fn builtin() -> Self {
        Self {
            auth_method: SshAuthMethod::PublicKey,
            algorithms: None,
            delegate_credentials: false,
            smartcard_key: SmartCardKey::Auto,
            knock: KnockSequence::default(),
        }
    }
}

inheritable! {
    /// What an SSH terminal session asks of the server beyond connecting (file sessions never
    /// forward).
    pub struct SshExtrasOverrides, SshExtrasSettings, SshExtrasSources {
        transfer_mode: plain TransferMode,
        agent_forwarding: plain bool,
        x11: plain X11Settings,
        /// One unit, the whole list: a list set on a layer (an empty one is "explicitly no
        /// forwards") replaces the lists below it entirely; an unset unit takes the next layer's
        /// whole list. Lists are never merged and single forwards never inherit.
        forwards: plain Vec<PortForwardSpec>,
    }
}

impl SshExtrasSettings {
    pub fn builtin() -> Self {
        Self {
            transfer_mode: TransferMode::default(),
            agent_forwarding: false,
            x11: X11Settings::default(),
            forwards: Vec::new(),
        }
    }
}

inheritable! {
    /// Where a network session connects (every protocol but serial).
    pub struct EndpointOverrides, EndpointSettings, EndpointSources {
        /// Resolves to nothing only for FTP, whose port follows its resolved security.
        port: optional u16,
    }
}

/// The standard ports: the built-in baselines of [`EndpointSettings`].
pub const SSH_PORT: u16 = 22;
pub const TELNET_PORT: u16 = 23;
pub const RDP_PORT: u16 = 3389;
pub const VNC_PORT: u16 = 5900;

impl EndpointSettings {
    /// The SSH, SFTP and SCP baseline.
    pub const SSH: Self = Self {
        port: Some(SSH_PORT),
    };
    pub const TELNET: Self = Self {
        port: Some(TELNET_PORT),
    };
    pub const RDP: Self = Self {
        port: Some(RDP_PORT),
    };
    pub const VNC: Self = Self {
        port: Some(VNC_PORT),
    };
    /// The FTP and FTPS baseline: no fixed port ([`Self::port_or`]).
    pub const FTP: Self = Self { port: None };

    /// The port to connect to; without one, the default port of `security` (FTP).
    pub fn port_or(&self, security: FtpSecurity) -> u16 {
        self.port.unwrap_or(security.default_port())
    }
}

inheritable! {
    /// Who a session signs in as.
    pub struct LoginOverrides, LoginSettings, LoginSources {
        /// Empty is "explicitly no user name" (asked for at connect, or the credential's name);
        /// every user name check accepts it.
        #[serde(rename = "username")]
        user_name: plain String,
        credential: plain CredentialChoice,
    }
}

impl LoginSettings {
    pub fn builtin() -> Self {
        Self {
            user_name: String::new(),
            credential: CredentialChoice::None,
        }
    }

    /// The user name to sign in with, trimmed; `None` for "explicitly no user name".
    pub fn name(&self) -> Option<&str> {
        Some(self.user_name.trim()).filter(|name| !name.is_empty())
    }
}

inheritable! {
    /// Whether a Telnet, FTP or VNC session may send a credential and user name it inherits
    /// from a profile over a connection that does not encrypt them. A credential the session
    /// sets itself is not governed by it.
    pub struct CleartextOverrides, CleartextSettings, CleartextSources {
        allow_cleartext_credential: plain bool,
    }
}

impl CleartextSettings {
    pub fn builtin() -> Self {
        Self {
            allow_cleartext_credential: false,
        }
    }
}

inheritable! {
    /// How many transfers an SFTP, SCP or FTP session runs at once, uploads and downloads
    /// together.
    pub struct TransferOverrides, TransferSettings, TransferSources {
        transfer_limit: plain TransferLimit,
    }
}

impl TransferSettings {
    pub fn builtin() -> Self {
        Self {
            transfer_limit: TransferLimit::default(),
        }
    }
}

inheritable! {
    /// The hop a network session connects through (every protocol but serial).
    pub struct ConnectThroughOverrides, ConnectThroughSettings, ConnectThroughSources {
        #[serde(rename = "proxy")]
        connect_through: plain ProxyChoice,
    }
}

impl ConnectThroughSettings {
    pub fn builtin() -> Self {
        Self {
            connect_through: ProxyChoice::Direct,
        }
    }
}

inheritable! {
    /// How an SSH, Telnet or serial terminal looks, logs and takes input.
    pub struct TerminalOverrides, TerminalGroupSettings, TerminalSources {
        color_profile: plain ProfileChoice<ColorProfileId>,
        highlight_profile: plain ProfileChoice<HighlightProfileId>,
        logging: sentinel SessionLogging,
        copy_on_select: plain bool,
        confirm_multiline_paste: plain bool,
        alternate_scroll: plain bool,
        /// The cursor blinks while it is a blinking shape.
        cursor_blink: plain bool,
        /// Text a program marks as blinking (SGR 5) is drawn blinking; unrelated to `cursor_blink`.
        text_blink: plain bool,
        /// Lines of history kept above the screen; 0 keeps none. Used clamped to
        /// [`SCROLLBACK_MAX_LINES`] ([`TerminalGroupSettings::scrollback_limit`]).
        scrollback_lines: plain u32,
        /// The characters that end a word on a double-click (SSH and Telnet only).
        word_delimiters: sentinel WordDelimiters,
        /// The key mapping that replaces what some keys send; a key it does not bind keeps its
        /// usual encoding.
        key_mapping_profile: plain ProfileChoice<KeyMappingProfileId>,
    }
}

/// The history a terminal keeps unless a layer says otherwise.
pub const SCROLLBACK_DEFAULT_LINES: u32 = 10_000;
/// The most history lines a terminal keeps; a larger stored value is clamped when used.
pub const SCROLLBACK_MAX_LINES: u32 = 100_000;

/// The characters that end a word on a double-click unless a layer says otherwise.
pub const DEFAULT_WORD_DELIMITERS: &str = " ~!@#$%^&*()+=:;>,[]{}|'\"`<";

/// The characters besides whitespace that end a word on a double-click. Whitespace always ends a
/// word. Empty means "not set here": a blank value read from a file or typed in an editor becomes
/// empty, so it inherits and is never written.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct WordDelimiters(String);

impl WordDelimiters {
    /// `text` as the set; a blank `text` is no set, so the unit inherits.
    pub fn new(text: impl Into<String>) -> Self {
        let text = text.into();
        Self(if text.trim().is_empty() {
            String::new()
        } else {
            text
        })
    }

    pub fn builtin() -> Self {
        Self(DEFAULT_WORD_DELIMITERS.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl InheritUnit for WordDelimiters {
    fn is_unset(&self) -> bool {
        self.0.is_empty()
    }
}

// A JSON null reads as unset like a blank string.
impl<'de> Deserialize<'de> for WordDelimiters {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Option::<String>::deserialize(deserializer)?.map_or_else(Self::default, Self::new))
    }
}

impl TerminalGroupSettings {
    pub fn builtin() -> Self {
        Self {
            color_profile: ProfileChoice::Off,
            highlight_profile: ProfileChoice::Off,
            logging: SessionLogging::Off,
            copy_on_select: true,
            confirm_multiline_paste: true,
            alternate_scroll: true,
            cursor_blink: true,
            text_blink: true,
            scrollback_lines: SCROLLBACK_DEFAULT_LINES,
            word_delimiters: WordDelimiters::builtin(),
            key_mapping_profile: ProfileChoice::Use(KeyMappingProfileId::BUILTIN_DEFAULT),
        }
    }

    /// The history lines to keep: `scrollback_lines` capped at [`SCROLLBACK_MAX_LINES`].
    pub fn scrollback_limit(&self) -> u32 {
        self.scrollback_lines.min(SCROLLBACK_MAX_LINES)
    }
}

inheritable! {
    /// How a terminal draws its text: the font and the spacing and weight of the glyphs.
    pub struct TypographyOverrides, TypographyGroupSettings, TypographySources {
        /// The terminal font family; empty is "not set here" (the bundled font when no layer
        /// sets one).
        font_family: sentinel FontFamily,
        font_size: plain f32,
        /// A multiple of the font's natural line height.
        line_height: plain f32,
        /// Extra pixels after each cell's glyph.
        letter_spacing: plain f32,
        /// Bold text takes the bright variant of its ANSI colour.
        bold_is_bright: plain bool,
        /// Bold text is drawn with the font's bold weight.
        bold_uses_bold_weight: plain bool,
    }
}

/// A font family name. Empty means "not set here": a blank value read from a file or typed in an
/// editor becomes empty, so it inherits and is never written.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct FontFamily(String);

impl FontFamily {
    /// `name` trimmed; a blank `name` is no family, so the unit inherits.
    pub fn new(name: impl AsRef<str>) -> Self {
        Self(name.as_ref().trim().to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl InheritUnit for FontFamily {
    fn is_unset(&self) -> bool {
        self.0.is_empty()
    }
}

// A JSON null reads as unset like a blank string.
impl<'de> Deserialize<'de> for FontFamily {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Option::<String>::deserialize(deserializer)?.map_or_else(Self::default, Self::new))
    }
}

impl TypographyGroupSettings {
    /// The terminal typography the app draws without any setting: the defaults of
    /// [`TypographySettings`].
    pub fn builtin() -> Self {
        Self::of(&TypographySettings::default())
    }

    /// The terminal typography of the application settings.
    pub fn of(settings: &TypographySettings) -> Self {
        Self {
            font_family: FontFamily::new(&settings.terminal_font_family),
            font_size: settings.terminal_font_size,
            line_height: settings.terminal_line_height,
            letter_spacing: settings.terminal_letter_spacing,
            bold_is_bright: settings.bold_is_bright,
            bold_uses_bold_weight: settings.bold_uses_bold_weight,
        }
    }
}

inheritable! {
    /// The keepalive of an SSH, SFTP, SCP or Telnet session.
    pub struct KeepaliveOverrides, KeepaliveSettings, KeepaliveSources {
        #[serde(rename = "keepalive_profile")]
        keepalive: plain ProfileChoice<KeepaliveProfileId>,
    }
}

impl KeepaliveSettings {
    pub fn builtin() -> Self {
        Self {
            keepalive: ProfileChoice::Off,
        }
    }
}

inheritable! {
    /// What a session's tab shows (every protocol).
    pub struct TabTitleOverrides, TabTitleSettings, TabTitleSources {
        tab_title: sentinel TabTitle,
    }
}

impl TabTitleSettings {
    pub fn builtin() -> Self {
        Self {
            tab_title: TabTitle::app_default(),
        }
    }
}

inheritable! {
    /// Telnet negotiation.
    pub struct TelnetOverrides, TelnetSettings, TelnetSources {
        terminal_type: plain String,
    }
}

impl TelnetSettings {
    pub fn builtin() -> Self {
        Self {
            terminal_type: "xterm-256color".into(),
        }
    }
}

inheritable! {
    /// The line settings of a serial port.
    pub struct SerialLineOverrides, SerialLineSettings, SerialLineSources {
        baud_rate: plain u32,
        data_bits: plain DataBits,
        parity: plain Parity,
        stop_bits: plain StopBits,
        flow_control: plain FlowControl,
    }
}

impl SerialLineSettings {
    pub fn builtin() -> Self {
        Self {
            baud_rate: 115_200,
            data_bits: DataBits::Eight,
            parity: Parity::None,
            stop_bits: StopBits::One,
            flow_control: FlowControl::None,
        }
    }
}

inheritable! {
    /// RDP security, display and what the session shares with the server.
    pub struct RdpOverrides, RdpSettings, RdpSources {
        security: plain RdpSecurity,
        scale: plain RdpScale,
        monitors: plain RdpMonitorChoice,
        clipboard: plain ClipboardSharing,
        drive: plain RdpShare<RdpDriveShare>,
        smartcard: plain RdpShare<RdpSmartCardShare>,
        /// Redirect the server's WebAuthn requests to this computer's Windows Hello or security
        /// keys. Off by default; the admin policy can forbid it.
        webauthn: plain bool,
        /// Ask the user to allow or deny each redirected WebAuthn request. The prompt shows the
        /// site and the remote host; no answer in time denies. On by default; the admin policy
        /// can force it on.
        webauthn_prompt: plain bool,
        /// Play the server's sound on this computer's default output device. Off by default;
        /// the admin policy can forbid it.
        audio_output: plain bool,
        /// Draw through the graphics pipeline with H.264. Off by default; the admin policy can
        /// forbid it.
        h264: plain bool,
        /// Draw through the graphics pipeline (progressive, ClearCodec, and H.264 when it is on
        /// and works) even without H.264. Off by default.
        graphics_pipeline: plain bool,
        /// The edge of the desktop the remote action bar sits on.
        action_bar_position: plain RdpBarPosition,
        /// The RD Gateway the session reaches the server through; none connects directly.
        gateway: plain RdpGatewayChoice,
    }
}

impl RdpSettings {
    pub fn builtin() -> Self {
        Self {
            security: RdpSecurity::default(),
            scale: RdpScale::FollowOs,
            monitors: RdpMonitorChoice::default(),
            clipboard: RdpChannelSettings::default().clipboard,
            drive: RdpShare::Off,
            smartcard: RdpShare::Off,
            webauthn: false,
            webauthn_prompt: true,
            audio_output: false,
            h264: false,
            graphics_pipeline: false,
            action_bar_position: RdpBarPosition::default(),
            gateway: RdpGatewayChoice::None,
        }
    }

    /// What the session asks to share over virtual channels, before the admin gate.
    pub fn channels(&self) -> RdpChannelSettings {
        RdpChannelSettings {
            clipboard: self.clipboard,
            drive: self.drive.clone().into_option(),
            smartcard: self.smartcard.clone().into_option(),
            webauthn: self.webauthn,
            webauthn_prompt: self.webauthn_prompt,
            audio_output: self.audio_output,
            h264: self.h264,
            graphics_pipeline: self.graphics_pipeline,
        }
    }
}

inheritable! {
    /// VNC security and display.
    pub struct VncOverrides, VncSettings, VncSources {
        security: plain VncSecurityPreference,
        /// VeNCrypt Plain (no TLS) may send the password in cleartext.
        allow_plaintext_credentials: plain bool,
        view_only: plain bool,
        scale: plain VncScaleMode,
        clipboard: plain VncClipboard,
    }
}

impl VncSettings {
    pub fn builtin() -> Self {
        Self {
            security: VncSecurityPreference::default(),
            allow_plaintext_credentials: false,
            view_only: false,
            // Differs from the enum default on purpose: a stored display without a scale still
            // deserialises as Smart, only the inherited baseline fits the tab.
            scale: VncScaleMode::Fit,
            clipboard: VncClipboard::default(),
        }
    }
}

inheritable! {
    /// How long one connect attempt may take and how many attempts are made (every protocol
    /// that dials out). For RDP and VNC the attempts also bound the reconnects after a lost
    /// connection.
    pub struct ConnectAttemptsOverrides, ConnectAttemptsSettings, ConnectAttemptsSources {
        /// Seconds one attempt may take; used clamped to [`ConnectAttemptsSettings::TIMEOUT_SECS`].
        timeout_secs: plain u16,
        /// Total attempts, the first included; used clamped to
        /// [`ConnectAttemptsSettings::ATTEMPTS`].
        attempts: plain u8,
    }
}

impl ConnectAttemptsSettings {
    /// The seconds one attempt may be given.
    pub const TIMEOUT_SECS: RangeInclusive<u16> = 1..=300;
    /// The total attempts a connect may make.
    pub const ATTEMPTS: RangeInclusive<u8> = 1..=20;
    /// The wait between one attempt failing and the next starting.
    pub const PAUSE: Duration = Duration::from_secs(2);

    /// The SSH, SFTP and SCP baseline.
    pub const SSH: Self = Self {
        timeout_secs: 5,
        attempts: 3,
    };
    pub const TELNET: Self = Self {
        timeout_secs: 5,
        attempts: 3,
    };
    pub const FTP: Self = Self {
        timeout_secs: 5,
        attempts: 3,
    };
    pub const RDP: Self = Self {
        timeout_secs: 30,
        attempts: 5,
    };
    pub const VNC: Self = Self {
        timeout_secs: 30,
        attempts: 5,
    };

    /// The built-in baseline of `protocol`; `None` for the protocols that never dial out
    /// (serial, local shell).
    pub fn for_protocol(protocol: ProfileProtocol) -> Option<Self> {
        match protocol {
            ProfileProtocol::Ssh | ProfileProtocol::Sftp | ProfileProtocol::Scp => Some(Self::SSH),
            ProfileProtocol::Telnet => Some(Self::TELNET),
            ProfileProtocol::Ftp => Some(Self::FTP),
            ProfileProtocol::Rdp => Some(Self::RDP),
            ProfileProtocol::Vnc => Some(Self::VNC),
            ProfileProtocol::Serial | ProfileProtocol::LocalShell => None,
        }
    }

    /// How long one attempt may take.
    pub fn per_attempt(&self) -> Duration {
        let (min, max) = (*Self::TIMEOUT_SECS.start(), *Self::TIMEOUT_SECS.end());
        Duration::from_secs(self.timeout_secs.clamp(min, max).into())
    }

    /// `count` held to [`Self::ATTEMPTS`].
    pub fn clamp_attempts(count: u32) -> u8 {
        let (min, max) = (*Self::ATTEMPTS.start(), *Self::ATTEMPTS.end());
        u8::try_from(count).map_or(max, |count| count.clamp(min, max))
    }

    /// The total attempts to make, the first included.
    pub fn max_attempts(&self) -> u32 {
        Self::clamp_attempts(self.attempts.into()).into()
    }

    /// The longest a connect can take: every attempt in full and the pauses between them.
    pub fn total_budget(&self) -> Duration {
        let attempts = self.max_attempts();
        self.per_attempt() * attempts + Self::PAUSE * (attempts - 1)
    }
}

impl ConnectAttemptsOverrides {
    /// This overlay over `baseline` (one of the [`ConnectAttemptsSettings`] constants).
    pub fn effective(&self, baseline: &ConnectAttemptsSettings) -> ConnectAttemptsSettings {
        Self::fold(&[(Source::Session, self)], baseline).0
    }
}

inheritable! {
    /// The remote-desktop tab around an RDP or VNC session.
    pub struct RemoteDesktopUiOverrides, RemoteDesktopUiSettings, RemoteDesktopUiSources {
        action_bar: plain bool,
    }
}

impl RemoteDesktopUiSettings {
    pub fn builtin() -> Self {
        Self { action_bar: true }
    }
}

inheritable! {
    /// FTP and FTPS connection protection and data mode.
    pub struct FtpOverrides, FtpSettings, FtpSources {
        security: plain FtpSecurity,
        passive: plain bool,
    }
}

impl FtpSettings {
    pub fn builtin() -> Self {
        Self {
            security: FtpSecurity::default(),
            passive: true,
        }
    }
}

impl EndpointOverrides {
    /// This overlay over `baseline` (one of the [`EndpointSettings`] constants).
    pub fn effective(&self, baseline: &EndpointSettings) -> EndpointSettings {
        Self::fold(&[(Source::Session, self)], baseline).0
    }
}

/// `effective()` for the groups with one built-in baseline: the overlay alone over that
/// baseline, as a session resolves before it names a protocol profile.
macro_rules! over_builtin {
    ($($overrides:ident => $settings:ident),* $(,)?) => {
        $(
            impl $overrides {
                #[doc = concat!("This overlay over [`", stringify!($settings), "::builtin`].")]
                pub fn effective(&self) -> $settings {
                    Self::fold(&[(Source::Session, self)], &$settings::builtin()).0
                }
            }
        )*
    };
}

over_builtin!(
    SshConnectionOverrides => SshConnectionSettings,
    SshExtrasOverrides => SshExtrasSettings,
    LoginOverrides => LoginSettings,
    ConnectThroughOverrides => ConnectThroughSettings,
    CleartextOverrides => CleartextSettings,
    TransferOverrides => TransferSettings,
    TerminalOverrides => TerminalGroupSettings,
    KeepaliveOverrides => KeepaliveSettings,
    TabTitleOverrides => TabTitleSettings,
    TelnetOverrides => TelnetSettings,
    SerialLineOverrides => SerialLineSettings,
    RdpOverrides => RdpSettings,
    VncOverrides => VncSettings,
    RemoteDesktopUiOverrides => RemoteDesktopUiSettings,
    FtpOverrides => FtpSettings,
);

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde::{Deserialize, Deserializer, Serialize};

    use super::*;
    use crate::model::{
        CredentialRef, GatewayCredential, InlineAlgorithms, KnockProtocol, KnockStep, ProxyRef,
        RdpGateway, SessionId, SmartCardKeyChoice, Source, TabTitleMode, X11Mode,
    };

    // The groups are embedded with `#[serde(flatten)]` inside an enum tagged like
    // `ProtocolConfig`; these shapes prove that mechanism carries every unit type through TOML
    // and JSON.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(tag = "protocol")]
    enum Protocol {
        Ssh(Ssh),
        Telnet(Telnet),
        Serial(Serial),
        Rdp(Rdp),
        Vnc(Vnc),
        Ftp(Ftp),
    }

    #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
    struct Ssh {
        host: String,
        #[serde(flatten)]
        endpoint: EndpointOverrides,
        #[serde(flatten)]
        connection: SshConnectionOverrides,
        #[serde(flatten)]
        extras: SshExtrasOverrides,
        #[serde(flatten)]
        login: LoginOverrides,
        #[serde(flatten)]
        through: ConnectThroughOverrides,
    }

    #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
    struct Telnet {
        host: String,
        #[serde(flatten)]
        endpoint: EndpointOverrides,
        #[serde(flatten)]
        telnet: TelnetOverrides,
        #[serde(flatten)]
        login: LoginOverrides,
        #[serde(flatten)]
        through: ConnectThroughOverrides,
    }

    #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
    struct Serial {
        port: String,
        #[serde(flatten)]
        line: SerialLineOverrides,
        #[serde(flatten)]
        login: LoginOverrides,
    }

    #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
    struct Rdp {
        host: String,
        #[serde(flatten)]
        endpoint: EndpointOverrides,
        #[serde(flatten)]
        rdp: RdpOverrides,
        #[serde(flatten)]
        ui: RemoteDesktopUiOverrides,
        #[serde(flatten)]
        login: LoginOverrides,
        #[serde(flatten)]
        through: ConnectThroughOverrides,
    }

    #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
    struct Vnc {
        host: String,
        #[serde(flatten)]
        endpoint: EndpointOverrides,
        #[serde(flatten)]
        vnc: VncOverrides,
        #[serde(flatten)]
        ui: RemoteDesktopUiOverrides,
        #[serde(flatten)]
        login: LoginOverrides,
        #[serde(flatten)]
        through: ConnectThroughOverrides,
    }

    /// Like `FtpSessionConfig`: written by the derive, read by a hand-written `Deserialize`.
    #[derive(Debug, Default, PartialEq, Serialize)]
    struct Ftp {
        host: String,
        #[serde(flatten)]
        endpoint: EndpointOverrides,
        #[serde(flatten)]
        ftp: FtpOverrides,
        #[serde(flatten)]
        login: LoginOverrides,
        #[serde(flatten)]
        through: ConnectThroughOverrides,
    }

    #[derive(Deserialize)]
    struct FtpFields {
        host: String,
        #[serde(flatten)]
        endpoint: EndpointOverrides,
        #[serde(flatten)]
        ftp: FtpOverrides,
        #[serde(flatten)]
        login: LoginOverrides,
        #[serde(flatten)]
        through: ConnectThroughOverrides,
    }

    impl<'de> Deserialize<'de> for Ftp {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let fields = FtpFields::deserialize(deserializer)?;
            Ok(Self {
                host: fields.host,
                endpoint: fields.endpoint,
                ftp: fields.ftp,
                login: fields.login,
                through: fields.through,
            })
        }
    }

    /// Like `Session`: values, the protocol table, the terminal table, then a value again.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Session {
        name: String,
        protocol: Protocol,
        #[serde(default)]
        terminal: Terminal,
        schema_version: u32,
    }

    #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
    struct Terminal {
        #[serde(flatten)]
        terminal: TerminalOverrides,
        #[serde(flatten)]
        keepalive: KeepaliveOverrides,
        #[serde(flatten)]
        tab_title: TabTitleOverrides,
    }

    fn session(protocol: Protocol, terminal: Terminal) -> Session {
        Session {
            name: "core-sw-1".into(),
            protocol,
            terminal,
            schema_version: 1,
        }
    }

    /// Round-trips `session` through TOML and JSON; returns the TOML text.
    fn round_trip(session: &Session) -> String {
        let text = toml::to_string(session).expect("toml");
        let loaded: Session = toml::from_str(&text).expect("toml back");
        assert_eq!(&loaded, session, "{text}");
        let json = serde_json::to_string(session).expect("json");
        let loaded: Session = serde_json::from_str(&json).expect("json back");
        assert_eq!(&loaded, session, "{json}");
        text
    }

    fn uuid() -> uuid::Uuid {
        uuid::Uuid::new_v4()
    }

    fn full_ssh_connection() -> SshConnectionSettings {
        SshConnectionSettings {
            auth_method: SshAuthMethod::Agent,
            algorithms: Some(AlgorithmChoice::Inline(InlineAlgorithms {
                kex: vec!["curve25519-sha256".into()],
                ..InlineAlgorithms::default()
            })),
            delegate_credentials: true,
            smartcard_key: SmartCardKey::Key(SmartCardKeyChoice {
                key_id: Some("a1".into()),
                ..SmartCardKeyChoice::default()
            }),
            knock: KnockSequence(vec![KnockStep {
                port: 7000,
                protocol: KnockProtocol::Udp,
                delay_ms: 50,
            }]),
        }
    }

    fn full_ssh_extras() -> SshExtrasSettings {
        SshExtrasSettings {
            transfer_mode: TransferMode::SftpWithScpFallback,
            agent_forwarding: true,
            x11: X11Settings {
                mode: X11Mode::Untrusted,
                screen: 1,
                display_override: None,
            },
            forwards: vec![
                PortForwardSpec::Local {
                    bind_addr: "127.0.0.1".into(),
                    bind_port: 8080,
                    remote_host: "intranet".into(),
                    remote_port: 80,
                    allow_non_loopback_bind: false,
                },
                PortForwardSpec::Dynamic {
                    bind_addr: "127.0.0.1".into(),
                    bind_port: 1080,
                    allow_non_loopback_bind: false,
                    socks_auth_required: true,
                    credential: Some(CredentialRef(uuid())),
                },
            ],
        }
    }

    fn full_login() -> LoginSettings {
        LoginSettings {
            user_name: "alice".into(),
            credential: CredentialChoice::Use(CredentialRef(uuid())),
        }
    }

    fn via_session() -> ConnectThroughSettings {
        ConnectThroughSettings {
            connect_through: ProxyChoice::Via(ProxyRef::Session(SessionId(uuid()))),
        }
    }

    fn via_http() -> ConnectThroughSettings {
        ConnectThroughSettings {
            connect_through: ProxyChoice::Via(ProxyRef::Http {
                host: "proxy.example".into(),
                port: 3128,
                credential: Some(CredentialRef(uuid())),
                username: Some("bob".into()),
            }),
        }
    }

    fn full_terminal() -> TerminalGroupSettings {
        TerminalGroupSettings {
            color_profile: ProfileChoice::Use(ColorProfileId(uuid())),
            highlight_profile: ProfileChoice::Off,
            logging: SessionLogging::On,
            copy_on_select: true,
            confirm_multiline_paste: false,
            alternate_scroll: false,
            cursor_blink: false,
            text_blink: false,
            scrollback_lines: 3000,
            word_delimiters: WordDelimiters::new("|,"),
            key_mapping_profile: ProfileChoice::Use(KeyMappingProfileId(uuid())),
        }
    }

    fn full_typography() -> TypographyGroupSettings {
        TypographyGroupSettings {
            font_family: FontFamily::new("Fira Code"),
            font_size: 18.0,
            line_height: 1.25,
            letter_spacing: 0.5,
            bold_is_bright: true,
            bold_uses_bold_weight: false,
        }
    }

    fn full_keepalive() -> KeepaliveSettings {
        KeepaliveSettings {
            keepalive: ProfileChoice::Use(KeepaliveProfileId(uuid())),
        }
    }

    fn full_tab_title() -> TabTitleSettings {
        TabTitleSettings {
            tab_title: TabTitle {
                mode: TabTitleMode::Template,
                template: "{user}@{host}".into(),
            },
        }
    }

    fn full_telnet() -> TelnetSettings {
        TelnetSettings {
            terminal_type: "vt100".into(),
        }
    }

    fn full_serial_line() -> SerialLineSettings {
        SerialLineSettings {
            baud_rate: 9600,
            data_bits: DataBits::Seven,
            parity: Parity::Even,
            stop_bits: StopBits::Two,
            flow_control: FlowControl::Hardware,
        }
    }

    fn full_rdp() -> RdpSettings {
        RdpSettings {
            security: RdpSecurity::TlsOnly,
            scale: RdpScale::Percent(150),
            monitors: RdpMonitorChoice {
                on_monitors: true,
                left_out: BTreeSet::from(["DISPLAY2".to_owned()]),
                span: true,
            },
            clipboard: ClipboardSharing::ToRemote,
            drive: RdpShare::On(RdpDriveShare::new("C:/share")),
            smartcard: RdpShare::On(RdpSmartCardShare {
                reader: "Reader 0".into(),
                sign_in_without_nla: true,
            }),
            webauthn: true,
            webauthn_prompt: false,
            audio_output: true,
            h264: true,
            graphics_pipeline: true,
            action_bar_position: RdpBarPosition::Bottom,
            gateway: RdpGatewayChoice::Via(RdpGateway {
                host: "gw.example.com".into(),
                port: Some(8443),
                credential: GatewayCredential::Ask,
                usage: Default::default(),
                transport: Default::default(),
            }),
        }
    }

    fn full_vnc() -> VncSettings {
        VncSettings {
            security: VncSecurityPreference::VeNCrypt,
            allow_plaintext_credentials: true,
            view_only: true,
            scale: VncScaleMode::Fit,
            clipboard: VncClipboard::Both,
        }
    }

    fn full_ui() -> RemoteDesktopUiSettings {
        RemoteDesktopUiSettings { action_bar: false }
    }

    fn full_ftp() -> FtpSettings {
        FtpSettings {
            security: FtpSecurity::ImplicitTls,
            passive: false,
        }
    }

    fn full_terminal_groups() -> Terminal {
        Terminal {
            terminal: TerminalOverrides::complete(&full_terminal()),
            keepalive: KeepaliveOverrides::complete(&full_keepalive()),
            tab_title: TabTitleOverrides::complete(&full_tab_title()),
        }
    }

    fn port(port: u16) -> EndpointOverrides {
        EndpointOverrides::complete(&EndpointSettings { port: Some(port) })
    }

    fn full_ssh() -> Protocol {
        Protocol::Ssh(Ssh {
            host: "10.0.0.1".into(),
            endpoint: port(2222),
            connection: SshConnectionOverrides::complete(&full_ssh_connection()),
            extras: SshExtrasOverrides::complete(&full_ssh_extras()),
            login: LoginOverrides::complete(&full_login()),
            through: ConnectThroughOverrides::complete(&via_session()),
        })
    }

    fn full_protocols() -> Vec<Protocol> {
        vec![
            full_ssh(),
            Protocol::Telnet(Telnet {
                host: "10.0.0.2".into(),
                endpoint: port(2323),
                telnet: TelnetOverrides::complete(&full_telnet()),
                login: LoginOverrides::complete(&full_login()),
                through: ConnectThroughOverrides::complete(&via_http()),
            }),
            Protocol::Serial(Serial {
                port: "COM3".into(),
                line: SerialLineOverrides::complete(&full_serial_line()),
                login: LoginOverrides::complete(&full_login()),
            }),
            Protocol::Rdp(Rdp {
                host: "desktop".into(),
                endpoint: port(3390),
                rdp: RdpOverrides::complete(&full_rdp()),
                ui: RemoteDesktopUiOverrides::complete(&full_ui()),
                login: LoginOverrides::complete(&full_login()),
                through: ConnectThroughOverrides::complete(&ConnectThroughSettings::builtin()),
            }),
            Protocol::Vnc(Vnc {
                host: "kiosk".into(),
                endpoint: port(5901),
                vnc: VncOverrides::complete(&full_vnc()),
                ui: RemoteDesktopUiOverrides::complete(&full_ui()),
                login: LoginOverrides::complete(&full_login()),
                through: ConnectThroughOverrides::complete(&via_session()),
            }),
            Protocol::Ftp(Ftp {
                host: "files".into(),
                endpoint: port(2121),
                ftp: FtpOverrides::complete(&full_ftp()),
                login: LoginOverrides::complete(&full_login()),
                through: ConnectThroughOverrides::complete(&via_http()),
            }),
        ]
    }

    fn empty_protocols() -> Vec<Protocol> {
        vec![
            Protocol::Ssh(Ssh::default()),
            Protocol::Telnet(Telnet::default()),
            Protocol::Serial(Serial::default()),
            Protocol::Rdp(Rdp::default()),
            Protocol::Vnc(Vnc::default()),
            Protocol::Ftp(Ftp::default()),
        ]
    }

    #[test]
    fn flatten_carries_every_unit_inside_an_internally_tagged_enum() {
        for protocol in full_protocols() {
            round_trip(&session(protocol, full_terminal_groups()));
        }
    }

    #[test]
    fn flatten_leaves_unset_units_out_of_the_file() {
        for protocol in empty_protocols() {
            let text = round_trip(&session(protocol, Terminal::default()));
            let keys: Vec<&str> = text
                .lines()
                .filter_map(|line| line.split_once(" = ").map(|(key, _)| key))
                .collect();
            // Only the per-session keys and `logging`, which sessions have always written.
            let allowed = [
                "name",
                "schema_version",
                "protocol",
                "host",
                "port",
                "logging",
            ];
            assert!(keys.iter().all(|key| allowed.contains(key)), "{text}");
            assert!(text.contains("logging = \"inherit\""), "{text}");
        }
    }

    #[test]
    fn flatten_keeps_direct_apart_from_a_proxy_table() {
        let with = |through: ConnectThroughSettings| {
            session(
                Protocol::Ssh(Ssh {
                    host: "h".into(),
                    through: ConnectThroughOverrides::complete(&through),
                    ..Ssh::default()
                }),
                Terminal::default(),
            )
        };
        let direct = round_trip(&with(ConnectThroughSettings::builtin()));
        assert!(direct.contains("proxy = \"direct\""), "{direct}");
        let http = round_trip(&with(via_http()));
        assert!(
            http.contains("[protocol.proxy]") && http.contains("kind = \"Http\""),
            "{http}"
        );
        let jump = round_trip(&with(via_session()));
        assert!(jump.contains("kind = \"Session\""), "{jump}");
    }

    #[test]
    fn flatten_keeps_an_empty_forward_list_apart_from_an_absent_one() {
        let with = |forwards: Option<Vec<PortForwardSpec>>| {
            session(
                Protocol::Ssh(Ssh {
                    host: "h".into(),
                    extras: SshExtrasOverrides {
                        forwards,
                        ..SshExtrasOverrides::default()
                    },
                    ..Ssh::default()
                }),
                Terminal::default(),
            )
        };
        let empty = round_trip(&with(Some(Vec::new())));
        assert!(empty.contains("forwards = []"), "{empty}");
        let absent = round_trip(&with(None));
        assert!(!absent.contains("forwards"), "{absent}");
    }

    #[test]
    fn flatten_through_a_hand_written_deserialize_reads_an_absent_port_as_unset() {
        let text = "name = \"f\"\nschema_version = 1\n\n[protocol]\nprotocol = \"Ftp\"\nhost = \"files\"\nsecurity = \"ImplicitTls\"\n\n[terminal]\nlogging = \"inherit\"\n";
        let loaded: Session = toml::from_str(text).expect("ftp without a port");
        let Protocol::Ftp(ftp) = &loaded.protocol else {
            panic!("{loaded:?}");
        };
        assert_eq!(ftp.endpoint.port, None);
        assert_eq!(ftp.ftp.security, Some(FtpSecurity::ImplicitTls));
        let (endpoint, _) =
            EndpointOverrides::fold(&[(Source::Session, &ftp.endpoint)], &EndpointSettings::FTP);
        assert_eq!(endpoint.port_or(FtpSecurity::ImplicitTls), 990);
        assert_eq!(toml::to_string(&loaded).expect("toml"), text);
    }

    #[test]
    fn an_overlay_between_nested_tables_serialises_in_a_valid_key_order() {
        // `x11` and `forwards` (tables) come before `username` and `credential` (values) in the
        // field order, and `schema_version` follows the protocol and terminal tables.
        let text = round_trip(&session(full_ssh(), full_terminal_groups()));
        let header = text.find("[protocol.").expect("a nested table");
        for key in ["username = ", "credential = ", "auth_method = "] {
            assert!(text.find(key).expect(key) < header, "{text}");
        }
    }

    #[test]
    fn overlay_wire_names_match_the_v1_keys() {
        let text = toml::to_string(&session(full_ssh(), full_terminal_groups())).expect("toml");
        for key in [
            "\nusername = ",
            "\ncredential = ",
            "\nkeepalive_profile = ",
            "\n[protocol.proxy]",
        ] {
            assert!(text.contains(key), "{key} in {text}");
        }
        assert!(!text.contains("user_name") && !text.contains("connect_through"));
    }

    #[test]
    fn the_first_layer_that_sets_a_unit_wins_and_names_its_source() {
        let color = ProfileChoice::Use(ColorProfileId(uuid()));
        let highlight = ProfileChoice::Use(HighlightProfileId(uuid()));
        let session = TerminalOverrides {
            color_profile: Some(color),
            ..TerminalOverrides::default()
        };
        let profile = TerminalOverrides {
            color_profile: Some(ProfileChoice::Off),
            highlight_profile: Some(highlight),
            ..TerminalOverrides::default()
        };
        let default_profile = TerminalOverrides {
            highlight_profile: Some(ProfileChoice::Off),
            logging: SessionLogging::On,
            copy_on_select: Some(true),
            ..TerminalOverrides::default()
        };
        let policy = TerminalOverrides {
            copy_on_select: Some(false),
            confirm_multiline_paste: Some(false),
            ..TerminalOverrides::default()
        };
        let (settings, sources) = TerminalOverrides::fold(
            &[
                (Source::Session, &session),
                (Source::Profile, &profile),
                (Source::DefaultProfile, &default_profile),
                (Source::Policy, &policy),
            ],
            &TerminalGroupSettings::builtin(),
        );
        assert_eq!(
            settings,
            TerminalGroupSettings {
                color_profile: color,
                highlight_profile: highlight,
                logging: SessionLogging::On,
                copy_on_select: true,
                confirm_multiline_paste: false,
                alternate_scroll: true,
                cursor_blink: true,
                text_blink: true,
                scrollback_lines: SCROLLBACK_DEFAULT_LINES,
                word_delimiters: WordDelimiters::builtin(),
                key_mapping_profile: ProfileChoice::Use(KeyMappingProfileId::BUILTIN_DEFAULT),
            }
        );
        assert_eq!(
            sources,
            TerminalSources {
                color_profile: Source::Session,
                highlight_profile: Source::Profile,
                logging: Source::DefaultProfile,
                copy_on_select: Source::DefaultProfile,
                confirm_multiline_paste: Source::Policy,
                alternate_scroll: Source::BuiltIn,
                cursor_blink: Source::BuiltIn,
                text_blink: Source::BuiltIn,
                scrollback_lines: Source::BuiltIn,
                word_delimiters: Source::BuiltIn,
                key_mapping_profile: Source::BuiltIn,
            }
        );
    }

    #[test]
    fn blink_and_scrollback_fold_session_over_profile_over_the_baseline() {
        let profile = TerminalOverrides {
            cursor_blink: Some(false),
            text_blink: Some(false),
            scrollback_lines: Some(50_000),
            ..TerminalOverrides::default()
        };
        let session = TerminalOverrides {
            scrollback_lines: Some(3000),
            ..TerminalOverrides::default()
        };
        let builtin = TerminalGroupSettings::builtin();

        let (settings, sources) = TerminalOverrides::fold(
            &[(Source::Session, &session), (Source::Profile, &profile)],
            &builtin,
        );
        assert!(!settings.cursor_blink && settings.scrollback_lines == 3000);
        assert_eq!(sources.cursor_blink, Source::Profile);
        assert!(!settings.text_blink);
        assert_eq!(sources.text_blink, Source::Profile);
        assert_eq!(sources.scrollback_lines, Source::Session);

        let (settings, sources) = TerminalOverrides::fold(
            &[(Source::Session, &TerminalOverrides::default())],
            &builtin,
        );
        assert!(settings.cursor_blink && settings.scrollback_lines == 10_000);
        assert!(settings.text_blink);
        assert_eq!(sources.text_blink, Source::BuiltIn);
        assert_eq!(sources.cursor_blink, Source::BuiltIn);
        assert_eq!(sources.scrollback_lines, Source::BuiltIn);
    }

    #[test]
    fn text_blink_and_cursor_blink_resolve_independently() {
        let builtin = TerminalGroupSettings::builtin();
        let fold = |overrides: TerminalOverrides| {
            TerminalOverrides::fold(&[(Source::Session, &overrides)], &builtin)
        };

        let (settings, sources) = fold(TerminalOverrides {
            text_blink: Some(false),
            ..TerminalOverrides::default()
        });
        assert!(!settings.text_blink && settings.cursor_blink);
        assert_eq!(sources.text_blink, Source::Session);
        assert_eq!(sources.cursor_blink, Source::BuiltIn);

        let (settings, sources) = fold(TerminalOverrides {
            cursor_blink: Some(false),
            ..TerminalOverrides::default()
        });
        assert!(settings.text_blink && !settings.cursor_blink);
        assert_eq!(sources.text_blink, Source::BuiltIn);
        assert_eq!(sources.cursor_blink, Source::Session);
    }

    #[test]
    fn the_key_mapping_folds_session_over_tag_over_profile_over_the_default_mapping() {
        let builtin = TerminalGroupSettings::builtin();
        let layer = |choice| TerminalOverrides {
            key_mapping_profile: choice,
            ..TerminalOverrides::default()
        };
        let (session, tag, profile) = (
            ProfileChoice::Use(KeyMappingProfileId(uuid())),
            ProfileChoice::Use(KeyMappingProfileId(uuid())),
            ProfileChoice::Off,
        );
        let fold = |layers: &[(Source, &TerminalOverrides)]| {
            let (settings, sources) = TerminalOverrides::fold(layers, &builtin);
            (settings.key_mapping_profile, sources.key_mapping_profile)
        };
        let (s, t, p, unset) = (
            layer(Some(session)),
            layer(Some(tag)),
            layer(Some(profile)),
            TerminalOverrides::default(),
        );

        assert_eq!(
            fold(&[
                (Source::Session, &s),
                (Source::TagProfile, &t),
                (Source::Profile, &p)
            ]),
            (session, Source::Session)
        );
        assert_eq!(
            fold(&[
                (Source::Session, &unset),
                (Source::TagProfile, &t),
                (Source::Profile, &p)
            ]),
            (tag, Source::TagProfile)
        );
        assert_eq!(
            fold(&[(Source::Session, &unset), (Source::Profile, &p)]),
            (profile, Source::Profile)
        );
        assert_eq!(
            fold(&[(Source::Session, &unset), (Source::Policy, &unset)]),
            (
                ProfileChoice::Use(KeyMappingProfileId::BUILTIN_DEFAULT),
                Source::BuiltIn
            )
        );
        let text = toml::to_string(&s).expect("toml");
        assert!(text.contains("key_mapping_profile = "), "{text}");
        assert!(
            !toml::to_string(&unset)
                .expect("toml")
                .contains("key_mapping_profile")
        );
    }

    #[test]
    fn the_scrollback_limit_clamps_on_use_and_keeps_zero() {
        let with = |scrollback_lines| TerminalGroupSettings {
            scrollback_lines,
            ..TerminalGroupSettings::builtin()
        };
        assert_eq!(with(u32::MAX).scrollback_limit(), SCROLLBACK_MAX_LINES);
        assert_eq!(with(u32::MAX).scrollback_lines, u32::MAX);
        assert_eq!(with(SCROLLBACK_MAX_LINES).scrollback_limit(), 100_000);
        assert_eq!(with(0).scrollback_limit(), 0);
        assert_eq!(
            TerminalGroupSettings::builtin().scrollback_limit(),
            SCROLLBACK_DEFAULT_LINES
        );
    }

    #[test]
    fn blink_and_scrollback_stay_out_of_the_text_while_unset_and_round_trip_when_set() {
        let unset = TerminalOverrides::default();
        let text = toml::to_string(&unset).expect("toml");
        assert!(
            !text.contains("cursor_blink")
                && !text.contains("text_blink")
                && !text.contains("scrollback_lines"),
            "{text}"
        );

        let set = TerminalOverrides {
            cursor_blink: Some(false),
            text_blink: Some(false),
            scrollback_lines: Some(3000),
            ..TerminalOverrides::default()
        };
        let text = toml::to_string(&set).expect("toml");
        assert!(
            text.contains("cursor_blink = false")
                && text.contains("text_blink = false")
                && text.contains("scrollback_lines = 3000"),
            "{text}"
        );
        assert_eq!(
            toml::from_str::<TerminalOverrides>(&text).expect("back"),
            set
        );
        let extra = format!("{text}unknown_future_key = 1\n");
        assert_eq!(
            toml::from_str::<TerminalOverrides>(&extra).expect("extra"),
            set
        );
    }

    #[test]
    fn blank_word_delimiters_read_as_unset_and_inherit_the_next_layer() {
        for text in [
            "word_delimiters = \"\"\n",
            "word_delimiters = \"  \\t\"\n",
            "",
        ] {
            let read: TerminalOverrides = toml::from_str(text).expect("toml");
            assert!(read.word_delimiters.is_unset(), "{text:?}");
            assert!(
                !toml::to_string(&read)
                    .expect("toml")
                    .contains("word_delimiters")
            );
        }
        for json in [r#"{"word_delimiters":null}"#, r#"{"word_delimiters":" "}"#] {
            let read: TerminalOverrides = serde_json::from_str(json).expect("json");
            assert!(read.word_delimiters.is_unset(), "{json}");
        }
        assert!(WordDelimiters::new(" \n").is_unset());

        let blank = TerminalOverrides {
            word_delimiters: WordDelimiters::new(" "),
            ..TerminalOverrides::default()
        };
        let profile = TerminalOverrides {
            word_delimiters: WordDelimiters::new(",;"),
            ..TerminalOverrides::default()
        };
        let builtin = TerminalGroupSettings::builtin();
        let (settings, sources) = TerminalOverrides::fold(
            &[(Source::Session, &blank), (Source::Profile, &profile)],
            &builtin,
        );
        assert_eq!(settings.word_delimiters.as_str(), ",;");
        assert_eq!(sources.word_delimiters, Source::Profile);

        let (settings, sources) = TerminalOverrides::fold(&[(Source::Session, &blank)], &builtin);
        assert_eq!(settings.word_delimiters.as_str(), DEFAULT_WORD_DELIMITERS);
        assert_eq!(sources.word_delimiters, Source::BuiltIn);
    }

    #[test]
    fn set_word_delimiters_round_trip_as_written() {
        let set = TerminalOverrides {
            word_delimiters: WordDelimiters::new(" :\"'"),
            ..TerminalOverrides::default()
        };
        let text = toml::to_string(&set).expect("toml");
        assert!(text.contains("word_delimiters = "), "{text}");
        assert_eq!(
            toml::from_str::<TerminalOverrides>(&text).expect("back"),
            set
        );
        let json = serde_json::to_string(&set).expect("json");
        assert_eq!(
            serde_json::from_str::<TerminalOverrides>(&json).expect("back"),
            set
        );
        assert_eq!(
            WordDelimiters::new(" :").as_str(),
            " :",
            "a set with a blank in it is kept whole"
        );
    }

    #[test]
    fn an_inheriting_sentinel_lets_the_next_layer_decide() {
        let session = TabTitleOverrides {
            tab_title: TabTitle {
                mode: TabTitleMode::Inherit,
                template: "{host}".into(),
            },
        };
        let profile = TabTitleOverrides {
            tab_title: TabTitle {
                mode: TabTitleMode::Host,
                template: String::new(),
            },
        };
        let (settings, sources) = TabTitleOverrides::fold(
            &[(Source::Session, &session), (Source::Profile, &profile)],
            &TabTitleSettings::builtin(),
        );
        assert_eq!(settings.tab_title.mode, TabTitleMode::Host);
        assert_eq!(sources.tab_title, Source::Profile);

        let (settings, sources) =
            TabTitleOverrides::fold(&[(Source::Session, &session)], &TabTitleSettings::builtin());
        assert_eq!(settings, TabTitleSettings::builtin());
        assert_eq!(sources.tab_title, Source::BuiltIn);
    }

    /// Every value of a sources struct, as the names `Source` serialises to.
    fn source_names(sources: impl Serialize) -> Vec<String> {
        let value = serde_json::to_value(sources).expect("sources");
        value
            .as_object()
            .expect("an object")
            .values()
            .map(|source| source.as_str().expect("a name").to_owned())
            .collect()
    }

    /// For one group: an empty stack resolves to the baseline from `BuiltIn`; a complete overlay
    /// of `full` folds back to exactly `full`, every value from the layer holding it; a complete
    /// overlay of the baseline (a built-in profile) folds back to the baseline.
    macro_rules! check_group {
        ($overrides:ty, $full:expr, $baseline:expr) => {{
            let baseline = $baseline;
            let empty = <$overrides>::default();
            let (settings, sources) = <$overrides>::fold(&[(Source::Session, &empty)], &baseline);
            assert_eq!(settings, baseline);
            assert!(source_names(sources).iter().all(|name| name == "built_in"));

            let full = $full;
            let complete = <$overrides>::complete(&full);
            let (settings, sources) =
                <$overrides>::fold(&[(Source::Profile, &complete)], &baseline);
            assert_eq!(settings, full);
            assert!(source_names(sources).iter().all(|name| name == "profile"));

            let complete = <$overrides>::complete(&baseline);
            let (settings, _) = <$overrides>::fold(&[(Source::Profile, &complete)], &baseline);
            assert_eq!(settings, baseline);
        }};
    }

    #[test]
    fn complete_then_fold_gives_the_settings_back_for_every_group() {
        check_group!(
            SshConnectionOverrides,
            full_ssh_connection(),
            SshConnectionSettings::builtin()
        );
        check_group!(
            SshExtrasOverrides,
            full_ssh_extras(),
            SshExtrasSettings::builtin()
        );
        check_group!(
            EndpointOverrides,
            EndpointSettings { port: Some(2222) },
            EndpointSettings::SSH
        );
        check_group!(LoginOverrides, full_login(), LoginSettings::builtin());
        check_group!(
            ConnectThroughOverrides,
            via_http(),
            ConnectThroughSettings::builtin()
        );
        check_group!(
            TerminalOverrides,
            full_terminal(),
            TerminalGroupSettings::builtin()
        );
        check_group!(
            TypographyOverrides,
            full_typography(),
            TypographyGroupSettings::builtin()
        );
        check_group!(
            KeepaliveOverrides,
            full_keepalive(),
            KeepaliveSettings::builtin()
        );
        check_group!(
            TabTitleOverrides,
            full_tab_title(),
            TabTitleSettings::builtin()
        );
        check_group!(TelnetOverrides, full_telnet(), TelnetSettings::builtin());
        check_group!(
            SerialLineOverrides,
            full_serial_line(),
            SerialLineSettings::builtin()
        );
        check_group!(RdpOverrides, full_rdp(), RdpSettings::builtin());
        check_group!(VncOverrides, full_vnc(), VncSettings::builtin());
        check_group!(
            RemoteDesktopUiOverrides,
            full_ui(),
            RemoteDesktopUiSettings::builtin()
        );
        check_group!(FtpOverrides, full_ftp(), FtpSettings::builtin());
        check_group!(
            ConnectAttemptsOverrides,
            ConnectAttemptsSettings {
                timeout_secs: 7,
                attempts: 2
            },
            ConnectAttemptsSettings::SSH
        );
        check_group!(
            CleartextOverrides,
            CleartextSettings {
                allow_cleartext_credential: true
            },
            CleartextSettings::builtin()
        );
        assert!(!CleartextSettings::builtin().allow_cleartext_credential);
        check_group!(
            TransferOverrides,
            TransferSettings {
                transfer_limit: TransferLimit::Unlimited
            },
            TransferSettings::builtin()
        );
        assert_eq!(TransferSettings::builtin().transfer_limit.count(), Some(5));
    }

    fn local(port: u16) -> PortForwardSpec {
        PortForwardSpec::Local {
            bind_addr: "127.0.0.1".into(),
            bind_port: port,
            remote_host: "db".into(),
            remote_port: 5432,
            allow_non_loopback_bind: false,
        }
    }

    #[test]
    fn a_forward_list_replaces_the_parent_list_whole_and_an_unset_one_takes_it_whole() {
        let forwards = |list: Option<Vec<PortForwardSpec>>| SshExtrasOverrides {
            forwards: list,
            ..SshExtrasOverrides::default()
        };
        let parent = forwards(Some(vec![local(1), local(2)]));
        let resolve = |session: &SshExtrasOverrides| {
            SshExtrasOverrides::fold(
                &[(Source::Session, session), (Source::Profile, &parent)],
                &SshExtrasSettings::builtin(),
            )
        };

        let (one, sources) = resolve(&forwards(Some(vec![local(3)])));
        assert_eq!(one.forwards, [local(3)]);
        assert_eq!(sources.forwards, Source::Session);
        let (none, sources) = resolve(&forwards(Some(Vec::new())));
        assert!(none.forwards.is_empty());
        assert_eq!(sources.forwards, Source::Session);
        let (inherited, sources) = resolve(&forwards(None));
        assert_eq!(inherited.forwards, [local(1), local(2)]);
        assert_eq!(sources.forwards, Source::Profile);
    }

    #[test]
    fn an_empty_user_name_resolves_to_no_name() {
        let login = |name: &str| LoginSettings {
            user_name: name.into(),
            ..LoginSettings::builtin()
        };
        assert_eq!(login("").name(), None);
        assert_eq!(login("  ").name(), None);
        assert_eq!(login(" ops ").name(), Some("ops"));
        assert_eq!(LoginSettings::builtin().name(), None);
    }

    #[test]
    fn an_optional_unit_resolved_to_nothing_stays_unset_in_a_complete_overlay() {
        let complete = SshConnectionOverrides::complete(&SshConnectionSettings::builtin());
        assert_eq!(complete.algorithms, None);
        assert!(complete.auth_method.is_some() && complete.smartcard_key.is_some());
        assert_eq!(
            EndpointOverrides::complete(&EndpointSettings::FTP).port,
            None
        );
    }

    #[test]
    fn connect_attempts_baselines_differ_by_protocol_and_serial_and_local_shell_have_none() {
        let expected = [
            (ProfileProtocol::Ssh, 5, 3),
            (ProfileProtocol::Sftp, 5, 3),
            (ProfileProtocol::Scp, 5, 3),
            (ProfileProtocol::Telnet, 5, 3),
            (ProfileProtocol::Ftp, 5, 3),
            (ProfileProtocol::Rdp, 30, 5),
            (ProfileProtocol::Vnc, 30, 5),
        ];
        for (protocol, timeout_secs, attempts) in expected {
            assert_eq!(
                ConnectAttemptsSettings::for_protocol(protocol),
                Some(ConnectAttemptsSettings {
                    timeout_secs,
                    attempts
                }),
                "{protocol:?}"
            );
        }
        assert_eq!(
            ConnectAttemptsSettings::for_protocol(ProfileProtocol::Serial),
            None
        );
        assert_eq!(
            ConnectAttemptsSettings::for_protocol(ProfileProtocol::LocalShell),
            None
        );
    }

    #[test]
    fn connect_attempts_are_used_clamped_and_the_budget_counts_the_pauses() {
        let settings = |timeout_secs, attempts| ConnectAttemptsSettings {
            timeout_secs,
            attempts,
        };
        let ssh = ConnectAttemptsSettings::SSH;
        assert_eq!(ssh.per_attempt(), Duration::from_secs(5));
        assert_eq!(ssh.max_attempts(), 3);
        // 3 attempts of 5 s and two 2 s pauses.
        assert_eq!(ssh.total_budget(), Duration::from_secs(19));
        assert_eq!(settings(10, 1).total_budget(), Duration::from_secs(10));

        assert_eq!(settings(0, 0).per_attempt(), Duration::from_secs(1));
        assert_eq!(settings(0, 0).max_attempts(), 1);
        assert_eq!(settings(0, 0).total_budget(), Duration::from_secs(1));
        assert_eq!(settings(9000, 200).per_attempt(), Duration::from_secs(300));
        assert_eq!(settings(9000, 200).max_attempts(), 20);
    }

    #[test]
    fn connect_attempts_resolve_unit_by_unit_and_write_their_session_keys() {
        let session = ConnectAttemptsOverrides {
            timeout_secs: Some(5),
            attempts: None,
        };
        let profile = ConnectAttemptsOverrides {
            timeout_secs: Some(20),
            attempts: Some(2),
        };
        let (settings, sources) = ConnectAttemptsOverrides::fold(
            &[(Source::Session, &session), (Source::Profile, &profile)],
            &ConnectAttemptsSettings::RDP,
        );
        assert_eq!(
            settings,
            ConnectAttemptsSettings {
                timeout_secs: 5,
                attempts: 2
            }
        );
        assert_eq!(
            (sources.timeout_secs, sources.attempts),
            (Source::Session, Source::Profile)
        );
        let (settings, sources) =
            ConnectAttemptsOverrides::fold(&[], &ConnectAttemptsSettings::RDP);
        assert_eq!(settings, ConnectAttemptsSettings::RDP);
        assert_eq!(sources.attempts, Source::BuiltIn);

        let text = toml::to_string(&profile).expect("toml");
        assert_eq!(
            text,
            "timeout_secs = 20
attempts = 2
"
        );
        assert_eq!(
            toml::to_string(&ConnectAttemptsOverrides::default()).expect("toml"),
            ""
        );
    }

    #[test]
    fn builtin_baselines_hold_the_documented_values() {
        assert_eq!(
            SshConnectionSettings::builtin(),
            SshConnectionSettings {
                auth_method: SshAuthMethod::PublicKey,
                algorithms: None,
                delegate_credentials: false,
                smartcard_key: SmartCardKey::Auto,
                knock: KnockSequence::default(),
            }
        );
        assert_eq!(
            SshExtrasSettings::builtin(),
            SshExtrasSettings {
                transfer_mode: TransferMode::Sftp,
                agent_forwarding: false,
                x11: X11Settings {
                    mode: X11Mode::Off,
                    screen: 0,
                    display_override: None,
                },
                forwards: Vec::new(),
            }
        );
        for (endpoint, port) in [
            (EndpointSettings::SSH, Some(22)),
            (EndpointSettings::TELNET, Some(23)),
            (EndpointSettings::RDP, Some(3389)),
            (EndpointSettings::VNC, Some(5900)),
            (EndpointSettings::FTP, None),
        ] {
            assert_eq!(endpoint.port, port);
        }
        for (security, port) in [
            (FtpSecurity::Plain, 21),
            (FtpSecurity::ExplicitTls, 21),
            (FtpSecurity::ImplicitTls, 990),
        ] {
            assert_eq!(EndpointSettings::FTP.port_or(security), port);
            assert_eq!(EndpointSettings::SSH.port_or(security), 22);
        }
        assert_eq!(
            LoginSettings::builtin(),
            LoginSettings {
                user_name: String::new(),
                credential: CredentialChoice::None,
            }
        );
        assert_eq!(
            ConnectThroughSettings::builtin().connect_through,
            ProxyChoice::Direct
        );
        assert_eq!(
            TerminalGroupSettings::builtin(),
            TerminalGroupSettings {
                color_profile: ProfileChoice::Off,
                highlight_profile: ProfileChoice::Off,
                logging: SessionLogging::Off,
                copy_on_select: true,
                confirm_multiline_paste: true,
                alternate_scroll: true,
                cursor_blink: true,
                text_blink: true,
                scrollback_lines: 10_000,
                word_delimiters: WordDelimiters::new(" ~!@#$%^&*()+=:;>,[]{}|'\"`<"),
                key_mapping_profile: ProfileChoice::Use(KeyMappingProfileId::BUILTIN_DEFAULT),
            }
        );
        assert_eq!(KeepaliveSettings::builtin().keepalive, ProfileChoice::Off);
        assert_eq!(
            TabTitleSettings::builtin().tab_title,
            TabTitle {
                mode: TabTitleMode::Name,
                template: String::new(),
            }
        );
        assert_eq!(TelnetSettings::builtin().terminal_type, "xterm-256color");
        assert_eq!(
            SerialLineSettings::builtin(),
            SerialLineSettings {
                baud_rate: 115_200,
                data_bits: DataBits::Eight,
                parity: Parity::None,
                stop_bits: StopBits::One,
                flow_control: FlowControl::None,
            }
        );
        assert_eq!(
            RdpSettings::builtin(),
            RdpSettings {
                security: RdpSecurity::Nla,
                scale: RdpScale::FollowOs,
                monitors: RdpMonitorChoice {
                    on_monitors: false,
                    left_out: BTreeSet::new(),
                    span: false,
                },
                clipboard: ClipboardSharing::Both,
                drive: RdpShare::Off,
                smartcard: RdpShare::Off,
                webauthn: false,
                webauthn_prompt: true,
                audio_output: false,
                h264: false,
                graphics_pipeline: false,
                action_bar_position: RdpBarPosition::Left,
                gateway: RdpGatewayChoice::None,
            }
        );
        assert_eq!(
            VncSettings::builtin(),
            VncSettings {
                security: VncSecurityPreference::Auto,
                allow_plaintext_credentials: false,
                view_only: false,
                scale: VncScaleMode::Fit,
                clipboard: VncClipboard::Off,
            }
        );
        assert!(RemoteDesktopUiSettings::builtin().action_bar);
        assert_eq!(
            FtpSettings::builtin(),
            FtpSettings {
                security: FtpSecurity::ExplicitTls,
                passive: true,
            }
        );
    }

    #[cfg(feature = "jsonschema")]
    #[test]
    fn the_overlay_schemas_name_each_unit_type() {
        fn defs<T: schemars::JsonSchema>() -> serde_json::Map<String, serde_json::Value> {
            schemars::schema_for!(T)
                .get("$defs")
                .and_then(serde_json::Value::as_object)
                .cloned()
                .unwrap_or_default()
        }

        let terminal = defs::<TerminalOverrides>();
        for name in [
            "ColorProfileChoice",
            "HighlightProfileChoice",
            "SessionLogging",
        ] {
            assert!(terminal.contains_key(name), "{name}: {terminal:?}");
        }
        assert_eq!(
            terminal["ColorProfileChoice"]["anyOf"][0],
            serde_json::json!({ "type": "string", "const": "off" })
        );
        let rdp = defs::<RdpOverrides>();
        for name in ["RdpScale", "RdpDriveShareChoice", "RdpSmartCardShareChoice"] {
            assert!(rdp.contains_key(name), "{name}: {rdp:?}");
        }
        let through = defs::<ConnectThroughOverrides>();
        assert_eq!(
            through["ProxyChoice"]["anyOf"][1],
            serde_json::json!({ "$ref": "#/$defs/ProxyRef" })
        );
        let login = defs::<LoginOverrides>();
        assert!(login.contains_key("CredentialChoice"), "{login:?}");
        let ssh = defs::<SshConnectionOverrides>();
        for name in ["SmartCardKey", "AlgorithmChoice"] {
            assert!(ssh.contains_key(name), "{name}: {ssh:?}");
        }
        // The resolved and source structs build too.
        defs::<SshConnectionSettings>();
        defs::<SshConnectionSources>();
        defs::<SshExtrasSettings>();
        defs::<EndpointSettings>();
        defs::<LoginSettings>();
        defs::<ConnectThroughSettings>();
        defs::<TerminalGroupSettings>();
        defs::<KeepaliveSettings>();
        defs::<TabTitleSettings>();
        defs::<TelnetSettings>();
        defs::<SerialLineSettings>();
        defs::<RdpSettings>();
        defs::<VncSettings>();
        defs::<RemoteDesktopUiSettings>();
        defs::<FtpSettings>();
        defs::<TransferSettings>();
        defs::<ConnectAttemptsOverrides>();
        defs::<ConnectAttemptsSettings>();
    }

    #[test]
    fn typography_units_load_unset_and_a_blank_family_is_never_written() {
        let read: TypographyOverrides = serde_json::from_str("{}").expect("empty");
        assert_eq!(read, TypographyOverrides::default());
        for json in [r#"{"font_family":null}"#, r#"{"font_family":"  "}"#] {
            let read: TypographyOverrides = serde_json::from_str(json).expect("json");
            assert!(read.font_family.is_unset(), "{json}");
        }
        assert_eq!(
            serde_json::to_string(&TypographyOverrides::default()).expect("json"),
            "{}"
        );

        let family = TypographyOverrides {
            font_family: FontFamily::new(" Fira Code "),
            ..TypographyOverrides::default()
        };
        assert_eq!(family.font_family.as_str(), "Fira Code");
        let (settings, sources) =
            TypographyOverrides::fold(&[(Source::Profile, &family)], &full_typography());
        assert_eq!(settings.font_family.as_str(), "Fira Code");
        assert_eq!(sources.font_family, Source::Profile);
        assert_eq!(sources.font_size, Source::BuiltIn);
    }
}
