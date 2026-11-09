//! The protocol tab registry: which protocols the editor knows, and for each one the draft
//! fields of its tab, their validation, how they are written into a stored config, and the
//! tab's view.
//!
//! Every field here is sourced from `transitus_core`'s per-protocol session config type, so the
//! editor works without the protocol crates (5-x, 7-x). Deep validation that only a protocol
//! crate can do (an unsupported cipher, a resolution the server refuses) belongs to that crate
//! and is not repeated here; this module checks only what the stored value needs to be
//! well-formed.
//!
//! # Inheritable units
//!
//! Most rows are inheritable units: the draft is a [`Unit`] that holds the value the session
//! stores, nothing until the user sets the row. The row shows the resolved value and where it
//! comes from (see [`UnitRows`]), an edit stores the value as an explicit one, and "Reset to
//! inherited" ([`ProtocolEdit::Reset`]) removes it again. "Nothing" is a value of its own where a
//! unit can be nothing (a share that is off, a scale that follows the screen, an empty user
//! name), so it is stored explicitly and is not the same as inheriting. A field the policy locks
//! or the tab hides keeps its stored value on save.
//!
//! # Adding a field to a protocol tab
//!
//! Fields are added in four places, all in this module apart from the shared enums:
//!
//! 1. the draft struct (for example [`SshForm`]) gets the field, read from the stored unit in
//!    `from_config`;
//! 2. the protocol's `*Edit` enum gets a variant, handled in the draft's `edit` (return its
//!    [`FieldId`] from `field`; a unit also goes into `reset` and [`UNIT_FIELDS`]), and
//!    `form.rs`'s [`FieldId`] gets a variant;
//! 3. the draft's `apply` writes the field into the stored config (skipped when the field is
//!    locked or the value is not valid) and `validate` reports what is wrong with it;
//! 4. the tab's view gets one [`UnitRows`] line (or `FieldView::row` for a field that is no
//!    unit).
//!
//! Text for the row and its errors goes to `strings.rs`. Nothing outside this module changes.
//! A protocol whose config grows a field the tab does not edit yet keeps that field untouched
//! on save, because saving edits the *stored* config in place.

use std::fmt;

use iced::Element;
use iced::widget::{column, row, space, text};
use transitus_core::model::{
    AlgorithmChoice, FtpSettings, InlineAlgorithms, LoginSettings, RDP_MAX_SCALE_PERCENT,
    RDP_MIN_SCALE_PERCENT, RdpSettings, RemoteDesktopUiSettings, SerialLineSettings, SmartCardKey,
    SmartCardKeyChoice, SshConnectionSettings, SshExtrasSettings, SshSessionOptions,
    TelnetSettings, VncClipboard, VncScaleMode, VncSecurityPreference, VncSettings,
};
use transitus_core::model::{
    ClipboardSharing, RdpBarPosition, RdpChannelOverrides, RdpDriveShare, RdpMonitorChoice,
    RdpScale, RdpShare, RdpSmartCardShare,
};
use transitus_core::model::{
    CredentialRef, GatewayCredential, RdpGateway, RdpGatewayChoice, RdpGatewayError,
    RdpGatewayTransport, RdpGatewayUsage,
};
use transitus_core::model::{
    DataBits, FlowControl, FtpSecurity, FtpSessionConfig, LocalShellConfig, Parity, ProtocolConfig,
    RdpDisplayOverrides, RdpSecurity, RdpSessionConfig, SerialSessionConfig, SshAuthMethod,
    SshConfigProfileId, SshSessionConfig, StopBits, TelnetSessionConfig, TransferMode,
    VncDisplayOverrides, VncSessionConfig,
};
use transitus_display::Monitor;

use super::Message;
use super::connect_attempts::{self, ConnectEdit, ConnectForm};
use super::fields::{Choice, FieldView, ROW_GAP, check_line, framed};
use super::form::SessionForm;
use super::form::{Edit, ErrorKind, FieldId, FieldPolicy, FormError};
use super::general::credential_options;
use super::inherit::Inherited;
use super::port_knock::{self, KnockEdit, KnockForm};
use super::profiles::profile_options;
use super::ssh_algorithms::{self, AlgorithmsEdit, AlgorithmsForm};
use super::ssh_forwarding::{self, ForwardingEdit, ForwardingForm};
use super::ssh_smartcard;
use super::store::EditorContext;
use super::unit::{Unit, UnitRows, state};
use crate::rdp_session::monitor_picker;
use crate::settings_screen::RowState;
use crate::strings;
use crate::widgets::ui::ButtonKind;

/// The protocols a session can use, one tab each.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtocolKind {
    Ssh,
    Telnet,
    Serial,
    Rdp,
    Vnc,
    Sftp,
    Scp,
    Ftp,
    /// A shell on this computer; its only target is `localhost`.
    LocalShell,
}

impl ProtocolKind {
    pub const ALL: [Self; 9] = [
        Self::Ssh,
        Self::Telnet,
        Self::Serial,
        Self::LocalShell,
        Self::Rdp,
        Self::Vnc,
        Self::Sftp,
        Self::Scp,
        Self::Ftp,
    ];

    pub fn of(config: &ProtocolConfig) -> Self {
        match config {
            ProtocolConfig::Ssh(_) => Self::Ssh,
            ProtocolConfig::Telnet(_) => Self::Telnet,
            ProtocolConfig::Serial(_) => Self::Serial,
            ProtocolConfig::Rdp(_) => Self::Rdp,
            ProtocolConfig::Vnc(_) => Self::Vnc,
            ProtocolConfig::Sftp(_) => Self::Sftp,
            ProtocolConfig::Scp(_) => Self::Scp,
            ProtocolConfig::Ftp(_) => Self::Ftp,
            ProtocolConfig::LocalShell(_) => Self::LocalShell,
        }
    }

    /// The port a new session of this protocol starts with; a serial port and a local shell have
    /// none.
    pub const fn default_port(self) -> Option<u16> {
        match self {
            Self::Ssh | Self::Sftp | Self::Scp => Some(22),
            Self::Telnet => Some(23),
            Self::Serial | Self::LocalShell => None,
            Self::Rdp => Some(3389),
            Self::Vnc => Some(5900),
            Self::Ftp => Some(FtpSecurity::ExplicitTls.default_port()),
        }
    }

    /// Whether the session connects to a host and port (all but serial and local shells).
    pub const fn is_network(self) -> bool {
        !matches!(self, Self::Serial | Self::LocalShell)
    }

    /// Whether the protocol has a tab of its own settings after the General tab.
    pub const fn has_tab(self) -> bool {
        !matches!(self, Self::LocalShell)
    }

    /// Whether the session names a vault credential (all but a local shell).
    pub const fn has_credential(self) -> bool {
        !matches!(self, Self::LocalShell)
    }

    /// Whether the session connects over SSH and so has the SSH tab's connection settings.
    pub const fn uses_ssh(self) -> bool {
        matches!(self, Self::Ssh | Self::Sftp | Self::Scp)
    }
}

impl fmt::Display for ProtocolKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(strings::protocol_kind_label(*self))
    }
}

/// The rows of the protocol tabs that are inheritable units: the ones "Reset to inherited"
/// takes back to the inherited value through [`ProtocolEdit::Reset`]. The other SSH tab units
/// (the forwards, X11, the smart card key and the algorithms) keep drafts of their own shape and
/// reset through `SshForm::reset` too.
const UNIT_FIELDS: [FieldId; 36] = [
    FieldId::SshUsername,
    FieldId::SshAuthMethod,
    FieldId::SshDelegation,
    FieldId::SshTransferMode,
    FieldId::AgentForwarding,
    FieldId::TelnetTerminalType,
    FieldId::SerialBaudRate,
    FieldId::SerialDataBits,
    FieldId::SerialParity,
    FieldId::SerialStopBits,
    FieldId::SerialFlowControl,
    FieldId::VncSecurity,
    FieldId::VncUsername,
    FieldId::VncPlaintext,
    FieldId::VncViewOnly,
    FieldId::VncScale,
    FieldId::VncClipboard,
    FieldId::VncActionBar,
    FieldId::RdpNla,
    FieldId::RdpScale,
    FieldId::ConnectTimeout,
    FieldId::ConnectAttempts,
    FieldId::RdpMonitors,
    FieldId::RdpClipboard,
    FieldId::RdpDrive,
    FieldId::RdpSmartCard,
    FieldId::RdpWebAuthn,
    FieldId::RdpWebAuthnPrompt,
    FieldId::RdpAudioOutput,
    FieldId::RdpH264,
    FieldId::RdpActionBar,
    FieldId::RdpActionBarPosition,
    FieldId::RdpGateway,
    FieldId::FtpSecurity,
    FieldId::FtpUsername,
    FieldId::FtpPassive,
];

/// One edit of a protocol tab; the variant says which protocol's tab it belongs to.
#[derive(Clone, Debug, PartialEq)]
pub enum ProtocolEdit {
    Ssh(SshEdit),
    Telnet(TelnetEdit),
    Serial(SerialEdit),
    Vnc(VncEdit),
    Rdp(RdpEdit),
    Ftp(FtpEdit),
    /// The connect timeout or attempts of the protocols that dial out.
    Connect(ConnectEdit),
    /// The unit of a row goes back to the value it inherits.
    Reset(FieldId),
}

impl ProtocolEdit {
    pub fn field(&self) -> FieldId {
        match self {
            Self::Ssh(edit) => edit.field(),
            Self::Telnet(edit) => edit.field(),
            Self::Serial(edit) => edit.field(),
            Self::Vnc(edit) => edit.field(),
            Self::Rdp(edit) => edit.field(),
            Self::Ftp(edit) => edit.field(),
            Self::Connect(edit) => edit.field(),
            Self::Reset(field) => *field,
        }
    }

    /// The edit that takes the unit of `field` back to inheriting; `None` for a field that is no
    /// unit of a protocol tab.
    pub fn reset(field: FieldId) -> Option<Self> {
        UNIT_FIELDS.contains(&field).then_some(Self::Reset(field))
    }
}

// ---- SSH ----

#[derive(Clone, Debug, PartialEq)]
pub enum SshEdit {
    /// The saved login name; blank is "explicitly none".
    Username(String),
    Auth(SshAuthMethod),
    /// `None` is "use default".
    Profile(Option<SshConfigProfileId>),
    /// The custom algorithm set that wins over the profile.
    Algorithms(AlgorithmsEdit),
    /// Delegate the Kerberos ticket to the server.
    Delegate(bool),
    /// The smart card key to sign in with; `None` is any key.
    SmartCardKey(Option<SmartCardKeyChoice>),
    /// The typed smart card token label; empty clears it.
    SmartCardToken(String),
    /// The typed smart card key id (hex); empty clears it.
    SmartCardKeyId(String),
    /// The typed smart card key label; empty clears it.
    SmartCardKeyLabel(String),
    Transfer(TransferMode),
    Forwarding(ForwardingEdit),
    Knock(KnockEdit),
}

impl SshEdit {
    fn field(&self) -> FieldId {
        match self {
            Self::Username(_) => FieldId::SshUsername,
            Self::Auth(_) => FieldId::SshAuthMethod,
            Self::Profile(_) => FieldId::SshProfile,
            Self::Algorithms(_) => FieldId::SshAlgorithms,
            Self::Delegate(_) => FieldId::SshDelegation,
            Self::SmartCardKey(_)
            | Self::SmartCardToken(_)
            | Self::SmartCardKeyId(_)
            | Self::SmartCardKeyLabel(_) => FieldId::SshSmartCardKey,
            Self::Transfer(_) => FieldId::SshTransferMode,
            Self::Forwarding(edit) => edit.field(),
            Self::Knock(edit) => edit.field(),
        }
    }
}

/// The SSH tab. The ordered list of authentication methods is not part of `SshSessionConfig`
/// yet, so it is not editable here.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SshForm {
    /// The login name as typed; an empty one is "explicitly none".
    pub username: Unit<String>,
    pub auth_method: Unit<SshAuthMethod>,
    /// The SSH algorithm profile; `None` (use default) stores no override.
    pub algorithm_profile: Option<SshConfigProfileId>,
    /// The algorithm set stored on the session, which wins over the profile.
    pub algorithms: AlgorithmsForm,
    pub delegate_credentials: Unit<bool>,
    /// The smart card key to sign in with; unset inherits, and `Auto` ("Any key") offers every
    /// key on the cards.
    pub smartcard_key: Unit<SmartCardKey>,
    pub transfer_mode: Unit<TransferMode>,
    /// Port forwards, agent forwarding and X11.
    pub forwarding: ForwardingForm,
    /// The port knock sent before the server is dialled.
    pub knock: KnockForm,
}

impl SshForm {
    fn from_config(config: &SshSessionConfig) -> Self {
        Self {
            username: Unit::new(config.username.clone()),
            auth_method: Unit::new(config.auth_method.clone()),
            algorithm_profile: config.algorithm_profile,
            algorithms: AlgorithmsForm::from_options(&config.options),
            delegate_credentials: Unit::new(config.options.delegate_credentials),
            smartcard_key: Unit::new(Self::stored_smartcard_key(config)),
            transfer_mode: Unit::new(config.transfer_mode),
            forwarding: ForwardingForm::from_options(&config.options),
            knock: KnockForm::from_stored(config.options.knock.as_ref()),
        }
    }

    /// The smart card key the session stores, as the form holds it: a choice that restricts
    /// nothing is "any key", and a blank key id no id.
    fn stored_smartcard_key(config: &SshSessionConfig) -> Option<SmartCardKey> {
        let key = config.options.smartcard_key.clone()?;
        let choice = key.choice().cloned().map(|mut choice| {
            choice.key_id = choice.key_id.and_then(typed);
            choice
        });
        Some(any_key_or(choice))
    }

    fn edit(&mut self, edit: SshEdit) {
        match edit {
            SshEdit::Username(name) => self.username.set(name),
            SshEdit::Auth(method) => self.auth_method.set(method),
            SshEdit::Profile(profile) => self.algorithm_profile = profile,
            SshEdit::Algorithms(edit) => self.algorithms.edit(edit),
            SshEdit::Delegate(on) => self.delegate_credentials.set(on),
            SshEdit::SmartCardKey(choice) => self.smartcard_key.set(any_key_or(choice)),
            SshEdit::SmartCardToken(token) => {
                self.type_smartcard_key(|choice| choice.token_label = typed(token));
            }
            SshEdit::SmartCardKeyId(id) => {
                self.type_smartcard_key(|choice| choice.key_id = typed(id));
            }
            SshEdit::SmartCardKeyLabel(label) => {
                self.type_smartcard_key(|choice| choice.key_label = typed(label));
            }
            SshEdit::Transfer(mode) => self.transfer_mode.set(mode),
            SshEdit::Forwarding(edit) => self.forwarding.edit(edit),
            SshEdit::Knock(edit) => self.knock.edit(edit),
        }
    }

    fn reset(&mut self, field: FieldId) {
        match field {
            FieldId::SshUsername => self.username.reset(),
            FieldId::SshAuthMethod => self.auth_method.reset(),
            FieldId::SshDelegation => self.delegate_credentials.reset(),
            FieldId::SshTransferMode => self.transfer_mode.reset(),
            FieldId::Forwarding | FieldId::AgentForwarding | FieldId::X11 => {
                self.forwarding.reset(field);
            }
            FieldId::SshSmartCardKey => self.smartcard_key.reset(),
            FieldId::SshPortKnock => self.knock.reset(),
            // The profile id and the inline set are one unit.
            FieldId::SshProfile | FieldId::SshAlgorithms => {
                self.algorithms.reset();
                self.algorithm_profile = None;
            }
            _ => {}
        }
    }

    /// Edits the token, key id or key label of the smart card choice. A typed key may be one the PIN-free
    /// listing does not show, so a picked key's fingerprint goes: it would keep that key out.
    fn type_smartcard_key(&mut self, edit: impl FnOnce(&mut SmartCardKeyChoice)) {
        let mut choice = self.smartcard_choice().cloned().unwrap_or_default();
        edit(&mut choice);
        choice.fingerprint = None;
        self.smartcard_key.set(any_key_or(Some(choice)));
    }

    /// The key filters the session sets; `None` while it inherits or takes any key.
    pub fn smartcard_choice(&self) -> Option<&SmartCardKeyChoice> {
        self.smartcard_key.get().and_then(SmartCardKey::choice)
    }

    fn apply(&self, config: &mut SshSessionConfig, policy: &FieldPolicy) {
        self.apply_connection(config, policy);
        if policy.allows(FieldId::SshTransferMode) {
            config.transfer_mode = self.transfer_mode.stored();
        }
        self.forwarding.apply(&mut config.options, policy);
    }

    /// Writes how the session connects and signs in: everything an SFTP or SCP session uses.
    /// The port knock goes with the connection; the transfer mode and the forwarding stay as
    /// stored.
    fn apply_connection(&self, config: &mut SshSessionConfig, policy: &FieldPolicy) {
        if policy.allows(FieldId::SshUsername) {
            match self.username.get() {
                None => config.username = None,
                Some(name) => {
                    let name = name.trim();
                    if SshSessionConfig::validate_username(name).is_ok() {
                        config.username = Some(name.to_owned());
                    }
                }
            }
        }
        if policy.allows(FieldId::SshAuthMethod) {
            config.auth_method = self.auth_method.stored();
        }
        if policy.allows(FieldId::SshProfile) {
            config.algorithm_profile = self.algorithm_profile;
        }
        self.algorithms.apply(&mut config.options, policy);
        if policy.allows(FieldId::SshDelegation) {
            config.options.delegate_credentials = self.delegate_credentials.stored();
        }
        if policy.allows(FieldId::SshSmartCardKey)
            && self.smartcard_key.get() != Self::stored_smartcard_key(config).as_ref()
        {
            config.options.smartcard_key = self.smartcard_key.stored();
        }
        self.knock.apply(&mut config.options, policy);
    }

    /// `terminal` is false for SFTP and SCP sessions, which have no forwarding rows.
    fn validate(&self, terminal: bool, policy: &FieldPolicy, errors: &mut Vec<FormError>) {
        if policy.allows(FieldId::SshUsername)
            && self
                .username
                .get()
                .is_some_and(|name| SshSessionConfig::validate_username(name.trim()).is_err())
        {
            errors.push(FormError::new(
                FieldId::SshUsername,
                ErrorKind::SshUsernameInvalid,
            ));
        }
        self.algorithms.validate(policy, errors);
        if policy.allows(FieldId::SshSmartCardKey)
            && let Some(problem) = ssh_smartcard::key_id_problem(self.smartcard_choice())
        {
            errors.push(FormError::new(
                FieldId::SshSmartCardKey,
                ErrorKind::SmartCardKeyId(problem),
            ));
        }
        self.knock.validate(policy, errors);
        if terminal {
            self.forwarding.validate(policy, errors);
        }
    }
}

/// A typed text field value: `None` when there is nothing but whitespace.
fn typed(text: String) -> Option<String> {
    Some(text).filter(|text| !text.trim().is_empty())
}

/// The key `choice` picks; "any key" when it is none or restricts nothing.
fn any_key_or(choice: Option<SmartCardKeyChoice>) -> SmartCardKey {
    choice
        .filter(|choice| *choice != SmartCardKeyChoice::default())
        .map_or(SmartCardKey::Auto, SmartCardKey::Key)
}

// ---- Telnet ----

#[derive(Clone, Debug, PartialEq)]
pub enum TelnetEdit {
    TerminalType(String),
}

impl TelnetEdit {
    fn field(&self) -> FieldId {
        match self {
            Self::TerminalType(_) => FieldId::TelnetTerminalType,
        }
    }
}

/// The longest terminal type name Telnet's terminal-type option carries.
const MAX_TERMINAL_TYPE_CHARS: usize = 40;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TelnetForm {
    pub terminal_type: Unit<String>,
}

impl TelnetForm {
    fn from_config(config: &TelnetSessionConfig) -> Self {
        Self {
            terminal_type: Unit::new(config.terminal_type.clone()),
        }
    }

    fn edit(&mut self, edit: TelnetEdit) {
        match edit {
            TelnetEdit::TerminalType(value) => self.terminal_type.set(value),
        }
    }

    fn reset(&mut self, field: FieldId) {
        if field == FieldId::TelnetTerminalType {
            self.terminal_type.reset();
        }
    }

    fn apply(&self, config: &mut TelnetSessionConfig, policy: &FieldPolicy) {
        if policy.allows(FieldId::TelnetTerminalType) {
            config.terminal_type = self.terminal_type.get().map(|name| name.trim().to_owned());
        }
    }

    fn validate(&self, policy: &FieldPolicy, errors: &mut Vec<FormError>) {
        if !policy.allows(FieldId::TelnetTerminalType) {
            return;
        }
        let Some(name) = self.terminal_type.get().map(|name| name.trim()) else {
            return;
        };
        if name.is_empty()
            || name.chars().count() > MAX_TERMINAL_TYPE_CHARS
            || !name.chars().all(|c| c.is_ascii_graphic())
        {
            errors.push(FormError::new(
                FieldId::TelnetTerminalType,
                ErrorKind::TerminalTypeInvalid,
            ));
        }
    }
}

// ---- Serial ----

#[derive(Clone, Debug, PartialEq)]
pub enum SerialEdit {
    Device(String),
    BaudRate(String),
    DataBits(DataBits),
    Parity(Parity),
    StopBits(StopBits),
    FlowControl(FlowControl),
}

impl SerialEdit {
    fn field(&self) -> FieldId {
        match self {
            Self::Device(_) => FieldId::SerialDevice,
            Self::BaudRate(_) => FieldId::SerialBaudRate,
            Self::DataBits(_) => FieldId::SerialDataBits,
            Self::Parity(_) => FieldId::SerialParity,
            Self::StopBits(_) => FieldId::SerialStopBits,
            Self::FlowControl(_) => FieldId::SerialFlowControl,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SerialForm {
    /// The device path or name, for example `COM3` or `/dev/ttyUSB0`; per session, never
    /// inherited.
    pub device: String,
    pub baud_rate: Unit<String>,
    pub data_bits: Unit<DataBits>,
    pub parity: Unit<Parity>,
    pub stop_bits: Unit<StopBits>,
    pub flow_control: Unit<FlowControl>,
}

impl SerialForm {
    fn from_config(config: &SerialSessionConfig) -> Self {
        Self {
            device: config.port.clone(),
            baud_rate: Unit::new(config.baud_rate.map(|baud| baud.to_string())),
            data_bits: Unit::new(config.data_bits),
            parity: Unit::new(config.parity),
            stop_bits: Unit::new(config.stop_bits),
            flow_control: Unit::new(config.flow_control),
        }
    }

    fn edit(&mut self, edit: SerialEdit) {
        match edit {
            SerialEdit::Device(value) => self.device = value,
            SerialEdit::BaudRate(value) => self.baud_rate.set(value),
            SerialEdit::DataBits(value) => self.data_bits.set(value),
            SerialEdit::Parity(value) => self.parity.set(value),
            SerialEdit::StopBits(value) => self.stop_bits.set(value),
            SerialEdit::FlowControl(value) => self.flow_control.set(value),
        }
    }

    fn reset(&mut self, field: FieldId) {
        match field {
            FieldId::SerialBaudRate => self.baud_rate.reset(),
            FieldId::SerialDataBits => self.data_bits.reset(),
            FieldId::SerialParity => self.parity.reset(),
            FieldId::SerialStopBits => self.stop_bits.reset(),
            FieldId::SerialFlowControl => self.flow_control.reset(),
            _ => {}
        }
    }

    /// The baud rate the draft sets: `Ok(None)` while it inherits, `Err` when the text is no
    /// positive number.
    fn baud(&self) -> Result<Option<u32>, ()> {
        self.baud_rate.get().map_or(Ok(None), |text| {
            text.trim()
                .parse::<u32>()
                .ok()
                .filter(|baud| *baud > 0)
                .map(Some)
                .ok_or(())
        })
    }

    fn apply(&self, config: &mut SerialSessionConfig, policy: &FieldPolicy) {
        if policy.allows(FieldId::SerialDevice) {
            config.port = self.device.trim().to_owned();
        }
        if policy.allows(FieldId::SerialBaudRate)
            && let Ok(baud) = self.baud()
        {
            config.baud_rate = baud;
        }
        if policy.allows(FieldId::SerialDataBits) {
            config.data_bits = self.data_bits.stored();
        }
        if policy.allows(FieldId::SerialParity) {
            config.parity = self.parity.stored();
        }
        if policy.allows(FieldId::SerialStopBits) {
            config.stop_bits = self.stop_bits.stored();
        }
        if policy.allows(FieldId::SerialFlowControl) {
            config.flow_control = self.flow_control.stored();
        }
    }

    fn validate(&self, policy: &FieldPolicy, errors: &mut Vec<FormError>) {
        let device = self.device.trim();
        if policy.allows(FieldId::SerialDevice)
            && (device.is_empty() || device.chars().any(char::is_control))
        {
            errors.push(FormError::new(
                FieldId::SerialDevice,
                ErrorKind::DeviceInvalid,
            ));
        }
        if policy.allows(FieldId::SerialBaudRate) && self.baud().is_err() {
            errors.push(FormError::new(
                FieldId::SerialBaudRate,
                ErrorKind::BaudRateInvalid,
            ));
        }
    }
}

// ---- RDP and VNC ----

#[derive(Clone, Debug, PartialEq)]
pub enum RdpEdit {
    Nla(bool),
    Scale(String),
    /// A change of the monitors the session uses.
    Monitors(monitor_picker::Message),
    /// A change of the monitors, made to the choice the session inherits: the session then sets
    /// the changed choice itself.
    MonitorsOver(RdpMonitorChoice, monitor_picker::Message),
    // Channels
    Clipboard(ClipboardSharing),
    DriveFolder(String),
    /// The user read the drive warning and accepts it.
    DriveAccepted(bool),
    /// The server may only read the shared folder.
    DriveReadOnly(bool),
    /// The local reader to redirect, `None` for none.
    SmartCardReader(Option<String>),
    /// Sign in with the redirected card at the server's sign-in screen, NLA off.
    SmartCardSignIn(bool),
    /// Redirect the server's WebAuthn requests to this computer's keys.
    WebAuthn(bool),
    /// Ask before each redirected WebAuthn request.
    WebAuthnPrompt(bool),
    /// Play the server's sound on this computer.
    AudioOutput(bool),
    /// Let the server draw with H.264.
    H264(bool),
    /// Show the action bar over the remote desktop.
    ActionBar(bool),
    /// The edge of the remote desktop the action bar sits on.
    ActionBarPosition(RdpBarPosition),
    /// The gateway unit: none, or a custom one.
    GatewayMode(GatewayMode),
    GatewayHost(String),
    /// Kept as typed; empty is the default port.
    GatewayPort(String),
    GatewaySignIn(GatewaySignIn),
    /// The vault entry that signs in to the gateway.
    GatewayVault(Option<CredentialRef>),
    /// When the gateway is used.
    GatewayUsage(RdpGatewayUsage),
    /// How the gateway is spoken to.
    GatewayTransport(RdpGatewayTransport),
}

impl RdpEdit {
    fn field(&self) -> FieldId {
        match self {
            Self::Nla(_) => FieldId::RdpNla,
            Self::Scale(_) => FieldId::RdpScale,
            Self::Monitors(_) | Self::MonitorsOver(..) => FieldId::RdpMonitors,
            Self::Clipboard(_) => FieldId::RdpClipboard,
            Self::DriveFolder(_) | Self::DriveAccepted(_) => FieldId::RdpDrive,
            Self::DriveReadOnly(_) => FieldId::RdpDriveReadOnly,
            Self::SmartCardReader(_) => FieldId::RdpSmartCard,
            Self::SmartCardSignIn(_) => FieldId::RdpSmartCardSignIn,
            Self::WebAuthn(_) => FieldId::RdpWebAuthn,
            Self::WebAuthnPrompt(_) => FieldId::RdpWebAuthnPrompt,
            Self::AudioOutput(_) => FieldId::RdpAudioOutput,
            Self::H264(_) => FieldId::RdpH264,
            Self::ActionBar(_) => FieldId::RdpActionBar,
            Self::ActionBarPosition(_) => FieldId::RdpActionBarPosition,
            Self::GatewayMode(_) => FieldId::RdpGateway,
            Self::GatewayHost(_) => FieldId::RdpGatewayHost,
            Self::GatewayPort(_) => FieldId::RdpGatewayPort,
            Self::GatewaySignIn(_) => FieldId::RdpGatewaySignIn,
            Self::GatewayVault(_) => FieldId::RdpGatewayVault,
            Self::GatewayUsage(_) => FieldId::RdpGatewayUsage,
            Self::GatewayTransport(_) => FieldId::RdpGatewayTransport,
        }
    }
}

/// What is wrong with the folder shared as a drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriveProblem {
    /// Not a full path (it would depend on the working directory).
    NotAbsolute,
    /// A whole disk: only a folder may be shared.
    WholeDisk,
    /// A new folder whose warning was not accepted.
    NotAccepted,
}

impl DriveProblem {
    /// The text shown under the field.
    pub const fn message(self) -> &'static str {
        match self {
            Self::NotAbsolute => strings::EDITOR_RDP_DRIVE_NOT_ABSOLUTE,
            Self::WholeDisk => strings::EDITOR_RDP_DRIVE_WHOLE_DISK,
            Self::NotAccepted => strings::EDITOR_RDP_DRIVE_NOT_ACCEPTED,
        }
    }
}

/// The drive part of the RDP tab: one local folder, typed as a full path. Sharing a new
/// folder needs the warning accepted, since the server can then read, change and delete what
/// is in it. The folder is the unit: an empty one is "share nothing" and is stored as such.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DriveForm {
    pub folder: Unit<String>,
    /// The folder the stored session shares (already accepted).
    pub saved: String,
    pub accepted: bool,
    /// The server may only read the folder.
    pub read_only: bool,
    /// Whether the stored session shares its folder read-only.
    pub saved_read_only: bool,
}

impl DriveForm {
    fn from_config(drive: &Option<RdpShare<RdpDriveShare>>) -> Self {
        let share = match drive {
            Some(RdpShare::On(share)) => Some(share),
            _ => None,
        };
        let folder = share
            .map(|drive| drive.path.display().to_string())
            .unwrap_or_default();
        let read_only = share.is_some_and(|drive| drive.read_only);
        Self {
            saved: folder.clone(),
            folder: Unit::new(drive.as_ref().map(|_| folder)),
            accepted: false,
            read_only,
            saved_read_only: read_only,
        }
    }

    /// The folder the draft shares; empty while it shares nothing or inherits.
    fn path(&self) -> &str {
        self.folder.get().map_or("", |folder| folder.trim())
    }

    /// Whether the warning has to be shown and accepted: a folder other than the stored one,
    /// or the stored folder no longer read-only.
    pub fn needs_acceptance(&self) -> bool {
        let folder = self.path();
        !folder.is_empty() && (folder != self.saved || (self.saved_read_only && !self.read_only))
    }

    /// The unit to store: `Ok(None)` inherits, `Off` shares nothing.
    fn unit(&self) -> Result<Option<RdpShare<RdpDriveShare>>, DriveProblem> {
        if !self.folder.is_set() {
            return Ok(None);
        }
        let folder = self.path();
        if folder.is_empty() {
            return Ok(Some(RdpShare::Off));
        }
        let path = std::path::PathBuf::from(folder);
        if !path.is_absolute() {
            Err(DriveProblem::NotAbsolute)
        } else if path.parent().is_none() {
            Err(DriveProblem::WholeDisk)
        } else if self.needs_acceptance() && !self.accepted {
            Err(DriveProblem::NotAccepted)
        } else {
            Ok(Some(RdpShare::On(RdpDriveShare {
                read_only: self.read_only,
                ..RdpDriveShare::new(path)
            })))
        }
    }

    /// Takes the drive back to inheriting.
    fn reset(&mut self) {
        self.folder.reset();
        self.accepted = false;
        self.read_only = false;
    }
}

/// What the gateway unit of a session sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatewayMode {
    /// Connect without a gateway.
    None,
    /// Connect through the gateway typed below.
    Custom,
}

impl GatewayMode {
    pub const ALL: [Self; 2] = [Self::None, Self::Custom];

    const fn of(choice: &RdpGatewayChoice) -> Self {
        match choice {
            RdpGatewayChoice::None => Self::None,
            RdpGatewayChoice::Via(_) => Self::Custom,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::None => strings::EDITOR_RDP_GATEWAY_NONE,
            Self::Custom => strings::EDITOR_RDP_GATEWAY_CUSTOM,
        }
    }
}

/// Whose credential signs in to a custom gateway.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GatewaySignIn {
    #[default]
    SameAsSession,
    Ask,
    Vault,
}

impl GatewaySignIn {
    pub const ALL: [Self; 3] = [Self::SameAsSession, Self::Ask, Self::Vault];

    const fn label(self) -> &'static str {
        match self {
            Self::SameAsSession => strings::EDITOR_RDP_GATEWAY_SAME,
            Self::Ask => strings::EDITOR_RDP_GATEWAY_ASK,
            Self::Vault => strings::EDITOR_RDP_GATEWAY_VAULT_ENTRY,
        }
    }
}

/// The RD Gateway of the RDP tab: the unit (inherit, none or custom) and the draft of the custom
/// gateway. The draft is kept while the unit is set to none, so switching back loses nothing.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GatewayForm {
    pub mode: Unit<GatewayMode>,
    pub host: String,
    /// As typed; empty is the default port.
    pub port: String,
    pub sign_in: GatewaySignIn,
    pub vault: Option<CredentialRef>,
    pub usage: RdpGatewayUsage,
    pub transport: RdpGatewayTransport,
}

impl GatewayForm {
    fn from_config(stored: Option<&RdpGatewayChoice>) -> Self {
        let mut form = Self {
            mode: Unit::new(stored.map(GatewayMode::of)),
            ..Self::default()
        };
        if let Some(gateway) = stored.and_then(RdpGatewayChoice::via) {
            form.host.clone_from(&gateway.host);
            form.usage = gateway.usage;
            form.transport = gateway.transport;
            form.port = gateway
                .port
                .map(|port| port.to_string())
                .unwrap_or_default();
            (form.sign_in, form.vault) = match gateway.credential {
                GatewayCredential::SameAsSession => (GatewaySignIn::SameAsSession, None),
                GatewayCredential::Ask => (GatewaySignIn::Ask, None),
                GatewayCredential::Use(id) => (GatewaySignIn::Vault, Some(id)),
            };
        }
        form
    }

    /// Whether a custom gateway over RPC over HTTP would sign in with the session's smart card
    /// (`card_sign_in`), which that transport cannot do.
    fn refuses_card_sign_in(&self, card_sign_in: bool) -> bool {
        card_sign_in
            && self.is_custom()
            && self.transport == RdpGatewayTransport::RpcOverHttp
            && self.sign_in == GatewaySignIn::SameAsSession
    }

    /// Whether the unit sets a custom gateway.
    pub fn is_custom(&self) -> bool {
        self.mode == GatewayMode::Custom
    }

    /// The port the draft names: `Ok(None)` for the default.
    fn port(&self) -> Result<Option<u16>, ()> {
        let text = self.port.trim();
        if text.is_empty() {
            return Ok(None);
        }
        text.parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .map(Some)
            .ok_or(())
    }

    /// The gateway the draft describes, or what is wrong with it.
    fn gateway(&self) -> Result<RdpGateway, Vec<ErrorKind>> {
        let mut problems = Vec::new();
        let port = self.port().unwrap_or_else(|()| {
            problems.push(ErrorKind::RdpGatewayPortInvalid);
            None
        });
        let credential = match self.sign_in {
            GatewaySignIn::SameAsSession => GatewayCredential::SameAsSession,
            GatewaySignIn::Ask => GatewayCredential::Ask,
            GatewaySignIn::Vault => self.vault.map_or_else(
                || {
                    problems.push(ErrorKind::RdpGatewayCredentialMissing);
                    GatewayCredential::SameAsSession
                },
                GatewayCredential::Use,
            ),
        };
        let gateway = RdpGateway {
            host: self.host.trim().to_owned(),
            port,
            credential,
            usage: self.usage,
            transport: self.transport,
        };
        match gateway.validate() {
            Ok(()) => {}
            Err(RdpGatewayError::EmptyHost) => problems.push(ErrorKind::RdpGatewayHostEmpty),
            Err(RdpGatewayError::HostTooLong | RdpGatewayError::HostNotBare) => {
                problems.push(ErrorKind::RdpGatewayHostInvalid);
            }
            // The port was checked above.
            Err(RdpGatewayError::ZeroPort) => {}
        }
        if problems.is_empty() {
            Ok(gateway)
        } else {
            Err(problems)
        }
    }

    fn edit(&mut self, edit: RdpEdit) {
        match edit {
            RdpEdit::GatewayMode(mode) => self.mode.set(mode),
            RdpEdit::GatewayHost(host) => self.host = host,
            RdpEdit::GatewayPort(port) => self.port = port,
            RdpEdit::GatewaySignIn(sign_in) => self.sign_in = sign_in,
            RdpEdit::GatewayVault(vault) => self.vault = vault,
            RdpEdit::GatewayUsage(usage) => self.usage = usage,
            RdpEdit::GatewayTransport(transport) => self.transport = transport,
            _ => {}
        }
    }

    fn apply(&self, config: &mut RdpSessionConfig) {
        match self.mode.get() {
            None => config.gateway = None,
            Some(GatewayMode::None) => config.gateway = Some(RdpGatewayChoice::None),
            // A draft that is wrong is refused by `validate` before anything is saved.
            Some(GatewayMode::Custom) => {
                if let Ok(gateway) = self.gateway() {
                    config.gateway = Some(RdpGatewayChoice::Via(gateway));
                }
            }
        }
    }

    fn validate(&self, errors: &mut Vec<FormError>) {
        if !self.is_custom() {
            return;
        }
        if let Err(problems) = self.gateway() {
            errors.extend(problems.into_iter().map(|problem| {
                FormError::new(
                    match problem {
                        ErrorKind::RdpGatewayPortInvalid => FieldId::RdpGatewayPort,
                        ErrorKind::RdpGatewayCredentialMissing => FieldId::RdpGatewayVault,
                        _ => FieldId::RdpGatewayHost,
                    },
                    problem,
                )
            }));
        }
    }
}

/// The RDP tab: NLA (on by default; off is the legacy opt-out with a standing warning),
/// the desktop scale override, the monitors, the shared channels and the gateway.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RdpForm {
    /// Whether NLA is required.
    pub nla: Unit<bool>,
    /// Percent; empty follows the screen's scale.
    pub scale: Unit<String>,
    /// The monitors the session uses; a tab by default.
    pub monitors: Unit<RdpMonitorChoice>,
    /// Clipboard directions, both by default.
    pub clipboard: Unit<ClipboardSharing>,
    /// The shared folder, none by default.
    pub drive: DriveForm,
    /// The redirected smart card reader; `None` redirects none.
    pub smartcard: Unit<Option<String>>,
    /// Sign in with that reader's card at the server's sign-in screen (NLA off for this
    /// session); off by default and only offered with a reader.
    pub smartcard_sign_in: bool,
    /// Redirect WebAuthn requests to this computer's keys (off by default).
    pub webauthn: Unit<bool>,
    /// Ask before each redirected request (on by default).
    pub webauthn_prompt: Unit<bool>,
    /// Play the server's sound on the default output device (off by default).
    pub audio_output: Unit<bool>,
    /// The graphics pipeline with H.264 (off by default).
    pub h264: Unit<bool>,
    /// The action bar over the remote desktop.
    pub action_bar: Unit<bool>,
    /// The edge of the remote desktop the action bar sits on; the left one by default.
    pub action_bar_position: Unit<RdpBarPosition>,
    /// The RD Gateway the session connects through.
    pub gateway: GatewayForm,
}

impl RdpForm {
    fn from_config(config: &RdpSessionConfig) -> Self {
        let channels = &config.channels;
        let (reader, sign_in) = match &channels.smartcard {
            Some(RdpShare::On(share)) => {
                (Some(Some(share.reader.clone())), share.sign_in_without_nla)
            }
            Some(RdpShare::Off) => (Some(None), false),
            None => (None, false),
        };
        Self {
            nla: Unit::new(config.security.map(|security| security == RdpSecurity::Nla)),
            scale: Unit::new(config.display.scale_percent.map(|scale| {
                scale
                    .percent()
                    .map(|percent| percent.to_string())
                    .unwrap_or_default()
            })),
            monitors: Unit::new(config.display.monitors.clone()),
            clipboard: Unit::new(channels.clipboard),
            drive: DriveForm::from_config(&channels.drive),
            smartcard: Unit::new(reader),
            smartcard_sign_in: sign_in,
            webauthn: Unit::new(channels.webauthn),
            webauthn_prompt: Unit::new(channels.webauthn_prompt),
            audio_output: Unit::new(channels.audio_output),
            h264: Unit::new(channels.h264),
            action_bar: Unit::new(config.action_bar),
            action_bar_position: Unit::new(config.action_bar_position),
            gateway: GatewayForm::from_config(config.gateway.as_ref()),
        }
    }

    fn edit(&mut self, edit: RdpEdit) {
        match edit {
            RdpEdit::Nla(on) => self.nla.set(on),
            RdpEdit::Scale(value) => self.scale.set(value),
            RdpEdit::Monitors(change) => {
                let mut choice = self.monitors.stored().unwrap_or_default();
                change.apply(&mut choice);
                self.monitors.set(choice);
            }
            RdpEdit::MonitorsOver(mut choice, change) => {
                change.apply(&mut choice);
                self.monitors.set(choice);
            }
            RdpEdit::Clipboard(value) => self.clipboard.set(value),
            RdpEdit::DriveFolder(value) => {
                // Every new folder needs the warning accepted again.
                self.drive.accepted = false;
                self.drive.folder.set(value);
            }
            RdpEdit::DriveAccepted(accepted) => self.drive.accepted = accepted,
            RdpEdit::DriveReadOnly(read_only) => {
                // Letting the server change the files needs the warning accepted again.
                self.drive.accepted &= read_only;
                self.drive.read_only = read_only;
            }
            RdpEdit::SmartCardReader(reader) => self.smartcard.set(reader),
            RdpEdit::SmartCardSignIn(on) => self.smartcard_sign_in = on,
            RdpEdit::WebAuthn(on) => self.webauthn.set(on),
            RdpEdit::WebAuthnPrompt(on) => self.webauthn_prompt.set(on),
            RdpEdit::AudioOutput(on) => self.audio_output.set(on),
            RdpEdit::H264(on) => self.h264.set(on),
            RdpEdit::ActionBar(on) => self.action_bar.set(on),
            RdpEdit::ActionBarPosition(position) => self.action_bar_position.set(position),
            edit => self.gateway.edit(edit),
        }
    }

    fn reset(&mut self, field: FieldId) {
        match field {
            FieldId::RdpNla => self.nla.reset(),
            FieldId::RdpScale => self.scale.reset(),
            FieldId::RdpMonitors => self.monitors.reset(),
            FieldId::RdpClipboard => self.clipboard.reset(),
            FieldId::RdpDrive => self.drive.reset(),
            FieldId::RdpSmartCard => {
                self.smartcard.reset();
                self.smartcard_sign_in = false;
            }
            FieldId::RdpWebAuthn => self.webauthn.reset(),
            FieldId::RdpWebAuthnPrompt => self.webauthn_prompt.reset(),
            FieldId::RdpAudioOutput => self.audio_output.reset(),
            FieldId::RdpH264 => self.h264.reset(),
            FieldId::RdpActionBar => self.action_bar.reset(),
            FieldId::RdpActionBarPosition => self.action_bar_position.reset(),
            FieldId::RdpGateway => self.gateway.mode.reset(),
            _ => {}
        }
    }

    /// The scale the draft sets: `Ok(None)` while it inherits, an empty text follows the screen,
    /// `Err` when it is no percentage RDP accepts.
    fn scale(&self) -> Result<Option<RdpScale>, ()> {
        let Some(text) = self.scale.get().map(|text| text.trim()) else {
            return Ok(None);
        };
        if text.is_empty() {
            return Ok(Some(RdpScale::FollowOs));
        }
        match text.trim_end_matches('%').trim().parse::<u32>() {
            Ok(scale) if (RDP_MIN_SCALE_PERCENT..=RDP_MAX_SCALE_PERCENT).contains(&scale) => {
                Ok(Some(RdpScale::Percent(scale)))
            }
            _ => Err(()),
        }
    }

    fn apply(&self, config: &mut RdpSessionConfig, policy: &FieldPolicy) {
        if policy.allows(FieldId::RdpNla) {
            config.security = self.nla.get().map(|nla| {
                if *nla {
                    RdpSecurity::Nla
                } else {
                    RdpSecurity::TlsOnly
                }
            });
        } else if config.settings().security == RdpSecurity::TlsOnly {
            // Locked by a policy that forbids TLS only: the one choice left is NLA, so saving a
            // session stored without it is how it is fixed.
            config.security = Some(RdpSecurity::Nla);
        }
        if policy.allows(FieldId::RdpScale)
            && let Ok(scale) = self.scale()
        {
            config.display.scale_percent = scale;
        }
        if policy.allows(FieldId::RdpMonitors)
            && self
                .monitors
                .get()
                .is_none_or(|choice| choice.validate().is_ok())
        {
            config.display.monitors = self.monitors.stored();
        }
        let channels = &mut config.channels;
        if policy.allows(FieldId::RdpClipboard) {
            channels.clipboard = self.clipboard.stored();
        }
        if policy.allows(FieldId::RdpDrive)
            && let Ok(drive) = self.drive.unit()
        {
            channels.drive = drive;
        }
        if policy.allows(FieldId::RdpSmartCard) {
            // A locked sign-in choice stays as stored.
            let stored_sign_in = matches!(
                &channels.smartcard,
                Some(RdpShare::On(share)) if share.sign_in_without_nla
            );
            let sign_in = if policy.allows(FieldId::RdpSmartCardSignIn) {
                self.smartcard_sign_in
            } else {
                stored_sign_in
            };
            channels.smartcard = self.smartcard.get().map(|reader| match reader {
                Some(reader) => RdpShare::On(RdpSmartCardShare {
                    reader: reader.clone(),
                    sign_in_without_nla: sign_in,
                }),
                None => RdpShare::Off,
            });
        }
        if policy.allows(FieldId::RdpWebAuthn) {
            channels.webauthn = self.webauthn.stored();
        }
        if policy.allows(FieldId::RdpWebAuthnPrompt) {
            channels.webauthn_prompt = self.webauthn_prompt.stored();
        }
        if policy.allows(FieldId::RdpAudioOutput) {
            channels.audio_output = self.audio_output.stored();
        }
        if policy.allows(FieldId::RdpH264) {
            channels.h264 = self.h264.stored();
        }
        if policy.allows(FieldId::RdpActionBar) {
            config.action_bar = self.action_bar.stored();
        }
        if policy.allows(FieldId::RdpActionBarPosition) {
            config.action_bar_position = self.action_bar_position.stored();
        }
        if policy.allows(FieldId::RdpGateway) {
            self.gateway.apply(config);
        }
    }

    fn validate(&self, policy: &FieldPolicy, errors: &mut Vec<FormError>) {
        if policy.allows(FieldId::RdpScale) && self.scale().is_err() {
            errors.push(FormError::new(
                FieldId::RdpScale,
                ErrorKind::RdpScaleInvalid,
            ));
        }
        if policy.allows(FieldId::RdpMonitors)
            && let Some(Err(error)) = self.monitors.get().map(RdpMonitorChoice::validate)
        {
            errors.push(FormError::new(
                FieldId::RdpMonitors,
                ErrorKind::RdpMonitors(error),
            ));
        }
        if policy.allows(FieldId::RdpDrive)
            && let Err(problem) = self.drive.unit()
        {
            errors.push(FormError::new(
                FieldId::RdpDrive,
                ErrorKind::RdpDrive(problem),
            ));
        }
        if policy.allows(FieldId::RdpGateway) {
            self.gateway.validate(errors);
            if self.gateway.refuses_card_sign_in(self.signs_in_with_card()) {
                errors.push(FormError::new(
                    FieldId::RdpGatewaySignIn,
                    ErrorKind::RdpGatewayRpchSmartCard,
                ));
            }
        }
    }

    /// Whether the form signs in with the card of a reader it sets. A sign-in inherited from a
    /// profile is checked when the session connects.
    fn signs_in_with_card(&self) -> bool {
        self.smartcard_sign_in && matches!(self.smartcard.get(), Some(Some(_)))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum VncEdit {
    Security(VncSecurityPreference),
    Username(String),
    Plaintext(bool),
    ViewOnly(bool),
    Scale(VncScaleMode),
    Clipboard(VncClipboard),
    /// Show the action bar over the remote desktop.
    ActionBar(bool),
}

impl VncEdit {
    fn field(&self) -> FieldId {
        match self {
            Self::Security(_) => FieldId::VncSecurity,
            Self::Username(_) => FieldId::VncUsername,
            Self::Plaintext(_) => FieldId::VncPlaintext,
            Self::ViewOnly(_) => FieldId::VncViewOnly,
            Self::Scale(_) => FieldId::VncScale,
            Self::Clipboard(_) => FieldId::VncClipboard,
            Self::ActionBar(_) => FieldId::VncActionBar,
        }
    }
}

/// The VNC tab. Host, port, credential and jump host (the SSH tunnel) are on the General
/// tab; the password comes from the vault credential.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VncForm {
    pub security: Unit<VncSecurityPreference>,
    /// The user name as typed; an empty one is "explicitly none".
    pub username: Unit<String>,
    pub allow_plaintext_credentials: Unit<bool>,
    pub view_only: Unit<bool>,
    pub scale: Unit<VncScaleMode>,
    pub clipboard: Unit<VncClipboard>,
    /// The action bar over the remote desktop.
    pub action_bar: Unit<bool>,
}

impl VncForm {
    fn from_config(config: &VncSessionConfig) -> Self {
        let display = &config.display;
        Self {
            security: Unit::new(display.security),
            username: Unit::new(display.username.clone()),
            allow_plaintext_credentials: Unit::new(display.allow_plaintext_credentials),
            view_only: Unit::new(display.view_only),
            scale: Unit::new(display.scale),
            clipboard: Unit::new(display.clipboard),
            action_bar: Unit::new(config.action_bar),
        }
    }

    fn edit(&mut self, edit: VncEdit) {
        match edit {
            VncEdit::Security(value) => self.security.set(value),
            VncEdit::Username(value) => self.username.set(value),
            VncEdit::Plaintext(value) => self.allow_plaintext_credentials.set(value),
            VncEdit::ViewOnly(value) => self.view_only.set(value),
            VncEdit::Scale(value) => self.scale.set(value),
            VncEdit::Clipboard(value) => self.clipboard.set(value),
            VncEdit::ActionBar(value) => self.action_bar.set(value),
        }
    }

    fn reset(&mut self, field: FieldId) {
        match field {
            FieldId::VncSecurity => self.security.reset(),
            FieldId::VncUsername => self.username.reset(),
            FieldId::VncPlaintext => self.allow_plaintext_credentials.reset(),
            FieldId::VncViewOnly => self.view_only.reset(),
            FieldId::VncScale => self.scale.reset(),
            FieldId::VncClipboard => self.clipboard.reset(),
            FieldId::VncActionBar => self.action_bar.reset(),
            _ => {}
        }
    }

    fn apply(&self, config: &mut VncSessionConfig, policy: &FieldPolicy) {
        let display = &mut config.display;
        if policy.allows(FieldId::VncSecurity) {
            display.security = self.security.stored();
        }
        if policy.allows(FieldId::VncUsername) {
            // Control characters never reach the server; an empty name is "explicitly none".
            display.username = self.username.get().map(|name| {
                name.trim()
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect::<String>()
            });
        }
        if policy.allows(FieldId::VncPlaintext) {
            display.allow_plaintext_credentials = self.allow_plaintext_credentials.stored();
        }
        if policy.allows(FieldId::VncViewOnly) {
            display.view_only = self.view_only.stored();
        }
        if policy.allows(FieldId::VncScale) {
            display.scale = self.scale.stored();
        }
        if policy.allows(FieldId::VncClipboard) {
            display.clipboard = self.clipboard.stored();
        }
        if policy.allows(FieldId::VncActionBar) {
            config.action_bar = self.action_bar.stored();
        }
    }
}

// ---- FTP ----

#[derive(Clone, Debug, PartialEq)]
pub enum FtpEdit {
    Security(FtpSecurity),
    Username(String),
    Passive(bool),
}

impl FtpEdit {
    fn field(&self) -> FieldId {
        match self {
            Self::Security(_) => FieldId::FtpSecurity,
            Self::Username(_) => FieldId::FtpUsername,
            Self::Passive(_) => FieldId::FtpPassive,
        }
    }
}

/// The FTP tab. Host, port, credential and proxy are on the General tab; the password comes
/// from the vault credential.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FtpForm {
    pub security: Unit<FtpSecurity>,
    /// Empty is "explicitly none": the user name of the credential.
    pub username: Unit<String>,
    pub passive: Unit<bool>,
}

impl FtpForm {
    fn from_config(config: &FtpSessionConfig) -> Self {
        Self {
            security: Unit::new(config.security),
            username: Unit::new(config.username.clone()),
            passive: Unit::new(config.passive),
        }
    }

    fn edit(&mut self, edit: FtpEdit) {
        match edit {
            FtpEdit::Security(value) => self.security.set(value),
            FtpEdit::Username(value) => self.username.set(value),
            FtpEdit::Passive(value) => self.passive.set(value),
        }
    }

    fn reset(&mut self, field: FieldId) {
        match field {
            FieldId::FtpSecurity => self.security.reset(),
            FieldId::FtpUsername => self.username.reset(),
            FieldId::FtpPassive => self.passive.reset(),
            _ => {}
        }
    }

    fn apply(&self, config: &mut FtpSessionConfig, policy: &FieldPolicy) {
        if policy.allows(FieldId::FtpSecurity) {
            config.security = self.security.stored();
        }
        if policy.allows(FieldId::FtpUsername) {
            match self.username.get() {
                None => config.username = None,
                Some(name) => {
                    let name = name.trim();
                    if FtpSessionConfig::validate_username(name).is_ok() {
                        config.username = Some(name.to_owned());
                    }
                }
            }
        }
        if policy.allows(FieldId::FtpPassive) {
            config.passive = self.passive.stored();
        }
    }

    fn validate(&self, policy: &FieldPolicy, errors: &mut Vec<FormError>) {
        if policy.allows(FieldId::FtpUsername)
            && self
                .username
                .get()
                .is_some_and(|name| FtpSessionConfig::validate_username(name.trim()).is_err())
        {
            errors.push(FormError::new(
                FieldId::FtpUsername,
                ErrorKind::FtpUsernameInvalid,
            ));
        }
    }
}

// ---- the registry ----

/// The drafts of every protocol's tab. All of them are kept while the editor is open, so
/// switching a new session's protocol back and forth does not lose what was typed. SSH, SFTP
/// and SCP share the SSH draft, as they share their stored settings.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProtocolForms {
    pub ssh: SshForm,
    pub telnet: TelnetForm,
    pub serial: SerialForm,
    pub rdp: RdpForm,
    pub vnc: VncForm,
    pub ftp: FtpForm,
    /// The connect timeout and attempts, shared by the protocols that dial out.
    pub connect: ConnectForm,
}

impl ProtocolForms {
    /// Drafts for editing `config`: its own protocol's draft holds its values, the others start
    /// from their defaults.
    pub fn from_config(config: &ProtocolConfig) -> Self {
        let mut forms = Self::default();
        match config {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                forms.ssh = SshForm::from_config(c);
            }
            ProtocolConfig::Telnet(c) => forms.telnet = TelnetForm::from_config(c),
            ProtocolConfig::Serial(c) => forms.serial = SerialForm::from_config(c),
            ProtocolConfig::Vnc(c) => forms.vnc = VncForm::from_config(c),
            ProtocolConfig::Rdp(c) => forms.rdp = RdpForm::from_config(c),
            ProtocolConfig::Ftp(c) => forms.ftp = FtpForm::from_config(c),
            ProtocolConfig::LocalShell(_) => {}
        }
        if let Some(units) = config.connect_overrides() {
            forms.connect = ConnectForm::from_units(units.timeout_secs, units.attempts);
        }
        forms
    }

    pub fn edit(&mut self, edit: ProtocolEdit) {
        match edit {
            ProtocolEdit::Connect(edit) => self.connect.edit(edit),
            ProtocolEdit::Ssh(edit) => self.ssh.edit(edit),
            ProtocolEdit::Telnet(edit) => self.telnet.edit(edit),
            ProtocolEdit::Serial(edit) => self.serial.edit(edit),
            ProtocolEdit::Vnc(edit) => self.vnc.edit(edit),
            ProtocolEdit::Rdp(edit) => self.rdp.edit(edit),
            ProtocolEdit::Ftp(edit) => self.ftp.edit(edit),
            ProtocolEdit::Reset(field) => self.reset(field),
        }
    }

    /// Takes the unit of `field` back to inheriting; a field belongs to one protocol, the others
    /// ignore it.
    fn reset(&mut self, field: FieldId) {
        self.ssh.reset(field);
        self.telnet.reset(field);
        self.serial.reset(field);
        self.rdp.reset(field);
        self.vnc.reset(field);
        self.ftp.reset(field);
        self.connect.reset(field);
    }

    /// Writes the draft of `config`'s protocol into it, leaving every field the tab does not
    /// edit as it is.
    pub fn apply(&self, config: &mut ProtocolConfig, policy: &FieldPolicy) {
        match config {
            ProtocolConfig::Ssh(c) => self.ssh.apply(c, policy),
            ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                self.ssh.apply_connection(c, policy);
            }
            ProtocolConfig::Telnet(c) => self.telnet.apply(c, policy),
            ProtocolConfig::Serial(c) => self.serial.apply(c, policy),
            ProtocolConfig::Vnc(c) => self.vnc.apply(c, policy),
            ProtocolConfig::Rdp(c) => self.rdp.apply(c, policy),
            ProtocolConfig::Ftp(c) => self.ftp.apply(c, policy),
            ProtocolConfig::LocalShell(_) => {}
        }
        if let Some((timeout_secs, attempts)) = config.connect_units_mut() {
            self.connect.apply(timeout_secs, attempts, policy);
        }
    }

    /// What is wrong with the draft of `kind`'s tab.
    pub fn validate(&self, kind: ProtocolKind, policy: &FieldPolicy) -> Vec<FormError> {
        let mut errors = Vec::new();
        match kind {
            ProtocolKind::Telnet => self.telnet.validate(policy, &mut errors),
            ProtocolKind::Serial => self.serial.validate(policy, &mut errors),
            ProtocolKind::Rdp => self.rdp.validate(policy, &mut errors),
            ProtocolKind::Ssh => self.ssh.validate(true, policy, &mut errors),
            ProtocolKind::Sftp | ProtocolKind::Scp => {
                self.ssh.validate(false, policy, &mut errors);
            }
            ProtocolKind::Ftp => self.ftp.validate(policy, &mut errors),
            ProtocolKind::Vnc | ProtocolKind::LocalShell => {}
        }
        if kind.is_network() {
            self.connect.validate(policy, &mut errors);
        }
        errors
    }
}

/// A new SSH connection config on `port` with an empty host, no credential or proxy and every
/// inheritable setting unset.
fn blank_ssh(port: u16) -> SshSessionConfig {
    SshSessionConfig {
        connect_timeout_secs: None,
        connect_attempts: None,
        host: String::new(),
        port: Some(port),
        auth_method: None,
        algorithm_profile: None,
        credential: None,
        proxy: None,
        username: None,
        transfer_mode: None,
        options: SshSessionOptions::default(),
    }
}

/// A new FTP config on `port` with an empty host, no credential or proxy and every inheritable
/// setting unset.
fn blank_ftp(port: u16) -> FtpSessionConfig {
    FtpSessionConfig {
        connect_timeout_secs: None,
        connect_attempts: None,
        host: String::new(),
        port: Some(port),
        security: None,
        username: None,
        credential: None,
        passive: None,
        proxy: None,
        allow_cleartext_credential: None,
    }
}

/// A new config of `kind` with empty address fields, no credential or proxy and every
/// inheritable setting unset; the form writes its values over it.
pub fn blank_config(kind: ProtocolKind) -> ProtocolConfig {
    let default_port = kind.default_port().unwrap_or_default();
    match kind {
        ProtocolKind::Ssh => ProtocolConfig::Ssh(blank_ssh(default_port)),
        ProtocolKind::Sftp => ProtocolConfig::Sftp(blank_ssh(default_port)),
        ProtocolKind::Scp => ProtocolConfig::Scp(blank_ssh(default_port)),
        ProtocolKind::Ftp => ProtocolConfig::Ftp(blank_ftp(default_port)),
        ProtocolKind::Telnet => ProtocolConfig::Telnet(TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: String::new(),
            port: Some(default_port),
            terminal_type: None,
            credential: None,
            proxy: None,
            allow_cleartext_credential: None,
        }),
        ProtocolKind::Serial => ProtocolConfig::Serial(SerialSessionConfig {
            port: String::new(),
            baud_rate: None,
            data_bits: None,
            parity: None,
            stop_bits: None,
            flow_control: None,
            credential: None,
        }),
        ProtocolKind::Rdp => ProtocolConfig::Rdp(RdpSessionConfig {
            host: String::new(),
            port: Some(default_port),
            display: RdpDisplayOverrides::default(),
            channels: RdpChannelOverrides::default(),
            security: None,
            connect_timeout_secs: None,
            connect_attempts: None,
            credential: None,
            proxy: None,
            action_bar: None,
            action_bar_position: None,
            gateway: None,
        }),
        ProtocolKind::Vnc => ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: String::new(),
            port: Some(default_port),
            display: VncDisplayOverrides::default(),
            credential: None,
            proxy: None,
            action_bar: None,
            allow_cleartext_credential: None,
        }),
        ProtocolKind::LocalShell => ProtocolConfig::LocalShell(LocalShellConfig::default()),
    }
}

// ---- views ----

/// The tab of the session's protocol. `form` is the form `fields` shows; the text areas of the
/// SSH tab borrow from it.
pub fn view<'a>(
    fields: &FieldView<'_>,
    form: &'a SessionForm,
    context: &EditorContext,
) -> Element<'a, Message> {
    let kind = form.kind();
    let tab = tab(fields, form, context);
    if !kind.is_network() {
        return tab;
    }
    column![
        tab,
        connect_attempts::rows(fields, &form.protocols().connect, kind)
    ]
    .spacing(ROW_GAP)
    .into()
}

/// The rows of the protocol's own settings, without the connect rows the network protocols share.
fn tab<'a>(
    fields: &FieldView<'_>,
    form: &'a SessionForm,
    context: &EditorContext,
) -> Element<'a, Message> {
    let forms = form.protocols();
    match form.kind() {
        ProtocolKind::Ssh => ssh_view(fields, context, &forms.ssh, true),
        ProtocolKind::Sftp | ProtocolKind::Scp => ssh_view(fields, context, &forms.ssh, false),
        ProtocolKind::Telnet => telnet_view(fields, &forms.telnet),
        ProtocolKind::Serial => serial_view(fields, &forms.serial),
        ProtocolKind::Vnc => vnc_view(fields, &forms.vnc),
        ProtocolKind::Rdp => rdp_view(fields, &forms.rdp, context),
        ProtocolKind::Ftp => ftp_view(fields, &forms.ftp),
        // A local shell has no tab of its own settings.
        ProtocolKind::LocalShell => column![].into(),
    }
}

/// A warning about the protocol as a whole. It is no field, so a search leaves it out.
fn protocol_warning<'a>(fields: &FieldView<'_>, warning: &'static str) -> Element<'a, Message> {
    if fields.is_searching() {
        return space().into();
    }
    text(warning).style(text::warning).into()
}

/// The login name of a protocol that has one, resolved: its caption words an empty name as none.
fn login_name(rows: &UnitRows<'_, '_>, fields: &FieldView<'_>) -> Inherited<String> {
    let effective = fields.form.resolution().effective();
    rows.inherited(
        Some(&effective.login),
        LoginSettings::builtin,
        |s| &s.user_name,
        |r| r.user_name,
    )
}

fn ftp_view<'a>(fields: &FieldView<'_>, form: &FtpForm) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let effective = fields.form.resolution().effective();
    let group = effective.ftp.as_ref();
    let security = rows.inherited(group, FtpSettings::builtin, |s| &s.security, |r| r.security);
    let passive = rows.inherited(group, FtpSettings::builtin, |s| &s.passive, |r| r.passive);
    let username = login_name(&rows, fields);
    let shown_security = *form.security.shown(&security.value);

    let mut content = column![].spacing(ROW_GAP);
    if !shown_security.is_tls() && !fields.is_searching() {
        content = content.push(text(strings::EDITOR_FTP_PLAIN_WARNING).style(text::warning));
    }
    content
        .push(rows.pick(
            FieldId::FtpSecurity,
            strings::EDITOR_LABEL_FTP_SECURITY,
            &[],
            &form.security,
            &security,
            [
                FtpSecurity::ExplicitTls,
                FtpSecurity::ImplicitTls,
                FtpSecurity::Plain,
            ],
            |value| strings::ftp_security_label(*value).to_owned(),
            |value| ProtocolEdit::Ftp(FtpEdit::Security(value)),
        ))
        .push(rows.text(
            FieldId::FtpUsername,
            strings::EDITOR_LABEL_FTP_USERNAME,
            strings::EDITOR_PLACEHOLDER_FTP_USERNAME,
            &form.username,
            &username,
            strings::EDITOR_INHERIT_NONE,
            |value| ProtocolEdit::Ftp(FtpEdit::Username(value)),
        ))
        .push(rows.flag(
            FieldId::FtpPassive,
            strings::EDITOR_FTP_PASSIVE,
            &[strings::EDITOR_FTP_PASSIVE_NOTE],
            &form.passive,
            &passive,
            strings::on_off_label,
            |on| ProtocolEdit::Ftp(FtpEdit::Passive(on)),
        ))
        .into()
}

fn vnc_view<'a>(fields: &FieldView<'_>, form: &VncForm) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let effective = fields.form.resolution().effective();
    let group = effective.vnc.as_ref();
    let security = rows.inherited(group, VncSettings::builtin, |s| &s.security, |r| r.security);
    let plaintext = rows.inherited(
        group,
        VncSettings::builtin,
        |s| &s.allow_plaintext_credentials,
        |r| r.allow_plaintext_credentials,
    );
    let view_only = rows.inherited(
        group,
        VncSettings::builtin,
        |s| &s.view_only,
        |r| r.view_only,
    );
    let scale = rows.inherited(group, VncSettings::builtin, |s| &s.scale, |r| r.scale);
    let clipboard = rows.inherited(
        group,
        VncSettings::builtin,
        |s| &s.clipboard,
        |r| r.clipboard,
    );
    let username = login_name(&rows, fields);

    column![
        protocol_warning(fields, strings::EDITOR_VNC_WARNING),
        rows.pick(
            FieldId::VncSecurity,
            strings::EDITOR_LABEL_VNC_SECURITY,
            &[],
            &form.security,
            &security,
            [
                VncSecurityPreference::Auto,
                VncSecurityPreference::VeNCrypt,
                VncSecurityPreference::Ra2,
                VncSecurityPreference::Ard,
                VncSecurityPreference::MsLogonIi,
                VncSecurityPreference::VncAuth,
                VncSecurityPreference::Tight,
                VncSecurityPreference::None,
            ],
            |value| strings::vnc_security_label(*value).to_owned(),
            |value| ProtocolEdit::Vnc(VncEdit::Security(value)),
        ),
        rows.text(
            FieldId::VncUsername,
            strings::EDITOR_LABEL_VNC_USERNAME,
            strings::EDITOR_PLACEHOLDER_VNC_USERNAME,
            &form.username,
            &username,
            strings::EDITOR_INHERIT_NONE,
            |value| ProtocolEdit::Vnc(VncEdit::Username(value)),
        ),
        rows.pick(
            FieldId::VncPlaintext,
            strings::EDITOR_LABEL_VNC_PLAINTEXT,
            &[],
            &form.allow_plaintext_credentials,
            &plaintext,
            [false, true],
            |value| strings::vnc_allow_label(*value).to_owned(),
            |value| ProtocolEdit::Vnc(VncEdit::Plaintext(value)),
        ),
        rows.pick(
            FieldId::VncViewOnly,
            strings::EDITOR_LABEL_VNC_VIEW_ONLY,
            &[],
            &form.view_only,
            &view_only,
            [false, true],
            |value| strings::vnc_yes_no(*value).to_owned(),
            |value| ProtocolEdit::Vnc(VncEdit::ViewOnly(value)),
        ),
        rows.pick(
            FieldId::VncScale,
            strings::EDITOR_LABEL_VNC_SCALE,
            &[],
            &form.scale,
            &scale,
            [VncScaleMode::Smart, VncScaleMode::Fit, VncScaleMode::Actual],
            |value| strings::vnc_scale_label(*value).to_owned(),
            |value| ProtocolEdit::Vnc(VncEdit::Scale(value)),
        ),
        rows.pick(
            FieldId::VncClipboard,
            strings::EDITOR_LABEL_VNC_CLIPBOARD,
            &[],
            &form.clipboard,
            &clipboard,
            [
                VncClipboard::Off,
                VncClipboard::ToRemote,
                VncClipboard::FromRemote,
                VncClipboard::Both,
            ],
            |value| strings::vnc_clipboard_label(*value).to_owned(),
            |value| ProtocolEdit::Vnc(VncEdit::Clipboard(value)),
        ),
        action_bar_row(fields, FieldId::VncActionBar, &form.action_bar, |on| {
            ProtocolEdit::Vnc(VncEdit::ActionBar(on))
        }),
    ]
    .spacing(ROW_GAP)
    .into()
}

/// Whether the assigned credential decides the authentication method, which shows the
/// Authentication row inactive like a fixed row. A bulk edit keeps the row editable.
fn credential_decides_auth(fields: &FieldView<'_>) -> bool {
    !fields.is_bulk() && fields.form.general().credential.is_some()
}

/// The SSH tab; without `terminal` (SFTP and SCP sessions) only the connection rows, no
/// transfer mode or forwarding.
fn ssh_view<'a>(
    fields: &FieldView<'_>,
    context: &EditorContext,
    form: &'a SshForm,
    terminal: bool,
) -> Element<'a, Message> {
    let ssh = |edit: SshEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Ssh(edit)));
    let rows = UnitRows::new(fields);
    let effective = fields.form.resolution().effective();
    let connection = effective.ssh.as_ref();
    let auth = rows.inherited(
        connection,
        SshConnectionSettings::builtin,
        |s| &s.auth_method,
        |r| r.auth_method,
    );
    let delegation = rows.inherited(
        connection,
        SshConnectionSettings::builtin,
        |s| &s.delegate_credentials,
        |r| r.delegate_credentials,
    );
    let transfer = rows.inherited(
        effective.ssh_extras.as_ref(),
        SshExtrasSettings::builtin,
        |s| &s.transfer_mode,
        |r| r.transfer_mode,
    );
    let username = login_name(&rows, fields);

    let methods = [
        SshAuthMethod::Password,
        SshAuthMethod::PublicKey,
        SshAuthMethod::Agent,
        SshAuthMethod::KeyboardInteractive,
    ];
    let profiles = profile_options(&context.ssh_profiles, form.algorithm_profile);
    let shown_profile = profiles
        .iter()
        .find(|choice| choice.value == form.algorithm_profile)
        .map(|choice| choice.label.clone())
        .unwrap_or_default();
    let current_profile = form.algorithm_profile;
    let start = if form.algorithms.needs_start() {
        let inherited = connection.and_then(|c| match &c.settings.algorithms {
            Some(AlgorithmChoice::Profile(id)) => Some(*id),
            _ => None,
        });
        context.start_algorithms(form.algorithm_profile.or(inherited))
    } else {
        InlineAlgorithms::default()
    };

    let shown_transfer = *form.transfer_mode.shown(&transfer.value);
    let transfer_notes = [
        strings::transfer_mode_note(shown_transfer),
        strings::EDITOR_SSH_TRANSFER_SCP_NOTE,
    ];
    let shown_notes = if fields.unchanged(FieldId::SshTransferMode) {
        0
    } else if shown_transfer == TransferMode::Scp {
        2
    } else {
        1
    };
    let transfer_row = rows.pick(
        FieldId::SshTransferMode,
        strings::EDITOR_LABEL_SSH_TRANSFER,
        &transfer_notes[..shown_notes],
        &form.transfer_mode,
        &transfer,
        [
            TransferMode::Sftp,
            TransferMode::Scp,
            TransferMode::SftpWithScpFallback,
        ],
        |mode| strings::transfer_mode_label(*mode).to_owned(),
        |mode| ProtocolEdit::Ssh(SshEdit::Transfer(mode)),
    );

    // The stored method stays as it is: it applies again once the credential is cleared.
    let auth_row = if credential_decides_auth(fields) {
        let shown = strings::ssh_auth_label(form.auth_method.shown(&auth.value)).to_owned();
        let unit = state(
            form.auth_method.is_set(),
            strings::ssh_auth_label(&auth.value),
            &auth.source,
        );
        fields.noted_unit_row(
            FieldId::SshAuthMethod,
            strings::EDITOR_LABEL_SSH_AUTH,
            &[strings::EDITOR_SSH_AUTH_BY_CREDENTIAL],
            &unit,
            shown.clone(),
            move || text(shown).into(),
        )
    } else {
        rows.pick(
            FieldId::SshAuthMethod,
            strings::EDITOR_LABEL_SSH_AUTH,
            &[],
            &form.auth_method,
            &auth,
            methods,
            |method| strings::ssh_auth_label(method).to_owned(),
            |method| ProtocolEdit::Ssh(SshEdit::Auth(method)),
        )
    };

    let mut content = column![
        rows.text(
            FieldId::SshUsername,
            strings::EDITOR_LABEL_SSH_USERNAME,
            strings::EDITOR_PLACEHOLDER_SSH_USERNAME,
            &form.username,
            &username,
            strings::EDITOR_INHERIT_NONE,
            |name| ProtocolEdit::Ssh(SshEdit::Username(name)),
        ),
        auth_row,
        fields.row(
            FieldId::SshProfile,
            strings::EDITOR_LABEL_SSH_PROFILE,
            shown_profile,
            move || fields.choice(
                FieldId::SshProfile,
                profiles,
                Some(&current_profile),
                move |profile| ssh(SshEdit::Profile(profile))
            ),
        ),
        ssh_algorithms::view(fields, &form.algorithms, start),
        rows.flag(
            FieldId::SshDelegation,
            strings::EDITOR_SSH_DELEGATION_CHECK,
            &[strings::EDITOR_SSH_DELEGATION_NOTE],
            &form.delegate_credentials,
            &delegation,
            strings::on_off_label,
            |on| ProtocolEdit::Ssh(SshEdit::Delegate(on)),
        ),
        ssh_smartcard::view(fields, &form.smartcard_key, &context.smartcard_keys),
        port_knock::view(fields, &form.knock),
    ]
    .spacing(ROW_GAP);
    if terminal {
        content = content.push(transfer_row).push(ssh_forwarding::view(
            fields,
            context,
            &form.forwarding,
        ));
    }
    content.into()
}

/// The words for what an RDP security choice means in a caption or a locked row.
fn nla_label(nla: bool) -> &'static str {
    strings::rdp_security_label(if nla {
        RdpSecurity::Nla
    } else {
        RdpSecurity::TlsOnly
    })
}

fn rdp_view<'a>(
    fields: &FieldView<'_>,
    form: &RdpForm,
    context: &EditorContext,
) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let effective = fields.form.resolution().effective();
    let group = effective.rdp.as_ref();
    let security = rows.inherited(group, RdpSettings::builtin, |s| &s.security, |r| r.security);
    let inherited_nla = Inherited {
        value: security.value == RdpSecurity::Nla,
        source: security.source,
    };
    let scale = rows.inherited(group, RdpSettings::builtin, |s| &s.scale, |r| r.scale);
    let inherited_scale = Inherited {
        value: scale
            .value
            .percent()
            .map(|percent| percent.to_string())
            .unwrap_or_default(),
        source: scale.source,
    };
    let nla = *form.nla.shown(&inherited_nla.value);
    let mut content = column![rows.flag(
        FieldId::RdpNla,
        strings::EDITOR_RDP_NLA,
        &[],
        &form.nla,
        &inherited_nla,
        nla_label,
        |on| ProtocolEdit::Rdp(RdpEdit::Nla(on)),
    )]
    .spacing(ROW_GAP);
    // The notices belong to the NLA row and go with it.
    if fields.row_shown() {
        if fields.form.field_state(FieldId::RdpNla) == RowState::AdminLocked {
            let notice = if nla {
                strings::EDITOR_RDP_NLA_REQUIRED
            } else {
                strings::EDITOR_RDP_NLA_STORED_OFF
            };
            content = content.push(framed(text(notice).style(text::danger)));
        } else if !nla && !fields.unchanged(FieldId::RdpNla) {
            content = content.push(framed(
                text(strings::EDITOR_RDP_NLA_OFF).style(text::danger),
            ));
        }
    }
    content
        .push(rows.text(
            FieldId::RdpScale,
            strings::EDITOR_RDP_SCALE,
            strings::EDITOR_RDP_SCALE_PLACEHOLDER,
            &form.scale,
            &inherited_scale,
            strings::EDITOR_INHERIT_FOLLOW_SCREEN,
            |value| ProtocolEdit::Rdp(RdpEdit::Scale(value)),
        ))
        .push(rdp_gateway_rows(fields, form, context))
        .push(rdp_monitor_rows(
            fields,
            form,
            &context.monitors,
            context.listing_hosts,
        ))
        .push(rdp_channel_rows(fields, form))
        .push(rdp_smartcard_rows(
            fields,
            form,
            &context.smartcard_readers,
            context.listing_hosts,
        ))
        .push(rdp_smartcard_sign_in_rows(fields, form))
        .push(rdp_webauthn_rows(fields, form))
        .push(rdp_audio_row(fields, form))
        .push(rdp_h264_row(fields, form))
        .push(action_bar_row(
            fields,
            FieldId::RdpActionBar,
            &form.action_bar,
            |on| ProtocolEdit::Rdp(RdpEdit::ActionBar(on)),
        ))
        .push(rdp_bar_position_row(fields, form))
        .into()
}

const fn usage_label(usage: RdpGatewayUsage) -> &'static str {
    match usage {
        RdpGatewayUsage::Always => strings::EDITOR_RDP_GATEWAY_USAGE_ALWAYS,
        RdpGatewayUsage::WhenDirectFails => strings::EDITOR_RDP_GATEWAY_USAGE_WHEN_DIRECT_FAILS,
        RdpGatewayUsage::BypassLocal => strings::EDITOR_RDP_GATEWAY_USAGE_BYPASS_LOCAL,
    }
}

const fn transport_label(transport: RdpGatewayTransport) -> &'static str {
    match transport {
        RdpGatewayTransport::Http => strings::EDITOR_RDP_GATEWAY_TRANSPORT_HTTP,
        RdpGatewayTransport::RpcOverHttp => strings::EDITOR_RDP_GATEWAY_TRANSPORT_RPC,
    }
}

/// The RD Gateway group of the RDP tab: the unit's pick (inherit, none or custom) and, once the
/// session sets a custom gateway, its host, port, sign-in, usage and transport.
fn rdp_gateway_rows<'a>(
    fields: &FieldView<'_>,
    form: &RdpForm,
    context: &EditorContext,
) -> Element<'a, Message> {
    let gateway = &form.gateway;
    let rows = UnitRows::new(fields);
    let inherited = rows.inherited(
        fields.form.resolution().effective().rdp.as_ref(),
        RdpSettings::builtin,
        |s| &s.gateway,
        |r| r.gateway,
    );
    let edit = |edit: RdpEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    let mode = *gateway.mode.shown(&GatewayMode::of(&inherited.value));
    let state = state(
        gateway.mode.is_set(),
        &strings::rdp_gateway_words(&inherited.value),
        &inherited.source,
    );
    let modes: Vec<Choice<GatewayMode>> = GatewayMode::ALL
        .into_iter()
        .map(|value| Choice {
            value,
            label: value.label().to_owned(),
        })
        .collect();
    let mark = fields.mark();
    let mut group = column![fields.unit_row(
        FieldId::RdpGateway,
        strings::EDITOR_RDP_GATEWAY,
        &state,
        mode.label().to_owned(),
        move || fields.choice(FieldId::RdpGateway, modes, Some(&mode), move |value| {
            edit(RdpEdit::GatewayMode(value))
        }),
    )]
    .spacing(ROW_GAP);
    if !gateway.is_custom() || !fields.applies(FieldId::RdpGateway) {
        return fields.headed(mark, strings::EDITOR_GROUP_RDP_GATEWAY, group.into());
    }
    // The rows below belong to the unit, so they are drawn as typed even in a bulk edit.
    let below = fields.dependent();
    let (host, port) = (gateway.host.clone(), gateway.port.clone());
    group = group
        .push(below.row(
            FieldId::RdpGatewayHost,
            strings::EDITOR_RDP_GATEWAY_HOST,
            gateway.host.clone(),
            move || {
                below
                    .input(
                        FieldId::RdpGatewayHost,
                        strings::EDITOR_PLACEHOLDER_HOST,
                        &host,
                    )
                    .on_input(move |value| edit(RdpEdit::GatewayHost(value)))
                    .into()
            },
        ))
        .push(below.row(
            FieldId::RdpGatewayPort,
            strings::EDITOR_RDP_GATEWAY_PORT,
            gateway.port.clone(),
            move || {
                below
                    .input(
                        FieldId::RdpGatewayPort,
                        strings::EDITOR_RDP_GATEWAY_PORT_PLACEHOLDER,
                        &port,
                    )
                    .on_input(move |value| edit(RdpEdit::GatewayPort(value)))
                    .into()
            },
        ));
    let sign_ins: Vec<Choice<GatewaySignIn>> = GatewaySignIn::ALL
        .into_iter()
        .map(|value| Choice {
            value,
            label: value.label().to_owned(),
        })
        .collect();
    let sign_in = gateway.sign_in;
    group = group.push(below.row(
        FieldId::RdpGatewaySignIn,
        strings::EDITOR_RDP_GATEWAY_SIGN_IN,
        sign_in.label().to_owned(),
        move || {
            below.choice(
                FieldId::RdpGatewaySignIn,
                sign_ins,
                Some(&sign_in),
                move |value| edit(RdpEdit::GatewaySignIn(value)),
            )
        },
    ));
    if sign_in == GatewaySignIn::Vault {
        let vault = gateway.vault;
        let credentials = credential_options(context, vault);
        let shown = credentials
            .iter()
            .find(|choice| choice.value == vault)
            .map(|choice| choice.label.clone())
            .unwrap_or_default();
        group = group.push(below.row(
            FieldId::RdpGatewayVault,
            strings::EDITOR_RDP_GATEWAY_VAULT,
            shown,
            move || {
                below.choice(
                    FieldId::RdpGatewayVault,
                    credentials,
                    Some(&vault),
                    move |value| edit(RdpEdit::GatewayVault(value)),
                )
            },
        ));
    }
    let usages: Vec<Choice<RdpGatewayUsage>> = RdpGatewayUsage::ALL
        .into_iter()
        .map(|value| Choice {
            value,
            label: usage_label(value).to_owned(),
        })
        .collect();
    let usage = gateway.usage;
    group = group.push(below.row(
        FieldId::RdpGatewayUsage,
        strings::EDITOR_RDP_GATEWAY_USAGE,
        usage_label(usage).to_owned(),
        move || {
            below.choice(
                FieldId::RdpGatewayUsage,
                usages,
                Some(&usage),
                move |value| edit(RdpEdit::GatewayUsage(value)),
            )
        },
    ));
    let transports: Vec<Choice<RdpGatewayTransport>> = RdpGatewayTransport::ALL
        .into_iter()
        .map(|value| Choice {
            value,
            label: transport_label(value).to_owned(),
        })
        .collect();
    let transport = gateway.transport;
    group = group.push(below.row(
        FieldId::RdpGatewayTransport,
        strings::EDITOR_RDP_GATEWAY_TRANSPORT,
        transport_label(transport).to_owned(),
        move || {
            below.choice(
                FieldId::RdpGatewayTransport,
                transports,
                Some(&transport),
                move |value| edit(RdpEdit::GatewayTransport(value)),
            )
        },
    ));
    fields.headed(mark, strings::EDITOR_GROUP_RDP_GATEWAY, group.into())
}

/// The edge the remote action bar sits on, on the RDP tab only (the VNC bar has one place).
fn rdp_bar_position_row<'a>(fields: &FieldView<'_>, form: &RdpForm) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let inherited = rows.inherited(
        fields.form.resolution().effective().rdp.as_ref(),
        RdpSettings::builtin,
        |s| &s.action_bar_position,
        |r| r.action_bar_position,
    );
    rows.pick(
        FieldId::RdpActionBarPosition,
        strings::EDITOR_RDP_ACTION_BAR_POSITION,
        &[],
        &form.action_bar_position,
        &inherited,
        RdpBarPosition::ALL,
        |value| strings::rdp_bar_position_label(*value).to_owned(),
        |value| ProtocolEdit::Rdp(RdpEdit::ActionBarPosition(value)),
    )
}

/// The remote action bar row, which the RDP and VNC tabs share.
fn action_bar_row<'a>(
    fields: &FieldView<'_>,
    field: FieldId,
    unit: &Unit<bool>,
    edit: fn(bool) -> ProtocolEdit,
) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let inherited = rows.inherited(
        fields.form.resolution().effective().remote_desktop.as_ref(),
        RemoteDesktopUiSettings::builtin,
        |s| &s.action_bar,
        |r| r.action_bar,
    );
    rows.flag(
        field,
        strings::EDITOR_LABEL_REMOTE_ACTION_BAR,
        &[],
        unit,
        &inherited,
        strings::on_off_label,
        edit,
    )
}

/// The display row of the RDP tab: the tab or the local monitors, as the account dialog offers
/// them. Hidden when the platform lists no monitors and the session shows the default choice.
fn rdp_monitor_rows<'a>(
    fields: &FieldView<'_>,
    form: &RdpForm,
    monitors: &[Monitor],
    listing: bool,
) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let inherited = rows.inherited(
        fields.form.resolution().effective().rdp.as_ref(),
        RdpSettings::builtin,
        |s| &s.monitors,
        |r| r.monitors,
    );
    let own = form.monitors.is_set();
    let choice = form.monitors.shown(&inherited.value).clone();
    if monitors.is_empty() && choice.is_default() && !own && !listing {
        return column![].into();
    }
    let words = |choice: &RdpMonitorChoice| {
        if choice.on_monitors {
            strings::RDP_DISPLAY_ON_MONITORS
        } else {
            strings::RDP_DISPLAY_IN_TAB
        }
    };
    let state = state(own, words(&inherited.value), &inherited.source);
    let shown = words(&choice).to_owned();
    // A change to a choice the session inherits starts from that choice.
    let base = (!own && !fields.is_bulk()).then(|| inherited.value.clone());
    let monitors = monitors.to_vec();
    fields.unit_row(
        FieldId::RdpMonitors,
        strings::EDITOR_RDP_DISPLAY,
        &state,
        shown,
        move || {
            if listing {
                return text(strings::EDITOR_RDP_HOSTS_LISTING).into();
            }
            monitor_picker::choice_view(&monitors, &choice, true, move |change| {
                let edit = match &base {
                    Some(base) => RdpEdit::MonitorsOver(base.clone(), change),
                    None => RdpEdit::Monitors(change),
                };
                Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)))
            })
        },
    )
}

/// What an inherited drive share reads as in a caption and the folder field.
fn drive_words(share: &RdpShare<RdpDriveShare>) -> String {
    match share {
        RdpShare::Off => strings::EDITOR_RDP_DRIVE_NONE.to_owned(),
        RdpShare::On(share) => {
            strings::editor_inherited_share(&share.path.display().to_string(), share.read_only)
        }
    }
}

/// The clipboard and drive rows of the RDP tab. A folder that is not shared yet shows
/// the warning and needs it accepted before the session can be saved.
fn rdp_channel_rows<'a>(fields: &FieldView<'_>, form: &RdpForm) -> Element<'a, Message> {
    let rdp = |edit: RdpEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    let rows = UnitRows::new(fields);
    let group = fields.form.resolution().effective().rdp.as_ref();
    let clipboard = rows.inherited(
        group,
        RdpSettings::builtin,
        |s| &s.clipboard,
        |r| r.clipboard,
    );
    let drive = rows.inherited(group, RdpSettings::builtin, |s| &s.drive, |r| r.drive);
    let inherited_folder = match &drive.value {
        RdpShare::Off => String::new(),
        RdpShare::On(share) => share.path.display().to_string(),
    };
    let own = form.drive.folder.is_set();
    let folder = form
        .drive
        .folder
        .get()
        .cloned()
        .unwrap_or_else(|| inherited_folder.clone());
    let shown_folder = if folder.trim().is_empty() {
        strings::EDITOR_RDP_DRIVE_NONE.to_owned()
    } else {
        folder.clone()
    };
    let drive_state = state(own, &drive_words(&drive.value), &drive.source);
    let mut rows_column = column![
        rows.pick(
            FieldId::RdpClipboard,
            strings::EDITOR_RDP_CLIPBOARD,
            &[],
            &form.clipboard,
            &clipboard,
            [
                ClipboardSharing::Off,
                ClipboardSharing::ToRemote,
                ClipboardSharing::FromRemote,
                ClipboardSharing::Both,
            ],
            |value| strings::vnc_clipboard_label(*value).to_owned(),
            |value| ProtocolEdit::Rdp(RdpEdit::Clipboard(value)),
        ),
        fields.unit_row(
            FieldId::RdpDrive,
            strings::EDITOR_RDP_DRIVE,
            &drive_state,
            shown_folder,
            move || {
                fields
                    .input(
                        FieldId::RdpDrive,
                        strings::EDITOR_RDP_DRIVE_PLACEHOLDER,
                        &folder,
                    )
                    .on_input(move |v| rdp(RdpEdit::DriveFolder(v)))
                    .into()
            },
        ),
    ]
    .spacing(ROW_GAP);
    let editable = fields.form.field_state(FieldId::RdpDrive) == RowState::Editable;
    let inherited_read_only = match &drive.value {
        RdpShare::Off => false,
        RdpShare::On(share) => share.read_only,
    };
    let read_only = if own || fields.is_bulk() {
        form.drive.read_only
    } else {
        inherited_read_only
    };
    // A bulk edit can change the access of folders it does not show; a session changes the access
    // of the folder it shares itself.
    let has_folder = !form.drive.path().is_empty() || fields.is_bulk();
    let needs_acceptance = if fields.is_bulk() {
        (!fields.unchanged(FieldId::RdpDrive) && form.drive.needs_acceptance())
            || (!fields.unchanged(FieldId::RdpDriveReadOnly) && !read_only)
    } else {
        form.drive.needs_acceptance()
    };
    let inherited_folder_shown = !own && !inherited_folder.is_empty();
    let notes: &[&'static str] = if inherited_folder_shown {
        &[strings::EDITOR_INHERIT_SET_ABOVE]
    } else {
        &[]
    };
    rows_column = rows_column.push(fields.toggle_row(
        FieldId::RdpDriveReadOnly,
        strings::EDITOR_RDP_DRIVE_READ_ONLY,
        notes,
        strings::editor_rdp_drive_access(read_only).to_owned(),
        read_only,
        has_folder.then_some(move |on| rdp(RdpEdit::DriveReadOnly(on))),
    ));
    if editable && needs_acceptance && fields.row_shown() {
        let warning = if read_only {
            strings::EDITOR_RDP_DRIVE_WARNING_READ_ONLY
        } else {
            strings::EDITOR_RDP_DRIVE_WARNING
        };
        rows_column = rows_column.push(framed(
            column![
                text(warning).style(text::danger),
                check_line(
                    strings::EDITOR_RDP_DRIVE_ACCEPT,
                    form.drive.accepted,
                    move |on| { rdp(RdpEdit::DriveAccepted(on)) }
                ),
            ]
            .spacing(2),
        ));
    }
    rows_column.into()
}

/// The reader choices of the smart card row: none, the local readers, and the stored
/// reader when it is not attached now.
fn smartcard_choices(readers: &[String], current: Option<&str>) -> Vec<Choice<Option<String>>> {
    let mut choices = vec![Choice {
        label: strings::EDITOR_RDP_SMARTCARD_NONE.to_owned(),
        value: None,
    }];
    choices.extend(readers.iter().map(|reader| Choice {
        label: reader.clone(),
        value: Some(reader.clone()),
    }));
    if let Some(current) = current.filter(|current| !readers.iter().any(|r| r == current)) {
        choices.push(Choice {
            label: strings::editor_rdp_smartcard_missing(current),
            value: Some(current.to_owned()),
        });
    }
    choices
}

/// The smart card share the session inherits: the reader (none when nothing is redirected) and
/// whether it signs in without NLA.
fn inherited_smartcard(fields: &FieldView<'_>) -> Inherited<(Option<String>, bool)> {
    let rows = UnitRows::new(fields);
    let share = rows.inherited(
        fields.form.resolution().effective().rdp.as_ref(),
        RdpSettings::builtin,
        |s| &s.smartcard,
        |r| r.smartcard,
    );
    Inherited {
        value: match share.value {
            RdpShare::Off => (None, false),
            RdpShare::On(share) => (Some(share.reader), share.sign_in_without_nla),
        },
        source: share.source,
    }
}

/// The smart card row of the RDP tab: one local reader, picked from the attached ones.
fn rdp_smartcard_rows<'a>(
    fields: &FieldView<'_>,
    form: &RdpForm,
    readers: &[String],
    listing: bool,
) -> Element<'a, Message> {
    let rdp = |edit: RdpEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    let inherited = inherited_smartcard(fields);
    let words = |reader: &Option<String>| {
        reader
            .clone()
            .unwrap_or_else(|| strings::EDITOR_RDP_SMARTCARD_NONE.to_owned())
    };
    let own = form.smartcard.is_set();
    let current = form.smartcard.shown(&inherited.value.0).clone();
    let shown = words(&current);
    let choices = smartcard_choices(readers, current.as_deref());
    let unit = state(own, &words(&inherited.value.0), &inherited.source);
    let mut rows = column![fields.unit_row(
        FieldId::RdpSmartCard,
        strings::EDITOR_RDP_SMARTCARD,
        &unit,
        shown,
        {
            let current = current.clone();
            move || {
                if listing {
                    return text(strings::EDITOR_RDP_HOSTS_LISTING).into();
                }
                row![
                    fields.choice(
                        FieldId::RdpSmartCard,
                        choices,
                        Some(&current),
                        move |v| rdp(RdpEdit::SmartCardReader(v))
                    ),
                    ButtonKind::Secondary
                        .button(strings::EDITOR_RDP_SMARTCARD_REFRESH)
                        .on_press(Message::RefreshReaders)
                ]
                .spacing(8)
                .into()
            }
        },
    )]
    .spacing(ROW_GAP);
    let editable = fields.form.field_state(FieldId::RdpSmartCard) == RowState::Editable;
    if editable
        && current.is_some()
        && !fields.unchanged(FieldId::RdpSmartCard)
        && fields.row_shown()
    {
        rows = rows.push(framed(
            text(strings::EDITOR_RDP_SMARTCARD_WARNING).style(text::danger),
        ));
    }
    rows.into()
}

/// The smart card sign-in row of the RDP tab, under the reader: only with a reader
/// picked. Turning it on turns NLA off for this session and shows why that is a risk; an admin
/// policy that forbids it locks the row off. While the session inherits the reader, the choice
/// is shown and set together with the reader.
fn rdp_smartcard_sign_in_rows<'a>(fields: &FieldView<'_>, form: &RdpForm) -> Element<'a, Message> {
    let inherited = inherited_smartcard(fields);
    if form.smartcard.shown(&inherited.value.0).is_none() && !fields.is_bulk() {
        return column![].into();
    }
    let rdp = |edit: RdpEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    let own = form.smartcard.is_set() || fields.is_bulk();
    let editable = fields.form.field_state(FieldId::RdpSmartCardSignIn) == RowState::Editable;
    let sign_in = if own {
        form.smartcard_sign_in
    } else {
        inherited.value.1
    };
    let on = sign_in && editable;
    let notes: &[&'static str] = if own {
        &[]
    } else {
        &[strings::EDITOR_INHERIT_SET_ABOVE]
    };
    let mut rows = column![fields.toggle_row(
        FieldId::RdpSmartCardSignIn,
        strings::EDITOR_RDP_SMARTCARD_SIGN_IN,
        notes,
        strings::vnc_yes_no(on).to_owned(),
        on,
        own.then_some(move |on| rdp(RdpEdit::SmartCardSignIn(on))),
    )]
    .spacing(ROW_GAP);
    if on && !fields.unchanged(FieldId::RdpSmartCardSignIn) && fields.row_shown() {
        rows = rows.push(framed(
            text(strings::EDITOR_RDP_SMARTCARD_SIGN_IN_WARNING).style(text::danger),
        ));
    }
    rows.into()
}

/// The WebAuthn rows of the RDP tab: redirection, and under it the request prompt, which only
/// matters while redirection is on. An administrator who forbids redirection locks the first row
/// off, and one who requires the prompt locks the second on.
fn rdp_webauthn_rows<'a>(fields: &FieldView<'_>, form: &RdpForm) -> Element<'a, Message> {
    let rdp = |edit: RdpEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    let rows = UnitRows::new(fields);
    let group = fields.form.resolution().effective().rdp.as_ref();
    let inherited_redirect =
        rows.inherited(group, RdpSettings::builtin, |s| &s.webauthn, |r| r.webauthn);
    let inherited_prompt = rows.inherited(
        group,
        RdpSettings::builtin,
        |s| &s.webauthn_prompt,
        |r| r.webauthn_prompt,
    );
    let redirect_locked = fields.form.field_state(FieldId::RdpWebAuthn) == RowState::AdminLocked;
    let prompt_locked =
        fields.form.field_state(FieldId::RdpWebAuthnPrompt) == RowState::AdminLocked;
    let redirect_on = !redirect_locked && *form.webauthn.shown(&inherited_redirect.value);
    let prompt_on = prompt_locked || *form.webauthn_prompt.shown(&inherited_prompt.value);

    let mut redirect_notes = vec![strings::EDITOR_RDP_WEBAUTHN_HELP];
    if cfg!(target_os = "linux") {
        redirect_notes.push(strings::EDITOR_RDP_WEBAUTHN_LINUX);
    }
    if redirect_locked {
        redirect_notes.push(strings::EDITOR_RDP_WEBAUTHN_LOCKED);
    }
    let redirect_state = state(
        form.webauthn.is_set(),
        strings::vnc_yes_no(inherited_redirect.value),
        &inherited_redirect.source,
    );
    let mut column = column![fields.noted_unit_toggle_row(
        FieldId::RdpWebAuthn,
        strings::EDITOR_RDP_WEBAUTHN,
        &redirect_notes,
        &redirect_state,
        strings::vnc_yes_no(redirect_on).to_owned(),
        redirect_on,
        move |on| rdp(RdpEdit::WebAuthn(on)),
    )]
    .spacing(ROW_GAP);

    let mut prompt_notes = vec![strings::EDITOR_RDP_WEBAUTHN_PROMPT_HELP];
    if prompt_locked {
        prompt_notes.push(strings::EDITOR_RDP_WEBAUTHN_PROMPT_LOCKED);
    }
    let prompt_state = state(
        form.webauthn_prompt.is_set(),
        strings::vnc_yes_no(inherited_prompt.value),
        &inherited_prompt.source,
    );
    // A bulk edit cannot know whether each session redirects, so it keeps the row usable.
    let prompt_usable = redirect_on || fields.is_bulk();
    let prompt_shown = strings::vnc_yes_no(prompt_on).to_owned();
    column = column.push(if prompt_usable {
        fields.noted_unit_toggle_row(
            FieldId::RdpWebAuthnPrompt,
            strings::EDITOR_RDP_WEBAUTHN_PROMPT,
            &prompt_notes,
            &prompt_state,
            prompt_shown,
            prompt_on,
            move |on| rdp(RdpEdit::WebAuthnPrompt(on)),
        )
    } else {
        fields.toggle_row(
            FieldId::RdpWebAuthnPrompt,
            strings::EDITOR_RDP_WEBAUTHN_PROMPT,
            &prompt_notes,
            prompt_shown,
            prompt_on,
            None::<fn(bool) -> Message>,
        )
    });
    let editable = fields.form.field_state(FieldId::RdpWebAuthnPrompt) == RowState::Editable;
    if editable
        && prompt_usable
        && !prompt_on
        && !fields.unchanged(FieldId::RdpWebAuthnPrompt)
        && fields.row_shown()
    {
        column = column.push(framed(
            text(strings::EDITOR_RDP_WEBAUTHN_PROMPT_OFF_WARNING).style(text::danger),
        ));
    }
    column.into()
}

/// The audio output row of the RDP tab: off unless the session turns it on, and locked off by
/// an administrator who forbids it.
fn rdp_audio_row<'a>(fields: &FieldView<'_>, form: &RdpForm) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let group = fields.form.resolution().effective().rdp.as_ref();
    let inherited = rows.inherited(
        group,
        RdpSettings::builtin,
        |s| &s.audio_output,
        |r| r.audio_output,
    );
    let locked = fields.form.field_state(FieldId::RdpAudioOutput) == RowState::AdminLocked;
    let on = !locked && *form.audio_output.shown(&inherited.value);
    let mut notes = vec![strings::EDITOR_RDP_AUDIO_OUTPUT_HELP];
    if locked {
        notes.push(strings::EDITOR_RDP_AUDIO_OUTPUT_LOCKED);
    }
    let unit_state = state(
        form.audio_output.is_set(),
        strings::vnc_yes_no(inherited.value),
        &inherited.source,
    );
    fields.noted_unit_toggle_row(
        FieldId::RdpAudioOutput,
        strings::EDITOR_RDP_AUDIO_OUTPUT,
        &notes,
        &unit_state,
        strings::vnc_yes_no(on).to_owned(),
        on,
        |on| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(RdpEdit::AudioOutput(on)))),
    )
}

/// The H.264 graphics row of the RDP tab: off unless the session turns it on, and locked off by
/// an administrator who forbids it.
fn rdp_h264_row<'a>(fields: &FieldView<'_>, form: &RdpForm) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let group = fields.form.resolution().effective().rdp.as_ref();
    let inherited = rows.inherited(group, RdpSettings::builtin, |s| &s.h264, |r| r.h264);
    let locked = fields.form.field_state(FieldId::RdpH264) == RowState::AdminLocked;
    let on = !locked && *form.h264.shown(&inherited.value);
    let mut notes = vec![strings::EDITOR_RDP_H264_HELP];
    if locked {
        notes.push(strings::EDITOR_RDP_H264_LOCKED);
    }
    let unit_state = state(
        form.h264.is_set(),
        strings::vnc_yes_no(inherited.value),
        &inherited.source,
    );
    fields.noted_unit_toggle_row(
        FieldId::RdpH264,
        strings::EDITOR_RDP_H264,
        &notes,
        &unit_state,
        strings::vnc_yes_no(on).to_owned(),
        on,
        |on| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(RdpEdit::H264(on)))),
    )
}

fn telnet_view<'a>(fields: &FieldView<'_>, form: &TelnetForm) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let terminal = rows.inherited(
        fields.form.resolution().effective().telnet.as_ref(),
        TelnetSettings::builtin,
        |s| &s.terminal_type,
        |r| r.terminal_type,
    );
    column![
        protocol_warning(fields, strings::EDITOR_TELNET_WARNING),
        rows.text(
            FieldId::TelnetTerminalType,
            strings::EDITOR_LABEL_TELNET_TERMINAL,
            strings::EDITOR_PLACEHOLDER_TERMINAL_TYPE,
            &form.terminal_type,
            &terminal,
            strings::EDITOR_INHERIT_NONE,
            |value| ProtocolEdit::Telnet(TelnetEdit::TerminalType(value)),
        ),
    ]
    .spacing(ROW_GAP)
    .into()
}

fn serial_view<'a>(fields: &FieldView<'_>, form: &SerialForm) -> Element<'a, Message> {
    let device = form.device.clone();
    let serial = |edit: SerialEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Serial(edit)));
    let rows = UnitRows::new(fields);
    let group = fields.form.resolution().effective().serial.as_ref();
    let baud = rows.inherited(
        group,
        SerialLineSettings::builtin,
        |s| &s.baud_rate,
        |r| r.baud_rate,
    );
    let inherited_baud = Inherited {
        value: baud.value.to_string(),
        source: baud.source,
    };
    let data_bits = rows.inherited(
        group,
        SerialLineSettings::builtin,
        |s| &s.data_bits,
        |r| r.data_bits,
    );
    let parity = rows.inherited(
        group,
        SerialLineSettings::builtin,
        |s| &s.parity,
        |r| r.parity,
    );
    let stop_bits = rows.inherited(
        group,
        SerialLineSettings::builtin,
        |s| &s.stop_bits,
        |r| r.stop_bits,
    );
    let flow = rows.inherited(
        group,
        SerialLineSettings::builtin,
        |s| &s.flow_control,
        |r| r.flow_control,
    );

    column![
        fields.row(
            FieldId::SerialDevice,
            strings::EDITOR_LABEL_SERIAL_DEVICE,
            device.clone(),
            move || {
                fields
                    .input(
                        FieldId::SerialDevice,
                        strings::EDITOR_PLACEHOLDER_SERIAL_DEVICE,
                        &device,
                    )
                    .on_input(move |v| serial(SerialEdit::Device(v)))
                    .into()
            },
        ),
        rows.text(
            FieldId::SerialBaudRate,
            strings::EDITOR_LABEL_SERIAL_BAUD,
            strings::EDITOR_PLACEHOLDER_BAUD,
            &form.baud_rate,
            &inherited_baud,
            strings::EDITOR_INHERIT_NONE,
            |value| ProtocolEdit::Serial(SerialEdit::BaudRate(value)),
        ),
        rows.pick(
            FieldId::SerialDataBits,
            strings::EDITOR_LABEL_SERIAL_DATA_BITS,
            &[],
            &form.data_bits,
            &data_bits,
            [
                DataBits::Five,
                DataBits::Six,
                DataBits::Seven,
                DataBits::Eight,
            ],
            |value| strings::data_bits_label(*value).to_owned(),
            |value| ProtocolEdit::Serial(SerialEdit::DataBits(value)),
        ),
        rows.pick(
            FieldId::SerialParity,
            strings::EDITOR_LABEL_SERIAL_PARITY,
            &[],
            &form.parity,
            &parity,
            [Parity::None, Parity::Odd, Parity::Even],
            |value| strings::parity_label(*value).to_owned(),
            |value| ProtocolEdit::Serial(SerialEdit::Parity(value)),
        ),
        rows.pick(
            FieldId::SerialStopBits,
            strings::EDITOR_LABEL_SERIAL_STOP_BITS,
            &[],
            &form.stop_bits,
            &stop_bits,
            [StopBits::One, StopBits::Two],
            |value| strings::stop_bits_label(*value).to_owned(),
            |value| ProtocolEdit::Serial(SerialEdit::StopBits(value)),
        ),
        rows.pick(
            FieldId::SerialFlowControl,
            strings::EDITOR_LABEL_SERIAL_FLOW,
            &[],
            &form.flow_control,
            &flow,
            [
                FlowControl::None,
                FlowControl::Software,
                FlowControl::Hardware,
            ],
            |value| strings::flow_control_label(*value).to_owned(),
            |value| ProtocolEdit::Serial(SerialEdit::FlowControl(value)),
        ),
    ]
    .spacing(ROW_GAP)
    .into()
}

#[cfg(test)]
mod tests {
    use transitus_core::model::RdpChannelSettings;

    use super::*;

    fn none() -> FieldPolicy {
        FieldPolicy::default()
    }

    #[test]
    fn every_protocol_has_a_blank_config_of_its_own_kind_and_port() {
        for kind in ProtocolKind::ALL {
            let config = blank_config(kind);

            assert_eq!(ProtocolKind::of(&config), kind);
        }
        let ProtocolConfig::Telnet(telnet) = blank_config(ProtocolKind::Telnet) else {
            panic!("telnet config");
        };
        assert_eq!(telnet.port, Some(23));
        assert_eq!(blank_config(ProtocolKind::Sftp).endpoint(), Some(("", 22)));
        assert_eq!(blank_config(ProtocolKind::Scp).endpoint(), Some(("", 22)));
        assert_eq!(blank_config(ProtocolKind::Ftp).endpoint(), Some(("", 21)));
    }

    #[test]
    fn a_file_session_over_ssh_saves_the_connection_rows_and_keeps_the_terminal_ones() {
        let mut stored = SshSessionConfig {
            transfer_mode: Some(TransferMode::Scp),
            ..blank_ssh(22)
        };
        stored.options.agent_forwarding = Some(true);
        for wrap in [ProtocolConfig::Sftp, ProtocolConfig::Scp] {
            let mut forms = ProtocolForms::from_config(&wrap(stored.clone()));
            forms.edit(ProtocolEdit::Ssh(SshEdit::Auth(SshAuthMethod::Agent)));
            forms.edit(ProtocolEdit::Ssh(SshEdit::Transfer(TransferMode::Sftp)));
            forms.edit(ProtocolEdit::Ssh(SshEdit::Forwarding(
                ForwardingEdit::Agent(false),
            )));

            let mut config = wrap(stored.clone());
            forms.apply(&mut config, &none());

            let saved = config.ssh().expect("an ssh connection");
            assert_eq!(saved.auth_method, Some(SshAuthMethod::Agent));
            assert_eq!(saved.transfer_mode, Some(TransferMode::Scp), "hidden, kept");
            assert!(saved.options.effective().agent_forwarding, "hidden, kept");
            assert_eq!(
                ProtocolKind::of(&config),
                ProtocolKind::of(&wrap(stored.clone()))
            );
        }
    }

    #[test]
    fn the_sftp_tab_has_the_ssh_connection_rows_without_transfer_mode_and_forwarding() {
        use crate::dialogs::keys::harness::Ui;

        let session = SessionForm::new_session(None, FieldPolicy::default());
        let fields = FieldView::new(&session, &[]);
        let forms = ProtocolForms::default();
        let stops = |terminal| {
            Ui::new(ssh_view(
                &fields,
                &EditorContext::default(),
                &forms.ssh,
                terminal,
            ))
            .focusables()
            .len()
        };

        // The transfer mode, add forward, agent forwarding and X11 mode.
        assert_eq!(stops(false), stops(true) - 4);
    }

    /// The focusable count and laid-out height of the smart card sign-in row of a form with a
    /// reader, built under `policy`.
    fn sign_in_row_metrics(policy: FieldPolicy, sign_in: bool) -> (usize, f32) {
        use crate::dialogs::keys::harness::{Ui, natural_height};

        let session = SessionForm::new_session(None, policy);
        let fields = FieldView::new(&session, &[]);
        let form = RdpForm {
            smartcard: Unit::new(Some(Some("reader".into()))),
            smartcard_sign_in: sign_in,
            ..RdpForm::default()
        };
        let stops = Ui::new(rdp_smartcard_sign_in_rows(&fields, &form))
            .focusables()
            .len();
        let height = natural_height(rdp_smartcard_sign_in_rows(&fields, &form));
        (stops, height)
    }

    #[test]
    fn a_locked_smart_card_sign_in_row_has_no_checkbox_and_shows_the_lock_note() {
        let locked = FieldPolicy::locking([FieldId::RdpSmartCardSignIn]);
        let (editable_stops, editable_height) = sign_in_row_metrics(none(), false);
        let (locked_stops, locked_height) = sign_in_row_metrics(locked, false);

        assert_eq!(editable_stops, 1, "the checkbox");
        assert_eq!(locked_stops, 0);
        assert!(
            locked_height > editable_height,
            "the lock note adds a line: {locked_height} vs {editable_height}"
        );
    }

    #[test]
    fn the_nla_off_warning_shows_only_for_an_editable_sign_in_that_is_on() {
        let locked = || FieldPolicy::locking([FieldId::RdpSmartCardSignIn]);
        let (on_stops, on_height) = sign_in_row_metrics(none(), true);
        let (_, off_height) = sign_in_row_metrics(none(), false);
        let (_, locked_on_height) = sign_in_row_metrics(locked(), true);
        let (_, locked_off_height) = sign_in_row_metrics(locked(), false);

        assert_eq!(on_stops, 1);
        assert!(
            on_height > off_height,
            "the warning adds a line: {on_height} vs {off_height}"
        );
        assert_eq!(
            locked_on_height, locked_off_height,
            "a locked row never shows the warning"
        );
    }

    /// The height a warning adds when it sits framed under a row: the gap above it and its own
    /// block, the text with the frame padding.
    fn framed_warning_height(warning: &'static str) -> f32 {
        use crate::dialogs::keys::harness::natural_height;

        ROW_GAP + natural_height(framed(text(warning).style(text::danger)))
    }

    #[test]
    fn the_nla_off_warning_is_framed_under_the_nla_row() {
        use crate::dialogs::keys::harness::natural_height;

        let session = SessionForm::new_session(None, none());
        let fields = FieldView::new(&session, &[]);
        let height = |nla| {
            let form = RdpForm {
                nla: Unit::new(Some(nla)),
                ..RdpForm::default()
            };
            natural_height(rdp_view(&fields, &form, &EditorContext::default()))
        };

        let added = height(false) - height(true);
        assert!(
            (added - framed_warning_height(strings::EDITOR_RDP_NLA_OFF)).abs() < 0.5,
            "the warning adds a gap and a framed block: {added}"
        );
    }

    #[test]
    fn the_smart_card_warning_is_framed_under_the_reader_row() {
        use crate::dialogs::keys::harness::natural_height;

        let session = SessionForm::new_session(None, none());
        let fields = FieldView::new(&session, &[]);
        let height = |smartcard: Option<&str>| {
            let form = RdpForm {
                // Both rows are set, so the only difference is the warning.
                smartcard: Unit::new(Some(smartcard.map(Into::into))),
                ..RdpForm::default()
            };
            natural_height(rdp_smartcard_rows(&fields, &form, &[], false))
        };

        let added = height(Some("reader")) - height(None);
        assert!(
            (added - framed_warning_height(strings::EDITOR_RDP_SMARTCARD_WARNING)).abs() < 0.5,
            "the warning adds a gap and a framed block: {added}"
        );
    }

    #[test]
    fn the_smart_card_sign_in_warning_is_framed_under_its_row() {
        let (_, on_height) = sign_in_row_metrics(none(), true);
        let (_, off_height) = sign_in_row_metrics(none(), false);

        let added = on_height - off_height;
        assert!(
            (added - framed_warning_height(strings::EDITOR_RDP_SMARTCARD_SIGN_IN_WARNING)).abs()
                < 0.5,
            "the warning adds a gap and a framed block: {added}"
        );
    }

    #[test]
    fn the_ftp_draft_saves_security_username_and_passive_and_refuses_a_line_break() {
        let stored = FtpSessionConfig {
            host: "files".into(),
            credential: Some(transitus_core::model::CredentialRef::random().into()),
            ..FtpSessionConfig::default()
        };
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ftp(stored.clone()));
        assert_eq!(
            forms.ftp,
            FtpForm {
                security: Unit::new(Some(FtpSecurity::ExplicitTls)),
                username: Unit::default(),
                passive: Unit::new(Some(true)),
            },
            "the stored units, all set"
        );
        forms.edit(ProtocolEdit::Ftp(FtpEdit::Security(
            FtpSecurity::ImplicitTls,
        )));
        forms.edit(ProtocolEdit::Ftp(FtpEdit::Username(" ops ".into())));
        forms.edit(ProtocolEdit::Ftp(FtpEdit::Passive(false)));

        let mut config = ProtocolConfig::Ftp(stored.clone());
        forms.apply(&mut config, &none());

        let expected = FtpSessionConfig {
            security: Some(FtpSecurity::ImplicitTls),
            username: Some("ops".into()),
            passive: Some(false),
            ..stored.clone()
        };
        assert_eq!(config, ProtocolConfig::Ftp(expected.clone()));
        assert!(forms.validate(ProtocolKind::Ftp, &none()).is_empty());

        forms.edit(ProtocolEdit::Ftp(FtpEdit::Username("ops\r\nDELE x".into())));
        assert_eq!(
            forms.validate(ProtocolKind::Ftp, &none()),
            [FormError::new(
                FieldId::FtpUsername,
                ErrorKind::FtpUsernameInvalid
            )]
        );
        forms.apply(&mut config, &none());
        assert_eq!(config, ProtocolConfig::Ftp(expected), "never written");

        let locked = FieldPolicy::locking([FieldId::FtpUsername]);
        assert!(forms.validate(ProtocolKind::Ftp, &locked).is_empty());
    }

    #[test]
    fn the_ssh_draft_saves_the_login_name_for_ssh_sftp_and_scp_and_refuses_a_line_break() {
        let stored = SshSessionConfig {
            host: "files".into(),
            username: Some("old".into()),
            ..SshSessionConfig::default()
        };
        let wrappers = [
            ProtocolConfig::Ssh,
            ProtocolConfig::Sftp,
            ProtocolConfig::Scp,
        ];
        for wrap in wrappers {
            let mut forms = ProtocolForms::from_config(&wrap(stored.clone()));
            assert_eq!(forms.ssh.username, "old");
            forms.edit(ProtocolEdit::Ssh(SshEdit::Username(" ops ".into())));

            let mut config = wrap(stored.clone());
            forms.apply(&mut config, &none());
            assert_eq!(
                config.ssh().and_then(|c| c.username.as_deref()),
                Some("ops")
            );
            assert!(forms.validate(ProtocolKind::Ssh, &none()).is_empty());

            forms.edit(ProtocolEdit::Ssh(SshEdit::Username("  ".into())));
            forms.apply(&mut config, &none());
            assert_eq!(
                config.ssh().map(|c| c.username.clone()),
                Some(Some(String::new())),
                "a blank name is explicitly none"
            );

            forms.edit(ProtocolEdit::Ssh(SshEdit::Username("ops\r\nroot".into())));
            assert_eq!(
                forms.validate(ProtocolKind::Ssh, &none()),
                [FormError::new(
                    FieldId::SshUsername,
                    ErrorKind::SshUsernameInvalid
                )]
            );
            let mut config = wrap(stored.clone());
            forms.apply(&mut config, &none());
            assert_eq!(config, wrap(stored.clone()), "never written");

            let locked = FieldPolicy::locking([FieldId::SshUsername]);
            assert!(forms.validate(ProtocolKind::Ssh, &locked).is_empty());
            forms.edit(ProtocolEdit::Ssh(SshEdit::Username("other".into())));
            forms.apply(&mut config, &locked);
            assert_eq!(config, wrap(stored.clone()), "a locked field stays");
        }
    }

    #[test]
    fn applying_a_draft_keeps_the_stored_fields_the_tab_does_not_edit() {
        let mut stored = SerialSessionConfig {
            port: "COM1".to_owned(),
            baud_rate: Some(9600),
            data_bits: Some(DataBits::Seven),
            parity: Some(Parity::Even),
            stop_bits: Some(StopBits::Two),
            flow_control: Some(FlowControl::Hardware),
            credential: Some(transitus_core::model::CredentialRef::random().into()),
        };
        let credential = stored.credential;
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Serial(stored.clone()));
        forms.edit(ProtocolEdit::Serial(SerialEdit::BaudRate(
            "57600".to_owned(),
        )));

        let mut config = ProtocolConfig::Serial(stored.clone());
        forms.apply(&mut config, &none());

        stored.baud_rate = Some(57_600);
        assert_eq!(config, ProtocolConfig::Serial(stored));
        assert_eq!(
            config.credential(),
            credential.and_then(|choice| choice.id())
        );
    }

    #[test]
    fn a_locked_protocol_field_is_left_as_stored() {
        let stored = SshSessionConfig {
            host: "h".to_owned(),
            port: Some(22),
            auth_method: Some(SshAuthMethod::Agent),
            algorithm_profile: None,
            credential: None,
            proxy: None,
            transfer_mode: Some(transitus_core::model::TransferMode::default()),
            ..Default::default()
        };
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored.clone()));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Auth(SshAuthMethod::Password)));
        let policy = FieldPolicy::locking([FieldId::SshAuthMethod]);

        let mut config = ProtocolConfig::Ssh(stored);
        forms.apply(&mut config, &policy);

        let ProtocolConfig::Ssh(saved) = config else {
            panic!("ssh config");
        };
        assert_eq!(saved.auth_method, Some(SshAuthMethod::Agent));
    }

    fn stored_ssh() -> SshSessionConfig {
        let ProtocolConfig::Ssh(config) = blank_config(ProtocolKind::Ssh) else {
            panic!("ssh config");
        };
        config
    }

    fn saved_ssh(
        forms: &ProtocolForms,
        stored: SshSessionConfig,
        policy: &FieldPolicy,
    ) -> SshSessionConfig {
        let mut config = ProtocolConfig::Ssh(stored);
        forms.apply(&mut config, policy);
        let ProtocolConfig::Ssh(saved) = config else {
            panic!("ssh config");
        };
        saved
    }

    #[test]
    fn the_transfer_mode_and_delegation_are_saved_and_read_back() {
        let stored = stored_ssh();
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored.clone()));
        assert!(!forms.ssh.transfer_mode.is_set());
        assert!(!forms.ssh.delegate_credentials.is_set());

        for mode in [TransferMode::Scp, TransferMode::SftpWithScpFallback] {
            forms.edit(ProtocolEdit::Ssh(SshEdit::Transfer(mode)));
            forms.edit(ProtocolEdit::Ssh(SshEdit::Delegate(true)));
            let saved = saved_ssh(&forms, stored.clone(), &none());
            assert_eq!(saved.transfer_mode, Some(mode));
            assert!(saved.options.effective().delegate_credentials);

            let reopened = ProtocolForms::from_config(&ProtocolConfig::Ssh(saved));
            assert_eq!(reopened.ssh.transfer_mode, mode);
            assert_eq!(reopened.ssh.delegate_credentials.stored(), Some(true));
        }
        forms.edit(ProtocolEdit::Ssh(SshEdit::Delegate(false)));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Transfer(TransferMode::Sftp)));
        let mut had_both = stored.clone();
        had_both.transfer_mode = Some(TransferMode::Scp);
        had_both.options.delegate_credentials = Some(true);
        let saved = saved_ssh(&forms, had_both, &none());
        assert_eq!(saved.transfer_mode, Some(TransferMode::Sftp));
        assert!(!saved.options.effective().delegate_credentials);
    }

    #[test]
    fn the_new_ssh_fields_leave_the_other_options_alone() {
        let mut stored = stored_ssh();
        stored.options.agent_forwarding = Some(true);
        stored.options.smartcard_key = Some(
            transitus_core::model::SmartCardKeyChoice {
                token_label: Some("token".to_owned()),
                key_label: None,
                key_id: None,
                fingerprint: None,
            }
            .into(),
        );
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored.clone()));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Delegate(true)));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Transfer(TransferMode::Scp)));

        let saved = saved_ssh(&forms, stored.clone(), &none());

        assert!(saved.options.effective().agent_forwarding);
        assert_eq!(saved.options.smartcard_key, stored.options.smartcard_key);
        assert_eq!(saved.options.forwards, stored.options.forwards);
        assert_eq!(saved.auth_method, stored.auth_method);
    }

    fn card_key(label: &str) -> SmartCardKeyChoice {
        SmartCardKeyChoice {
            token_label: Some("work card".to_owned()),
            key_label: Some(label.to_owned()),
            key_id: None,
            fingerprint: Some(format!("SHA256:{label}")),
        }
    }

    #[test]
    fn the_smart_card_key_is_saved_read_back_and_any_key_is_kept_as_the_sessions_own() {
        let stored = stored_ssh();
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored.clone()));
        assert!(!forms.ssh.smartcard_key.is_set());

        forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKey(Some(card_key(
            "PIV AUTH",
        )))));
        let saved = saved_ssh(&forms, stored, &none());
        assert_eq!(
            saved.options.smartcard_key,
            Some(card_key("PIV AUTH").into())
        );
        let mut reopened = ProtocolForms::from_config(&ProtocolConfig::Ssh(saved.clone()));
        assert_eq!(reopened.ssh.smartcard_choice(), Some(&card_key("PIV AUTH")));

        // "Any key" over an inherited key is the session's own choice.
        reopened.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKey(None)));
        let any = saved_ssh(&reopened, saved.clone(), &none());
        assert_eq!(any.options.smartcard_key, Some(SmartCardKey::Auto));
        let reopened = ProtocolForms::from_config(&ProtocolConfig::Ssh(any.clone()));
        assert!(reopened.ssh.smartcard_key == SmartCardKey::Auto);

        let mut reset = reopened;
        reset.edit(ProtocolEdit::Reset(FieldId::SshSmartCardKey));
        assert_eq!(saved_ssh(&reset, any, &none()).options.smartcard_key, None);
    }

    #[test]
    fn a_stored_choice_that_restricts_nothing_reads_as_any_key() {
        let mut stored = stored_ssh();
        stored.options.smartcard_key = Some(SmartCardKeyChoice::default().into());
        let forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored));
        assert!(forms.ssh.smartcard_key == SmartCardKey::Auto);
    }

    #[test]
    fn a_typed_key_id_and_label_are_saved_read_back_and_drop_a_picked_fingerprint() {
        let stored = stored_ssh();
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored.clone()));
        forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKey(Some(card_key(
            "PIV AUTH",
        )))));
        forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKeyId("0A".to_owned())));
        forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKeyLabel(
            "hidden".to_owned(),
        )));
        let typed = SmartCardKeyChoice {
            token_label: Some("work card".to_owned()),
            key_label: Some("hidden".to_owned()),
            key_id: Some("0A".to_owned()),
            fingerprint: None,
        };
        assert!(forms.validate(ProtocolKind::Ssh, &none()).is_empty());
        let saved = saved_ssh(&forms, stored.clone(), &none());
        assert_eq!(saved.options.smartcard_key, Some(typed.clone().into()));
        let mut reopened = ProtocolForms::from_config(&ProtocolConfig::Ssh(saved.clone()));
        assert_eq!(reopened.ssh.smartcard_choice(), Some(&typed));

        // Clearing the id and label leaves the token, which can be typed too.
        reopened.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKeyId(" ".to_owned())));
        reopened.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKeyLabel(String::new())));
        reopened.edit(ProtocolEdit::Ssh(SshEdit::SmartCardToken(
            "other card".to_owned(),
        )));
        let token_only = saved_ssh(&reopened, saved, &none());
        assert_eq!(
            token_only.options.smartcard_key,
            Some(
                SmartCardKeyChoice {
                    token_label: Some("other card".to_owned()),
                    ..SmartCardKeyChoice::default()
                }
                .into()
            )
        );
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored));
        forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKeyLabel(
            "x".to_owned(),
        )));
        forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKeyLabel(String::new())));
        assert!(forms.ssh.smartcard_key == SmartCardKey::Auto);
    }

    #[test]
    fn a_key_id_that_is_not_hex_does_not_validate_unless_locked() {
        use transitus_core::model::SmartCardKeyIdError;
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored_ssh()));
        forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKeyId("0g".to_owned())));
        assert_eq!(
            forms.validate(ProtocolKind::Ssh, &none()),
            [FormError::new(
                FieldId::SshSmartCardKey,
                ErrorKind::SmartCardKeyId(SmartCardKeyIdError::NotHex)
            )]
        );
        forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKeyId("abc".to_owned())));
        assert_eq!(
            forms.validate(ProtocolKind::Ssh, &none())[0].kind,
            ErrorKind::SmartCardKeyId(SmartCardKeyIdError::OddLength)
        );
        let locked = FieldPolicy::locking([FieldId::SshSmartCardKey]);
        assert!(forms.validate(ProtocolKind::Ssh, &locked).is_empty());

        // A blank stored id reads as no id instead of an error the empty field cannot clear.
        let mut stored = stored_ssh();
        stored.options.smartcard_key = Some(
            SmartCardKeyChoice {
                key_id: Some(String::new()),
                ..SmartCardKeyChoice::default()
            }
            .into(),
        );
        let forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored));
        assert!(forms.ssh.smartcard_key == SmartCardKey::Auto);
        assert_eq!(forms.ssh.smartcard_choice(), None);
    }

    #[test]
    fn a_locked_smart_card_key_stays_as_stored() {
        let mut stored = stored_ssh();
        stored.options.smartcard_key = Some(card_key("PIV AUTH").into());
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored.clone()));
        forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKey(None)));
        let policy = FieldPolicy::locking([FieldId::SshSmartCardKey]);

        let saved = saved_ssh(&forms, stored, &policy);

        assert_eq!(
            saved.options.smartcard_key,
            Some(card_key("PIV AUTH").into())
        );
    }

    #[test]
    fn locked_transfer_and_delegation_fields_stay_as_stored() {
        let mut stored = stored_ssh();
        stored.transfer_mode = Some(TransferMode::Scp);
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored.clone()));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Transfer(TransferMode::Sftp)));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Delegate(true)));
        let policy = FieldPolicy::locking([FieldId::SshTransferMode, FieldId::SshDelegation]);

        let saved = saved_ssh(&forms, stored, &policy);

        assert_eq!(saved.transfer_mode, Some(TransferMode::Scp));
        assert!(!saved.options.effective().delegate_credentials);
    }

    #[test]
    fn every_transfer_mode_has_its_own_label_and_explanation() {
        let modes = [
            TransferMode::Sftp,
            TransferMode::Scp,
            TransferMode::SftpWithScpFallback,
        ];
        let labels: std::collections::HashSet<_> = modes
            .iter()
            .map(|m| strings::transfer_mode_label(*m))
            .collect();
        let notes: std::collections::HashSet<_> = modes
            .iter()
            .map(|m| strings::transfer_mode_note(*m))
            .collect();

        assert_eq!((labels.len(), notes.len()), (3, 3));
    }

    /// The SSH tab offers Tab: the auth method, the profile, the custom algorithms switch, the
    /// delegation check, the smart card key list, its button and the typed token, key id and key
    /// label, the knock choice, the transfer mode and the forwarding group (add, agent, X11 mode); a
    /// custom set adds its four lists and two checks.
    #[test]
    fn tab_reaches_the_new_ssh_controls() {
        use crate::dialogs::keys::harness::Ui;

        let stops = |forms: &ProtocolForms| {
            let mut session = SessionForm::new_session(None, FieldPolicy::default());
            session
                .edit(Edit::Kind(ProtocolKind::Ssh))
                .expect("ssh is the default");
            let fields = FieldView::new(&session, &[]);
            Ui::new(ssh_view(
                &fields,
                &EditorContext::default(),
                &forms.ssh,
                true,
            ))
            .focusables()
            .len()
        };
        let mut forms = ProtocolForms::default();
        assert_eq!(stops(&forms), 1 + 5 + 2 + 1 + 3 + 3);

        forms.edit(ProtocolEdit::Ssh(SshEdit::Algorithms(
            AlgorithmsEdit::Custom {
                on: true,
                start: EditorContext::default().start_algorithms(None),
            },
        )));
        assert_eq!(stops(&forms), 1 + 5 + 2 + 1 + 3 + 3 + 6);
    }

    #[test]
    fn a_credential_makes_the_authentication_row_inactive_until_it_is_cleared() {
        use crate::dialogs::keys::harness::Ui;

        let forms = ProtocolForms::default();
        let view_of = |session: &SessionForm| {
            let fields = FieldView::new(session, &[]);
            let stops = Ui::new(ssh_view(
                &fields,
                &EditorContext::default(),
                &forms.ssh,
                true,
            ))
            .focusables()
            .len();
            (credential_decides_auth(&fields), stops)
        };
        let mut session = SessionForm::new_session(None, FieldPolicy::default());
        let (decides, open) = view_of(&session);
        assert!(!decides);

        session
            .edit(Edit::Credential(Some(
                transitus_core::model::CredentialRef::random(),
            )))
            .expect("credential");
        assert_eq!(
            view_of(&session),
            (true, open - 1),
            "the method list is gone"
        );

        session.edit(Edit::Credential(None)).expect("cleared");
        assert_eq!(view_of(&session), (false, open));
    }

    #[test]
    fn a_bulk_edit_keeps_the_authentication_row_with_a_credential() {
        use super::super::bulk::BulkForm;
        use super::super::store::test_support::{folder, ssh_session};

        let lab = folder("Lab", None);
        let sessions = [
            ssh_session("a", lab.id, "10.0.0.1"),
            ssh_session("b", lab.id, "10.0.0.2"),
        ];
        let mut bulk = BulkForm::from_sessions(&sessions, FieldPolicy::default());
        bulk.edit(Edit::Credential(Some(
            transitus_core::model::CredentialRef::random(),
        )))
        .expect("credential");
        let fields = FieldView::new(bulk.scratch(), &[]).with_bulk(Some(&bulk));
        assert!(fields.form.general().credential.is_some());
        assert!(!credential_decides_auth(&fields));
    }

    fn stored_rdp() -> RdpSessionConfig {
        let ProtocolConfig::Rdp(config) = blank_config(ProtocolKind::Rdp) else {
            panic!("rdp config");
        };
        config
    }

    #[test]
    fn a_new_rdp_session_requires_nla_and_the_opt_out_is_saved() {
        let stored = stored_rdp();
        assert_eq!(stored.settings().security, RdpSecurity::Nla);
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
        assert!(!forms.rdp.nla.is_set(), "NLA is inherited, not stored");
        forms.edit(ProtocolEdit::Rdp(RdpEdit::Nla(false)));
        forms.edit(ProtocolEdit::Rdp(RdpEdit::Scale("150 %".into())));
        forms.edit(ProtocolEdit::Connect(ConnectEdit::Attempts("1".into())));
        assert!(forms.validate(ProtocolKind::Rdp, &none()).is_empty());

        let mut config = ProtocolConfig::Rdp(stored);
        forms.apply(&mut config, &none());

        let ProtocolConfig::Rdp(saved) = config else {
            panic!("rdp config");
        };
        assert_eq!(saved.settings().security, RdpSecurity::TlsOnly);
        assert_eq!(saved.display.scale_percent, Some(RdpScale::Percent(150)));
        assert_eq!(saved.connect_attempts, Some(1));
        assert_eq!(
            ProtocolForms::from_config(&ProtocolConfig::Rdp(saved))
                .rdp
                .scale,
            "150"
        );
    }

    #[test]
    fn the_action_bar_position_inherits_until_chosen_and_each_edge_round_trips() {
        let stored = stored_rdp();
        let forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
        assert!(!forms.rdp.action_bar_position.is_set());
        for position in RdpBarPosition::ALL {
            let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
            forms.edit(ProtocolEdit::Rdp(RdpEdit::ActionBarPosition(position)));
            let mut config = ProtocolConfig::Rdp(stored.clone());
            forms.apply(&mut config, &none());
            let ProtocolConfig::Rdp(saved) = &config else {
                panic!("rdp config");
            };
            assert_eq!(saved.action_bar_position, Some(position));
            let reopened = ProtocolForms::from_config(&config);
            assert_eq!(reopened.rdp.action_bar_position.stored(), Some(position));

            forms.edit(ProtocolEdit::Reset(FieldId::RdpActionBarPosition));
            let mut reset = config.clone();
            forms.apply(&mut reset, &none());
            assert_eq!(reset, ProtocolConfig::Rdp(stored.clone()), "{position:?}");
        }
    }
    fn saved_rdp(forms: &ProtocolForms, stored: RdpSessionConfig) -> RdpSessionConfig {
        let mut config = ProtocolConfig::Rdp(stored);
        forms.apply(&mut config, &none());
        let ProtocolConfig::Rdp(saved) = config else {
            panic!("rdp config");
        };
        saved
    }

    fn gateway_edit(forms: &mut ProtocolForms, edit: RdpEdit) {
        forms.edit(ProtocolEdit::Rdp(edit));
    }

    #[test]
    fn the_gateway_inherits_until_chosen_and_none_and_custom_round_trip_and_reset() {
        use transitus_core::model::{
            CredentialRef, GatewayCredential, RdpGateway, RdpGatewayChoice,
        };

        let stored = stored_rdp();
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
        assert!(!forms.rdp.gateway.mode.is_set(), "inherited until chosen");
        assert_eq!(saved_rdp(&forms, stored.clone()).gateway, None);

        gateway_edit(&mut forms, RdpEdit::GatewayMode(GatewayMode::None));
        assert_eq!(
            saved_rdp(&forms, stored.clone()).gateway,
            Some(RdpGatewayChoice::None)
        );

        gateway_edit(&mut forms, RdpEdit::GatewayMode(GatewayMode::Custom));
        gateway_edit(&mut forms, RdpEdit::GatewayHost(" gw.example.com ".into()));
        gateway_edit(&mut forms, RdpEdit::GatewayPort("8443".into()));
        gateway_edit(&mut forms, RdpEdit::GatewaySignIn(GatewaySignIn::Ask));
        assert!(forms.validate(ProtocolKind::Rdp, &none()).is_empty());
        let saved = saved_rdp(&forms, stored.clone());
        assert_eq!(
            saved.gateway,
            Some(RdpGatewayChoice::Via(RdpGateway {
                host: "gw.example.com".into(),
                port: Some(8443),
                credential: GatewayCredential::Ask,
                usage: Default::default(),
                transport: Default::default(),
            }))
        );
        let reopened = ProtocolForms::from_config(&ProtocolConfig::Rdp(saved.clone()));
        assert!(reopened.rdp.gateway.is_custom());
        assert_eq!(
            (
                reopened.rdp.gateway.host.as_str(),
                reopened.rdp.gateway.port.as_str(),
                reopened.rdp.gateway.sign_in
            ),
            ("gw.example.com", "8443", GatewaySignIn::Ask)
        );

        let id = CredentialRef::random();
        gateway_edit(&mut forms, RdpEdit::GatewayPort(String::new()));
        gateway_edit(&mut forms, RdpEdit::GatewaySignIn(GatewaySignIn::Vault));
        gateway_edit(&mut forms, RdpEdit::GatewayVault(Some(id)));
        let vaulted = saved_rdp(&forms, stored.clone());
        let via = vaulted.gateway.as_ref().and_then(RdpGatewayChoice::via);
        let via = via.expect("a gateway");
        assert_eq!(
            (via.port, via.credential),
            (None, GatewayCredential::Use(id)),
            "an empty port is the default one"
        );

        forms.edit(ProtocolEdit::Reset(FieldId::RdpGateway));
        assert_eq!(saved_rdp(&forms, vaulted), stored, "back to inheriting");
    }

    #[test]
    fn the_gateway_usage_is_written_when_not_the_default_and_reopens_as_saved() {
        use transitus_core::model::{RdpGatewayChoice, RdpGatewayUsage};

        let stored = stored_rdp();
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
        gateway_edit(&mut forms, RdpEdit::GatewayMode(GatewayMode::Custom));
        gateway_edit(&mut forms, RdpEdit::GatewayHost("gw.example.com".into()));
        let usage_of = |forms: &ProtocolForms| match saved_rdp(forms, stored.clone()).gateway {
            Some(RdpGatewayChoice::Via(gateway)) => gateway.usage,
            other => panic!("a gateway, found {other:?}"),
        };
        assert_eq!(usage_of(&forms), RdpGatewayUsage::Always);

        for usage in [
            RdpGatewayUsage::WhenDirectFails,
            RdpGatewayUsage::BypassLocal,
        ] {
            gateway_edit(&mut forms, RdpEdit::GatewayUsage(usage));
            assert_eq!(usage_of(&forms), usage);
            let reopened =
                ProtocolForms::from_config(&ProtocolConfig::Rdp(saved_rdp(&forms, stored.clone())));
            assert_eq!(reopened.rdp.gateway.usage, usage);
        }
    }

    #[test]
    fn the_gateway_transport_is_written_only_for_rpc_over_http_and_reopens_as_saved() {
        use transitus_core::model::{RdpGatewayChoice, RdpGatewayTransport};

        let stored = stored_rdp();
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
        gateway_edit(&mut forms, RdpEdit::GatewayMode(GatewayMode::Custom));
        gateway_edit(&mut forms, RdpEdit::GatewayHost("gw.example.com".into()));
        let transport_of = |forms: &ProtocolForms| match saved_rdp(forms, stored.clone()).gateway {
            Some(RdpGatewayChoice::Via(gateway)) => gateway.transport,
            other => panic!("a gateway, found {other:?}"),
        };
        assert_eq!(transport_of(&forms), RdpGatewayTransport::Http);

        gateway_edit(
            &mut forms,
            RdpEdit::GatewayTransport(RdpGatewayTransport::RpcOverHttp),
        );
        assert_eq!(transport_of(&forms), RdpGatewayTransport::RpcOverHttp);
        let reopened =
            ProtocolForms::from_config(&ProtocolConfig::Rdp(saved_rdp(&forms, stored.clone())));
        assert_eq!(
            reopened.rdp.gateway.transport,
            RdpGatewayTransport::RpcOverHttp
        );
    }

    #[test]
    fn rpc_over_http_refuses_the_sessions_smart_card_as_the_gateway_sign_in() {
        use transitus_core::model::RdpGatewayTransport;

        let stored = stored_rdp();
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored));
        let refused = |forms: &ProtocolForms| {
            forms
                .validate(ProtocolKind::Rdp, &none())
                .iter()
                .any(|error| {
                    error.field == FieldId::RdpGatewaySignIn
                        && error.kind == ErrorKind::RdpGatewayRpchSmartCard
                })
        };
        gateway_edit(&mut forms, RdpEdit::GatewayMode(GatewayMode::Custom));
        gateway_edit(&mut forms, RdpEdit::GatewayHost("gw.example.com".into()));
        gateway_edit(
            &mut forms,
            RdpEdit::SmartCardReader(Some("Reader 0".into())),
        );
        gateway_edit(&mut forms, RdpEdit::SmartCardSignIn(true));
        assert!(!refused(&forms), "HTTP asks for the gateway account");

        gateway_edit(
            &mut forms,
            RdpEdit::GatewayTransport(RdpGatewayTransport::RpcOverHttp),
        );
        assert!(refused(&forms));

        gateway_edit(&mut forms, RdpEdit::GatewaySignIn(GatewaySignIn::Ask));
        assert!(!refused(&forms), "an asked gateway account serves");
        gateway_edit(
            &mut forms,
            RdpEdit::GatewaySignIn(GatewaySignIn::SameAsSession),
        );
        gateway_edit(&mut forms, RdpEdit::SmartCardSignIn(false));
        assert!(!refused(&forms), "the session's password serves");
    }

    #[test]
    fn a_bad_gateway_blocks_saving_and_is_never_written() {
        let stored = stored_rdp();
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
        let problems = |forms: &ProtocolForms| -> Vec<(FieldId, ErrorKind)> {
            forms
                .validate(ProtocolKind::Rdp, &none())
                .into_iter()
                .map(|error| (error.field, error.kind))
                .collect()
        };
        gateway_edit(&mut forms, RdpEdit::GatewayMode(GatewayMode::Custom));
        assert_eq!(
            problems(&forms),
            [(FieldId::RdpGatewayHost, ErrorKind::RdpGatewayHostEmpty)]
        );

        gateway_edit(
            &mut forms,
            RdpEdit::GatewayHost("https://gw.example.com".into()),
        );
        assert_eq!(
            problems(&forms),
            [(FieldId::RdpGatewayHost, ErrorKind::RdpGatewayHostInvalid)]
        );

        gateway_edit(&mut forms, RdpEdit::GatewayHost("gw.example.com".into()));
        for port in ["0", "65536", "x"] {
            gateway_edit(&mut forms, RdpEdit::GatewayPort(port.into()));
            assert_eq!(
                problems(&forms),
                [(FieldId::RdpGatewayPort, ErrorKind::RdpGatewayPortInvalid)],
                "{port}"
            );
        }
        gateway_edit(&mut forms, RdpEdit::GatewayPort("443".into()));

        gateway_edit(&mut forms, RdpEdit::GatewaySignIn(GatewaySignIn::Vault));
        assert_eq!(
            problems(&forms),
            [(
                FieldId::RdpGatewayVault,
                ErrorKind::RdpGatewayCredentialMissing
            )]
        );
        assert_eq!(
            saved_rdp(&forms, stored.clone()),
            stored,
            "a draft that is wrong is not written"
        );

        gateway_edit(&mut forms, RdpEdit::GatewayMode(GatewayMode::None));
        assert_eq!(
            problems(&forms),
            [],
            "a draft that is not in use is not checked"
        );
    }

    #[test]
    fn a_session_with_its_own_gateway_cannot_also_connect_through_a_hop() {
        use super::super::proxy_hop::JumpKind;

        let mut form = SessionForm::new_session(None, none());
        form.edit(Edit::Kind(ProtocolKind::Rdp)).expect("kind");
        let rdp = |edit| Edit::Protocol(ProtocolEdit::Rdp(edit));
        form.edit(rdp(RdpEdit::GatewayMode(GatewayMode::Custom)))
            .expect("mode");
        form.edit(rdp(RdpEdit::GatewayHost("gw.example.com".into())))
            .expect("host");
        let conflict = |form: &SessionForm| {
            form.validate(&EditorContext::default())
                .into_iter()
                .any(|error| error.kind == ErrorKind::RdpGatewayWithJump)
        };

        assert!(!conflict(&form), "inheriting the hop");
        for kind in [JumpKind::Session, JumpKind::Http, JumpKind::Socks] {
            form.edit(Edit::JumpKind(kind)).expect("hop");
            assert!(conflict(&form), "{kind:?}");
        }
        form.edit(Edit::JumpKind(JumpKind::Direct)).expect("direct");
        assert!(!conflict(&form), "connecting directly");

        form.edit(Edit::JumpKind(JumpKind::Http)).expect("hop");
        form.edit(rdp(RdpEdit::GatewayMode(GatewayMode::None)))
            .expect("none");
        assert!(!conflict(&form), "no gateway");
    }

    /// A unit is stored once the user sets it, also to the value it inherits, and only a reset
    /// takes it back: an untouched save of a new session stores nothing.
    #[test]
    fn an_rdp_unit_is_stored_once_set_and_unset_by_a_reset() {
        let stored = stored_rdp();
        assert_eq!(
            stored.overrides(),
            transitus_core::model::RdpOverrides::default()
        );
        let saved = |forms: &ProtocolForms| {
            let mut config = ProtocolConfig::Rdp(stored.clone());
            forms.apply(&mut config, &none());
            let ProtocolConfig::Rdp(saved) = config else {
                panic!("rdp config");
            };
            saved
        };
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
        assert_eq!(saved(&forms), stored, "an untouched draft stores no unit");

        forms.edit(ProtocolEdit::Rdp(RdpEdit::Scale("125".into())));
        forms.edit(ProtocolEdit::Rdp(RdpEdit::Clipboard(ClipboardSharing::Off)));
        let changed = saved(&forms);
        assert_eq!(changed.display.scale_percent, Some(RdpScale::Percent(125)));
        assert_eq!(changed.channels.clipboard, Some(ClipboardSharing::Off));
        assert_eq!(
            (changed.security, changed.connect_attempts),
            (None, None),
            "units left alone stay unset"
        );

        // Set to what they inherit: still the session's own, an empty scale follows the screen.
        forms.edit(ProtocolEdit::Rdp(RdpEdit::Scale(String::new())));
        forms.edit(ProtocolEdit::Rdp(RdpEdit::Clipboard(
            ClipboardSharing::Both,
        )));
        let explicit = saved(&forms);
        assert_eq!(explicit.display.scale_percent, Some(RdpScale::FollowOs));
        assert_eq!(explicit.channels.clipboard, Some(ClipboardSharing::Both));

        forms.edit(ProtocolEdit::Reset(FieldId::RdpScale));
        forms.edit(ProtocolEdit::Reset(FieldId::RdpClipboard));
        assert_eq!(saved(&forms), stored, "reset: unset again");

        // A baseline value the session stores stays stored when the draft keeps it.
        let mut kept = stored.clone();
        kept.security = Some(RdpSecurity::Nla);
        kept.channels.clipboard = Some(ClipboardSharing::Both);
        let mut config = ProtocolConfig::Rdp(kept.clone());
        ProtocolForms::from_config(&config).apply(&mut config, &none());
        assert_eq!(config, ProtocolConfig::Rdp(kept));
    }

    #[test]
    fn a_vnc_unit_is_stored_once_set_and_unset_by_a_reset() {
        let ProtocolConfig::Vnc(stored) = blank_config(ProtocolKind::Vnc) else {
            panic!("vnc config");
        };
        let saved = |forms: &ProtocolForms| {
            let mut config = ProtocolConfig::Vnc(stored.clone());
            forms.apply(&mut config, &none());
            let ProtocolConfig::Vnc(saved) = config else {
                panic!("vnc config");
            };
            saved
        };
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Vnc(stored.clone()));
        assert_eq!(saved(&forms), stored, "an untouched draft stores no unit");

        forms.edit(ProtocolEdit::Vnc(VncEdit::ViewOnly(true)));
        let changed = saved(&forms);
        assert_eq!(changed.display.view_only, Some(true));
        assert_eq!(
            changed.display.security, None,
            "units left alone stay unset"
        );

        forms.edit(ProtocolEdit::Vnc(VncEdit::ViewOnly(false)));
        assert_eq!(
            saved(&forms).display.view_only,
            Some(false),
            "off is the session's own choice"
        );

        forms.edit(ProtocolEdit::Reset(FieldId::VncViewOnly));
        assert_eq!(saved(&forms), stored, "reset: unset again");
    }

    #[test]
    fn rdp_scale_is_validated_and_a_locked_nla_stays() {
        let mut forms = ProtocolForms::default();
        forms.edit(ProtocolEdit::Rdp(RdpEdit::Scale("99".into())));
        assert_eq!(
            forms.validate(ProtocolKind::Rdp, &none()),
            vec![FormError::new(
                FieldId::RdpScale,
                ErrorKind::RdpScaleInvalid
            )]
        );

        forms.edit(ProtocolEdit::Rdp(RdpEdit::Nla(false)));
        let mut config = ProtocolConfig::Rdp(stored_rdp());
        forms.apply(&mut config, &FieldPolicy::locking([FieldId::RdpNla]));
        let ProtocolConfig::Rdp(saved) = config else {
            panic!("rdp config");
        };
        assert_eq!(
            saved.settings().security,
            RdpSecurity::Nla,
            "locked by policy"
        );
        assert_eq!(
            saved.display.scale_percent, None,
            "an invalid scale is not written"
        );
    }

    fn form_of(kind: ProtocolKind) -> SessionForm {
        let mut form = SessionForm::new_session(None, FieldPolicy::default());
        form.edit(Edit::Kind(kind)).expect("a kind");
        form
    }

    #[test]
    fn the_connect_rows_are_on_the_tab_of_every_protocol_that_dials_out_and_of_no_other() {
        use crate::dialogs::keys::harness::Ui;
        fn stops(element: Element<'_, Message>) -> usize {
            Ui::new(element).focusables().len()
        }

        for kind in ProtocolKind::ALL {
            let form = form_of(kind);
            let fields = FieldView::new(&form, &[]);
            let context = EditorContext::default();

            let with = stops(view(&fields, &form, &context));
            let without = stops(tab(&fields, &form, &context));

            let rows = if kind.is_network() { 2 } else { 0 };
            assert_eq!(with - without, rows, "{kind:?}");
            let own = connect_attempts::rows(&fields, &form.protocols().connect, kind);
            assert_eq!(stops(own), rows, "{kind:?}");
        }
    }

    #[test]
    fn typing_in_a_connect_row_edits_its_unit() {
        use crate::dialogs::keys::harness::Ui;

        let form = form_of(ProtocolKind::Rdp);
        let fields = FieldView::new(&form, &[]);
        let mut ui = Ui::new(connect_attempts::rows(
            &fields,
            &form.protocols().connect,
            ProtocolKind::Rdp,
        ));

        ui.tab();
        let timeout = ui.type_text("5");
        ui.tab();
        let attempts = ui.type_text("3");

        let connect = |messages: Vec<Message>| match messages.into_iter().last() {
            Some(Message::Edit(Edit::Protocol(ProtocolEdit::Connect(edit)))) => edit,
            other => panic!("not a connect edit: {other:?}"),
        };
        // The boxes start with the inherited values, 30 and 5.
        assert_eq!(connect(timeout), ConnectEdit::Timeout("305".to_owned()));
        assert_eq!(connect(attempts), ConnectEdit::Attempts("53".to_owned()));
    }

    #[test]
    fn out_of_range_connect_input_is_refused_and_never_written_for_every_protocol() {
        let timeouts = [("0", false), ("1", true), (" 300 ", true), ("301", false)]
            .into_iter()
            .chain([("-1", false), ("abc", false), ("", false), ("70000", false)]);
        let attempts = [("0", false), ("1", true), ("20", true), ("21", false)]
            .into_iter()
            .chain([("256", false), ("x", false), ("", false), ("1.5", false)]);
        for kind in ProtocolKind::ALL
            .into_iter()
            .filter(|kind| kind.is_network())
        {
            let blank = blank_config(kind);
            for (text, valid) in timeouts.clone() {
                let mut forms = ProtocolForms::from_config(&blank);
                forms.edit(ProtocolEdit::Connect(ConnectEdit::Timeout(text.into())));
                let errors = forms.validate(kind, &none());
                let wanted = (!valid).then(|| {
                    FormError::new(FieldId::ConnectTimeout, ErrorKind::ConnectTimeoutInvalid)
                });
                assert_eq!(
                    errors,
                    wanted.into_iter().collect::<Vec<_>>(),
                    "{kind:?} {text:?}"
                );
                let mut config = blank.clone();
                forms.apply(&mut config, &none());
                let stored = config.connect_overrides().expect("dials out").timeout_secs;
                assert_eq!(stored.is_some(), valid, "{kind:?} {text:?}");
            }
            for (text, valid) in attempts.clone() {
                let mut forms = ProtocolForms::from_config(&blank);
                forms.edit(ProtocolEdit::Connect(ConnectEdit::Attempts(text.into())));
                let errors = forms.validate(kind, &none());
                let wanted = (!valid).then(|| {
                    FormError::new(FieldId::ConnectAttempts, ErrorKind::ConnectAttemptsInvalid)
                });
                assert_eq!(
                    errors,
                    wanted.into_iter().collect::<Vec<_>>(),
                    "{kind:?} {text:?}"
                );
                let mut config = blank.clone();
                forms.apply(&mut config, &none());
                let stored = config.connect_overrides().expect("dials out").attempts;
                assert_eq!(stored.is_some(), valid, "{kind:?} {text:?}");
            }
        }
        for kind in [ProtocolKind::Serial, ProtocolKind::LocalShell] {
            let mut forms = ProtocolForms::default();
            forms.edit(ProtocolEdit::Connect(ConnectEdit::Timeout("0".into())));
            let connect_errors = forms
                .validate(kind, &none())
                .into_iter()
                .filter(|error| {
                    matches!(
                        error.field,
                        FieldId::ConnectTimeout | FieldId::ConnectAttempts
                    )
                })
                .count();
            assert_eq!(connect_errors, 0, "{kind:?}");
            let blank = blank_config(kind);
            assert_eq!(saved(&forms, blank.clone()), blank, "{kind:?}");
        }
    }

    /// A policy forbidding TLS only locks the choice to NLA; a session stored without NLA opens
    /// as stored (not rewritten on open) and is saved with NLA.
    #[test]
    fn forbidding_tls_only_locks_the_choice_and_saving_a_stored_tls_only_session_sets_nla() {
        let locked = transitus_core::settings::LockedFields {
            rdp_allow_tls_only: true,
            ..Default::default()
        };
        let policy = FieldPolicy::from_settings(
            &locked,
            transitus_term::session_log::SessionLogPolicy::unrestricted(),
        );
        assert!(!policy.allows(FieldId::RdpNla));
        assert!(policy.allows(FieldId::RdpScale), "only the NLA choice");

        let mut stored = stored_rdp();
        stored.security = Some(RdpSecurity::TlsOnly);
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
        assert_eq!(
            forms.rdp.nla.stored(),
            Some(false),
            "opens as stored, not rewritten"
        );

        let mut config = ProtocolConfig::Rdp(stored);
        forms.apply(&mut config, &policy);
        let ProtocolConfig::Rdp(saved) = &config else {
            panic!("rdp config");
        };
        assert_eq!(saved.settings().security, RdpSecurity::Nla);

        forms.edit(ProtocolEdit::Rdp(RdpEdit::Nla(false)));
        let mut blank = ProtocolConfig::Rdp(stored_rdp());
        forms.apply(&mut blank, &policy);
        let ProtocolConfig::Rdp(saved) = blank else {
            panic!("rdp config");
        };
        assert_eq!(
            saved.settings().security,
            RdpSecurity::Nla,
            "never TLS only"
        );
    }

    fn saved_channels(forms: &ProtocolForms, policy: &FieldPolicy) -> RdpChannelSettings {
        let mut config = ProtocolConfig::Rdp(stored_rdp());
        forms.apply(&mut config, policy);
        let ProtocolConfig::Rdp(saved) = config else {
            panic!("rdp config");
        };
        saved.settings().channels()
    }

    #[test]
    fn the_webauthn_row_writes_on_and_reset_writes_none() {
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored_rdp()));
        assert!(!forms.rdp.webauthn.is_set());
        assert_eq!(saved_rdp(&forms, stored_rdp()).channels.webauthn, None);

        forms.edit(ProtocolEdit::Rdp(RdpEdit::WebAuthn(true)));
        let saved = saved_rdp(&forms, stored_rdp());
        assert_eq!(saved.channels.webauthn, Some(true));
        assert!(saved.settings().webauthn);

        let mut reopened = ProtocolForms::from_config(&ProtocolConfig::Rdp(saved.clone()));
        assert_eq!(reopened.rdp.webauthn.stored(), Some(true));
        reopened.edit(ProtocolEdit::Reset(FieldId::RdpWebAuthn));
        assert_eq!(saved_rdp(&reopened, saved).channels.webauthn, None);
    }

    #[test]
    fn a_locked_webauthn_row_keeps_the_stored_value() {
        let mut stored = stored_rdp();
        stored.channels.webauthn = Some(true);
        let policy = FieldPolicy::locking([FieldId::RdpWebAuthn]);
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
        forms.edit(ProtocolEdit::Rdp(RdpEdit::WebAuthn(false)));

        let mut config = ProtocolConfig::Rdp(stored.clone());
        forms.apply(&mut config, &policy);

        assert_eq!(config, ProtocolConfig::Rdp(stored.clone()));
        forms.edit(ProtocolEdit::Reset(FieldId::RdpWebAuthn));
        let mut config = ProtocolConfig::Rdp(stored.clone());
        forms.apply(&mut config, &policy);
        assert_eq!(
            config,
            ProtocolConfig::Rdp(stored),
            "a reset does not unlock it"
        );
    }

    #[test]
    fn the_prompt_row_defaults_on_and_writes_off_and_reset_writes_none() {
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored_rdp()));
        assert!(!forms.rdp.webauthn_prompt.is_set());
        let saved = saved_rdp(&forms, stored_rdp());
        assert_eq!(saved.channels.webauthn_prompt, None);
        assert!(saved.settings().webauthn_prompt, "built in: ask");

        forms.edit(ProtocolEdit::Rdp(RdpEdit::WebAuthnPrompt(false)));
        let saved = saved_rdp(&forms, stored_rdp());
        assert_eq!(saved.channels.webauthn_prompt, Some(false));
        assert!(!saved.settings().webauthn_prompt);

        forms.edit(ProtocolEdit::Reset(FieldId::RdpWebAuthnPrompt));
        assert_eq!(saved_rdp(&forms, saved).channels.webauthn_prompt, None);
    }

    #[test]
    fn a_locked_prompt_row_keeps_the_stored_value() {
        let mut stored = stored_rdp();
        stored.channels.webauthn_prompt = Some(false);
        let policy = FieldPolicy::locking([FieldId::RdpWebAuthnPrompt]);
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
        forms.edit(ProtocolEdit::Rdp(RdpEdit::WebAuthnPrompt(true)));

        let mut config = ProtocolConfig::Rdp(stored.clone());
        forms.apply(&mut config, &policy);

        assert_eq!(config, ProtocolConfig::Rdp(stored));
    }

    /// A new folder is only saved once its warning was accepted; editing the folder again
    /// needs a new acceptance; a stored folder does not ask again.
    #[test]
    fn a_shared_folder_needs_a_full_path_and_the_warning_accepted() {
        let folder = std::env::temp_dir().join("transitus-share");
        let mut forms = ProtocolForms::default();
        assert!(!forms.rdp.clipboard.is_set());
        assert!(!forms.vnc.clipboard.is_set());
        assert_eq!(
            saved_channels(&forms, &none()),
            RdpChannelSettings::default()
        );

        forms.edit(ProtocolEdit::Rdp(RdpEdit::Clipboard(
            ClipboardSharing::ToRemote,
        )));
        forms.edit(ProtocolEdit::Rdp(RdpEdit::DriveFolder(
            "relative/dir".into(),
        )));
        let drive_error = |problem| FormError::new(FieldId::RdpDrive, ErrorKind::RdpDrive(problem));
        assert_eq!(
            forms.validate(ProtocolKind::Rdp, &none()),
            vec![drive_error(DriveProblem::NotAbsolute)]
        );
        let disk = folder
            .ancestors()
            .last()
            .expect("root")
            .display()
            .to_string();
        forms.edit(ProtocolEdit::Rdp(RdpEdit::DriveFolder(disk)));
        assert_eq!(
            forms.validate(ProtocolKind::Rdp, &none()),
            vec![drive_error(DriveProblem::WholeDisk)]
        );

        forms.edit(ProtocolEdit::Rdp(RdpEdit::DriveFolder(
            folder.display().to_string(),
        )));
        assert!(forms.rdp.drive.needs_acceptance());
        assert_eq!(
            forms.validate(ProtocolKind::Rdp, &none()),
            vec![drive_error(DriveProblem::NotAccepted)]
        );
        assert_eq!(
            saved_channels(&forms, &none()).drive,
            None,
            "not before accepting"
        );

        forms.edit(ProtocolEdit::Rdp(RdpEdit::DriveAccepted(true)));
        assert!(forms.validate(ProtocolKind::Rdp, &none()).is_empty());
        let saved = saved_channels(&forms, &none());
        assert_eq!(saved.clipboard, ClipboardSharing::ToRemote);
        assert_eq!(saved.drive, Some(RdpDriveShare::new(folder.clone())));

        // Reopened: the stored folder is accepted already; another one asks again.
        let mut stored = stored_rdp();
        stored.channels = saved.into();
        let mut reopened = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored));
        assert!(!reopened.rdp.drive.needs_acceptance());
        assert!(reopened.validate(ProtocolKind::Rdp, &none()).is_empty());
        reopened.edit(ProtocolEdit::Rdp(RdpEdit::DriveFolder(
            folder.join("other").display().to_string(),
        )));
        assert!(!reopened.validate(ProtocolKind::Rdp, &none()).is_empty());
        reopened.edit(ProtocolEdit::Rdp(RdpEdit::DriveFolder(String::new())));
        assert_eq!(saved_channels(&reopened, &none()).drive, None, "cleared");
    }

    /// An admin policy that turns a channel off locks its field: nothing typed is saved
    /// and it is not validated.
    #[test]
    fn the_admin_policy_locks_the_channel_fields() {
        let locked = transitus_core::settings::LockedFields {
            rdp_clipboard: true,
            rdp_drive_redirection: true,
            ..Default::default()
        };
        let policy = FieldPolicy::from_settings(
            &locked,
            transitus_term::session_log::SessionLogPolicy::unrestricted(),
        );
        assert!(!policy.allows(FieldId::RdpClipboard) && !policy.allows(FieldId::RdpDrive));

        let mut forms = ProtocolForms::default();
        forms.edit(ProtocolEdit::Rdp(RdpEdit::Clipboard(
            ClipboardSharing::ToRemote,
        )));
        forms.edit(ProtocolEdit::Rdp(RdpEdit::DriveFolder("relative".into())));
        assert!(forms.validate(ProtocolKind::Rdp, &policy).is_empty());
        assert_eq!(
            saved_channels(&forms, &policy),
            RdpChannelSettings::default()
        );
    }

    fn share_edits(folder: &std::path::Path) -> [ProtocolEdit; 2] {
        [
            ProtocolEdit::Rdp(RdpEdit::DriveFolder(folder.display().to_string())),
            ProtocolEdit::Rdp(RdpEdit::DriveAccepted(true)),
        ]
    }

    /// A read-only share is saved with its flag and reopens read-only; making it writable
    /// asks for the warning again, making it read-only does not.
    #[test]
    fn the_read_only_choice_of_a_shared_folder_round_trips() {
        let folder = std::env::temp_dir().join("transitus-share");
        let mut forms = ProtocolForms::default();
        for edit in share_edits(&folder) {
            forms.edit(edit);
        }
        assert!(!forms.rdp.drive.read_only, "writable unless asked");
        assert_eq!(
            saved_channels(&forms, &none()).drive,
            Some(RdpDriveShare::new(folder.clone()))
        );

        forms.edit(ProtocolEdit::Rdp(RdpEdit::DriveReadOnly(true)));
        assert!(forms.validate(ProtocolKind::Rdp, &none()).is_empty());
        let saved = saved_channels(&forms, &none());
        let read_only = RdpDriveShare {
            read_only: true,
            ..RdpDriveShare::new(folder.clone())
        };
        assert_eq!(saved.drive, Some(read_only.clone()));

        let mut stored = stored_rdp();
        stored.channels = saved.into();
        let mut reopened = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored));
        assert!(reopened.rdp.drive.read_only);
        assert!(!reopened.rdp.drive.needs_acceptance());
        assert_eq!(
            saved_channels(&reopened, &none()).drive,
            Some(read_only.clone()),
            "an untouched share keeps its flag"
        );

        reopened.edit(ProtocolEdit::Rdp(RdpEdit::DriveReadOnly(false)));
        assert!(reopened.rdp.drive.needs_acceptance());
        assert_eq!(
            reopened.validate(ProtocolKind::Rdp, &none()),
            vec![FormError::new(
                FieldId::RdpDrive,
                ErrorKind::RdpDrive(DriveProblem::NotAccepted)
            )]
        );
        reopened.edit(ProtocolEdit::Rdp(RdpEdit::DriveAccepted(true)));
        assert_eq!(
            saved_channels(&reopened, &none()).drive,
            Some(RdpDriveShare::new(folder)),
        );
        reopened.edit(ProtocolEdit::Rdp(RdpEdit::DriveReadOnly(true)));
        assert!(!reopened.rdp.drive.needs_acceptance());
    }

    /// The drive lock covers the read-only choice: it is not validated or written, and the
    /// stored flag stays.
    #[test]
    fn a_locked_drive_keeps_its_stored_read_only_choice() {
        let policy = FieldPolicy::locking([FieldId::RdpDrive]);
        assert!(!policy.allows(FieldId::RdpDriveReadOnly));
        assert!(FieldPolicy::locking([FieldId::RdpClipboard]).allows(FieldId::RdpDriveReadOnly));

        let folder = std::env::temp_dir().join("transitus-share");
        let stored_share = RdpDriveShare {
            read_only: true,
            ..RdpDriveShare::new(folder)
        };
        let mut stored = stored_rdp();
        stored.channels.drive = Some(RdpShare::On(stored_share.clone()));
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
        forms.edit(ProtocolEdit::Rdp(RdpEdit::DriveReadOnly(false)));
        assert!(forms.validate(ProtocolKind::Rdp, &policy).is_empty());
        let mut config = ProtocolConfig::Rdp(stored);
        forms.apply(&mut config, &policy);
        let ProtocolConfig::Rdp(saved) = config else {
            panic!("rdp config");
        };
        assert_eq!(saved.channels.drive, Some(RdpShare::On(stored_share)));
    }

    fn monitor_choice(left_out: &[&str]) -> RdpMonitorChoice {
        RdpMonitorChoice {
            on_monitors: true,
            left_out: left_out.iter().map(|name| (*name).to_owned()).collect(),
            span: true,
        }
    }

    fn saved_monitors(forms: &ProtocolForms) -> RdpMonitorChoice {
        let mut config = ProtocolConfig::Rdp(stored_rdp());
        forms.apply(&mut config, &none());
        let ProtocolConfig::Rdp(saved) = config else {
            panic!("rdp config");
        };
        saved.settings().monitors
    }

    /// The monitor choice is saved by name with the monitors left out, and reopens as saved,
    /// also with a monitor that is not connected now.
    #[test]
    fn the_monitor_choice_round_trips_and_keeps_monitors_that_are_not_connected() {
        let mut forms = ProtocolForms::default();
        assert_eq!(saved_monitors(&forms), RdpMonitorChoice::default());
        for change in [
            monitor_picker::Message::OnMonitors(true),
            monitor_picker::Message::Select("DP-2".into(), false),
            monitor_picker::Message::Select("gone".into(), false),
            monitor_picker::Message::Span(true),
        ] {
            forms.edit(ProtocolEdit::Rdp(RdpEdit::Monitors(change)));
        }
        let wanted = monitor_choice(&["DP-2", "gone"]);
        assert_eq!(saved_monitors(&forms), wanted);

        let mut stored = stored_rdp();
        stored.display.monitors = Some(wanted.clone());
        let mut reopened = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored));
        assert_eq!(reopened.rdp.monitors, wanted);
        assert_eq!(saved_monitors(&reopened), wanted);
        reopened.edit(ProtocolEdit::Rdp(RdpEdit::Monitors(
            monitor_picker::Message::Select("gone".into(), true),
        )));
        assert_eq!(saved_monitors(&reopened), monitor_choice(&["DP-2"]));
    }

    /// The choice is checked against the limits of the model: nothing invalid is saved.
    #[test]
    fn a_monitor_choice_beyond_the_model_limits_is_refused() {
        let mut forms = ProtocolForms::default();
        for number in 0..33 {
            forms.edit(ProtocolEdit::Rdp(RdpEdit::Monitors(
                monitor_picker::Message::Select(format!("DP-{number}"), false),
            )));
        }
        let error = |kind| FormError::new(FieldId::RdpMonitors, ErrorKind::RdpMonitors(kind));
        assert_eq!(
            forms.validate(ProtocolKind::Rdp, &none()),
            vec![error(
                transitus_core::model::RdpMonitorChoiceError::TooManyMonitors
            )]
        );
        assert_eq!(saved_monitors(&forms), RdpMonitorChoice::default());

        for (name, kind) in [
            (
                "x".repeat(129),
                transitus_core::model::RdpMonitorChoiceError::NameTooLong,
            ),
            (
                "DP\u{7}1".to_owned(),
                transitus_core::model::RdpMonitorChoiceError::NameControl,
            ),
        ] {
            let mut stored = stored_rdp();
            stored
                .display
                .monitors
                .get_or_insert_default()
                .left_out
                .insert(name);
            let forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored));
            assert_eq!(
                forms.validate(ProtocolKind::Rdp, &none()),
                vec![error(kind)]
            );
        }
    }

    /// The saved reader stays in the pick list when it is not attached, after a refresh too.
    #[test]
    fn the_saved_reader_stays_selectable_when_it_is_not_attached() {
        let labels = |readers: &[&str], current: Option<&str>| -> Vec<String> {
            let readers: Vec<String> = readers.iter().map(|r| (*r).to_owned()).collect();
            smartcard_choices(&readers, current)
                .into_iter()
                .map(|choice| choice.label)
                .collect()
        };
        assert_eq!(
            labels(&["A", "B"], Some("A")),
            [strings::EDITOR_RDP_SMARTCARD_NONE, "A", "B"]
        );
        assert_eq!(
            labels(&["B"], Some("A")),
            [
                strings::EDITOR_RDP_SMARTCARD_NONE,
                "B",
                &strings::editor_rdp_smartcard_missing("A")
            ]
        );
    }

    /// The picked reader is saved and read back; an admin policy that turns smart card
    /// redirection off locks the field so a picked reader is not saved.
    #[test]
    fn the_smartcard_reader_is_saved_unless_the_admin_policy_locks_it() {
        let reader = "Yubico YubiKey CCID 0".to_owned();
        let mut forms = ProtocolForms::default();
        assert_eq!(saved_channels(&forms, &none()).smartcard, None);
        forms.edit(ProtocolEdit::Rdp(RdpEdit::SmartCardReader(Some(
            reader.clone(),
        ))));
        let saved = saved_channels(&forms, &none());
        assert_eq!(
            saved.smartcard,
            Some(RdpSmartCardShare {
                reader: reader.clone(),
                sign_in_without_nla: false,
            })
        );
        let mut stored = stored_rdp();
        stored.channels = saved.into();
        let reopened = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored));
        assert_eq!(reopened.rdp.smartcard, Some(reader.clone()));

        let locked = transitus_core::settings::LockedFields {
            rdp_smartcard_redirection: true,
            ..Default::default()
        };
        let policy = FieldPolicy::from_settings(
            &locked,
            transitus_term::session_log::SessionLogPolicy::unrestricted(),
        );
        assert!(!policy.allows(FieldId::RdpSmartCard) && policy.allows(FieldId::RdpDrive));
        assert_eq!(saved_channels(&forms, &policy).smartcard, None);
    }

    /// Smart card sign-in is saved with the reader, off by default, reopens as saved,
    /// leaves the session's own NLA choice alone, and a policy that forbids it keeps what is
    /// stored.
    #[test]
    fn smart_card_sign_in_is_saved_with_the_reader_unless_the_admin_policy_locks_it() {
        let reader = "Yubico YubiKey CCID 0".to_owned();
        let mut forms = ProtocolForms::default();
        forms.edit(ProtocolEdit::Rdp(RdpEdit::SmartCardReader(Some(
            reader.clone(),
        ))));
        let share = |channels: RdpChannelSettings| channels.smartcard.expect("the reader");
        assert!(!share(saved_channels(&forms, &none())).sign_in_without_nla);

        forms.edit(ProtocolEdit::Rdp(RdpEdit::SmartCardSignIn(true)));
        let saved = saved_channels(&forms, &none());
        assert!(share(saved.clone()).sign_in_without_nla);
        let mut stored = stored_rdp();
        stored.channels = saved.into();
        let ProtocolConfig::Rdp(applied) = ({
            let mut config = ProtocolConfig::Rdp(stored.clone());
            forms.apply(&mut config, &none());
            config
        }) else {
            panic!("rdp config");
        };
        assert_eq!(
            applied.settings().security,
            RdpSecurity::Nla,
            "the NLA choice is its own"
        );
        let reopened = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored));
        assert!(reopened.rdp.smartcard_sign_in);

        // No reader, no sign-in.
        forms.edit(ProtocolEdit::Rdp(RdpEdit::SmartCardReader(None)));
        assert_eq!(saved_channels(&forms, &none()).smartcard, None);
        forms.edit(ProtocolEdit::Rdp(RdpEdit::SmartCardReader(Some(
            reader.clone(),
        ))));

        let locked = transitus_core::settings::LockedFields {
            rdp_smartcard_nla_fallback: true,
            ..Default::default()
        };
        let policy = FieldPolicy::from_settings(
            &locked,
            transitus_term::session_log::SessionLogPolicy::unrestricted(),
        );
        assert!(!policy.allows(FieldId::RdpSmartCardSignIn));
        assert!(
            policy.allows(FieldId::RdpSmartCard),
            "the reader stays editable"
        );
        assert!(
            !share(saved_channels(&forms, &policy)).sign_in_without_nla,
            "the locked choice stays as stored (off)"
        );
    }

    /// The picker offers none, the attached readers, and a stored reader that is gone.
    #[test]
    fn the_reader_picker_offers_attached_readers_and_keeps_a_missing_stored_one() {
        let readers = vec!["A 0".to_owned(), "B 1".to_owned()];
        let values = |current: Option<&str>| {
            smartcard_choices(&readers, current)
                .into_iter()
                .map(|choice| choice.value)
                .collect::<Vec<_>>()
        };
        let attached = vec![None, Some("A 0".to_owned()), Some("B 1".to_owned())];
        assert_eq!(values(None), attached);
        assert_eq!(values(Some("B 1")), attached);
        let choices = smartcard_choices(&readers, Some("Gone 2"));
        assert_eq!(choices.len(), 4);
        assert_eq!(choices[3].value.as_deref(), Some("Gone 2"));
        assert_eq!(
            choices[3].label,
            strings::editor_rdp_smartcard_missing("Gone 2")
        );
    }

    #[test]
    fn serial_needs_a_device_and_a_positive_baud_rate() {
        let mut forms = ProtocolForms::default();
        assert_eq!(
            forms.validate(ProtocolKind::Serial, &none()),
            vec![FormError::new(
                FieldId::SerialDevice,
                ErrorKind::DeviceInvalid
            )]
        );

        forms.edit(ProtocolEdit::Serial(SerialEdit::Device("COM3".to_owned())));
        assert!(forms.validate(ProtocolKind::Serial, &none()).is_empty());

        for bad in ["0", "abc", "-9600", ""] {
            forms.edit(ProtocolEdit::Serial(SerialEdit::BaudRate(bad.to_owned())));
            assert_eq!(
                forms.validate(ProtocolKind::Serial, &none()),
                vec![FormError::new(
                    FieldId::SerialBaudRate,
                    ErrorKind::BaudRateInvalid
                )],
                "baud rate `{bad}`"
            );
        }
    }

    #[test]
    fn a_telnet_terminal_type_is_a_short_word_without_spaces() {
        let mut forms = ProtocolForms::default();
        for good in ["xterm", "vt100", "xterm-256color"] {
            forms.edit(ProtocolEdit::Telnet(TelnetEdit::TerminalType(
                good.to_owned(),
            )));
            assert!(forms.validate(ProtocolKind::Telnet, &none()).is_empty());
        }
        for bad in ["", "   ", "two words", "tab\tbed", &"x".repeat(41)] {
            forms.edit(ProtocolEdit::Telnet(TelnetEdit::TerminalType(
                bad.to_owned(),
            )));
            assert_eq!(forms.validate(ProtocolKind::Telnet, &none()).len(), 1);
        }
    }

    #[test]
    fn a_locked_field_is_not_validated() {
        let mut forms = ProtocolForms::default();
        forms.edit(ProtocolEdit::Telnet(
            TelnetEdit::TerminalType(String::new()),
        ));
        let policy = FieldPolicy::locking([FieldId::TelnetTerminalType]);

        assert!(forms.validate(ProtocolKind::Telnet, &policy).is_empty());
    }

    #[test]
    fn choosing_ultravnc_ms_logon_ii_connects_with_only_that_security_type() {
        use transitus_rfb::security::MS_LOGON_II_ID;

        assert_eq!(
            strings::vnc_security_label(VncSecurityPreference::MsLogonIi),
            "UltraVNC MS-Logon II"
        );
        let mut forms = ProtocolForms::from_config(&blank_config(ProtocolKind::Vnc));
        forms.edit(ProtocolEdit::Vnc(VncEdit::Security(
            VncSecurityPreference::MsLogonIi,
        )));
        let mut config = blank_config(ProtocolKind::Vnc);
        forms.apply(&mut config, &FieldPolicy::default());

        let ProtocolConfig::Vnc(saved) = config else {
            panic!("vnc config");
        };
        let settings = saved.display_settings();
        assert_eq!(settings.security, VncSecurityPreference::MsLogonIi);
        let registry = crate::vnc::connect::SecurityChoice(&settings).registry();
        assert!(registry.contains(MS_LOGON_II_ID));
        assert_eq!((0..=u8::MAX).filter(|id| registry.contains(*id)).count(), 1);
    }

    #[test]
    fn the_vnc_tab_writes_its_settings_and_leaves_locked_and_general_fields_alone() {
        let ProtocolConfig::Vnc(mut stored) = blank_config(ProtocolKind::Vnc) else {
            panic!("vnc config");
        };
        stored.host = "kvm".to_owned();
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Vnc(stored.clone()));
        assert_eq!(
            forms.vnc,
            VncForm::default(),
            "a new session is deny-by-default"
        );
        for edit in [
            VncEdit::Security(VncSecurityPreference::VeNCrypt),
            VncEdit::Username("  ops\u{7}  ".to_owned()),
            VncEdit::ViewOnly(true),
            VncEdit::Scale(VncScaleMode::Actual),
            VncEdit::Clipboard(VncClipboard::Both),
            VncEdit::Plaintext(true),
        ] {
            forms.edit(ProtocolEdit::Vnc(edit));
        }
        let policy = FieldPolicy::locking([FieldId::VncPlaintext]);

        let mut config = ProtocolConfig::Vnc(stored.clone());
        forms.apply(&mut config, &policy);

        let ProtocolConfig::Vnc(saved) = config else {
            panic!("vnc config");
        };
        assert_eq!(saved.host, "kvm");
        assert_eq!(
            saved.display_settings().security,
            VncSecurityPreference::VeNCrypt
        );
        assert_eq!(saved.display.username.as_deref(), Some("ops"));
        assert!(saved.display_settings().view_only);
        assert_eq!(saved.display_settings().scale, VncScaleMode::Actual);
        assert_eq!(saved.display_settings().clipboard, VncClipboard::Both);
        assert!(
            !saved.display_settings().allow_plaintext_credentials,
            "the locked opt-in stays as stored"
        );
        assert_eq!(
            ProtocolForms::from_config(&ProtocolConfig::Vnc(saved))
                .vnc
                .username,
            "ops"
        );
    }

    #[test]
    fn switching_protocol_drafts_keeps_what_was_typed() {
        let mut forms = ProtocolForms::default();
        forms.edit(ProtocolEdit::Serial(SerialEdit::Device("COM9".to_owned())));
        forms.edit(ProtocolEdit::Telnet(TelnetEdit::TerminalType(
            "vt220".to_owned(),
        )));

        // Editing another protocol's draft leaves these alone.
        forms.edit(ProtocolEdit::Ssh(SshEdit::Auth(SshAuthMethod::Agent)));

        assert_eq!(forms.serial.device, "COM9");
        assert_eq!(forms.telnet.terminal_type, "vt220");
    }

    /// `config` with the draft written over it, as a save does.
    fn saved(forms: &ProtocolForms, config: ProtocolConfig) -> ProtocolConfig {
        let mut config = config;
        forms.apply(&mut config, &none());
        config
    }

    #[test]
    fn an_edited_unit_is_stored_also_at_the_inherited_value_and_a_reset_unsets_it() {
        let blank = blank_config(ProtocolKind::Ssh);
        let mut forms = ProtocolForms::from_config(&blank);
        assert!(!forms.ssh.auth_method.is_set(), "the baseline is inherited");
        assert_eq!(saved(&forms, blank.clone()), blank, "untouched stays unset");

        forms.edit(ProtocolEdit::Ssh(SshEdit::Auth(SshAuthMethod::PublicKey)));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Delegate(false)));
        // The agent row is tri-state: unticking stores an explicit off.
        forms.edit(ProtocolEdit::Ssh(SshEdit::Forwarding(
            ForwardingEdit::Agent(false),
        )));
        let changed = saved(&forms, blank.clone());
        let ssh = changed.ssh().expect("ssh");
        assert_eq!(ssh.auth_method, Some(SshAuthMethod::PublicKey));
        assert_eq!(ssh.options.delegate_credentials, Some(false));
        assert_eq!(ssh.options.agent_forwarding, Some(false));
        assert_eq!(ssh.transfer_mode, None, "an untouched unit stays unset");

        forms.edit(ProtocolEdit::Reset(FieldId::SshAuthMethod));
        forms.edit(ProtocolEdit::Reset(FieldId::SshDelegation));
        forms.edit(ProtocolEdit::Reset(FieldId::AgentForwarding));
        assert_eq!(saved(&forms, blank.clone()), blank, "reset: unset again");
    }

    #[test]
    fn a_unit_stored_at_the_baseline_stays_stored() {
        let mut stored = blank_ssh(22);
        stored.auth_method = Some(SshAuthMethod::PublicKey);
        stored.transfer_mode = Some(TransferMode::Sftp);
        let config = ProtocolConfig::Ssh(stored);
        let forms = ProtocolForms::from_config(&config);
        assert_eq!(saved(&forms, config.clone()), config);
    }

    #[test]
    fn a_new_telnet_session_inherits_the_baseline_terminal_type_and_an_old_one_keeps_its_own() {
        let blank = blank_config(ProtocolKind::Telnet);
        let forms = ProtocolForms::from_config(&blank);
        assert!(!forms.telnet.terminal_type.is_set());
        let ProtocolConfig::Telnet(new) = saved(&forms, blank) else {
            panic!("telnet");
        };
        assert_eq!(new.terminal_type, None);
        assert_eq!(new.settings().terminal_type, "xterm-256color");

        let old = ProtocolConfig::Telnet(TelnetSessionConfig {
            terminal_type: Some("xterm".to_owned()),
            ..new
        });
        let forms = ProtocolForms::from_config(&old);
        assert_eq!(saved(&forms, old.clone()), old);
    }

    #[test]
    fn serial_and_ftp_units_follow_the_same_rule() {
        let serial = blank_config(ProtocolKind::Serial);
        let mut forms = ProtocolForms::from_config(&serial);
        assert_eq!(saved(&forms, serial.clone()), serial);
        forms.edit(ProtocolEdit::Serial(SerialEdit::BaudRate(
            "9600".to_owned(),
        )));
        let ProtocolConfig::Serial(changed) = saved(&forms, serial.clone()) else {
            panic!("serial");
        };
        assert_eq!(changed.baud_rate, Some(9600));
        assert_eq!(changed.parity, None);

        let ftp = blank_config(ProtocolKind::Ftp);
        let mut forms = ProtocolForms::from_config(&ftp);
        assert_eq!(saved(&forms, ftp.clone()), ftp);
        forms.edit(ProtocolEdit::Ftp(FtpEdit::Passive(false)));
        let ProtocolConfig::Ftp(changed) = saved(&forms, ftp) else {
            panic!("ftp");
        };
        assert_eq!((changed.security, changed.passive), (None, Some(false)));
    }

    #[test]
    fn an_untouched_form_of_every_protocol_builds_a_config_with_no_unit_written() {
        for kind in ProtocolKind::ALL {
            let blank = blank_config(kind);
            let forms = ProtocolForms::from_config(&blank);

            assert_eq!(saved(&forms, blank.clone()), blank, "{kind:?}");
            assert_eq!(
                saved(&ProtocolForms::default(), blank.clone()),
                blank,
                "{kind:?} from a new form"
            );
        }
    }

    /// One edit per unit row of the protocol tabs, each to an explicit value, with the kind it
    /// belongs to.
    fn unit_edits() -> Vec<(ProtocolKind, ProtocolEdit)> {
        use ProtocolKind::{Ftp, Rdp, Scp, Serial, Sftp, Ssh, Telnet, Vnc};
        let (rdp, vnc) = (ProtocolEdit::Rdp, ProtocolEdit::Vnc);
        vec![
            (Ssh, ProtocolEdit::Ssh(SshEdit::Username(String::new()))),
            (Ssh, ProtocolEdit::Ssh(SshEdit::Auth(SshAuthMethod::Agent))),
            (Ssh, ProtocolEdit::Ssh(SshEdit::Delegate(false))),
            (
                Ssh,
                ProtocolEdit::Ssh(SshEdit::Transfer(TransferMode::Sftp)),
            ),
            (
                Ssh,
                ProtocolEdit::Ssh(SshEdit::Forwarding(ForwardingEdit::Agent(false))),
            ),
            (
                Telnet,
                ProtocolEdit::Telnet(TelnetEdit::TerminalType("xterm".into())),
            ),
            (
                Serial,
                ProtocolEdit::Serial(SerialEdit::BaudRate("115200".into())),
            ),
            (
                Serial,
                ProtocolEdit::Serial(SerialEdit::DataBits(DataBits::Eight)),
            ),
            (
                Serial,
                ProtocolEdit::Serial(SerialEdit::Parity(Parity::None)),
            ),
            (
                Serial,
                ProtocolEdit::Serial(SerialEdit::StopBits(StopBits::One)),
            ),
            (
                Serial,
                ProtocolEdit::Serial(SerialEdit::FlowControl(FlowControl::None)),
            ),
            (Vnc, vnc(VncEdit::Security(VncSecurityPreference::Auto))),
            (Vnc, vnc(VncEdit::Username(String::new()))),
            (Vnc, vnc(VncEdit::Plaintext(false))),
            (Vnc, vnc(VncEdit::ViewOnly(false))),
            (Vnc, vnc(VncEdit::Scale(VncScaleMode::Fit))),
            (Vnc, vnc(VncEdit::Clipboard(VncClipboard::Off))),
            (Vnc, vnc(VncEdit::ActionBar(true))),
            (Rdp, rdp(RdpEdit::Nla(true))),
            (Rdp, rdp(RdpEdit::Scale(String::new()))),
            (
                Rdp,
                rdp(RdpEdit::Monitors(monitor_picker::Message::Span(false))),
            ),
            (Rdp, rdp(RdpEdit::Clipboard(ClipboardSharing::Both))),
            (Rdp, rdp(RdpEdit::DriveFolder(String::new()))),
            (Rdp, rdp(RdpEdit::SmartCardReader(None))),
            (Rdp, rdp(RdpEdit::WebAuthn(false))),
            (Rdp, rdp(RdpEdit::WebAuthnPrompt(true))),
            (Rdp, rdp(RdpEdit::AudioOutput(false))),
            (Rdp, rdp(RdpEdit::H264(false))),
            (Rdp, rdp(RdpEdit::ActionBar(true))),
            (Rdp, rdp(RdpEdit::ActionBarPosition(RdpBarPosition::Left))),
            (Rdp, rdp(RdpEdit::GatewayMode(GatewayMode::None))),
            (
                Ftp,
                ProtocolEdit::Ftp(FtpEdit::Security(FtpSecurity::ExplicitTls)),
            ),
            (Ftp, ProtocolEdit::Ftp(FtpEdit::Username(String::new()))),
            (Ftp, ProtocolEdit::Ftp(FtpEdit::Passive(true))),
        ]
        .into_iter()
        .chain(
            [Ssh, Sftp, Scp, Telnet, Vnc, Rdp, Ftp]
                .into_iter()
                .flat_map(|kind| {
                    [
                        ConnectEdit::Timeout("10".into()),
                        ConnectEdit::Attempts("3".into()),
                    ]
                    .map(|edit| (kind, ProtocolEdit::Connect(edit)))
                }),
        )
        .collect()
    }

    #[test]
    fn every_unit_row_stores_an_edit_even_at_the_inherited_value_and_a_reset_unsets_it() {
        let cases = unit_edits();
        for field in UNIT_FIELDS {
            assert!(
                cases.iter().any(|(_, edit)| edit.field() == field),
                "{field:?} has a case"
            );
        }
        for (kind, edit) in cases {
            let field = edit.field();
            let blank = blank_config(kind);
            let mut forms = ProtocolForms::from_config(&blank);

            forms.edit(edit.clone());

            assert_ne!(saved(&forms, blank.clone()), blank, "{edit:?} is stored");
            let errors = forms.validate(kind, &none());
            assert!(errors.iter().all(|error| error.field != field), "{edit:?}");
            let reopened = ProtocolForms::from_config(&saved(&forms, blank.clone()));
            assert_eq!(reopened, forms, "{edit:?} reads back as set");

            forms.edit(ProtocolEdit::reset(field).expect("a unit field"));

            assert_eq!(saved(&forms, blank.clone()), blank, "{edit:?} then a reset");
        }
    }

    #[test]
    fn an_off_drive_and_smart_card_are_stored_as_the_explicit_off_form() {
        let mut forms = ProtocolForms::default();
        forms.edit(ProtocolEdit::Rdp(RdpEdit::DriveFolder(String::new())));
        forms.edit(ProtocolEdit::Rdp(RdpEdit::SmartCardReader(None)));
        assert!(forms.validate(ProtocolKind::Rdp, &none()).is_empty());

        let mut config = ProtocolConfig::Rdp(stored_rdp());
        forms.apply(&mut config, &none());

        let ProtocolConfig::Rdp(saved) = &config else {
            panic!("rdp config");
        };
        assert_eq!(saved.channels.drive, Some(RdpShare::Off));
        assert_eq!(saved.channels.smartcard, Some(RdpShare::Off));
        assert_eq!(saved.settings().channels(), RdpChannelSettings::default());
        let reopened = ProtocolForms::from_config(&config);
        assert!(reopened.rdp.drive.folder.is_set());
        assert!(reopened.rdp.smartcard.is_set());
        let mut again = config.clone();
        reopened.apply(&mut again, &none());
        assert_eq!(again, config, "the explicit off stays");

        let mut reset = reopened;
        reset.edit(ProtocolEdit::Reset(FieldId::RdpDrive));
        reset.edit(ProtocolEdit::Reset(FieldId::RdpSmartCard));
        reset.apply(&mut again, &none());
        assert_eq!(again, ProtocolConfig::Rdp(stored_rdp()));
    }

    #[test]
    fn locked_units_keep_their_stored_values_and_refuse_a_reset() {
        let stored = SshSessionConfig {
            username: Some("old".into()),
            auth_method: Some(SshAuthMethod::Agent),
            transfer_mode: Some(TransferMode::Scp),
            ..blank_ssh(22)
        };
        let locked = [
            FieldId::SshUsername,
            FieldId::SshAuthMethod,
            FieldId::SshDelegation,
            FieldId::SshTransferMode,
        ];
        let policy = FieldPolicy::locking(locked);
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored.clone()));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Username("other".into())));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Auth(SshAuthMethod::Password)));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Delegate(true)));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Transfer(TransferMode::Sftp)));

        assert_eq!(saved_ssh(&forms, stored.clone(), &policy), stored);

        let mut form = SessionForm::from_session(
            &super::super::store::test_support::ssh_session(
                "core",
                transitus_core::model::FolderId::random(),
                "10.0.0.1",
            ),
            policy,
        );
        for field in locked {
            assert_eq!(
                form.edit(Edit::Protocol(ProtocolEdit::Reset(field))),
                Err(super::super::form::Rejected(field)),
                "{field:?}"
            );
        }
    }

    #[test]
    fn a_field_the_tab_hides_keeps_its_stored_units() {
        // An SFTP session has no transfer mode row, an RDP one no user name.
        let stored = SshSessionConfig {
            transfer_mode: Some(TransferMode::Scp),
            ..blank_ssh(22)
        };
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Sftp(stored.clone()));
        forms.edit(ProtocolEdit::Reset(FieldId::SshTransferMode));
        let mut config = ProtocolConfig::Sftp(stored.clone());
        forms.apply(&mut config, &none());
        assert_eq!(config, ProtocolConfig::Sftp(stored));
    }

    /// The rows as the user sees them.
    mod rows {
        use iced::advanced::widget::{Id, Operation};
        use iced::keyboard::key::Named;
        use iced::{Element, Rectangle};
        use transitus_core::model::{
            FolderId, FtpOverrides, FtpProtocolProfile, LoginOverrides, ProtocolProfileId,
            RdpOverrides, RdpProtocolProfile, SerialLineOverrides, SerialProtocolProfile,
            SshConnectionOverrides, SshExtrasOverrides, SshProtocolProfile, TelnetOverrides,
            TelnetProtocolProfile, VncOverrides, VncProtocolProfile,
        };
        use transitus_core::profiles::{ProfileStore, Profiles};

        use super::super::super::profile_mode::ProfileUnits;
        use super::super::super::store::EditorStore;
        use super::super::super::store::test_support::{ssh_session, store_with};
        use super::*;
        use crate::dialogs::keys::harness::Ui;
        use crate::panels::focus_probe::Probe;

        struct Texts(Vec<String>);

        impl Operation for Texts {
            fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
                self.0.push(text.to_owned());
            }

            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
        }

        fn texts(view: Element<'_, Message>) -> Vec<String> {
            let mut texts = Texts(Vec::new());
            Probe::new(view).operate(&mut texts);
            texts.0
        }

        fn tab_texts(form: &SessionForm, context: &EditorContext) -> Vec<String> {
            texts(view(&FieldView::new(form, &[]), form, context))
        }

        fn caption(value: &str, source: &str) -> String {
            format!("Inherited: {value} (from {source})")
        }

        fn context_in(dir: &std::path::Path) -> EditorContext {
            let store = EditorStore::open(dir).expect("open");
            store.load_data(None, None).expect("load").context
        }

        fn session_of(kind: ProtocolKind, profile: Option<ProtocolProfileId>) -> SessionForm {
            let mut session = ssh_session("core", FolderId::random(), "10.0.0.1");
            session.protocol = blank_config(kind);
            session.protocol_profile = profile;
            SessionForm::from_session(&session, FieldPolicy::default())
        }

        fn quiet_ssh() -> SshProtocolProfile {
            SshProtocolProfile {
                ssh: SshConnectionOverrides {
                    auth_method: Some(SshAuthMethod::Agent),
                    ..SshConnectionOverrides::default()
                },
                ssh_extras: SshExtrasOverrides {
                    transfer_mode: Some(TransferMode::Scp),
                    ..SshExtrasOverrides::default()
                },
                login: LoginOverrides {
                    user_name: Some("ops".into()),
                    ..LoginOverrides::default()
                },
                ..SshProtocolProfile::empty("Quiet".into())
            }
        }

        #[test]
        fn a_row_inherited_from_a_profile_names_it_and_so_does_the_user_name() {
            let (dir, _store) = store_with(&[], &[]);
            let profile = quiet_ssh();
            ProfileStore::<SshProtocolProfile>::open(dir.path())
                .expect("open")
                .save(&profile)
                .expect("save");
            let context = context_in(dir.path());
            let mut form = session_of(ProtocolKind::Ssh, Some(profile.id));
            form.set_parents(context.parents.clone());

            let shown = tab_texts(&form, &context);

            for (value, source) in [
                ("SSH agent", "Quiet"),
                ("ops", "Quiet"),
                (strings::transfer_mode_label(TransferMode::Scp), "Quiet"),
                ("Off", "Built-in"),
            ] {
                assert!(
                    shown.contains(&caption(value, source)),
                    "{value}: {shown:?}"
                );
            }
            assert!(!shown.contains(&strings::EDITOR_RESET_INHERITED.to_owned()));

            Profiles::<SshProtocolProfile>::open(dir.path())
                .expect("open")
                .set_default(Some(profile.id))
                .expect("default");
            let context = context_in(dir.path());
            let mut by_default = session_of(ProtocolKind::Ssh, None);
            by_default.set_parents(context.parents.clone());
            let shown = tab_texts(&by_default, &context);
            let source = strings::editor_protocol_profile_default_named("Quiet");
            assert!(shown.contains(&caption("ops", &source)), "{shown:?}");
        }
        #[test]
        fn the_rdp_tab_has_an_rd_gateway_group_whose_rows_follow_the_unit() {
            use crate::widgets::annotated::probe::collect;
            use crate::widgets::ui::Part;

            let context = EditorContext::default();
            let mut form = session_of(ProtocolKind::Rdp, None);
            let rdp = |edit| Edit::Protocol(ProtocolEdit::Rdp(edit));

            let parts = collect::<Part, _>(view(&FieldView::new(&form, &[]), &form, &context));
            let title = Part::SectionTitle(strings::EDITOR_GROUP_RDP_GATEWAY.to_owned());
            assert!(parts.contains(&title), "{parts:?}");
            let shown = tab_texts(&form, &context);
            assert!(
                shown.contains(&caption("None", strings::EDITOR_SOURCE_BUILTIN)),
                "{shown:?}"
            );
            assert!(!shown.contains(&strings::EDITOR_RDP_GATEWAY_HOST.to_owned()));

            form.edit(rdp(RdpEdit::GatewayMode(GatewayMode::Custom)))
                .expect("custom");
            let shown = tab_texts(&form, &context);
            for label in [
                strings::EDITOR_RDP_GATEWAY_HOST,
                strings::EDITOR_RDP_GATEWAY_PORT,
                strings::EDITOR_RDP_GATEWAY_SIGN_IN,
            ] {
                assert!(shown.contains(&label.to_owned()), "{label}: {shown:?}");
            }
            assert!(!shown.contains(&strings::EDITOR_RDP_GATEWAY_VAULT.to_owned()));

            form.edit(rdp(RdpEdit::GatewaySignIn(GatewaySignIn::Vault)))
                .expect("vault");
            let shown = tab_texts(&form, &context);
            assert!(
                shown.contains(&strings::EDITOR_RDP_GATEWAY_VAULT.to_owned()),
                "{shown:?}"
            );

            form.edit(rdp(RdpEdit::GatewayMode(GatewayMode::None)))
                .expect("none");
            let shown = tab_texts(&form, &context);
            assert!(!shown.contains(&strings::EDITOR_RDP_GATEWAY_HOST.to_owned()));
        }

        #[test]
        fn an_inherited_gateway_is_named_by_its_address_and_its_profile() {
            use transitus_core::model::{GatewayCredential, RdpGateway, RdpGatewayChoice};

            let (dir, _store) = store_with(&[], &[]);
            let profile = RdpProtocolProfile {
                rdp: RdpOverrides {
                    gateway: Some(RdpGatewayChoice::Via(RdpGateway {
                        host: "gw.example.com".into(),
                        port: None,
                        credential: GatewayCredential::Ask,
                        usage: Default::default(),
                        transport: Default::default(),
                    })),
                    ..RdpOverrides::default()
                },
                ..RdpProtocolProfile::empty("Desks".into())
            };
            ProfileStore::<RdpProtocolProfile>::open(dir.path())
                .expect("open")
                .save(&profile)
                .expect("save");
            let context = context_in(dir.path());
            let mut form = session_of(ProtocolKind::Rdp, Some(profile.id));
            form.set_parents(context.parents.clone());

            let shown = tab_texts(&form, &context);

            assert!(
                shown.contains(&caption("gw.example.com:443", "Desks")),
                "{shown:?}"
            );
            assert!(
                !shown.contains(&strings::EDITOR_RDP_GATEWAY_HOST.to_owned()),
                "an inherited gateway has no rows of its own"
            );
        }

        #[test]
        fn a_set_row_loses_its_caption_and_offers_a_reset_that_sends_the_protocol_reset() {
            let (dir, _store) = store_with(&[], &[]);
            let context = context_in(dir.path());
            let mut form = session_of(ProtocolKind::Telnet, None);
            form.set_parents(context.parents.clone());
            let inherited = caption("xterm-256color", strings::EDITOR_SOURCE_BUILTIN);
            let reset = strings::EDITOR_RESET_INHERITED.to_owned();
            let stops = |form: &SessionForm| {
                Ui::new(view(&FieldView::new(form, &[]), form, &context))
                    .focusables()
                    .len()
            };
            let before = tab_texts(&form, &context);
            assert!(before.contains(&inherited), "{before:?}");
            assert!(!before.contains(&reset));
            let unset_stops = stops(&form);

            form.edit(Edit::Protocol(ProtocolEdit::Telnet(
                TelnetEdit::TerminalType("xterm".into()),
            )))
            .expect("edit");

            let after = tab_texts(&form, &context);
            assert!(!after.contains(&inherited), "an explicit xterm: {after:?}");
            assert!(after.contains(&reset));
            assert_eq!(stops(&form), unset_stops + 1, "the reset button");
            let wanted = format!(
                "{:?}",
                Edit::Protocol(ProtocolEdit::Reset(FieldId::TelnetTerminalType))
            );
            let mut sent = Vec::new();
            for stop in 1..=unset_stops + 1 {
                let mut ui = Ui::new(view(&FieldView::new(&form, &[]), &form, &context));
                for _ in 0..stop {
                    ui.tab();
                }
                sent.push(format!("{:?}", ui.tap(Named::Space)));
            }
            assert!(
                sent.iter().any(|messages| messages.contains(&wanted)),
                "{sent:?}"
            );
            let saved = form.new_session_record();
            let ProtocolConfig::Telnet(telnet) = &saved.protocol else {
                panic!("telnet");
            };
            assert_eq!(telnet.terminal_type.as_deref(), Some("xterm"));

            form.edit(Edit::Protocol(ProtocolEdit::Reset(
                FieldId::TelnetTerminalType,
            )))
            .expect("reset");
            assert!(tab_texts(&form, &context).contains(&inherited));
        }

        #[test]
        fn every_protocol_tab_shows_the_inherited_value_and_source_of_its_rows() {
            let (dir, _store) = store_with(&[], &[]);
            let context = context_in(dir.path());
            let built_in = strings::EDITOR_SOURCE_BUILTIN;
            let cases = [
                (
                    ProtocolKind::Ssh,
                    vec![
                        caption("Public key", built_in),
                        caption(strings::EDITOR_INHERIT_NONE, built_in),
                        caption("Off", built_in),
                    ],
                ),
                (
                    ProtocolKind::Serial,
                    vec![
                        caption("115200", built_in),
                        caption(strings::data_bits_label(DataBits::Eight), built_in),
                        caption(strings::parity_label(Parity::None), built_in),
                        caption(strings::stop_bits_label(StopBits::One), built_in),
                        caption(strings::flow_control_label(FlowControl::None), built_in),
                    ],
                ),
                (
                    ProtocolKind::Rdp,
                    vec![
                        caption(nla_label(true), built_in),
                        caption(strings::EDITOR_INHERIT_FOLLOW_SCREEN, built_in),
                        caption("5", built_in),
                        caption(
                            strings::vnc_clipboard_label(ClipboardSharing::Both),
                            built_in,
                        ),
                        caption(strings::EDITOR_RDP_DRIVE_NONE, built_in),
                        caption(strings::EDITOR_RDP_SMARTCARD_NONE, built_in),
                    ],
                ),
                (
                    ProtocolKind::Vnc,
                    vec![
                        caption(
                            strings::vnc_security_label(VncSecurityPreference::Auto),
                            built_in,
                        ),
                        caption(strings::vnc_allow_label(false), built_in),
                        caption(strings::vnc_yes_no(false), built_in),
                        caption(strings::vnc_scale_label(VncScaleMode::Fit), built_in),
                        caption(strings::vnc_clipboard_label(VncClipboard::Off), built_in),
                    ],
                ),
                (
                    ProtocolKind::Ftp,
                    vec![
                        caption(
                            strings::ftp_security_label(FtpSecurity::ExplicitTls),
                            built_in,
                        ),
                        caption(strings::on_off_label(true), built_in),
                    ],
                ),
            ];
            for (kind, captions) in cases {
                let form = session_of(kind, None);
                let shown = tab_texts(&form, &context);
                for caption in captions {
                    assert!(shown.contains(&caption), "{kind:?} {caption}: {shown:?}");
                }
            }
        }

        fn through<P: ProfileUnits + PartialEq + std::fmt::Debug + Clone>(
            profile: P,
            reset: &[FieldId],
        ) -> P {
            let mut copy = profile.clone();
            let mut form = SessionForm::for_profile(&profile, FieldPolicy::default());
            form.write_profile(&mut copy);
            assert_eq!(copy, profile, "untouched writes nothing");
            for &field in reset {
                form.edit(Edit::Protocol(ProtocolEdit::Reset(field)))
                    .expect("reset");
            }
            form.write_profile(&mut copy);
            copy
        }

        #[test]
        fn the_protocol_units_of_a_profile_round_trip_and_a_reset_unsets_them() {
            let ssh = quiet_ssh();
            let unset = through(
                ssh.clone(),
                &[
                    FieldId::SshAuthMethod,
                    FieldId::SshUsername,
                    FieldId::SshTransferMode,
                ],
            );
            assert_eq!(unset.ssh.auth_method, None);
            assert_eq!(unset.login.user_name, None);
            assert_eq!(unset.ssh_extras.transfer_mode, None);

            let telnet = TelnetProtocolProfile {
                telnet: TelnetOverrides {
                    terminal_type: Some("vt100".into()),
                },
                ..TelnetProtocolProfile::empty("T".into())
            };
            assert_eq!(
                through(telnet.clone(), &[FieldId::TelnetTerminalType]).telnet,
                TelnetOverrides::default()
            );
            let serial = SerialProtocolProfile {
                serial: SerialLineOverrides {
                    baud_rate: Some(9600),
                    parity: Some(Parity::Even),
                    ..SerialLineOverrides::default()
                },
                ..SerialProtocolProfile::empty("S".into())
            };
            let reset = through(serial.clone(), &[FieldId::SerialParity]);
            assert_eq!(reset.serial.parity, None);
            assert_eq!(reset.serial.baud_rate, Some(9600));
            let rdp = RdpProtocolProfile {
                rdp: RdpOverrides {
                    security: Some(RdpSecurity::TlsOnly),
                    scale: Some(RdpScale::FollowOs),
                    clipboard: Some(ClipboardSharing::Off),
                    drive: Some(RdpShare::Off),
                    smartcard: Some(RdpShare::Off),
                    ..RdpOverrides::default()
                },
                ..RdpProtocolProfile::empty("R".into())
            };
            let reset = through(rdp.clone(), &[FieldId::RdpDrive, FieldId::RdpNla]);
            assert_eq!((reset.rdp.drive, reset.rdp.security), (None, None));
            assert_eq!(reset.rdp.smartcard, Some(RdpShare::Off));
            let vnc = VncProtocolProfile {
                vnc: VncOverrides {
                    view_only: Some(true),
                    scale: Some(VncScaleMode::Fit),
                    ..VncOverrides::default()
                },
                login: LoginOverrides {
                    user_name: Some("ops".into()),
                    ..LoginOverrides::default()
                },
                ..VncProtocolProfile::empty("V".into())
            };
            let reset = through(vnc.clone(), &[FieldId::VncUsername, FieldId::VncViewOnly]);
            assert_eq!(reset.login.user_name, None);
            assert_eq!(reset.vnc.view_only, None);
            assert_eq!(reset.vnc.scale, Some(VncScaleMode::Fit));
            let ftp = FtpProtocolProfile {
                ftp: FtpOverrides {
                    security: Some(FtpSecurity::Plain),
                    passive: Some(false),
                },
                login: LoginOverrides {
                    user_name: Some(String::new()),
                    ..LoginOverrides::default()
                },
                ..FtpProtocolProfile::empty("F".into())
            };
            let reset = through(ftp.clone(), &[FieldId::FtpPassive]);
            assert_eq!(reset.ftp.passive, None);
            assert_eq!(reset.login.user_name, Some(String::new()), "explicit none");
        }

        #[test]
        fn a_profile_form_shows_the_protocol_rows_inheriting_from_the_built_in_baseline() {
            let (dir, _store) = store_with(&[], &[]);
            let context = context_in(dir.path());
            let form = SessionForm::for_profile(
                &TelnetProtocolProfile::empty("T".into()),
                FieldPolicy::default(),
            );
            let shown = tab_texts(&form, &context);
            let wanted = caption("xterm-256color", strings::EDITOR_SOURCE_BUILTIN);
            assert!(shown.contains(&wanted), "{shown:?}");

            let set = SessionForm::for_profile(
                &TelnetProtocolProfile {
                    telnet: TelnetOverrides {
                        terminal_type: Some("vt100".into()),
                    },
                    ..TelnetProtocolProfile::empty("T".into())
                },
                FieldPolicy::default(),
            );
            let shown = tab_texts(&set, &context);
            assert!(!shown.contains(&wanted));
            assert!(shown.contains(&strings::EDITOR_RESET_INHERITED.to_owned()));
        }

        fn rdp_profile_with(webauthn: Option<bool>, prompt: Option<bool>) -> RdpProtocolProfile {
            RdpProtocolProfile {
                rdp: RdpOverrides {
                    webauthn,
                    webauthn_prompt: prompt,
                    ..RdpOverrides::default()
                },
                ..RdpProtocolProfile::empty("Desks".into())
            }
        }

        fn stops(form: &SessionForm, context: &EditorContext) -> usize {
            Ui::new(view(&FieldView::new(form, &[]), form, context))
                .focusables()
                .len()
        }

        #[test]
        fn the_webauthn_rows_show_what_a_profile_gives_and_the_prompt_waits_for_redirection() {
            let (dir, _store) = store_with(&[], &[]);
            let profile = rdp_profile_with(Some(true), Some(false));
            ProfileStore::<RdpProtocolProfile>::open(dir.path())
                .expect("open")
                .save(&profile)
                .expect("save");
            let context = context_in(dir.path());
            let mut inheriting = session_of(ProtocolKind::Rdp, Some(profile.id));
            inheriting.set_parents(context.parents.clone());

            let shown = tab_texts(&inheriting, &context);

            assert_eq!(
                shown
                    .iter()
                    .filter(|text| **text == caption("Yes", "Desks"))
                    .count(),
                1,
                "{shown:?}"
            );
            assert_eq!(
                shown
                    .iter()
                    .filter(|text| **text == caption("No", "Desks"))
                    .count(),
                1,
                "the prompt row: {shown:?}"
            );
            for label in [
                strings::EDITOR_RDP_WEBAUTHN,
                strings::EDITOR_RDP_WEBAUTHN_PROMPT,
            ] {
                assert!(shown.contains(&label.to_owned()), "{label}: {shown:?}");
            }

            let mut plain = session_of(ProtocolKind::Rdp, None);
            plain.set_parents(context.parents.clone());
            let off = stops(&plain, &context);
            assert_eq!(
                stops(&inheriting, &context),
                off + 1,
                "the prompt box is only usable while redirection is on"
            );
            plain
                .edit(Edit::Protocol(ProtocolEdit::Rdp(RdpEdit::WebAuthn(true))))
                .expect("on");
            assert_eq!(
                stops(&plain, &context),
                off + 2,
                "the prompt box and the reset of the row just set"
            );
        }

        #[test]
        fn turning_the_prompt_off_shows_the_caution_and_a_locked_row_shows_its_reason() {
            let context = EditorContext::default();
            let mut form = session_of(ProtocolKind::Rdp, None);
            let rdp = |edit| Edit::Protocol(ProtocolEdit::Rdp(edit));
            form.edit(rdp(RdpEdit::WebAuthn(true))).expect("on");
            let warning = strings::EDITOR_RDP_WEBAUTHN_PROMPT_OFF_WARNING.to_owned();
            assert!(!tab_texts(&form, &context).contains(&warning));

            form.edit(rdp(RdpEdit::WebAuthnPrompt(false)))
                .expect("prompt");
            assert!(tab_texts(&form, &context).contains(&warning));

            let mut session = ssh_session("core", FolderId::random(), "10.0.0.1");
            session.protocol = blank_config(ProtocolKind::Rdp);
            if let ProtocolConfig::Rdp(config) = &mut session.protocol {
                config.channels.webauthn = Some(true);
                config.channels.webauthn_prompt = Some(false);
            }
            let policy = FieldPolicy::locking([FieldId::RdpWebAuthnPrompt]);
            let mut locked = SessionForm::from_session(&session, policy);
            let shown = tab_texts(&locked, &context);
            assert!(
                shown.contains(&strings::EDITOR_RDP_WEBAUTHN_PROMPT_LOCKED.to_owned()),
                "{shown:?}"
            );
            assert!(
                !shown.contains(&warning),
                "no caution for a prompt that is forced on"
            );
            assert_eq!(
                locked.field_state(FieldId::RdpWebAuthnPrompt),
                RowState::AdminLocked
            );
            assert!(locked.edit(rdp(RdpEdit::WebAuthnPrompt(false))).is_err());

            let forbidden =
                SessionForm::from_session(&session, FieldPolicy::locking([FieldId::RdpWebAuthn]));
            let shown = tab_texts(&forbidden, &context);
            assert!(
                shown.contains(&strings::EDITOR_RDP_WEBAUTHN_LOCKED.to_owned()),
                "{shown:?}"
            );
        }

        #[test]
        fn both_webauthn_units_saved_in_an_rdp_profile_reach_a_session_that_leaves_them_unset() {
            let mut profile = RdpProtocolProfile::empty("Desks".into());
            let mut form = SessionForm::for_profile(&profile, FieldPolicy::default());
            let rdp = |edit| Edit::Protocol(ProtocolEdit::Rdp(edit));
            form.edit(rdp(RdpEdit::WebAuthn(true)))
                .expect("redirection");
            form.edit(rdp(RdpEdit::WebAuthnPrompt(false)))
                .expect("prompt");
            form.write_profile(&mut profile);
            assert_eq!(profile.rdp.webauthn, Some(true));
            assert_eq!(profile.rdp.webauthn_prompt, Some(false));

            let (dir, _store) = store_with(&[], &[]);
            ProfileStore::<RdpProtocolProfile>::open(dir.path())
                .expect("open")
                .save(&profile)
                .expect("save");
            let context = context_in(dir.path());
            let mut session = session_of(ProtocolKind::Rdp, Some(profile.id));
            session.set_parents(context.parents.clone());

            let shown = tab_texts(&session, &context);

            assert!(shown.contains(&caption("Yes", "Desks")), "{shown:?}");
            assert!(shown.contains(&caption("No", "Desks")), "{shown:?}");
        }
    }
}
