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
//! # Adding a field to a protocol tab
//!
//! Fields are added in four places, all in this module apart from the shared enums:
//!
//! 1. the draft struct (for example [`SshForm`]) gets the field, initialised in `Default` and
//!    in `from_config`;
//! 2. the protocol's `*Edit` enum gets a variant, handled in the draft's `edit` (return its
//!    [`FieldId`] from `field`), and `form.rs`'s [`FieldId`] gets a variant;
//! 3. the draft's `apply` writes the field into the stored config (skipped when the field is
//!    locked or the value is not valid) and `validate` reports what is wrong with it;
//! 4. the tab's view gets one `FieldView::row` line.
//!
//! Text for the row and its errors goes to `strings.rs`. Nothing outside this module changes.
//! A protocol whose config grows a field the tab does not edit yet keeps that field untouched
//! on save, because saving edits the *stored* config in place.

use std::fmt;

use iced::Element;
use iced::widget::{column, row, text};
use transitus_core::model::{
    ClipboardSharing, RdpChannelOverrides, RdpChannelSettings, RdpDriveShare, RdpMonitorChoice,
    RdpScale, RdpSettings, RdpShare, RdpSmartCardShare,
};
use transitus_core::model::{
    DataBits, FlowControl, FtpSecurity, FtpSessionConfig, Parity, ProtocolConfig,
    RdpDisplayOverrides, RdpSecurity, RdpSessionConfig, SerialSessionConfig, SshAuthMethod,
    SshConfigProfileId, SshSessionConfig, StopBits, TelnetSessionConfig, TransferMode,
    VncDisplayOverrides, VncSessionConfig,
};
use transitus_core::model::{
    InlineAlgorithms, RDP_MAX_SCALE_PERCENT, RDP_MIN_SCALE_PERCENT, SerialLineSettings,
    SmartCardKey, SmartCardKeyChoice, SshConnectionSettings, SshExtrasSettings, SshSessionOptions,
    TelnetSettings, VncClipboard, VncScaleMode, VncSecurityPreference,
};
use transitus_display::Monitor;

use super::Message;
use super::fields::{Choice, FieldView, ROW_GAP, check_line, framed};
use super::form::SessionForm;
use super::form::{Edit, ErrorKind, FieldId, FieldPolicy, FormError, UnitWrite};
use super::profiles::profile_options;
use super::ssh_algorithms::{self, AlgorithmsEdit, AlgorithmsForm};
use super::ssh_forwarding::{self, ForwardingEdit, ForwardingForm};
use super::ssh_smartcard;
use super::store::EditorContext;
use crate::rdp_session::monitor_picker;
use crate::settings_screen::RowState;
use crate::strings;
use crate::widgets::key_button::key_button;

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
}

impl ProtocolKind {
    pub const ALL: [Self; 8] = [
        Self::Ssh,
        Self::Telnet,
        Self::Serial,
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
        }
    }

    /// The port a new session of this protocol starts with; a serial port has none.
    pub const fn default_port(self) -> Option<u16> {
        match self {
            Self::Ssh | Self::Sftp | Self::Scp => Some(22),
            Self::Telnet => Some(23),
            Self::Serial => None,
            Self::Rdp => Some(3389),
            Self::Vnc => Some(5900),
            Self::Ftp => Some(FtpSecurity::ExplicitTls.default_port()),
        }
    }

    /// Whether the session connects to a host and port (all but serial).
    pub const fn is_network(self) -> bool {
        !matches!(self, Self::Serial)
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

/// One edit of a protocol tab; the variant says which protocol's tab it belongs to.
#[derive(Clone, Debug, PartialEq)]
pub enum ProtocolEdit {
    Ssh(SshEdit),
    Telnet(TelnetEdit),
    Serial(SerialEdit),
    Vnc(VncEdit),
    Rdp(RdpEdit),
    Ftp(FtpEdit),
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
        }
    }
}

// ---- SSH ----

#[derive(Clone, Debug, PartialEq)]
pub enum SshEdit {
    /// The saved login name; blank clears it.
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
        }
    }
}

/// The SSH tab. The ordered list of authentication methods is not part of `SshSessionConfig`
/// yet, so it is not editable here.
#[derive(Clone, Debug, PartialEq)]
pub struct SshForm {
    /// The login name as typed; blank stores none.
    pub username: String,
    pub auth_method: SshAuthMethod,
    /// The SSH algorithm profile; `None` (use default) stores no override.
    pub algorithm_profile: Option<SshConfigProfileId>,
    /// The algorithm set stored on the session, which wins over the profile.
    pub algorithms: AlgorithmsForm,
    pub delegate_credentials: bool,
    /// The smart card key to sign in with; `None` offers every key on the cards.
    pub smartcard_key: Option<SmartCardKeyChoice>,
    pub transfer_mode: TransferMode,
    /// Port forwards, agent forwarding and X11.
    pub forwarding: ForwardingForm,
}

impl Default for SshForm {
    fn default() -> Self {
        Self {
            username: String::new(),
            auth_method: SshConnectionSettings::builtin().auth_method,
            algorithm_profile: None,
            algorithms: AlgorithmsForm::default(),
            delegate_credentials: SshConnectionSettings::builtin().delegate_credentials,
            smartcard_key: None,
            transfer_mode: SshExtrasSettings::builtin().transfer_mode,
            forwarding: ForwardingForm::default(),
        }
    }
}

impl SshForm {
    fn from_config(config: &SshSessionConfig) -> Self {
        let connection = config.connection_settings();
        Self {
            username: config.username.clone().unwrap_or_default(),
            auth_method: connection.auth_method,
            algorithm_profile: config.algorithm_profile,
            algorithms: AlgorithmsForm::from_options(&config.options),
            delegate_credentials: connection.delegate_credentials,
            smartcard_key: Self::shown_smartcard_key(config),
            transfer_mode: config.extras_settings().transfer_mode,
            forwarding: ForwardingForm::from_options(&config.options),
        }
    }

    /// The smart card key as the form shows it: a choice that restricts nothing is the same as
    /// none, and a blank key id no id.
    fn shown_smartcard_key(config: &SshSessionConfig) -> Option<SmartCardKeyChoice> {
        config
            .connection_settings()
            .smartcard_key
            .choice()
            .cloned()
            .map(|mut choice| {
                choice.key_id = choice.key_id.and_then(typed);
                choice
            })
            .filter(|choice| *choice != SmartCardKeyChoice::default())
    }

    fn edit(&mut self, edit: SshEdit) {
        match edit {
            SshEdit::Username(name) => self.username = name,
            SshEdit::Auth(method) => self.auth_method = method,
            SshEdit::Profile(profile) => self.algorithm_profile = profile,
            SshEdit::Algorithms(edit) => self.algorithms.edit(edit),
            SshEdit::Delegate(on) => self.delegate_credentials = on,
            SshEdit::SmartCardKey(choice) => self.smartcard_key = choice,
            SshEdit::SmartCardToken(token) => {
                self.type_smartcard_key(|choice| choice.token_label = typed(token));
            }
            SshEdit::SmartCardKeyId(id) => {
                self.type_smartcard_key(|choice| choice.key_id = typed(id));
            }
            SshEdit::SmartCardKeyLabel(label) => {
                self.type_smartcard_key(|choice| choice.key_label = typed(label));
            }
            SshEdit::Transfer(mode) => self.transfer_mode = mode,
            SshEdit::Forwarding(edit) => self.forwarding.edit(edit),
        }
    }

    /// Edits the token, key id or key label of the smart card choice. A typed key may be one the PIN-free
    /// listing does not show, so a picked key's fingerprint goes: it would keep that key out.
    fn type_smartcard_key(&mut self, edit: impl FnOnce(&mut SmartCardKeyChoice)) {
        let mut choice = self.smartcard_key.take().unwrap_or_default();
        edit(&mut choice);
        choice.fingerprint = None;
        self.smartcard_key = Some(choice).filter(|choice| *choice != SmartCardKeyChoice::default());
    }

    fn apply(&self, config: &mut SshSessionConfig, policy: &FieldPolicy) {
        self.apply_connection(config, policy);
        if policy.allows(FieldId::SshTransferMode) {
            let resolved = config.extras_settings().transfer_mode;
            config.transfer_mode.write(self.transfer_mode, &resolved);
        }
        self.forwarding.apply(&mut config.options, policy);
    }

    /// Writes how the session connects and signs in: everything an SFTP or SCP session uses.
    /// The transfer mode and the forwarding stay as stored.
    fn apply_connection(&self, config: &mut SshSessionConfig, policy: &FieldPolicy) {
        let resolved = config.connection_settings();
        // A name left as stored keeps its unit, an empty one ("explicitly none") included.
        if policy.allows(FieldId::SshUsername)
            && self.username != config.username.clone().unwrap_or_default()
        {
            let name = self.username.trim();
            if SshSessionConfig::validate_username(name).is_ok() {
                config.username = (!name.is_empty()).then(|| name.to_owned());
            }
        }
        if policy.allows(FieldId::SshAuthMethod) {
            config
                .auth_method
                .write(self.auth_method.clone(), &resolved.auth_method);
        }
        if policy.allows(FieldId::SshProfile) {
            config.algorithm_profile = self.algorithm_profile;
        }
        self.algorithms.apply(&mut config.options, policy);
        if policy.allows(FieldId::SshDelegation) {
            config
                .options
                .delegate_credentials
                .write(self.delegate_credentials, &resolved.delegate_credentials);
        }
        if policy.allows(FieldId::SshSmartCardKey)
            && self.smartcard_key != Self::shown_smartcard_key(config)
        {
            config.options.smartcard_key = self.smartcard_key.clone().map(SmartCardKey::Key);
        }
    }

    /// `terminal` is false for SFTP and SCP sessions, which have no forwarding rows.
    fn validate(&self, terminal: bool, policy: &FieldPolicy, errors: &mut Vec<FormError>) {
        if policy.allows(FieldId::SshUsername)
            && SshSessionConfig::validate_username(self.username.trim()).is_err()
        {
            errors.push(FormError::new(
                FieldId::SshUsername,
                ErrorKind::SshUsernameInvalid,
            ));
        }
        self.algorithms.validate(policy, errors);
        if policy.allows(FieldId::SshSmartCardKey)
            && let Some(problem) = ssh_smartcard::key_id_problem(self.smartcard_key.as_ref())
        {
            errors.push(FormError::new(
                FieldId::SshSmartCardKey,
                ErrorKind::SmartCardKeyId(problem),
            ));
        }
        if terminal {
            self.forwarding.validate(policy, errors);
        }
    }
}

/// A typed text field value: `None` when there is nothing but whitespace.
fn typed(text: String) -> Option<String> {
    Some(text).filter(|text| !text.trim().is_empty())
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

#[derive(Clone, Debug, PartialEq)]
pub struct TelnetForm {
    pub terminal_type: String,
}

impl Default for TelnetForm {
    fn default() -> Self {
        Self {
            terminal_type: TelnetSettings::builtin().terminal_type,
        }
    }
}

impl TelnetForm {
    fn from_config(config: &TelnetSessionConfig) -> Self {
        Self {
            terminal_type: config.settings().terminal_type,
        }
    }

    fn edit(&mut self, edit: TelnetEdit) {
        match edit {
            TelnetEdit::TerminalType(value) => self.terminal_type = value,
        }
    }

    fn apply(&self, config: &mut TelnetSessionConfig, policy: &FieldPolicy) {
        if policy.allows(FieldId::TelnetTerminalType) {
            let resolved = config.settings().terminal_type;
            config
                .terminal_type
                .write(self.terminal_type.trim().to_owned(), &resolved);
        }
    }

    fn validate(&self, policy: &FieldPolicy, errors: &mut Vec<FormError>) {
        if !policy.allows(FieldId::TelnetTerminalType) {
            return;
        }
        let name = self.terminal_type.trim();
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

#[derive(Clone, Debug, PartialEq)]
pub struct SerialForm {
    /// The device path or name, for example `COM3` or `/dev/ttyUSB0`.
    pub device: String,
    pub baud_rate: String,
    pub data_bits: DataBits,
    pub parity: Parity,
    pub stop_bits: StopBits,
    pub flow_control: FlowControl,
}

impl Default for SerialForm {
    fn default() -> Self {
        Self::with_line(String::new(), SerialLineSettings::builtin())
    }
}

impl SerialForm {
    fn from_config(config: &SerialSessionConfig) -> Self {
        Self::with_line(config.port.clone(), config.line())
    }

    fn with_line(device: String, line: SerialLineSettings) -> Self {
        Self {
            device,
            baud_rate: line.baud_rate.to_string(),
            data_bits: line.data_bits,
            parity: line.parity,
            stop_bits: line.stop_bits,
            flow_control: line.flow_control,
        }
    }

    fn edit(&mut self, edit: SerialEdit) {
        match edit {
            SerialEdit::Device(value) => self.device = value,
            SerialEdit::BaudRate(value) => self.baud_rate = value,
            SerialEdit::DataBits(value) => self.data_bits = value,
            SerialEdit::Parity(value) => self.parity = value,
            SerialEdit::StopBits(value) => self.stop_bits = value,
            SerialEdit::FlowControl(value) => self.flow_control = value,
        }
    }

    fn baud(&self) -> Option<u32> {
        self.baud_rate.trim().parse::<u32>().ok().filter(|b| *b > 0)
    }

    fn apply(&self, config: &mut SerialSessionConfig, policy: &FieldPolicy) {
        let resolved = config.line();
        if policy.allows(FieldId::SerialDevice) {
            config.port = self.device.trim().to_owned();
        }
        if policy.allows(FieldId::SerialBaudRate)
            && let Some(baud) = self.baud()
        {
            config.baud_rate.write(baud, &resolved.baud_rate);
        }
        if policy.allows(FieldId::SerialDataBits) {
            config.data_bits.write(self.data_bits, &resolved.data_bits);
        }
        if policy.allows(FieldId::SerialParity) {
            config.parity.write(self.parity, &resolved.parity);
        }
        if policy.allows(FieldId::SerialStopBits) {
            config.stop_bits.write(self.stop_bits, &resolved.stop_bits);
        }
        if policy.allows(FieldId::SerialFlowControl) {
            config
                .flow_control
                .write(self.flow_control, &resolved.flow_control);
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
        if policy.allows(FieldId::SerialBaudRate) && self.baud().is_none() {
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
    Reconnects(String),
    /// A change of the monitors the session uses.
    Monitors(monitor_picker::Message),
    // 7-4 channels
    Clipboard(ClipboardSharing),
    DriveFolder(String),
    /// The user read the drive warning and accepts it.
    DriveAccepted(bool),
    /// The server may only read the shared folder.
    DriveReadOnly(bool),
    /// 7-11: the local reader to redirect, `None` for none.
    SmartCardReader(Option<String>),
    /// 7-12: sign in with the redirected card at the server's sign-in screen, NLA off.
    SmartCardSignIn(bool),
}

impl RdpEdit {
    fn field(&self) -> FieldId {
        match self {
            Self::Nla(_) => FieldId::RdpNla,
            Self::Scale(_) => FieldId::RdpScale,
            Self::Reconnects(_) => FieldId::RdpReconnects,
            Self::Monitors(_) => FieldId::RdpMonitors,
            Self::Clipboard(_) => FieldId::RdpClipboard,
            Self::DriveFolder(_) | Self::DriveAccepted(_) => FieldId::RdpDrive,
            Self::DriveReadOnly(_) => FieldId::RdpDriveReadOnly,
            Self::SmartCardReader(_) => FieldId::RdpSmartCard,
            Self::SmartCardSignIn(_) => FieldId::RdpSmartCardSignIn,
        }
    }
}

/// What is wrong with the folder shared as a drive (7-4).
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

/// The drive part of the RDP tab (7-4): one local folder, typed as a full path. Sharing a new
/// folder needs the warning accepted, since the server can then read, change and delete what
/// is in it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DriveForm {
    pub folder: String,
    /// The folder the stored session shares (already accepted).
    pub saved: String,
    pub accepted: bool,
    /// The server may only read the folder.
    pub read_only: bool,
    /// Whether the stored session shares its folder read-only.
    pub saved_read_only: bool,
}

impl DriveForm {
    fn from_config(channels: &RdpChannelSettings) -> Self {
        let folder = channels
            .drive
            .as_ref()
            .map(|drive| drive.path.display().to_string())
            .unwrap_or_default();
        let read_only = channels.drive.as_ref().is_some_and(|drive| drive.read_only);
        Self {
            saved: folder.clone(),
            folder,
            accepted: false,
            read_only,
            saved_read_only: read_only,
        }
    }

    /// Whether the warning has to be shown and accepted: a folder other than the stored one,
    /// or the stored folder no longer read-only.
    pub fn needs_acceptance(&self) -> bool {
        let folder = self.folder.trim();
        !folder.is_empty() && (folder != self.saved || (self.saved_read_only && !self.read_only))
    }

    /// The share to store: `Ok(None)` shares nothing.
    fn share(&self) -> Result<Option<RdpDriveShare>, DriveProblem> {
        let folder = self.folder.trim();
        if folder.is_empty() {
            return Ok(None);
        }
        let path = std::path::PathBuf::from(folder);
        if !path.is_absolute() {
            Err(DriveProblem::NotAbsolute)
        } else if path.parent().is_none() {
            Err(DriveProblem::WholeDisk)
        } else if self.needs_acceptance() && !self.accepted {
            Err(DriveProblem::NotAccepted)
        } else {
            Ok(Some(RdpDriveShare {
                read_only: self.read_only,
                ..RdpDriveShare::new(path)
            }))
        }
    }
}

/// The most auto-reconnect attempts a session may ask for.
const MAX_RDP_RECONNECTS: u32 = transitus_core::model::RDP_MAX_RECONNECT_ATTEMPTS;

/// The RDP tab (7-2): NLA (on by default; off is the legacy opt-out with a standing warning),
/// the desktop scale override and the auto-reconnect attempts.
#[derive(Clone, Debug, PartialEq)]
pub struct RdpForm {
    pub nla: bool,
    /// Percent; empty follows the screen's scale.
    pub scale: String,
    pub reconnects: String,
    /// The monitors the session uses; a tab by default.
    pub monitors: RdpMonitorChoice,
    /// Clipboard directions (7-4), both by default.
    pub clipboard: ClipboardSharing,
    /// The shared folder (7-4), none by default.
    pub drive: DriveForm,
    /// The redirected smart card reader (7-11), none by default.
    pub smartcard: Option<String>,
    /// 7-12: sign in with that reader's card at the server's sign-in screen (NLA off for this
    /// session); off by default and only offered with a reader.
    pub smartcard_sign_in: bool,
}

impl Default for RdpForm {
    fn default() -> Self {
        Self::with_settings(&RdpSettings::builtin())
    }
}

impl RdpForm {
    fn from_config(config: &RdpSessionConfig) -> Self {
        Self::with_settings(&config.settings())
    }

    fn with_settings(settings: &RdpSettings) -> Self {
        let channels = settings.channels();
        Self {
            nla: settings.security == RdpSecurity::Nla,
            scale: settings
                .scale
                .percent()
                .map(|scale| scale.to_string())
                .unwrap_or_default(),
            reconnects: settings.reconnect_attempts.to_string(),
            monitors: settings.monitors.clone(),
            clipboard: channels.clipboard,
            drive: DriveForm::from_config(&channels),
            smartcard: channels
                .smartcard
                .as_ref()
                .map(|share| share.reader.clone()),
            smartcard_sign_in: channels
                .smartcard
                .as_ref()
                .is_some_and(|share| share.sign_in_without_nla),
        }
    }

    fn edit(&mut self, edit: RdpEdit) {
        match edit {
            RdpEdit::Nla(on) => self.nla = on,
            RdpEdit::Scale(value) => self.scale = value,
            RdpEdit::Reconnects(value) => self.reconnects = value,
            RdpEdit::Monitors(change) => change.apply(&mut self.monitors),
            RdpEdit::Clipboard(value) => self.clipboard = value,
            RdpEdit::DriveFolder(value) => {
                // Every new folder needs the warning accepted again.
                self.drive.accepted = false;
                self.drive.folder = value;
            }
            RdpEdit::DriveAccepted(accepted) => self.drive.accepted = accepted,
            RdpEdit::DriveReadOnly(read_only) => {
                // Letting the server change the files needs the warning accepted again.
                self.drive.accepted &= read_only;
                self.drive.read_only = read_only;
            }
            RdpEdit::SmartCardReader(reader) => self.smartcard = reader,
            RdpEdit::SmartCardSignIn(on) => self.smartcard_sign_in = on,
        }
    }

    /// The scale override: `Ok(None)` when empty, `Err` when not a percentage RDP accepts.
    fn scale(&self) -> Result<Option<u32>, ()> {
        let text = self.scale.trim();
        if text.is_empty() {
            return Ok(None);
        }
        match text.trim_end_matches('%').trim().parse::<u32>() {
            Ok(scale) if (RDP_MIN_SCALE_PERCENT..=RDP_MAX_SCALE_PERCENT).contains(&scale) => {
                Ok(Some(scale))
            }
            _ => Err(()),
        }
    }

    fn reconnects(&self) -> Option<u32> {
        self.reconnects
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|n| *n <= MAX_RDP_RECONNECTS)
    }

    fn apply(&self, config: &mut RdpSessionConfig, policy: &FieldPolicy) {
        let resolved = config.settings();
        // Locked by a policy that forbids TLS only: the one choice left is NLA, so saving a
        // session stored without it is how it is fixed.
        let security = if self.nla || !policy.allows(FieldId::RdpNla) {
            RdpSecurity::Nla
        } else {
            RdpSecurity::TlsOnly
        };
        config.security.write(security, &resolved.security);
        if policy.allows(FieldId::RdpScale)
            && let Ok(scale) = self.scale()
        {
            let scale = scale.map_or(RdpScale::FollowOs, RdpScale::Percent);
            config.display.scale_percent.write(scale, &resolved.scale);
        }
        if policy.allows(FieldId::RdpReconnects)
            && let Some(attempts) = self.reconnects()
        {
            config
                .reconnect_attempts
                .write(attempts, &resolved.reconnect_attempts);
        }
        if policy.allows(FieldId::RdpMonitors) && self.monitors.validate().is_ok() {
            config
                .display
                .monitors
                .write(self.monitors.clone(), &resolved.monitors);
        }
        let channels = &mut config.channels;
        if policy.allows(FieldId::RdpClipboard) {
            channels
                .clipboard
                .write(self.clipboard, &resolved.clipboard);
        }
        if policy.allows(FieldId::RdpDrive)
            && let Ok(drive) = self.drive.share()
        {
            channels.drive.write(drive.into(), &resolved.drive);
        }
        if policy.allows(FieldId::RdpSmartCard) {
            // 7-12: a locked sign-in choice stays as resolved.
            let stored_sign_in = matches!(
                &resolved.smartcard,
                RdpShare::On(share) if share.sign_in_without_nla
            );
            let sign_in = if policy.allows(FieldId::RdpSmartCardSignIn) {
                self.smartcard_sign_in
            } else {
                stored_sign_in
            };
            let smartcard = self.smartcard.clone().map(|reader| RdpSmartCardShare {
                reader,
                sign_in_without_nla: sign_in,
            });
            channels
                .smartcard
                .write(smartcard.into(), &resolved.smartcard);
        }
    }

    fn validate(&self, policy: &FieldPolicy, errors: &mut Vec<FormError>) {
        if policy.allows(FieldId::RdpScale) && self.scale().is_err() {
            errors.push(FormError::new(
                FieldId::RdpScale,
                ErrorKind::RdpScaleInvalid,
            ));
        }
        if policy.allows(FieldId::RdpReconnects) && self.reconnects().is_none() {
            errors.push(FormError::new(
                FieldId::RdpReconnects,
                ErrorKind::RdpReconnectsInvalid,
            ));
        }
        if policy.allows(FieldId::RdpMonitors)
            && let Err(error) = self.monitors.validate()
        {
            errors.push(FormError::new(
                FieldId::RdpMonitors,
                ErrorKind::RdpMonitors(error),
            ));
        }
        if policy.allows(FieldId::RdpDrive)
            && let Err(problem) = self.drive.share()
        {
            errors.push(FormError::new(
                FieldId::RdpDrive,
                ErrorKind::RdpDrive(problem),
            ));
        }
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
        }
    }
}

/// The VNC tab (7-9). Host, port, credential and jump host (the SSH tunnel) are on the General
/// tab; the password comes from the vault credential.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VncForm {
    pub security: VncSecurityPreference,
    pub username: String,
    pub allow_plaintext_credentials: bool,
    pub view_only: bool,
    pub scale: VncScaleMode,
    pub clipboard: VncClipboard,
}

impl VncForm {
    fn from_config(config: &VncSessionConfig) -> Self {
        let display = config.display_settings();
        Self {
            security: display.security,
            username: display.username.unwrap_or_default(),
            allow_plaintext_credentials: display.allow_plaintext_credentials,
            view_only: display.view_only,
            scale: display.scale,
            clipboard: display.clipboard,
        }
    }

    fn edit(&mut self, edit: VncEdit) {
        match edit {
            VncEdit::Security(value) => self.security = value,
            VncEdit::Username(value) => self.username = value,
            VncEdit::Plaintext(value) => self.allow_plaintext_credentials = value,
            VncEdit::ViewOnly(value) => self.view_only = value,
            VncEdit::Scale(value) => self.scale = value,
            VncEdit::Clipboard(value) => self.clipboard = value,
        }
    }

    fn apply(&self, config: &mut VncSessionConfig, policy: &FieldPolicy) {
        let resolved = config.settings();
        let display = &mut config.display;
        if policy.allows(FieldId::VncSecurity) {
            display.security.write(self.security, &resolved.security);
        }
        // A name left as stored keeps its unit, an empty one ("explicitly none") included.
        if policy.allows(FieldId::VncUsername)
            && self.username != display.username.clone().unwrap_or_default()
        {
            // Control characters never reach the server; an empty name stores none.
            let name: String = self
                .username
                .trim()
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            display.username = (!name.is_empty()).then_some(name);
        }
        if policy.allows(FieldId::VncPlaintext) {
            display.allow_plaintext_credentials.write(
                self.allow_plaintext_credentials,
                &resolved.allow_plaintext_credentials,
            );
        }
        if policy.allows(FieldId::VncViewOnly) {
            display.view_only.write(self.view_only, &resolved.view_only);
        }
        if policy.allows(FieldId::VncScale) {
            display.scale.write(self.scale, &resolved.scale);
        }
        if policy.allows(FieldId::VncClipboard) {
            display.clipboard.write(self.clipboard, &resolved.clipboard);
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
#[derive(Clone, Debug, PartialEq)]
pub struct FtpForm {
    pub security: FtpSecurity,
    /// Empty uses the user name of the credential.
    pub username: String,
    pub passive: bool,
}

impl Default for FtpForm {
    fn default() -> Self {
        Self::from_config(&blank_ftp(FtpSecurity::default().default_port()))
    }
}

impl FtpForm {
    fn from_config(config: &FtpSessionConfig) -> Self {
        let settings = config.settings();
        Self {
            security: settings.security,
            username: config.username.clone().unwrap_or_default(),
            passive: settings.passive,
        }
    }

    fn edit(&mut self, edit: FtpEdit) {
        match edit {
            FtpEdit::Security(value) => self.security = value,
            FtpEdit::Username(value) => self.username = value,
            FtpEdit::Passive(value) => self.passive = value,
        }
    }

    fn apply(&self, config: &mut FtpSessionConfig, policy: &FieldPolicy) {
        let resolved = config.settings();
        if policy.allows(FieldId::FtpSecurity) {
            config.security.write(self.security, &resolved.security);
        }
        if policy.allows(FieldId::FtpUsername)
            && self.username != config.username.clone().unwrap_or_default()
        {
            let name = self.username.trim();
            if FtpSessionConfig::validate_username(name).is_ok() {
                config.username = (!name.is_empty()).then(|| name.to_owned());
            }
        }
        if policy.allows(FieldId::FtpPassive) {
            config.passive.write(self.passive, &resolved.passive);
        }
    }

    fn validate(&self, policy: &FieldPolicy, errors: &mut Vec<FormError>) {
        if policy.allows(FieldId::FtpUsername)
            && FtpSessionConfig::validate_username(self.username.trim()).is_err()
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
        }
        forms
    }

    pub fn edit(&mut self, edit: ProtocolEdit) {
        match edit {
            ProtocolEdit::Ssh(edit) => self.ssh.edit(edit),
            ProtocolEdit::Telnet(edit) => self.telnet.edit(edit),
            ProtocolEdit::Serial(edit) => self.serial.edit(edit),
            ProtocolEdit::Vnc(edit) => self.vnc.edit(edit),
            ProtocolEdit::Rdp(edit) => self.rdp.edit(edit),
            ProtocolEdit::Ftp(edit) => self.ftp.edit(edit),
        }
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
            ProtocolKind::Vnc => {}
        }
        errors
    }
}

/// A new SSH connection config on `port` with an empty host, no credential or proxy and every
/// inheritable setting unset.
fn blank_ssh(port: u16) -> SshSessionConfig {
    SshSessionConfig {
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
            reconnect_attempts: None,
            credential: None,
            proxy: None,
            action_bar: None,
        }),
        ProtocolKind::Vnc => ProtocolConfig::Vnc(VncSessionConfig {
            host: String::new(),
            port: Some(default_port),
            display: VncDisplayOverrides::default(),
            credential: None,
            proxy: None,
            action_bar: None,
            allow_cleartext_credential: None,
        }),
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
    let forms = form.protocols();
    match form.kind() {
        ProtocolKind::Ssh => ssh_view(fields, context, &forms.ssh, true),
        ProtocolKind::Sftp | ProtocolKind::Scp => ssh_view(fields, context, &forms.ssh, false),
        ProtocolKind::Telnet => telnet_view(fields, &forms.telnet),
        ProtocolKind::Serial => serial_view(fields, &forms.serial),
        ProtocolKind::Vnc => vnc_view(fields, &forms.vnc),
        ProtocolKind::Rdp => rdp_view(fields, &forms.rdp, context),
        ProtocolKind::Ftp => ftp_view(fields, &forms.ftp),
    }
}

fn ftp_view<'a>(fields: &FieldView<'_>, form: &FtpForm) -> Element<'a, Message> {
    let ftp = |edit: FtpEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Ftp(edit)));
    let securities = [
        FtpSecurity::ExplicitTls,
        FtpSecurity::ImplicitTls,
        FtpSecurity::Plain,
    ]
    .map(|value| Choice {
        label: strings::ftp_security_label(value).to_owned(),
        value,
    })
    .to_vec();
    let (security, passive) = (form.security, form.passive);
    let username = form.username.clone();

    let mut content = column![].spacing(ROW_GAP);
    if !security.is_tls() {
        content = content.push(text(strings::EDITOR_FTP_PLAIN_WARNING).style(text::warning));
    }
    content
        .push(fields.row(
            FieldId::FtpSecurity,
            strings::EDITOR_LABEL_FTP_SECURITY,
            strings::ftp_security_label(security).to_owned(),
            move || {
                fields.choice(
                    FieldId::FtpSecurity,
                    securities,
                    Some(&security),
                    move |v| ftp(FtpEdit::Security(v)),
                )
            },
        ))
        .push(fields.row(
            FieldId::FtpUsername,
            strings::EDITOR_LABEL_FTP_USERNAME,
            username.clone(),
            move || {
                fields
                    .input(
                        FieldId::FtpUsername,
                        strings::EDITOR_PLACEHOLDER_FTP_USERNAME,
                        &username,
                    )
                    .on_input(move |v| ftp(FtpEdit::Username(v)))
                    .into()
            },
        ))
        .push(fields.toggle_row(
            FieldId::FtpPassive,
            strings::EDITOR_FTP_PASSIVE,
            &[strings::EDITOR_FTP_PASSIVE_NOTE],
            strings::on_off_label(passive).to_owned(),
            passive,
            Some(move |on| ftp(FtpEdit::Passive(on))),
        ))
        .into()
}

fn vnc_view<'a>(fields: &FieldView<'_>, form: &VncForm) -> Element<'a, Message> {
    let vnc = |edit: VncEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Vnc(edit)));
    let securities = [
        VncSecurityPreference::Auto,
        VncSecurityPreference::VeNCrypt,
        VncSecurityPreference::Ra2,
        VncSecurityPreference::Ard,
        VncSecurityPreference::VncAuth,
        VncSecurityPreference::Tight,
        VncSecurityPreference::None,
    ]
    .map(|value| Choice {
        label: strings::vnc_security_label(value).to_owned(),
        value,
    })
    .to_vec();
    let scales = [VncScaleMode::Smart, VncScaleMode::Fit, VncScaleMode::Actual]
        .map(|value| Choice {
            label: strings::vnc_scale_label(value).to_owned(),
            value,
        })
        .to_vec();
    let clipboards = [
        VncClipboard::Off,
        VncClipboard::ToRemote,
        VncClipboard::FromRemote,
        VncClipboard::Both,
    ]
    .map(|value| Choice {
        label: strings::vnc_clipboard_label(value).to_owned(),
        value,
    })
    .to_vec();
    let flags = |label: fn(bool) -> &'static str| {
        [false, true]
            .map(|value| Choice {
                label: label(value).to_owned(),
                value,
            })
            .to_vec()
    };
    let (plaintext, view_only) = (flags(strings::vnc_allow_label), flags(strings::vnc_yes_no));
    let (security, allow_plaintext, open_view_only, scale, clipboard) = (
        form.security,
        form.allow_plaintext_credentials,
        form.view_only,
        form.scale,
        form.clipboard,
    );
    let username = form.username.clone();

    column![
        text(strings::EDITOR_VNC_WARNING).style(text::warning),
        fields.row(
            FieldId::VncSecurity,
            strings::EDITOR_LABEL_VNC_SECURITY,
            strings::vnc_security_label(security).to_owned(),
            move || fields.choice(
                FieldId::VncSecurity,
                securities,
                Some(&security),
                move |v| vnc(VncEdit::Security(v))
            ),
        ),
        fields.row(
            FieldId::VncUsername,
            strings::EDITOR_LABEL_VNC_USERNAME,
            username.clone(),
            move || {
                fields
                    .input(
                        FieldId::VncUsername,
                        strings::EDITOR_PLACEHOLDER_VNC_USERNAME,
                        &username,
                    )
                    .on_input(move |v| vnc(VncEdit::Username(v)))
                    .into()
            },
        ),
        fields.row(
            FieldId::VncPlaintext,
            strings::EDITOR_LABEL_VNC_PLAINTEXT,
            strings::vnc_allow_label(allow_plaintext).to_owned(),
            move || fields.choice(
                FieldId::VncPlaintext,
                plaintext,
                Some(&allow_plaintext),
                move |v| vnc(VncEdit::Plaintext(v))
            ),
        ),
        fields.row(
            FieldId::VncViewOnly,
            strings::EDITOR_LABEL_VNC_VIEW_ONLY,
            strings::vnc_yes_no(open_view_only).to_owned(),
            move || fields.choice(
                FieldId::VncViewOnly,
                view_only,
                Some(&open_view_only),
                move |v| vnc(VncEdit::ViewOnly(v))
            ),
        ),
        fields.row(
            FieldId::VncScale,
            strings::EDITOR_LABEL_VNC_SCALE,
            strings::vnc_scale_label(scale).to_owned(),
            move || fields.choice(FieldId::VncScale, scales, Some(&scale), move |v| vnc(
                VncEdit::Scale(v)
            )),
        ),
        fields.row(
            FieldId::VncClipboard,
            strings::EDITOR_LABEL_VNC_CLIPBOARD,
            strings::vnc_clipboard_label(clipboard).to_owned(),
            move || fields.choice(
                FieldId::VncClipboard,
                clipboards,
                Some(&clipboard),
                move |v| vnc(VncEdit::Clipboard(v))
            ),
        ),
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
    let methods = [
        SshAuthMethod::Password,
        SshAuthMethod::PublicKey,
        SshAuthMethod::Agent,
        SshAuthMethod::KeyboardInteractive,
    ]
    .map(|value| Choice {
        label: strings::ssh_auth_label(&value).to_owned(),
        value,
    })
    .to_vec();
    let shown_auth = strings::ssh_auth_label(&form.auth_method).to_owned();
    let profiles = profile_options(
        &context.ssh_profiles,
        form.algorithm_profile,
        context.defaults.ssh_config,
    );
    let shown_profile = profiles
        .iter()
        .find(|choice| choice.value == form.algorithm_profile)
        .map(|choice| choice.label.clone())
        .unwrap_or_default();
    let current_auth = form.auth_method.clone();
    let current_profile = form.algorithm_profile;
    let start = if form.algorithms.needs_start() {
        context.start_algorithms(form.algorithm_profile)
    } else {
        InlineAlgorithms::default()
    };
    let transfer_modes = [
        TransferMode::Sftp,
        TransferMode::Scp,
        TransferMode::SftpWithScpFallback,
    ]
    .map(|value| Choice {
        label: strings::transfer_mode_label(value).to_owned(),
        value,
    })
    .to_vec();
    let transfer = form.transfer_mode;
    let delegate = form.delegate_credentials;
    let username = form.username.clone();

    let transfer_notes = [
        strings::transfer_mode_note(transfer),
        strings::EDITOR_SSH_TRANSFER_SCP_NOTE,
    ];
    let shown_notes = if fields.unchanged(FieldId::SshTransferMode) {
        0
    } else if transfer == TransferMode::Scp {
        2
    } else {
        1
    };
    let transfer_row = fields.noted_row(
        FieldId::SshTransferMode,
        strings::EDITOR_LABEL_SSH_TRANSFER,
        strings::transfer_mode_label(transfer).to_owned(),
        &transfer_notes[..shown_notes],
        move || {
            fields.choice(
                FieldId::SshTransferMode,
                transfer_modes,
                Some(&transfer),
                move |mode| ssh(SshEdit::Transfer(mode)),
            )
        },
    );

    // The stored method stays as it is: it applies again once the credential is cleared.
    let by_credential = credential_decides_auth(fields);
    let auth_notes: &[&'static str] = if by_credential {
        &[strings::EDITOR_SSH_AUTH_BY_CREDENTIAL]
    } else {
        &[]
    };

    let mut content = column![
        fields.row(
            FieldId::SshUsername,
            strings::EDITOR_LABEL_SSH_USERNAME,
            username.clone(),
            move || {
                fields
                    .input(
                        FieldId::SshUsername,
                        strings::EDITOR_PLACEHOLDER_SSH_USERNAME,
                        &username,
                    )
                    .on_input(move |v| ssh(SshEdit::Username(v)))
                    .into()
            },
        ),
        fields.noted_row(
            FieldId::SshAuthMethod,
            strings::EDITOR_LABEL_SSH_AUTH,
            shown_auth.clone(),
            auth_notes,
            move || if by_credential {
                text(shown_auth).into()
            } else {
                fields.choice(
                    FieldId::SshAuthMethod,
                    methods,
                    Some(&current_auth),
                    |method| {
                        Message::Edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Auth(method))))
                    },
                )
            },
        ),
        fields.row(
            FieldId::SshProfile,
            strings::EDITOR_LABEL_SSH_PROFILE,
            shown_profile,
            move || fields.choice(
                FieldId::SshProfile,
                profiles,
                Some(&current_profile),
                |profile| {
                    Message::Edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Profile(profile))))
                }
            ),
        ),
        ssh_algorithms::view(fields, &form.algorithms, start),
        fields.toggle_row(
            FieldId::SshDelegation,
            strings::EDITOR_SSH_DELEGATION_CHECK,
            &[strings::EDITOR_SSH_DELEGATION_NOTE],
            strings::on_off_label(delegate).to_owned(),
            delegate,
            Some(move |on| ssh(SshEdit::Delegate(on))),
        ),
        ssh_smartcard::view(fields, &form.smartcard_key, &context.smartcard_keys),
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

fn rdp_view<'a>(
    fields: &FieldView<'_>,
    form: &RdpForm,
    context: &EditorContext,
) -> Element<'a, Message> {
    let rdp = |edit: RdpEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    let nla = form.nla;
    let scale = form.scale.clone();
    let reconnects = form.reconnects.clone();
    let mut content = column![
        fields.toggle_row(
            FieldId::RdpNla,
            strings::EDITOR_RDP_NLA,
            &[],
            strings::rdp_security_label(if nla {
                RdpSecurity::Nla
            } else {
                RdpSecurity::TlsOnly
            })
            .to_owned(),
            nla,
            Some(move |on| rdp(RdpEdit::Nla(on))),
        )
    ]
    .spacing(ROW_GAP);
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
    content
        .push(fields.row(
            FieldId::RdpScale,
            strings::EDITOR_RDP_SCALE,
            scale.clone(),
            move || {
                fields
                    .input(
                        FieldId::RdpScale,
                        strings::EDITOR_RDP_SCALE_PLACEHOLDER,
                        &scale,
                    )
                    .on_input(move |v| rdp(RdpEdit::Scale(v)))
                    .into()
            },
        ))
        .push(fields.row(
            FieldId::RdpReconnects,
            strings::EDITOR_RDP_RECONNECTS,
            reconnects.clone(),
            move || {
                fields
                    .input(
                        FieldId::RdpReconnects,
                        strings::EDITOR_RDP_RECONNECTS_PLACEHOLDER,
                        &reconnects,
                    )
                    .on_input(move |v| rdp(RdpEdit::Reconnects(v)))
                    .into()
            },
        ))
        .push(rdp_monitor_rows(fields, form, &context.monitors))
        .push(rdp_channel_rows(fields, form))
        .push(rdp_smartcard_rows(fields, form, &context.smartcard_readers))
        .push(rdp_smartcard_sign_in_rows(fields, form))
        .into()
}

/// The display row of the RDP tab: the tab or the local monitors, as the account dialog offers
/// them. Hidden when the platform lists no monitors and the session saved none.
fn rdp_monitor_rows<'a>(
    fields: &FieldView<'_>,
    form: &RdpForm,
    monitors: &[Monitor],
) -> Element<'a, Message> {
    if monitors.is_empty() && form.monitors.is_default() {
        return column![].into();
    }
    let choice = form.monitors.clone();
    let shown = if choice.on_monitors {
        strings::RDP_DISPLAY_ON_MONITORS
    } else {
        strings::RDP_DISPLAY_IN_TAB
    };
    let monitors = monitors.to_vec();
    fields.row(
        FieldId::RdpMonitors,
        strings::EDITOR_RDP_DISPLAY,
        shown.to_owned(),
        move || {
            monitor_picker::choice_view(&monitors, &choice, true, |change| {
                Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(RdpEdit::Monitors(change))))
            })
        },
    )
}

/// The clipboard and drive rows of the RDP tab (7-4). A folder that is not shared yet shows
/// the warning and needs it accepted before the session can be saved.
fn rdp_channel_rows<'a>(fields: &FieldView<'_>, form: &RdpForm) -> Element<'a, Message> {
    let rdp = |edit: RdpEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    let clipboards = [
        ClipboardSharing::Off,
        ClipboardSharing::ToRemote,
        ClipboardSharing::FromRemote,
        ClipboardSharing::Both,
    ]
    .map(|value| Choice {
        label: strings::vnc_clipboard_label(value).to_owned(),
        value,
    })
    .to_vec();
    let clipboard = form.clipboard;
    let folder = form.drive.folder.clone();
    let shown_folder = if folder.trim().is_empty() {
        strings::EDITOR_RDP_DRIVE_NONE.to_owned()
    } else {
        folder.clone()
    };
    let mut rows = column![
        fields.row(
            FieldId::RdpClipboard,
            strings::EDITOR_RDP_CLIPBOARD,
            strings::vnc_clipboard_label(clipboard).to_owned(),
            move || fields.choice(
                FieldId::RdpClipboard,
                clipboards,
                Some(&clipboard),
                move |v| rdp(RdpEdit::Clipboard(v))
            ),
        ),
        fields.row(
            FieldId::RdpDrive,
            strings::EDITOR_RDP_DRIVE,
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
    let read_only = form.drive.read_only;
    // A bulk edit can change the access of folders it does not show.
    let has_folder = !form.drive.folder.trim().is_empty() || fields.is_bulk();
    let needs_acceptance = if fields.is_bulk() {
        (!fields.unchanged(FieldId::RdpDrive) && form.drive.needs_acceptance())
            || (!fields.unchanged(FieldId::RdpDriveReadOnly) && !read_only)
    } else {
        form.drive.needs_acceptance()
    };
    rows = rows.push(fields.toggle_row(
        FieldId::RdpDriveReadOnly,
        strings::EDITOR_RDP_DRIVE_READ_ONLY,
        &[],
        strings::editor_rdp_drive_access(read_only).to_owned(),
        read_only,
        has_folder.then_some(move |on| rdp(RdpEdit::DriveReadOnly(on))),
    ));
    if editable && needs_acceptance {
        let warning = if read_only {
            strings::EDITOR_RDP_DRIVE_WARNING_READ_ONLY
        } else {
            strings::EDITOR_RDP_DRIVE_WARNING
        };
        rows = rows.push(framed(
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
    rows.into()
}

/// The reader choices of the smart card row (7-11): none, the local readers, and the stored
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

/// The smart card row of the RDP tab (7-11): one local reader, picked from the attached ones.
fn rdp_smartcard_rows<'a>(
    fields: &FieldView<'_>,
    form: &RdpForm,
    readers: &[String],
) -> Element<'a, Message> {
    let rdp = |edit: RdpEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    let current = form.smartcard.clone();
    let shown = current
        .clone()
        .unwrap_or_else(|| strings::EDITOR_RDP_SMARTCARD_NONE.to_owned());
    let choices = smartcard_choices(readers, current.as_deref());
    let mut rows = column![fields.row(
        FieldId::RdpSmartCard,
        strings::EDITOR_RDP_SMARTCARD,
        shown,
        move || {
            row![
                fields.choice(
                    FieldId::RdpSmartCard,
                    choices,
                    Some(&current),
                    move |v| rdp(RdpEdit::SmartCardReader(v))
                ),
                key_button(text(strings::EDITOR_RDP_SMARTCARD_REFRESH))
                    .on_press(Message::RefreshReaders)
            ]
            .spacing(8)
            .into()
        },
    )]
    .spacing(ROW_GAP);
    let editable = fields.form.field_state(FieldId::RdpSmartCard) == RowState::Editable;
    if editable && form.smartcard.is_some() && !fields.unchanged(FieldId::RdpSmartCard) {
        rows = rows.push(framed(
            text(strings::EDITOR_RDP_SMARTCARD_WARNING).style(text::danger),
        ));
    }
    rows.into()
}

/// The smart card sign-in row of the RDP tab (7-12), under the reader: only with a reader
/// picked. Turning it on turns NLA off for this session and shows why that is a risk; an admin
/// policy that forbids it locks the row off.
fn rdp_smartcard_sign_in_rows<'a>(fields: &FieldView<'_>, form: &RdpForm) -> Element<'a, Message> {
    if form.smartcard.is_none() && !fields.is_bulk() {
        return column![].into();
    }
    let rdp = |edit: RdpEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    let editable = fields.form.field_state(FieldId::RdpSmartCardSignIn) == RowState::Editable;
    let on = form.smartcard_sign_in && editable;
    let mut rows = column![fields.toggle_row(
        FieldId::RdpSmartCardSignIn,
        strings::EDITOR_RDP_SMARTCARD_SIGN_IN,
        &[],
        strings::vnc_yes_no(on).to_owned(),
        on,
        Some(move |on| rdp(RdpEdit::SmartCardSignIn(on))),
    )]
    .spacing(ROW_GAP);
    if on && !fields.unchanged(FieldId::RdpSmartCardSignIn) {
        rows = rows.push(framed(
            text(strings::EDITOR_RDP_SMARTCARD_SIGN_IN_WARNING).style(text::danger),
        ));
    }
    rows.into()
}

fn telnet_view<'a>(fields: &FieldView<'_>, form: &TelnetForm) -> Element<'a, Message> {
    let value = form.terminal_type.clone();
    column![
        text(strings::EDITOR_TELNET_WARNING).style(text::warning),
        fields.row(
            FieldId::TelnetTerminalType,
            strings::EDITOR_LABEL_TELNET_TERMINAL,
            value.clone(),
            move || {
                fields
                    .input(
                        FieldId::TelnetTerminalType,
                        strings::EDITOR_PLACEHOLDER_TERMINAL_TYPE,
                        &value,
                    )
                    .on_input(|v| {
                        Message::Edit(Edit::Protocol(ProtocolEdit::Telnet(
                            TelnetEdit::TerminalType(v),
                        )))
                    })
                    .into()
            },
        ),
    ]
    .spacing(ROW_GAP)
    .into()
}

fn serial_view<'a>(fields: &FieldView<'_>, form: &SerialForm) -> Element<'a, Message> {
    let device = form.device.clone();
    let baud = form.baud_rate.clone();
    let serial = |edit: SerialEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Serial(edit)));

    let data_bits = [
        DataBits::Five,
        DataBits::Six,
        DataBits::Seven,
        DataBits::Eight,
    ]
    .map(|value| Choice {
        label: strings::data_bits_label(value).to_owned(),
        value,
    })
    .to_vec();
    let parity = [Parity::None, Parity::Odd, Parity::Even]
        .map(|value| Choice {
            label: strings::parity_label(value).to_owned(),
            value,
        })
        .to_vec();
    let stop_bits = [StopBits::One, StopBits::Two]
        .map(|value| Choice {
            label: strings::stop_bits_label(value).to_owned(),
            value,
        })
        .to_vec();
    let flow = [
        FlowControl::None,
        FlowControl::Software,
        FlowControl::Hardware,
    ]
    .map(|value| Choice {
        label: strings::flow_control_label(value).to_owned(),
        value,
    })
    .to_vec();
    let (current_bits, current_parity, current_stop, current_flow) = (
        form.data_bits,
        form.parity,
        form.stop_bits,
        form.flow_control,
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
        fields.row(
            FieldId::SerialBaudRate,
            strings::EDITOR_LABEL_SERIAL_BAUD,
            baud.clone(),
            move || {
                fields
                    .input(
                        FieldId::SerialBaudRate,
                        strings::EDITOR_PLACEHOLDER_BAUD,
                        &baud,
                    )
                    .on_input(move |v| serial(SerialEdit::BaudRate(v)))
                    .into()
            },
        ),
        fields.row(
            FieldId::SerialDataBits,
            strings::EDITOR_LABEL_SERIAL_DATA_BITS,
            strings::data_bits_label(current_bits).to_owned(),
            move || fields.choice(
                FieldId::SerialDataBits,
                data_bits,
                Some(&current_bits),
                move |v| serial(SerialEdit::DataBits(v))
            ),
        ),
        fields.row(
            FieldId::SerialParity,
            strings::EDITOR_LABEL_SERIAL_PARITY,
            strings::parity_label(current_parity).to_owned(),
            move || fields.choice(
                FieldId::SerialParity,
                parity,
                Some(&current_parity),
                move |v| serial(SerialEdit::Parity(v))
            ),
        ),
        fields.row(
            FieldId::SerialStopBits,
            strings::EDITOR_LABEL_SERIAL_STOP_BITS,
            strings::stop_bits_label(current_stop).to_owned(),
            move || fields.choice(
                FieldId::SerialStopBits,
                stop_bits,
                Some(&current_stop),
                move |v| serial(SerialEdit::StopBits(v))
            ),
        ),
        fields.row(
            FieldId::SerialFlowControl,
            strings::EDITOR_LABEL_SERIAL_FLOW,
            strings::flow_control_label(current_flow).to_owned(),
            move || fields.choice(
                FieldId::SerialFlowControl,
                flow,
                Some(&current_flow),
                move |v| serial(SerialEdit::FlowControl(v))
            ),
        ),
    ]
    .spacing(ROW_GAP)
    .into()
}

#[cfg(test)]
mod tests {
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
            smartcard: Some("reader".into()),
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
                nla,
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
                smartcard: smartcard.map(Into::into),
                ..RdpForm::default()
            };
            natural_height(rdp_smartcard_rows(&fields, &form, &[]))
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
        assert_eq!(forms.ftp, FtpForm::default());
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
            assert_eq!(config.ssh().map(|c| c.username.clone()), Some(None));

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
        assert_eq!(forms.ssh.transfer_mode, TransferMode::Sftp);
        assert!(!forms.ssh.delegate_credentials);

        for mode in [TransferMode::Scp, TransferMode::SftpWithScpFallback] {
            forms.edit(ProtocolEdit::Ssh(SshEdit::Transfer(mode)));
            forms.edit(ProtocolEdit::Ssh(SshEdit::Delegate(true)));
            let saved = saved_ssh(&forms, stored.clone(), &none());
            assert_eq!(saved.transfer_mode, Some(mode));
            assert!(saved.options.effective().delegate_credentials);

            let reopened = ProtocolForms::from_config(&ProtocolConfig::Ssh(saved));
            assert_eq!(reopened.ssh.transfer_mode, mode);
            assert!(reopened.ssh.delegate_credentials);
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
    fn the_smart_card_key_is_saved_read_back_and_cleared_by_any_key() {
        let stored = stored_ssh();
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored.clone()));
        assert_eq!(forms.ssh.smartcard_key, None);

        forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKey(Some(card_key(
            "PIV AUTH",
        )))));
        let saved = saved_ssh(&forms, stored, &none());
        assert_eq!(
            saved.options.smartcard_key,
            Some(card_key("PIV AUTH").into())
        );
        let mut reopened = ProtocolForms::from_config(&ProtocolConfig::Ssh(saved.clone()));
        assert_eq!(reopened.ssh.smartcard_key, Some(card_key("PIV AUTH")));

        reopened.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKey(None)));
        let cleared = saved_ssh(&reopened, saved, &none());
        assert_eq!(cleared.options.smartcard_key, None);
    }

    #[test]
    fn a_stored_choice_that_restricts_nothing_reads_as_any_key() {
        let mut stored = stored_ssh();
        stored.options.smartcard_key = Some(SmartCardKeyChoice::default().into());
        let forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored));
        assert_eq!(forms.ssh.smartcard_key, None);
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
        assert_eq!(reopened.ssh.smartcard_key, Some(typed));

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
        assert_eq!(forms.ssh.smartcard_key, None);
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
        assert_eq!(forms.ssh.smartcard_key, None);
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
    /// label, the transfer mode and the forwarding group (add, agent, X11 mode); a custom set
    /// adds its four lists and two checks.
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
        assert_eq!(stops(&forms), 1 + 5 + 2 + 3 + 3);

        forms.edit(ProtocolEdit::Ssh(SshEdit::Algorithms(
            AlgorithmsEdit::Custom {
                on: true,
                start: EditorContext::default().start_algorithms(None),
            },
        )));
        assert_eq!(stops(&forms), 1 + 5 + 2 + 3 + 3 + 6);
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
        assert!(forms.rdp.nla);
        forms.edit(ProtocolEdit::Rdp(RdpEdit::Nla(false)));
        forms.edit(ProtocolEdit::Rdp(RdpEdit::Scale("150 %".into())));
        forms.edit(ProtocolEdit::Rdp(RdpEdit::Reconnects("0".into())));
        assert!(forms.validate(ProtocolKind::Rdp, &none()).is_empty());

        let mut config = ProtocolConfig::Rdp(stored);
        forms.apply(&mut config, &none());

        let ProtocolConfig::Rdp(saved) = config else {
            panic!("rdp config");
        };
        assert_eq!(saved.settings().security, RdpSecurity::TlsOnly);
        assert_eq!(saved.display.scale_percent, Some(RdpScale::Percent(150)));
        assert_eq!(saved.reconnect_attempts, Some(0));
        assert_eq!(
            ProtocolForms::from_config(&ProtocolConfig::Rdp(saved))
                .rdp
                .scale,
            "150"
        );
    }

    /// A unit is stored only when the draft moves off what the session resolves to, so an
    /// untouched save of a new session stores nothing and a value set back is unset again.
    #[test]
    fn an_rdp_unit_is_stored_only_when_the_draft_moves_off_its_resolved_value() {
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
            (changed.security, changed.reconnect_attempts),
            (None, None),
            "units left alone stay unset"
        );

        forms.edit(ProtocolEdit::Rdp(RdpEdit::Scale(String::new())));
        forms.edit(ProtocolEdit::Rdp(RdpEdit::Clipboard(
            ClipboardSharing::Both,
        )));
        assert_eq!(
            saved(&forms),
            stored,
            "set back to the baseline: unset again"
        );

        // A baseline value the session stores stays stored when the draft keeps it.
        let mut kept = stored.clone();
        kept.security = Some(RdpSecurity::Nla);
        kept.channels.clipboard = Some(ClipboardSharing::Both);
        let mut config = ProtocolConfig::Rdp(kept.clone());
        ProtocolForms::from_config(&config).apply(&mut config, &none());
        assert_eq!(config, ProtocolConfig::Rdp(kept));
    }

    #[test]
    fn a_vnc_unit_is_stored_only_when_the_draft_moves_off_its_resolved_value() {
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
            saved(&forms),
            stored,
            "set back to the baseline: unset again"
        );
    }

    #[test]
    fn rdp_scale_and_reconnects_are_validated_and_a_locked_nla_stays() {
        let mut forms = ProtocolForms::default();
        forms.edit(ProtocolEdit::Rdp(RdpEdit::Scale("99".into())));
        forms.edit(ProtocolEdit::Rdp(RdpEdit::Reconnects("21".into())));
        assert_eq!(
            forms.validate(ProtocolKind::Rdp, &none()),
            vec![
                FormError::new(FieldId::RdpScale, ErrorKind::RdpScaleInvalid),
                FormError::new(FieldId::RdpReconnects, ErrorKind::RdpReconnectsInvalid),
            ]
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
        assert!(!forms.rdp.nla, "opens as stored, not rewritten");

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

    /// 7-4: a new folder is only saved once its warning was accepted; editing the folder again
    /// needs a new acceptance; a stored folder does not ask again.
    #[test]
    fn a_shared_folder_needs_a_full_path_and_the_warning_accepted() {
        let folder = std::env::temp_dir().join("transitus-share");
        let mut forms = ProtocolForms::default();
        assert_eq!(forms.rdp.clipboard, ClipboardSharing::Both);
        assert_eq!(forms.vnc.clipboard, VncClipboard::Off);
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

    /// 7-4: an admin policy that turns a channel off locks its field: nothing typed is saved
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

    /// 7-11: the picked reader is saved and read back; an admin policy that turns smart card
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

    /// 7-12: smart card sign-in is saved with the reader, off by default, reopens as saved,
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

    /// 7-11: the picker offers none, the attached readers, and a stored reader that is gone.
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
            VncEdit::Scale(VncScaleMode::Fit),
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
        assert_eq!(saved.display_settings().scale, VncScaleMode::Fit);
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
    fn an_inheriting_unit_is_set_only_when_its_field_moves_off_the_resolved_value() {
        let blank = blank_config(ProtocolKind::Ssh);
        let mut forms = ProtocolForms::from_config(&blank);
        assert_eq!(forms.ssh.auth_method, SshAuthMethod::PublicKey, "baseline");
        assert_eq!(saved(&forms, blank.clone()), blank, "untouched stays unset");

        forms.edit(ProtocolEdit::Ssh(SshEdit::Auth(SshAuthMethod::Agent)));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Delegate(true)));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Forwarding(
            ForwardingEdit::Agent(true),
        )));
        let changed = saved(&forms, blank.clone());
        let ssh = changed.ssh().expect("ssh");
        assert_eq!(ssh.auth_method, Some(SshAuthMethod::Agent));
        assert_eq!(ssh.options.delegate_credentials, Some(true));
        assert_eq!(ssh.options.agent_forwarding, Some(true));
        assert_eq!(ssh.transfer_mode, None, "an untouched unit stays unset");

        forms.edit(ProtocolEdit::Ssh(SshEdit::Auth(SshAuthMethod::PublicKey)));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Delegate(false)));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Forwarding(
            ForwardingEdit::Agent(false),
        )));
        assert_eq!(
            saved(&forms, blank.clone()),
            blank,
            "back to the resolved value restores unset"
        );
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
    fn a_new_telnet_session_gets_the_baseline_terminal_type_and_an_old_one_keeps_its_own() {
        let blank = blank_config(ProtocolKind::Telnet);
        let forms = ProtocolForms::from_config(&blank);
        assert_eq!(forms.telnet.terminal_type, "xterm-256color");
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
}
