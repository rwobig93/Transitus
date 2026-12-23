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
//! Text for the row and its errors goes to `strings/`. Nothing outside this module changes.
//! A protocol whose config grows a field the tab does not edit yet keeps that field untouched
//! on save, because saving edits the *stored* config in place.

mod ftp;
mod rdp;
mod rdp_view;
mod serial;
mod ssh;
mod telnet;
mod vnc;

pub use self::ftp::*;
pub use self::rdp::*;
use self::rdp_view::*;
pub use self::serial::*;
pub use self::ssh::*;
pub use self::telnet::*;
pub use self::vnc::*;

use std::fmt;

use iced::Element;
use iced::widget::{column, text};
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
    SshConfigProfileId, SshSessionConfig, StopBits, TelnetSessionConfig, TransferLimit,
    TransferMode, VncDisplayOverrides, VncSessionConfig,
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
use super::sections::SectionId;
use super::ssh_algorithms::{self, AlgorithmsEdit, AlgorithmsForm};
use super::ssh_forwarding::{self, ForwardingEdit, ForwardingForm};
use super::ssh_smartcard;
use super::store::EditorContext;
use super::transfer_limit::{self, TransferForm};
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

    /// Whether the session transfers files (SSH terminals through their SFTP panel, and the
    /// file protocols).
    pub const fn has_transfers(self) -> bool {
        matches!(self, Self::Ssh | Self::Sftp | Self::Scp | Self::Ftp)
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
const UNIT_FIELDS: [FieldId; 38] = [
    FieldId::SshUsername,
    FieldId::SshAuthMethod,
    FieldId::SshDelegation,
    FieldId::SshTransferMode,
    FieldId::TransferLimit,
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
    FieldId::RdpGraphicsPipeline,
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
    /// The transfers at once of the SSH, SFTP, SCP and FTP tabs.
    Transfer(TransferLimit),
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
            Self::Transfer(_) => FieldId::TransferLimit,
            Self::Reset(field) => *field,
        }
    }

    /// The edit that takes the unit of `field` back to inheriting; `None` for a field that is no
    /// unit of a protocol tab.
    pub fn reset(field: FieldId) -> Option<Self> {
        UNIT_FIELDS.contains(&field).then_some(Self::Reset(field))
    }
}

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
    /// The transfers at once, shared by the protocols with file transfers.
    pub transfer: TransferForm,
}

impl ProtocolForms {
    /// Takes the draft of `field` from `from` into the form that owns it, for a bulk edit that
    /// copies a field's draft over; whether some form owns the field.
    pub fn copy_field(&mut self, field: FieldId, from: &Self) -> bool {
        self.ssh.copy_field(field, &from.ssh)
            || self.telnet.copy_field(field, &from.telnet)
            || self.serial.copy_field(field, &from.serial)
            || self.rdp.copy_field(field, &from.rdp)
            || self.vnc.copy_field(field, &from.vnc)
            || self.ftp.copy_field(field, &from.ftp)
            || self.connect.copy_field(field, &from.connect)
            || self.transfer.copy_field(field, &from.transfer)
    }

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
        if let Some(units) = config.transfer_overrides() {
            forms.transfer = TransferForm::from_stored(units.transfer_limit);
        }
        forms
    }

    pub fn edit(&mut self, edit: ProtocolEdit) {
        match edit {
            ProtocolEdit::Connect(edit) => self.connect.edit(edit),
            ProtocolEdit::Transfer(limit) => self.transfer.edit(limit),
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
        self.transfer.reset(field);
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
        if let Some(slot) = config.transfer_limit_mut() {
            self.transfer.apply(slot, policy);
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
        transfer_limit: None,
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
        transfer_limit: None,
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

/// The tab of the session's protocol: a warning about the protocol as a whole, the Connection
/// section of the protocols that dial out, then the protocol's own sections. `form` is the form
/// `fields` shows; the text areas of the SSH tab borrow from it.
pub fn view<'a>(
    fields: &FieldView<'_>,
    form: &'a SessionForm,
    context: &EditorContext,
) -> Element<'a, Message> {
    let kind = form.kind();
    let mut content = column![].spacing(ROW_GAP);
    // A warning is no field, so a search leaves it out.
    if !fields.is_searching()
        && let Some(warning) = tab_warning(fields, form)
    {
        content = content.push(text(warning).style(text::warning));
    }
    if kind.is_network() {
        content = content.push(fields.section(SectionId::Attempts, || {
            connect_attempts::rows(fields, &form.protocols().connect, kind)
        }));
    }
    content.push(own_sections(fields, form, context)).into()
}

/// The sections of the protocol's own settings, without the Connection section the network
/// protocols share.
fn own_sections<'a>(
    fields: &FieldView<'_>,
    form: &'a SessionForm,
    context: &EditorContext,
) -> Element<'a, Message> {
    let forms = form.protocols();
    match form.kind() {
        ProtocolKind::Ssh => ssh_view(fields, context, &forms.ssh, &forms.transfer, true),
        ProtocolKind::Sftp | ProtocolKind::Scp => {
            ssh_view(fields, context, &forms.ssh, &forms.transfer, false)
        }
        ProtocolKind::Serial => serial_view(fields, &forms.serial),
        ProtocolKind::Vnc => vnc_view(fields, &forms.vnc),
        ProtocolKind::Rdp => rdp_view(fields, &forms.rdp, context),
        ProtocolKind::Ftp => ftp_view(fields, &forms.ftp, &forms.transfer),
        // The terminal type, Telnet's own setting, is in the Terminal section of the General tab,
        // and a local shell has no tab of its own settings.
        ProtocolKind::Telnet | ProtocolKind::LocalShell => column![].into(),
    }
}

/// The warning about the protocol of `form` as a whole: it sends what is typed unencrypted.
fn tab_warning(fields: &FieldView<'_>, form: &SessionForm) -> Option<&'static str> {
    match form.kind() {
        ProtocolKind::Telnet => Some(strings::EDITOR_TELNET_WARNING),
        ProtocolKind::Vnc => Some(strings::EDITOR_VNC_WARNING),
        ProtocolKind::Ftp => {
            ftp_is_plain(fields, &form.protocols().ftp).then_some(strings::EDITOR_FTP_PLAIN_WARNING)
        }
        _ => None,
    }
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

#[cfg(test)]
mod tests;
