//! The session form: every draft field of the editor, with edit, validation, dirty tracking and
//! the write into a stored [`Session`]. Plain data, no iced, so the rules are tested without a
//! window.
//!
//! # Locked fields
//!
//! [`FieldPolicy`] says which fields an administrator policy locks. The form follows the
//! settings screen's rule (`crate::settings_screen`): a locked field is drawn as plain text
//! with a lock badge, and [`SessionForm::edit`] also refuses an edit of it, because the UI
//! is not the policy boundary. A locked field is not validated and is never written
//! ([`SessionForm::apply_to`]): the stored value stays, so a locked field is not part of what
//! a save changes.

use transitus_core::model::{
    CredentialRef, FolderId, ProtocolConfig, ProtocolProfileId, Session, SessionAccent, SessionId,
    TagError, TerminalSettings,
};
use transitus_core::profiles::{Effective, PolicyBaseline};
use transitus_core::settings::{
    LockedFields, LockedSessionField, changed_locked_effective, locked_fields,
};
use transitus_core::tab_title::TemplateProblem;
use transitus_ssh::algorithms::AlgorithmKind;
use transitus_term::session_log::SessionLogPolicy;

use super::general::{CredentialUnit, GeneralForm, JumpDraft};
use super::inherit::{ParentProfiles, Resolution};
use super::port_knock::KnockProblem;
use super::protocol_tabs::{DriveProblem, ProtocolEdit, ProtocolForms, ProtocolKind, blank_config};
use super::proxy_hop::{JumpKind, ProxyEdit};
use super::ssh_forwarding::RowError;
use super::store::References;
use super::tab_title::TabTitleEdit;
use super::tags_tab::TagRules;
use super::terminal::{TerminalEdit, TerminalForm};
use crate::panels::session_tree::NameError;
use crate::settings_screen::RowState;
use crate::widgets::list_editor::ListEdit;

/// One field of the editor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FieldId {
    // General tab
    Name,
    Description,
    /// The comma-separated tags of the session.
    Tags,
    /// The color marking the session on its tabs and in the tree.
    Accent,
    Notes,
    Folder,
    Protocol,
    /// The protocol profile the session inherits from.
    ProtocolProfile,
    Host,
    Port,
    Credential,
    /// Telnet, FTP and VNC: an inherited credential may cross an unencrypted connection.
    CleartextCredential,
    Jump,
    JumpSession,
    ProxyHost,
    ProxyPort,
    ProxyUser,
    ProxyCredential,
    ProxyVersion,
    TerminalColor,
    TerminalHighlight,
    TerminalKeepalive,
    SessionLogging,
    TerminalCopyOnSelect,
    TerminalConfirmPaste,
    TerminalAlternateScroll,
    /// The characters that end a word on a double-click (SSH and Telnet).
    TerminalWordDelimiters,
    TerminalCursorBlink,
    TerminalScrollback,
    TerminalTextBlink,
    TerminalFontFamily,
    TerminalFontSize,
    TerminalLineHeight,
    TerminalLetterSpacing,
    TerminalBoldIsBright,
    TerminalBoldWeight,
    /// Whether scripts may read the session's tab text; set on the session only, never inherited.
    TerminalScriptsRead,
    TabTitle,
    TabTitleTemplate,
    // SSH tab
    SshUsername,
    SshAuthMethod,
    SshProfile,
    Forwarding,
    /// Not a row: locked while the policy forbids forwards that listen beyond loopback.
    ForwardBinds,
    AgentForwarding,
    X11,
    SshAlgorithms,
    SshDelegation,
    SshSmartCardKey,
    SshTransferMode,
    /// The port knock sequence, one unit.
    SshPortKnock,
    /// How long one connect attempt may take (every protocol that dials out).
    ConnectTimeout,
    /// The total connect attempts (every protocol that dials out).
    ConnectAttempts,
    // Telnet tab
    TelnetTerminalType,
    // Serial tab
    SerialDevice,
    SerialBaudRate,
    SerialDataBits,
    SerialParity,
    SerialStopBits,
    SerialFlowControl,
    // VNC tab
    VncSecurity,
    VncUsername,
    VncPlaintext,
    VncViewOnly,
    VncScale,
    VncClipboard,
    /// The remote action bar over the display.
    VncActionBar,
    // RDP tab
    RdpNla,
    RdpScale,
    RdpMonitors,
    // RDP channels
    RdpClipboard,
    RdpDrive,
    RdpDriveReadOnly,
    // RDP smart card
    RdpSmartCard,
    // RDP smart card sign-in without NLA
    RdpSmartCardSignIn,
    // RDP WebAuthn redirection and its request prompt
    RdpWebAuthn,
    RdpWebAuthnPrompt,
    // RDP audio output
    RdpAudioOutput,
    // RDP graphics pipeline with H.264
    RdpH264,
    /// The remote action bar over the display.
    RdpActionBar,
    /// The edge of the display the remote action bar sits on.
    RdpActionBarPosition,
    /// The RD Gateway of the session: none or a custom one.
    RdpGateway,
    RdpGatewayHost,
    RdpGatewayPort,
    RdpGatewaySignIn,
    RdpGatewayUsage,
    RdpGatewayTransport,
    RdpGatewayVault,
    // FTP tab
    FtpSecurity,
    FtpUsername,
    FtpPassive,
}

impl FieldId {
    /// Whether the field is on the General tab (the tags have their own tab, the others are on
    /// the protocol's tab).
    pub const fn on_general_tab(self) -> bool {
        matches!(
            self,
            Self::Name
                | Self::Description
                | Self::Accent
                | Self::Notes
                | Self::Folder
                | Self::Protocol
                | Self::ProtocolProfile
                | Self::Host
                | Self::Port
                | Self::Credential
                | Self::CleartextCredential
                | Self::Jump
                | Self::JumpSession
                | Self::ProxyHost
                | Self::ProxyPort
                | Self::ProxyUser
                | Self::ProxyCredential
                | Self::ProxyVersion
                | Self::TerminalColor
                | Self::TerminalHighlight
                | Self::TerminalKeepalive
                | Self::SessionLogging
                | Self::TerminalCopyOnSelect
                | Self::TerminalConfirmPaste
                | Self::TerminalAlternateScroll
                | Self::TerminalWordDelimiters
                | Self::TerminalCursorBlink
                | Self::TerminalScrollback
                | Self::TerminalTextBlink
                | Self::TerminalFontFamily
                | Self::TerminalFontSize
                | Self::TerminalLineHeight
                | Self::TerminalLetterSpacing
                | Self::TerminalBoldIsBright
                | Self::TerminalBoldWeight
                | Self::TerminalScriptsRead
                | Self::TabTitle
                | Self::TabTitleTemplate
        )
    }

    /// The field whose lock covers this one: the fields below the "connect through" choice are
    /// locked with it.
    const fn lock_owner(self) -> Self {
        match self {
            Self::JumpSession
            | Self::ProxyHost
            | Self::ProxyPort
            | Self::ProxyUser
            | Self::ProxyCredential
            | Self::ProxyVersion => Self::Jump,
            Self::RdpDriveReadOnly => Self::RdpDrive,
            Self::RdpGatewayHost
            | Self::RdpGatewayPort
            | Self::RdpGatewaySignIn
            | Self::RdpGatewayUsage
            | Self::RdpGatewayTransport
            | Self::RdpGatewayVault => Self::RdpGateway,
            other => other,
        }
    }
}

/// What the form edits: a session, or the units of a protocol profile (whose only parent is the
/// built-in baseline).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EditorMode {
    #[default]
    Session,
    Profile,
}

impl EditorMode {
    /// The rows a profile has no use for: it names no host, device, folder, color or notes of its
    /// own, and the profile shell supplies its name; whether scripts may read a tab is the
    /// session's own choice, never inherited. Its tags are the session tags it is applied by.
    pub const PROFILE_HIDDEN: [FieldId; 8] = [
        FieldId::Name,
        FieldId::Description,
        FieldId::Accent,
        FieldId::Notes,
        FieldId::Folder,
        FieldId::Host,
        FieldId::SerialDevice,
        FieldId::TerminalScriptsRead,
    ];

    /// Whether the mode shows no row for `field`.
    pub fn hides(self, field: FieldId) -> bool {
        self == Self::Profile && Self::PROFILE_HIDDEN.contains(&field)
    }
}

/// The fields an administrator policy locks.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FieldPolicy {
    locked: Vec<FieldId>,
    /// The settings the locks come from, which judge what a unit reset to inherited resolves to.
    locks: LockedFields,
    /// The values the policy manages as defaults, which inherited values resolve over.
    baseline: PolicyBaseline,
    /// The most terminal history lines the administrator allows; `None` when unmanaged.
    scrollback_cap: Option<u32>,
    /// Every row is shown for information and none can be edited (a built-in profile).
    frozen: bool,
}

impl FieldPolicy {
    /// This policy with every row frozen: shown, not editable.
    #[must_use]
    pub fn frozen(mut self) -> Self {
        self.frozen = true;
        self
    }

    /// This policy with the admin-managed defaults the connect path resolves over.
    #[must_use]
    pub fn with_baseline(mut self, baseline: PolicyBaseline) -> Self {
        self.baseline = baseline;
        self
    }

    /// The admin-managed defaults.
    pub fn baseline(&self) -> &PolicyBaseline {
        &self.baseline
    }

    /// This policy with the administrator's cap on terminal history lines.
    #[must_use]
    pub fn with_scrollback_cap(mut self, cap: Option<u32>) -> Self {
        self.scrollback_cap = cap;
        self
    }

    /// The most terminal history lines the administrator allows.
    pub fn scrollback_cap(&self) -> Option<u32> {
        self.scrollback_cap
    }

    /// This policy for a form in `mode`: the rows the mode hides are neither validated nor
    /// written.
    pub fn in_mode(mut self, mode: EditorMode) -> Self {
        if mode == EditorMode::Profile {
            self.locked.extend(EditorMode::PROFILE_HIDDEN);
        }
        self
    }

    /// The locks that follow from the admin-managed settings. The policy manages the app-wide
    /// proxy (`proxy`), so a per-session jump host, which would route around it, is locked with
    /// it. The per-session logging choice is locked only when the policy forces logging off; a
    /// locked-on default is one the user may still override per session. The RDP channel
    /// switches lock the matching channel fields.
    pub fn from_settings(locked: &LockedFields, logging: SessionLogPolicy) -> Self {
        let mut fields: Vec<FieldId> = locked_fields(locked)
            .into_iter()
            .map(|field| match field {
                LockedSessionField::Proxy => FieldId::Jump,
                LockedSessionField::RdpClipboard => FieldId::RdpClipboard,
                LockedSessionField::RdpDrive => FieldId::RdpDrive,
                LockedSessionField::RdpSmartCard => FieldId::RdpSmartCard,
                LockedSessionField::RdpSmartCardSignIn => FieldId::RdpSmartCardSignIn,
                LockedSessionField::RdpWebAuthn => FieldId::RdpWebAuthn,
                LockedSessionField::RdpWebAuthnPrompt => FieldId::RdpWebAuthnPrompt,
                LockedSessionField::RdpAudioOutput => FieldId::RdpAudioOutput,
                LockedSessionField::RdpH264 => FieldId::RdpH264,
                LockedSessionField::RdpGatewayHost => FieldId::RdpGateway,
                LockedSessionField::RdpTlsOnly => FieldId::RdpNla,
                LockedSessionField::SshPortForwarding => FieldId::Forwarding,
                LockedSessionField::SshNonLoopbackBinds => FieldId::ForwardBinds,
                LockedSessionField::SshAgentForwarding => FieldId::AgentForwarding,
                LockedSessionField::SshX11Forwarding => FieldId::X11,
                LockedSessionField::SshPortKnocking => FieldId::SshPortKnock,
            })
            .collect();
        if logging.is_forced_off() {
            fields.push(FieldId::SessionLogging);
        }
        Self {
            locked: fields,
            locks: *locked,
            baseline: PolicyBaseline::default(),
            scrollback_cap: None,
            frozen: false,
        }
    }

    /// A policy locking exactly `fields`, for tests.
    #[cfg(test)]
    pub fn locking(fields: impl IntoIterator<Item = FieldId>) -> Self {
        Self {
            locked: fields.into_iter().collect(),
            locks: LockedFields::default(),
            baseline: PolicyBaseline::default(),
            scrollback_cap: None,
            frozen: false,
        }
    }

    /// The first locked feature that `after` turns on or changes against `before`, both as the
    /// session resolves them. A unit reset to inherited can bring one in from a profile although
    /// the unit itself is not locked.
    pub fn locked_change(
        &self,
        before: &Effective<'_>,
        after: &Effective<'_>,
    ) -> Option<LockedSessionField> {
        changed_locked_effective(&self.locks, Some(before), after)
            .into_iter()
            .next()
    }

    /// The admin-managed settings the locks come from.
    pub fn locks(&self) -> &LockedFields {
        &self.locks
    }

    /// Whether the administrator leaves local shell sessions on.
    pub fn local_shells_allowed(&self) -> bool {
        !self.locks.local_shell_sessions
    }

    /// Whether `field` may be edited, validated and written.
    pub fn allows(&self, field: FieldId) -> bool {
        !self.locked.contains(&field.lock_owner())
    }
}

/// What is wrong with a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Name(NameError),
    Tags(TagError),
    FolderMissing,
    /// The hex typed for the Custom color is not `#rrggbb` or `#rgb`.
    AccentInvalid,
    /// Another session in the same folder already has this name.
    NameTaken,
    HostEmpty,
    HostInvalid,
    PortInvalid,
    JumpSelf,
    JumpMissing,
    ProxyHostEmpty,
    ProxyHostInvalid,
    ProxyPortInvalid,
    ProxyUserInvalid,
    /// A SOCKS4 or SOCKS4a proxy carries no password.
    ProxyCredentialWithSocks4,
    TerminalTypeInvalid,
    DeviceInvalid,
    BaudRateInvalid,
    /// The scrollback lines are no number from 0 to the maximum.
    ScrollbackInvalid,
    /// The scrollback lines are more than the administrator allows; the row's note names the
    /// limit.
    ScrollbackAboveCap,
    /// The font size typed is no size in range.
    FontSizeInvalid,
    /// The line height typed is no number in range.
    LineHeightInvalid,
    /// The letter spacing typed is no number in range.
    LetterSpacingInvalid,
    RdpScaleInvalid,
    ConnectTimeoutInvalid,
    ConnectAttemptsInvalid,
    RdpGatewayHostEmpty,
    RdpGatewayHostInvalid,
    RdpGatewayPortInvalid,
    /// "Vault entry" is chosen as the gateway's sign-in but no entry is.
    RdpGatewayCredentialMissing,
    /// A custom gateway on a session that itself connects through a jump host or proxy.
    RdpGatewayWithJump,
    /// RPC over HTTP with "Same as the session" on a session that signs in with its smart card.
    RdpGatewayRpchSmartCard,
    RdpDrive(DriveProblem),
    RdpMonitors(transitus_core::model::RdpMonitorChoiceError),
    Forward(RowError),
    X11ScreenInvalid,
    Knock(KnockProblem),
    /// The custom algorithm list of this kind has entries the client cannot use.
    Algorithms(AlgorithmKind),
    /// The tab text template does not parse.
    TabTitleTemplate(TemplateProblem),
    FtpUsernameInvalid,
    SshUsernameInvalid,
    /// The typed smart card key id is not hex.
    SmartCardKeyId(transitus_core::model::SmartCardKeyIdError),
}

/// A validation problem and the field it belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormError {
    pub field: FieldId,
    pub kind: ErrorKind,
}

impl FormError {
    pub const fn new(field: FieldId, kind: ErrorKind) -> Self {
        Self { field, kind }
    }
}

/// One edit of one field. To add a field: add a variant here (or to a protocol's `*Edit`), its
/// [`FieldId`], the handling in [`SessionForm::edit`], and the view row.
#[derive(Clone, Debug, PartialEq)]
pub enum Edit {
    Name(String),
    /// The one-line description; line breaks and other control characters become spaces.
    Description(String),
    /// A change to the tags list.
    Tags(ListEdit),
    /// A change to the list of tags a bulk edit removes; a single session has no such list.
    TagsRemove(ListEdit),
    /// The color of the session; `None` marks nothing.
    Accent(Option<SessionAccent>),
    /// Picks the Custom color, starting from the hex typed before or grey.
    AccentCustom,
    /// The hex typed for the Custom color.
    AccentCustomText(String),
    Notes(String),
    /// The folder to save the session in; `None` is the top level.
    Folder(Option<FolderId>),
    /// The session's protocol (new sessions only).
    Kind(ProtocolKind),
    /// The protocol profile the session inherits from; `None` is the protocol's default.
    ProtocolProfile(Option<ProtocolProfileId>),
    /// A row goes back to the value it inherits (its unit is removed).
    Inherit(FieldId),
    Host(String),
    /// The typed port; stores it even while it is not a number (validation reports that).
    Port(String),
    /// A credential picked from the list; `None` is the explicit "no credential".
    Credential(Option<CredentialRef>),
    /// The cleartext opt-in; `None` inherits.
    Cleartext(Option<bool>),
    Jump(JumpDraft),
    /// The kind of hop to connect through; a proxy draft already typed carries over between the
    /// HTTP and SOCKS kinds.
    JumpKind(JumpKind),
    /// A field of the HTTP or SOCKS proxy hop.
    Proxy(ProxyEdit),
    /// A terminal choice of the General tab (SSH, Telnet and serial).
    Terminal(TerminalEdit),
    /// The tab text choice of the General tab (every protocol).
    TabTitle(TabTitleEdit),
    /// A field of the protocol tab.
    Protocol(ProtocolEdit),
}

impl Edit {
    /// The edit that takes the unit of `field` back to the value it inherits.
    pub fn inherit(field: FieldId) -> Self {
        ProtocolEdit::reset(field).map_or(Self::Inherit(field), Self::Protocol)
    }

    /// The field this edit takes back to inheriting; `None` for an edit that sets a value.
    pub const fn inherited_field(&self) -> Option<FieldId> {
        match self {
            Self::Inherit(field) | Self::Protocol(ProtocolEdit::Reset(field)) => Some(*field),
            _ => None,
        }
    }

    pub fn field(&self) -> FieldId {
        match self {
            Self::Name(_) => FieldId::Name,
            Self::Description(_) => FieldId::Description,
            Self::Tags(_) | Self::TagsRemove(_) => FieldId::Tags,
            Self::Accent(_) | Self::AccentCustom | Self::AccentCustomText(_) => FieldId::Accent,
            Self::Notes(_) => FieldId::Notes,
            Self::Folder(_) => FieldId::Folder,
            Self::Kind(_) => FieldId::Protocol,
            Self::ProtocolProfile(_) => FieldId::ProtocolProfile,
            Self::Inherit(field) => *field,
            Self::Host(_) => FieldId::Host,
            Self::Port(_) => FieldId::Port,
            Self::Credential(_) => FieldId::Credential,
            Self::Cleartext(_) => FieldId::CleartextCredential,
            Self::Jump(_) | Self::JumpKind(_) => FieldId::Jump,
            Self::Proxy(edit) => edit.field(),
            Self::Terminal(edit) => edit.field(),
            Self::TabTitle(edit) => edit.field(),
            Self::Protocol(edit) => edit.field(),
        }
    }
}

/// An edit that was refused because its field cannot be edited (locked by the administrator,
/// or the protocol of an existing session).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rejected(pub FieldId);

/// The editor's draft of one session.
#[derive(Clone, Debug)]
pub struct SessionForm {
    id: SessionId,
    is_new: bool,
    mode: EditorMode,
    general: GeneralForm,
    protocols: ProtocolForms,
    policy: FieldPolicy,
    /// The drafts as opened, to tell whether anything changed.
    initial: (GeneralForm, ProtocolForms),
    /// The stored session the drafts are written into to resolve them; none for a new session.
    base: Option<Session>,
    /// The profiles the session inherits from.
    parents: ParentProfiles,
    /// The draft's inherited values, in step with the last edit.
    resolution: Resolution,
    /// Whether the protocol was ever picked, which ends the switch to a local shell that
    /// committing a `localhost` host makes.
    protocol_chosen: bool,
    /// Whether the last commit switched a new session to a local shell by its `localhost` host.
    switched_to_local: bool,
}

impl SessionForm {
    /// A form for a new session, in `folder` when given.
    pub fn new_session(folder: Option<FolderId>, policy: FieldPolicy) -> Self {
        Self::build(
            SessionId::random(),
            true,
            EditorMode::Session,
            GeneralForm::new_session(folder),
            ProtocolForms::default(),
            policy,
            None,
        )
    }

    /// A form for a new session that starts as `session`: it keeps the id, is saved as a new
    /// record and leaves the folder to be picked.
    pub fn new_from(session: &Session, policy: FieldPolicy) -> Self {
        Self::build(
            session.id,
            true,
            EditorMode::Session,
            GeneralForm::prefilled(session),
            ProtocolForms::from_config(&session.protocol),
            policy,
            None,
        )
    }

    /// A form for editing `session`.
    pub fn from_session(session: &Session, policy: FieldPolicy) -> Self {
        Self::build(
            session.id,
            false,
            EditorMode::Session,
            GeneralForm::from_session(session),
            ProtocolForms::from_config(&session.protocol),
            policy,
            Some(session.clone()),
        )
    }

    pub(super) fn build(
        id: SessionId,
        is_new: bool,
        mode: EditorMode,
        general: GeneralForm,
        protocols: ProtocolForms,
        policy: FieldPolicy,
        base: Option<Session>,
    ) -> Self {
        let policy = policy.in_mode(mode);
        let parents = Self::over_policy(mode, &policy, &ParentProfiles::default());
        let resolution = Resolution::of(&parents, &blank_record(id, general.protocol));
        let mut form = Self {
            id,
            is_new,
            mode,
            initial: (general.clone(), protocols.clone()),
            general,
            protocols,
            policy,
            base,
            parents,
            resolution,
            protocol_chosen: false,
            switched_to_local: false,
        };
        form.refresh();
        form
    }

    pub fn id(&self) -> SessionId {
        self.id
    }

    pub fn is_new(&self) -> bool {
        self.is_new
    }

    pub fn mode(&self) -> EditorMode {
        self.mode
    }

    pub fn general(&self) -> &GeneralForm {
        &self.general
    }

    pub fn protocols(&self) -> &ProtocolForms {
        &self.protocols
    }

    pub fn kind(&self) -> ProtocolKind {
        self.general.protocol
    }

    /// Whether the last edit switched this new session to a local shell because its host is
    /// `localhost`; the General tab says so until the next edit.
    pub fn switched_to_local(&self) -> bool {
        self.switched_to_local
    }

    /// Whether the administrator leaves local shell sessions on.
    pub fn local_shells_allowed(&self) -> bool {
        self.policy.local_shells_allowed()
    }

    /// The most terminal history lines the administrator allows.
    pub fn scrollback_cap(&self) -> Option<u32> {
        self.policy.scrollback_cap()
    }

    /// Whether an existing local shell session is shown read-only because the administrator
    /// turned local shells off.
    pub fn local_shell_locked(&self) -> bool {
        self.mode == EditorMode::Session
            && !self.is_new
            && self.kind() == ProtocolKind::LocalShell
            && !self.local_shells_allowed()
    }

    /// Sets the protocol without the checks of [`SessionForm::edit`], for a bulk edit's scratch
    /// form, which mirrors the selection. Like a pick, it ends the switch by host.
    pub(super) fn choose_kind(&mut self, kind: ProtocolKind) {
        self.apply_edit(Edit::Kind(kind));
        self.refresh();
    }

    /// Whether the editor draws a row for `field` at all, whatever the selection: a profile has
    /// none for a host, a local shell has no keepalive, and only SSH and Telnet have word
    /// delimiters.
    pub fn shows(&self, field: FieldId) -> bool {
        !self.mode.hides(field)
            && (field != FieldId::TerminalKeepalive || TerminalForm::has_keepalive(self.kind()))
            && (field != FieldId::TerminalWordDelimiters
                || TerminalForm::has_word_delimiters(self.kind()))
    }

    /// The draft's inherited values and where they come from.
    pub fn resolution(&self) -> &Resolution {
        &self.resolution
    }

    /// Takes the profiles the session inherits from and resolves the draft against them, over
    /// the admin policy baseline as a connect does.
    pub fn set_parents(&mut self, parents: ParentProfiles) {
        self.parents = Self::over_policy(self.mode, &self.policy, &parents);
        self.refresh();
    }

    /// What a form in `mode` inherits from: the profiles `parents` and the policy baseline; a
    /// profile mode form has no profile above it, only the baseline.
    fn over_policy(
        mode: EditorMode,
        policy: &FieldPolicy,
        parents: &ParentProfiles,
    ) -> ParentProfiles {
        match mode {
            EditorMode::Session => parents.with_policy(policy.baseline()),
            EditorMode::Profile => ParentProfiles::policy_only(policy.baseline()),
        }
    }

    /// The draft as a session: the stored one (or a blank one) with every editable field written.
    pub(super) fn draft(&self) -> Session {
        match &self.base {
            Some(base) => {
                let mut session = base.clone();
                self.apply_to(&mut session);
                session
            }
            None => self.new_session_record(),
        }
    }

    /// Resolves the draft again.
    fn refresh(&mut self) {
        self.resolution = Resolution::of(&self.parents, &self.draft());
    }

    /// Both drafts, for a bulk edit that copies fields over from another form. This skips the
    /// lock check of [`SessionForm::edit`]; [`SessionForm::apply_to`] still writes no locked
    /// field.
    pub(super) fn drafts_mut(&mut self) -> (&mut GeneralForm, &mut ProtocolForms) {
        (&mut self.general, &mut self.protocols)
    }

    /// Whether anything differs from what the form was opened with.
    pub fn is_dirty(&self) -> bool {
        self.general != self.initial.0 || self.protocols != self.initial.1
    }

    /// Whether `field` can be edited. The protocol of a profile is fixed (a profile serves one
    /// protocol), which shows as [`RowState::Fixed`].
    pub fn field_state(&self, field: FieldId) -> RowState {
        if self.policy.frozen {
            RowState::Fixed
        } else if !self.policy.allows(field) {
            RowState::AdminLocked
        } else if field == FieldId::Protocol && self.mode == EditorMode::Profile {
            RowState::Fixed
        } else if self.local_shell_locked() {
            RowState::AdminLocked
        } else {
            RowState::Editable
        }
    }

    /// Applies an edit unless its field cannot be edited. A new session cannot be given the
    /// local shell protocol while local shells are turned off.
    pub fn edit(&mut self, edit: Edit) -> Result<(), Rejected> {
        let field = edit.field();
        if self.field_state(field) != RowState::Editable
            || (edit == Edit::Kind(ProtocolKind::LocalShell) && !self.policy.local_shells_allowed())
        {
            return Err(Rejected(field));
        }
        self.switched_to_local = false;
        if let Edit::Kind(kind) = &edit
            && self.asks_before_switching(*kind)
        {
            self.general.switch_protocol(*kind);
            self.protocols = ProtocolForms::default();
        }
        self.apply_edit(edit);
        self.refresh();
        Ok(())
    }

    /// Whether picking `kind` changes the protocol of a saved session, which starts its
    /// protocol fields over (see [`GeneralForm::switch_protocol`]) and so is asked about first.
    pub fn asks_before_switching(&self, kind: ProtocolKind) -> bool {
        !self.is_new && self.mode == EditorMode::Session && kind != self.kind()
    }

    /// Whether picking `kind` would be applied: the protocol row is editable and local shells
    /// are on when `kind` is one.
    pub fn accepts_kind(&self, kind: ProtocolKind) -> bool {
        self.field_state(FieldId::Protocol) == RowState::Editable
            && (kind != ProtocolKind::LocalShell || self.policy.local_shells_allowed())
    }

    /// The protocol the session was opened with; none for a new session.
    pub(super) fn opened_kind(&self) -> Option<ProtocolKind> {
        self.base
            .as_ref()
            .map(|session| ProtocolKind::of(&session.protocol))
    }

    /// Whether committing the host draft switches this form to a local shell: a new session
    /// whose protocol was never picked and is still the default, with local shells allowed, and
    /// a host that is bare `localhost`. Existing sessions, profiles and bulk edits never switch.
    pub fn switches_to_local(&self) -> bool {
        self.is_new
            && self.mode == EditorMode::Session
            && !self.protocol_chosen
            && self.kind() == ProtocolKind::Ssh
            && self.policy.local_shells_allowed()
            && ProtocolConfig::is_local_shell_target(&self.general.host)
    }

    /// Commits the host draft (Enter in the host field, or Save): switches the form to a local
    /// shell when [`SessionForm::switches_to_local`] and returns whether it did. Typing alone
    /// never switches, so hosts that start with `localhost` can be typed.
    pub fn commit_host(&mut self) -> bool {
        if !self.switches_to_local() {
            return false;
        }
        self.general.set_protocol(ProtocolKind::LocalShell);
        self.switched_to_local = true;
        self.refresh();
        true
    }

    /// Takes the unit of `field` back to the value it inherits, without the lock check of
    /// [`SessionForm::edit`]: for a bulk edit, which checks it itself. [`SessionForm::apply_to`]
    /// still writes no locked field.
    pub(super) fn inherit_unit(&mut self, field: FieldId) {
        self.apply_edit(Edit::inherit(field));
    }

    /// Takes a unit back to the value it inherits.
    fn reset_unit(&mut self, field: FieldId) {
        match field {
            FieldId::TabTitle => self.general.tab_title.reset(),
            FieldId::Port | FieldId::Credential | FieldId::CleartextCredential | FieldId::Jump => {
                self.general.reset(field);
            }
            // The SSH tab resets these itself, as it does through `ProtocolEdit::Reset`.
            FieldId::Forwarding
            | FieldId::AgentForwarding
            | FieldId::X11
            | FieldId::SshSmartCardKey
            | FieldId::SshPortKnock
            | FieldId::SshProfile
            | FieldId::SshAlgorithms => self.protocols.edit(ProtocolEdit::Reset(field)),
            other => self.general.terminal.reset(other),
        }
    }

    fn apply_edit(&mut self, edit: Edit) {
        match edit {
            Edit::Name(value) => self.general.name = value,
            Edit::Description(value) => {
                self.general.description = value
                    .chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect();
            }
            Edit::Tags(change) => self.general.tags.apply(change, &TagRules),
            Edit::TagsRemove(_) => {}
            Edit::Accent(accent) => self.general.choose_accent(accent),
            Edit::AccentCustom => self.general.choose_custom_accent(),
            Edit::AccentCustomText(text) => self.general.type_accent_hex(text),
            Edit::Notes(value) => self.general.notes = value,
            Edit::Folder(folder) => self.general.folder = folder,
            Edit::Kind(kind) => {
                self.protocol_chosen = true;
                self.general.set_protocol(kind);
            }
            Edit::ProtocolProfile(profile) => self.general.protocol_profile = profile,
            Edit::Inherit(field) => self.reset_unit(field),
            Edit::Host(value) => self.general.host = value,
            Edit::Port(value) => self.general.port = Some(value),
            Edit::Credential(entry) => self.general.credential = CredentialUnit::chosen(entry),
            Edit::Cleartext(on) => self.general.cleartext = on,
            Edit::Jump(jump) => self.general.jump = jump,
            Edit::JumpKind(kind) => {
                let inherited = self.resolution.connect_through().map(|unit| unit.value);
                self.general.set_jump_kind(kind, inherited.as_ref());
            }
            Edit::Proxy(edit) => self.general.jump.edit_proxy(edit),
            Edit::Terminal(edit) => self.general.terminal.edit(edit),
            Edit::TabTitle(edit) => self.general.tab_title.edit(edit),
            Edit::Protocol(edit) => self.protocols.edit(edit),
        }
    }

    /// Everything wrong with the form, in tab and field order: the General tab first.
    pub fn validate(&self, refs: &dyn References) -> Vec<FormError> {
        let mut errors = self.general.validate(self.id, &self.policy, refs);
        errors.extend(self.general.terminal.validate(self.kind(), &self.policy));
        errors.extend(self.protocols.validate(self.kind(), &self.policy));
        if self.gateway_with_jump() {
            errors.push(FormError::new(
                FieldId::RdpGateway,
                ErrorKind::RdpGatewayWithJump,
            ));
        }
        errors
    }

    /// Whether a session sets a custom RD Gateway and itself connects through a jump host or
    /// proxy, which a connect refuses. A profile is checked when a session connects.
    fn gateway_with_jump(&self) -> bool {
        self.mode == EditorMode::Session
            && self.kind() == ProtocolKind::Rdp
            && self.policy.allows(FieldId::RdpGateway)
            && self.protocols.rdp.gateway.is_custom()
            && self
                .general
                .jump
                .kind()
                .is_some_and(|kind| kind != JumpKind::Direct)
    }

    /// Writes the form into `session` (an existing session, or one made by
    /// [`SessionForm::new_session_record`]). Only fields the form holds and the policy allows
    /// are written; everything else stays as it is in `session`.
    pub fn apply_to(&self, session: &mut Session) {
        if ProtocolKind::of(&session.protocol) != self.kind() {
            session.protocol = blank_config(self.kind());
            session.protocol_profile = None;
            session.terminal = TerminalSettings {
                scripts_read_blocked: session.terminal.scripts_read_blocked,
                ..TerminalSettings::default()
            };
        }
        self.general.apply(session, &self.policy);
        self.protocols.apply(&mut session.protocol, &self.policy);
    }

    /// Writes the form into `stored`, the session as the store holds it now. A unit the user
    /// left as opened keeps what is stored, so a value another writer changed while the editor
    /// was open (the paste review's "ask again") is not undone by the save.
    pub fn apply_to_stored(&self, stored: &mut Session) {
        let paste = stored.terminal.confirm_multiline_paste;
        self.apply_to(stored);
        if self.paste_question_untouched() {
            stored.terminal.confirm_multiline_paste = paste;
        }
    }

    /// Whether the multi-line paste question is as the form was opened with it.
    pub(super) fn paste_question_untouched(&self) -> bool {
        let paste = |form: &GeneralForm| form.terminal.settings().confirm_multiline_paste;
        paste(&self.general) == paste(&self.initial.0)
    }

    /// The session a new form creates; validate first. A form without a folder makes a top-level
    /// session.
    pub fn new_session_record(&self) -> Session {
        let mut session = Session {
            folder: self.general.folder,
            ..blank_record(self.id, self.kind())
        };
        self.apply_to(&mut session);
        session
    }
}

/// A session of `kind` that sets nothing yet.
pub(super) fn blank_record(id: SessionId, kind: ProtocolKind) -> Session {
    Session {
        accent: None,
        id,
        name: String::new(),
        folder: None,
        tags: Vec::new(),
        protocol: blank_config(kind),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{ProtocolConfig, SshAuthMethod, SshConfigProfileId};

    use super::super::protocol_tabs::{SerialEdit, SshEdit, TelnetEdit};
    use super::*;

    struct Refs(FolderId);

    impl References for Refs {
        fn has_folder(&self, id: FolderId) -> bool {
            id == self.0
        }
        fn has_session(&self, _: SessionId) -> bool {
            false
        }
    }

    fn filled(folder: FolderId) -> SessionForm {
        let mut form = SessionForm::new_session(Some(folder), FieldPolicy::default());
        form.edit(Edit::Name("core".to_owned())).expect("name");
        form.edit(Edit::Host("10.0.0.1".to_owned())).expect("host");
        form
    }

    #[test]
    fn a_new_form_is_clean_until_something_is_edited() {
        let mut form = SessionForm::new_session(None, FieldPolicy::default());
        assert!(!form.is_dirty());

        form.edit(Edit::Name("x".to_owned())).expect("edit");
        assert!(form.is_dirty());

        form.edit(Edit::Name(String::new())).expect("edit back");
        assert!(!form.is_dirty(), "putting the value back is not a change");
    }

    #[test]
    fn editing_the_description_or_notes_makes_the_form_dirty_and_putting_it_back_clears_it() {
        let session = filled(FolderId::random()).new_session_record();
        let mut form = SessionForm::from_session(&session, FieldPolicy::default());
        assert!(!form.is_dirty());

        form.edit(Edit::Notes("line one\nline two".to_owned()))
            .expect("notes");
        assert!(form.is_dirty());
        form.edit(Edit::Notes(String::new())).expect("notes back");
        assert!(!form.is_dirty());

        form.edit(Edit::Description("Core switch".to_owned()))
            .expect("description");
        assert!(form.is_dirty());
    }

    #[test]
    fn a_description_never_holds_a_line_break() {
        let mut form = filled(FolderId::random());

        form.edit(Edit::Description("rack 4\r\nspare".to_owned()))
            .expect("description");

        assert_eq!(form.general().description, "rack 4  spare");
    }

    #[test]
    fn the_description_and_notes_reach_a_new_session_record() {
        let mut form = filled(FolderId::random());
        form.edit(Edit::Description(" Core switch ".to_owned()))
            .expect("description");
        form.edit(Edit::Notes("Rack 4\nsecond line".to_owned()))
            .expect("notes");

        let session = form.new_session_record();

        assert_eq!(session.description, "Core switch");
        assert_eq!(session.notes, "Rack 4\nsecond line");
    }

    #[test]
    fn a_form_missing_its_name_and_host_does_not_validate() {
        let folder = FolderId::random();
        let form = SessionForm::new_session(Some(folder), FieldPolicy::default());

        let fields: Vec<FieldId> = form
            .validate(&Refs(folder))
            .iter()
            .map(|e| e.field)
            .collect();

        assert_eq!(fields, vec![FieldId::Name, FieldId::Host]);
    }

    #[test]
    fn the_general_tab_is_reported_before_the_protocol_tab() {
        let folder = FolderId::random();
        let mut form = SessionForm::new_session(Some(folder), FieldPolicy::default());
        form.edit(Edit::Kind(ProtocolKind::Serial)).expect("kind");

        let fields: Vec<FieldId> = form
            .validate(&Refs(folder))
            .iter()
            .map(|e| e.field)
            .collect();

        assert_eq!(fields, vec![FieldId::Name, FieldId::SerialDevice]);
    }

    #[test]
    fn a_locked_field_refuses_edits_and_stays_out_of_the_saved_session() {
        let folder = FolderId::random();
        let mut form =
            SessionForm::new_session(Some(folder), FieldPolicy::locking([FieldId::Host]));
        assert_eq!(form.field_state(FieldId::Host), RowState::AdminLocked);
        assert_eq!(form.field_state(FieldId::Name), RowState::Editable);

        let refused = form.edit(Edit::Host("evil.example".to_owned()));
        form.edit(Edit::Name("core".to_owned())).expect("name");
        let session = form.new_session_record();

        assert_eq!(refused, Err(Rejected(FieldId::Host)));
        assert_eq!(form.general().host, "", "the draft did not change");
        assert_eq!(session.name, "core");
        let ProtocolConfig::Ssh(config) = &session.protocol else {
            panic!("ssh config");
        };
        assert_eq!(config.host, "", "the locked field is not in the payload");
    }

    #[test]
    fn the_admin_proxy_lock_locks_the_jump_host() {
        let policy = FieldPolicy::from_settings(
            &LockedFields {
                proxy: true,
                ..LockedFields::default()
            },
            SessionLogPolicy::unrestricted(),
        );

        assert!(!policy.allows(FieldId::Jump));
        assert!(policy.allows(FieldId::Host));
        let open =
            FieldPolicy::from_settings(&LockedFields::default(), SessionLogPolicy::unrestricted());
        assert!(open.allows(FieldId::Jump));
    }

    #[test]
    fn the_protocol_of_a_profile_is_fixed_and_that_of_a_saved_session_is_not() {
        let profile = transitus_core::model::SshProtocolProfile::empty("Lab".to_owned());
        let mut profile_form = SessionForm::for_profile(&profile, FieldPolicy::default());
        assert_eq!(profile_form.field_state(FieldId::Protocol), RowState::Fixed);

        let refused = profile_form.edit(Edit::Kind(ProtocolKind::Telnet));

        assert_eq!(refused, Err(Rejected(FieldId::Protocol)));
        assert_eq!(profile_form.kind(), ProtocolKind::Ssh);

        let session = filled(FolderId::random()).new_session_record();
        let mut form = SessionForm::from_session(&session, FieldPolicy::default());
        assert_eq!(form.field_state(FieldId::Protocol), RowState::Editable);
        form.edit(Edit::Kind(ProtocolKind::Telnet)).expect("telnet");
        assert_eq!(form.kind(), ProtocolKind::Telnet);
    }

    #[test]
    fn switching_a_saved_session_starts_every_protocol_field_over_but_a_new_one_keeps_them() {
        let mut saved = SessionForm::from_session(
            &filled(FolderId::random()).new_session_record(),
            FieldPolicy::default(),
        );
        saved.edit(Edit::Port("2222".to_owned())).expect("port");
        saved
            .edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Auth(
                SshAuthMethod::Agent,
            ))))
            .expect("auth");
        saved
            .edit(Edit::Terminal(TerminalEdit::WordDelimiters("|".to_owned())))
            .expect("delimiters");
        saved
            .edit(Edit::Kind(ProtocolKind::Telnet))
            .expect("telnet");
        assert_eq!(saved.general().port, None);
        assert_eq!(saved.general().terminal.word_delimiters(), None);
        assert_eq!(saved.protocols(), &ProtocolForms::default());
        saved.edit(Edit::Kind(ProtocolKind::Ssh)).expect("ssh");
        assert_eq!(
            saved.protocols(),
            &ProtocolForms::default(),
            "going back does not bring the old values back"
        );

        let mut new = filled(FolderId::random());
        new.edit(Edit::Port("2222".to_owned())).expect("port");
        new.edit(Edit::Kind(ProtocolKind::Telnet)).expect("telnet");
        assert_eq!(new.general().port.as_deref(), Some("2222"));
    }

    #[test]
    fn switching_the_protocol_and_back_keeps_every_entered_value() {
        let folder = FolderId::random();
        let mut form = filled(folder);
        form.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Auth(
            SshAuthMethod::Agent,
        ))))
        .expect("auth");
        form.edit(Edit::Kind(ProtocolKind::Serial)).expect("serial");
        form.edit(Edit::Protocol(ProtocolEdit::Serial(SerialEdit::Device(
            "COM7".to_owned(),
        ))))
        .expect("device");
        form.edit(Edit::Kind(ProtocolKind::Telnet)).expect("telnet");
        form.edit(Edit::Protocol(ProtocolEdit::Telnet(
            TelnetEdit::TerminalType("vt100".to_owned()),
        )))
        .expect("terminal type");

        form.edit(Edit::Kind(ProtocolKind::Ssh)).expect("ssh again");

        assert_eq!(form.general().name, "core");
        assert_eq!(form.general().host, "10.0.0.1");
        assert_eq!(form.protocols().ssh.auth_method, SshAuthMethod::Agent);
        assert_eq!(form.protocols().serial.device, "COM7");
        assert_eq!(form.protocols().telnet.terminal_type, "vt100");
    }

    #[test]
    fn a_new_session_record_holds_the_general_and_protocol_fields() {
        let folder = FolderId::random();
        let mut form = filled(folder);
        form.edit(Edit::Port("2222".to_owned())).expect("port");
        let profile = SshConfigProfileId::random();
        form.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Profile(Some(
            profile,
        )))))
        .expect("profile");

        let session = form.new_session_record();

        assert_eq!(session.id, form.id());
        assert_eq!(session.folder, Some(folder));
        assert_eq!(session.name, "core");
        let ProtocolConfig::Ssh(config) = &session.protocol else {
            panic!("ssh config");
        };
        assert_eq!(config.host, "10.0.0.1");
        assert_eq!(config.port, Some(2222));
        assert_eq!(config.algorithm_profile, Some(profile));
    }

    #[test]
    fn choosing_use_default_for_a_profile_stores_no_override() {
        let folder = FolderId::random();
        let mut form = filled(folder);
        let profile = SshConfigProfileId::random();
        form.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Profile(Some(
            profile,
        )))))
        .expect("profile");
        let mut session = form.new_session_record();
        assert_eq!(ssh_profile(&session), Some(profile));

        let mut form = SessionForm::from_session(&session, FieldPolicy::default());
        form.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Profile(None))))
            .expect("use default");
        form.apply_to(&mut session);

        assert_eq!(ssh_profile(&session), None);
    }

    #[test]
    fn the_ftp_port_follows_the_security_while_inherited_and_a_typed_port_wins() {
        use transitus_core::model::FtpSecurity;

        use super::super::protocol_tabs::FtpEdit;

        let security = |form: &mut SessionForm, value| {
            form.edit(Edit::Protocol(ProtocolEdit::Ftp(FtpEdit::Security(value))))
                .expect("security");
        };
        let port = |form: &SessionForm| form.resolution().port().expect("a port").value;
        let mut form = filled(FolderId::random());
        form.edit(Edit::Kind(ProtocolKind::Ftp)).expect("ftp");
        assert_eq!(form.general().port, None, "inherited");

        security(&mut form, FtpSecurity::ImplicitTls);
        assert_eq!(port(&form), 990);
        security(&mut form, FtpSecurity::Plain);
        assert_eq!(port(&form), 21);
        let session = form.new_session_record();
        let ProtocolConfig::Ftp(config) = &session.protocol else {
            panic!("ftp config");
        };
        assert_eq!(config.port, None, "an inherited port is not stored");

        form.edit(Edit::Port("2121".to_owned())).expect("port");
        security(&mut form, FtpSecurity::ImplicitTls);
        assert_eq!(port(&form), 2121, "a typed port stays");

        let session = form.new_session_record();
        let ProtocolConfig::Ftp(config) = &session.protocol else {
            panic!("ftp config");
        };
        assert_eq!(
            (config.host.as_str(), config.port, config.security),
            ("10.0.0.1", Some(2121), Some(FtpSecurity::ImplicitTls))
        );
        assert_eq!(session.protocol.kind_label(), "FTPS");
    }

    #[test]
    fn a_new_sftp_or_scp_session_is_stored_with_the_ssh_connection_settings() {
        for (kind, label) in [(ProtocolKind::Sftp, "SFTP"), (ProtocolKind::Scp, "SCP")] {
            let mut form = filled(FolderId::random());
            form.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Auth(
                SshAuthMethod::Agent,
            ))))
            .expect("auth");
            form.edit(Edit::Kind(kind)).expect("kind");

            let session = form.new_session_record();

            assert_eq!(session.protocol.kind_label(), label);
            let config = session.protocol.ssh().expect("ssh settings");
            assert_eq!((config.host.as_str(), config.port), ("10.0.0.1", None));
            assert_eq!(config.auth_method, Some(SshAuthMethod::Agent));
            assert_eq!(session.terminal, TerminalSettings::default());
        }
    }

    fn ssh_profile(session: &Session) -> Option<SshConfigProfileId> {
        match &session.protocol {
            ProtocolConfig::Ssh(config) => config.algorithm_profile,
            other => panic!("expected ssh, found {other:?}"),
        }
    }
}

#[cfg(test)]
mod v1_tests {
    use std::path::Path;

    use super::*;

    const STEMS: [&str; 24] = [
        "ssh-full",
        "ssh-agent-only",
        "ssh-minimal",
        "sftp",
        "scp",
        "telnet",
        "telnet-xterm",
        "serial",
        "rdp",
        "vnc",
        "ftp-plain",
        "ftp-explicit",
        "ftp-implicit",
        "ftp-implicit-no-port",
        "rdp-default",
        "rdp-shares",
        "vnc-default",
        "vnc-security-none",
        "vnc-security-vncauth",
        "vnc-security-tight",
        "vnc-security-ra2",
        "vnc-security-ard",
        "telnet-socks",
        "ssh-blank-user",
    ];

    /// A frozen session file of the shape the build before schema 2 wrote, and the session it
    /// holds.
    fn v1_fixture(stem: &str) -> (String, Session) {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../transitus-core/tests/fixtures/sessions_v1");
        let text = std::fs::read_to_string(dir.join(format!("{stem}.toml"))).expect("fixture");
        let session = toml::from_str(&text).expect("a v1 session");
        (text, session)
    }

    fn file(session: &Session) -> String {
        toml::to_string_pretty(session).expect("toml")
    }

    /// The form changes nothing it was not asked to: an untouched v1 session saves the values
    /// it was read with, each still set on the session.
    #[test]
    fn saving_an_untouched_v1_session_keeps_every_value() {
        for stem in STEMS {
            let (_, session) = v1_fixture(stem);
            let form = SessionForm::from_session(&session, FieldPolicy::default());
            let mut saved = session.clone();
            form.apply_to(&mut saved);
            assert_eq!(saved, session, "{stem}");
            let text = file(&saved);
            assert_eq!(text, file(&session), "{stem}");
            assert_eq!(
                toml::from_str::<Session>(&text).expect("reads back"),
                session,
                "{stem}"
            );
        }
    }
}
