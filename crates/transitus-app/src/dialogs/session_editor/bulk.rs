//! Bulk properties: one edit applied to several saved sessions. Plain data, no iced.
//!
//! [`BulkForm`] keeps a scratch [`SessionForm`] that holds what the user typed, and the fields
//! the user changed, each [`BulkChange::Set`] to the typed value or [`BulkChange::Inherit`]
//! (removed from every session, so it is inherited again). A field nobody changed is "unchanged":
//! it is shown as [`strings::BULK_UNCHANGED`] and every session keeps its own value. Saving builds
//! each stored session's form, copies the changed fields over from the scratch form, validates and
//! writes. Copying the field's draft (rather than replaying the edits) makes a list such as the
//! port forwards replace each session's list instead of editing rows by position. A unit that
//! is reset to inherited is reset in each session's form, the algorithm profile and the inline set
//! together.
//!
//! The name, the notes and the protocol are never bulk fields: names are unique among siblings,
//! notes belong to one session and the protocol of a saved session is fixed. A General field is
//! offered when every selected protocol has it, a protocol tab field only when all sessions
//! share that protocol, and so is the protocol profile.

use std::collections::{HashMap, HashSet};

use transitus_core::model::{Session, SessionId};
use transitus_core::profiles::ProtocolProfileSet;
use transitus_core::settings::LockedSessionField;

use super::form::{Edit, ErrorKind, FieldId, FieldPolicy, FormError, Rejected, SessionForm};
use super::protocol_tabs::{ProtocolEdit, ProtocolKind, RdpEdit};
use super::store::{EditorError, References};
use super::tab_title::TabTitleEdit;
use super::tags_tab::TagRules;
use super::terminal::{TerminalEdit, TerminalForm};
use super::terminal_typography::TypographyNumber;
use crate::settings_screen::RowState;
use crate::strings;
use crate::widgets::list_editor::ListEditor;

/// What a bulk edit does to one field of every selected session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BulkChange {
    /// Writes the value typed in the scratch form.
    Set,
    /// Removes the value, so the session inherits it.
    Inherit,
}

/// The draft of a bulk edit over the selected sessions as they were opened.
#[derive(Clone, Debug)]
pub struct BulkForm {
    sessions: Vec<Session>,
    /// The protocols among the sessions, in [`ProtocolKind::ALL`] order.
    kinds: Vec<ProtocolKind>,
    policy: FieldPolicy,
    /// Holds the values typed; only the changed fields are read from it.
    scratch: SessionForm,
    changes: HashMap<FieldId, BulkChange>,
    /// The tags to remove from every session; the scratch form's list holds the tags to add.
    tags_remove: ListEditor,
    /// How many selected folders the sessions came from; 0 when none were selected.
    folders: usize,
}

/// What a bulk save did. Each session is written on its own, so a failed write leaves the
/// sessions already written saved.
#[derive(Debug, Default)]
pub struct BulkResult {
    pub saved: Vec<SessionId>,
    /// Sessions that already held the values, so they were not written.
    pub unchanged: Vec<SessionId>,
    pub failed: Vec<(SessionId, EditorError)>,
}

impl BulkResult {
    pub fn message(&self) -> String {
        strings::bulk_result(
            self.saved.len(),
            self.unchanged.len(),
            self.failed
                .first()
                .map(|(_, error)| (self.failed.len(), error)),
        )
    }
}

impl BulkForm {
    pub fn from_sessions(sessions: &[Session], policy: FieldPolicy) -> Self {
        let kinds = kinds_of(sessions);
        let mut scratch = SessionForm::new_session(None, policy.clone());
        if let Some(&kind) = kinds.first() {
            // The scratch form is new, so its protocol can still change.
            scratch.choose_kind(kind);
        }
        Self {
            sessions: sessions.to_vec(),
            kinds,
            policy,
            scratch,
            changes: HashMap::new(),
            tags_remove: ListEditor::default(),
            folders: 0,
        }
    }

    /// The window title.
    pub fn title(&self) -> String {
        strings::bulk_title(self.sessions.len())
    }

    /// Records how many selected folders the sessions came from.
    pub fn set_folders(&mut self, folders: usize) {
        self.folders = folders;
    }

    /// What the selection covers when folders were selected: the sessions still edited and the
    /// folders they came from. `None` when the sessions were selected themselves.
    pub fn scope(&self) -> Option<String> {
        (self.folders > 0).then(|| strings::bulk_scope(self.sessions.len(), self.folders))
    }

    pub fn kinds(&self) -> &[ProtocolKind] {
        &self.kinds
    }

    /// The name of selected session `id`, as it was when the form was opened.
    pub fn name_of(&self, id: SessionId) -> Option<&str> {
        self.sessions
            .iter()
            .find(|session| session.id == id)
            .map(|session| session.name.as_str())
    }

    /// Drops `id` from the selection, for a session deleted elsewhere; the name it had.
    /// Fields that no longer apply to the rest (the protocol tab, when the odd one out left)
    /// are left unchanged again.
    pub fn remove(&mut self, id: SessionId) -> Option<String> {
        let at = self.sessions.iter().position(|session| session.id == id)?;
        let name = self.sessions.remove(at).name;
        self.kinds = kinds_of(&self.sessions);
        if let Some(&kind) = self.kinds.first()
            && !self.kinds.contains(&self.scratch.kind())
        {
            // The scratch form is new, so its protocol can still change.
            self.scratch.choose_kind(kind);
        }
        let applies: HashSet<FieldId> = self
            .changes
            .keys()
            .copied()
            .filter(|&field| self.applies_to_all(field))
            .collect();
        self.changes.retain(|field, _| applies.contains(field));
        Some(name)
    }

    /// The values typed so far; the view shows them for touched fields only.
    pub fn scratch(&self) -> &SessionForm {
        &self.scratch
    }

    /// What the edit does to `field`; `None` while it is left unchanged.
    pub fn change_of(&self, field: FieldId) -> Option<BulkChange> {
        self.changes.get(&group(field)).copied()
    }

    /// Whether the edit sets or resets `field`.
    pub fn is_touched(&self, field: FieldId) -> bool {
        self.change_of(field).is_some()
    }

    /// Whether the edit writes the typed value of `field`.
    pub fn is_set(&self, field: FieldId) -> bool {
        self.change_of(field) == Some(BulkChange::Set)
    }

    /// Whether the edit resets `field` to inherited.
    pub fn inherits(&self, field: FieldId) -> bool {
        self.change_of(field) == Some(BulkChange::Inherit)
    }

    pub fn is_dirty(&self) -> bool {
        !self.changes.is_empty()
    }

    /// The placeholder of an untouched field.
    pub fn placeholder(&self, field: FieldId) -> Option<&'static str> {
        (!self.is_touched(field)).then_some(strings::BULK_UNCHANGED)
    }

    /// Whether `field` is a unit the edit can reset to inherited, which its row offers. The
    /// algorithm profile and the inline set are one unit, reset from the profile row.
    pub fn offers_inherit(&self, field: FieldId) -> bool {
        field != FieldId::SshAlgorithms
            && Self::inheritable(group(field))
            && self.applies_to_all(field)
            && self.scratch.field_state(field) == RowState::Editable
    }

    /// The fields that are inheritable units: those of the connection, the terminal, the tab
    /// text and the protocol tabs.
    fn inheritable(field: FieldId) -> bool {
        matches!(
            field,
            FieldId::Port
                | FieldId::Credential
                | FieldId::Jump
                | FieldId::TerminalColor
                | FieldId::TerminalHighlight
                | FieldId::TerminalKeepalive
                | FieldId::SessionLogging
                | FieldId::TerminalCursorBlink
                | FieldId::TerminalScrollback
                | FieldId::TerminalTextBlink
                | FieldId::TerminalFontFamily
                | FieldId::TerminalFontSize
                | FieldId::TerminalLineHeight
                | FieldId::TerminalLetterSpacing
                | FieldId::TerminalBoldIsBright
                | FieldId::TerminalBoldWeight
                | FieldId::TabTitle
                | FieldId::Forwarding
                | FieldId::X11
                | FieldId::SshProfile
                | FieldId::SshAlgorithms
                | FieldId::SshSmartCardKey
                | FieldId::SshPortKnock
        ) || ProtocolEdit::reset(field).is_some()
    }

    /// Whether `field` can be edited for the whole selection.
    pub fn applies_to_all(&self, field: FieldId) -> bool {
        let every = |has: fn(ProtocolKind) -> bool| self.kinds.iter().all(|&kind| has(kind));
        let only = |kind: ProtocolKind| self.kinds == [kind];
        match field {
            FieldId::Name
            | FieldId::Notes
            | FieldId::Protocol
            | FieldId::TerminalCopyOnSelect
            | FieldId::TerminalConfirmPaste
            | FieldId::TerminalAlternateScroll
            | FieldId::TerminalWordDelimiters
            | FieldId::ForwardBinds
            | FieldId::CleartextCredential => false,
            FieldId::Accent
            | FieldId::Description
            | FieldId::Tags
            | FieldId::Folder
            | FieldId::TabTitle
            | FieldId::TabTitleTemplate => true,
            FieldId::Credential => every(ProtocolKind::has_credential),
            // One protocol, so there is one list of profiles to pick from.
            FieldId::ProtocolProfile => self.kinds.len() == 1,
            FieldId::Host
            | FieldId::Port
            | FieldId::Jump
            | FieldId::JumpSession
            | FieldId::ProxyHost
            | FieldId::ProxyPort
            | FieldId::ProxyUser
            | FieldId::ProxyCredential
            | FieldId::ProxyVersion => every(ProtocolKind::is_network),
            FieldId::ConnectTimeout | FieldId::ConnectAttempts => every(ProtocolKind::is_network),
            FieldId::TerminalKeepalive => every(TerminalForm::has_keepalive),
            FieldId::TerminalColor
            | FieldId::TerminalHighlight
            | FieldId::SessionLogging
            | FieldId::TerminalCursorBlink
            | FieldId::TerminalScrollback
            | FieldId::TerminalTextBlink
            | FieldId::TerminalFontFamily
            | FieldId::TerminalFontSize
            | FieldId::TerminalLineHeight
            | FieldId::TerminalLetterSpacing
            | FieldId::TerminalBoldIsBright
            | FieldId::TerminalBoldWeight
            | FieldId::TerminalScriptsRead => every(TerminalForm::applies_to),
            FieldId::SshUsername
            | FieldId::SshAuthMethod
            | FieldId::SshProfile
            | FieldId::SshAlgorithms
            | FieldId::SshDelegation
            | FieldId::SshSmartCardKey
            | FieldId::SshPortKnock => {
                matches!(self.kinds.as_slice(), [kind] if kind.uses_ssh())
            }
            FieldId::Forwarding
            | FieldId::AgentForwarding
            | FieldId::X11
            | FieldId::SshTransferMode => only(ProtocolKind::Ssh),
            FieldId::FtpSecurity | FieldId::FtpUsername | FieldId::FtpPassive => {
                only(ProtocolKind::Ftp)
            }
            FieldId::TelnetTerminalType => only(ProtocolKind::Telnet),
            FieldId::SerialDevice
            | FieldId::SerialBaudRate
            | FieldId::SerialDataBits
            | FieldId::SerialParity
            | FieldId::SerialStopBits
            | FieldId::SerialFlowControl => only(ProtocolKind::Serial),
            FieldId::VncSecurity
            | FieldId::VncUsername
            | FieldId::VncPlaintext
            | FieldId::VncViewOnly
            | FieldId::VncScale
            | FieldId::VncClipboard
            | FieldId::VncActionBar => only(ProtocolKind::Vnc),
            FieldId::RdpNla
            | FieldId::RdpScale
            | FieldId::RdpMonitors
            | FieldId::RdpClipboard
            | FieldId::RdpDrive
            | FieldId::RdpDriveReadOnly
            | FieldId::RdpSmartCard
            | FieldId::RdpSmartCardSignIn
            | FieldId::RdpWebAuthn
            | FieldId::RdpWebAuthnPrompt
            | FieldId::RdpAudioOutput
            | FieldId::RdpH264
            | FieldId::RdpActionBar
            | FieldId::RdpActionBarPosition
            | FieldId::RdpGateway
            | FieldId::RdpGatewayHost
            | FieldId::RdpGatewayPort
            | FieldId::RdpGatewaySignIn
            | FieldId::RdpGatewayUsage
            | FieldId::RdpGatewayTransport
            | FieldId::RdpGatewayVault => only(ProtocolKind::Rdp),
        }
    }

    /// Applies an edit to the scratch form and records what it does to its field: sets it, or
    /// for an edit that takes a unit back to inheriting, resets it. Refused when the field does
    /// not apply to the whole selection or is locked, and a reset of a field that is no unit.
    pub fn edit(&mut self, edit: Edit) -> Result<(), Rejected> {
        let field = edit.field();
        if !self.applies_to_all(field) {
            return Err(Rejected(field));
        }
        let change = match &edit {
            _ if edit.inherited_field().is_some() => {
                if !Self::inheritable(group(field)) {
                    return Err(Rejected(field));
                }
                Some(BulkChange::Inherit)
            }
            // Until the hop is a proxy, a proxy field edit changes nothing.
            Edit::Proxy(_) if self.scratch.general().jump.proxy().is_none() => None,
            // Accepting the drive warning goes with the drive change it accepts.
            Edit::Protocol(ProtocolEdit::Rdp(RdpEdit::DriveAccepted(_))) => None,
            _ => Some(BulkChange::Set),
        };
        if let Edit::TagsRemove(list_edit) = edit {
            if self.scratch.field_state(field) != RowState::Editable {
                return Err(Rejected(field));
            }
            self.tags_remove.apply(list_edit, &TagRules);
        } else {
            self.scratch.edit(edit)?;
        }
        if field == FieldId::Tags {
            // Two empty lists change nothing, so the field is unchanged again.
            if self.scratch.general().tags.is_empty() && self.tags_remove.is_empty() {
                self.changes.remove(&FieldId::Tags);
                return Ok(());
            }
        }
        if let Some(change) = change {
            self.record(field, change);
        }
        Ok(())
    }

    /// The tags the edit removes from every session.
    pub fn tags_to_remove(&self) -> &ListEditor {
        &self.tags_remove
    }

    /// Notes `change` of `field`. Resetting a unit also settles the fields that belong to it: the
    /// tab text template, the drive's access and the smart card's sign-in go with their unit, and
    /// the algorithm profile and the inline set are reset together.
    fn record(&mut self, field: FieldId, change: BulkChange) {
        self.changes.insert(group(field), change);
        if change == BulkChange::Set {
            return;
        }
        match field {
            FieldId::TabTitle => self.changes.remove(&FieldId::TabTitleTemplate),
            FieldId::RdpDrive => self.changes.remove(&FieldId::RdpDriveReadOnly),
            FieldId::RdpSmartCard => self.changes.remove(&FieldId::RdpSmartCardSignIn),
            FieldId::SshProfile => self.changes.insert(FieldId::SshAlgorithms, change),
            FieldId::SshAlgorithms => self.changes.insert(FieldId::SshProfile, change),
            _ => None,
        };
    }

    /// Makes `field` unchanged again.
    pub fn reset(&mut self, field: FieldId) {
        self.changes.remove(&group(field));
    }

    /// Marks `field` changed without an edit, for a field that is edited as a whole: the
    /// scratch form's value (the default one) is then what is saved, until the user edits it.
    pub fn touch(&mut self, field: FieldId) -> Result<(), Rejected> {
        if !self.applies_to_all(field) || self.scratch.field_state(field) != RowState::Editable {
            return Err(Rejected(field));
        }
        self.changes.insert(group(field), BulkChange::Set);
        Ok(())
    }

    /// What is wrong with the edits for the sessions as they were opened.
    pub fn validate(&self, refs: &dyn References) -> Vec<FormError> {
        self.prepare_all(&self.sessions, refs)
            .err()
            .unwrap_or_default()
    }

    /// The sessions and the protocol each had when the form was opened.
    pub fn targets(&self) -> impl Iterator<Item = (SessionId, ProtocolKind)> + '_ {
        self.sessions
            .iter()
            .map(|session| (session.id, ProtocolKind::of(&session.protocol)))
    }

    /// The locked feature `after` changes against `before`, both resolved with `profiles`. A unit
    /// reset to inherited, or another protocol profile, can bring in a locked feature that the
    /// policy refuses although no locked field was edited.
    pub fn locked_change(
        &self,
        profiles: &ProtocolProfileSet,
        before: &Session,
        after: &Session,
    ) -> Option<LockedSessionField> {
        self.policy
            .locked_change(&profiles.resolve(before), &profiles.resolve(after))
    }

    /// `stored` with the edits written into each, in order, or every problem the edits cause.
    /// A problem a stored session already had in a field nobody touched is not reported: the
    /// bulk edit did not cause it and cannot fix it.
    pub fn prepare_all(
        &self,
        stored: &[Session],
        refs: &dyn References,
    ) -> Result<Vec<Session>, Vec<FormError>> {
        let mut edited = Vec::with_capacity(stored.len());
        let mut errors: Vec<FormError> = Vec::new();
        for session in stored {
            match self.prepare(session, refs) {
                Ok(session) => edited.push(session),
                Err(found) => {
                    for error in found {
                        if !errors.contains(&error) {
                            errors.push(error);
                        }
                    }
                }
            }
        }
        if errors.is_empty() && Self::moved_into_clash(stored, &edited) {
            errors.push(FormError::new(FieldId::Folder, ErrorKind::NameTaken));
        }
        if errors.is_empty() {
            Ok(edited)
        } else {
            Err(errors)
        }
    }

    /// Whether two sessions of the save end up in one folder with the same name, ignoring case,
    /// where at least one of them is moved there. `prepare` checks each against the stored
    /// sessions; this covers the pairs inside the selection.
    fn moved_into_clash(stored: &[Session], edited: &[Session]) -> bool {
        let names: Vec<String> = edited.iter().map(|s| s.name.to_lowercase()).collect();
        (0..edited.len()).any(|a| {
            (a + 1..edited.len()).any(|b| {
                edited[a].folder == edited[b].folder
                    && names[a] == names[b]
                    && (stored[a].folder != edited[a].folder
                        || stored[b].folder != edited[b].folder)
            })
        })
    }

    fn prepare(&self, stored: &Session, refs: &dyn References) -> Result<Session, Vec<FormError>> {
        let opened = SessionForm::from_session(stored, self.policy.clone());
        let mut form = opened.clone();
        self.copy_touched(&mut form);
        let mut errors = form.validate(refs);
        if !errors.is_empty() {
            let known = opened.validate(refs);
            errors.retain(|error| self.is_touched(error.field) || !known.contains(error));
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let mut session = stored.clone();
        form.apply_to(&mut session);
        Ok(session)
    }

    /// Writes the changes into `form`: the units reset to inherited first, then the draft of every
    /// field set, copied from the scratch form (so a profile chosen after the algorithm unit was
    /// reset stays). A locked field is never changed, and `apply_to` would not write it anyway.
    fn copy_touched(&self, form: &mut SessionForm) {
        for (&field, _) in self
            .changes
            .iter()
            .filter(|(_, change)| **change == BulkChange::Inherit)
        {
            form.inherit_unit(field);
        }
        let (general, protocols) = form.drafts_mut();
        let from = self.scratch.general();
        let typed = self.scratch.protocols();
        let terminal = from.terminal.settings();
        let tab_title = from.tab_title.choice();
        for (&field, _) in self
            .changes
            .iter()
            .filter(|(_, change)| **change == BulkChange::Set)
        {
            match field {
                FieldId::ProtocolProfile => general.protocol_profile = from.protocol_profile,
                FieldId::Description => general.description.clone_from(&from.description),
                FieldId::Accent => general.copy_accent(from),
                FieldId::Tags => {
                    general.merge_tags(from.tags.entries(), self.tags_remove.entries())
                }
                FieldId::Folder => general.folder = from.folder,
                FieldId::Host => general.host.clone_from(&from.host),
                FieldId::Port => general.port.clone_from(&from.port),
                FieldId::Credential => general.credential = from.credential,
                FieldId::CleartextCredential => general.cleartext = from.cleartext,
                FieldId::Jump => general.jump.clone_from(&from.jump),
                FieldId::TerminalColor => general
                    .terminal
                    .edit(TerminalEdit::ColorProfile(terminal.color_profile)),
                FieldId::TerminalHighlight => general
                    .terminal
                    .edit(TerminalEdit::HighlightProfile(terminal.highlight_profile)),
                FieldId::TerminalKeepalive => general
                    .terminal
                    .edit(TerminalEdit::KeepaliveProfile(terminal.keepalive_profile)),
                FieldId::SessionLogging => {
                    general
                        .terminal
                        .edit(TerminalEdit::Logging(terminal.logging));
                }
                FieldId::TerminalCursorBlink => general
                    .terminal
                    .edit(TerminalEdit::CursorBlink(terminal.cursor_blink)),
                FieldId::TerminalScrollback => general.terminal.copy_scrollback(&from.terminal),
                FieldId::TerminalTextBlink => general
                    .terminal
                    .edit(TerminalEdit::TextBlink(terminal.text_blink)),
                FieldId::TerminalFontFamily => general
                    .terminal
                    .edit(TerminalEdit::FontFamily(terminal.font_family.clone())),
                FieldId::TerminalFontSize
                | FieldId::TerminalLineHeight
                | FieldId::TerminalLetterSpacing => {
                    if let Some(number) = TypographyNumber::of(field) {
                        general.terminal.copy_typography(number, &from.terminal);
                    }
                }
                FieldId::TerminalBoldIsBright => general
                    .terminal
                    .edit(TerminalEdit::BoldIsBright(terminal.bold_is_bright)),
                FieldId::TerminalBoldWeight => general
                    .terminal
                    .edit(TerminalEdit::BoldWeight(terminal.bold_uses_bold_weight)),
                FieldId::TerminalScriptsRead => general
                    .terminal
                    .edit(TerminalEdit::ScriptsMayRead(!terminal.scripts_read_blocked)),
                FieldId::TabTitle => general.tab_title.edit(TabTitleEdit::Mode(tab_title.mode)),
                FieldId::TabTitleTemplate => general
                    .tab_title
                    .edit(TabTitleEdit::Template(tab_title.template.clone())),
                FieldId::SshUsername => protocols.ssh.username.clone_from(&typed.ssh.username),
                FieldId::SshAuthMethod => {
                    protocols.ssh.auth_method.clone_from(&typed.ssh.auth_method);
                }
                FieldId::SshProfile => {
                    protocols.ssh.algorithm_profile = typed.ssh.algorithm_profile;
                }
                FieldId::SshAlgorithms => {
                    protocols.ssh.algorithms.clone_from(&typed.ssh.algorithms);
                }
                FieldId::SshDelegation => {
                    protocols.ssh.delegate_credentials = typed.ssh.delegate_credentials;
                }
                FieldId::SshSmartCardKey => {
                    protocols
                        .ssh
                        .smartcard_key
                        .clone_from(&typed.ssh.smartcard_key);
                }
                FieldId::SshTransferMode => {
                    protocols.ssh.transfer_mode = typed.ssh.transfer_mode;
                }
                // A changed sequence is the session's own, "no knock" included.
                FieldId::SshPortKnock => protocols.ssh.knock = typed.ssh.knock.own(),
                FieldId::Forwarding => {
                    // A changed list is the session's own, an empty one included.
                    protocols.ssh.forwarding.forwards = Some(typed.ssh.forwarding.rows().to_vec());
                }
                FieldId::AgentForwarding => {
                    protocols.ssh.forwarding.agent = typed.ssh.forwarding.agent;
                }
                FieldId::X11 => {
                    protocols
                        .ssh
                        .forwarding
                        .x11
                        .clone_from(&typed.ssh.forwarding.x11);
                }
                FieldId::TelnetTerminalType => {
                    protocols
                        .telnet
                        .terminal_type
                        .clone_from(&typed.telnet.terminal_type);
                }
                FieldId::SerialDevice => protocols.serial.device.clone_from(&typed.serial.device),
                FieldId::SerialBaudRate => {
                    protocols
                        .serial
                        .baud_rate
                        .clone_from(&typed.serial.baud_rate);
                }
                FieldId::SerialDataBits => protocols.serial.data_bits = typed.serial.data_bits,
                FieldId::SerialParity => protocols.serial.parity = typed.serial.parity,
                FieldId::SerialStopBits => protocols.serial.stop_bits = typed.serial.stop_bits,
                FieldId::SerialFlowControl => {
                    protocols.serial.flow_control = typed.serial.flow_control;
                }
                FieldId::VncSecurity => protocols.vnc.security = typed.vnc.security,
                FieldId::VncUsername => protocols.vnc.username.clone_from(&typed.vnc.username),
                FieldId::VncPlaintext => {
                    protocols.vnc.allow_plaintext_credentials =
                        typed.vnc.allow_plaintext_credentials;
                }
                FieldId::VncViewOnly => protocols.vnc.view_only = typed.vnc.view_only,
                FieldId::VncScale => protocols.vnc.scale = typed.vnc.scale,
                FieldId::VncClipboard => protocols.vnc.clipboard = typed.vnc.clipboard,
                FieldId::VncActionBar => protocols.vnc.action_bar = typed.vnc.action_bar,
                FieldId::RdpNla => protocols.rdp.nla = typed.rdp.nla,
                FieldId::RdpScale => protocols.rdp.scale.clone_from(&typed.rdp.scale),
                FieldId::ConnectTimeout => {
                    protocols.connect.timeout.clone_from(&typed.connect.timeout);
                }
                FieldId::ConnectAttempts => {
                    protocols
                        .connect
                        .attempts
                        .clone_from(&typed.connect.attempts);
                }
                FieldId::RdpMonitors => protocols.rdp.monitors.clone_from(&typed.rdp.monitors),
                FieldId::RdpClipboard => protocols.rdp.clipboard = typed.rdp.clipboard,
                FieldId::RdpActionBar => protocols.rdp.action_bar = typed.rdp.action_bar,
                FieldId::RdpActionBarPosition => {
                    protocols.rdp.action_bar_position = typed.rdp.action_bar_position;
                }
                FieldId::RdpGateway => protocols.rdp.gateway.clone_from(&typed.rdp.gateway),
                // Each session checks the acceptance against its own stored share.
                FieldId::RdpDrive => {
                    protocols
                        .rdp
                        .drive
                        .folder
                        .clone_from(&typed.rdp.drive.folder);
                    protocols.rdp.drive.accepted = typed.rdp.drive.accepted;
                }
                FieldId::RdpDriveReadOnly => {
                    protocols.rdp.drive.read_only = typed.rdp.drive.read_only;
                    protocols.rdp.drive.accepted = typed.rdp.drive.accepted;
                }
                FieldId::RdpSmartCard => {
                    protocols.rdp.smartcard.clone_from(&typed.rdp.smartcard);
                }
                FieldId::RdpWebAuthn => protocols.rdp.webauthn = typed.rdp.webauthn,
                FieldId::RdpWebAuthnPrompt => {
                    protocols.rdp.webauthn_prompt = typed.rdp.webauthn_prompt;
                }
                FieldId::RdpAudioOutput => protocols.rdp.audio_output = typed.rdp.audio_output,
                FieldId::RdpH264 => protocols.rdp.h264 = typed.rdp.h264,
                FieldId::RdpSmartCardSignIn => {
                    protocols.rdp.smartcard_sign_in = typed.rdp.smartcard_sign_in;
                }
                FieldId::FtpSecurity => protocols.ftp.security = typed.ftp.security,
                FieldId::FtpUsername => protocols.ftp.username.clone_from(&typed.ftp.username),
                FieldId::FtpPassive => protocols.ftp.passive = typed.ftp.passive,
                FieldId::Name
                | FieldId::Notes
                | FieldId::Protocol
                | FieldId::ForwardBinds
                | FieldId::JumpSession
                | FieldId::ProxyHost
                | FieldId::ProxyPort
                | FieldId::ProxyUser
                | FieldId::ProxyCredential
                | FieldId::ProxyVersion
                | FieldId::RdpGatewayHost
                | FieldId::RdpGatewayPort
                | FieldId::RdpGatewaySignIn
                | FieldId::RdpGatewayUsage
                | FieldId::RdpGatewayTransport
                | FieldId::RdpGatewayVault
                | FieldId::TerminalCopyOnSelect
                | FieldId::TerminalConfirmPaste
                | FieldId::TerminalAlternateScroll
                | FieldId::TerminalWordDelimiters => {}
            }
        }
    }
}

/// The protocols among `sessions`, in [`ProtocolKind::ALL`] order.
fn kinds_of(sessions: &[Session]) -> Vec<ProtocolKind> {
    ProtocolKind::ALL
        .into_iter()
        .filter(|&kind| {
            sessions
                .iter()
                .any(|session| ProtocolKind::of(&session.protocol) == kind)
        })
        .collect()
}

/// The field a bulk edit tracks `field` under: the hop's fields go with the "connect through"
/// choice, which is copied whole.
const fn group(field: FieldId) -> FieldId {
    match field {
        FieldId::JumpSession
        | FieldId::ProxyHost
        | FieldId::ProxyPort
        | FieldId::ProxyUser
        | FieldId::ProxyCredential
        | FieldId::ProxyVersion => FieldId::Jump,
        FieldId::RdpGatewayHost
        | FieldId::RdpGatewayPort
        | FieldId::RdpGatewaySignIn
        | FieldId::RdpGatewayUsage
        | FieldId::RdpGatewayTransport
        | FieldId::RdpGatewayVault => FieldId::RdpGateway,
        other => other,
    }
}

#[cfg(test)]
mod tests;
