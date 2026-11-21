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
mod tests {
    use std::path::Path;

    use transitus_core::model::{
        ColorProfileId, CredentialChoice, CredentialRef, FolderId, FontFamily, HighlightProfileId,
        KnockProtocol, KnockSequence, KnockStep, PortForwardSpec, ProfileChoice, ProtocolConfig,
        ProxyChoice, ProxyRef, RdpProtocolProfile, RdpShare, RdpSmartCardShare, SshAuthMethod,
        SshProtocolProfile, TabTitle, TabTitleMode, TelnetSessionConfig,
    };
    use transitus_core::settings::LockedFields;
    use transitus_core::storage::TypedStore;
    use transitus_term::session_log::SessionLogPolicy;

    use super::super::form::ErrorKind;
    use super::super::general::JumpDraft;
    use super::super::port_knock::{KnockEdit, KnockProblem, RowEdit as KnockRowEdit};
    use super::super::protocol_tabs::{SshEdit, blank_config};
    use super::super::proxy_hop::{JumpKind, ProxyEdit};
    use super::super::ssh_forwarding::{ForwardingEdit, RowEdit};
    use super::super::store::test_support::*;
    use super::*;
    use crate::panels::session_tree::host_of;
    use crate::widgets::list_editor::ListEdit;

    fn stored(dir: &Path, id: SessionId) -> Session {
        TypedStore::<Session>::open(dir, 5)
            .expect("open")
            .load(id)
            .expect("load")
            .into_value()
    }

    /// How often `id` was written over (each overwrite keeps a backup).
    fn backups(dir: &Path, id: SessionId) -> usize {
        let prefix = id.0.to_string();
        std::fs::read_dir(dir.join("sessions").join(".backups"))
            .expect("backups")
            .filter(|entry| {
                entry
                    .as_ref()
                    .is_ok_and(|e| e.file_name().to_string_lossy().starts_with(&prefix))
            })
            .count()
    }

    fn telnet(name: &str, folder: FolderId, host: &str) -> Session {
        Session {
            protocol: ProtocolConfig::Telnet(TelnetSessionConfig {
                connect_timeout_secs: None,
                connect_attempts: None,
                host: host.to_owned(),
                port: Some(23),
                terminal_type: Some("vt220".to_owned()),
                credential: None,
                proxy: None,
                allow_cleartext_credential: None,
            }),
            ..ssh_session(name, folder, host)
        }
    }

    fn of_kind(kind: ProtocolKind, folder: FolderId) -> Session {
        Session {
            protocol: blank_config(kind),
            ..ssh_session("s", folder, "h")
        }
    }

    fn with_port(mut session: Session, port: u16) -> Session {
        if let ProtocolConfig::Ssh(config) = &mut session.protocol {
            config.port = Some(port);
        }
        session
    }

    fn form(sessions: &[Session]) -> BulkForm {
        BulkForm::from_sessions(sessions, FieldPolicy::default())
    }

    #[test]
    fn an_edit_changes_only_its_field_in_every_session() {
        let lab = folder("Lab", None);
        let core = folder("Core", None);
        let a = with_port(ssh_session("a", lab.id, "10.0.0.1"), 2201);
        let b = with_port(ssh_session("b", lab.id, "10.0.0.2"), 2202);
        let (dir, store) = store_with(&[lab, core.clone()], &[a.clone(), b.clone()]);
        let mut bulk = form(&[a.clone(), b.clone()]);

        bulk.edit(Edit::Folder(Some(core.id))).expect("folder");
        let result = store.save_bulk(&bulk).expect("valid");

        assert_eq!(result.saved, [a.id, b.id]);
        for before in [a, b] {
            let after = stored(dir.path(), before.id);
            assert_eq!(
                after,
                Session {
                    folder: Some(core.id),
                    ..before
                },
                "everything but the folder is as it was, the differing hosts and ports included"
            );
        }
    }

    #[test]
    fn the_description_is_set_for_every_session_and_the_notes_are_not_offered() {
        let lab = folder("Lab", None);
        let a = Session {
            notes: "keep a".to_owned(),
            ..ssh_session("a", lab.id, "10.0.0.1")
        };
        let b = Session {
            description: "old".to_owned(),
            notes: "keep b".to_owned(),
            ..ssh_session("b", lab.id, "10.0.0.2")
        };
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[a.clone(), b.clone()]);
        let mut bulk = form(&[a.clone(), b.clone()]);

        assert!(bulk.applies_to_all(FieldId::Description));
        assert!(!bulk.applies_to_all(FieldId::Notes));
        assert_eq!(
            bulk.edit(Edit::Notes("x".to_owned())),
            Err(Rejected(FieldId::Notes))
        );
        bulk.edit(Edit::Description("Rack 4".to_owned()))
            .expect("description");
        store.save_bulk(&bulk).expect("valid");

        for before in [a, b] {
            let after = stored(dir.path(), before.id);
            assert_eq!(after.description, "Rack 4");
            assert_eq!(after.notes, before.notes);
        }
    }

    #[test]
    fn the_scope_names_the_sessions_and_the_folders_they_came_from_only_for_folders() {
        let lab = folder("Lab", None);
        let a = ssh_session("a", lab.id, "10.0.0.1");
        let b = ssh_session("b", lab.id, "10.0.0.2");
        let mut bulk = form(&[a, b]);
        assert_eq!(bulk.scope(), None);

        bulk.set_folders(2);

        assert_eq!(bulk.scope().as_deref(), Some("2 sessions from 2 folders"));
        bulk.set_folders(1);
        assert_eq!(bulk.scope().as_deref(), Some("2 sessions from 1 folder"));
    }

    fn bulk_tag(bulk: &mut BulkForm, remove: bool, tag: &str) {
        let wrap = |edit| {
            if remove {
                Edit::TagsRemove(edit)
            } else {
                Edit::Tags(edit)
            }
        };
        bulk.edit(wrap(ListEdit::Input(tag.to_owned())))
            .expect("typed");
        bulk.edit(wrap(ListEdit::Add)).expect("added");
    }

    #[test]
    fn bulk_tags_are_added_and_removed_exactly_and_the_other_tags_are_kept() {
        let lab = folder("Lab", None);
        let a = Session {
            tags: vec!["core".to_owned(), "keep-a".to_owned()],
            ..ssh_session("a", lab.id, "10.0.0.1")
        };
        let b = Session {
            tags: vec!["Core".to_owned(), "keep-b".to_owned(), "new".to_owned()],
            ..ssh_session("b", lab.id, "10.0.0.2")
        };
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[a.clone(), b.clone()]);
        let mut bulk = form(&[a.clone(), b.clone()]);
        assert!(!bulk.is_dirty());

        bulk_tag(&mut bulk, false, "new");
        bulk_tag(&mut bulk, true, "core");
        assert!(bulk.is_touched(FieldId::Tags));
        store.save_bulk(&bulk).expect("valid");

        assert_eq!(stored(dir.path(), a.id).tags, ["keep-a", "new"]);
        assert_eq!(
            stored(dir.path(), b.id).tags,
            ["Core", "keep-b", "new"],
            "Core is another tag than core"
        );
    }

    #[test]
    fn bulk_tags_with_both_lists_emptied_again_change_nothing() {
        let lab = folder("Lab", None);
        let a = Session {
            tags: vec!["x".to_owned()],
            ..ssh_session("a", lab.id, "10.0.0.1")
        };
        let b = ssh_session("b", lab.id, "10.0.0.2");
        let mut bulk = form(&[a, b]);

        bulk_tag(&mut bulk, true, "x");
        assert!(bulk.is_dirty());
        bulk.edit(Edit::TagsRemove(ListEdit::Select(0)))
            .expect("select");
        bulk.edit(Edit::TagsRemove(ListEdit::Remove))
            .expect("remove");

        assert!(!bulk.is_dirty());
    }

    #[test]
    fn adding_bulk_tags_past_the_limit_is_reported_for_the_session_it_overflows() {
        let lab = folder("Lab", None);
        let full = Session {
            tags: (0..32).map(|n| format!("t{n}")).collect(),
            ..ssh_session("full", lab.id, "10.0.0.1")
        };
        let empty = ssh_session("empty", lab.id, "10.0.0.2");
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[full.clone(), empty.clone()]);
        let mut bulk = form(&[full.clone(), empty.clone()]);

        bulk_tag(&mut bulk, false, "extra");

        let errors = store
            .save_bulk(&bulk)
            .expect_err("the full session overflows");
        assert_eq!(
            errors,
            vec![FormError::new(
                FieldId::Tags,
                ErrorKind::Tags(transitus_core::model::TagError::TooMany)
            )]
        );
        assert_eq!(
            stored(dir.path(), empty.id).tags,
            empty.tags,
            "nothing is written"
        );
    }

    #[test]
    fn an_untouched_field_shows_unchanged_and_a_reset_field_is_untouched_again() {
        let lab = folder("Lab", None);
        let mut bulk = form(&[ssh_session("a", lab.id, "10.0.0.1")]);
        assert_eq!(
            bulk.placeholder(FieldId::Host),
            Some(strings::BULK_UNCHANGED)
        );

        bulk.edit(Edit::Host("10.9.9.9".to_owned())).expect("host");
        assert_eq!(bulk.placeholder(FieldId::Host), None);
        assert!(bulk.is_dirty());

        bulk.reset(FieldId::Host);
        assert_eq!(
            bulk.placeholder(FieldId::Host),
            Some(strings::BULK_UNCHANGED)
        );
        assert!(!bulk.is_dirty());
    }

    #[test]
    fn a_locked_field_is_refused_and_stays_as_stored() {
        let lab = folder("Lab", None);
        let jump = ssh_session("jump", lab.id, "10.0.0.9");
        let mut a = ssh_session("a", lab.id, "10.0.0.1");
        if let ProtocolConfig::Ssh(config) = &mut a.protocol {
            config.proxy = Some(ProxyRef::Session(jump.id).into());
        }
        let (dir, store) = store_with(&[lab], &[jump, a.clone()]);
        let mut bulk = BulkForm::from_sessions(
            std::slice::from_ref(&a),
            FieldPolicy::locking([FieldId::Jump]),
        );

        assert_eq!(
            bulk.edit(Edit::JumpKind(JumpKind::Direct)),
            Err(Rejected(FieldId::Jump))
        );
        assert_eq!(
            bulk.edit(Edit::Proxy(ProxyEdit::Host("proxy".to_owned()))),
            Err(Rejected(FieldId::ProxyHost))
        );
        assert!(!bulk.is_touched(FieldId::Jump));
        bulk.edit(Edit::Host("10.0.0.5".to_owned())).expect("host");
        store.save_bulk(&bulk).expect("valid");

        let after = stored(dir.path(), a.id);
        assert_eq!(after.protocol.proxy(), a.protocol.proxy());
        assert_eq!(host_of(&after), "10.0.0.5");
    }

    #[test]
    fn a_mixed_selection_offers_only_the_fields_every_protocol_has() {
        let lab = folder("Lab", None);
        let ssh = ssh_session("ssh", lab.id, "10.0.0.1");
        let tel = telnet("tel", lab.id, "10.0.0.2");
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[ssh.clone(), tel.clone()]);
        let mut bulk = form(&[ssh.clone(), tel.clone()]);

        for field in [
            FieldId::Folder,
            FieldId::Host,
            FieldId::Port,
            FieldId::Credential,
            FieldId::Jump,
            FieldId::TerminalColor,
            FieldId::TabTitle,
        ] {
            assert!(bulk.applies_to_all(field), "{field:?}");
        }
        for field in [
            FieldId::Name,
            FieldId::Protocol,
            FieldId::SshAuthMethod,
            FieldId::TelnetTerminalType,
        ] {
            assert!(!bulk.applies_to_all(field), "{field:?}");
        }
        assert_eq!(
            bulk.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Auth(
                SshAuthMethod::PublicKey
            )))),
            Err(Rejected(FieldId::SshAuthMethod))
        );
        assert_eq!(
            bulk.edit(Edit::Name("x".to_owned())),
            Err(Rejected(FieldId::Name))
        );
        bulk.edit(Edit::Host("10.0.0.7".to_owned())).expect("host");
        store.save_bulk(&bulk).expect("valid");

        for before in [ssh, tel] {
            let mut expected = before.clone();
            match &mut expected.protocol {
                ProtocolConfig::Ssh(c) => c.host = "10.0.0.7".to_owned(),
                ProtocolConfig::Telnet(c) => c.host = "10.0.0.7".to_owned(),
                other => panic!("unexpected {other:?}"),
            }
            assert_eq!(stored(dir.path(), before.id), expected);
        }

        let with = |kind| form(&[of_kind(ProtocolKind::Ssh, lab.id), of_kind(kind, lab.id)]);
        let serial = with(ProtocolKind::Serial);
        assert!(!serial.applies_to_all(FieldId::Host));
        assert!(!serial.applies_to_all(FieldId::Jump));
        assert!(serial.applies_to_all(FieldId::Credential));
        assert!(serial.applies_to_all(FieldId::TerminalColor));
        let rdp = with(ProtocolKind::Rdp);
        assert!(rdp.applies_to_all(FieldId::Host));
        assert!(!rdp.applies_to_all(FieldId::TerminalColor));
        assert!(!rdp.applies_to_all(FieldId::RdpNla));
        let shell = with(ProtocolKind::LocalShell);
        assert!(!shell.applies_to_all(FieldId::Credential), "mixed with SSH");
        let only_shell = form(&[of_kind(ProtocolKind::LocalShell, lab.id)]);
        for field in [
            FieldId::TerminalColor,
            FieldId::TerminalHighlight,
            FieldId::SessionLogging,
            FieldId::TerminalCursorBlink,
            FieldId::TerminalScrollback,
            FieldId::TerminalTextBlink,
            FieldId::TabTitle,
            FieldId::TabTitleTemplate,
        ] {
            assert!(only_shell.applies_to_all(field), "{field:?}");
        }
        for field in [
            FieldId::Host,
            FieldId::Port,
            FieldId::Credential,
            FieldId::Jump,
            FieldId::TerminalKeepalive,
            FieldId::SshAuthMethod,
            FieldId::RdpNla,
        ] {
            assert!(!only_shell.applies_to_all(field), "{field:?}");
        }
        let only_ssh = with(ProtocolKind::Ssh);
        assert!(only_ssh.applies_to_all(FieldId::SshAuthMethod));
        assert!(!only_ssh.applies_to_all(FieldId::TelnetTerminalType));
        let mixed = with(ProtocolKind::Sftp);
        assert!(mixed.applies_to_all(FieldId::Jump));
        assert!(
            !mixed.applies_to_all(FieldId::SshAuthMethod),
            "no shared tab"
        );
    }

    #[test]
    fn a_bulk_edit_of_sftp_sessions_changes_the_ssh_connection_but_not_the_hidden_rows() {
        let lab = folder("Lab", None);
        let sftp = |name: &str| {
            let mut session = of_kind(ProtocolKind::Sftp, lab.id);
            session.id = SessionId::random();
            session.name = name.to_owned();
            if let Some(config) = session.protocol.ssh_mut() {
                config.host = format!("{name}.test");
                config.options.agent_forwarding = Some(true);
            }
            session
        };
        let (a, b) = (sftp("a"), sftp("b"));
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[a.clone(), b.clone()]);
        let mut bulk = form(&[a.clone(), b.clone()]);
        assert!(!bulk.applies_to_all(FieldId::SshTransferMode));
        assert!(!bulk.applies_to_all(FieldId::AgentForwarding));
        assert!(!bulk.applies_to_all(FieldId::TerminalColor));

        bulk.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Auth(
            SshAuthMethod::Agent,
        ))))
        .expect("auth applies to SFTP sessions");
        store.save_bulk(&bulk).expect("valid");

        for before in [a, b] {
            let mut expected = before.clone();
            expected.protocol.ssh_mut().expect("ssh").auth_method = Some(SshAuthMethod::Agent);
            assert_eq!(stored(dir.path(), before.id), expected);
        }
    }

    #[test]
    fn a_bulk_edit_sets_only_the_units_it_edits() {
        let lab = folder("Lab", None);
        let mut a = ssh_session("a", lab.id, "10.0.0.1");
        let mut b = ssh_session("b", lab.id, "10.0.0.2");
        if let (Some(a), Some(b)) = (a.protocol.ssh_mut(), b.protocol.ssh_mut()) {
            a.transfer_mode = None;
            b.transfer_mode = Some(transitus_core::model::TransferMode::Scp);
        }
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[a.clone(), b.clone()]);
        let mut bulk = form(&[a.clone(), b.clone()]);
        bulk.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Delegate(true))))
            .expect("delegation");
        store.save_bulk(&bulk).expect("valid");

        for before in [a, b] {
            let mut expected = before.clone();
            expected
                .protocol
                .ssh_mut()
                .expect("ssh")
                .options
                .delegate_credentials = Some(true);
            assert_eq!(stored(dir.path(), before.id), expected);
        }
    }

    #[test]
    fn only_problems_the_edit_causes_are_reported_and_a_problem_writes_nothing() {
        let lab = folder("Lab", None);
        let core = folder("Core", None);
        let mut broken = ssh_session("broken", lab.id, "10.0.0.1");
        if let ProtocolConfig::Ssh(config) = &mut broken.protocol {
            config.proxy = Some(ProxyRef::Session(SessionId::random()).into());
        }
        let fine = ssh_session("fine", lab.id, "10.0.0.2");
        let sessions = [broken.clone(), fine.clone()];
        let (dir, store) = store_with(&[lab, core.clone()], &sessions);

        let mut moved = form(&sessions);
        moved.edit(Edit::Folder(Some(core.id))).expect("folder");
        assert_eq!(
            moved.validate(&store),
            [],
            "the missing jump host was there before and is not touched"
        );
        assert_eq!(store.save_bulk(&moved).expect("valid").saved.len(), 2);
        let saved = [stored(dir.path(), broken.id), stored(dir.path(), fine.id)];

        let mut bad = form(&sessions);
        bad.edit(Edit::Host("bad host".to_owned())).expect("host");
        let errors = store.save_bulk(&bad).expect_err("invalid");

        assert_eq!(
            errors,
            [FormError::new(FieldId::Host, ErrorKind::HostInvalid)]
        );
        assert_eq!(
            [stored(dir.path(), broken.id), stored(dir.path(), fine.id)],
            saved,
            "nothing is written"
        );
        assert_eq!(
            backups(dir.path(), broken.id),
            1,
            "only the folder move wrote"
        );
        assert_eq!(backups(dir.path(), fine.id), 1);
    }

    #[test]
    fn a_problem_the_edit_causes_in_an_untouched_field_is_reported() {
        let lab = folder("Lab", None);
        let a = ssh_session("a", lab.id, "10.0.0.1");
        let (_dir, store) = store_with(&[lab], std::slice::from_ref(&a));
        let mut bulk = form(&[a]);

        bulk.edit(Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Template)))
            .expect("mode");
        let errors = bulk.validate(&store);

        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].field, FieldId::TabTitleTemplate);
        assert!(store.save_bulk(&bulk).is_err());
        bulk.edit(Edit::TabTitle(TabTitleEdit::Template("{host}".to_owned())))
            .expect("template");
        assert_eq!(bulk.validate(&store), []);
    }

    #[test]
    fn a_session_gone_or_changed_meanwhile_is_reported_and_the_others_saved() {
        let lab = folder("Lab", None);
        let core = folder("Core", None);
        let kept = ssh_session("kept", lab.id, "10.0.0.1");
        let gone = ssh_session("gone", lab.id, "10.0.0.2");
        let changed = ssh_session("changed", lab.id, "10.0.0.3");
        let sessions = [kept.clone(), gone.clone(), changed.clone()];
        let (dir, store) = store_with(&[lab.clone(), core.clone()], &sessions);
        let mut bulk = form(&sessions);
        bulk.edit(Edit::Folder(Some(core.id))).expect("folder");

        delete_session(&store, gone.id);
        let changed_now = Session {
            id: changed.id,
            ..telnet("changed", lab.id, "10.0.0.3")
        };
        save_session(&store, &changed_now);
        let result = store.save_bulk(&bulk).expect("valid");

        assert_eq!(result.saved, [kept.id]);
        assert!(
            matches!(
                result.failed.as_slice(),
                [(g, EditorError::Gone), (c, EditorError::ProtocolChanged)]
                    if *g == gone.id && *c == changed.id
            ),
            "{:?}",
            result.failed
        );
        assert_eq!(stored(dir.path(), kept.id).folder, Some(core.id));
        assert_eq!(stored(dir.path(), changed.id), changed_now);
        let message = result.message();
        assert!(message.starts_with("Saved 1 session."), "{message}");
        assert!(message.contains("2 sessions not saved"), "{message}");
    }

    #[test]
    fn a_session_the_edit_would_loop_is_reported_and_the_others_saved() {
        let lab = folder("Lab", None);
        let a = ssh_session("a", lab.id, "10.0.0.1");
        let b = ssh_session("b", lab.id, "10.0.0.2");
        let mut c = ssh_session("c", lab.id, "10.0.0.3");
        if let ProtocolConfig::Ssh(config) = &mut c.protocol {
            config.proxy = Some(ProxyRef::Session(a.id).into());
        }
        let (dir, store) = store_with(
            std::slice::from_ref(&lab),
            &[a.clone(), b.clone(), c.clone()],
        );
        let mut bulk = form(&[a.clone(), b.clone()]);
        bulk.edit(Edit::JumpKind(JumpKind::Session)).expect("kind");
        bulk.edit(Edit::Jump(JumpDraft::Session(c.id)))
            .expect("jump");

        let result = store.save_bulk(&bulk).expect("valid");

        assert_eq!(result.saved, [b.id]);
        assert!(
            matches!(
                result.failed.as_slice(),
                [(looped, EditorError::Loop(_))] if *looped == a.id
            ),
            "{:?}",
            result.failed
        );
        assert_eq!(stored(dir.path(), a.id), a, "a -> c -> a is not written");
        assert_eq!(
            stored(dir.path(), b.id).protocol.proxy(),
            Some(&ProxyRef::Session(c.id))
        );
    }

    #[test]
    fn a_session_that_already_has_the_values_is_not_written() {
        let lab = folder("Lab", None);
        let core = folder("Core", None);
        let moving = ssh_session("moving", lab.id, "10.0.0.1");
        let there = ssh_session("there", core.id, "10.0.0.2");
        let (dir, store) = store_with(&[lab, core.clone()], &[moving.clone(), there.clone()]);
        let mut bulk = form(&[moving.clone(), there.clone()]);
        bulk.edit(Edit::Folder(Some(core.id))).expect("folder");

        let result = store.save_bulk(&bulk).expect("valid");

        assert_eq!(result.saved, [moving.id]);
        assert_eq!(result.unchanged, [there.id]);
        assert_eq!(backups(dir.path(), moving.id), 1);
        assert_eq!(backups(dir.path(), there.id), 0, "not written again");
    }

    #[test]
    fn a_list_edit_replaces_each_sessions_list() {
        let lab = folder("Lab", None);
        let mut a = ssh_session("a", lab.id, "10.0.0.1");
        if let ProtocolConfig::Ssh(config) = &mut a.protocol {
            config.options.forwards = Some(vec![PortForwardSpec::Local {
                bind_addr: "127.0.0.1".to_owned(),
                bind_port: 8000,
                remote_host: "web".to_owned(),
                remote_port: 80,
                allow_non_loopback_bind: false,
            }]);
        }
        let b = ssh_session("b", lab.id, "10.0.0.2");
        let (dir, store) = store_with(&[lab], &[a.clone(), b.clone()]);
        let mut bulk = form(&[a.clone(), b.clone()]);
        let forward = |edit| Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Forwarding(edit)));
        bulk.edit(forward(ForwardingEdit::Add)).expect("add");
        for edit in [
            RowEdit::BindPort("9000".to_owned()),
            RowEdit::TargetHost("db".to_owned()),
            RowEdit::TargetPort("5432".to_owned()),
        ] {
            bulk.edit(forward(ForwardingEdit::Row(0, edit)))
                .expect("row");
        }

        store.save_bulk(&bulk).expect("valid");

        let expected = vec![PortForwardSpec::Local {
            bind_addr: "127.0.0.1".to_owned(),
            bind_port: 9000,
            remote_host: "db".to_owned(),
            remote_port: 5432,
            allow_non_loopback_bind: false,
        }];
        for id in [a.id, b.id] {
            let ProtocolConfig::Ssh(config) = stored(dir.path(), id).protocol else {
                panic!("ssh");
            };
            assert_eq!(config.options.forwards, Some(expected.clone()));
        }
    }

    #[test]
    fn a_proxy_field_counts_once_the_hop_is_a_proxy() {
        let lab = folder("Lab", None);
        let a = ssh_session("a", lab.id, "10.0.0.1");
        let b = ssh_session("b", lab.id, "10.0.0.2");
        let (dir, store) = store_with(&[lab], &[a.clone(), b.clone()]);
        let mut bulk = form(&[a.clone(), b.clone()]);

        bulk.edit(Edit::Proxy(ProxyEdit::Host("early".to_owned())))
            .expect("inert");
        assert!(
            !bulk.is_touched(FieldId::Jump),
            "no hop chosen, nothing changed"
        );
        bulk.edit(Edit::JumpKind(JumpKind::Http)).expect("kind");
        bulk.edit(Edit::Proxy(ProxyEdit::Host("proxy.example".to_owned())))
            .expect("host");
        assert!(bulk.is_touched(FieldId::ProxyHost));
        store.save_bulk(&bulk).expect("valid");

        for id in [a.id, b.id] {
            let proxy = stored(dir.path(), id).protocol.proxy().cloned();
            assert!(
                matches!(&proxy, Some(ProxyRef::Http { host, .. }) if host == "proxy.example"),
                "{proxy:?}"
            );
        }
    }

    #[test]
    fn touching_a_field_marks_it_changed_with_the_scratch_value_and_a_locked_one_is_refused() {
        let lab = folder("Lab", None);
        let a = ssh_session("a", lab.id, "10.0.0.1");
        let mut bulk = form(std::slice::from_ref(&a));

        bulk.touch(FieldId::Forwarding)
            .expect("a field of the selection");
        assert!(bulk.is_touched(FieldId::Forwarding) && bulk.is_dirty());
        bulk.reset(FieldId::Forwarding);
        assert!(!bulk.is_dirty());

        assert_eq!(bulk.touch(FieldId::Name), Err(Rejected(FieldId::Name)));
        let mut locked =
            BulkForm::from_sessions(&[a], FieldPolicy::locking([FieldId::AgentForwarding]));
        assert_eq!(
            locked.touch(FieldId::AgentForwarding),
            Err(Rejected(FieldId::AgentForwarding))
        );
    }

    #[test]
    fn a_touched_list_with_nothing_in_it_empties_the_forwards_of_every_session() {
        let lab = folder("Lab", None);
        let mut a = ssh_session("a", lab.id, "10.0.0.1");
        let ProtocolConfig::Ssh(config) = &mut a.protocol else {
            panic!("ssh");
        };
        config
            .options
            .forwards
            .get_or_insert_default()
            .push(PortForwardSpec::Local {
                bind_addr: "127.0.0.1".to_owned(),
                bind_port: 8080,
                remote_host: "web".to_owned(),
                remote_port: 80,
                allow_non_loopback_bind: false,
            });
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&a));
        let mut bulk = form(std::slice::from_ref(&a));

        bulk.touch(FieldId::Forwarding).expect("touch");
        store.save_bulk(&bulk).expect("valid");

        let ProtocolConfig::Ssh(config) = stored(dir.path(), a.id).protocol else {
            panic!("ssh");
        };
        assert_eq!(config.options.forwards, Some(Vec::new()));
    }

    #[test]
    fn removing_a_session_drops_the_fields_the_rest_no_longer_share_and_keeps_the_others() {
        let lab = folder("Lab", None);
        let ssh = ssh_session("a", lab.id, "10.0.0.1");
        let serial = of_kind(ProtocolKind::Serial, lab.id);
        let mut bulk = form(&[ssh.clone(), serial.clone()]);
        bulk.edit(Edit::Folder(None)).expect("folder");
        assert_eq!(bulk.kinds(), [ProtocolKind::Ssh, ProtocolKind::Serial]);
        assert!(!bulk.applies_to_all(FieldId::Host));

        assert_eq!(bulk.remove(serial.id), Some(serial.name.clone()));

        assert_eq!(bulk.kinds(), [ProtocolKind::Ssh]);
        assert!(bulk.applies_to_all(FieldId::Host));
        assert!(bulk.is_touched(FieldId::Folder), "the change survives");
        assert_eq!(bulk.remove(serial.id), None, "already gone");
        assert_eq!(bulk.name_of(ssh.id), Some("a"));
        assert_eq!(bulk.name_of(serial.id), None);
    }

    #[test]
    fn removing_the_odd_session_makes_the_scratch_form_the_protocol_of_the_rest() {
        let lab = folder("Lab", None);
        let ssh = ssh_session("a", lab.id, "10.0.0.1");
        let rdp = of_kind(ProtocolKind::Rdp, lab.id);
        let mut bulk = form(&[ssh.clone(), rdp.clone()]);
        assert_eq!(bulk.scratch().kind(), ProtocolKind::Ssh);

        bulk.remove(ssh.id);

        assert_eq!(bulk.scratch().kind(), ProtocolKind::Rdp);
        bulk.edit(Edit::Protocol(ProtocolEdit::Rdp(RdpEdit::Scale(
            "150".into(),
        ))))
        .expect("an RDP field now applies");
    }

    #[test]
    fn moving_into_a_folder_holding_a_session_of_the_same_name_is_refused_and_writes_nothing() {
        let lab = folder("Lab", None);
        let core = folder("Core", None);
        let a = ssh_session("web", lab.id, "10.0.0.1");
        let b = ssh_session("db", lab.id, "10.0.0.2");
        let taken = ssh_session("Web", core.id, "10.0.0.3");
        let (dir, store) = store_with(&[lab, core.clone()], &[a.clone(), b.clone(), taken]);
        let mut bulk = form(&[a.clone(), b.clone()]);

        bulk.edit(Edit::Folder(Some(core.id))).expect("folder");
        let errors = store.save_bulk(&bulk).expect_err("a name is taken");

        assert_eq!(
            errors,
            [FormError::new(FieldId::Folder, ErrorKind::NameTaken)]
        );
        assert_eq!(stored(dir.path(), a.id), a);
        assert_eq!(stored(dir.path(), b.id), b);
        assert_eq!(backups(dir.path(), b.id), 0, "the free one was not written");
    }

    #[test]
    fn two_selected_sessions_with_one_name_cannot_move_into_one_folder() {
        let (lab, other, core) = (
            folder("Lab", None),
            folder("Other", None),
            folder("Core", None),
        );
        let a = ssh_session("web", lab.id, "10.0.0.1");
        let b = ssh_session("WEB", other.id, "10.0.0.2");
        let (dir, store) = store_with(&[lab, other, core.clone()], &[a.clone(), b.clone()]);
        let mut bulk = form(&[a.clone(), b.clone()]);

        bulk.edit(Edit::Folder(Some(core.id))).expect("folder");
        let errors = store.save_bulk(&bulk).expect_err("the names collide");

        assert_eq!(
            errors,
            [FormError::new(FieldId::Folder, ErrorKind::NameTaken)]
        );
        assert_eq!(stored(dir.path(), a.id), a);
        assert_eq!(stored(dir.path(), b.id), b);
    }

    #[test]
    fn a_move_to_a_free_folder_saves_and_sessions_already_sharing_a_name_stay_editable() {
        let (lab, core) = (folder("Lab", None), folder("Core", None));
        let a = ssh_session("dup", lab.id, "10.0.0.1");
        let b = ssh_session("dup", lab.id, "10.0.0.2");
        let (dir, store) = store_with(&[lab, core.clone()], &[a.clone(), b.clone()]);

        let mut described = form(&[a.clone(), b.clone()]);
        described
            .edit(Edit::Description("rack 4".to_owned()))
            .expect("description");
        assert_eq!(store.save_bulk(&described).expect("saves").saved.len(), 2);

        let mut moved = form(std::slice::from_ref(&a));
        moved.edit(Edit::Folder(Some(core.id))).expect("folder");
        assert_eq!(store.save_bulk(&moved).expect("saves").saved, [a.id]);
        assert_eq!(stored(dir.path(), a.id).folder, Some(core.id));
    }

    fn reset(field: FieldId) -> Edit {
        Edit::inherit(field)
    }

    fn forward(port: u16) -> PortForwardSpec {
        PortForwardSpec::Local {
            bind_addr: "127.0.0.1".to_owned(),
            bind_port: port,
            remote_host: "web".to_owned(),
            remote_port: 80,
            allow_non_loopback_bind: false,
        }
    }

    fn ssh_config(session: &mut Session) -> &mut transitus_core::model::SshSessionConfig {
        session.protocol.ssh_mut().expect("ssh")
    }

    fn save_profile<P: transitus_core::profiles::ProfileKind>(dir: &Path, profile: &P) {
        transitus_core::profiles::ProfileStore::<P>::open(dir)
            .expect("open")
            .save(profile)
            .expect("save");
    }

    #[test]
    fn a_reset_to_inherited_clears_exactly_the_changed_units_and_leaves_the_rest() {
        let lab = folder("Lab", None);
        let credential = CredentialRef::random();
        let titled = TabTitle {
            mode: TabTitleMode::Name,
            template: String::new(),
        };
        let color = Some(ProfileChoice::Use(ColorProfileId::random()));
        let highlight = Some(ProfileChoice::Use(HighlightProfileId::random()));
        let mut a = with_port(ssh_session("a", lab.id, "10.0.0.1"), 2201);
        let mut b = with_port(ssh_session("b", lab.id, "10.0.0.2"), 2202);
        for session in [&mut a, &mut b] {
            session.terminal.tab_title = titled.clone();
            session.terminal.color_profile = color;
            session.terminal.highlight_profile = highlight;
            ssh_config(session).credential = Some(CredentialChoice::Use(credential));
        }
        ssh_config(&mut b).options.agent_forwarding = Some(true);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[a.clone(), b.clone()]);
        let mut bulk = form(&[a.clone(), b.clone()]);

        bulk.edit(reset(FieldId::TerminalColor)).expect("color");
        bulk.edit(reset(FieldId::TabTitle)).expect("tab text");
        assert!(bulk.inherits(FieldId::TerminalColor) && !bulk.is_set(FieldId::TerminalColor));
        assert!(!bulk.is_touched(FieldId::Credential));
        let result = store.save_bulk(&bulk).expect("valid");

        assert_eq!(result.saved, [a.id, b.id]);
        for before in [a, b] {
            let mut expected = before.clone();
            expected.terminal.color_profile = None;
            expected.terminal.tab_title = TabTitle::default();
            assert_eq!(
                stored(dir.path(), before.id),
                expected,
                "the other profiles, credential, agent flag, ports and hosts are as they were"
            );
        }
    }

    #[test]
    fn touching_only_the_blink_changes_only_the_blink_of_a_mixed_ssh_and_telnet_selection() {
        let lab = folder("Lab", None);
        let mut ssh = ssh_session("ssh", lab.id, "10.0.0.1");
        ssh.terminal.scrollback_lines = Some(3000);
        let mut tel = telnet("tel", lab.id, "10.0.0.2");
        tel.terminal.cursor_blink = Some(true);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[ssh.clone(), tel.clone()]);
        let mut bulk = form(&[ssh.clone(), tel.clone()]);
        for field in [
            FieldId::TerminalCursorBlink,
            FieldId::TerminalScrollback,
            FieldId::TerminalTextBlink,
        ] {
            assert!(
                bulk.applies_to_all(field) && bulk.offers_inherit(field),
                "{field:?}"
            );
        }

        bulk.edit(Edit::Terminal(TerminalEdit::CursorBlink(Some(false))))
            .expect("blink");
        assert!(bulk.is_set(FieldId::TerminalCursorBlink));
        assert!(!bulk.is_touched(FieldId::TerminalScrollback));
        let result = store.save_bulk(&bulk).expect("valid");

        assert_eq!(result.saved, [ssh.id, tel.id]);
        for before in [ssh, tel] {
            let mut expected = before.clone();
            expected.terminal.cursor_blink = Some(false);
            assert_eq!(stored(dir.path(), before.id), expected);
        }
    }

    #[test]
    fn touching_only_the_text_blink_changes_only_the_text_blink_and_its_reset_clears_only_it() {
        let lab = folder("Lab", None);
        let mut ssh = ssh_session("ssh", lab.id, "10.0.0.1");
        ssh.terminal.cursor_blink = Some(false);
        let mut tel = telnet("tel", lab.id, "10.0.0.2");
        tel.terminal.scrollback_lines = Some(500);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[ssh.clone(), tel.clone()]);
        let mut bulk = form(&[ssh.clone(), tel.clone()]);
        assert!(bulk.applies_to_all(FieldId::TerminalTextBlink));
        assert!(bulk.offers_inherit(FieldId::TerminalTextBlink));

        bulk.edit(Edit::Terminal(TerminalEdit::TextBlink(Some(false))))
            .expect("text blink");
        assert!(bulk.is_set(FieldId::TerminalTextBlink));
        for other in [FieldId::TerminalCursorBlink, FieldId::TerminalScrollback] {
            assert!(!bulk.is_touched(other), "{other:?}");
        }
        let result = store.save_bulk(&bulk).expect("valid");

        assert_eq!(result.saved, [ssh.id, tel.id]);
        for before in [&ssh, &tel] {
            let mut expected = before.clone();
            expected.terminal.text_blink = Some(false);
            assert_eq!(&stored(dir.path(), before.id), &expected);
        }

        bulk.edit(reset(FieldId::TerminalTextBlink))
            .expect("text blink");
        assert!(bulk.inherits(FieldId::TerminalTextBlink));
        store.save_bulk(&bulk).expect("valid");

        for before in [&ssh, &tel] {
            assert_eq!(&stored(dir.path(), before.id), before, "only the unit goes");
        }
    }

    #[test]
    fn a_typography_edit_sets_only_the_touched_units_of_the_selected_sessions() {
        let lab = folder("Lab", None);
        let mut ssh = ssh_session("ssh", lab.id, "10.0.0.1");
        ssh.terminal.line_height = Some(1.5);
        let tel = telnet("tel", lab.id, "10.0.0.2");
        let outside = ssh_session("outside", lab.id, "10.0.0.3");
        let (dir, store) = store_with(
            std::slice::from_ref(&lab),
            &[ssh.clone(), tel.clone(), outside.clone()],
        );
        let mut bulk = form(&[ssh.clone(), tel.clone()]);
        for field in [
            FieldId::TerminalFontFamily,
            FieldId::TerminalFontSize,
            FieldId::TerminalLineHeight,
            FieldId::TerminalLetterSpacing,
            FieldId::TerminalBoldIsBright,
            FieldId::TerminalBoldWeight,
        ] {
            assert!(
                bulk.applies_to_all(field) && bulk.offers_inherit(field),
                "{field:?}"
            );
        }

        bulk.edit(Edit::Terminal(TerminalEdit::FontSize("18".to_owned())))
            .expect("size");
        bulk.edit(Edit::Terminal(TerminalEdit::FontFamily(FontFamily::new(
            "Fira Code",
        ))))
        .expect("family");
        bulk.edit(Edit::Terminal(TerminalEdit::BoldIsBright(Some(true))))
            .expect("bold");
        assert!(!bulk.is_touched(FieldId::TerminalLineHeight));
        let result = store.save_bulk(&bulk).expect("valid");

        assert_eq!(result.saved, [ssh.id, tel.id]);
        for before in [&ssh, &tel] {
            let mut expected = before.clone();
            expected.terminal.font_size = Some(18.0);
            expected.terminal.font_family = FontFamily::new("Fira Code");
            expected.terminal.bold_is_bright = Some(true);
            assert_eq!(&stored(dir.path(), before.id), &expected);
        }
        assert_eq!(stored(dir.path(), outside.id), outside, "not selected");

        bulk.edit(Edit::Terminal(TerminalEdit::LetterSpacing(
            "wide".to_owned(),
        )))
        .expect("spacing");
        let refused = store
            .save_bulk(&bulk)
            .expect_err("a bad number writes nothing");
        assert!(
            format!("{refused:?}").contains("LetterSpacingInvalid"),
            "{refused:?}"
        );

        let mut bulk = form(&[ssh.clone(), tel.clone()]);
        bulk.edit(reset(FieldId::TerminalFontSize)).expect("size");
        store.save_bulk(&bulk).expect("valid");
        for before in [&ssh, &tel] {
            let after = stored(dir.path(), before.id);
            assert_eq!(after.terminal.font_size, None, "reset clears the unit");
            assert_eq!(after.terminal.bold_is_bright, Some(true), "untouched");
        }
    }

    #[test]
    fn blocking_script_reads_applies_to_every_session_and_has_no_reset() {
        let lab = folder("Lab", None);
        let ssh = ssh_session("ssh", lab.id, "10.0.0.1");
        let mut tel = telnet("tel", lab.id, "10.0.0.2");
        tel.terminal.scripts_read_blocked = true;
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[ssh.clone(), tel.clone()]);
        let mut bulk = form(&[ssh.clone(), tel.clone()]);
        let field = FieldId::TerminalScriptsRead;
        assert!(bulk.applies_to_all(field));
        assert!(!bulk.offers_inherit(field), "a session's own choice");
        assert_eq!(bulk.edit(reset(field)), Err(Rejected(field)));

        bulk.edit(Edit::Terminal(TerminalEdit::CursorBlink(Some(false))))
            .expect("blink");
        store.save_bulk(&bulk).expect("valid");
        let kept: Vec<bool> = [&ssh, &tel]
            .map(|before| stored(dir.path(), before.id).terminal.scripts_read_blocked)
            .to_vec();
        assert_eq!(kept, [false, true], "left unchanged, each keeps its own");

        bulk.edit(Edit::Terminal(TerminalEdit::ScriptsMayRead(false)))
            .expect("block");
        assert!(bulk.is_set(field));
        store.save_bulk(&bulk).expect("valid");
        for before in [&ssh, &tel] {
            assert!(stored(dir.path(), before.id).terminal.scripts_read_blocked);
        }

        bulk.edit(Edit::Terminal(TerminalEdit::ScriptsMayRead(true)))
            .expect("allow");
        store.save_bulk(&bulk).expect("valid");
        for before in [&ssh, &tel] {
            assert!(!stored(dir.path(), before.id).terminal.scripts_read_blocked);
        }
    }

    #[test]
    fn a_selection_with_a_remote_desktop_does_not_offer_the_script_read_choice() {
        let lab = folder("Lab", None);
        let bulk = form(&[
            ssh_session("ssh", lab.id, "10.0.0.1"),
            of_kind(ProtocolKind::Vnc, lab.id),
        ]);

        assert!(!bulk.applies_to_all(FieldId::TerminalScriptsRead));
    }

    #[test]
    fn a_typed_scrollback_is_set_in_every_session_and_a_bad_one_writes_nothing() {
        let lab = folder("Lab", None);
        let ssh = ssh_session("ssh", lab.id, "10.0.0.1");
        let mut serial = Session {
            protocol: blank_config(ProtocolKind::Serial),
            ..ssh_session("serial", lab.id, "h")
        };
        if let ProtocolConfig::Serial(config) = &mut serial.protocol {
            config.port = "COM1".to_owned();
        }
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[ssh.clone(), serial.clone()]);
        let mut bulk = form(&[ssh.clone(), serial.clone()]);

        bulk.edit(Edit::Terminal(TerminalEdit::Scrollback("many".to_owned())))
            .expect("typed");
        let errors = store.save_bulk(&bulk).err();
        assert!(
            format!("{errors:?}").contains("ScrollbackInvalid"),
            "{errors:?}"
        );
        for before in [&ssh, &serial] {
            assert_eq!(&stored(dir.path(), before.id), before, "nothing written");
        }

        bulk.edit(Edit::Terminal(TerminalEdit::Scrollback("0".to_owned())))
            .expect("typed");
        store.save_bulk(&bulk).expect("valid");

        for before in [ssh, serial] {
            let mut expected = before.clone();
            expected.terminal.scrollback_lines = Some(0);
            assert_eq!(stored(dir.path(), before.id), expected);
        }
    }

    #[test]
    fn a_typed_scrollback_above_the_administrators_cap_is_refused_in_a_bulk_edit() {
        let lab = folder("Lab", None);
        let ssh = ssh_session("ssh", lab.id, "10.0.0.1");
        let other = ssh_session("other", lab.id, "10.0.0.2");
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[ssh.clone(), other.clone()]);
        let mut bulk = BulkForm::from_sessions(
            &[ssh.clone(), other.clone()],
            FieldPolicy::default().with_scrollback_cap(Some(10_000)),
        );

        bulk.edit(Edit::Terminal(TerminalEdit::Scrollback("15000".to_owned())))
            .expect("typed");
        let errors = store.save_bulk(&bulk).expect_err("above the cap");
        assert_eq!(
            errors,
            [FormError::new(
                FieldId::TerminalScrollback,
                ErrorKind::ScrollbackAboveCap
            )]
        );
        assert_eq!(stored(dir.path(), ssh.id), ssh, "nothing written");

        bulk.edit(Edit::Terminal(TerminalEdit::Scrollback("10000".to_owned())))
            .expect("typed");
        store.save_bulk(&bulk).expect("the cap itself is fine");
        for before in [ssh, other] {
            let mut expected = before.clone();
            expected.terminal.scrollback_lines = Some(10_000);
            assert_eq!(stored(dir.path(), before.id), expected);
        }
    }

    #[test]
    fn a_remote_desktop_in_the_selection_removes_the_blink_and_scrollback_rows() {
        let lab = folder("Lab", None);
        let with = |kind| form(&[of_kind(ProtocolKind::Ssh, lab.id), of_kind(kind, lab.id)]);
        for kind in [ProtocolKind::Rdp, ProtocolKind::Vnc, ProtocolKind::Ftp] {
            let mixed = with(kind);
            for field in [
                FieldId::TerminalCursorBlink,
                FieldId::TerminalScrollback,
                FieldId::TerminalTextBlink,
            ] {
                assert!(!mixed.applies_to_all(field), "{kind:?} {field:?}");
            }
        }
        let mut rdp = with(ProtocolKind::Rdp);
        assert_eq!(
            rdp.edit(Edit::Terminal(TerminalEdit::CursorBlink(Some(true)))),
            Err(Rejected(FieldId::TerminalCursorBlink))
        );
        assert_eq!(
            rdp.edit(Edit::Terminal(TerminalEdit::TextBlink(Some(true)))),
            Err(Rejected(FieldId::TerminalTextBlink))
        );
        assert!(with(ProtocolKind::Serial).applies_to_all(FieldId::TerminalScrollback));
    }

    #[test]
    fn a_reset_of_the_blink_and_scrollback_clears_only_the_touched_units() {
        let lab = folder("Lab", None);
        let mut a = ssh_session("a", lab.id, "10.0.0.1");
        let mut b = telnet("b", lab.id, "10.0.0.2");
        for session in [&mut a, &mut b] {
            session.terminal.cursor_blink = Some(false);
            session.terminal.scrollback_lines = Some(500);
            session.terminal.copy_on_select = Some(true);
        }
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[a.clone(), b.clone()]);
        let mut bulk = form(&[a.clone(), b.clone()]);

        bulk.edit(reset(FieldId::TerminalScrollback))
            .expect("scrollback");
        assert!(bulk.inherits(FieldId::TerminalScrollback));
        assert!(!bulk.is_touched(FieldId::TerminalCursorBlink));
        store.save_bulk(&bulk).expect("valid");

        for before in [&a, &b] {
            let mut expected = before.clone();
            expected.terminal.scrollback_lines = None;
            assert_eq!(&stored(dir.path(), before.id), &expected, "the blink stays");
        }

        bulk.edit(reset(FieldId::TerminalCursorBlink))
            .expect("blink");
        store.save_bulk(&bulk).expect("valid");

        for before in [&a, &b] {
            let mut expected = before.clone();
            expected.terminal.scrollback_lines = None;
            expected.terminal.cursor_blink = None;
            assert_eq!(&stored(dir.path(), before.id), &expected);
        }
    }

    #[test]
    fn a_reset_connect_through_and_forwards_work_on_explicit_and_inheriting_sessions() {
        let lab = folder("Lab", None);
        let jump = ssh_session("jump", lab.id, "10.0.0.9");
        let mut a = ssh_session("a", lab.id, "10.0.0.1");
        ssh_config(&mut a).proxy = Some(ProxyRef::Session(jump.id).into());
        ssh_config(&mut a).options.forwards = Some(vec![forward(8000)]);
        let b = ssh_session("b", lab.id, "10.0.0.2");
        let mut c = ssh_session("c", lab.id, "10.0.0.3");
        ssh_config(&mut c).proxy = Some(ProxyChoice::Direct);
        ssh_config(&mut c).options.forwards = Some(Vec::new());
        let sessions = [a.clone(), b.clone(), c.clone()];
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[jump, a, b.clone(), c]);
        let mut bulk = form(&sessions);

        bulk.edit(reset(FieldId::Jump)).expect("connect through");
        bulk.edit(reset(FieldId::Forwarding)).expect("forwards");
        let result = store.save_bulk(&bulk).expect("valid");

        assert_eq!(result.saved, [sessions[0].id, sessions[2].id]);
        assert_eq!(result.unchanged, [b.id], "it inherited both already");
        for session in &sessions {
            let ProtocolConfig::Ssh(config) = stored(dir.path(), session.id).protocol else {
                panic!("ssh");
            };
            assert_eq!(config.proxy, None);
            assert_eq!(config.options.forwards, None);
        }
    }

    #[test]
    fn a_custom_color_is_written_to_every_selected_session_and_a_bad_hex_blocks_the_save() {
        use transitus_core::model::{Rgb, SessionAccent};

        let lab = folder("Lab", None);
        let mut a = ssh_session("a", lab.id, "10.0.0.1");
        a.accent = Some(SessionAccent::Red);
        let b = ssh_session("b", lab.id, "10.0.0.2");
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[a.clone(), b.clone()]);
        let mut bulk = form(&[a.clone(), b.clone()]);

        assert!(bulk.applies_to_all(FieldId::Accent));
        bulk.edit(Edit::AccentCustom).expect("custom");
        bulk.edit(Edit::AccentCustomText("#12".to_owned()))
            .expect("typing");
        assert!(
            bulk.validate(&store)
                .iter()
                .any(|error| error.kind == ErrorKind::AccentInvalid)
        );

        bulk.edit(Edit::AccentCustomText("#1A2b3c".to_owned()))
            .expect("typing");
        store.save_bulk(&bulk).expect("valid");

        let custom = Some(SessionAccent::Custom(Rgb {
            r: 0x1a,
            g: 0x2b,
            b: 0x3c,
        }));
        for id in [a.id, b.id] {
            assert_eq!(stored(dir.path(), id).accent, custom);
        }
    }

    #[test]
    fn a_value_set_later_wins_over_a_reset_and_a_reset_wins_over_a_value_set_earlier() {
        let lab = folder("Lab", None);
        let mut a = ssh_session("a", lab.id, "10.0.0.1");
        a.terminal.color_profile = Some(ProfileChoice::Use(ColorProfileId::random()));
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&a));
        let mut bulk = form(std::slice::from_ref(&a));
        let color = ColorProfileId::random();
        let set = Edit::Terminal(TerminalEdit::ColorProfile(Some(ProfileChoice::Use(color))));

        bulk.edit(set.clone()).expect("set");
        bulk.edit(reset(FieldId::TerminalColor)).expect("reset");
        assert_eq!(
            bulk.change_of(FieldId::TerminalColor),
            Some(BulkChange::Inherit)
        );
        store.save_bulk(&bulk).expect("valid");
        assert_eq!(stored(dir.path(), a.id).terminal.color_profile, None);

        bulk.edit(set).expect("set again");
        assert_eq!(
            bulk.change_of(FieldId::TerminalColor),
            Some(BulkChange::Set)
        );
        store.save_bulk(&bulk).expect("valid");
        assert_eq!(
            stored(dir.path(), a.id).terminal.color_profile,
            Some(ProfileChoice::Use(color))
        );
    }

    #[test]
    fn only_inheritable_units_can_be_reset_and_leaving_a_reset_makes_it_unchanged() {
        let lab = folder("Lab", None);
        let mut bulk = form(&[ssh_session("a", lab.id, "10.0.0.1")]);

        for field in [FieldId::Host, FieldId::Description, FieldId::Folder] {
            assert_eq!(bulk.edit(reset(field)), Err(Rejected(field)), "{field:?}");
            assert!(!bulk.offers_inherit(field), "{field:?}");
        }
        assert!(!bulk.is_dirty());
        for field in [
            FieldId::Port,
            FieldId::Jump,
            FieldId::SshUsername,
            FieldId::X11,
        ] {
            assert!(bulk.offers_inherit(field), "{field:?}");
        }
        assert!(
            !bulk.offers_inherit(FieldId::SshAlgorithms),
            "the profile row carries the reset of the algorithm unit"
        );

        bulk.edit(reset(FieldId::Port)).expect("port");
        assert!(bulk.is_dirty());
        bulk.reset(FieldId::Port);
        assert!(!bulk.is_dirty() && bulk.change_of(FieldId::Port).is_none());
    }

    #[test]
    fn resetting_the_algorithm_profile_resets_the_inline_set_too_and_a_profile_chosen_after_stays()
    {
        let lab = folder("Lab", None);
        let first = transitus_core::model::SshConfigProfileId::random();
        let later = transitus_core::model::SshConfigProfileId::random();
        let mut a = ssh_session("a", lab.id, "10.0.0.1");
        ssh_config(&mut a).algorithm_profile = Some(first);
        ssh_config(&mut a).options.algorithm_override =
            Some(transitus_core::model::InlineAlgorithms::default());
        let b = ssh_session("b", lab.id, "10.0.0.2");
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[a.clone(), b.clone()]);
        let mut bulk = form(&[a.clone(), b.clone()]);

        bulk.edit(reset(FieldId::SshProfile)).expect("profile");
        assert!(bulk.inherits(FieldId::SshProfile) && bulk.inherits(FieldId::SshAlgorithms));
        store.save_bulk(&bulk).expect("valid");
        for id in [a.id, b.id] {
            let mut session = stored(dir.path(), id);
            assert_eq!(ssh_config(&mut session).algorithm_profile, None);
            assert_eq!(ssh_config(&mut session).options.algorithm_override, None);
        }

        bulk.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Profile(Some(
            later,
        )))))
        .expect("profile");
        assert!(bulk.is_set(FieldId::SshProfile) && bulk.inherits(FieldId::SshAlgorithms));
        store.save_bulk(&bulk).expect("valid");
        for id in [a.id, b.id] {
            let mut session = stored(dir.path(), id);
            assert_eq!(ssh_config(&mut session).algorithm_profile, Some(later));
            assert_eq!(ssh_config(&mut session).options.algorithm_override, None);
        }
    }

    #[test]
    fn resetting_the_tab_text_drops_a_template_typed_for_it() {
        let lab = folder("Lab", None);
        let mut a = ssh_session("a", lab.id, "10.0.0.1");
        a.terminal.tab_title = TabTitle {
            mode: TabTitleMode::Name,
            template: String::new(),
        };
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&a));
        let mut bulk = form(std::slice::from_ref(&a));
        bulk.edit(Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Template)))
            .expect("mode");
        bulk.edit(Edit::TabTitle(TabTitleEdit::Template("{host}".to_owned())))
            .expect("template");
        assert!(bulk.is_set(FieldId::TabTitleTemplate));

        bulk.edit(reset(FieldId::TabTitle)).expect("reset");

        assert!(!bulk.is_touched(FieldId::TabTitleTemplate));
        store.save_bulk(&bulk).expect("valid");
        assert_eq!(
            stored(dir.path(), a.id).terminal.tab_title,
            TabTitle::default()
        );
    }

    #[test]
    fn the_remote_action_bar_is_set_or_reset_on_rdp_or_vnc_selections_only() {
        let lab = folder("Lab", None);
        let mut off = of_kind(ProtocolKind::Rdp, lab.id);
        off.name = "off".to_owned();
        let mut inheriting = of_kind(ProtocolKind::Rdp, lab.id);
        inheriting.id = SessionId::random();
        inheriting.name = "inheriting".to_owned();
        if let ProtocolConfig::Rdp(config) = &mut off.protocol {
            config.action_bar = Some(false);
        }
        let (dir, store) = store_with(
            std::slice::from_ref(&lab),
            &[off.clone(), inheriting.clone()],
        );
        let mut bulk = form(&[off.clone(), inheriting.clone()]);
        assert!(bulk.applies_to_all(FieldId::RdpActionBar));
        assert!(!bulk.applies_to_all(FieldId::VncActionBar));
        let action_bar = |dir: &Path, id| match stored(dir, id).protocol {
            ProtocolConfig::Rdp(config) => config.action_bar,
            other => panic!("rdp, found {other:?}"),
        };

        bulk.edit(Edit::Protocol(ProtocolEdit::Rdp(RdpEdit::ActionBar(true))))
            .expect("action bar");
        store.save_bulk(&bulk).expect("valid");
        assert_eq!(action_bar(dir.path(), off.id), Some(true));
        assert_eq!(action_bar(dir.path(), inheriting.id), Some(true));

        bulk.edit(reset(FieldId::RdpActionBar)).expect("reset");
        store.save_bulk(&bulk).expect("valid");
        assert_eq!(action_bar(dir.path(), off.id), None);
        assert_eq!(action_bar(dir.path(), inheriting.id), None);

        let vnc = form(&[of_kind(ProtocolKind::Vnc, lab.id)]);
        assert!(vnc.applies_to_all(FieldId::VncActionBar));
        assert!(!vnc.applies_to_all(FieldId::RdpActionBar));
        let mixed = form(&[
            of_kind(ProtocolKind::Rdp, lab.id),
            of_kind(ProtocolKind::Vnc, lab.id),
        ]);
        assert!(!mixed.applies_to_all(FieldId::RdpActionBar));
        assert!(!mixed.applies_to_all(FieldId::VncActionBar));
    }

    #[test]
    fn the_webauthn_rows_set_every_rdp_session_and_leave_the_untouched_ones_alone() {
        let lab = folder("Lab", None);
        let sessions: Vec<Session> = ["a", "b", "c"]
            .into_iter()
            .map(|name| {
                let mut session = of_kind(ProtocolKind::Rdp, lab.id);
                session.id = SessionId::random();
                session.name = name.to_owned();
                session
            })
            .collect();
        let (dir, store) = store_with(std::slice::from_ref(&lab), &sessions);
        let channels = |id| match stored(dir.path(), id).protocol {
            ProtocolConfig::Rdp(config) => {
                (config.channels.webauthn, config.channels.webauthn_prompt)
            }
            other => panic!("rdp, found {other:?}"),
        };
        let mut bulk = form(&sessions);
        assert!(bulk.applies_to_all(FieldId::RdpWebAuthn));
        assert!(bulk.applies_to_all(FieldId::RdpWebAuthnPrompt));

        store.save_bulk(&bulk).expect("valid");
        for session in &sessions {
            assert_eq!(channels(session.id), (None, None), "leave changes none");
        }

        bulk.edit(Edit::Protocol(ProtocolEdit::Rdp(RdpEdit::WebAuthn(true))))
            .expect("redirection");
        store.save_bulk(&bulk).expect("valid");
        for session in &sessions {
            assert_eq!(channels(session.id), (Some(true), None), "{}", session.name);
        }

        bulk.edit(Edit::Protocol(ProtocolEdit::Rdp(RdpEdit::WebAuthnPrompt(
            false,
        ))))
        .expect("prompt");
        store.save_bulk(&bulk).expect("valid");
        for session in &sessions {
            assert_eq!(channels(session.id), (Some(true), Some(false)));
        }

        bulk.edit(reset(FieldId::RdpWebAuthnPrompt)).expect("reset");
        store.save_bulk(&bulk).expect("valid");
        for session in &sessions {
            assert_eq!(channels(session.id), (Some(true), None));
        }
    }

    #[test]
    fn the_audio_output_row_sets_every_rdp_session_and_resets_to_inherited() {
        let lab = folder("Lab", None);
        let sessions: Vec<Session> = ["a", "b"]
            .into_iter()
            .map(|name| {
                let mut session = of_kind(ProtocolKind::Rdp, lab.id);
                session.id = SessionId::random();
                session.name = name.to_owned();
                session
            })
            .collect();
        let (dir, store) = store_with(std::slice::from_ref(&lab), &sessions);
        let audio = |id| match stored(dir.path(), id).protocol {
            ProtocolConfig::Rdp(config) => config.channels.audio_output,
            other => panic!("rdp, found {other:?}"),
        };
        let mut bulk = form(&sessions);
        assert!(bulk.applies_to_all(FieldId::RdpAudioOutput));

        bulk.edit(Edit::Protocol(ProtocolEdit::Rdp(RdpEdit::AudioOutput(
            true,
        ))))
        .expect("audio on");
        store.save_bulk(&bulk).expect("valid");
        for session in &sessions {
            assert_eq!(audio(session.id), Some(true), "{}", session.name);
        }

        bulk.edit(reset(FieldId::RdpAudioOutput)).expect("reset");
        store.save_bulk(&bulk).expect("valid");
        for session in &sessions {
            assert_eq!(audio(session.id), None, "{}", session.name);
        }
    }

    #[test]
    fn the_h264_row_sets_every_rdp_session_and_resets_to_inherited() {
        let lab = folder("Lab", None);
        let sessions: Vec<Session> = ["a", "b"]
            .into_iter()
            .map(|name| {
                let mut session = of_kind(ProtocolKind::Rdp, lab.id);
                session.id = SessionId::random();
                session.name = name.to_owned();
                session
            })
            .collect();
        let (dir, store) = store_with(std::slice::from_ref(&lab), &sessions);
        let h264 = |id| match stored(dir.path(), id).protocol {
            ProtocolConfig::Rdp(config) => config.channels.h264,
            other => panic!("rdp, found {other:?}"),
        };
        let mut bulk = form(&sessions);
        assert!(bulk.applies_to_all(FieldId::RdpH264));

        bulk.edit(Edit::Protocol(ProtocolEdit::Rdp(RdpEdit::H264(true))))
            .expect("H.264 on");
        store.save_bulk(&bulk).expect("valid");
        for session in &sessions {
            assert_eq!(h264(session.id), Some(true), "{}", session.name);
        }

        bulk.edit(reset(FieldId::RdpH264)).expect("reset");
        store.save_bulk(&bulk).expect("valid");
        for session in &sessions {
            assert_eq!(h264(session.id), None, "{}", session.name);
        }
    }

    #[test]
    fn the_action_bar_position_is_set_or_reset_on_rdp_selections_only() {
        use transitus_core::model::RdpBarPosition;

        let lab = folder("Lab", None);
        let mut right = of_kind(ProtocolKind::Rdp, lab.id);
        right.name = "right".to_owned();
        let mut inheriting = of_kind(ProtocolKind::Rdp, lab.id);
        inheriting.id = SessionId::random();
        inheriting.name = "inheriting".to_owned();
        if let ProtocolConfig::Rdp(config) = &mut right.protocol {
            config.action_bar_position = Some(RdpBarPosition::Right);
        }
        let (dir, store) = store_with(
            std::slice::from_ref(&lab),
            &[right.clone(), inheriting.clone()],
        );
        let mut bulk = form(&[right.clone(), inheriting.clone()]);
        assert!(bulk.applies_to_all(FieldId::RdpActionBarPosition));
        let position = |dir: &Path, id| match stored(dir, id).protocol {
            ProtocolConfig::Rdp(config) => config.action_bar_position,
            other => panic!("rdp, found {other:?}"),
        };

        bulk.edit(Edit::Protocol(ProtocolEdit::Rdp(
            RdpEdit::ActionBarPosition(RdpBarPosition::Top),
        )))
        .expect("position");
        store.save_bulk(&bulk).expect("valid");
        assert_eq!(position(dir.path(), right.id), Some(RdpBarPosition::Top));
        assert_eq!(
            position(dir.path(), inheriting.id),
            Some(RdpBarPosition::Top)
        );

        bulk.edit(reset(FieldId::RdpActionBarPosition))
            .expect("reset");
        store.save_bulk(&bulk).expect("valid");
        assert_eq!(position(dir.path(), right.id), None);
        assert_eq!(position(dir.path(), inheriting.id), None);

        assert!(
            !form(&[of_kind(ProtocolKind::Vnc, lab.id)])
                .applies_to_all(FieldId::RdpActionBarPosition)
        );
        let mixed = form(&[
            of_kind(ProtocolKind::Rdp, lab.id),
            of_kind(ProtocolKind::Vnc, lab.id),
        ]);
        assert!(!mixed.applies_to_all(FieldId::RdpActionBarPosition));
    }
    #[test]
    fn the_gateway_is_set_or_reset_on_rdp_selections_only() {
        use super::super::protocol_tabs::GatewayMode;

        let lab = folder("Lab", None);
        let mut one = of_kind(ProtocolKind::Rdp, lab.id);
        one.name = "one".to_owned();
        let mut two = of_kind(ProtocolKind::Rdp, lab.id);
        two.id = SessionId::random();
        two.name = "two".to_owned();
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[one.clone(), two.clone()]);
        let mut bulk = form(&[one.clone(), two.clone()]);
        assert!(bulk.applies_to_all(FieldId::RdpGateway));
        let gateway = |dir: &Path, id| match stored(dir, id).protocol {
            ProtocolConfig::Rdp(config) => config.gateway,
            other => panic!("rdp, found {other:?}"),
        };
        let rdp = |edit| Edit::Protocol(ProtocolEdit::Rdp(edit));

        bulk.edit(rdp(RdpEdit::GatewayMode(GatewayMode::Custom)))
            .expect("mode");
        bulk.edit(rdp(RdpEdit::GatewayHost("gw.example.com".to_owned())))
            .expect("host");
        bulk.edit(rdp(RdpEdit::GatewayPort("8443".to_owned())))
            .expect("port");
        store.save_bulk(&bulk).expect("valid");
        for id in [one.id, two.id] {
            let saved = gateway(dir.path(), id).expect("a gateway");
            let via = saved.via().expect("through a gateway");
            assert_eq!(
                (via.host.as_str(), via.port),
                ("gw.example.com", Some(8443))
            );
        }

        bulk.edit(reset(FieldId::RdpGateway)).expect("reset");
        store.save_bulk(&bulk).expect("valid");
        assert_eq!(gateway(dir.path(), one.id), None);
        assert_eq!(gateway(dir.path(), two.id), None);

        let vnc = form(&[of_kind(ProtocolKind::Vnc, lab.id)]);
        assert!(!vnc.applies_to_all(FieldId::RdpGateway));
        let mixed = form(&[
            of_kind(ProtocolKind::Rdp, lab.id),
            of_kind(ProtocolKind::Vnc, lab.id),
        ]);
        assert!(!mixed.applies_to_all(FieldId::RdpGateway));
    }

    #[test]
    fn the_protocol_profile_is_offered_for_one_protocol_only_and_set_on_every_session() {
        let lab = folder("Lab", None);
        let a = ssh_session("a", lab.id, "10.0.0.1");
        let b = ssh_session("b", lab.id, "10.0.0.2");
        let tel = telnet("tel", lab.id, "10.0.0.3");
        let (dir, store) = store_with(
            std::slice::from_ref(&lab),
            &[a.clone(), b.clone(), tel.clone()],
        );
        let profile = SshProtocolProfile::empty("Lab".to_owned());
        save_profile(dir.path(), &profile);

        let mut mixed = form(&[a.clone(), tel.clone()]);
        assert!(!mixed.applies_to_all(FieldId::ProtocolProfile));
        assert_eq!(
            mixed.edit(Edit::ProtocolProfile(Some(profile.id))),
            Err(Rejected(FieldId::ProtocolProfile))
        );
        let mut bulk = form(&[a.clone(), b.clone()]);
        assert!(bulk.applies_to_all(FieldId::ProtocolProfile));

        bulk.edit(Edit::ProtocolProfile(Some(profile.id)))
            .expect("profile");
        store.save_bulk(&bulk).expect("valid");
        for id in [a.id, b.id] {
            assert_eq!(stored(dir.path(), id).protocol_profile, Some(profile.id));
        }

        bulk.edit(Edit::ProtocolProfile(None)).expect("default");
        store.save_bulk(&bulk).expect("valid");
        for id in [a.id, b.id] {
            assert_eq!(stored(dir.path(), id).protocol_profile, None);
        }
    }

    #[test]
    fn a_profile_that_closes_a_loop_for_one_session_fails_that_session_only() {
        let lab = folder("Lab", None);
        let a = ssh_session("a", lab.id, "10.0.0.1");
        let b = ssh_session("b", lab.id, "10.0.0.2");
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[a.clone(), b.clone()]);
        let mut profile = SshProtocolProfile::empty("Via a".to_owned());
        profile.connect_through.connect_through = Some(ProxyRef::Session(a.id).into());
        save_profile(dir.path(), &profile);
        let mut bulk = form(&[a.clone(), b.clone()]);

        bulk.edit(Edit::ProtocolProfile(Some(profile.id)))
            .expect("profile");
        let result = store.save_bulk(&bulk).expect("valid");

        assert_eq!(result.saved, [b.id]);
        assert!(
            matches!(
                result.failed.as_slice(),
                [(looped, EditorError::Loop(_))] if *looped == a.id
            ),
            "{:?}",
            result.failed
        );
        assert_eq!(stored(dir.path(), a.id).protocol_profile, None);
        assert_eq!(stored(dir.path(), b.id).protocol_profile, Some(profile.id));
    }

    #[test]
    fn a_locked_unit_refuses_set_and_reset_and_the_rest_of_the_edit_is_saved() {
        let lab = folder("Lab", None);
        let jump = ssh_session("jump", lab.id, "10.0.0.9");
        let mut a = ssh_session("a", lab.id, "10.0.0.1");
        ssh_config(&mut a).proxy = Some(ProxyRef::Session(jump.id).into());
        a.terminal.tab_title = TabTitle {
            mode: TabTitleMode::Name,
            template: String::new(),
        };
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[jump, a.clone()]);
        let mut bulk = BulkForm::from_sessions(
            std::slice::from_ref(&a),
            FieldPolicy::locking([FieldId::Jump]),
        );

        assert_eq!(
            bulk.edit(reset(FieldId::Jump)),
            Err(Rejected(FieldId::Jump))
        );
        assert_eq!(
            bulk.edit(Edit::JumpKind(JumpKind::Direct)),
            Err(Rejected(FieldId::Jump))
        );
        assert!(!bulk.offers_inherit(FieldId::Jump));
        bulk.edit(reset(FieldId::TabTitle)).expect("tab text");
        let result = store.save_bulk(&bulk).expect("valid");

        assert_eq!((result.saved.len(), result.failed.len()), (1, 0));
        let mut expected = a.clone();
        expected.terminal.tab_title = TabTitle::default();
        assert_eq!(stored(dir.path(), a.id), expected, "the hop is as stored");
    }

    #[test]
    fn a_profile_that_turns_a_locked_feature_on_fails_the_session_it_changes_and_no_other() {
        let lab = folder("Lab", None);
        let mut changes = ssh_session("changes", lab.id, "10.0.0.1");
        ssh_config(&mut changes).options.agent_forwarding = None;
        let mut keeps = ssh_session("keeps", lab.id, "10.0.0.2");
        ssh_config(&mut keeps).options.agent_forwarding = Some(false);
        let (dir, store) = store_with(
            std::slice::from_ref(&lab),
            &[changes.clone(), keeps.clone()],
        );
        let mut profile = SshProtocolProfile::empty("Agent".to_owned());
        profile.ssh_extras.agent_forwarding = Some(true);
        save_profile(dir.path(), &profile);
        let policy = FieldPolicy::from_settings(
            &LockedFields {
                ssh_agent_forwarding: true,
                ..LockedFields::default()
            },
            SessionLogPolicy::unrestricted(),
        );
        let mut bulk = BulkForm::from_sessions(&[changes.clone(), keeps.clone()], policy);

        bulk.edit(Edit::ProtocolProfile(Some(profile.id)))
            .expect("profile");
        let result = store.save_bulk(&bulk).expect("valid");

        assert_eq!(result.saved, [keeps.id]);
        assert!(
            matches!(
                result.failed.as_slice(),
                [(id, EditorError::Locked(LockedSessionField::SshAgentForwarding))]
                    if *id == changes.id
            ),
            "{:?}",
            result.failed
        );
        assert_eq!(stored(dir.path(), changes.id), changes);
        assert_eq!(
            stored(dir.path(), keeps.id).protocol_profile,
            Some(profile.id)
        );
    }

    #[test]
    fn a_reset_that_would_inherit_a_locked_feature_on_is_refused_per_session() {
        let lab = folder("Lab", None);
        let mut declined = of_kind(ProtocolKind::Rdp, lab.id);
        declined.name = "declined".to_owned();
        let mut already = of_kind(ProtocolKind::Rdp, lab.id);
        already.id = SessionId::random();
        already.name = "already".to_owned();
        if let ProtocolConfig::Rdp(config) = &mut declined.protocol {
            config.channels.smartcard = Some(RdpShare::On(RdpSmartCardShare {
                reader: "Own".to_owned(),
                sign_in_without_nla: false,
            }));
        }
        let (dir, store) = store_with(
            std::slice::from_ref(&lab),
            &[declined.clone(), already.clone()],
        );
        let mut profile = RdpProtocolProfile::empty("Card".to_owned());
        profile.rdp.smartcard = Some(RdpShare::On(RdpSmartCardShare {
            reader: "Reader".to_owned(),
            sign_in_without_nla: true,
        }));
        save_profile(dir.path(), &profile);
        transitus_core::profiles::Profiles::<RdpProtocolProfile>::open(dir.path())
            .expect("open")
            .set_default(Some(profile.id))
            .expect("default");
        let policy = FieldPolicy::from_settings(
            &LockedFields {
                rdp_smartcard_nla_fallback: true,
                ..LockedFields::default()
            },
            SessionLogPolicy::unrestricted(),
        );
        let mut bulk = BulkForm::from_sessions(&[declined.clone(), already.clone()], policy);

        bulk.edit(reset(FieldId::RdpSmartCard)).expect("the reader");
        let result = store.save_bulk(&bulk).expect("valid");

        assert!(result.saved.is_empty());
        assert_eq!(
            result.unchanged,
            [already.id],
            "it inherited the card already"
        );
        assert!(
            matches!(
                result.failed.as_slice(),
                [(id, EditorError::Locked(LockedSessionField::RdpSmartCardSignIn))]
                    if *id == declined.id
            ),
            "{:?}",
            result.failed
        );
        assert_eq!(stored(dir.path(), declined.id), declined);
    }

    #[test]
    fn a_profile_that_brings_in_a_sequence_fails_the_session_it_changes_under_the_knock_lock() {
        let lab = folder("Lab", None);
        let changes = ssh_session("changes", lab.id, "10.0.0.1");
        let keeps = with_knock(
            ssh_session("keeps", lab.id, "10.0.0.2"),
            Some(KnockSequence(vec![knock_step(9000, 0)])),
        );
        let (dir, store) = store_with(
            std::slice::from_ref(&lab),
            &[changes.clone(), keeps.clone()],
        );
        let mut profile = SshProtocolProfile::empty("Gate".to_owned());
        profile.ssh.knock = Some(KnockSequence(vec![knock_step(7000, 0)]));
        save_profile(dir.path(), &profile);
        let policy = FieldPolicy::from_settings(
            &LockedFields {
                ssh_port_knocking: true,
                ..LockedFields::default()
            },
            SessionLogPolicy::unrestricted(),
        );
        let mut bulk = BulkForm::from_sessions(&[changes.clone(), keeps.clone()], policy);

        assert_eq!(
            bulk.edit(knock_edit(KnockEdit::NoKnock)),
            Err(Rejected(FieldId::SshPortKnock)),
            "the sequence row is locked"
        );
        bulk.edit(Edit::ProtocolProfile(Some(profile.id)))
            .expect("profile");
        let result = store.save_bulk(&bulk).expect("valid");

        assert!(
            matches!(
                result.failed.as_slice(),
                [(id, EditorError::Locked(LockedSessionField::SshPortKnocking))]
                    if *id == changes.id
            ),
            "{:?}",
            result.failed
        );
        assert_eq!(stored(dir.path(), changes.id), changes);
        assert_eq!(
            knock_of(&stored(dir.path(), keeps.id)),
            knock_of(&keeps),
            "a session with its own sequence keeps it, it only names the profile"
        );
    }

    fn knock_edit(edit: KnockEdit) -> Edit {
        Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Knock(edit)))
    }

    fn knock_step(port: u16, delay_ms: u32) -> KnockStep {
        KnockStep {
            port,
            protocol: KnockProtocol::Tcp,
            delay_ms,
        }
    }

    fn with_knock(mut session: Session, knock: Option<KnockSequence>) -> Session {
        ssh_config(&mut session).options.knock = knock;
        session
    }

    fn knock_of(session: &Session) -> Option<KnockSequence> {
        session.protocol.ssh().expect("ssh").options.knock.clone()
    }

    #[test]
    fn a_knock_edit_changes_only_the_sequence_of_every_session() {
        let lab = folder("Lab", None);
        let a = with_port(ssh_session("a", lab.id, "10.0.0.1"), 2201);
        let b = with_knock(
            ssh_session("b", lab.id, "10.0.0.2"),
            Some(KnockSequence(vec![knock_step(9000, 0)])),
        );
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[a.clone(), b.clone()]);
        let mut bulk = form(&[a.clone(), b.clone()]);

        bulk.edit(knock_edit(KnockEdit::Custom(KnockSequence::default())))
            .expect("custom");
        bulk.edit(knock_edit(KnockEdit::Row(
            0,
            KnockRowEdit::Port("7000".into()),
        )))
        .expect("port");
        assert!(bulk.is_touched(FieldId::SshPortKnock));
        let result = store.save_bulk(&bulk).expect("valid");

        assert_eq!(result.saved, [a.id, b.id]);
        let sequence = Some(KnockSequence(vec![knock_step(7000, 100)]));
        for before in [a, b] {
            assert_eq!(
                stored(dir.path(), before.id),
                with_knock(before, sequence.clone()),
                "everything but the sequence is as it was"
            );
        }
    }

    #[test]
    fn touching_the_sequence_without_choosing_one_sets_no_knock() {
        let lab = folder("Lab", None);
        let a = ssh_session("a", lab.id, "10.0.0.1");
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&a));
        let mut bulk = form(std::slice::from_ref(&a));

        bulk.touch(FieldId::SshPortKnock).expect("touch");
        store.save_bulk(&bulk).expect("valid");

        assert_eq!(
            knock_of(&stored(dir.path(), a.id)),
            Some(KnockSequence::default()),
            "a changed sequence is the session's own"
        );
    }

    #[test]
    fn a_reset_to_inherited_clears_the_sequence_of_every_session() {
        let lab = folder("Lab", None);
        let a = with_knock(
            ssh_session("a", lab.id, "10.0.0.1"),
            Some(KnockSequence(vec![knock_step(9000, 0)])),
        );
        let b = with_knock(
            ssh_session("b", lab.id, "10.0.0.2"),
            Some(KnockSequence::default()),
        );
        let c = ssh_session("c", lab.id, "10.0.0.3");
        let sessions = [a.clone(), b.clone(), c.clone()];
        let (dir, store) = store_with(std::slice::from_ref(&lab), &sessions);
        let mut bulk = form(&sessions);
        assert!(bulk.offers_inherit(FieldId::SshPortKnock));

        bulk.edit(reset(FieldId::SshPortKnock)).expect("reset");
        let result = store.save_bulk(&bulk).expect("valid");

        assert_eq!(result.saved, [a.id, b.id]);
        assert_eq!(
            result.unchanged,
            [c.id],
            "it inherited the sequence already"
        );
        for session in &sessions {
            assert_eq!(knock_of(&stored(dir.path(), session.id)), None);
        }
    }

    #[test]
    fn the_sequence_is_offered_only_for_a_selection_of_one_ssh_family_kind() {
        let lab = folder("Lab", None);
        let ssh = of_kind(ProtocolKind::Ssh, lab.id);
        let sftp = of_kind(ProtocolKind::Sftp, lab.id);
        let scp = of_kind(ProtocolKind::Scp, lab.id);
        let telnet = telnet("t", lab.id, "10.0.0.4");
        for (sessions, offered) in [
            (vec![ssh.clone(), ssh.clone()], true),
            (vec![sftp.clone(), sftp.clone()], true),
            (vec![scp.clone(), scp.clone()], true),
            (vec![ssh.clone(), telnet.clone()], false),
            (vec![ssh.clone(), sftp.clone()], false),
            (vec![telnet.clone()], false),
        ] {
            let mut bulk = form(&sessions);
            assert_eq!(bulk.applies_to_all(FieldId::SshPortKnock), offered);
            assert_eq!(
                bulk.edit(knock_edit(KnockEdit::NoKnock)),
                if offered {
                    Ok(())
                } else {
                    Err(Rejected(FieldId::SshPortKnock))
                }
            );
        }
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[sftp.clone(), scp]);
        let mut files = form(std::slice::from_ref(&sftp));
        files
            .edit(knock_edit(KnockEdit::NoKnock))
            .expect("no knock");
        store.save_bulk(&files).expect("valid");
        assert_eq!(
            knock_of(&stored(dir.path(), sftp.id)),
            Some(KnockSequence::default())
        );
    }

    #[test]
    fn an_incomplete_sequence_blocks_the_bulk_save_with_its_step() {
        let lab = folder("Lab", None);
        let a = ssh_session("a", lab.id, "10.0.0.1");
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&a));
        let mut bulk = form(std::slice::from_ref(&a));
        bulk.edit(knock_edit(KnockEdit::Add)).expect("add");

        let errors = store.save_bulk(&bulk).expect_err("the port is empty");

        assert_eq!(
            errors,
            [FormError::new(
                FieldId::SshPortKnock,
                ErrorKind::Knock(KnockProblem::Port { step: 1 })
            )]
        );
        assert_eq!(stored(dir.path(), a.id), a);
    }

    #[test]
    fn a_locked_sequence_is_refused_in_a_bulk_edit() {
        let lab = folder("Lab", None);
        let a = ssh_session("a", lab.id, "10.0.0.1");
        let mut bulk = BulkForm::from_sessions(
            std::slice::from_ref(&a),
            FieldPolicy::locking([FieldId::SshPortKnock]),
        );

        assert_eq!(
            bulk.edit(knock_edit(KnockEdit::NoKnock)),
            Err(Rejected(FieldId::SshPortKnock))
        );
        assert_eq!(
            bulk.touch(FieldId::SshPortKnock),
            Err(Rejected(FieldId::SshPortKnock))
        );
        assert!(!bulk.offers_inherit(FieldId::SshPortKnock));
    }
}
