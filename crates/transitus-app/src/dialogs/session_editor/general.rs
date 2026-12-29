//! The General tab, in sections: name, folder, protocol, host, port and vault credential; the jump
//! host; the appearance (terminal profiles, typography, tab text); for protocols with a terminal,
//! its behaviour ([`super::terminal`]); and the notes.
//!
//! [`GeneralForm`] is the draft (plain data, no iced): it validates itself and writes itself
//! into a stored [`Session`]; [`view`] is the thin iced rendering.
//!
//! # Inherited connection units
//!
//! The port, the credential, the cleartext opt-in and "connect through" are units the session
//! may leave to its protocol profile: an unset unit shows what it resolves to and where that
//! comes from, choosing a value stores it, and "Reset to inherited" unsets it again. The port of
//! an FTP session nobody sets follows the resolved security (21 or 990).
//!
//! # Credentials
//!
//! The picker offers vault credentials (`CredentialRef`) by their labels, which the caller reads
//! while the vault is unlocked (only labels are decrypted), and by a short form of the id while
//! it is locked or for an entry without a label. This dialog never decrypts an entry, so no
//! secret is read, shown or logged; the secret is fetched at connect time. "Manage
//! credentials..." below the picker asks the app for the credential manager. "None" stores the
//! explicit "no credential" choice, which is not the same as inheriting one.
//!
//! # Connecting through
//!
//! A session connects directly, through another saved session (a jump host) or through an HTTP or
//! SOCKS proxy ([`JumpDraft`]); the proxy hop is edited by [`super::proxy_hop`] and its password
//! is a vault credential. The session picker lists the chosen session and at most
//! `MAX_JUMP_SESSIONS` of the other saved sessions, narrowed by a filter box on name or host.
//! Choosing this session itself or one that no longer exists is refused ([`ErrorKind::JumpSelf`],
//! [`ErrorKind::JumpMissing`]); a chain that loops, also through what sessions inherit, is
//! refused when saving (`EditorStore::save`).

use std::net::Ipv6Addr;

use iced::widget::{column, text, text_editor};
use iced::{Element, Length};
use transitus_core::model::{
    CredentialChoice, CredentialRef, FolderId, ProtocolConfig, ProtocolProfileId, ProxyChoice,
    ProxyRef, Rgb, Session, SessionAccent, SessionId, SocksVersion, Tags,
};

use super::accent_row;
use super::fields::{Choice, FieldView, ROW_GAP, UnitState, choice_list, framed, note};
use super::form::{Edit, EditorMode, ErrorKind, FieldId, FieldPolicy, FormError};
use super::inherit::{Inherited, profile_protocol};
use super::profiles::{DefaultEntry, options_with};
use super::protocol_tabs::{ProtocolKind, telnet_terminal_row};
use super::proxy_hop::{self, JumpKind, ProxyDraft, ProxyEdit};
use super::sections::SectionId;
use super::store::{EditorContext, References, SessionInfo};
use super::tab_title::{self, TabTitleForm};
use super::tags_tab::TagRules;
use super::terminal::{self, TerminalForm};
use super::terminal_typography;
use super::{EditorIds, Message};
use crate::panels::session_tree::validate_name;
use crate::session_lock::CredentialName;
use crate::settings_screen::RowState;
use crate::strings;
use crate::style;
use crate::widgets::list_editor::ListEditor;
use crate::widgets::ui::ButtonKind;

/// The longest host name DNS allows.
const MAX_HOST_LEN: usize = 253;

/// Height of the notes box: about six lines.
const NOTES_HEIGHT: f32 = 130.0;

/// What the session connects through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JumpDraft {
    /// Whatever the protocol profile chooses (the unit is unset).
    Inherit,
    /// Connect directly.
    None,
    /// "Another session" is chosen but no session is yet; refused when saving.
    Unchosen,
    /// Jump through this saved session.
    Session(SessionId),
    /// Through an HTTP CONNECT proxy.
    Http(ProxyDraft),
    /// Through a SOCKS proxy of this version.
    Socks(ProxyDraft, SocksVersion),
}

impl JumpDraft {
    /// The kind chosen; `None` while the unit is inherited.
    pub fn kind(&self) -> Option<JumpKind> {
        match self {
            Self::Inherit => None,
            Self::None => Some(JumpKind::Direct),
            Self::Unchosen | Self::Session(_) => Some(JumpKind::Session),
            Self::Http(_) => Some(JumpKind::Http),
            Self::Socks(..) => Some(JumpKind::Socks),
        }
    }

    /// The draft of a stored unit.
    pub fn of(unit: Option<&ProxyChoice>) -> Self {
        match unit {
            None => Self::Inherit,
            Some(ProxyChoice::Direct) => Self::None,
            Some(ProxyChoice::Via(ProxyRef::Session(id))) => Self::Session(*id),
            Some(ProxyChoice::Via(ProxyRef::Http {
                host,
                port,
                credential,
                username,
            })) => Self::Http(ProxyDraft::stored(
                host,
                *port,
                username.as_deref(),
                *credential,
            )),
            Some(ProxyChoice::Via(ProxyRef::Socks {
                host,
                port,
                credential,
                username,
                version,
            })) => Self::Socks(
                ProxyDraft::stored(host, *port, username.as_deref(), *credential),
                *version,
            ),
        }
    }

    /// The proxy hop's draft, with its SOCKS version for a SOCKS hop.
    pub fn proxy(&self) -> Option<(&ProxyDraft, Option<SocksVersion>)> {
        match self {
            Self::Http(draft) => Some((draft, None)),
            Self::Socks(draft, version) => Some((draft, Some(*version))),
            _ => None,
        }
    }

    /// Applies an edit to the proxy hop; nothing happens while the draft is no proxy.
    pub fn edit_proxy(&mut self, edit: ProxyEdit) {
        match (self, edit) {
            (Self::Socks(_, version), ProxyEdit::Version(chosen)) => *version = chosen,
            (Self::Http(draft) | Self::Socks(draft, _), edit) => draft.edit(edit),
            _ => {}
        }
    }

    /// The unit the stored session gets (`None` inherits), or `None` while the draft cannot be
    /// stored yet.
    fn stored(&self) -> Option<Option<ProxyChoice>> {
        match self {
            Self::Inherit => Some(None),
            Self::None => Some(Some(ProxyChoice::Direct)),
            Self::Unchosen => None,
            Self::Session(id) => Some(Some(ProxyChoice::Via(ProxyRef::Session(*id)))),
            Self::Http(draft) => draft.to_ref(None).map(|hop| Some(ProxyChoice::Via(hop))),
            Self::Socks(draft, version) => draft
                .to_ref(Some(*version))
                .map(|hop| Some(ProxyChoice::Via(hop))),
        }
    }
}

/// The session's own credential unit: unset (inherit), explicitly none, or a vault entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CredentialUnit(Option<CredentialChoice>);

impl CredentialUnit {
    /// The unit as stored.
    pub fn of(unit: Option<CredentialChoice>) -> Self {
        Self(unit)
    }

    /// The choice picked in the list: an entry, or `None` for the explicit "no credential".
    pub fn chosen(entry: Option<CredentialRef>) -> Self {
        Self(Some(
            entry.map_or(CredentialChoice::None, CredentialChoice::Use),
        ))
    }

    /// The unit to store; `None` inherits.
    pub fn unit(self) -> Option<CredentialChoice> {
        self.0
    }

    pub fn is_set(self) -> bool {
        self.0.is_some()
    }

    /// The vault entry the session names itself, if any.
    pub fn entry(self) -> Option<CredentialRef> {
        self.0.and_then(CredentialChoice::id)
    }

    /// Whether the session names a vault entry itself; an explicit or inherited "none" does not.
    pub fn is_some(self) -> bool {
        self.entry().is_some()
    }
}

/// The General tab's draft.
#[derive(Clone, Debug, PartialEq)]
pub struct GeneralForm {
    pub name: String,
    /// Kept as typed; stored as one trimmed line.
    pub description: String,
    /// The tags list, sorted; in a bulk edit it holds the tags to add.
    pub tags: ListEditor,
    /// The tags as stored when the form was opened, sorted; the tags are written only once the
    /// list differs, so a change made elsewhere meanwhile is not overwritten.
    tags_loaded: Vec<String>,
    /// The color of the session.
    pub accent: Option<SessionAccent>,
    /// The color as stored when the form was opened; written only once it differs, like the tags.
    accent_loaded: Option<SessionAccent>,
    /// Whether the Custom choice of the Color row is the one picked.
    accent_custom: bool,
    /// The hex of the Custom choice as typed; `accent` follows it while it parses.
    accent_hex: String,
    pub notes: String,
    pub folder: Option<FolderId>,
    pub protocol: ProtocolKind,
    /// The protocol profile the session inherits from; `None` is the protocol's default. Kept as
    /// stored even when the profile is gone, until the user chooses another.
    pub protocol_profile: Option<ProtocolProfileId>,
    pub host: String,
    /// The port as typed, parsed when validated and saved; `None` inherits.
    pub port: Option<String>,
    pub credential: CredentialUnit,
    /// Telnet, FTP and VNC: an inherited credential may cross an unencrypted connection; `None`
    /// inherits.
    pub cleartext: Option<bool>,
    pub jump: JumpDraft,
    pub terminal: TerminalForm,
    pub tab_title: TabTitleForm,
    /// The name and folder the opened session is stored with; `None` for a new session.
    stored: Option<(String, Option<FolderId>)>,
}

impl GeneralForm {
    /// A new session: SSH, inheriting every connection unit, in `folder` when given.
    pub fn new_session(folder: Option<FolderId>) -> Self {
        Self {
            name: String::new(),
            description: String::new(),
            tags: ListEditor::default(),
            tags_loaded: Vec::new(),
            accent: None,
            accent_loaded: None,
            accent_custom: false,
            accent_hex: String::new(),
            notes: String::new(),
            folder,
            protocol: ProtocolKind::Ssh,
            protocol_profile: None,
            host: String::new(),
            port: None,
            credential: CredentialUnit::default(),
            cleartext: None,
            jump: JumpDraft::Inherit,
            terminal: TerminalForm::default(),
            tab_title: TabTitleForm::default(),
            stored: None,
        }
    }

    /// The draft of a new session that starts as `session`, which is not stored.
    pub fn prefilled(session: &Session) -> Self {
        Self {
            stored: None,
            ..Self::from_session(session)
        }
    }

    pub fn from_session(session: &Session) -> Self {
        let config = &session.protocol;
        Self {
            name: session.name.clone(),
            description: session.description.clone(),
            tags: ListEditor::new(session.tags.clone(), &TagRules),
            tags_loaded: ListEditor::new(session.tags.clone(), &TagRules)
                .entries()
                .to_vec(),
            accent: session.accent,
            accent_loaded: session.accent,
            accent_custom: matches!(session.accent, Some(SessionAccent::Custom(_))),
            accent_hex: match session.accent {
                Some(SessionAccent::Custom(rgb)) => rgb.to_hex(),
                _ => String::new(),
            },
            notes: session.notes.clone(),
            folder: session.folder,
            protocol: ProtocolKind::of(config),
            protocol_profile: session.protocol_profile,
            host: config
                .endpoint()
                .map(|(host, _)| host.to_owned())
                .unwrap_or_default(),
            port: config
                .endpoint_overrides()
                .and_then(|unit| unit.port)
                .map(|port| port.to_string()),
            credential: CredentialUnit::of(*config.credential_unit()),
            cleartext: config
                .cleartext_overrides()
                .and_then(|unit| unit.allow_cleartext_credential),
            jump: JumpDraft::of(config.proxy_unit().and_then(Option::as_ref)),
            terminal: TerminalForm::from_session(session),
            tab_title: TabTitleForm::from_session(session),
            stored: Some((session.name.clone(), session.folder)),
        }
    }

    /// Picks a palette color, or none; leaves the Custom choice.
    pub fn choose_accent(&mut self, accent: Option<SessionAccent>) {
        self.accent = accent;
        self.accent_custom = false;
    }

    /// Picks the Custom choice, starting from the hex typed before, or grey.
    pub fn choose_custom_accent(&mut self) {
        if Rgb::parse_hex(&self.accent_hex).is_none() {
            self.accent_hex = Self::DEFAULT_CUSTOM_ACCENT.to_owned();
        }
        self.type_accent_hex(self.accent_hex.clone());
    }

    /// Types the hex of the Custom choice. The color follows once it parses; until then the
    /// previous color is kept and the row reports [`ErrorKind::AccentInvalid`].
    pub fn type_accent_hex(&mut self, text: String) {
        self.accent_custom = true;
        if let Some(rgb) = Rgb::parse_hex(&text) {
            self.accent = Some(SessionAccent::Custom(rgb));
        }
        self.accent_hex = text;
    }

    const DEFAULT_CUSTOM_ACCENT: &'static str = "#808080";

    /// Whether the Custom choice is the one picked.
    pub fn accent_is_custom(&self) -> bool {
        self.accent_custom
    }

    /// The hex typed for the Custom choice.
    pub fn accent_hex(&self) -> &str {
        &self.accent_hex
    }

    /// Whether the Custom choice is picked and its hex does not parse.
    pub fn accent_hex_invalid(&self) -> bool {
        self.accent_custom && Rgb::parse_hex(&self.accent_hex).is_none()
    }

    /// Takes the draft of `field` from `from` when this form or a unit inside it owns the field,
    /// for a bulk edit that copies a field's draft over. The tags are not copied here: a bulk
    /// edit merges them.
    pub fn copy_field(&mut self, field: FieldId, from: &Self) -> bool {
        match field {
            FieldId::ProtocolProfile => self.protocol_profile = from.protocol_profile,
            FieldId::Description => self.description.clone_from(&from.description),
            FieldId::Accent => {
                self.accent = from.accent;
                self.accent_custom = from.accent_custom;
                self.accent_hex.clone_from(&from.accent_hex);
            }
            FieldId::Folder => self.folder = from.folder,
            FieldId::Host => self.host.clone_from(&from.host),
            FieldId::Port => self.port.clone_from(&from.port),
            FieldId::Credential => self.credential = from.credential,
            FieldId::CleartextCredential => self.cleartext = from.cleartext,
            FieldId::Jump => self.jump.clone_from(&from.jump),
            _ => {
                return self.terminal.copy_field(field, &from.terminal)
                    || self.tab_title.copy_field(field, &from.tab_title);
            }
        }
        true
    }

    /// Changes what the session connects through. A proxy already typed carries over between
    /// HTTP and SOCKS, the port following the default of the new kind; leaving an inherited hop
    /// for its own kind starts from a copy of `inherited`; any other change starts the new kind
    /// empty.
    pub fn set_jump_kind(&mut self, kind: JumpKind, inherited: Option<&ProxyChoice>) {
        let old = match self.jump.kind() {
            Some(old) if old == kind => return,
            Some(old) => old,
            None => {
                let copy = JumpDraft::of(inherited);
                if copy.kind() == Some(kind) {
                    self.jump = copy;
                    return;
                }
                kind
            }
        };
        let carried = self.jump.proxy().map(|(draft, _)| {
            let mut draft = draft.clone();
            draft.follow_port(old, kind);
            draft
        });
        let version = match &self.jump {
            JumpDraft::Socks(_, version) => *version,
            _ => SocksVersion::default(),
        };
        let draft = || carried.clone().unwrap_or_else(|| ProxyDraft::blank(kind));
        self.jump = match kind {
            JumpKind::Direct => JumpDraft::None,
            JumpKind::Session => JumpDraft::Unchosen,
            JumpKind::Http => JumpDraft::Http(draft()),
            JumpKind::Socks => JumpDraft::Socks(draft(), version),
        };
    }

    /// Changes the protocol. A typed port stays; an inherited one follows the new protocol by
    /// itself. The protocol profile is cleared: a profile serves one protocol.
    pub fn set_protocol(&mut self, protocol: ProtocolKind) {
        if self.protocol != protocol {
            self.protocol = protocol;
            self.protocol_profile = None;
        }
    }

    /// Changes the protocol of a saved session: the port, protocol profile, jump host or proxy,
    /// cleartext opt-in and terminal choices start over as in a new session of `protocol`. The
    /// name, host, color, folder, tags, notes and tab title stay, and so does the credential
    /// unless `protocol` has none.
    pub fn switch_protocol(&mut self, protocol: ProtocolKind) {
        self.set_protocol(protocol);
        self.protocol_profile = None;
        self.port = None;
        self.cleartext = None;
        self.jump = JumpDraft::Inherit;
        self.terminal = self.terminal.restarted();
        if !protocol.has_credential() {
            self.credential = CredentialUnit::default();
        }
    }

    /// Unsets the connection unit of `field`, so it inherits; any other field is left alone.
    pub fn reset(&mut self, field: FieldId) {
        match field {
            FieldId::Port => self.port = None,
            FieldId::Credential => self.credential = CredentialUnit::default(),
            FieldId::CleartextCredential => self.cleartext = None,
            FieldId::Jump => self.jump = JumpDraft::Inherit,
            _ => {}
        }
    }

    /// The typed port as a number, when it is one in 1 to 65535.
    fn port_number(text: &str) -> Option<u16> {
        text.trim().parse::<u16>().ok().filter(|port| *port != 0)
    }

    /// The field to blame when saving would give the session the name of another session in
    /// its folder: the name when it changed, else the folder. A name and folder as stored are
    /// left alone, so sessions that already share a name stay editable.
    fn sibling_clash(
        &self,
        id: SessionId,
        policy: &FieldPolicy,
        refs: &dyn References,
    ) -> Option<FieldId> {
        let (name, folder) = match &self.stored {
            Some((name, folder)) => (
                if policy.allows(FieldId::Name) {
                    validate_name(&self.name).ok()?
                } else {
                    name.clone()
                },
                if policy.allows(FieldId::Folder) {
                    self.folder
                } else {
                    *folder
                },
            ),
            None => (validate_name(&self.name).ok()?, self.folder),
        };
        let renamed = self
            .stored
            .as_ref()
            .is_none_or(|(stored, _)| *stored != name);
        let moved = self
            .stored
            .as_ref()
            .is_none_or(|(_, stored)| *stored != folder);
        if !(renamed || moved) || !refs.sibling_name_taken(folder, &name, id) {
            return None;
        }
        Some(if renamed {
            FieldId::Name
        } else {
            FieldId::Folder
        })
    }

    /// Whether the tags differ from what the session stored when the form was opened.
    fn tags_changed(&self) -> bool {
        self.tags.entries() != self.tags_loaded
    }

    /// Makes the tags the stored ones without `removed` plus the listed ones, for a bulk edit
    /// whose list holds the tags to add. Tags are compared exactly.
    pub fn merge_tags(&mut self, added: &[String], removed: &[String]) {
        let mut tags: Vec<String> = self
            .tags_loaded
            .iter()
            .filter(|tag| !removed.contains(tag))
            .cloned()
            .collect();
        for tag in added {
            if !tags.contains(tag) {
                tags.push(tag.clone());
            }
        }
        self.tags.set_entries(tags, &TagRules);
    }

    /// What is wrong with the draft. Locked fields are skipped: they are not written, so a
    /// problem in one is not something the user could fix here.
    pub fn validate(
        &self,
        id: SessionId,
        policy: &FieldPolicy,
        refs: &dyn References,
    ) -> Vec<FormError> {
        let mut errors = Vec::new();
        let mut report = |field, kind| errors.push(FormError::new(field, kind));

        if policy.allows(FieldId::Name)
            && let Err(error) = validate_name(&self.name)
        {
            report(FieldId::Name, ErrorKind::Name(error));
        }
        if policy.allows(FieldId::Folder)
            && let Some(folder) = self.folder
            && !refs.has_folder(folder)
        {
            report(FieldId::Folder, ErrorKind::FolderMissing);
        }
        if policy.allows(FieldId::Tags)
            && self.tags_changed()
            && let Err(error) = Tags::normalize(self.tags.entries())
        {
            report(FieldId::Tags, ErrorKind::Tags(error));
        }
        if policy.allows(FieldId::Accent) && self.accent_hex_invalid() {
            report(FieldId::Accent, ErrorKind::AccentInvalid);
        }
        if let Some(field) = self.sibling_clash(id, policy, refs) {
            report(field, ErrorKind::NameTaken);
        }
        if self.protocol.is_network() {
            if policy.allows(FieldId::Host)
                && let Some(kind) = host_error(&self.host)
            {
                report(FieldId::Host, kind);
            }
            if policy.allows(FieldId::Port)
                && let Some(port) = &self.port
                && Self::port_number(port).is_none()
            {
                report(FieldId::Port, ErrorKind::PortInvalid);
            }
            if policy.allows(FieldId::Jump) {
                match self.jump {
                    JumpDraft::Unchosen => report(FieldId::JumpSession, ErrorKind::JumpMissing),
                    JumpDraft::Session(jump) if jump == id => {
                        report(FieldId::JumpSession, ErrorKind::JumpSelf);
                    }
                    JumpDraft::Session(jump) if !refs.has_session(jump) => {
                        report(FieldId::JumpSession, ErrorKind::JumpMissing);
                    }
                    _ => {}
                }
                if let Some((draft, version)) = self.jump.proxy() {
                    for error in draft.errors(version) {
                        report(error.field, error.kind);
                    }
                }
            }
        }
        if let Some(error) = self.tab_title.template_error() {
            report(
                FieldId::TabTitleTemplate,
                ErrorKind::TabTitleTemplate(error.problem()),
            );
        }
        errors
    }

    /// Writes the editable fields into `session`, leaving a locked field, and everything the
    /// form does not have, as stored. Invalid values are skipped (validate first).
    pub fn apply(&self, session: &mut Session, policy: &FieldPolicy) {
        if policy.allows(FieldId::Name)
            && let Ok(name) = validate_name(&self.name)
        {
            session.name = name;
        }
        if policy.allows(FieldId::Description) {
            session.set_description(&self.description);
        }
        if policy.allows(FieldId::Tags)
            && self.tags_changed()
            && let Ok(tags) = Tags::normalize(self.tags.entries())
        {
            session.tags = tags;
        }
        if policy.allows(FieldId::Accent) && self.accent != self.accent_loaded {
            session.accent = self.accent;
        }
        if policy.allows(FieldId::Notes) {
            session.notes.clone_from(&self.notes);
        }
        if policy.allows(FieldId::Folder) {
            session.folder = self.folder;
        }
        if policy.allows(FieldId::ProtocolProfile) {
            session.protocol_profile = self.protocol_profile;
        }
        let endpoint = endpoint(&mut session.protocol);
        if policy.allows(FieldId::Host)
            && let Some(host) = endpoint.host
        {
            *host = self.host.trim().to_owned();
        }
        if policy.allows(FieldId::Port)
            && let Some(port) = endpoint.port
        {
            match &self.port {
                None => *port = None,
                Some(text) => {
                    if let Some(number) = Self::port_number(text) {
                        *port = Some(number);
                    }
                }
            }
        }
        if policy.allows(FieldId::Credential)
            && let Some(credential) = endpoint.credential
        {
            *credential = self.credential.unit();
        }
        if policy.allows(FieldId::CleartextCredential)
            && let Some(cleartext) = endpoint.cleartext
        {
            *cleartext = self.cleartext;
        }
        if policy.allows(FieldId::Jump)
            && let Some(proxy) = endpoint.proxy
            && let Some(stored) = self.jump.stored()
        {
            *proxy = stored;
        }
        self.terminal.apply(session, self.protocol, policy);
        self.tab_title.apply(session, self.protocol);
    }
}

/// Why `raw` cannot be a host: empty, too long, or holding whitespace, control characters or
/// the separators of URLs and `user@host` entries. A colon is only accepted in an IPv6
/// address, because the port is a field of its own.
pub(super) fn host_error(raw: &str) -> Option<ErrorKind> {
    let host = raw.trim();
    if host.is_empty() {
        return Some(ErrorKind::HostEmpty);
    }
    let bad_char = host
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@' | '[' | ']'));
    let bad_colon = host.contains(':') && host.parse::<Ipv6Addr>().is_err();
    (host.len() > MAX_HOST_LEN || bad_char || bad_colon).then_some(ErrorKind::HostInvalid)
}

/// The fields every protocol config shares, or the ones it has: a serial config has no host,
/// port or proxy, a local shell has none of them nor a credential, and only Telnet, FTP and VNC
/// carry the cleartext opt-in.
pub(super) struct Endpoint<'a> {
    pub host: Option<&'a mut String>,
    pub port: Option<&'a mut Option<u16>>,
    pub credential: Option<&'a mut Option<CredentialChoice>>,
    pub cleartext: Option<&'a mut Option<bool>>,
    pub proxy: Option<&'a mut Option<ProxyChoice>>,
}

pub(super) fn endpoint(config: &mut ProtocolConfig) -> Endpoint<'_> {
    match config {
        ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => Endpoint {
            host: Some(&mut c.host),
            port: Some(&mut c.port),
            credential: Some(&mut c.credential),
            cleartext: None,
            proxy: Some(&mut c.proxy),
        },
        ProtocolConfig::Ftp(c) => Endpoint {
            host: Some(&mut c.host),
            port: Some(&mut c.port),
            credential: Some(&mut c.credential),
            cleartext: Some(&mut c.allow_cleartext_credential),
            proxy: Some(&mut c.proxy),
        },
        ProtocolConfig::Telnet(c) => Endpoint {
            host: Some(&mut c.host),
            port: Some(&mut c.port),
            credential: Some(&mut c.credential),
            cleartext: Some(&mut c.allow_cleartext_credential),
            proxy: Some(&mut c.proxy),
        },
        ProtocolConfig::Rdp(c) => Endpoint {
            host: Some(&mut c.host),
            port: Some(&mut c.port),
            credential: Some(&mut c.credential),
            cleartext: None,
            proxy: Some(&mut c.proxy),
        },
        ProtocolConfig::Vnc(c) => Endpoint {
            host: Some(&mut c.host),
            port: Some(&mut c.port),
            credential: Some(&mut c.credential),
            cleartext: Some(&mut c.allow_cleartext_credential),
            proxy: Some(&mut c.proxy),
        },
        ProtocolConfig::Serial(c) => Endpoint {
            host: None,
            port: None,
            credential: Some(&mut c.credential),
            cleartext: None,
            proxy: None,
        },
        ProtocolConfig::LocalShell(_) => Endpoint {
            host: None,
            port: None,
            credential: None,
            cleartext: None,
            proxy: None,
        },
    }
}

/// The credential choices: none, every vault credential, and the current one when the vault
/// does not list it (the vault is not open, or the entry was removed), so saving does not drop
/// the reference. Its label says when the vault could not be opened.
pub fn credential_options(
    context: &EditorContext,
    current: Option<CredentialRef>,
) -> Vec<Choice<Option<CredentialRef>>> {
    let mut options = credential_choices(&context.credentials, current);
    if context.vault_unopened
        && let Some(id) = current
        && let Some(kept) = options.iter_mut().find(|option| option.value == Some(id))
    {
        kept.label = strings::credential_unopened_label(id);
    }
    options
}

/// [`credential_options`] for a list of vault credentials, which the settings screen's proxy
/// picker also offers.
pub fn credential_choices(
    credentials: &[CredentialName],
    current: Option<CredentialRef>,
) -> Vec<Choice<Option<CredentialRef>>> {
    let mut options = vec![Choice {
        value: None,
        label: strings::EDITOR_NO_CREDENTIAL.to_owned(),
    }];
    options.extend(credentials.iter().map(|name| Choice {
        value: Some(name.id),
        label: name.display(),
    }));
    if let Some(id) = current
        && !credentials.iter().any(|name| name.id == id)
    {
        options.push(Choice {
            value: Some(id),
            label: strings::credential_unavailable_label(id),
        });
    }
    options
}

/// The most saved sessions the jump host picker lists at once, however many exist.
const MAX_JUMP_SESSIONS: usize = 20;

/// What the jump host picker offers for a filter.
pub struct JumpChoices {
    pub options: Vec<Choice<JumpDraft>>,
    /// How many matching sessions the list leaves out.
    pub hidden: usize,
}

/// The jump host choices: the chosen session and the other saved sessions whose name or host
/// contains `filter`, up to [`MAX_JUMP_SESSIONS`] sessions in all.
pub fn jump_options(
    form: &GeneralForm,
    id: SessionId,
    context: &EditorContext,
    filter: &str,
) -> JumpChoices {
    let mut options = Vec::new();
    let choice = |session: &SessionInfo| Choice {
        value: JumpDraft::Session(session.id),
        label: strings::session_option_label(&session.name, &session.host),
    };
    let selected = match form.jump {
        JumpDraft::Session(selected) if selected != id => Some(selected),
        _ => None,
    };
    let mut listed = 0;
    if let Some(selected) = selected {
        options.push(
            context
                .sessions
                .iter()
                .find(|session| session.id == selected)
                .map_or_else(
                    || Choice {
                        value: JumpDraft::Session(selected),
                        label: strings::EDITOR_JUMP_MISSING.to_owned(),
                    },
                    choice,
                ),
        );
        listed += 1;
    }
    let needle = filter.trim().to_lowercase();
    let mut hidden = 0;
    for session in context
        .sessions
        .iter()
        .filter(|session| session.id != id && Some(session.id) != selected)
        .filter(|session| session.matches(&needle))
    {
        if listed < MAX_JUMP_SESSIONS {
            options.push(choice(session));
            listed += 1;
        } else {
            hidden += 1;
        }
    }
    JumpChoices { options, hidden }
}

/// The protocols the picker offers: all of them, except Local shell while the administrator
/// turned local shells off (a session that already is one keeps showing it).
pub(super) fn protocol_choices(
    current: ProtocolKind,
    local_shells_allowed: bool,
) -> Vec<Choice<ProtocolKind>> {
    ProtocolKind::ALL
        .into_iter()
        .filter(|&value| {
            value != ProtocolKind::LocalShell || local_shells_allowed || current == value
        })
        .map(|value| Choice {
            value,
            label: strings::protocol_kind_label(value).to_owned(),
        })
        .collect()
}

/// The sections of the General tab; `ids` are the editor's focus ids (the name field, "Manage
/// credentials..."). `notes` is the content of the notes box, which a bulk edit and a profile do
/// not have.
pub fn view<'a>(
    fields: &FieldView<'_>,
    context: &EditorContext,
    jump_filter: &str,
    ids: &EditorIds,
    notes: Option<&'a text_editor::Content>,
) -> Element<'a, Message> {
    let general = fields.form.general();
    // In a bulk edit, only when every selected session has a host.
    let is_network = general.protocol.is_network()
        && fields
            .bulk
            .is_none_or(|bulk| bulk.applies_to_all(FieldId::Host));
    let terminal =
        TerminalForm::applies_to(general.protocol) && fields.applies(FieldId::TerminalColor);

    let mut content = column![fields.section(SectionId::General, || {
        general_rows(fields, context, ids, is_network)
    })]
    .spacing(ROW_GAP);
    if is_network {
        content = content.push(fields.section(SectionId::Jump, || {
            connect_through(fields, context, jump_filter)
        }));
    }
    content = content.push(fields.section(SectionId::Appearance, || {
        let mut rows = column![].spacing(ROW_GAP);
        if terminal {
            rows = rows
                .push(terminal::appearance_rows(fields, context))
                .push(terminal_typography::view(fields, context));
        }
        rows.push(tab_title::view(fields)).into()
    }));
    if terminal {
        content = content.push(fields.section(SectionId::Terminal, || {
            let rows = column![terminal::view(fields, context)].spacing(ROW_GAP);
            let telnet = &fields.form.protocols().telnet;
            rows.extend(
                (general.protocol == ProtocolKind::Telnet)
                    .then(|| telnet_terminal_row(fields, telnet)),
            )
            .into()
        }));
    }
    if let Some(notes) = notes.filter(|_| fields.applies(FieldId::Notes)) {
        content = content.push(fields.section(SectionId::Notes, || notes_row(fields, ids, notes)));
    }
    content.into()
}

/// The rows of the General section: what the session is, where it connects and with which
/// credential.
fn general_rows<'a>(
    fields: &FieldView<'_>,
    context: &EditorContext,
    ids: &EditorIds,
    is_network: bool,
) -> Element<'a, Message> {
    let name_id = ids.name.clone();
    let form = fields.form;
    let general = form.general();

    let name = general.name.clone();
    // A bulk edit has no name: names are unique.
    let name_row = fields.applies(FieldId::Name).then(|| {
        fields.row(
            FieldId::Name,
            strings::EDITOR_LABEL_NAME,
            general.name.clone(),
            move || {
                fields
                    .input(FieldId::Name, strings::EDITOR_PLACEHOLDER_NAME, &name)
                    .id(name_id)
                    .on_input(|v| Message::Edit(Edit::Name(v)))
                    .into()
            },
        )
    });
    let description = general.description.clone();
    let description_row = fields.row(
        FieldId::Description,
        strings::EDITOR_LABEL_DESCRIPTION,
        general.description.clone(),
        move || {
            fields
                .input(
                    FieldId::Description,
                    strings::EDITOR_PLACEHOLDER_DESCRIPTION,
                    &description,
                )
                .on_input(|v| Message::Edit(Edit::Description(v)))
                .into()
        },
    );
    let accent_draft = accent_row::AccentDraft::of(general);
    let accent_row = fields.row(
        FieldId::Accent,
        strings::EDITOR_LABEL_ACCENT,
        general.accent.map_or_else(
            || strings::EDITOR_ACCENT_NONE.to_owned(),
            strings::session_accent_label,
        ),
        move || accent_draft.view(),
    );
    let mut content = column![]
        .spacing(ROW_GAP)
        .extend(name_row)
        .push(description_row)
        .push(accent_row)
        .push(folder_row(fields, context))
        .extend(protocol_row(fields))
        .extend(protocol_profile_row(fields, context));

    if is_network {
        content = content.push(host_row(fields)).push(port_row(fields));
    }

    // A local shell shows where it runs and with what; it has no host and no login.
    if general.protocol == ProtocolKind::LocalShell
        && form.mode() == EditorMode::Session
        && !fields.is_bulk()
    {
        content = content
            .push(fields.static_row(
                strings::EDITOR_LABEL_TARGET,
                strings::EDITOR_LOCAL_TARGET.to_owned(),
            ))
            .push(fields.static_row(strings::EDITOR_LABEL_SHELL, context.shell.clone()));
    }

    if general.protocol.has_credential() {
        content = content.extend(credential_section(fields, context, ids));
    }

    content.into()
}

/// The folder picker, with the top level first.
fn folder_row<'a>(fields: &FieldView<'_>, context: &EditorContext) -> Element<'a, Message> {
    let top_level = Choice {
        value: None,
        label: strings::FOLDER_ROOT.to_owned(),
    };
    let folders: Vec<Choice<Option<FolderId>>> = std::iter::once(top_level)
        .chain(context.folders.iter().map(|folder| Choice {
            value: Some(folder.id),
            label: folder.path.clone(),
        }))
        .collect();
    let current_folder = fields.form.general().folder;
    let shown_folder = folders
        .iter()
        .find(|choice| choice.value == current_folder)
        .map(|choice| choice.label.clone())
        .unwrap_or_default();
    fields.row(
        FieldId::Folder,
        strings::EDITOR_LABEL_FOLDER,
        shown_folder,
        move || {
            fields.choice(FieldId::Folder, folders, Some(&current_folder), |v| {
                Message::Edit(Edit::Folder(v))
            })
        },
    )
}

/// The protocol picker with its note; a bulk edit has none because the protocol of a saved
/// session is fixed.
fn protocol_row<'a>(fields: &FieldView<'_>) -> Option<Element<'a, Message>> {
    let form = fields.form;
    let current_kind = form.general().protocol;
    let kinds = protocol_choices(current_kind, form.local_shells_allowed());
    let protocol_note = if form.local_shell_locked() {
        Some(strings::EDITOR_LOCAL_SHELLS_OFF)
    } else if form.switched_to_local() {
        Some(strings::EDITOR_SWITCHED_TO_LOCAL_SHELL)
    } else {
        None
    };
    fields.applies(FieldId::Protocol).then(|| {
        fields.noted_row(
            FieldId::Protocol,
            strings::EDITOR_LABEL_PROTOCOL,
            strings::protocol_kind_label(current_kind).to_owned(),
            protocol_note.as_slice(),
            move || {
                fields.choice(FieldId::Protocol, kinds, Some(&current_kind), |v| {
                    Message::Edit(Edit::Kind(v))
                })
            },
        )
    })
}

fn host_row<'a>(fields: &FieldView<'_>) -> Element<'a, Message> {
    let form = fields.form;
    let host = form.general().host.clone();
    // Enter commits only when it switches; otherwise it saves like in every other field.
    let commit_host = form.switches_to_local().then_some(Message::CommitHost);
    fields.row(
        FieldId::Host,
        strings::EDITOR_LABEL_HOST,
        form.general().host.clone(),
        move || {
            fields
                .input(FieldId::Host, strings::EDITOR_PLACEHOLDER_HOST, &host)
                .on_input(|v| Message::Edit(Edit::Host(v)))
                .on_submit_maybe(commit_host.clone())
                .into()
        },
    )
}

/// The credential picker, the cleartext opt-in and, unless a search is narrowing the form, the
/// hint about missing credentials and the button that manages them.
fn credential_section<'a>(
    fields: &FieldView<'_>,
    context: &EditorContext,
    ids: &EditorIds,
) -> Vec<Element<'a, Message>> {
    let mut section = vec![credential_row(fields, context)];
    section.extend(cleartext_row(fields));
    // The hint and the button are not fields, so a search leaves them out.
    if !fields.is_searching() {
        if context.credentials.is_empty() {
            let hint = if context.vault_unopened {
                strings::EDITOR_VAULT_UNOPENED
            } else {
                strings::EDITOR_NO_CREDENTIALS
            };
            section.push(text(hint).style(crate::theme::secondary_text).into());
        }
        section.push(
            ButtonKind::Secondary
                .button(strings::EDITOR_MANAGE_CREDENTIALS)
                .id(ids.manage_credentials.clone())
                .on_press(Message::ManageCredentials)
                .into(),
        );
    }
    section
}

/// The notes box.
fn notes_row<'a>(
    fields: &FieldView<'_>,
    ids: &EditorIds,
    notes: &'a text_editor::Content,
) -> Element<'a, Message> {
    let notes_id = ids.notes.clone();
    fields.row(
        FieldId::Notes,
        strings::EDITOR_LABEL_NOTES,
        fields.form.general().notes.clone(),
        move || {
            text_editor(notes)
                .id(notes_id)
                .placeholder(strings::EDITOR_PLACEHOLDER_NOTES)
                .on_action(Message::NotesAction)
                .style(style::text_editor)
                .height(Length::Fixed(NOTES_HEIGHT))
                .into()
        },
    )
}

/// The protocol profile picker: the first entry is the protocol's default profile, then the
/// profiles of the protocol. A profile that is gone or serves another protocol stays chosen and
/// the row says the default is used instead. Not in a profile, whose only parent is the
/// built-in baseline. A bulk edit offers it for sessions of one protocol.
fn protocol_profile_row<'a>(
    fields: &FieldView<'_>,
    context: &EditorContext,
) -> Option<Element<'a, Message>> {
    let form = fields.form;
    if form.mode() == EditorMode::Profile || !fields.applies(FieldId::ProtocolProfile) {
        return None;
    }
    let general = form.general();
    let protocol = profile_protocol(general.protocol);
    let current = general.protocol_profile;
    let profiles = context.protocol_profiles_of(protocol);
    let default = context.parents.set().default_id(protocol);
    let options = options_with(DefaultEntry::PROTOCOL_PROFILE, &profiles, current, default);
    let shown = options
        .iter()
        .find(|choice| choice.value == current)
        .map(|choice| choice.label.clone())
        .unwrap_or_default();
    let notes = if fields.is_bulk() {
        Vec::new()
    } else {
        form.resolution().profile_notes()
    };
    Some(fields.noted_row(
        FieldId::ProtocolProfile,
        strings::EDITOR_LABEL_PROTOCOL_PROFILE,
        shown,
        &notes,
        move || {
            fields.choice(FieldId::ProtocolProfile, options, Some(&current), |value| {
                Message::Edit(Edit::ProtocolProfile(value))
            })
        },
    ))
}

/// The port row: the typed port, or the one the session inherits (for FTP, the default port of the
/// resolved security) with where it comes from.
fn port_row<'a>(fields: &FieldView<'_>) -> Element<'a, Message> {
    let typed = fields.form.general().port.clone();
    let inherited = fields.form.resolution().port();
    let value = typed.clone().unwrap_or_else(|| {
        inherited
            .as_ref()
            .map(|inherited| inherited.value.to_string())
            .unwrap_or_default()
    });
    let unit = UnitState::new(typed.is_some(), || {
        inherited
            .map(|inherited| {
                strings::editor_inherited_caption(&inherited.value.to_string(), &inherited.source)
            })
            .unwrap_or_default()
    });
    let shown = value.clone();
    fields.unit_row(
        FieldId::Port,
        strings::EDITOR_LABEL_PORT,
        &unit,
        shown,
        move || {
            fields
                .input(FieldId::Port, strings::EDITOR_PLACEHOLDER_PORT, &value)
                .on_input(|v| Message::Edit(Edit::Port(v)))
                .into()
        },
    )
}

/// The credential row: the session's own choice, or the inherited one with its source.
fn credential_row<'a>(fields: &FieldView<'_>, context: &EditorContext) -> Element<'a, Message> {
    let unit = fields.form.general().credential;
    let inherited = fields.form.resolution().credential();
    let current = if unit.is_set() {
        unit.entry()
    } else {
        inherited.value.id()
    };
    let options = credential_options(context, current);
    let label_of = |entry: Option<CredentialRef>| {
        options
            .iter()
            .find(|choice| choice.value == entry)
            .map(|choice| choice.label.clone())
            .unwrap_or_default()
    };
    let state = UnitState::new(unit.is_set(), || {
        strings::editor_inherited_caption(&label_of(inherited.value.id()), &inherited.source)
    });
    let notes: Vec<String> = if unit.is_set() {
        Vec::new()
    } else {
        fields
            .form
            .resolution()
            .several_tag_credentials()
            .map(|(tag, chosen, passed_over)| {
                let others: Vec<String> =
                    passed_over.iter().map(|id| label_of(Some(*id))).collect();
                strings::editor_several_tag_credentials(tag, &label_of(Some(chosen)), &others)
            })
            .into_iter()
            .collect()
    };
    let shown = label_of(current);
    fields.noted_unit_row(
        FieldId::Credential,
        strings::EDITOR_LABEL_CREDENTIAL,
        &notes,
        &state,
        shown,
        move || {
            fields.choice(FieldId::Credential, options, Some(&current), |v| {
                Message::Edit(Edit::Credential(v))
            })
        },
    )
}

/// The opt-in under the credential that lets an inherited credential cross an unencrypted
/// connection: FTP and VNC only (a Telnet connection sends no credential). Turning it on asks
/// first (`Message::AskCleartext`); turning it off or resetting it does not.
fn cleartext_row<'a>(fields: &FieldView<'_>) -> Option<Element<'a, Message>> {
    let general = fields.form.general();
    if !CLEARTEXT_PROTOCOLS.contains(&general.protocol)
        || !fields.applies(FieldId::CleartextCredential)
    {
        return None;
    }
    let resolution = fields.form.resolution();
    let inherited = resolution.cleartext().unwrap_or(Inherited {
        value: false,
        source: transitus_core::profiles::protocol::FieldSource::BuiltIn,
    });
    let on = general.cleartext.unwrap_or(inherited.value);
    let unit = UnitState::new(general.cleartext.is_some(), || {
        strings::editor_inherited_caption(
            strings::editor_on_off(inherited.value),
            &inherited.source,
        )
    });
    let encrypted = general.protocol == ProtocolKind::Ftp
        && resolution
            .ftp_security()
            .is_some_and(|security| security.is_tls());
    let notes: &[&'static str] = if encrypted {
        &[strings::EDITOR_CLEARTEXT_FTP_TLS_NOTE]
    } else {
        &[]
    };
    Some(fields.noted_unit_toggle_row(
        FieldId::CleartextCredential,
        strings::EDITOR_LABEL_CLEARTEXT_CREDENTIAL,
        notes,
        &unit,
        strings::editor_on_off(on).to_owned(),
        on,
        |on| {
            if on {
                Message::AskCleartext
            } else {
                Message::Edit(Edit::Cleartext(Some(false)))
            }
        },
    ))
}

/// The protocols that show the cleartext opt-in.
const CLEARTEXT_PROTOCOLS: [ProtocolKind; 2] = [ProtocolKind::Ftp, ProtocolKind::Vnc];

/// The one-line form of a hop: its kind, and the session or proxy address it goes through.
fn jump_summary(jump: &JumpDraft, context: &EditorContext) -> String {
    let detail = match jump {
        JumpDraft::Http(draft) | JumpDraft::Socks(draft, _) => {
            format!("{}:{}", draft.host, draft.port)
        }
        JumpDraft::Session(id) => context
            .sessions
            .iter()
            .find(|session| session.id == *id)
            .map_or_else(
                || strings::EDITOR_JUMP_MISSING.to_owned(),
                |session| strings::session_option_label(&session.name, &session.host),
            ),
        JumpDraft::Inherit | JumpDraft::None | JumpDraft::Unchosen => String::new(),
    };
    jump.kind()
        .map(|kind| strings::editor_jump_summary(kind, &detail))
        .unwrap_or_default()
}

/// The "connect through" choice and, below it, the fields of the chosen kind. An inherited
/// choice shows what it resolves to and where that comes from, without fields; a locked one
/// shows a one-line summary and no fields.
fn connect_through<'a>(
    fields: &FieldView<'_>,
    context: &EditorContext,
    jump_filter: &str,
) -> Element<'a, Message> {
    let form = fields.form;
    let general = form.general();
    let inherited = form.resolution().connect_through();
    let inherited_draft = JumpDraft::of(inherited.as_ref().map(|inherited| &inherited.value));
    let shown_draft = match &general.jump {
        JumpDraft::Inherit => &inherited_draft,
        own => own,
    };
    let kind = shown_draft.kind();
    let kinds: Vec<Choice<JumpKind>> = JumpKind::ALL
        .into_iter()
        .map(|value| Choice {
            value,
            label: strings::jump_kind_label(value).to_owned(),
        })
        .collect();
    let detail = jump_summary(shown_draft, context);
    let unit = UnitState::new(general.jump != JumpDraft::Inherit, || {
        inherited
            .as_ref()
            .map(|inherited| strings::editor_inherited_caption(&detail, &inherited.source))
            .unwrap_or_default()
    });
    let mut block = column![fields.unit_row(
        FieldId::Jump,
        strings::EDITOR_LABEL_JUMP,
        &unit,
        detail.clone(),
        move || fields.choice(FieldId::Jump, kinds, kind.as_ref(), |v| Message::Edit(
            Edit::JumpKind(v)
        )),
    )]
    .spacing(ROW_GAP);
    if form.field_state(FieldId::Jump) != RowState::Editable {
        return block.into();
    }

    // The rows below belong to the choice: a bulk edit draws them once it is changed.
    let below = fields.dependent();
    match &general.jump {
        _ if fields.unchanged(FieldId::Jump) => {}
        JumpDraft::Inherit | JumpDraft::None => {}
        JumpDraft::Unchosen | JumpDraft::Session(_) => {
            let jumps = jump_options(general, form.id(), context, jump_filter);
            let hidden = jumps.hidden;
            let current = general.jump.clone();
            let filter = jump_filter.to_owned();
            let session = match &general.jump {
                JumpDraft::Session(_) => jump_summary(&general.jump, context),
                _ => String::new(),
            };
            block = block.push(below.row(
                FieldId::JumpSession,
                strings::EDITOR_LABEL_JUMP_SESSION,
                session,
                move || {
                    column![
                        style::text_field(strings::EDITOR_JUMP_FILTER_PLACEHOLDER, &filter)
                            .on_input(Message::JumpFilter),
                        choice_list(jumps.options, Some(&current), |v| {
                            Message::Edit(Edit::Jump(v))
                        }),
                    ]
                    .spacing(4)
                    .into()
                },
            ));
            if hidden > 0 && !fields.is_searching() {
                block = block.push(framed(note(strings::editor_jump_more(hidden))));
            }
        }
        JumpDraft::Http(draft) => block = block.push(proxy_hop::view(&below, context, draft, None)),
        JumpDraft::Socks(draft, version) => {
            block = block.push(proxy_hop::view(&below, context, draft, Some(*version)));
        }
    }
    block.into()
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod inherit_tests;
