//! The General tab: name, folder, protocol, host, port, vault credential, jump host and, for
//! protocols with a terminal, the terminal profiles and logging ([`super::terminal`]).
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
use super::protocol_tabs::ProtocolKind;
use super::proxy_hop::{self, JumpKind, ProxyDraft, ProxyEdit};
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

    /// Takes the color choice of `from`, as typed.
    pub fn copy_accent(&mut self, from: &Self) {
        self.accent = from.accent;
        self.accent_custom = from.accent_custom;
        self.accent_hex.clone_from(&from.accent_hex);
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

// ---- pickers ----

/// The credential choices: none, every vault credential, and the current one when the vault
/// does not list it (the vault is not open, or the entry was removed), so saving does not drop
/// the reference.
pub fn credential_options(
    context: &EditorContext,
    current: Option<CredentialRef>,
) -> Vec<Choice<Option<CredentialRef>>> {
    credential_choices(&context.credentials, current)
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

// ---- view ----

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

/// The General tab; `ids` are the editor's focus ids (the name field, "Manage credentials...").
/// `notes` is the content of the notes box, which a bulk edit does not have.
pub fn view<'a>(
    fields: &FieldView<'_>,
    context: &EditorContext,
    jump_filter: &str,
    ids: &EditorIds,
    notes: Option<&'a text_editor::Content>,
) -> Element<'a, Message> {
    let name_id = ids.name.clone();
    let form = fields.form;
    let general = form.general();
    // In a bulk edit, only when every selected session has a host.
    let is_network = general.protocol.is_network()
        && fields
            .bulk
            .is_none_or(|bulk| bulk.applies_to_all(FieldId::Host));

    let name = general.name.clone();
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
    let current_folder = general.folder;
    let shown_folder = folders
        .iter()
        .find(|choice| choice.value == current_folder)
        .map(|choice| choice.label.clone())
        .unwrap_or_default();
    let current_kind = general.protocol;
    let kinds = protocol_choices(current_kind, form.local_shells_allowed());

    // A bulk edit has neither: names are unique and the protocol of a saved session is fixed.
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
    let protocol_note = if form.local_shell_locked() {
        Some(strings::EDITOR_LOCAL_SHELLS_OFF)
    } else if form.switched_to_local() {
        Some(strings::EDITOR_SWITCHED_TO_LOCAL_SHELL)
    } else {
        None
    };
    let protocol_row = fields.applies(FieldId::Protocol).then(|| {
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
    });
    let mut content = column![]
        .spacing(ROW_GAP)
        .extend(name_row)
        .push(description_row)
        .push(accent_row)
        .push(fields.row(
            FieldId::Folder,
            strings::EDITOR_LABEL_FOLDER,
            shown_folder,
            move || {
                fields.choice(FieldId::Folder, folders, Some(&current_folder), |v| {
                    Message::Edit(Edit::Folder(v))
                })
            },
        ))
        .extend(protocol_row)
        .extend(protocol_profile_row(fields, context));

    if is_network {
        let host = general.host.clone();
        // Enter commits only when it switches; otherwise it saves like in every other field.
        let commit_host = form.switches_to_local().then_some(Message::CommitHost);
        content = content
            .push(fields.row(
                FieldId::Host,
                strings::EDITOR_LABEL_HOST,
                general.host.clone(),
                move || {
                    fields
                        .input(FieldId::Host, strings::EDITOR_PLACEHOLDER_HOST, &host)
                        .on_input(|v| Message::Edit(Edit::Host(v)))
                        .on_submit_maybe(commit_host.clone())
                        .into()
                },
            ))
            .push(port_row(fields));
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
        content = content
            .push(credential_row(fields, context))
            .extend(cleartext_row(fields));
        // The hint and the button are not fields, so a search leaves them out.
        if !fields.is_searching() {
            if context.credentials.is_empty() {
                content = content
                    .push(text(strings::EDITOR_NO_CREDENTIALS).style(crate::theme::secondary_text));
            }
            content = content.push(
                ButtonKind::Secondary
                    .button(strings::EDITOR_MANAGE_CREDENTIALS)
                    .id(ids.manage_credentials.clone())
                    .on_press(Message::ManageCredentials),
            );
        }
    }

    if is_network {
        content = content.push(connect_through(fields, context, jump_filter));
    }

    if TerminalForm::applies_to(general.protocol) && fields.applies(FieldId::TerminalColor) {
        content = content
            .push(terminal::view(fields, context))
            .push(terminal_typography::view(fields, context));
    }
    content = content.push(tab_title::view(fields));
    content = content.extend(notes.map(|notes| {
        let notes_id = ids.notes.clone();
        fields.row(
            FieldId::Notes,
            strings::EDITOR_LABEL_NOTES,
            general.notes.clone(),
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
    }));

    content.into()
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
mod tests {
    use transitus_core::model::{ProxyRef, SshAuthMethod, SshSessionConfig, TerminalSettings};
    use transitus_core::profiles::protocol::FieldSource;

    use super::*;
    use crate::dialogs::session_editor::form::SessionForm;
    use crate::dialogs::session_editor::store::{FolderInfo, SessionInfo};

    struct Known {
        folders: Vec<FolderId>,
        sessions: Vec<(SessionId, Option<SessionId>)>,
    }

    impl References for Known {
        fn has_folder(&self, id: FolderId) -> bool {
            self.folders.contains(&id)
        }
        fn has_session(&self, id: SessionId) -> bool {
            self.sessions.iter().any(|(s, _)| *s == id)
        }
    }

    fn valid(folder: FolderId) -> (GeneralForm, Known) {
        let mut form = GeneralForm::new_session(Some(folder));
        form.name = "core-sw-1".to_owned();
        form.host = "10.0.0.1".to_owned();
        (
            form,
            Known {
                folders: vec![folder],
                sessions: Vec::new(),
            },
        )
    }

    fn errors(form: &GeneralForm, refs: &Known) -> Vec<FormError> {
        form.validate(SessionId::random(), &FieldPolicy::default(), refs)
    }

    #[test]
    fn the_description_and_notes_round_trip_through_the_form() {
        use crate::dialogs::session_editor::store::test_support::ssh_session;

        let mut stored = ssh_session("core", FolderId::random(), "10.0.0.1");
        stored.description = "Core switch".to_owned();
        stored.notes = "Rack 4\nvia the lab jump\n".to_owned();

        let form = GeneralForm::from_session(&stored);
        let mut written = ssh_session("other", FolderId::random(), "10.0.0.9");
        form.apply(&mut written, &FieldPolicy::default());

        assert_eq!(form.description, "Core switch");
        assert_eq!(form.notes, "Rack 4\nvia the lab jump\n");
        assert_eq!(written.description, stored.description);
        assert_eq!(written.notes, stored.notes);
    }

    #[test]
    fn the_description_is_stored_as_one_trimmed_line_and_the_notes_as_typed() {
        use crate::dialogs::session_editor::store::test_support::ssh_session;

        let (mut form, _) = valid(FolderId::random());
        form.description = "  Core switch  ".to_owned();
        form.notes = "  a\n\nb  ".to_owned();
        let mut session = ssh_session("core", FolderId::random(), "10.0.0.1");

        form.apply(&mut session, &FieldPolicy::default());

        assert_eq!(session.description, "Core switch");
        assert_eq!(session.notes, "  a\n\nb  ");
    }

    #[test]
    fn a_form_without_them_clears_the_stored_description_and_notes() {
        use crate::dialogs::session_editor::store::test_support::ssh_session;

        let (form, _) = valid(FolderId::random());
        let mut session = ssh_session("core", FolderId::random(), "10.0.0.1");
        session.description = "old".to_owned();
        session.notes = "old".to_owned();

        form.apply(&mut session, &FieldPolicy::default());

        assert_eq!(
            (session.description.as_str(), session.notes.as_str()),
            ("", "")
        );
    }

    #[test]
    fn a_complete_form_has_no_errors() {
        let (form, refs) = valid(FolderId::random());

        assert!(errors(&form, &refs).is_empty());
    }

    #[test]
    fn a_missing_name_or_host_is_reported_on_its_field() {
        let (mut form, refs) = valid(FolderId::random());
        form.name = "   ".to_owned();
        form.host = String::new();

        let found = errors(&form, &refs);

        assert_eq!(
            found,
            vec![
                FormError::new(
                    FieldId::Name,
                    ErrorKind::Name(crate::panels::session_tree::NameError::Empty)
                ),
                FormError::new(FieldId::Host, ErrorKind::HostEmpty),
            ]
        );
    }

    #[test]
    fn a_port_outside_1_to_65535_is_refused() {
        let (mut form, refs) = valid(FolderId::random());
        for bad in ["0", "65536", "-1", "abc", "", "22.5"] {
            form.port = Some(bad.to_owned());
            assert_eq!(
                errors(&form, &refs),
                vec![FormError::new(FieldId::Port, ErrorKind::PortInvalid)],
                "port `{bad}`"
            );
        }
        for good in ["1", "22", " 65535 "] {
            form.port = Some(good.to_owned());
            assert!(errors(&form, &refs).is_empty(), "port `{good}`");
        }
        form.port = None;
        assert!(errors(&form, &refs).is_empty(), "an inherited port");
    }

    #[test]
    fn hosts_with_separators_or_a_stray_colon_are_refused() {
        let (mut form, refs) = valid(FolderId::random());
        for bad in ["ssh://h", "user@h", "a b", "h:22", "[::1]", "a/b"] {
            form.host = bad.to_owned();
            assert_eq!(
                errors(&form, &refs),
                vec![FormError::new(FieldId::Host, ErrorKind::HostInvalid)],
                "host `{bad}`"
            );
        }
        for good in ["router.example.com", "10.0.0.1", "2001:db8::1", " host "] {
            form.host = good.to_owned();
            assert!(errors(&form, &refs).is_empty(), "host `{good}`");
        }
    }

    #[test]
    fn a_session_may_sit_at_the_top_level_but_not_in_a_missing_folder() {
        let (mut form, refs) = valid(FolderId::random());
        form.folder = None;
        assert!(errors(&form, &refs).is_empty());

        form.folder = Some(FolderId::random());
        assert_eq!(
            errors(&form, &refs),
            vec![FormError::new(FieldId::Folder, ErrorKind::FolderMissing)]
        );
    }

    #[test]
    fn choosing_the_top_level_takes_a_saved_session_out_of_its_folder() {
        let mut saved = stored_ssh(None, None);
        let mut form = GeneralForm::from_session(&saved);
        assert!(saved.folder.is_some() && form.folder == saved.folder);

        form.folder = None;
        form.apply(&mut saved, &FieldPolicy::default());

        assert_eq!(saved.folder, None);
        assert_eq!(GeneralForm::from_session(&saved).folder, None);
    }

    #[test]
    fn a_serial_session_needs_no_host_or_port() {
        let (mut form, refs) = valid(FolderId::random());
        form.set_protocol(ProtocolKind::Serial);
        form.host = String::new();
        form.port = Some("junk".to_owned());

        assert!(errors(&form, &refs).is_empty());
    }

    #[test]
    fn an_inherited_port_follows_the_new_protocol_and_a_typed_one_stays() {
        let mut form = SessionForm::new_session(None, FieldPolicy::default());
        let port = |form: &SessionForm| form.resolution().port().expect("a port");
        assert_eq!(form.general().port, None);
        assert_eq!(port(&form).value, 22);
        assert_eq!(port(&form).source, FieldSource::BuiltIn);

        form.edit(Edit::Kind(ProtocolKind::Telnet)).expect("telnet");
        assert_eq!(port(&form).value, 23);

        form.edit(Edit::Port("2323".to_owned())).expect("port");
        form.edit(Edit::Kind(ProtocolKind::Rdp)).expect("rdp");
        assert_eq!(form.general().port.as_deref(), Some("2323"));
        assert_eq!(port(&form).value, 2323);
        assert_eq!(port(&form).source, FieldSource::Session);
    }

    #[test]
    fn a_jump_host_may_not_be_the_session_itself() {
        let (mut form, mut refs) = valid(FolderId::random());
        let me = SessionId::random();
        refs.sessions.push((me, None));
        form.jump = JumpDraft::Session(me);

        let found = form.validate(me, &FieldPolicy::default(), &refs);

        assert_eq!(
            found,
            vec![FormError::new(FieldId::JumpSession, ErrorKind::JumpSelf)]
        );
    }

    #[test]
    fn a_jump_host_that_no_longer_exists_is_refused() {
        let (mut form, refs) = valid(FolderId::random());
        form.jump = JumpDraft::Session(SessionId::random());

        assert_eq!(
            errors(&form, &refs),
            vec![FormError::new(FieldId::JumpSession, ErrorKind::JumpMissing)]
        );
    }

    #[test]
    fn an_unrelated_existing_jump_host_is_accepted() {
        let (mut form, mut refs) = valid(FolderId::random());
        let bastion = SessionId::random();
        refs.sessions.push((bastion, None));
        form.jump = JumpDraft::Session(bastion);

        assert!(errors(&form, &refs).is_empty());
    }

    fn stored_ssh(proxy: Option<ProxyRef>, credential: Option<CredentialRef>) -> Session {
        Session {
            accent: None,
            id: SessionId::random(),
            name: "sw".to_owned(),
            folder: Some(FolderId::random()),
            tags: vec!["t".to_owned()],
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                host: "h".to_owned(),
                port: Some(22),
                auth_method: Some(SshAuthMethod::Agent),
                algorithm_profile: None,
                credential: credential.map(Into::into),
                proxy: proxy.map(Into::into),
                transfer_mode: Some(transitus_core::model::TransferMode::default()),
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

    #[test]
    fn a_stored_http_proxy_loads_into_its_fields_and_saves_unchanged() {
        let credential = CredentialRef::random();
        let proxy = ProxyRef::Http {
            host: "proxy.example".to_owned(),
            port: 3128,
            credential: Some(credential),
            username: Some("svc-net".to_owned()),
        };
        let stored = stored_ssh(Some(proxy.clone()), None);
        let mut form = GeneralForm::from_session(&stored);
        let JumpDraft::Http(draft) = &form.jump else {
            panic!("an http draft, got {:?}", form.jump);
        };
        assert_eq!(draft.host, "proxy.example");
        assert_eq!(draft.port, "3128");
        assert_eq!(draft.username, "svc-net");
        assert_eq!(draft.credential, Some(credential));

        let mut saved = stored.clone();
        form.apply(&mut saved, &FieldPolicy::default());
        assert_eq!(saved, stored);

        form.jump = JumpDraft::None;
        form.apply(&mut saved, &FieldPolicy::default());
        assert_eq!(saved.protocol.proxy(), None);
    }

    #[test]
    fn a_stored_socks_proxy_keeps_its_version_and_user_name() {
        for version in [SocksVersion::V5, SocksVersion::V4, SocksVersion::V4a] {
            let proxy = ProxyRef::Socks {
                host: "socks.example".to_owned(),
                port: 1080,
                credential: None,
                username: Some("ident".to_owned()),
                version,
            };
            let stored = stored_ssh(Some(proxy), None);
            let form = GeneralForm::from_session(&stored);
            let JumpDraft::Socks(draft, loaded) = &form.jump else {
                panic!("a socks draft, got {:?}", form.jump);
            };
            assert_eq!((draft.username.as_str(), *loaded), ("ident", version));

            let mut saved = stored.clone();
            form.apply(&mut saved, &FieldPolicy::default());
            assert_eq!(saved, stored, "{version:?}");
        }
    }

    #[test]
    fn a_proxy_without_a_user_name_stores_none_and_the_edited_fields_are_written() {
        let (mut form, refs) = valid(FolderId::random());
        form.set_jump_kind(JumpKind::Socks, None);
        for edit in [
            ProxyEdit::Host(" socks.example ".to_owned()),
            ProxyEdit::Port("9050".to_owned()),
            ProxyEdit::Version(SocksVersion::V4a),
        ] {
            form.jump.edit_proxy(edit);
        }
        assert!(errors(&form, &refs).is_empty());

        let mut saved = stored_ssh(None, None);
        form.apply(&mut saved, &FieldPolicy::default());

        let mut expected = ProxyRef::socks("socks.example", 9050, None);
        if let ProxyRef::Socks { version, .. } = &mut expected {
            *version = SocksVersion::V4a;
        }
        assert_eq!(saved.protocol.proxy(), Some(&expected));
    }

    #[test]
    fn every_network_protocol_can_connect_through_a_proxy() {
        for protocol in [ProtocolKind::Telnet, ProtocolKind::Rdp, ProtocolKind::Vnc] {
            let (mut form, refs) = valid(FolderId::random());
            form.set_protocol(protocol);
            form.set_jump_kind(JumpKind::Http, None);
            form.jump
                .edit_proxy(ProxyEdit::Host("proxy.example".to_owned()));
            assert!(errors(&form, &refs).is_empty(), "{protocol:?}");

            let mut session = stored_ssh(None, None);
            session.protocol = super::super::protocol_tabs::blank_config(protocol);
            form.apply(&mut session, &FieldPolicy::default());

            assert_eq!(
                session.protocol.proxy(),
                Some(&ProxyRef::http("proxy.example", 8080, None)),
                "{protocol:?}"
            );
        }
    }

    #[test]
    fn each_proxy_field_reports_its_own_error() {
        let (mut form, refs) = valid(FolderId::random());
        form.set_jump_kind(JumpKind::Http, None);
        let found = |form: &GeneralForm| errors(form, &refs);

        assert_eq!(
            found(&form),
            vec![FormError::new(
                FieldId::ProxyHost,
                ErrorKind::ProxyHostEmpty
            )]
        );

        form.jump.edit_proxy(ProxyEdit::Host("a b".to_owned()));
        assert_eq!(
            found(&form),
            vec![FormError::new(
                FieldId::ProxyHost,
                ErrorKind::ProxyHostInvalid
            )]
        );

        form.jump
            .edit_proxy(ProxyEdit::Host("proxy.example".to_owned()));
        for bad in ["0", "65536", "x", ""] {
            form.jump.edit_proxy(ProxyEdit::Port(bad.to_owned()));
            assert_eq!(
                found(&form),
                vec![FormError::new(
                    FieldId::ProxyPort,
                    ErrorKind::ProxyPortInvalid
                )],
                "port `{bad}`"
            );
        }

        form.jump.edit_proxy(ProxyEdit::Port("3128".to_owned()));
        for bad in ["a".repeat(256), "bad\nname".to_owned()] {
            form.jump.edit_proxy(ProxyEdit::User(bad));
            assert_eq!(
                found(&form),
                vec![FormError::new(
                    FieldId::ProxyUser,
                    ErrorKind::ProxyUserInvalid
                )]
            );
        }
        form.jump.edit_proxy(ProxyEdit::User("a".repeat(255)));
        assert!(found(&form).is_empty(), "255 bytes are allowed");
    }

    #[test]
    fn a_credential_with_socks_4_or_4a_is_refused_but_not_with_socks_5_or_http() {
        let (mut form, refs) = valid(FolderId::random());
        form.set_jump_kind(JumpKind::Socks, None);
        form.jump
            .edit_proxy(ProxyEdit::Host("socks.example".to_owned()));
        form.jump
            .edit_proxy(ProxyEdit::Credential(Some(CredentialRef::random())));

        assert!(
            errors(&form, &refs).is_empty(),
            "SOCKS 5 carries a password"
        );
        for version in [SocksVersion::V4, SocksVersion::V4a] {
            form.jump.edit_proxy(ProxyEdit::Version(version));
            assert_eq!(
                errors(&form, &refs),
                vec![FormError::new(
                    FieldId::ProxyCredential,
                    ErrorKind::ProxyCredentialWithSocks4
                )],
                "{version:?}"
            );
        }

        form.set_jump_kind(JumpKind::Http, None);
        assert!(errors(&form, &refs).is_empty(), "HTTP carries a password");
    }

    #[test]
    fn switching_to_direct_clears_the_proxy_and_switching_between_proxies_carries_the_draft() {
        let stored = stored_ssh(Some(ProxyRef::http("proxy.example", 8080, None)), None);
        let mut form = GeneralForm::from_session(&stored);
        form.jump.edit_proxy(ProxyEdit::User("svc".to_owned()));

        form.set_jump_kind(JumpKind::Socks, None);
        let JumpDraft::Socks(draft, version) = &form.jump else {
            panic!("socks");
        };
        assert_eq!(
            (
                draft.host.as_str(),
                draft.port.as_str(),
                draft.username.as_str()
            ),
            ("proxy.example", "1080", "svc"),
            "host and user carry over, the default port follows"
        );
        assert_eq!(*version, SocksVersion::V5);

        form.set_jump_kind(JumpKind::Direct, None);
        let mut saved = stored.clone();
        form.apply(&mut saved, &FieldPolicy::default());
        assert_eq!(saved.protocol.proxy(), None);

        form.set_jump_kind(JumpKind::Http, None);
        let JumpDraft::Http(blank) = &form.jump else {
            panic!("http");
        };
        assert_eq!(*blank, ProxyDraft::blank(JumpKind::Http), "a fresh hop");
    }

    #[test]
    fn choosing_another_session_needs_a_session_before_saving() {
        let (mut form, refs) = valid(FolderId::random());
        form.set_jump_kind(JumpKind::Session, None);

        assert_eq!(
            errors(&form, &refs),
            vec![FormError::new(FieldId::JumpSession, ErrorKind::JumpMissing)]
        );
        let mut saved = stored_ssh(Some(ProxyRef::http("p", 1, None)), None);
        form.apply(&mut saved, &FieldPolicy::default());
        assert_eq!(
            saved.protocol.proxy(),
            Some(&ProxyRef::http("p", 1, None)),
            "an unfinished choice writes nothing"
        );
    }

    #[test]
    fn a_locked_field_is_not_written() {
        let stored = stored_ssh(None, None);
        let mut form = GeneralForm::from_session(&stored);
        form.host = "changed.example".to_owned();
        form.jump = JumpDraft::Session(SessionId::random());
        let policy = FieldPolicy::locking([FieldId::Jump]);

        let mut saved = stored.clone();
        form.apply(&mut saved, &policy);

        let ProtocolConfig::Ssh(config) = &saved.protocol else {
            panic!("ssh config");
        };
        assert_eq!(config.host, "changed.example");
        assert_eq!(
            config.proxy, None,
            "the locked jump host keeps its stored value"
        );
    }

    #[test]
    fn a_locked_proxy_is_neither_written_validated_nor_edited() {
        let stored_proxy = ProxyRef::http("admin.example", 3128, None);
        let stored = stored_ssh(Some(stored_proxy.clone()), None);
        let mut form = GeneralForm::from_session(&stored);
        form.set_jump_kind(JumpKind::Socks, None);
        let policy = FieldPolicy::locking([FieldId::Jump]);
        let (_, refs) = valid(FolderId::random());
        form.jump.edit_proxy(ProxyEdit::Host(String::new()));

        assert!(
            form.validate(SessionId::random(), &policy, &refs)
                .iter()
                .all(|error| error.field != FieldId::ProxyHost),
            "a locked proxy is not validated"
        );
        let mut saved = stored.clone();
        form.apply(&mut saved, &policy);
        assert_eq!(saved.protocol.proxy(), Some(&stored_proxy));

        for field in [
            FieldId::JumpSession,
            FieldId::ProxyHost,
            FieldId::ProxyPort,
            FieldId::ProxyUser,
            FieldId::ProxyCredential,
            FieldId::ProxyVersion,
        ] {
            assert!(!policy.allows(field), "{field:?} follows the lock");
        }
    }

    #[test]
    fn saving_keeps_what_the_form_does_not_hold() {
        let stored = stored_ssh(None, Some(CredentialRef::random()));
        let mut form = GeneralForm::from_session(&stored);
        form.name = "  renamed  ".to_owned();

        let mut saved = stored.clone();
        form.apply(&mut saved, &FieldPolicy::default());

        assert_eq!(saved.name, "renamed");
        assert_eq!(saved.tags, stored.tags);
        assert_eq!(saved.id, stored.id);
        assert_eq!(saved.protocol.credential(), stored.protocol.credential());
    }

    fn context(sessions: &[(&str, SessionId)], credentials: Vec<CredentialName>) -> EditorContext {
        EditorContext {
            folders: vec![FolderInfo {
                id: FolderId::random(),
                path: "Lab".to_owned(),
            }],
            sessions: sessions
                .iter()
                .map(|(name, id)| SessionInfo::new(*id, *name, "h", None))
                .collect(),
            credentials,
            ..EditorContext::default()
        }
    }

    #[test]
    fn the_jump_picker_never_offers_the_session_itself() {
        let (me, other) = (SessionId::random(), SessionId::random());
        let ctx = context(&[("me", me), ("other", other)], Vec::new());
        let form = GeneralForm::new_session(None);

        let options = jump_options(&form, me, &ctx, "");

        let values: Vec<JumpDraft> = options.options.iter().map(|o| o.value.clone()).collect();
        assert_eq!(values, vec![JumpDraft::Session(other)]);
        assert_eq!(options.hidden, 0);
    }

    /// `count` sessions named `host-N` on `N.lab.example`, sorted by name as the context holds
    /// them.
    fn many_sessions(count: usize) -> EditorContext {
        EditorContext {
            sessions: (0..count)
                .map(|n| {
                    SessionInfo::new(
                        SessionId::random(),
                        format!("sw-{n:04}"),
                        format!("Core{n}.lab.example"),
                        None,
                    )
                })
                .collect(),
            ..EditorContext::default()
        }
    }

    fn jump_values(choices: &JumpChoices) -> Vec<JumpDraft> {
        choices
            .options
            .iter()
            .map(|choice| choice.value.clone())
            .collect()
    }

    #[test]
    fn the_jump_picker_lists_at_most_twenty_sessions_and_counts_the_rest() {
        let ctx = many_sessions(500);
        let form = GeneralForm::new_session(None);

        let choices = jump_options(&form, SessionId::random(), &ctx, "");

        let sessions = jump_values(&choices)
            .into_iter()
            .filter(|value| matches!(value, JumpDraft::Session(_)))
            .count();
        assert_eq!(sessions, 20);
        assert_eq!(choices.hidden, 480);
    }

    #[test]
    fn the_jump_filter_matches_name_or_host_ignoring_case() {
        let ctx = many_sessions(500);
        let form = GeneralForm::new_session(None);
        let me = SessionId::random();

        let by_host = jump_options(&form, me, &ctx, "  CORE437.LAB ");
        assert_eq!(
            jump_values(&by_host),
            vec![JumpDraft::Session(ctx.sessions[437].id)]
        );
        assert_eq!(by_host.hidden, 0);

        let by_name = jump_options(&form, me, &ctx, "sw-0012");
        assert_eq!(
            jump_values(&by_name),
            vec![JumpDraft::Session(ctx.sessions[12].id)]
        );

        let none = jump_options(&form, me, &ctx, "no such session");
        assert!(jump_values(&none).is_empty());

        let many = jump_options(&form, me, &ctx, "core4");
        assert_eq!(many.hidden, 111 - 20, "core4, core40..49, core400..499");
    }

    #[test]
    fn the_chosen_jump_host_comes_first_whatever_the_filter_and_counts_toward_the_limit() {
        let ctx = many_sessions(500);
        let chosen = ctx.sessions[300].id;
        let mut form = GeneralForm::new_session(None);
        form.jump = JumpDraft::Session(chosen);

        let unfiltered = jump_options(&form, SessionId::random(), &ctx, "");
        assert_eq!(jump_values(&unfiltered)[0], JumpDraft::Session(chosen));
        assert_eq!(unfiltered.options.len(), 20);
        assert_eq!(unfiltered.hidden, 500 - 20);

        let narrowed = jump_options(&form, SessionId::random(), &ctx, "sw-0001");
        assert_eq!(jump_values(&narrowed)[0], JumpDraft::Session(chosen));
        assert_eq!(
            jump_values(&narrowed)
                .iter()
                .filter(|value| **value == JumpDraft::Session(chosen))
                .count(),
            1
        );
    }

    #[test]
    fn a_chosen_jump_host_missing_from_the_index_is_kept_and_labelled() {
        let ctx = many_sessions(3);
        let gone = SessionId::random();
        let mut form = GeneralForm::new_session(None);
        form.jump = JumpDraft::Session(gone);

        let choices = jump_options(&form, SessionId::random(), &ctx, "");

        assert_eq!(jump_values(&choices)[0], JumpDraft::Session(gone));
        assert_eq!(choices.options[0].label, strings::EDITOR_JUMP_MISSING);
    }

    #[test]
    fn the_credential_picker_shows_labels_or_ids_and_keeps_an_unlisted_current_one() {
        let labelled = CredentialRef::random();
        let unnamed = CredentialRef::random();
        let unlisted = CredentialRef::random();
        let ctx = context(
            &[],
            vec![
                CredentialName::new(labelled, Some("prod bastion".to_owned())),
                CredentialName::new(unnamed, None),
            ],
        );

        let options = credential_options(&ctx, Some(unlisted));

        assert_eq!(options.len(), 4);
        assert_eq!(options[0].value, None);
        assert_eq!(options[1].value, Some(labelled));
        assert_eq!(options[1].label, "prod bastion");
        assert_eq!(options[2].label, strings::credential_label(unnamed));
        assert_eq!(options[3].value, Some(unlisted));
        assert_eq!(
            options[3].label,
            strings::credential_unavailable_label(unlisted)
        );
    }

    #[test]
    fn a_label_that_could_reorder_or_break_the_picker_is_drawn_without_those_characters() {
        let id = CredentialRef::random();
        let ctx = context(
            &[],
            vec![CredentialName::new(
                id,
                Some("\u{202e}yek\u{200b} prod\u{7f}".to_owned()),
            )],
        );

        let options = credential_options(&ctx, None);

        assert_eq!(options[1].label, "yek prod");
    }

    #[test]
    fn the_picker_offers_the_credential_manager() {
        use crate::dialogs::keys::harness::Ui;

        let form = SessionForm::new_session(None, FieldPolicy::default());
        let ctx = context(&[], Vec::new());
        let fields = FieldView::new(&form, &[]);
        let ids = EditorIds::default();
        let mut ui = Ui::new(view(&fields, &ctx, "", &ids, None));
        ui.focus(ids.manage_credentials.clone());
        let pressed: Vec<String> = ui
            .tap(iced::keyboard::key::Named::Enter)
            .iter()
            .map(|message| format!("{message:?}"))
            .collect();
        assert_eq!(pressed, ["ManageCredentials"]);
    }

    #[test]
    fn the_more_sessions_hint_is_framed_under_the_jump_list() {
        use crate::dialogs::keys::harness::natural_height;

        let mut form = SessionForm::new_session(None, FieldPolicy::default());
        form.edit(Edit::JumpKind(JumpKind::Session))
            .expect("the jump host is editable");
        let fields = FieldView::new(&form, &[]);
        let height = |ctx: &EditorContext| natural_height(connect_through(&fields, ctx, ""));

        let added = height(&many_sessions(500)) - height(&many_sessions(10));
        let hint = natural_height(framed(note(strings::editor_jump_more(480))));
        assert!(
            (added - (ROW_GAP + hint)).abs() < 0.5,
            "the hint adds a gap and a framed block: {added}"
        );
    }

    #[test]
    fn a_connection_unit_left_as_stored_keeps_its_form_and_an_edit_stores_it_explicitly() {
        let mut stored = stored_ssh(None, None);
        if let ProtocolConfig::Ssh(ssh) = &mut stored.protocol {
            ssh.port = None;
            ssh.credential = Some(CredentialChoice::None);
            ssh.proxy = Some(ProxyChoice::Direct);
        }
        let form = SessionForm::from_session(&stored, FieldPolicy::default());
        let mut saved = stored.clone();
        form.apply_to(&mut saved);
        assert_eq!(saved, stored, "untouched units keep their stored form");

        let credential = CredentialRef::random();
        let jump = SessionId::random();
        let mut general = GeneralForm::from_session(&stored);
        general.port = Some("2222".to_owned());
        general.credential = CredentialUnit::chosen(Some(credential));
        general.jump = JumpDraft::Session(jump);
        let mut saved = stored.clone();
        general.apply(&mut saved, &FieldPolicy::default());
        let ssh = saved.protocol.ssh().expect("ssh");
        assert_eq!(ssh.port, Some(2222));
        assert_eq!(ssh.credential, Some(CredentialChoice::Use(credential)));
        assert_eq!(ssh.proxy, Some(ProxyChoice::Via(ProxyRef::Session(jump))));

        for field in [FieldId::Port, FieldId::Credential, FieldId::Jump] {
            general.reset(field);
        }
        general.apply(&mut saved, &FieldPolicy::default());
        let ssh = saved.protocol.ssh().expect("ssh");
        assert_eq!(
            (ssh.port, ssh.credential, ssh.proxy.clone()),
            (None, None, None)
        );
    }

    #[test]
    fn an_untouched_new_session_stores_no_connection_unit_and_direct_and_none_are_explicit() {
        let mut form = SessionForm::new_session(None, FieldPolicy::default());
        form.edit(Edit::Name("core".to_owned())).expect("name");
        form.edit(Edit::Host("10.0.0.1".to_owned())).expect("host");

        let untouched = form.new_session_record();
        let ssh = untouched.protocol.ssh().expect("ssh");
        assert_eq!(
            (ssh.port, ssh.credential, ssh.proxy.clone()),
            (None, None, None)
        );
        assert_eq!(ssh.options.forwards, None);

        form.edit(Edit::Credential(None)).expect("none");
        form.edit(Edit::JumpKind(JumpKind::Direct)).expect("direct");
        let explicit = form.new_session_record();
        let ssh = explicit.protocol.ssh().expect("ssh");
        assert_eq!(ssh.credential, Some(CredentialChoice::None));
        assert_eq!(ssh.proxy, Some(ProxyChoice::Direct));
        assert!(!form.general().credential.is_some(), "no vault entry");

        form.edit(Edit::Inherit(FieldId::Credential))
            .expect("reset");
        form.edit(Edit::Inherit(FieldId::Jump)).expect("reset");
        assert_eq!(form.new_session_record().protocol, untouched.protocol);
    }

    #[test]
    fn an_ftp_port_nobody_sets_stays_inherited_and_a_typed_one_is_stored() {
        let mut stored = stored_ssh(None, None);
        stored.protocol = ProtocolConfig::Ftp(transitus_core::model::FtpSessionConfig {
            host: "files".to_owned(),
            port: None,
            security: Some(transitus_core::model::FtpSecurity::ImplicitTls),
            ..Default::default()
        });
        let form = SessionForm::from_session(&stored, FieldPolicy::default());
        let mut saved = stored.clone();
        form.apply_to(&mut saved);
        assert_eq!(saved, stored);
        assert_eq!(form.resolution().port().map(|port| port.value), Some(990));

        let mut general = GeneralForm::from_session(&stored);
        assert_eq!(general.port, None);
        general.port = Some("21".to_owned());
        general.apply(&mut saved, &FieldPolicy::default());
        assert_eq!(saved.protocol.endpoint(), Some(("files", 21)));
    }
}

#[cfg(test)]
mod inherit_tests {
    use iced::advanced::widget::{Id, Operation};
    use iced::{Element, Rectangle};
    use transitus_core::model::{
        CleartextOverrides, ConnectThroughOverrides, CredentialChoice, CredentialRef,
        EndpointOverrides, FtpSecurity, LoginOverrides, ProtocolConfig, ProtocolProfileId,
        ProxyChoice, ProxyRef, Session, SshProtocolProfile, VncProtocolProfile,
    };
    use transitus_core::profiles::{ProfileStore, Profiles};

    use super::*;
    use crate::dialogs::keys::harness::Ui;
    use crate::dialogs::session_editor::form::SessionForm;
    use crate::dialogs::session_editor::protocol_tabs::{FtpEdit, ProtocolEdit};
    use crate::dialogs::session_editor::store::EditorStore;
    use crate::dialogs::session_editor::store::test_support::{folder, ssh_session, store_with};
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

    fn general_view<'a>(form: &SessionForm, context: &EditorContext) -> Element<'a, Message> {
        view(
            &FieldView::new(form, &[]),
            context,
            "",
            &EditorIds::default(),
            None,
        )
    }

    fn texts(form: &SessionForm, context: &EditorContext) -> Vec<String> {
        let mut texts = Texts(Vec::new());
        Probe::new(general_view(form, context)).operate(&mut texts);
        texts.0
    }

    fn caption(value: &str, source: &str) -> String {
        format!("Inherited: {value} (from {source})")
    }

    fn context_in(dir: &std::path::Path) -> EditorContext {
        EditorStore::open(dir)
            .expect("open")
            .load_data(None, None)
            .expect("load")
            .context
    }

    fn with_parents(mut form: SessionForm, context: &EditorContext) -> SessionForm {
        form.set_parents(context.parents.clone());
        form
    }

    /// An SSH session named "core" on 10.0.0.1 that sets no connection unit.
    fn inheriting(profile: Option<ProtocolProfileId>) -> Session {
        let mut session = ssh_session("core", folder("Lab", None).id, "10.0.0.1");
        session.protocol_profile = profile;
        if let ProtocolConfig::Ssh(ssh) = &mut session.protocol {
            ssh.port = None;
        }
        session
    }

    fn save_ssh(dir: &std::path::Path, profile: &SshProtocolProfile, default: bool) {
        ProfileStore::<SshProtocolProfile>::open(dir)
            .expect("open")
            .save(profile)
            .expect("save");
        if default {
            Profiles::<SshProtocolProfile>::open(dir)
                .expect("open")
                .set_default(Some(profile.id))
                .expect("default");
        }
    }

    fn connection_profile(
        name: &str,
        port: u16,
        credential: CredentialChoice,
        through: ProxyChoice,
    ) -> SshProtocolProfile {
        SshProtocolProfile {
            endpoint: EndpointOverrides { port: Some(port) },
            login: LoginOverrides {
                credential: Some(credential),
                ..LoginOverrides::default()
            },
            connect_through: ConnectThroughOverrides {
                connect_through: Some(through),
            },
            ..SshProtocolProfile::empty(name.to_owned())
        }
    }

    #[test]
    fn port_credential_and_connect_through_name_the_tier_they_come_from() {
        let (dir, _store) = store_with(&[], &[]);
        let entry = CredentialRef::random();
        let lab = connection_profile(
            "Lab default",
            2200,
            CredentialChoice::Use(entry),
            ProxyChoice::Via(ProxyRef::http("proxy.lab", 3128, None)),
        );
        save_ssh(dir.path(), &lab, true);
        let quiet = connection_profile("Quiet", 2201, CredentialChoice::None, ProxyChoice::Direct);
        save_ssh(dir.path(), &quiet, false);
        let context = context_in(dir.path());
        let shown = |session: &Session, context: &EditorContext| {
            let form = SessionForm::from_session(session, FieldPolicy::default());
            texts(&with_parents(form, context), context)
        };

        let by_default = shown(&inheriting(None), &context);
        let default = "Default (Lab default)";
        for expected in [
            caption("2200", default),
            caption(&strings::credential_unavailable_label(entry), default),
            caption("HTTP proxy: proxy.lab:3128", default),
        ] {
            assert!(by_default.contains(&expected), "{expected}: {by_default:?}");
        }

        let by_name = shown(&inheriting(Some(quiet.id)), &context);
        for expected in [
            caption("2201", "Quiet"),
            caption(strings::EDITOR_NO_CREDENTIAL, "Quiet"),
            caption(strings::jump_kind_label(JumpKind::Direct), "Quiet"),
        ] {
            assert!(by_name.contains(&expected), "{expected}: {by_name:?}");
        }

        let built_in = shown(&inheriting(None), &EditorContext::default());
        for expected in [
            caption("22", "Built-in"),
            caption(strings::EDITOR_NO_CREDENTIAL, "Built-in"),
            caption(strings::jump_kind_label(JumpKind::Direct), "Built-in"),
        ] {
            assert!(built_in.contains(&expected), "{expected}: {built_in:?}");
        }

        let mut own = inheriting(None);
        if let ProtocolConfig::Ssh(ssh) = &mut own.protocol {
            ssh.port = Some(2222);
            ssh.credential = Some(CredentialChoice::None);
            ssh.proxy = Some(ProxyChoice::Direct);
        }
        let set = shown(&own, &context);
        assert!(
            !set.iter()
                .any(|text| text.ends_with(&format!("(from {default})"))
                    && text.starts_with("Inherited: 22")),
            "{set:?}"
        );
        for unit in ["2200", "HTTP proxy: proxy.lab:3128"] {
            assert!(!set.contains(&caption(unit, default)), "{unit}: {set:?}");
        }
    }

    #[test]
    fn choosing_the_inherited_kind_starts_from_a_copy_of_the_inherited_hop() {
        let (dir, _store) = store_with(&[], &[]);
        let lab = connection_profile(
            "Lab default",
            22,
            CredentialChoice::None,
            ProxyChoice::Via(ProxyRef::http("proxy.lab", 3128, None)),
        );
        save_ssh(dir.path(), &lab, true);
        let context = context_in(dir.path());
        let mut form = with_parents(
            SessionForm::from_session(&inheriting(None), FieldPolicy::default()),
            &context,
        );

        form.edit(Edit::JumpKind(JumpKind::Http)).expect("http");

        let JumpDraft::Http(draft) = &form.general().jump else {
            panic!("http, got {:?}", form.general().jump);
        };
        assert_eq!(
            (draft.host.as_str(), draft.port.as_str()),
            ("proxy.lab", "3128")
        );

        form.edit(Edit::Inherit(FieldId::Jump)).expect("reset");
        form.edit(Edit::JumpKind(JumpKind::Socks)).expect("socks");
        let JumpDraft::Socks(draft, _) = &form.general().jump else {
            panic!("socks");
        };
        assert_eq!(draft.host, "", "another kind starts empty");
    }

    fn row_texts(kind: ProtocolKind) -> Vec<String> {
        let mut form = SessionForm::new_session(None, FieldPolicy::default());
        form.edit(Edit::Kind(kind)).expect("kind");
        texts(&form, &EditorContext::default())
    }

    #[test]
    fn the_cleartext_row_shows_for_ftp_and_vnc_only() {
        let label = strings::EDITOR_LABEL_CLEARTEXT_CREDENTIAL.to_owned();
        for kind in [ProtocolKind::Ftp, ProtocolKind::Vnc] {
            assert!(row_texts(kind).contains(&label), "{kind:?}");
        }
        for kind in [
            ProtocolKind::Ssh,
            ProtocolKind::Rdp,
            ProtocolKind::Serial,
            ProtocolKind::Telnet,
        ] {
            assert!(!row_texts(kind).contains(&label), "{kind:?}");
        }
    }

    /// What pressing Space on each Tab stop of the General tab sends.
    fn sent_by_each_stop(form: &SessionForm, context: &EditorContext) -> Vec<String> {
        let ui = || Ui::new(general_view(form, context));
        let stops = ui().focusables().len();
        (1..=stops)
            .map(|stop| {
                let mut ui = ui();
                for _ in 0..stop {
                    ui.tab();
                }
                format!("{:?}", ui.tap(iced::keyboard::key::Named::Space))
            })
            .collect()
    }

    #[test]
    fn the_cleartext_row_inherits_with_its_source_and_only_turning_it_on_asks() {
        let (dir, _store) = store_with(&[], &[]);
        let profile = VncProtocolProfile {
            cleartext: CleartextOverrides {
                allow_cleartext_credential: Some(true),
            },
            ..VncProtocolProfile::empty("Lab VNC".to_owned())
        };
        ProfileStore::<VncProtocolProfile>::open(dir.path())
            .expect("open")
            .save(&profile)
            .expect("save");
        let context = context_in(dir.path());
        let mut form = SessionForm::new_session(None, FieldPolicy::default());
        form.edit(Edit::Kind(ProtocolKind::Vnc)).expect("vnc");
        form.edit(Edit::ProtocolProfile(Some(profile.id)))
            .expect("profile");
        let mut form = with_parents(form, &context);
        let stored = |form: &SessionForm| match form.new_session_record().protocol {
            ProtocolConfig::Vnc(config) => config.allow_cleartext_credential,
            other => panic!("vnc, got {other:?}"),
        };

        assert!(texts(&form, &context).contains(&caption("On", "Lab VNC")));
        assert_eq!(stored(&form), None, "inherited is not stored");
        let off = format!("{:?}", Edit::Cleartext(Some(false)));
        assert!(
            sent_by_each_stop(&form, &context)
                .iter()
                .any(|sent| sent.contains(&off)),
            "Tab reaches the box; unticking an inherited on stores off"
        );

        form.edit(Edit::Cleartext(Some(false))).expect("off");
        assert_eq!(stored(&form), Some(false));
        assert!(
            sent_by_each_stop(&form, &context)
                .iter()
                .any(|sent| sent.contains("AskCleartext")),
            "turning it on asks first"
        );

        form.edit(Edit::Inherit(FieldId::CleartextCredential))
            .expect("reset");
        assert_eq!(stored(&form), None);
    }

    #[test]
    fn the_cleartext_row_notes_an_encrypted_ftp_connection() {
        let note = strings::EDITOR_CLEARTEXT_FTP_TLS_NOTE.to_owned();
        let mut form = SessionForm::new_session(None, FieldPolicy::default());
        form.edit(Edit::Kind(ProtocolKind::Ftp)).expect("ftp");
        let security = |form: &mut SessionForm, security| {
            form.edit(Edit::Protocol(ProtocolEdit::Ftp(FtpEdit::Security(
                security,
            ))))
            .expect("security");
        };

        security(&mut form, FtpSecurity::ExplicitTls);
        assert!(texts(&form, &EditorContext::default()).contains(&note));
        security(&mut form, FtpSecurity::Plain);
        assert!(!texts(&form, &EditorContext::default()).contains(&note));
    }

    #[test]
    fn a_locked_connect_through_stays_locked_in_session_and_profile_mode() {
        let policy = || FieldPolicy::locking([FieldId::Jump]);
        let mut stored = inheriting(None);
        if let ProtocolConfig::Ssh(ssh) = &mut stored.protocol {
            ssh.proxy = Some(ProxyChoice::Via(ProxyRef::http("admin.proxy", 3128, None)));
        }
        let session = SessionForm::from_session(&stored, policy());
        let profile =
            SessionForm::for_profile(&SshProtocolProfile::empty("P".to_owned()), policy());
        for mut form in [session, profile] {
            assert_eq!(form.field_state(FieldId::Jump), RowState::AdminLocked);
            assert!(form.edit(Edit::Inherit(FieldId::Jump)).is_err());
            assert!(form.edit(Edit::JumpKind(JumpKind::Direct)).is_err());
            let shown = texts(&form, &EditorContext::default());
            assert!(
                shown.contains(&strings::LOCKED_BADGE.to_owned()),
                "{shown:?}"
            );
        }
    }

    #[test]
    fn tab_reaches_the_reset_buttons_of_set_connection_units() {
        let mut form = SessionForm::new_session(None, FieldPolicy::default());
        let context = EditorContext::default();
        let stops = |form: &SessionForm| Ui::new(general_view(form, &context)).focusables().len();
        let before = stops(&form);

        form.edit(Edit::Port("2222".to_owned())).expect("port");
        form.edit(Edit::Credential(None)).expect("credential");
        form.edit(Edit::JumpKind(JumpKind::Direct)).expect("direct");

        assert_eq!(stops(&form), before + 3, "one reset button per unit");
        let reset = format!("{:?}", Edit::Inherit(FieldId::Jump));
        assert!(
            sent_by_each_stop(&form, &context)
                .iter()
                .any(|sent| sent.contains(&reset))
        );
    }
}
