//! The General tab: name, folder, protocol, host, port, vault credential, jump host and, for
//! protocols with a terminal, the terminal profiles and logging ([`super::terminal`]).
//!
//! [`GeneralForm`] is the draft (plain data, no iced): it validates itself and writes itself
//! into a stored [`Session`]; [`view`] is the thin iced rendering.
//!
//! # Credentials
//!
//! The picker offers vault credentials (`CredentialRef`) by their labels, which the caller reads
//! while the vault is unlocked (only labels are decrypted), and by a short form of the id while
//! it is locked or for an entry without a label. This dialog never decrypts an entry, so no
//! secret is read, shown or logged; the secret is fetched at connect time. "Manage
//! credentials..." below the picker asks the app for the credential manager.
//!
//! # Connecting through
//!
//! A session connects directly, through another saved session (a jump host) or through an HTTP or
//! SOCKS proxy ([`JumpDraft`]); the proxy hop is edited by [`super::proxy_hop`] and its password
//! is a vault credential. The session picker lists the chosen session and at most
//! `MAX_JUMP_SESSIONS` of the other saved sessions, narrowed by a filter box on name or host.
//! Choosing one that is this session, that no longer exists, or whose own chain of jump hosts
//! leads back here is refused ([`ErrorKind::JumpSelf`], [`ErrorKind::JumpMissing`],
//! [`ErrorKind::JumpLoop`]).

use std::net::Ipv6Addr;

use iced::widget::{column, text, text_editor};
use iced::{Element, Length};
use transitus_core::model::{
    CredentialChoice, CredentialRef, FolderId, ProtocolConfig, ProtocolProfileId, ProxyChoice,
    ProxyRef, Session, SessionId, SocksVersion,
};

use super::fields::{Choice, FieldView, ROW_GAP, choice_list, framed, note};
use super::form::{Edit, EditorMode, ErrorKind, FieldId, FieldPolicy, FormError, UnitWrite};
use super::inherit::profile_protocol;
use super::profiles::{DefaultEntry, options_with};
use super::protocol_tabs::ProtocolKind;
use super::proxy_hop::{self, JumpKind, ProxyDraft, ProxyEdit};
use super::store::{EditorContext, References, SessionInfo, jump_loops};
use super::tab_title::{self, TabTitleForm};
use super::terminal::{self, TerminalForm};
use super::{EditorIds, Message};
use crate::panels::session_tree::validate_name;
use crate::session_lock::CredentialName;
use crate::settings_screen::RowState;
use crate::strings;
use crate::style;
use crate::widgets::key_button::key_button;

/// The longest host name DNS allows.
const MAX_HOST_LEN: usize = 253;

/// Height of the notes box: about six lines.
const NOTES_HEIGHT: f32 = 130.0;

/// What the session connects through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JumpDraft {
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
    pub fn kind(&self) -> JumpKind {
        match self {
            Self::None => JumpKind::Direct,
            Self::Unchosen | Self::Session(_) => JumpKind::Session,
            Self::Http(_) => JumpKind::Http,
            Self::Socks(..) => JumpKind::Socks,
        }
    }

    fn of(proxy: Option<&ProxyRef>) -> Self {
        match proxy {
            None => Self::None,
            Some(ProxyRef::Session(id)) => Self::Session(*id),
            Some(ProxyRef::Http {
                host,
                port,
                credential,
                username,
            }) => Self::Http(ProxyDraft::stored(
                host,
                *port,
                username.as_deref(),
                *credential,
            )),
            Some(ProxyRef::Socks {
                host,
                port,
                credential,
                username,
                version,
            }) => Self::Socks(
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

    /// The value the stored session gets, or `None` while the draft cannot be stored yet.
    fn stored(&self) -> Option<Option<ProxyRef>> {
        match self {
            Self::None => Some(None),
            Self::Unchosen => None,
            Self::Session(id) => Some(Some(ProxyRef::Session(*id))),
            Self::Http(draft) => draft.to_ref(None).map(Some),
            Self::Socks(draft, version) => draft.to_ref(Some(*version)).map(Some),
        }
    }
}

/// The General tab's draft.
#[derive(Clone, Debug, PartialEq)]
pub struct GeneralForm {
    pub name: String,
    /// Kept as typed; stored as one trimmed line.
    pub description: String,
    pub notes: String,
    pub folder: Option<FolderId>,
    pub protocol: ProtocolKind,
    /// The protocol profile the session inherits from; `None` is the protocol's default. Kept as
    /// stored even when the profile is gone, until the user chooses another.
    pub protocol_profile: Option<ProtocolProfileId>,
    pub host: String,
    /// Kept as typed; parsed when validated and saved.
    pub port: String,
    pub credential: Option<CredentialRef>,
    pub jump: JumpDraft,
    pub terminal: TerminalForm,
    pub tab_title: TabTitleForm,
    /// The name and folder the opened session is stored with; `None` for a new session.
    stored: Option<(String, Option<FolderId>)>,
}

impl GeneralForm {
    /// A new session: SSH on its default port, in `folder` when given.
    pub fn new_session(folder: Option<FolderId>) -> Self {
        let protocol = ProtocolKind::Ssh;
        Self {
            name: String::new(),
            description: String::new(),
            notes: String::new(),
            folder,
            protocol,
            protocol_profile: None,
            host: String::new(),
            port: port_text(protocol.default_port()),
            credential: None,
            jump: JumpDraft::None,
            terminal: TerminalForm::default(),
            tab_title: TabTitleForm::default(),
            stored: None,
        }
    }

    pub fn from_session(session: &Session) -> Self {
        let protocol = ProtocolKind::of(&session.protocol);
        let (host, port) = read_endpoint(&session.protocol);
        Self {
            name: session.name.clone(),
            description: session.description.clone(),
            notes: session.notes.clone(),
            folder: session.folder,
            protocol,
            protocol_profile: session.protocol_profile,
            host,
            port,
            credential: session.protocol.credential(),
            jump: JumpDraft::of(session.protocol.proxy()),
            terminal: TerminalForm::from_session(session),
            tab_title: TabTitleForm::from_session(session),
            stored: Some((session.name.clone(), session.folder)),
        }
    }

    /// Changes what the session connects through. A proxy already typed carries over between
    /// HTTP and SOCKS, the port following the default of the new kind; any other change starts
    /// the new kind empty.
    pub fn set_jump_kind(&mut self, kind: JumpKind) {
        let old = self.jump.kind();
        if old == kind {
            return;
        }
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

    /// Changes the protocol. A port still at the old protocol's default follows to the new
    /// one's default, so switching SSH to Telnet does not leave port 22 behind; a port the user
    /// typed is left alone. The protocol profile is cleared: a profile serves one protocol.
    pub fn set_protocol(&mut self, protocol: ProtocolKind) {
        let old = self.protocol;
        if old == protocol {
            return;
        }
        if self.port.trim() == port_text(old.default_port()) {
            self.port = port_text(protocol.default_port());
        }
        self.protocol = protocol;
        self.protocol_profile = None;
    }

    /// The port as a number, when it is one in 1 to 65535.
    fn port_number(&self) -> Option<u16> {
        self.port
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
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
        if let Some(field) = self.sibling_clash(id, policy, refs) {
            report(field, ErrorKind::NameTaken);
        }
        if self.protocol.is_network() {
            if policy.allows(FieldId::Host)
                && let Some(kind) = host_error(&self.host)
            {
                report(FieldId::Host, kind);
            }
            if policy.allows(FieldId::Port) && self.port_number().is_none() {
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
                    JumpDraft::Session(jump) if jump_loops(id, jump, refs) => {
                        report(FieldId::JumpSession, ErrorKind::JumpLoop);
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
        // A credential or hop left as stored keeps its unit; a changed one is stored as v1 has it.
        if policy.allows(FieldId::Credential)
            && endpoint.credential.and_then(CredentialChoice::id) != self.credential
        {
            *endpoint.credential = self.credential.map(CredentialChoice::Use);
        }
        if policy.allows(FieldId::Jump)
            && let Some(proxy) = endpoint.proxy
            && let Some(stored) = self.jump.stored()
            && proxy.as_ref().and_then(ProxyChoice::via) != stored.as_ref()
        {
            *proxy = stored.map(ProxyChoice::Via);
        }
        self.terminal.apply(session, self.protocol, policy);
        self.tab_title.apply(session, self.protocol);
    }

    /// Writes the port, after the protocol tab: a port the form leaves at what the session
    /// resolves to (for FTP, with the security being saved) keeps its unit.
    pub fn apply_port(&self, session: &mut Session, policy: &FieldPolicy) {
        let resolved = session.protocol.endpoint().map(|(_, port)| port);
        if policy.allows(FieldId::Port)
            && let (Some(port), Some(number), Some(resolved)) = (
                endpoint(&mut session.protocol).port,
                self.port_number(),
                resolved,
            )
        {
            port.write(number, &resolved);
        }
    }
}

fn port_text(port: Option<u16>) -> String {
    port.map(|port| port.to_string()).unwrap_or_default()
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

/// The host and port text of a stored config; a serial session has neither.
fn read_endpoint(config: &ProtocolConfig) -> (String, String) {
    config
        .endpoint()
        .map_or_else(Default::default, |(host, port)| {
            (host.to_owned(), port.to_string())
        })
}

/// The fields every protocol config shares, or the ones it has: a serial config has no host,
/// port or proxy.
struct Endpoint<'a> {
    host: Option<&'a mut String>,
    port: Option<&'a mut Option<u16>>,
    credential: &'a mut Option<CredentialChoice>,
    proxy: Option<&'a mut Option<ProxyChoice>>,
}

fn endpoint(config: &mut ProtocolConfig) -> Endpoint<'_> {
    match config {
        ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => Endpoint {
            host: Some(&mut c.host),
            port: Some(&mut c.port),
            credential: &mut c.credential,
            proxy: Some(&mut c.proxy),
        },
        ProtocolConfig::Ftp(c) => Endpoint {
            host: Some(&mut c.host),
            port: Some(&mut c.port),
            credential: &mut c.credential,
            proxy: Some(&mut c.proxy),
        },
        ProtocolConfig::Telnet(c) => Endpoint {
            host: Some(&mut c.host),
            port: Some(&mut c.port),
            credential: &mut c.credential,
            proxy: Some(&mut c.proxy),
        },
        ProtocolConfig::Rdp(c) => Endpoint {
            host: Some(&mut c.host),
            port: Some(&mut c.port),
            credential: &mut c.credential,
            proxy: Some(&mut c.proxy),
        },
        ProtocolConfig::Vnc(c) => Endpoint {
            host: Some(&mut c.host),
            port: Some(&mut c.port),
            credential: &mut c.credential,
            proxy: Some(&mut c.proxy),
        },
        ProtocolConfig::Serial(c) => Endpoint {
            host: None,
            port: None,
            credential: &mut c.credential,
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
    let kinds: Vec<Choice<ProtocolKind>> = ProtocolKind::ALL
        .into_iter()
        .map(|value| Choice {
            value,
            label: strings::protocol_kind_label(value).to_owned(),
        })
        .collect();
    let current_kind = general.protocol;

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
    let protocol_row = fields.applies(FieldId::Protocol).then(|| {
        fields.row(
            FieldId::Protocol,
            strings::EDITOR_LABEL_PROTOCOL,
            strings::protocol_kind_label(current_kind).to_owned(),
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
        let port = general.port.clone();
        content = content
            .push(fields.row(
                FieldId::Host,
                strings::EDITOR_LABEL_HOST,
                general.host.clone(),
                move || {
                    fields
                        .input(FieldId::Host, strings::EDITOR_PLACEHOLDER_HOST, &host)
                        .on_input(|v| Message::Edit(Edit::Host(v)))
                        .into()
                },
            ))
            .push(fields.row(
                FieldId::Port,
                strings::EDITOR_LABEL_PORT,
                general.port.clone(),
                move || {
                    fields
                        .input(FieldId::Port, strings::EDITOR_PLACEHOLDER_PORT, &port)
                        .on_input(|v| Message::Edit(Edit::Port(v)))
                        .into()
                },
            ));
    }

    let credentials = credential_options(context, general.credential);
    let shown_credential = credentials
        .iter()
        .find(|choice| choice.value == general.credential)
        .map(|choice| choice.label.clone())
        .unwrap_or_default();
    let current_credential = general.credential;
    content = content.push(fields.row(
        FieldId::Credential,
        strings::EDITOR_LABEL_CREDENTIAL,
        shown_credential,
        move || {
            fields.choice(
                FieldId::Credential,
                credentials,
                Some(&current_credential),
                |v| Message::Edit(Edit::Credential(v)),
            )
        },
    ));
    if context.credentials.is_empty() {
        content =
            content.push(text(strings::EDITOR_NO_CREDENTIALS).style(crate::theme::secondary_text));
    }
    content = content.push(
        key_button(text(strings::EDITOR_MANAGE_CREDENTIALS))
            .id(ids.manage_credentials.clone())
            .style(style::button_secondary)
            .on_press(Message::ManageCredentials),
    );

    if is_network {
        content = content.push(connect_through(fields, context, jump_filter));
    }

    if TerminalForm::applies_to(general.protocol) && fields.applies(FieldId::TerminalColor) {
        content = content.push(terminal::view(fields, context));
    }
    content = content.push(tab_title::view(fields, context));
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
/// built-in baseline, nor in a bulk edit.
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
    let notes: &[&'static str] = if form.resolution().profile_missing() {
        &[strings::EDITOR_PROTOCOL_PROFILE_MISSING]
    } else {
        &[]
    };
    Some(fields.noted_row(
        FieldId::ProtocolProfile,
        strings::EDITOR_LABEL_PROTOCOL_PROFILE,
        shown,
        notes,
        move || {
            fields.choice(FieldId::ProtocolProfile, options, Some(&current), |value| {
                Message::Edit(Edit::ProtocolProfile(value))
            })
        },
    ))
}

/// The "connect through" choice and, below it, the fields of the chosen kind. A locked choice
/// shows a one-line summary and no fields.
fn connect_through<'a>(
    fields: &FieldView<'_>,
    context: &EditorContext,
    jump_filter: &str,
) -> Element<'a, Message> {
    let form = fields.form;
    let general = form.general();
    let kind = general.jump.kind();
    let kinds: Vec<Choice<JumpKind>> = JumpKind::ALL
        .into_iter()
        .map(|value| Choice {
            value,
            label: strings::jump_kind_label(value).to_owned(),
        })
        .collect();
    let jumps = jump_options(general, form.id(), context, jump_filter);
    let detail = match (&general.jump, general.jump.proxy()) {
        (_, Some((draft, _))) => format!("{}:{}", draft.host, draft.port),
        (JumpDraft::Session(selected), None) => jumps
            .options
            .iter()
            .find(|choice| choice.value == JumpDraft::Session(*selected))
            .map(|choice| choice.label.clone())
            .unwrap_or_default(),
        _ => String::new(),
    };
    let mut block = column![fields.row(
        FieldId::Jump,
        strings::EDITOR_LABEL_JUMP,
        strings::editor_jump_summary(kind, &detail),
        move || fields.choice(FieldId::Jump, kinds, Some(&kind), |v| Message::Edit(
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
        JumpDraft::None => {}
        JumpDraft::Unchosen | JumpDraft::Session(_) => {
            let hidden = jumps.hidden;
            let current = general.jump.clone();
            let filter = jump_filter.to_owned();
            block = block.push(below.row(
                FieldId::JumpSession,
                strings::EDITOR_LABEL_JUMP_SESSION,
                detail,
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
            if hidden > 0 {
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
        fn jump_of(&self, id: SessionId) -> Option<SessionId> {
            self.sessions
                .iter()
                .find(|(s, _)| *s == id)
                .and_then(|(_, j)| *j)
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
            form.port = bad.to_owned();
            assert_eq!(
                errors(&form, &refs),
                vec![FormError::new(FieldId::Port, ErrorKind::PortInvalid)],
                "port `{bad}`"
            );
        }
        for good in ["1", "22", " 65535 "] {
            form.port = good.to_owned();
            assert!(errors(&form, &refs).is_empty(), "port `{good}`");
        }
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
        form.port = "junk".to_owned();

        assert!(errors(&form, &refs).is_empty());
    }

    #[test]
    fn the_port_follows_the_default_of_the_new_protocol_until_the_user_types_one() {
        let mut form = GeneralForm::new_session(None);
        assert_eq!(form.port, "22");

        form.set_protocol(ProtocolKind::Telnet);
        assert_eq!(form.port, "23");

        form.port = "2323".to_owned();
        form.set_protocol(ProtocolKind::Rdp);
        assert_eq!(form.port, "2323");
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
    fn a_jump_host_that_leads_back_here_is_a_loop() {
        let (mut form, mut refs) = valid(FolderId::random());
        let (me, b) = (SessionId::random(), SessionId::random());
        // b already jumps through me; making b my jump host closes the circle.
        refs.sessions.push((me, None));
        refs.sessions.push((b, Some(me)));
        form.jump = JumpDraft::Session(b);

        let found = form.validate(me, &FieldPolicy::default(), &refs);

        assert_eq!(
            found,
            vec![FormError::new(FieldId::JumpSession, ErrorKind::JumpLoop)]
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
        form.set_jump_kind(JumpKind::Socks);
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
            form.set_jump_kind(JumpKind::Http);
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
        form.set_jump_kind(JumpKind::Http);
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
        form.set_jump_kind(JumpKind::Socks);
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

        form.set_jump_kind(JumpKind::Http);
        assert!(errors(&form, &refs).is_empty(), "HTTP carries a password");
    }

    #[test]
    fn switching_to_direct_clears_the_proxy_and_switching_between_proxies_carries_the_draft() {
        let stored = stored_ssh(Some(ProxyRef::http("proxy.example", 8080, None)), None);
        let mut form = GeneralForm::from_session(&stored);
        form.jump.edit_proxy(ProxyEdit::User("svc".to_owned()));

        form.set_jump_kind(JumpKind::Socks);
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

        form.set_jump_kind(JumpKind::Direct);
        let mut saved = stored.clone();
        form.apply(&mut saved, &FieldPolicy::default());
        assert_eq!(saved.protocol.proxy(), None);

        form.set_jump_kind(JumpKind::Http);
        let JumpDraft::Http(blank) = &form.jump else {
            panic!("http");
        };
        assert_eq!(*blank, ProxyDraft::blank(JumpKind::Http), "a fresh hop");
    }

    #[test]
    fn choosing_another_session_needs_a_session_before_saving() {
        let (mut form, refs) = valid(FolderId::random());
        form.set_jump_kind(JumpKind::Session);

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
        form.set_jump_kind(JumpKind::Socks);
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
                .map(|(name, id)| SessionInfo {
                    id: *id,
                    name: (*name).to_owned(),
                    host: "h".to_owned(),
                    jump: None,
                    folder: None,
                })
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
                .map(|n| SessionInfo {
                    id: SessionId::random(),
                    name: format!("sw-{n:04}"),
                    host: format!("Core{n}.lab.example"),
                    jump: None,
                    folder: None,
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
    fn a_connection_unit_left_as_stored_keeps_its_form_and_a_changed_one_is_written_as_v1_has_it() {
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
        general.port = "2222".to_owned();
        general.credential = Some(credential);
        general.jump = JumpDraft::Session(jump);
        let mut saved = stored.clone();
        general.apply(&mut saved, &FieldPolicy::default());
        general.apply_port(&mut saved, &FieldPolicy::default());
        let ssh = saved.protocol.ssh().expect("ssh");
        assert_eq!(ssh.port, Some(2222));
        assert_eq!(ssh.credential, Some(CredentialChoice::Use(credential)));
        assert_eq!(ssh.proxy, Some(ProxyChoice::Via(ProxyRef::Session(jump))));

        general.credential = None;
        general.jump = JumpDraft::None;
        general.apply(&mut saved, &FieldPolicy::default());
        let ssh = saved.protocol.ssh().expect("ssh");
        assert_eq!((ssh.credential, ssh.proxy.clone()), (None, None));
    }

    #[test]
    fn an_ftp_port_left_at_the_default_of_the_saved_security_stays_inherited() {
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
        assert_eq!(saved.protocol.endpoint(), Some(("files", 990)));

        let mut general = GeneralForm::from_session(&stored);
        assert_eq!(general.port, "990");
        general.port = "21".to_owned();
        general.apply_port(&mut saved, &FieldPolicy::default());
        assert_eq!(saved.protocol.endpoint(), Some(("files", 21)));
    }
}
