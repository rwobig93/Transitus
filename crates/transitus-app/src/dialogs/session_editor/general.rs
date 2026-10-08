//! The General tab: name, folder, protocol, host, port, vault credential, jump host and, for
//! protocols with a terminal, the terminal profiles and logging ([`super::terminal`]).
//!
//! [`GeneralForm`] is the draft (plain data, no iced): it validates itself and writes itself
//! into a stored [`Session`]; [`view`] is the thin iced rendering.
//!
//! # Credentials
//!
//! The picker offers vault credential *ids* (`CredentialRef`) and shows a short form of the id.
//! The vault holds no display names, and this dialog never decrypts an entry, so no secret is
//! read, shown or logged; the secret is fetched at connect time.
//!
//! # Jump host
//!
//! The picker lists the chosen session and at most `MAX_JUMP_SESSIONS` of the other saved
//! sessions, narrowed by a filter box on name or host. Choosing one that is this session, that no
//! longer exists, or whose own chain of jump hosts leads back here is refused
//! ([`ErrorKind::JumpSelf`], [`ErrorKind::JumpMissing`], [`ErrorKind::JumpLoop`]). An HTTP or
//! SOCKS proxy already stored on the session is kept as it is ([`JumpDraft::Kept`]) and can be
//! replaced by a jump host or cleared, but not edited here.

use std::net::Ipv6Addr;

use iced::Element;
use iced::widget::{column, text, text_input};
use transitus_core::model::{
    CredentialRef, FolderId, ProtocolConfig, ProxyRef, Session, SessionId,
};

use super::fields::{Choice, FieldView, choice_list};
use super::form::{Edit, ErrorKind, FieldId, FieldPolicy, FormError};
use super::protocol_tabs::ProtocolKind;
use super::store::{EditorContext, References, SessionInfo, jump_loops};
use super::terminal::{self, TerminalForm};
use super::{Message, NAME_ID};
use crate::panels::session_tree::validate_name;
use crate::settings_screen::RowState;
use crate::strings;

/// The longest host name DNS allows.
const MAX_HOST_LEN: usize = 253;

/// The jump host choice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JumpDraft {
    /// Connect directly.
    None,
    /// Jump through this saved session.
    Session(SessionId),
    /// Keep the HTTP or SOCKS proxy the stored session has (`GeneralForm::kept_proxy`).
    Kept,
}

/// The General tab's draft.
#[derive(Clone, Debug, PartialEq)]
pub struct GeneralForm {
    pub name: String,
    pub folder: Option<FolderId>,
    pub protocol: ProtocolKind,
    pub host: String,
    /// Kept as typed; parsed when validated and saved.
    pub port: String,
    pub credential: Option<CredentialRef>,
    pub jump: JumpDraft,
    pub terminal: TerminalForm,
    /// The stored session's HTTP or SOCKS proxy, if it has one; see [`JumpDraft::Kept`].
    kept_proxy: Option<ProxyRef>,
}

impl GeneralForm {
    /// A new session: SSH on its default port, in `folder` when given.
    pub fn new_session(folder: Option<FolderId>) -> Self {
        let protocol = ProtocolKind::Ssh;
        Self {
            name: String::new(),
            folder,
            protocol,
            host: String::new(),
            port: port_text(protocol.default_port()),
            credential: None,
            jump: JumpDraft::None,
            terminal: TerminalForm::default(),
            kept_proxy: None,
        }
    }

    pub fn from_session(session: &Session) -> Self {
        let protocol = ProtocolKind::of(&session.protocol);
        let (host, port) = read_endpoint(&session.protocol);
        let (jump, kept_proxy) = match session.protocol.proxy() {
            None => (JumpDraft::None, None),
            Some(ProxyRef::Session(id)) => (JumpDraft::Session(*id), None),
            Some(other) => (JumpDraft::Kept, Some(other.clone())),
        };
        Self {
            name: session.name.clone(),
            folder: Some(session.folder),
            protocol,
            host,
            port,
            credential: session.protocol.credential(),
            jump,
            terminal: TerminalForm::from_session(session),
            kept_proxy,
        }
    }

    /// Whether a proxy that is neither a jump host nor nothing is stored.
    pub fn has_kept_proxy(&self) -> bool {
        self.kept_proxy.is_some()
    }

    /// Changes the protocol. A port still at the old protocol's default follows to the new
    /// one's default, so switching SSH to Telnet does not leave port 22 behind; a port the user
    /// typed is left alone.
    pub fn set_protocol(&mut self, protocol: ProtocolKind) {
        let old = self.protocol;
        if old == protocol {
            return;
        }
        if self.port.trim() == port_text(old.default_port()) {
            self.port = port_text(protocol.default_port());
        }
        self.protocol = protocol;
    }

    /// The port as a number, when it is one in 1 to 65535.
    fn port_number(&self) -> Option<u16> {
        self.port
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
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
        if policy.allows(FieldId::Folder) {
            match self.folder {
                None => report(FieldId::Folder, ErrorKind::FolderRequired),
                Some(folder) if !refs.has_folder(folder) => {
                    report(FieldId::Folder, ErrorKind::FolderMissing);
                }
                Some(_) => {}
            }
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
            if policy.allows(FieldId::Jump)
                && let JumpDraft::Session(jump) = self.jump
            {
                if jump == id {
                    report(FieldId::Jump, ErrorKind::JumpSelf);
                } else if !refs.has_session(jump) {
                    report(FieldId::Jump, ErrorKind::JumpMissing);
                } else if jump_loops(id, jump, refs) {
                    report(FieldId::Jump, ErrorKind::JumpLoop);
                }
            }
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
        if policy.allows(FieldId::Folder)
            && let Some(folder) = self.folder
        {
            session.folder = folder;
        }
        let endpoint = endpoint(&mut session.protocol);
        if policy.allows(FieldId::Host)
            && let Some(host) = endpoint.host
        {
            *host = self.host.trim().to_owned();
        }
        if policy.allows(FieldId::Port)
            && let (Some(port), Some(number)) = (endpoint.port, self.port_number())
        {
            *port = number;
        }
        if policy.allows(FieldId::Credential) {
            *endpoint.credential = self.credential;
        }
        if policy.allows(FieldId::Jump)
            && let Some(proxy) = endpoint.proxy
        {
            *proxy = match self.jump {
                JumpDraft::None => None,
                JumpDraft::Session(id) => Some(ProxyRef::Session(id)),
                JumpDraft::Kept => self.kept_proxy.clone(),
            };
        }
        self.terminal.apply(session, self.protocol, policy);
    }
}

fn port_text(port: Option<u16>) -> String {
    port.map(|port| port.to_string()).unwrap_or_default()
}

/// Why `raw` cannot be a host: empty, too long, or holding whitespace, control characters or
/// the separators of URLs and `user@host` entries. A colon is only accepted in an IPv6
/// address, because the port is a field of its own.
fn host_error(raw: &str) -> Option<ErrorKind> {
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
    let (host, port) = match config {
        ProtocolConfig::Ssh(c) => (&c.host, c.port),
        ProtocolConfig::Telnet(c) => (&c.host, c.port),
        ProtocolConfig::Rdp(c) => (&c.host, c.port),
        ProtocolConfig::Vnc(c) => (&c.host, c.port),
        ProtocolConfig::Serial(_) => return (String::new(), String::new()),
    };
    (host.clone(), port.to_string())
}

/// The fields every protocol config shares, or the ones it has: a serial config has no host,
/// port or proxy.
struct Endpoint<'a> {
    host: Option<&'a mut String>,
    port: Option<&'a mut u16>,
    credential: &'a mut Option<CredentialRef>,
    proxy: Option<&'a mut Option<ProxyRef>>,
}

fn endpoint(config: &mut ProtocolConfig) -> Endpoint<'_> {
    match config {
        ProtocolConfig::Ssh(c) => Endpoint {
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
    let mut options = vec![Choice {
        value: None,
        label: strings::EDITOR_NO_CREDENTIAL.to_owned(),
    }];
    options.extend(context.credentials.iter().map(|id| Choice {
        value: Some(*id),
        label: strings::credential_label(*id),
    }));
    if let Some(id) = current
        && !context.credentials.contains(&id)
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

/// The jump host choices: direct, the kept proxy if the session has one, the chosen session,
/// and the other saved sessions whose name or host contains `filter`, up to
/// [`MAX_JUMP_SESSIONS`] sessions in all.
pub fn jump_options(
    form: &GeneralForm,
    id: SessionId,
    context: &EditorContext,
    filter: &str,
) -> JumpChoices {
    let mut options = vec![Choice {
        value: JumpDraft::None,
        label: strings::EDITOR_NO_JUMP.to_owned(),
    }];
    if form.has_kept_proxy() {
        options.push(Choice {
            value: JumpDraft::Kept,
            label: strings::EDITOR_JUMP_KEPT_PROXY.to_owned(),
        });
    }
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

pub fn view<'a>(
    fields: &FieldView<'_>,
    context: &EditorContext,
    jump_filter: &str,
) -> Element<'a, Message> {
    let form = fields.form;
    let general = form.general();
    let is_network = general.protocol.is_network();

    let name = general.name.clone();
    let folders: Vec<Choice<FolderId>> = context
        .folders
        .iter()
        .map(|folder| Choice {
            value: folder.id,
            label: folder.path.clone(),
        })
        .collect();
    let shown_folder = general
        .folder
        .and_then(|id| context.folders.iter().find(|folder| folder.id == id))
        .map(|folder| folder.path.clone())
        .unwrap_or_default();
    let current_folder = general.folder;
    let kinds: Vec<Choice<ProtocolKind>> = ProtocolKind::ALL
        .into_iter()
        .map(|value| Choice {
            value,
            label: strings::protocol_kind_label(value).to_owned(),
        })
        .collect();
    let current_kind = general.protocol;

    let mut content = column![
        fields.row(
            FieldId::Name,
            strings::EDITOR_LABEL_NAME,
            general.name.clone(),
            move || {
                text_input(strings::EDITOR_PLACEHOLDER_NAME, &name)
                    .id(NAME_ID)
                    .on_input(|v| Message::Edit(Edit::Name(v)))
                    .into()
            },
        ),
        fields.row(
            FieldId::Folder,
            strings::EDITOR_LABEL_FOLDER,
            shown_folder,
            move || choice_list(folders, current_folder.as_ref(), |v| {
                Message::Edit(Edit::Folder(v))
            }),
        ),
        fields.row(
            FieldId::Protocol,
            strings::EDITOR_LABEL_PROTOCOL,
            strings::protocol_kind_label(current_kind).to_owned(),
            move || choice_list(kinds, Some(&current_kind), |v| Message::Edit(Edit::Kind(v))),
        ),
    ]
    .spacing(10);
    if context.folders.is_empty() {
        content = content.push(text(strings::EDITOR_NO_FOLDERS).style(text::warning));
    }

    if is_network {
        let host = general.host.clone();
        let port = general.port.clone();
        content = content
            .push(fields.row(
                FieldId::Host,
                strings::EDITOR_LABEL_HOST,
                general.host.clone(),
                move || {
                    text_input(strings::EDITOR_PLACEHOLDER_HOST, &host)
                        .on_input(|v| Message::Edit(Edit::Host(v)))
                        .into()
                },
            ))
            .push(fields.row(
                FieldId::Port,
                strings::EDITOR_LABEL_PORT,
                general.port.clone(),
                move || {
                    text_input(strings::EDITOR_PLACEHOLDER_PORT, &port)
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
            choice_list(credentials, Some(&current_credential), |v| {
                Message::Edit(Edit::Credential(v))
            })
        },
    ));
    if context.credentials.is_empty() {
        content =
            content.push(text(strings::EDITOR_NO_CREDENTIALS).style(crate::theme::secondary_text));
    }

    if is_network {
        let jumps = jump_options(general, form.id(), context, jump_filter);
        let hidden = jumps.hidden;
        let shown_jump = jumps
            .options
            .iter()
            .find(|choice| choice.value == general.jump)
            .map(|choice| choice.label.clone())
            .unwrap_or_default();
        let current_jump = general.jump;
        let filter = jump_filter.to_owned();
        content = content.push(fields.row(
            FieldId::Jump,
            strings::EDITOR_LABEL_JUMP,
            shown_jump,
            move || {
                column![
                    text_input(strings::EDITOR_JUMP_FILTER_PLACEHOLDER, &filter)
                        .on_input(Message::JumpFilter),
                    choice_list(jumps.options, Some(&current_jump), |v| {
                        Message::Edit(Edit::Jump(v))
                    }),
                ]
                .spacing(4)
                .into()
            },
        ));
        if hidden > 0 && form.field_state(FieldId::Jump) == RowState::Editable {
            content = content.push(
                text(strings::editor_jump_more(hidden))
                    .size(12)
                    .style(crate::theme::secondary_text),
            );
        }
    }

    if TerminalForm::applies_to(general.protocol) {
        content = content.push(terminal::view(fields, context));
    }

    content.into()
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{ProxyRef, SshAuthMethod, SshSessionConfig, TerminalSettings};

    use super::*;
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
    fn a_session_needs_an_existing_folder() {
        let (mut form, refs) = valid(FolderId::random());
        form.folder = None;
        assert_eq!(
            errors(&form, &refs),
            vec![FormError::new(FieldId::Folder, ErrorKind::FolderRequired)]
        );

        form.folder = Some(FolderId::random());
        assert_eq!(
            errors(&form, &refs),
            vec![FormError::new(FieldId::Folder, ErrorKind::FolderMissing)]
        );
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
            vec![FormError::new(FieldId::Jump, ErrorKind::JumpSelf)]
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
            vec![FormError::new(FieldId::Jump, ErrorKind::JumpLoop)]
        );
    }

    #[test]
    fn a_jump_host_that_no_longer_exists_is_refused() {
        let (mut form, refs) = valid(FolderId::random());
        form.jump = JumpDraft::Session(SessionId::random());

        assert_eq!(
            errors(&form, &refs),
            vec![FormError::new(FieldId::Jump, ErrorKind::JumpMissing)]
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
            folder: FolderId::random(),
            tags: vec!["t".to_owned()],
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                host: "h".to_owned(),
                port: 22,
                auth_method: SshAuthMethod::Agent,
                algorithm_profile: None,
                credential,
                proxy,
                transfer_mode: transitus_core::model::TransferMode::default(),
                ..Default::default()
            }),
            schema_version: Session::SCHEMA_VERSION,
            terminal: TerminalSettings::default(),
            order: None,
        }
    }

    #[test]
    fn a_stored_http_proxy_survives_a_round_trip_unless_replaced() {
        let proxy = ProxyRef::http("proxy.example", 3128, None);
        let stored = stored_ssh(Some(proxy.clone()), None);
        let mut form = GeneralForm::from_session(&stored);
        assert_eq!(form.jump, JumpDraft::Kept);

        let mut saved = stored.clone();
        form.apply(&mut saved, &FieldPolicy::default());
        assert_eq!(saved.protocol.proxy(), Some(&proxy));

        form.jump = JumpDraft::None;
        form.apply(&mut saved, &FieldPolicy::default());
        assert_eq!(saved.protocol.proxy(), None);

        form.jump = JumpDraft::Kept;
        form.apply(&mut saved, &FieldPolicy::default());
        assert_eq!(saved.protocol.proxy(), Some(&proxy));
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

    fn context(sessions: &[(&str, SessionId)], credentials: Vec<CredentialRef>) -> EditorContext {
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

        let values: Vec<JumpDraft> = options.options.iter().map(|o| o.value).collect();
        assert_eq!(values, vec![JumpDraft::None, JumpDraft::Session(other)]);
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
                })
                .collect(),
            ..EditorContext::default()
        }
    }

    fn jump_values(choices: &JumpChoices) -> Vec<JumpDraft> {
        choices.options.iter().map(|choice| choice.value).collect()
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
            vec![JumpDraft::None, JumpDraft::Session(ctx.sessions[437].id)]
        );
        assert_eq!(by_host.hidden, 0);

        let by_name = jump_options(&form, me, &ctx, "sw-0012");
        assert_eq!(
            jump_values(&by_name),
            vec![JumpDraft::None, JumpDraft::Session(ctx.sessions[12].id)]
        );

        let none = jump_options(&form, me, &ctx, "no such session");
        assert_eq!(jump_values(&none), vec![JumpDraft::None]);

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
        assert_eq!(jump_values(&unfiltered)[1], JumpDraft::Session(chosen));
        assert_eq!(unfiltered.options.len(), 1 + 20);
        assert_eq!(unfiltered.hidden, 500 - 20);

        let narrowed = jump_options(&form, SessionId::random(), &ctx, "sw-0001");
        assert_eq!(jump_values(&narrowed)[1], JumpDraft::Session(chosen));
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

        assert_eq!(jump_values(&choices)[1], JumpDraft::Session(gone));
        assert_eq!(choices.options[1].label, strings::EDITOR_JUMP_MISSING);
    }

    #[test]
    fn the_credential_picker_shows_ids_only_and_keeps_an_unlisted_current_one() {
        let listed = CredentialRef::random();
        let unlisted = CredentialRef::random();
        let ctx = context(&[], vec![listed]);

        let options = credential_options(&ctx, Some(unlisted));

        assert_eq!(options.len(), 3);
        assert_eq!(options[0].value, None);
        assert_eq!(options[1].label, strings::credential_label(listed));
        assert_eq!(options[2].value, Some(unlisted));
        assert_eq!(
            options[2].label,
            strings::credential_unavailable_label(unlisted)
        );
    }
}
