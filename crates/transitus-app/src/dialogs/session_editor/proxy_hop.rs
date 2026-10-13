//! The HTTP and SOCKS proxy hop of the General tab's "connect through" choice.
//!
//! [`ProxyDraft`] is the draft of one hop (host, port and user name as typed, the vault
//! credential holding the password); it builds a [`ProxyRef`] and validates it through
//! [`ProxyRef::validate`]. The password never enters the draft or the session file: only the
//! vault credential id does, and the secret is fetched at connect time.

use iced::Element;
use iced::widget::column;
use transitus_core::model::{CredentialRef, ProxyRef, ProxyRefError, SocksVersion};

use super::Message;
use super::fields::{Choice, FieldView, ROW_GAP};
use super::form::{Edit, ErrorKind, FieldId, FormError};
use super::general::{credential_options, host_error};
use super::store::EditorContext;
use crate::strings;

/// Where an HTTP proxy listens unless told otherwise.
const DEFAULT_HTTP_PORT: u16 = 8080;
/// Where a SOCKS proxy listens unless told otherwise.
const DEFAULT_SOCKS_PORT: u16 = 1080;

/// What a session connects through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JumpKind {
    Direct,
    Session,
    Http,
    Socks,
}

impl JumpKind {
    pub const ALL: [Self; 4] = [Self::Direct, Self::Session, Self::Http, Self::Socks];

    /// The port a new proxy of this kind starts with.
    const fn default_port(self) -> Option<u16> {
        match self {
            Self::Http => Some(DEFAULT_HTTP_PORT),
            Self::Socks => Some(DEFAULT_SOCKS_PORT),
            Self::Direct | Self::Session => None,
        }
    }
}

/// One edit of a proxy hop's fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyEdit {
    Host(String),
    Port(String),
    User(String),
    Credential(Option<CredentialRef>),
    Version(SocksVersion),
}

impl ProxyEdit {
    pub const fn field(&self) -> FieldId {
        match self {
            Self::Host(_) => FieldId::ProxyHost,
            Self::Port(_) => FieldId::ProxyPort,
            Self::User(_) => FieldId::ProxyUser,
            Self::Credential(_) => FieldId::ProxyCredential,
            Self::Version(_) => FieldId::ProxyVersion,
        }
    }
}

/// The draft of an HTTP or SOCKS proxy hop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyDraft {
    pub host: String,
    /// Kept as typed; parsed when validated and saved.
    pub port: String,
    pub username: String,
    pub credential: Option<CredentialRef>,
}

impl ProxyDraft {
    /// An empty hop on the default port of `kind`.
    pub fn blank(kind: JumpKind) -> Self {
        Self {
            host: String::new(),
            port: kind
                .default_port()
                .map(|port| port.to_string())
                .unwrap_or_default(),
            username: String::new(),
            credential: None,
        }
    }

    /// The draft of a stored hop.
    pub fn stored(
        host: &str,
        port: u16,
        username: Option<&str>,
        credential: Option<CredentialRef>,
    ) -> Self {
        Self {
            host: host.to_owned(),
            port: port.to_string(),
            username: username.unwrap_or_default().to_owned(),
            credential,
        }
    }

    pub fn edit(&mut self, edit: ProxyEdit) {
        match edit {
            ProxyEdit::Host(value) => self.host = value,
            ProxyEdit::Port(value) => self.port = value,
            ProxyEdit::User(value) => self.username = value,
            ProxyEdit::Credential(credential) => self.credential = credential,
            ProxyEdit::Version(_) => {}
        }
    }

    /// Moves a port still at `from`'s default to `to`'s default, like the General tab does when
    /// the protocol changes.
    pub fn follow_port(&mut self, from: JumpKind, to: JumpKind) {
        if let (Some(old), Some(new)) = (from.default_port(), to.default_port())
            && self.port.trim() == old.to_string()
        {
            self.port = new.to_string();
        }
    }

    fn port_number(&self) -> Option<u16> {
        self.port
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
    }

    /// The stored form of the hop at `port`; a SOCKS hop when `version` is given.
    fn build(&self, port: u16, version: Option<SocksVersion>) -> ProxyRef {
        let host = self.host.trim().to_owned();
        let username = (!self.username.is_empty()).then(|| self.username.clone());
        match version {
            None => ProxyRef::Http {
                host,
                port,
                credential: self.credential,
                username,
            },
            Some(version) => ProxyRef::Socks {
                host,
                port,
                credential: self.credential,
                username,
                version,
            },
        }
    }

    /// The stored form of the hop, or `None` while its port is not a number.
    pub fn to_ref(&self, version: Option<SocksVersion>) -> Option<ProxyRef> {
        self.port_number().map(|port| self.build(port, version))
    }

    /// What is wrong with the hop.
    pub fn errors(&self, version: Option<SocksVersion>) -> Vec<FormError> {
        let mut errors = Vec::new();
        match host_error(&self.host) {
            Some(ErrorKind::HostEmpty) => {
                errors.push(FormError::new(
                    FieldId::ProxyHost,
                    ErrorKind::ProxyHostEmpty,
                ));
            }
            Some(_) => {
                errors.push(FormError::new(
                    FieldId::ProxyHost,
                    ErrorKind::ProxyHostInvalid,
                ));
            }
            None => {}
        }
        let port = self.port_number();
        if port.is_none() {
            errors.push(FormError::new(
                FieldId::ProxyPort,
                ErrorKind::ProxyPortInvalid,
            ));
        }
        match self.build(port.unwrap_or(1), version).validate() {
            Ok(()) => {}
            Err(ProxyRefError::NoPasswordInSocks4(_)) => errors.push(FormError::new(
                FieldId::ProxyCredential,
                ErrorKind::ProxyCredentialWithSocks4,
            )),
            Err(ProxyRefError::UsernameTooLong | ProxyRefError::UsernameControl) => errors.push(
                FormError::new(FieldId::ProxyUser, ErrorKind::ProxyUserInvalid),
            ),
        }
        errors
    }
}

/// The rows of an HTTP or SOCKS hop below the "connect through" choice.
pub fn view<'a>(
    fields: &FieldView<'_>,
    context: &EditorContext,
    draft: &ProxyDraft,
    version: Option<SocksVersion>,
) -> Element<'a, Message> {
    let (host, port, user) = (
        draft.host.clone(),
        draft.port.clone(),
        draft.username.clone(),
    );
    let credentials = credential_options(context, draft.credential);
    let current_credential = draft.credential;
    let shown_credential = credentials
        .iter()
        .find(|choice| choice.value == current_credential)
        .map(|choice| choice.label.clone())
        .unwrap_or_default();
    let proxy_edit = |edit| Message::Edit(Edit::Proxy(edit));

    let mut rows = column![
        fields.row(
            FieldId::ProxyHost,
            strings::EDITOR_LABEL_PROXY_HOST,
            draft.host.clone(),
            move || {
                fields
                    .input(FieldId::ProxyHost, strings::EDITOR_PLACEHOLDER_HOST, &host)
                    .on_input(move |v| proxy_edit(ProxyEdit::Host(v)))
                    .into()
            },
        ),
        fields.row(
            FieldId::ProxyPort,
            strings::EDITOR_LABEL_PROXY_PORT,
            draft.port.clone(),
            move || {
                fields
                    .input(FieldId::ProxyPort, strings::EDITOR_PLACEHOLDER_PORT, &port)
                    .on_input(move |v| proxy_edit(ProxyEdit::Port(v)))
                    .into()
            },
        ),
    ]
    .spacing(ROW_GAP);
    if let Some(version) = version {
        let versions: Vec<Choice<SocksVersion>> =
            [SocksVersion::V5, SocksVersion::V4a, SocksVersion::V4]
                .into_iter()
                .map(|value| Choice {
                    value,
                    label: strings::socks_version_label(value).to_owned(),
                })
                .collect();
        rows = rows.push(fields.row(
            FieldId::ProxyVersion,
            strings::EDITOR_LABEL_SOCKS_VERSION,
            strings::socks_version_label(version).to_owned(),
            move || {
                fields.choice(FieldId::ProxyVersion, versions, Some(&version), move |v| {
                    proxy_edit(ProxyEdit::Version(v))
                })
            },
        ));
    }
    rows.push(fields.row(
        FieldId::ProxyUser,
        strings::EDITOR_LABEL_PROXY_USER,
        draft.username.clone(),
        move || {
            fields
                .input(
                    FieldId::ProxyUser,
                    strings::EDITOR_PLACEHOLDER_PROXY_USER,
                    &user,
                )
                .on_input(move |v| proxy_edit(ProxyEdit::User(v)))
                .into()
        },
    ))
    .push(fields.row(
        FieldId::ProxyCredential,
        strings::EDITOR_LABEL_PROXY_CREDENTIAL,
        shown_credential,
        move || {
            fields.choice(
                FieldId::ProxyCredential,
                credentials,
                Some(&current_credential),
                move |v| proxy_edit(ProxyEdit::Credential(v)),
            )
        },
    ))
    .into()
}
