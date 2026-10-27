//! What a session's tab shows: its name, its name and the title the host set, the host title
//! alone, or a template filled from the session's properties.
//!
//! A session holds a [`TabTitle`] (`Session::terminal.tab_title`) and the app has one of its own
//! (`UserSettings::tab_title`); [`TabTitle::resolve`] picks between them and
//! [`TabTitle::label`] builds the text of a tab. A template is a string with `{placeholder}`
//! fields ([`Placeholder`]); `{{` and `}}` are literal braces. A title never resolves a secret or
//! asks a question, so `{vault:..}`, `{prompt:..}`, `{key:..}`, `{date}` and every other name are
//! refused ([`TemplateError::Unknown`]).
//!
//! Every inserted value and the result lose control and bidirectional format characters (a host
//! title could otherwise disguise which host a tab is), and the result is cut to
//! [`MAX_TITLE_CHARS`].

use serde::{Deserialize, Serialize};

use crate::model::{ProtocolConfig, Session};

/// The longest template source, in characters.
pub const MAX_TEMPLATE_CHARS: usize = 200;

/// The longest text a tab shows, in characters.
pub const MAX_TITLE_CHARS: usize = 100;

/// The longest placeholder name quoted back in an error.
const MAX_QUOTED_NAME_CHARS: usize = 24;

/// How a tab is titled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TabTitleMode {
    /// Inherit: the protocol profile decides, then the built-in title (the session name and the
    /// host title).
    #[default]
    Inherit,
    /// The session name.
    Name,
    /// The session name followed by the title the host set.
    NameAndHost,
    /// The title the host set; the session name until the host sets one.
    Host,
    /// A template over the session's properties.
    Template,
}

impl TabTitleMode {
    /// Every mode, in the order a picker offers them.
    pub const ALL: [Self; 5] = [
        Self::Inherit,
        Self::Name,
        Self::NameAndHost,
        Self::Host,
        Self::Template,
    ];
}

/// A tab title choice: the mode and the template kept for [`TabTitleMode::Template`] (it is kept
/// when the mode changes, so switching back finds it again).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct TabTitle {
    pub mode: TabTitleMode,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub template: String,
}

impl TabTitle {
    /// The app-wide default: the session name and the host title.
    pub fn app_default() -> Self {
        Self {
            mode: TabTitleMode::NameAndHost,
            template: String::new(),
        }
    }

    /// Whether this is the choice that stores nothing (`serde` skips it).
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The choice that applies to a session: this one, or `app` for [`TabTitleMode::Inherit`].
    /// The result is never `Inherit` (an app-level `Inherit` is [`TabTitleMode::NameAndHost`]) and
    /// a `Template` that does not parse is [`TabTitleMode::Name`].
    pub fn resolve(&self, app: &Self) -> Self {
        let chosen = if self.mode == TabTitleMode::Inherit {
            app
        } else {
            self
        };
        let mode = match chosen.mode {
            TabTitleMode::Inherit => TabTitleMode::NameAndHost,
            TabTitleMode::Template if TabTitleTemplate::parse(&chosen.template).is_err() => {
                TabTitleMode::Name
            }
            mode => mode,
        };
        Self {
            mode,
            template: chosen.template.clone(),
        }
    }

    /// Whether the text of a resolved choice depends on `placeholder`, so a caller can skip a
    /// lookup that is not needed.
    pub fn uses(&self, placeholder: Placeholder) -> bool {
        match self.mode {
            TabTitleMode::Template => TabTitleTemplate::parse(&self.template)
                .is_ok_and(|template| template.uses(placeholder)),
            TabTitleMode::NameAndHost | TabTitleMode::Host => placeholder == Placeholder::Title,
            _ => false,
        }
    }

    /// The text of a tab: this choice resolved against `app`, filled from `context`.
    pub fn label(&self, app: &Self, context: &TitleContext) -> TabLabel {
        let resolved = self.resolve(app);
        let name = Sanitized::of(&context.session);
        let host_title = context
            .title
            .as_deref()
            .map(Sanitized::of)
            .filter(|title| !title.is_empty());
        match resolved.mode {
            TabTitleMode::NameAndHost => TabLabel {
                text: name.into_title(),
                host_title: host_title.map(Sanitized::into_title),
            },
            TabTitleMode::Host => TabLabel {
                text: host_title.unwrap_or(name).into_title(),
                host_title: None,
            },
            TabTitleMode::Template => TabLabel {
                text: TabTitleTemplate::parse(&resolved.template)
                    .map_or_else(|_| name.into_title(), |template| template.render(context)),
                host_title: None,
            },
            TabTitleMode::Name | TabTitleMode::Inherit => TabLabel {
                text: name.into_title(),
                host_title: None,
            },
        }
    }
}

/// The text of one tab: `text`, and for [`TabTitleMode::NameAndHost`] the host title the tab
/// draws after it in a secondary style.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TabLabel {
    pub text: String,
    pub host_title: Option<String>,
}

/// A value a template can show.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Placeholder {
    /// The saved session name.
    Session,
    /// The address as configured (an IP when the user typed one).
    Host,
    Port,
    User,
    /// `ssh`, `telnet`, `serial`, `rdp` or `vnc`.
    Protocol,
    /// The name of the folder holding the session.
    Folder,
    /// The title the host set.
    Title,
}

impl Placeholder {
    pub const ALL: [Self; 7] = [
        Self::Session,
        Self::Host,
        Self::Port,
        Self::User,
        Self::Protocol,
        Self::Folder,
        Self::Title,
    ];

    /// The name used in a template, e.g. `host` in `{host}`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Host => "host",
            Self::Port => "port",
            Self::User => "user",
            Self::Protocol => "protocol",
            Self::Folder => "folder",
            Self::Title => "title",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.name() == name)
    }
}

/// Why a template does not parse. Positions count characters from 1.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TemplateError {
    #[error("the template is empty")]
    Empty,
    #[error("the template is longer than {} characters", MAX_TEMPLATE_CHARS)]
    TooLong,
    #[error("`{{{name}}}` at position {position} is not available in a tab title")]
    Unknown { name: String, position: usize },
    #[error("`{{` at position {position} is never closed (write `{{{{` for a literal brace)")]
    Unclosed { position: usize },
    #[error("`}}` at position {position} has no `{{` (write `}}}}` for a literal brace)")]
    Stray { position: usize },
}

/// The kind of a [`TemplateError`] without its details, for callers that keep errors `Copy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TemplateProblem {
    Empty,
    TooLong,
    Unknown,
    Braces,
}

impl TemplateError {
    pub fn problem(&self) -> TemplateProblem {
        match self {
            Self::Empty => TemplateProblem::Empty,
            Self::TooLong => TemplateProblem::TooLong,
            Self::Unknown { .. } => TemplateProblem::Unknown,
            Self::Unclosed { .. } | Self::Stray { .. } => TemplateProblem::Braces,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Part {
    Literal(String),
    Field(Placeholder),
}

/// A parsed template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabTitleTemplate {
    parts: Vec<Part>,
}

impl TabTitleTemplate {
    pub fn parse(source: &str) -> Result<Self, TemplateError> {
        if source.chars().count() > MAX_TEMPLATE_CHARS {
            return Err(TemplateError::TooLong);
        }
        if source.trim().is_empty() {
            return Err(TemplateError::Empty);
        }
        let mut parts = Vec::new();
        let mut literal = String::new();
        let mut chars = source.chars().enumerate().peekable();
        while let Some((index, c)) = chars.next() {
            let position = index + 1;
            match c {
                '{' if chars.next_if(|(_, next)| *next == '{').is_some() => literal.push('{'),
                '}' if chars.next_if(|(_, next)| *next == '}').is_some() => literal.push('}'),
                '}' => return Err(TemplateError::Stray { position }),
                '{' => {
                    let mut name = String::new();
                    loop {
                        match chars.next() {
                            None => return Err(TemplateError::Unclosed { position }),
                            Some((_, '}')) => break,
                            Some((_, other)) => name.push(other),
                        }
                    }
                    let field =
                        Placeholder::from_name(&name).ok_or_else(|| TemplateError::Unknown {
                            name: name.chars().take(MAX_QUOTED_NAME_CHARS).collect(),
                            position,
                        })?;
                    if !literal.is_empty() {
                        parts.push(Part::Literal(std::mem::take(&mut literal)));
                    }
                    parts.push(Part::Field(field));
                }
                other => literal.push(other),
            }
        }
        if !literal.is_empty() {
            parts.push(Part::Literal(literal));
        }
        Ok(Self { parts })
    }

    /// Whether the template shows `placeholder`.
    pub fn uses(&self, placeholder: Placeholder) -> bool {
        self.parts.contains(&Part::Field(placeholder))
    }

    /// The tab text: values inserted literally (never parsed again), a value that is `None`
    /// empty, the result cleaned, cut to [`MAX_TITLE_CHARS`], and the session name when nothing
    /// is left.
    pub fn render(&self, context: &TitleContext) -> String {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                Part::Literal(text) => out.push_str(text),
                Part::Field(field) => out.push_str(&context.value(*field)),
            }
        }
        let rendered = Sanitized::of(&out);
        if rendered.is_empty() {
            Sanitized::of(&context.session).into_title()
        } else {
            rendered.into_title()
        }
    }
}

/// The properties a template can show. `host` is the address as configured; `user` is the account
/// the connection uses, which the caller knows (a session does not always store one).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TitleContext {
    pub session: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub protocol: &'static str,
    pub folder: Option<String>,
    pub title: Option<String>,
}

impl TitleContext {
    /// The context of `session`; the caller adds what it alone knows.
    pub fn of(
        session: &Session,
        user: Option<&str>,
        folder: Option<&str>,
        title: Option<&str>,
    ) -> Self {
        let (protocol, host, port) = match &session.protocol {
            ProtocolConfig::Ssh(c) => ("ssh", Some(c.host.clone()), Some(c.dial_port())),
            ProtocolConfig::Telnet(c) => ("telnet", Some(c.host.clone()), Some(c.dial_port())),
            ProtocolConfig::Serial(c) => ("serial", Some(c.port.clone()), None),
            ProtocolConfig::Rdp(c) => ("rdp", Some(c.host.clone()), Some(c.dial_port())),
            ProtocolConfig::Vnc(c) => ("vnc", Some(c.host.clone()), Some(c.dial_port())),
            ProtocolConfig::Sftp(c) => ("sftp", Some(c.host.clone()), Some(c.dial_port())),
            ProtocolConfig::Scp(c) => ("scp", Some(c.host.clone()), Some(c.dial_port())),
            ProtocolConfig::Ftp(c) if c.settings().security.is_tls() => {
                ("ftps", Some(c.host.clone()), Some(c.dial_port()))
            }
            ProtocolConfig::Ftp(c) => ("ftp", Some(c.host.clone()), Some(c.dial_port())),
            ProtocolConfig::LocalShell(_) => (
                "local",
                Some(ProtocolConfig::LOCAL_SHELL_TARGET.to_owned()),
                None,
            ),
        };
        Self {
            session: session.name.clone(),
            host,
            port,
            user: user.map(str::to_owned),
            protocol,
            folder: folder.map(str::to_owned),
            title: title.map(str::to_owned),
        }
    }

    fn value(&self, field: Placeholder) -> String {
        let text = match field {
            Placeholder::Session => Some(self.session.clone()),
            Placeholder::Host => self.host.clone(),
            Placeholder::Port => self.port.map(|port| port.to_string()),
            Placeholder::User => self.user.clone(),
            Placeholder::Protocol => Some(self.protocol.to_owned()),
            Placeholder::Folder => self.folder.clone(),
            Placeholder::Title => self.title.clone(),
        };
        text.map(|text| Sanitized::of(&text).0).unwrap_or_default()
    }
}

/// Text without control characters and bidirectional format characters, trimmed.
struct Sanitized(String);

impl Sanitized {
    fn of(text: &str) -> Self {
        let kept: String = text.chars().filter(|c| !Self::is_unsafe(*c)).collect();
        Self(kept.trim().to_owned())
    }

    fn is_unsafe(c: char) -> bool {
        c.is_control()
            || matches!(
                c,
                '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200E}'
                    | '\u{200F}'
                    | '\u{061C}'
            )
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Cut to [`MAX_TITLE_CHARS`] and trimmed again, as the cut may end on a space.
    fn into_title(self) -> String {
        let cut: String = self.0.chars().take(MAX_TITLE_CHARS).collect();
        cut.trim_end().to_owned()
    }
}

#[cfg(test)]
mod tests;
