//! Button bar strings, actions, assignments and import/export. The stored entities
//! themselves ([`ButtonBar`], [`Button`]) live in [`crate::model`].
//!
//! # Escaped strings
//!
//! A button's text is parsed once, when it is saved or loaded, into a list of [`Segment`]s;
//! sending is then only resolving and writing that list (see [`crate::variables`]).
//!
//! | Syntax | Meaning |
//! |--------|---------|
//! | `\r` `\n` `\t` `\e` `\0` | carriage return, line feed, tab, escape, NUL |
//! | `\\` `\{` `\}` | a literal backslash, `{` or `}` |
//! | `{key:ctrl-c}` `{key:f5}` `{key:up}` | a key sequence, see [`KeyToken`] |
//! | `{delay:500ms}` `{delay:2s}` | wait between the segments before and after (at most 60s) |
//! | `{host}` `{port}` `{user}` `{session}` `{date}` `{time}` | built-in variables |
//! | `{prompt:Label}` `{prompt:Label\|default}` | asked once per send |
//! | `{vault:<credential id>}` | the credential's password, never logged |
//! | `{vault-user:<credential id>}` | the credential's username, never logged |
//!
//! Anything else in braces, an unknown escape, or a lone brace is an error at save time, so a
//! typo cannot silently send literal text to a device.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::model::{ButtonBar, ButtonBarId, CredentialRef, SessionId};
use crate::storage::Versioned;
use crate::variables::{PromptSpec, Variable, VariableError};

/// The longest `{delay:...}`.
pub const MAX_DELAY: Duration = Duration::from_secs(60);

/// A key sent as its terminal byte sequence (normal cursor-key mode).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyToken {
    /// Control plus a letter, e.g. Ctrl-C is `0x03`.
    Ctrl(char),
    Enter,
    Tab,
    Esc,
    Backspace,
    Delete,
    Insert,
    Space,
    Nul,
    Up,
    Down,
    Right,
    Left,
    Home,
    End,
    PageUp,
    PageDown,
    /// `F1` to `F12`.
    Function(u8),
}

impl KeyToken {
    /// The key names a token accepts, in the order they are listed.
    pub const NAMED: [(&'static str, KeyToken); 16] = [
        ("enter", KeyToken::Enter),
        ("tab", KeyToken::Tab),
        ("esc", KeyToken::Esc),
        ("backspace", KeyToken::Backspace),
        ("delete", KeyToken::Delete),
        ("insert", KeyToken::Insert),
        ("space", KeyToken::Space),
        ("nul", KeyToken::Nul),
        ("up", KeyToken::Up),
        ("down", KeyToken::Down),
        ("right", KeyToken::Right),
        ("left", KeyToken::Left),
        ("home", KeyToken::Home),
        ("end", KeyToken::End),
        ("pageup", KeyToken::PageUp),
        ("pagedown", KeyToken::PageDown),
    ];

    /// Alternative spellings of [`Self::NAMED`] keys, accepted when parsing only.
    pub(crate) const ALIASES: [(&'static str, KeyToken); 3] = [
        ("return", KeyToken::Enter),
        ("escape", KeyToken::Esc),
        ("null", KeyToken::Nul),
    ];

    /// Parses the name after `key:`, case-insensitively: `ctrl-c` (or `ctrl+c`), `f5`, `up`,
    /// or an alias such as `return`.
    pub fn parse(name: &str) -> Option<Self> {
        let lower = name.trim().to_ascii_lowercase();
        if let Some(letter) = lower
            .strip_prefix("ctrl-")
            .or_else(|| lower.strip_prefix("ctrl+"))
        {
            let mut chars = letter.chars();
            return match (chars.next(), chars.next()) {
                (Some(letter), None) if letter.is_ascii_lowercase() => Some(Self::Ctrl(letter)),
                _ => None,
            };
        }
        if let Some(number) = lower.strip_prefix('f')
            && let Ok(number) = number.parse::<u8>()
        {
            return (1..=12).contains(&number).then_some(Self::Function(number));
        }
        Self::NAMED
            .iter()
            .chain(&Self::ALIASES)
            .find(|(candidate, _)| *candidate == lower)
            .map(|(_, key)| *key)
    }

    /// The key as a person names it: `Ctrl+C`, `Esc`, `Page up`, `F5`.
    pub fn label(self) -> String {
        match self {
            Self::Ctrl(letter) => format!("Ctrl+{}", letter.to_ascii_uppercase()),
            Self::Function(number) => format!("F{number}"),
            Self::Enter => "Enter".to_owned(),
            Self::Tab => "Tab".to_owned(),
            Self::Esc => "Esc".to_owned(),
            Self::Backspace => "Backspace".to_owned(),
            Self::Delete => "Delete".to_owned(),
            Self::Insert => "Insert".to_owned(),
            Self::Space => "Space".to_owned(),
            Self::Nul => "NUL".to_owned(),
            Self::Up => "Up".to_owned(),
            Self::Down => "Down".to_owned(),
            Self::Right => "Right".to_owned(),
            Self::Left => "Left".to_owned(),
            Self::Home => "Home".to_owned(),
            Self::End => "End".to_owned(),
            Self::PageUp => "Page up".to_owned(),
            Self::PageDown => "Page down".to_owned(),
        }
    }

    /// The bytes a terminal sends for this key.
    pub fn bytes(self) -> Vec<u8> {
        let csi = |tail: &str| [b"\x1b[".as_slice(), tail.as_bytes()].concat();
        match self {
            // Letters are ASCII lowercase by construction, so the shift cannot lose bits.
            Self::Ctrl(letter) => vec![(letter as u8) & 0x1f],
            Self::Enter => b"\r".to_vec(),
            Self::Tab => b"\t".to_vec(),
            Self::Esc => vec![0x1b],
            Self::Backspace => vec![0x7f],
            Self::Space => b" ".to_vec(),
            Self::Nul => vec![0],
            Self::Up => csi("A"),
            Self::Down => csi("B"),
            Self::Right => csi("C"),
            Self::Left => csi("D"),
            Self::Home => csi("H"),
            Self::End => csi("F"),
            Self::Insert => csi("2~"),
            Self::Delete => csi("3~"),
            Self::PageUp => csi("5~"),
            Self::PageDown => csi("6~"),
            Self::Function(number) => match number {
                1..=4 => vec![0x1b, b'O', b'P' + (number - 1)],
                5 => csi("15~"),
                6 => csi("17~"),
                7 => csi("18~"),
                8 => csi("19~"),
                9 => csi("20~"),
                10 => csi("21~"),
                11 => csi("23~"),
                _ => csi("24~"),
            },
        }
    }
}

impl fmt::Display for KeyToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ctrl(letter) => write!(f, "ctrl-{letter}"),
            Self::Function(number) => write!(f, "f{number}"),
            other => Self::NAMED
                .iter()
                .find(|(_, key)| key == other)
                .map_or(Ok(()), |(name, _)| f.write_str(name)),
        }
    }
}

/// A send as sessions that take keys rather than bytes (VNC) read it: typed text and keys in
/// order, before either becomes terminal bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Piece<'a> {
    Text(Cow<'a, str>),
    Key(KeyToken),
}

impl Piece<'_> {
    pub fn into_owned(self) -> Piece<'static> {
        match self {
            Self::Text(text) => Piece::Text(Cow::Owned(text.into_owned())),
            Self::Key(key) => Piece::Key(key),
        }
    }
}

/// One parsed piece of a button string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Segment {
    /// Literal text; escapes such as `\r` are already the control character.
    Text(String),
    Key(KeyToken),
    /// A pause before the next segment is sent.
    Delay(Duration),
    Variable(Variable),
}

/// Part of a string between two delays, or a delay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chunk<'a> {
    Write(&'a [Segment]),
    Delay(Duration),
}

/// Why a button string does not parse.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("unknown escape `\\{0}`")]
    UnknownEscape(char),
    #[error("the string ends with a lone backslash")]
    TrailingBackslash,
    #[error("`{{` is never closed")]
    UnclosedToken,
    #[error("`}}` without `{{` (write `\\}}` for a literal brace)")]
    UnexpectedBrace,
    #[error("`{0}` is not a key name")]
    UnknownKey(String),
    #[error("`{0}` is not a delay (use e.g. 500ms or 2s, at most 60s)")]
    BadDelay(String),
    #[error(transparent)]
    Variable(#[from] VariableError),
}

impl ParseError {
    fn at(self, offset: usize) -> Positioned {
        Positioned {
            offset,
            error: self,
        }
    }
}

/// A [`ParseError`] with where it starts: the one-based character index of the offending escape,
/// token or brace (the opening `{` for a token, also an unclosed one).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{error} at position {offset}")]
pub struct Positioned {
    pub offset: usize,
    pub error: ParseError,
}

/// A button's string in its parsed form. Serialized as the source text, so files and exports
/// stay readable; deserializing parses it again and rejects an invalid string.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct EscapedString {
    source: String,
    segments: Vec<Segment>,
}

impl EscapedString {
    pub fn parse(source: &str) -> Result<Self, ParseError> {
        Self::parse_positioned(source).map_err(|positioned| positioned.error)
    }

    /// Like [`parse`](Self::parse), with the position of the problem in the error.
    pub fn parse_positioned(source: &str) -> Result<Self, Positioned> {
        Ok(Self {
            source: source.to_owned(),
            segments: Self::parse_segments(source)?,
        })
    }

    fn parse_segments(source: &str) -> Result<Vec<Segment>, Positioned> {
        let mut segments = Vec::new();
        let mut text = String::new();
        // One-based character offsets, so a multi-byte character counts once.
        let mut chars = source.chars().zip(1..);
        while let Some((c, at)) = chars.next() {
            match c {
                '\\' => text.push(match chars.next().map(|(escaped, _)| escaped) {
                    None => return Err(ParseError::TrailingBackslash.at(at)),
                    Some('r') => '\r',
                    Some('n') => '\n',
                    Some('t') => '\t',
                    Some('e') => '\x1b',
                    Some('0') => '\0',
                    Some(escaped @ ('\\' | '{' | '}')) => escaped,
                    Some(other) => return Err(ParseError::UnknownEscape(other).at(at)),
                }),
                '{' => {
                    let mut token = String::new();
                    loop {
                        match chars.next() {
                            None => return Err(ParseError::UnclosedToken.at(at)),
                            Some(('}', _)) => break,
                            Some(('\\', _)) => match chars.next() {
                                Some((escaped, _)) => token.push(escaped),
                                None => return Err(ParseError::UnclosedToken.at(at)),
                            },
                            Some((other, _)) => token.push(other),
                        }
                    }
                    if !text.is_empty() {
                        segments.push(Segment::Text(std::mem::take(&mut text)));
                    }
                    segments.push(Self::parse_token(&token).map_err(|error| error.at(at))?);
                }
                '}' => return Err(ParseError::UnexpectedBrace.at(at)),
                other => text.push(other),
            }
        }
        if !text.is_empty() {
            segments.push(Segment::Text(text));
        }
        Ok(segments)
    }

    fn parse_token(token: &str) -> Result<Segment, ParseError> {
        match token.split_once(':') {
            Some(("key", name)) => KeyToken::parse(name)
                .map(Segment::Key)
                .ok_or_else(|| ParseError::UnknownKey(name.to_owned())),
            Some(("delay", amount)) => Self::parse_delay(amount).map(Segment::Delay),
            _ => Ok(Segment::Variable(Variable::parse(token)?)),
        }
    }

    fn parse_delay(amount: &str) -> Result<Duration, ParseError> {
        let bad = || ParseError::BadDelay(amount.to_owned());
        let amount = amount.trim();
        let (digits, unit) = amount
            .strip_suffix("ms")
            .map(|digits| (digits, Duration::from_millis as fn(u64) -> Duration))
            .or_else(|| {
                amount
                    .strip_suffix('s')
                    .map(|digits| (digits, Duration::from_secs as fn(u64) -> Duration))
            })
            .ok_or_else(bad)?;
        let delay = unit(digits.parse::<u64>().map_err(|_| bad())?);
        (!delay.is_zero() && delay <= MAX_DELAY)
            .then_some(delay)
            .ok_or_else(bad)
    }

    /// The text as the user wrote it.
    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// The segments split at every delay, in send order.
    pub fn chunks(&self) -> Vec<Chunk<'_>> {
        let mut chunks = Vec::new();
        let mut start = 0;
        for (index, segment) in self.segments.iter().enumerate() {
            if let Segment::Delay(delay) = segment {
                if start < index {
                    chunks.push(Chunk::Write(&self.segments[start..index]));
                }
                chunks.push(Chunk::Delay(*delay));
                start = index + 1;
            }
        }
        if start < self.segments.len() {
            chunks.push(Chunk::Write(&self.segments[start..]));
        }
        chunks
    }

    /// The prompts to ask before sending, one per label (the first default wins).
    pub fn prompts(&self) -> Vec<PromptSpec> {
        let mut prompts: Vec<PromptSpec> = Vec::new();
        for segment in &self.segments {
            if let Segment::Variable(Variable::Prompt(prompt)) = segment
                && prompts.iter().all(|known| known.label != prompt.label)
            {
                prompts.push(prompt.clone());
            }
        }
        prompts
    }

    /// The vault credentials the string reads (password or username), once each, in order.
    pub fn credentials(&self) -> Vec<CredentialRef> {
        let mut credentials: Vec<CredentialRef> = Vec::new();
        for segment in &self.segments {
            if let Segment::Variable(Variable::Vault(id) | Variable::VaultUser(id)) = segment
                && !credentials.contains(id)
            {
                credentials.push(*id);
            }
        }
        credentials
    }
}

impl TryFrom<String> for EscapedString {
    type Error = ParseError;

    fn try_from(source: String) -> Result<Self, ParseError> {
        Self::parse(&source)
    }
}

impl From<EscapedString> for String {
    fn from(value: EscapedString) -> Self {
        value.source
    }
}

/// The name of a script a button runs (scripting defines the scripts).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ScriptHookId(pub String);

impl fmt::Display for ScriptHookId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why a script hook argument is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HookArgError {
    #[error("expected name=value")]
    MissingEquals,
    #[error("the argument name is empty")]
    NameEmpty,
    #[error("the argument name `{0}` is longer than {max} characters", max = HookArg::MAX_NAME_CHARS)]
    NameTooLong(String),
    #[error("the argument name `{0}` may only hold letters, digits, `_` and `-`")]
    NameCharacters(String),
    #[error("`{0}` looks like a credential; secrets belong in the vault, not in an argument")]
    Credential(String),
    #[error("the value of `{0}` is longer than {max} bytes", max = HookArg::MAX_VALUE_BYTES)]
    ValueTooLong(String),
    #[error("the value of `{0}` holds a control character")]
    ValueControl(String),
    #[error("the argument `{0}` is given twice")]
    Duplicate(String),
    #[error("a button takes at most {max} arguments", max = HookArgs::MAX)]
    TooMany,
}

/// One fixed `name=value` argument a button hands to its script as `transitus.args`. The value
/// is literal: nothing in it is expanded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookArg {
    name: String,
    value: String,
}

impl HookArg {
    pub const MAX_NAME_CHARS: usize = 64;
    pub const MAX_VALUE_BYTES: usize = 256;

    /// Parts of argument names that mark a credential; such arguments are refused.
    const CREDENTIAL_WORDS: [&'static str; 9] = [
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "api_key",
        "api-key",
        "credential",
    ];

    pub fn new(name: &str, value: &str) -> Result<Self, HookArgError> {
        if name.is_empty() {
            return Err(HookArgError::NameEmpty);
        }
        if name.chars().count() > Self::MAX_NAME_CHARS {
            return Err(HookArgError::NameTooLong(name.to_owned()));
        }
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(HookArgError::NameCharacters(name.to_owned()));
        }
        if Self::looks_like_credential(name) {
            return Err(HookArgError::Credential(name.to_owned()));
        }
        if value.len() > Self::MAX_VALUE_BYTES {
            return Err(HookArgError::ValueTooLong(name.to_owned()));
        }
        if value.chars().any(char::is_control) {
            return Err(HookArgError::ValueControl(name.to_owned()));
        }
        Ok(Self {
            name: name.to_owned(),
            value: value.to_owned(),
        })
    }

    /// Parses `name=value`; the value is everything after the first `=`.
    pub fn parse(text: &str) -> Result<Self, HookArgError> {
        let (name, value) = text.split_once('=').ok_or(HookArgError::MissingEquals)?;
        Self::new(name, value)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    /// Whether `name` marks a credential; the one rule script arguments and declared script
    /// parameters share.
    pub fn looks_like_credential(name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        Self::CREDENTIAL_WORDS
            .iter()
            .any(|word| name.contains(word))
            || ["pin", "pwd", "pass"].contains(&name.as_str())
            || ["_pin", "-pin", "_pwd", "-pwd"]
                .iter()
                .any(|suffix| name.ends_with(suffix))
    }
}

impl fmt::Display for HookArg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.name, self.value)
    }
}

/// The arguments of one button: at most [`HookArgs::MAX`], names unique. Stored as a list of
/// `name=value` strings and checked whenever one is read.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<String>", into = "Vec<String>")]
pub struct HookArgs(Vec<HookArg>);

impl HookArgs {
    pub const MAX: usize = 8;

    pub fn new(args: Vec<HookArg>) -> Result<Self, HookArgError> {
        if args.len() > Self::MAX {
            return Err(HookArgError::TooMany);
        }
        for (index, arg) in args.iter().enumerate() {
            if args[..index].iter().any(|seen| seen.name == arg.name) {
                return Err(HookArgError::Duplicate(arg.name.clone()));
            }
        }
        Ok(Self(args))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &HookArg> {
        self.0.iter()
    }

    /// The arguments as a script run takes them.
    pub fn to_map(&self) -> BTreeMap<String, String> {
        self.0
            .iter()
            .map(|arg| (arg.name.clone(), arg.value.clone()))
            .collect()
    }
}

impl TryFrom<Vec<String>> for HookArgs {
    type Error = HookArgError;

    fn try_from(lines: Vec<String>) -> Result<Self, HookArgError> {
        Self::new(
            lines
                .iter()
                .map(|line| HookArg::parse(line))
                .collect::<Result<_, _>>()?,
        )
    }
}

impl From<HookArgs> for Vec<String> {
    fn from(args: HookArgs) -> Self {
        args.0.iter().map(HookArg::to_string).collect()
    }
}

/// What a button does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ButtonAction {
    SendString(EscapedString),
    RunScriptHook(ScriptHookId),
}

/// Why a script hook did not run.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HookError {
    #[error("the script engine is not available")]
    EngineUnavailable,
    #[error("no script hook `{0}` is registered")]
    NotRegistered(ScriptHookId),
    #[error("the script hook failed: {0}")]
    Failed(String),
}

/// The tab a button was pressed in, by the id the automation API reports for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HookTab(pub u64);

/// The seam to the script engine: which hooks exist and running one. `ask` shows the
/// script's parameter form with `args` filled in instead of running at once; the run is bound to
/// `tab` when there is one.
pub trait ScriptHooks {
    fn is_registered(&self, hook: &ScriptHookId) -> bool;
    fn run(
        &self,
        hook: &ScriptHookId,
        args: &HookArgs,
        ask: bool,
        tab: Option<HookTab>,
    ) -> Result<(), HookError>;
}

/// The hooks until scripting lands: none exist, and running one fails visibly.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoScriptEngine;

impl ScriptHooks for NoScriptEngine {
    fn is_registered(&self, _hook: &ScriptHookId) -> bool {
        false
    }

    fn run(
        &self,
        _hook: &ScriptHookId,
        _args: &HookArgs,
        _ask: bool,
        _tab: Option<HookTab>,
    ) -> Result<(), HookError> {
        Err(HookError::EngineUnavailable)
    }
}

/// One session's bar override.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBar {
    pub session: SessionId,
    pub bar: ButtonBarId,
}

/// Which bar each session shows: an optional per-session override, else the default bar. The
/// session model itself is untouched, so a bar assignment never rewrites a session file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BarAssignments {
    pub default_bar: Option<ButtonBarId>,
    #[serde(default)]
    pub overrides: Vec<SessionBar>,
    pub schema_version: u32,
}

impl BarAssignments {
    pub const SCHEMA_VERSION: u32 = 1;
    /// File name under the data directory.
    pub const FILE_NAME: &'static str = "button-bar-assignments.toml";

    pub fn new() -> Self {
        Self {
            default_bar: None,
            overrides: Vec::new(),
            schema_version: Self::SCHEMA_VERSION,
        }
    }

    /// The bar `session` shows: its override, else the default; `None` for neither. A session
    /// without an id (a quick connect) always shows the default.
    pub fn bar_for(&self, session: Option<SessionId>) -> Option<ButtonBarId> {
        session
            .and_then(|session| self.overrides.iter().find(|entry| entry.session == session))
            .map(|entry| entry.bar)
            .or(self.default_bar)
    }

    pub fn has_override(&self, session: SessionId) -> bool {
        self.overrides.iter().any(|entry| entry.session == session)
    }

    pub fn set_override(&mut self, session: SessionId, bar: ButtonBarId) {
        self.clear_override(session);
        self.overrides.push(SessionBar { session, bar });
    }

    pub fn clear_override(&mut self, session: SessionId) {
        self.overrides.retain(|entry| entry.session != session);
    }

    /// Drops every reference to a deleted bar.
    pub fn forget_bar(&mut self, bar: ButtonBarId) {
        self.overrides.retain(|entry| entry.bar != bar);
        if self.default_bar == Some(bar) {
            self.default_bar = None;
        }
    }
}

impl Versioned for BarAssignments {
    const SCHEMA_VERSION: u32 = BarAssignments::SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// The portable form of bars, for moving them between installs. It holds exactly what a bar
/// file holds minus ids: strings with vault references by credential id, never a resolved
/// value (nothing in a bar is ever resolved).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BarExport {
    pub format: u32,
    pub bars: Vec<ExportedBar>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedBar {
    pub name: String,
    pub buttons: Vec<crate::model::Button>,
}

/// Why an import was refused; nothing is added when any part fails.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    #[error("not a valid button bar file: {0}")]
    Format(String),
    #[error("unsupported button bar file format {0}")]
    UnsupportedFormat(u32),
    #[error("bar `{bar}`, button `{button}`: the script hook `{hook}` is not registered")]
    UnknownHook {
        bar: String,
        button: String,
        hook: ScriptHookId,
    },
}

impl BarExport {
    pub const FORMAT: u32 = 1;

    pub fn from_bars<'a>(bars: impl IntoIterator<Item = &'a ButtonBar>) -> Self {
        Self {
            format: Self::FORMAT,
            bars: bars
                .into_iter()
                .map(|bar| ExportedBar {
                    name: bar.name.clone(),
                    buttons: bar.buttons.clone(),
                })
                .collect(),
        }
    }

    pub fn to_toml(&self) -> Result<String, toml::ser::Error> {
        toml::to_string_pretty(self)
    }

    /// Parses and validates `text`: every string must parse (checked while reading), and every
    /// script hook must be registered with `hooks` - an unknown hook fails the whole import
    /// rather than becoming a button that does nothing. The bars get fresh ids.
    pub fn import(text: &str, hooks: &dyn ScriptHooks) -> Result<Vec<ButtonBar>, ImportError> {
        let export: BarExport =
            toml::from_str(text).map_err(|err| ImportError::Format(err.to_string()))?;
        if export.format != Self::FORMAT {
            return Err(ImportError::UnsupportedFormat(export.format));
        }
        for bar in &export.bars {
            for button in &bar.buttons {
                if let ButtonAction::RunScriptHook(hook) = &button.action
                    && !hooks.is_registered(hook)
                {
                    return Err(ImportError::UnknownHook {
                        bar: bar.name.clone(),
                        button: button.label.clone(),
                        hook: hook.clone(),
                    });
                }
            }
        }
        Ok(export
            .bars
            .into_iter()
            .map(|bar| ButtonBar {
                id: ButtonBarId::random(),
                name: bar.name,
                buttons: bar.buttons,
                schema_version: ButtonBar::SCHEMA_VERSION,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::model::{Button, CredentialRef};
    use crate::variables::Builtin;

    fn parse(text: &str) -> Vec<Segment> {
        EscapedString::parse(text).expect("parses").segments
    }

    #[test]
    fn a_return_a_key_sequence_and_a_delay_parse_into_exact_segments() {
        assert_eq!(
            parse("show version\\r{key:ctrl-c}{delay:500ms}q{key:F5}"),
            vec![
                Segment::Text("show version\r".into()),
                Segment::Key(KeyToken::Ctrl('c')),
                Segment::Delay(Duration::from_millis(500)),
                Segment::Text("q".into()),
                Segment::Key(KeyToken::Function(5)),
            ]
        );
    }

    #[test]
    fn escapes_and_variables_parse() {
        assert_eq!(
            parse("a\\tb\\n\\e\\0\\\\\\{x\\} {host}:{port}"),
            vec![
                Segment::Text("a\tb\n\x1b\0\\{x} ".into()),
                Segment::Variable(Variable::Builtin(Builtin::Host)),
                Segment::Text(":".into()),
                Segment::Variable(Variable::Builtin(Builtin::Port)),
            ]
        );
        assert_eq!(
            parse("{prompt:VLAN|10}"),
            vec![Segment::Variable(Variable::Prompt(PromptSpec {
                label: "VLAN".into(),
                default: "10".into()
            }))]
        );
    }

    #[test]
    fn invalid_strings_are_rejected_with_the_reason() {
        let cases = [
            ("bad \\q", ParseError::UnknownEscape('q')),
            ("bad \\", ParseError::TrailingBackslash),
            ("bad {host", ParseError::UnclosedToken),
            ("bad }", ParseError::UnexpectedBrace),
            ("{key:hyper}", ParseError::UnknownKey("hyper".into())),
            ("{key:f13}", ParseError::UnknownKey("f13".into())),
            ("{delay:soon}", ParseError::BadDelay("soon".into())),
            ("{delay:61s}", ParseError::BadDelay("61s".into())),
            ("{delay:0ms}", ParseError::BadDelay("0ms".into())),
        ];
        for (text, expected) in cases {
            assert_eq!(
                EscapedString::parse(text).expect_err(text),
                expected,
                "{text}"
            );
        }
    }

    #[test]
    fn parse_errors_carry_the_one_based_character_offset() {
        let cases = [
            ("bad \\q", 5, ParseError::UnknownEscape('q')),
            ("bad \\", 5, ParseError::TrailingBackslash),
            ("bad {host", 5, ParseError::UnclosedToken),
            ("bad {host\\", 5, ParseError::UnclosedToken),
            ("bad }", 5, ParseError::UnexpectedBrace),
            ("{key:hyper}", 1, ParseError::UnknownKey("hyper".into())),
            ("{delay:soon}", 1, ParseError::BadDelay("soon".into())),
            (
                "ab{hostname}",
                3,
                ParseError::Variable(VariableError::Unknown("hostname".into())),
            ),
            // Two bytes each, so a byte offset would read 7 rather than 5.
            ("\u{e9}\u{e9}\u{e9} \\q", 5, ParseError::UnknownEscape('q')),
            (
                "\u{e9}{key:hyper}",
                2,
                ParseError::UnknownKey("hyper".into()),
            ),
        ];
        for (text, offset, error) in cases {
            assert_eq!(
                EscapedString::parse_positioned(text).expect_err(text),
                Positioned { offset, error },
                "{text}"
            );
        }
    }

    #[test]
    fn a_positioned_error_reads_with_its_position() {
        let error = EscapedString::parse_positioned("bad \\q").expect_err("invalid");
        assert_eq!(error.to_string(), "unknown escape `\\q` at position 5");
    }

    #[test]
    fn key_tokens_produce_terminal_bytes() {
        let bytes = |name: &str| KeyToken::parse(name).expect(name).bytes();
        assert_eq!(bytes("ctrl-c"), [0x03]);
        assert_eq!(bytes("Ctrl+Z"), [0x1a]);
        assert_eq!(bytes("enter"), b"\r");
        assert_eq!(bytes("f1"), b"\x1bOP");
        assert_eq!(bytes("f4"), b"\x1bOS");
        assert_eq!(bytes("f12"), b"\x1b[24~");
        assert_eq!(bytes("up"), b"\x1b[A");
        assert_eq!(bytes("pagedown"), b"\x1b[6~");
        assert_eq!(bytes("backspace"), [0x7f]);
    }

    #[test]
    fn aliases_parse_to_the_key_they_spell() {
        for (alias, key) in KeyToken::ALIASES {
            assert_eq!(KeyToken::parse(alias), Some(key), "{alias}");
            assert_eq!(KeyToken::parse(&alias.to_uppercase()), Some(key), "{alias}");
        }
    }

    #[test]
    fn chunks_split_the_segments_at_delays() {
        let text = EscapedString::parse("a{delay:1s}b{key:tab}{delay:2s}").expect("parses");
        assert_eq!(
            text.chunks(),
            vec![
                Chunk::Write(&text.segments()[0..1]),
                Chunk::Delay(Duration::from_secs(1)),
                Chunk::Write(&text.segments()[2..4]),
                Chunk::Delay(Duration::from_secs(2)),
            ]
        );
    }

    #[test]
    fn prompts_are_listed_once_per_label() {
        let text = EscapedString::parse("{prompt:A|1}{prompt:B}{prompt:A|2}").expect("parses");
        let labels: Vec<_> = text
            .prompts()
            .into_iter()
            .map(|p| (p.label, p.default))
            .collect();
        assert_eq!(
            labels,
            vec![
                ("A".to_owned(), "1".to_owned()),
                ("B".to_owned(), String::new())
            ]
        );
    }

    #[test]
    fn credentials_lists_each_vault_credential_once_for_both_token_kinds() {
        let (first, second) = (CredentialRef::random(), CredentialRef::random());
        let text = EscapedString::parse(&format!(
            "{{vault-user:{0}}}{{vault:{1}}}{{vault:{0}}}{{vault-user:{1}}}{{host}}",
            first.0, second.0
        ))
        .expect("parses");
        assert_eq!(text.credentials(), vec![first, second]);

        let only_user =
            EscapedString::parse(&format!("{{vault-user:{}}}", first.0)).expect("parses");
        assert_eq!(only_user.credentials(), vec![first]);
        assert!(
            EscapedString::parse("plain {host}")
                .expect("parses")
                .credentials()
                .is_empty()
        );
    }

    fn sample_bar(credential: CredentialRef) -> ButtonBar {
        ButtonBar {
            id: ButtonBarId::random(),
            name: "Lab".into(),
            buttons: vec![
                Button {
                    label: "Login".into(),
                    action: ButtonAction::SendString(
                        EscapedString::parse(&format!("{{vault:{}}}\\r", credential.0))
                            .expect("parses"),
                    ),
                    hook_args: Default::default(),
                    hook_ask: false,
                },
                Button {
                    label: "Backup".into(),
                    action: ButtonAction::RunScriptHook(ScriptHookId("backup".into())),
                    hook_args: Default::default(),
                    hook_ask: false,
                },
            ],
            schema_version: ButtonBar::SCHEMA_VERSION,
        }
    }

    struct Hooks(Vec<&'static str>);

    impl ScriptHooks for Hooks {
        fn is_registered(&self, hook: &ScriptHookId) -> bool {
            self.0.contains(&hook.0.as_str())
        }

        fn run(
            &self,
            _hook: &ScriptHookId,
            _args: &HookArgs,
            _ask: bool,
            _tab: Option<HookTab>,
        ) -> Result<(), HookError> {
            Ok(())
        }
    }

    #[test]
    fn an_export_keeps_the_vault_reference_and_round_trips_into_a_new_bar() {
        let credential = CredentialRef::random();
        let bar = sample_bar(credential);

        let text = BarExport::from_bars([&bar]).to_toml().expect("serialize");
        assert!(text.contains(&credential.0.to_string()), "{text}");

        let imported = BarExport::import(&text, &Hooks(vec!["backup"])).expect("imports");
        assert_eq!(imported.len(), 1);
        assert_ne!(imported[0].id, bar.id, "an import gets a fresh id");
        assert_eq!(imported[0].name, bar.name);
        assert_eq!(imported[0].buttons, bar.buttons);
    }

    #[test]
    fn an_unknown_script_hook_fails_the_whole_import() {
        let text = BarExport::from_bars([&sample_bar(CredentialRef::random())])
            .to_toml()
            .expect("serialize");

        let err = BarExport::import(&text, &NoScriptEngine).expect_err("unknown hook");

        assert_eq!(
            err,
            ImportError::UnknownHook {
                bar: "Lab".into(),
                button: "Backup".into(),
                hook: ScriptHookId("backup".into())
            }
        );
    }

    #[test]
    fn an_import_with_an_invalid_string_or_format_is_refused() {
        let bad_string = "format = 1\n[[bars]]\nname = \"x\"\n[[bars.buttons]]\nlabel = \"b\"\naction = { SendString = \"{nope}\" }\n";
        assert!(matches!(
            BarExport::import(bad_string, &NoScriptEngine),
            Err(ImportError::Format(_))
        ));
        assert_eq!(
            BarExport::import("format = 9\nbars = []\n", &NoScriptEngine),
            Err(ImportError::UnsupportedFormat(9))
        );
        assert!(matches!(
            BarExport::import("not toml [", &NoScriptEngine),
            Err(ImportError::Format(_))
        ));
    }

    #[test]
    fn running_a_hook_without_an_engine_reports_it_unavailable() {
        assert_eq!(
            NoScriptEngine.run(
                &ScriptHookId("backup".into()),
                &HookArgs::default(),
                false,
                None
            ),
            Err(HookError::EngineUnavailable)
        );
    }

    #[test]
    fn a_session_override_wins_and_other_sessions_keep_the_default() {
        let (default_bar, other_bar) = (ButtonBarId::random(), ButtonBarId::random());
        let (one, two) = (SessionId::random(), SessionId::random());
        let mut assignments = BarAssignments::new();
        assignments.default_bar = Some(default_bar);

        assignments.set_override(one, other_bar);

        assert_eq!(assignments.bar_for(Some(one)), Some(other_bar));
        assert_eq!(assignments.bar_for(Some(two)), Some(default_bar));
        assert_eq!(assignments.bar_for(None), Some(default_bar));

        assignments.forget_bar(other_bar);
        assert_eq!(assignments.bar_for(Some(one)), Some(default_bar));
    }

    #[test]
    fn assignments_survive_the_toml_store() {
        use crate::storage::SingletonStore;
        let dir = tempfile::tempdir().expect("tempdir");
        let store = SingletonStore::open(dir.path(), BarAssignments::FILE_NAME, 3).expect("open");
        let mut assignments = BarAssignments::new();
        assignments.default_bar = Some(ButtonBarId::random());
        assignments.set_override(SessionId::random(), ButtonBarId::random());

        store.save(&assignments).expect("save");

        assert_eq!(store.load().expect("load").into_value(), assignments);
    }

    #[test]
    fn a_bar_survives_the_typed_toml_store() {
        use crate::storage::TypedStore;
        let dir = tempfile::tempdir().expect("tempdir");
        let store: TypedStore<ButtonBar> = TypedStore::open(dir.path(), 3).expect("open");
        let bar = sample_bar(CredentialRef::random());

        store.save(&bar).expect("save");

        assert_eq!(store.load(bar.id).expect("load").into_value(), bar);
    }

    fn arg_error(text: &str) -> HookArgError {
        HookArg::parse(text).expect_err(text)
    }

    #[test]
    fn an_argument_parses_and_keeps_equals_signs_inside_the_value() {
        let arg = HookArg::parse("mode=quick").expect("parses");
        assert_eq!((arg.name(), arg.value()), ("mode", "quick"));
        let arg = HookArg::parse("query=a=b=c").expect("parses");
        assert_eq!((arg.name(), arg.value()), ("query", "a=b=c"));
        let arg = HookArg::parse("empty=").expect("an empty value is allowed");
        assert_eq!(arg.value(), "");
        let longest = format!("{}=x", "n".repeat(HookArg::MAX_NAME_CHARS));
        HookArg::parse(&longest).expect("the longest name");
        let widest = format!("a={}", "v".repeat(HookArg::MAX_VALUE_BYTES));
        HookArg::parse(&widest).expect("the longest value");
    }

    #[test]
    fn an_argument_breaking_a_rule_is_refused_with_that_rule() {
        let long_name = format!("{}=x", "n".repeat(HookArg::MAX_NAME_CHARS + 1));
        let long_value = format!("a={}", "v".repeat(HookArg::MAX_VALUE_BYTES + 1));
        assert_eq!(arg_error("novalue"), HookArgError::MissingEquals);
        assert_eq!(arg_error("=x"), HookArgError::NameEmpty);
        assert!(matches!(
            arg_error(&long_name),
            HookArgError::NameTooLong(_)
        ));
        for name in ["a b", "a.b", "na\u{ef}ve", "a\tb", " a"] {
            assert!(
                matches!(
                    arg_error(&format!("{name}=x")),
                    HookArgError::NameCharacters(_)
                ),
                "{name:?}"
            );
        }
        for name in [
            "password",
            "DB_PASSWORD",
            "passwd",
            "passphrase",
            "client-secret",
            "api_token",
            "apikey",
            "api-key",
            "credential",
            "pin",
            "pwd",
            "pass",
            "card_pin",
            "db-pwd",
        ] {
            assert_eq!(
                arg_error(&format!("{name}=x")),
                HookArgError::Credential(name.to_owned()),
                "{name}"
            );
        }
        for name in ["mode", "pinned", "passenger", "spin"] {
            HookArg::parse(&format!("{name}=x")).unwrap_or_else(|err| panic!("{name}: {err}"));
        }
        assert!(matches!(
            arg_error(&long_value),
            HookArgError::ValueTooLong(_)
        ));
        for value in ["a\nb", "a\rb", "a\0b", "a\u{7f}b", "a\u{85}b"] {
            assert!(
                matches!(
                    arg_error(&format!("a={value}")),
                    HookArgError::ValueControl(_)
                ),
                "{value:?}"
            );
        }
    }

    #[test]
    fn a_ninth_argument_and_a_repeated_name_are_refused() {
        let args = |count: usize| -> Result<HookArgs, HookArgError> {
            HookArgs::new(
                (0..count)
                    .map(|n| HookArg::new(&format!("a{n}"), "x").expect("arg"))
                    .collect(),
            )
        };
        assert!(args(HookArgs::MAX).is_ok());
        assert_eq!(args(HookArgs::MAX + 1), Err(HookArgError::TooMany));
        assert_eq!(
            HookArgs::try_from(vec!["a=1".to_owned(), "b=2".to_owned(), "a=3".to_owned()]),
            Err(HookArgError::Duplicate("a".to_owned()))
        );
    }

    #[test]
    fn a_bar_without_arguments_is_written_as_before_and_one_with_arguments_round_trips() {
        let plain = sample_bar(CredentialRef::random());
        let json = serde_json::to_string(&plain).expect("serialize");
        assert!(!json.contains("hook_args"), "{json}");
        let toml = toml::to_string(&plain).expect("toml");
        assert!(!toml.contains("hook_args"), "{toml}");

        let mut bar = plain.clone();
        bar.buttons[1].hook_args =
            HookArgs::try_from(vec!["mode=quick".to_owned(), "target=a=b".to_owned()])
                .expect("args");
        let toml = toml::to_string(&bar).expect("toml");
        assert!(
            toml.contains("hook_args = [\"mode=quick\", \"target=a=b\"]"),
            "{toml}"
        );
        assert_eq!(toml::from_str::<ButtonBar>(&toml).expect("reads"), bar);
        let json = serde_json::to_string(&bar).expect("serialize");
        assert_eq!(
            serde_json::from_str::<ButtonBar>(&json).expect("reads"),
            bar
        );
        assert_eq!(bar.buttons[1].hook_args.to_map().len(), 2);
    }

    #[test]
    fn a_bar_file_or_export_with_a_bad_argument_is_refused() {
        let mut bar = sample_bar(CredentialRef::random());
        bar.buttons[1].hook_args = HookArgs::try_from(vec!["mode=quick".to_owned()]).expect("args");
        let good = toml::to_string(&bar).expect("toml");
        for bad in ["password=x", "a b=x", "mode", "mode=a\nb"] {
            let edited = good.replace("mode=quick", bad);
            assert!(toml::from_str::<ButtonBar>(&edited).is_err(), "{bad}");
        }
        let twice = good.replace("\"mode=quick\"", "\"mode=quick\", \"mode=slow\"");
        assert!(toml::from_str::<ButtonBar>(&twice).is_err());

        let export = BarExport::from_bars([&bar]).to_toml().expect("export");
        let hooks = Hooks(vec!["backup"]);
        assert_eq!(
            BarExport::import(&export, &hooks).expect("imports")[0].buttons[1].hook_args,
            bar.buttons[1].hook_args
        );
        let refused = export.replace("mode=quick", "token=x");
        assert!(matches!(
            BarExport::import(&refused, &hooks),
            Err(ImportError::Format(_))
        ));
    }

    #[test]
    fn a_bar_without_the_ask_flag_is_written_as_before_and_one_with_it_round_trips() {
        let plain = sample_bar(CredentialRef::random());
        assert!(
            !serde_json::to_string(&plain)
                .expect("json")
                .contains("hook_ask")
        );
        let before = toml::to_string(&plain).expect("toml");
        assert!(!before.contains("hook_ask"), "{before}");
        let reread: ButtonBar = toml::from_str(&before).expect("reads");
        assert_eq!(toml::to_string(&reread).expect("toml"), before);
        assert!(!reread.buttons[1].hook_ask);

        let mut bar = plain.clone();
        bar.buttons[1].hook_ask = true;
        let toml = toml::to_string(&bar).expect("toml");
        assert_eq!(toml.matches("hook_ask = true").count(), 1, "{toml}");
        assert_eq!(toml::from_str::<ButtonBar>(&toml).expect("reads"), bar);
        let json = serde_json::to_string(&bar).expect("json");
        assert_eq!(
            serde_json::from_str::<ButtonBar>(&json).expect("reads"),
            bar
        );
    }

    #[test]
    fn asking_on_a_send_text_button_is_refused_when_read_or_imported() {
        let mut bar = sample_bar(CredentialRef::random());
        bar.buttons[1].hook_ask = true;
        assert!(toml::from_str::<ButtonBar>(&toml::to_string(&bar).expect("toml")).is_ok());

        let mut wrong = bar.clone();
        wrong.buttons[0].hook_ask = true;
        assert!(wrong.buttons[0].check().is_err());
        let text = toml::to_string(&wrong).expect("toml");
        let err = toml::from_str::<ButtonBar>(&text).expect_err("refused");
        assert!(err.to_string().contains("hook_ask"), "{err}");
        let json = serde_json::to_string(&wrong).expect("json");
        assert!(serde_json::from_str::<ButtonBar>(&json).is_err());

        let export = BarExport {
            format: BarExport::FORMAT,
            bars: vec![ExportedBar {
                name: wrong.name.clone(),
                buttons: wrong.buttons.clone(),
            }],
        }
        .to_toml()
        .expect("export");
        assert!(matches!(
            BarExport::import(&export, &Hooks(vec!["backup"])),
            Err(ImportError::Format(_))
        ));
    }
}
