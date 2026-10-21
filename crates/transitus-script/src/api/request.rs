//! Every API method with its parameters and result type, declared once in [`methods!`] so the
//! request enum, the method table the schema and typings are generated from, and the method
//! names engines register cannot disagree.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use regex::{Regex, RegexBuilder};
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize};
use transitus_core::model::{ButtonBarId, FolderId, ProtocolConfig, SessionId};
use transitus_core::variables::REDACTED;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::error::{ApiError, ErrorKind};
use super::model::{
    BroadcastResult, BroadcastTarget, ButtonBarIdSchema, ButtonBarSummary, Folder, FolderIdSchema,
    LineEnding, NewProfile, Profile, ProfileDeleted, ProfileIdSchema, ProfileKind, ProfileSummary,
    ScreenText, Session, SessionIdSchema, TabId, TabInfo, VaultRef, WaitMatch,
};
use super::ui::{
    CheckOption, ChoiceOption, ChooseButton, FormField, FormFieldType, FormValue, MAX_TIMEOUT_MS,
    PlainText,
};
use super::version::ApiVersion;

/// The longest wait-for timeout.
pub const MAX_WAIT: Duration = Duration::from_secs(24 * 60 * 60);

/// The most scrollback lines one read returns.
pub const MAX_SCROLLBACK_LINES: u32 = 10_000;

/// Compiled-size cap for a wait-for regex, so a pattern cannot make matching expensive.
pub(crate) const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Parameters of a method that takes none.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoParams {}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListSessionsRequest {
    /// Only the sessions directly in this folder; all sessions when absent.
    #[serde(default)]
    #[schemars(with = "Option<FolderIdSchema>")]
    pub folder: Option<FolderId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionRequest {
    #[schemars(with = "SessionIdSchema")]
    pub id: SessionId,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSessionRequest {
    pub name: String,
    /// The folder to save the session in; top level when absent.
    #[serde(default)]
    #[schemars(with = "Option<FolderIdSchema>")]
    pub folder: Option<FolderId>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub protocol: ProtocolConfig,
    /// One line summarising the session; line breaks are replaced by spaces when saved.
    #[serde(default)]
    pub description: String,
    /// Free-form notes; may span several lines.
    #[serde(default)]
    pub notes: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateSessionRequest {
    /// The full session as it should be stored; `id` names the session to replace.
    pub session: Session,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MoveSessionRequest {
    #[schemars(with = "SessionIdSchema")]
    pub id: SessionId,
    /// The folder to move the session to; top level when absent.
    #[serde(default)]
    #[schemars(with = "Option<FolderIdSchema>")]
    pub folder: Option<FolderId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FolderRequest {
    #[schemars(with = "FolderIdSchema")]
    pub id: FolderId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateFolderRequest {
    pub name: String,
    /// The parent folder; top level when absent.
    #[serde(default)]
    #[schemars(with = "Option<FolderIdSchema>")]
    pub parent: Option<FolderId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RenameFolderRequest {
    #[schemars(with = "FolderIdSchema")]
    pub id: FolderId,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MoveFolderRequest {
    #[schemars(with = "FolderIdSchema")]
    pub id: FolderId,
    /// The new parent folder; top level when absent.
    #[serde(default)]
    #[schemars(with = "Option<FolderIdSchema>")]
    pub parent: Option<FolderId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListProfilesRequest {
    pub kind: ProfileKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetDefaultProfileRequest {
    pub kind: ProfileKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileRequest {
    pub kind: ProfileKind,
    #[schemars(with = "ProfileIdSchema")]
    pub id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateProfileRequest {
    pub kind: ProfileKind,
    /// The profile to store, of the same `kind`; it gets a new id and the current schema version,
    /// so `id` and `schema_version` may be left out and are ignored when sent.
    pub profile: NewProfile,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateProfileRequest {
    pub kind: ProfileKind,
    #[schemars(with = "ProfileIdSchema")]
    pub id: Uuid,
    /// The full profile as it should be stored, of the same `kind`; `id` above names the
    /// profile to replace, so the one inside is ignored.
    pub profile: Profile,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteProfileRequest {
    pub kind: ProfileKind,
    #[schemars(with = "ProfileIdSchema")]
    pub id: Uuid,
    /// While saved sessions use the profile: the profile of the same kind they use instead.
    #[serde(default)]
    #[schemars(with = "Option<ProfileIdSchema>")]
    pub replacement: Option<Uuid>,
    /// While saved sessions use the profile: have them use the default instead.
    #[serde(default)]
    pub use_default: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetDefaultProfileRequest {
    pub kind: ProfileKind,
    /// The new default; there is none when absent.
    #[serde(default)]
    #[schemars(with = "Option<ProfileIdSchema>")]
    pub id: Option<Uuid>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TabRequest {
    pub tab: TabId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SendTextRequest {
    pub tab: TabId,
    /// Sent exactly as given, as if typed; add `\r` to press Enter.
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SendKeysRequest {
    pub tab: TabId,
    /// Key names as in a button bar's `{key:...}`: `enter`, `ctrl-c`, `f5`, `up`.
    pub keys: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadScrollbackRequest {
    pub tab: TabId,
    /// How many of the newest scrollback lines to return.
    #[schemars(range(min = 1, max = MAX_SCROLLBACK_LINES))]
    pub lines: u32,
}

/// What a wait-for looks for: a literal substring or a regular expression, compiled (and so
/// validated) when the request is built.
#[derive(Clone, Debug)]
pub struct WaitPattern {
    source: String,
    regex: Option<Regex>,
}

impl WaitPattern {
    pub fn literal(text: impl Into<String>) -> Result<Self, ApiError> {
        let source = text.into();
        if source.is_empty() {
            return Err(ApiError::invalid("the wait-for pattern is empty"));
        }
        Ok(Self {
            source,
            regex: None,
        })
    }

    pub fn regex(pattern: impl Into<String>) -> Result<Self, ApiError> {
        let source = pattern.into();
        if source.is_empty() {
            return Err(ApiError::invalid("the wait-for pattern is empty"));
        }
        let regex = RegexBuilder::new(&source)
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map_err(|err| ApiError::invalid(format!("invalid wait-for regex: {err}")))?;
        Ok(Self {
            source,
            regex: Some(regex),
        })
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn is_regex(&self) -> bool {
        self.regex.is_some()
    }

    /// The first match in `haystack`.
    pub fn find<'h>(&self, haystack: &'h str) -> Option<&'h str> {
        match &self.regex {
            Some(regex) => regex.find(haystack).map(|found| found.as_str()),
            None => haystack
                .find(&self.source)
                .map(|start| &haystack[start..start + self.source.len()]),
        }
    }
}

impl PartialEq for WaitPattern {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source && self.is_regex() == other.is_regex()
    }
}

impl Eq for WaitPattern {}

/// Waits until a terminal tab shows a pattern. The timeout is mandatory (CVE-2026-41253
/// design-around): there is no constructor or wire form without one, and it is bounded by
/// [`MAX_WAIT`]. A match only returns to the caller; it never triggers anything by itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "WaitForParams", into = "WaitForParams")]
pub struct WaitForRequest {
    tab: TabId,
    pattern: WaitPattern,
    timeout: Duration,
}

impl WaitForRequest {
    pub fn new(tab: TabId, pattern: WaitPattern, timeout: Duration) -> Result<Self, ApiError> {
        if timeout.is_zero() || timeout > MAX_WAIT {
            return Err(ApiError::invalid(format!(
                "the wait-for timeout must be between 1 ms and {} s",
                MAX_WAIT.as_secs()
            )));
        }
        Ok(Self {
            tab,
            pattern,
            timeout,
        })
    }

    pub fn tab(&self) -> TabId {
        self.tab
    }

    pub fn pattern(&self) -> &WaitPattern {
        &self.pattern
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

/// Waits until a terminal tab shows `pattern`, failing after `timeout_ms`, which is required.
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct WaitForParams {
    tab: TabId,
    /// Text to wait for.
    pattern: String,
    /// Treat `pattern` as a regular expression instead of literal text.
    #[serde(default)]
    regex: bool,
    /// Required: give up after this many milliseconds (at most one day).
    #[schemars(range(min = 1, max = 86_400_000))]
    timeout_ms: u64,
}

impl TryFrom<WaitForParams> for WaitForRequest {
    type Error = ApiError;

    fn try_from(params: WaitForParams) -> Result<Self, Self::Error> {
        let pattern = if params.regex {
            WaitPattern::regex(params.pattern)?
        } else {
            WaitPattern::literal(params.pattern)?
        };
        Self::new(
            params.tab,
            pattern,
            Duration::from_millis(params.timeout_ms),
        )
    }
}

impl From<WaitForRequest> for WaitForParams {
    fn from(request: WaitForRequest) -> Self {
        Self {
            tab: request.tab,
            regex: request.pattern.is_regex(),
            pattern: request.pattern.source,
            timeout_ms: u64::try_from(request.timeout.as_millis()).unwrap_or(u64::MAX),
        }
    }
}

impl JsonSchema for WaitForRequest {
    fn schema_name() -> Cow<'static, str> {
        "WaitForRequest".into()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        WaitForParams::json_schema(generator)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BroadcastRequest {
    pub target: BroadcastTarget,
    pub text: String,
    /// Sent after `text` to complete a line; the text goes as typed when absent.
    #[serde(default)]
    pub line_ending: Option<LineEnding>,
    /// Reads `text` for `{key:NAME}` tokens as the Send to several sessions panel does, with `{{`
    /// and `}}` as literal braces; cannot be combined with `line_ending`. Off by default.
    #[serde(default)]
    pub keys: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InvokeButtonRequest {
    /// The tab the button acts on.
    pub tab: TabId,
    #[schemars(with = "ButtonBarIdSchema")]
    pub bar: ButtonBarId,
    /// Index of the button within the bar, from 0.
    pub button: u32,
    /// Answers to the `{prompt:Label|default}` questions of the button's string, by label: at
    /// most 16, each label and value at most 256 bytes with no control characters. A label the
    /// button does not ask is refused, and so is any answer for a button without prompts.
    #[serde(default)]
    pub answers: Option<BTreeMap<String, String>>,
    /// Answers every prompt that `answers` leaves out with its default; without it such a
    /// prompt fails the call, naming the labels. Off by default.
    #[serde(default)]
    pub use_defaults: bool,
}

/// The answers are typed values that may be passwords, so only their labels are shown.
impl fmt::Debug for InvokeButtonRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvokeButtonRequest")
            .field("tab", &self.tab)
            .field("bar", &self.bar)
            .field("button", &self.button)
            .field("answers", &self.answers.as_ref().map(RedactedLabels))
            .field("use_defaults", &self.use_defaults)
            .finish()
    }
}

/// A map of answers as its labels, each with [`REDACTED`] for the value.
struct RedactedLabels<'a, V>(&'a BTreeMap<String, V>);

impl<V> fmt::Debug for RedactedLabels<'_, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.0.keys().map(|label| (label, REDACTED)))
            .finish()
    }
}

/// The answers a script gives to the prompts of a button it invokes, validated: at most
/// [`Self::MAX_ANSWERS`], each label and value at most [`Self::MAX_BYTES`] bytes without
/// control characters. `Debug` shows only the labels and the values are wiped when dropped.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ButtonAnswers {
    values: BTreeMap<String, Zeroizing<String>>,
    use_defaults: bool,
}

impl ButtonAnswers {
    pub const MAX_ANSWERS: usize = 16;
    pub const MAX_BYTES: usize = 256;

    /// Checks the `answers` and `use_defaults` of an [`InvokeButtonRequest`]. Fails
    /// `InvalidRequest`; a message never repeats a value.
    pub fn new(
        answers: Option<BTreeMap<String, String>>,
        use_defaults: bool,
    ) -> Result<Self, ApiError> {
        let answers = answers.unwrap_or_default();
        if answers.len() > Self::MAX_ANSWERS {
            return Err(ApiError::invalid(format!(
                "at most {} answers are allowed",
                Self::MAX_ANSWERS
            )));
        }
        let mut values = BTreeMap::new();
        for (label, value) in answers {
            Self::check("an answer label", &label, None)?;
            Self::check("the answer", &value, Some(&label))?;
            values.insert(label, Zeroizing::new(value));
        }
        Ok(Self {
            values,
            use_defaults,
        })
    }

    fn check(what: &str, text: &str, label: Option<&str>) -> Result<(), ApiError> {
        let of = label.map_or_else(String::new, |label| format!(" for `{label}`"));
        if text.len() > Self::MAX_BYTES {
            return Err(ApiError::invalid(format!(
                "{what}{of} is longer than {} bytes",
                Self::MAX_BYTES
            )));
        }
        if PlainText::clean(text, false) != text {
            return Err(ApiError::invalid(format!(
                "{what}{of} contains control characters"
            )));
        }
        Ok(())
    }

    /// Whether no answer was given; `use_defaults` is not an answer.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Whether a prompt without an answer takes its default.
    pub fn use_defaults(&self) -> bool {
        self.use_defaults
    }

    /// The answered labels in order.
    pub fn labels(&self) -> impl Iterator<Item = &str> {
        self.values.keys().map(String::as_str)
    }

    pub fn get(&self, label: &str) -> Option<&str> {
        self.values.get(label).map(|value| value.as_str())
    }
}

impl fmt::Debug for ButtonAnswers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ButtonAnswers")
            .field("answers", &RedactedLabels(&self.values))
            .field("use_defaults", &self.use_defaults)
            .finish()
    }
}

/// Asks a yes/no question. Every `ui.*` request takes the optional `title` (at most 120
/// characters), `message` (at most 4000), `tab` (opens the dialog in the window showing that
/// tab; the most recently used window when absent) and `timeout_ms` (1 to 86 400 000; without
/// it only the run's own limit bounds the wait). All text is shown as plain text.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfirmRequest {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub tab: Option<TabId>,
    /// Give up after this many milliseconds (at most one day).
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_TIMEOUT_MS))]
    pub timeout_ms: Option<u64>,
    /// The Yes button's text.
    #[serde(default)]
    pub yes_label: Option<String>,
    /// The No button's text.
    #[serde(default)]
    pub no_label: Option<String>,
    /// Yes is a destructive action: it is styled as one and No has the initial focus.
    #[serde(default)]
    pub danger: bool,
    /// The answer of an unattended run.
    #[serde(default)]
    pub default: Option<bool>,
}

/// Asks for one entry of a list; takes the common `ui.*` fields (see `ui.confirm`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SelectRequest {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub tab: Option<TabId>,
    /// Give up after this many milliseconds (at most one day).
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_TIMEOUT_MS))]
    pub timeout_ms: Option<u64>,
    /// 1 to 200 entries with unique values.
    pub options: Vec<ChoiceOption>,
    /// The value selected first and the answer of an unattended run.
    #[serde(default)]
    pub default: Option<String>,
    /// Show a filter box (always shown for long lists).
    #[serde(default)]
    pub filter: bool,
}

/// Asks the user to press one of 2 to 6 buttons; takes the common `ui.*` fields (see
/// `ui.confirm`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChooseRequest {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub tab: Option<TabId>,
    /// Give up after this many milliseconds (at most one day).
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_TIMEOUT_MS))]
    pub timeout_ms: Option<u64>,
    /// 2 to 6 buttons with unique values.
    pub buttons: Vec<ChooseButton>,
    /// The answer of an unattended run.
    #[serde(default)]
    pub default: Option<String>,
}

/// Asks the user to check entries of a list; takes the common `ui.*` fields (see
/// `ui.confirm`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChecklistRequest {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub tab: Option<TabId>,
    /// Give up after this many milliseconds (at most one day).
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_TIMEOUT_MS))]
    pub timeout_ms: Option<u64>,
    /// 1 to 200 entries with unique values; those `checked` start checked and are the answer
    /// of an unattended run.
    pub options: Vec<CheckOption>,
    /// The fewest entries to check.
    #[serde(default)]
    pub min: Option<u32>,
    /// The most entries to check.
    #[serde(default)]
    pub max: Option<u32>,
}

/// Asks for a line or more of text; takes the common `ui.*` fields (see `ui.confirm`). For a
/// password use a secret field, never this.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InputRequest {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub tab: Option<TabId>,
    /// Give up after this many milliseconds (at most one day).
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_TIMEOUT_MS))]
    pub timeout_ms: Option<u64>,
    /// The text field's label.
    #[serde(default)]
    pub label: Option<String>,
    /// The text the field starts with and the answer of an unattended run.
    #[serde(default)]
    pub default: Option<String>,
    /// Shown in the empty field.
    #[serde(default)]
    pub placeholder: Option<String>,
    /// The field takes several lines.
    #[serde(default)]
    pub multiline: bool,
    /// A regex a non-empty answer must match somewhere (anchor it with `^` and `$`).
    #[serde(default)]
    pub pattern: Option<String>,
    /// Longest answer, in characters (1 to 4096).
    #[serde(default)]
    pub max_length: Option<usize>,
}

impl InputRequest {
    /// The answer rules as one string form field, so input and form answers follow one set.
    pub(crate) fn as_field(&self) -> FormField {
        FormField {
            name: "value".into(),
            field_type: FormFieldType::String,
            label: None,
            description: None,
            default: self.default.clone().map(FormValue::Text),
            required: None,
            choices: None,
            min: None,
            max: None,
            pattern: self.pattern.clone(),
            max_length: self.max_length,
            multiline: self.multiline.then_some(true),
        }
    }
}

/// Asks for several typed values in one dialog; takes the common `ui.*` fields (see
/// `ui.confirm`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FormRequest {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub tab: Option<TabId>,
    /// Give up after this many milliseconds (at most one day).
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_TIMEOUT_MS))]
    pub timeout_ms: Option<u64>,
    /// 1 to 32 fields with unique names; their defaults are the answer of an unattended run.
    pub fields: Vec<FormField>,
    /// The submit button's text.
    #[serde(default)]
    pub submit_label: Option<String>,
}

/// The answer to `ui.confirm`; No, Escape and closing the dialog are `false`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Confirmed {
    pub confirmed: bool,
}

/// The answer to `ui.select`, `ui.choose` and `ui.input`; `value` is present only when
/// `submitted`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Picked {
    /// False when the user dismissed the dialog.
    pub submitted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// The answer to `ui.checklist`; `values` (in option order) is present only when `submitted`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Checked {
    /// False when the user dismissed the dialog.
    pub submitted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
}

/// The answer to `ui.form`; `values` is present only when `submitted` and holds one entry per
/// field that has a value, in the field's type.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FormAnswer {
    /// False when the user dismissed the dialog.
    pub submitted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<BTreeMap<String, FormValue>>,
}

/// One entry of [`Request::METHODS`].
#[derive(Clone, Copy, Debug)]
pub struct MethodInfo {
    /// Dotted name, `<namespace>.<function>`, e.g. `sessions.create`.
    pub name: &'static str,
    description: &'static str,
    /// The call runs alone: an engine finishes the calls started before it first and starts
    /// none until it ends, so a script's dialogs appear one at a time in the order it asked.
    pub serial: bool,
    pub(crate) params: fn(&mut SchemaGenerator) -> Schema,
    pub(crate) result: fn(&mut SchemaGenerator) -> Schema,
}

impl MethodInfo {
    pub fn description(&self) -> &'static str {
        self.description.trim()
    }

    /// The part before the dot, e.g. `sessions`.
    pub fn namespace(&self) -> &'static str {
        self.name.split_once('.').map_or(self.name, |(ns, _)| ns)
    }

    /// The part after the dot, e.g. `create`.
    pub fn function(&self) -> &'static str {
        self.name.split_once('.').map_or(self.name, |(_, f)| f)
    }
}

macro_rules! methods {
    (@serial serial) => { true };
    ($( #[doc = $doc:literal] $variant:ident = $name:literal, $params:ty => $result:ty $(, $flag:ident)?; )+) => {
        /// One API call. Its JSON form, `{"method": "...", "params": {...}}`, is the method and
        /// params of a JSON-RPC request.
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        #[serde(tag = "method", content = "params")]
        pub enum Request {
            $( #[doc = $doc] #[serde(rename = $name)] $variant($params), )+
        }

        impl Request {
            /// Every method, in declaration order.
            pub const METHODS: &'static [MethodInfo] = &[
                $( MethodInfo {
                    name: $name,
                    description: $doc,
                    serial: false $( || methods!(@serial $flag) )?,
                    params: SchemaGenerator::subschema_for::<$params>,
                    result: SchemaGenerator::subschema_for::<$result>,
                }, )+
            ];

            pub fn method(&self) -> &'static str {
                match self {
                    $( Self::$variant(_) => $name, )+
                }
            }
        }
    };
}

methods! {
    /// The API version this build serves.
    Version = "api.version", NoParams => ApiVersion;
    /// Saved sessions, optionally only those directly in one folder.
    ListSessions = "sessions.list", ListSessionsRequest => Vec<Session>;
    /// One saved session.
    GetSession = "sessions.get", SessionRequest => Session;
    /// Saves a new session in an existing folder or at the top level.
    CreateSession = "sessions.create", CreateSessionRequest => Session;
    /// Replaces a saved session; fields an admin policy locks must stay unchanged.
    UpdateSession = "sessions.update", UpdateSessionRequest => Session;
    /// Moves a session to another folder or to the top level.
    MoveSession = "sessions.move", MoveSessionRequest => Session;
    /// Deletes a saved session; its file keeps the usual backups.
    DeleteSession = "sessions.delete", SessionRequest => ();
    /// Opens a tab for a saved session and starts connecting, as a double click in the tree does.
    Connect = "sessions.connect", SessionRequest => TabInfo;
    /// Every folder.
    ListFolders = "folders.list", NoParams => Vec<Folder>;
    /// Creates a folder.
    CreateFolder = "folders.create", CreateFolderRequest => Folder;
    /// Renames a folder.
    RenameFolder = "folders.rename", RenameFolderRequest => Folder;
    /// Moves a folder under another folder or to the top level; never into itself.
    MoveFolder = "folders.move", MoveFolderRequest => Folder;
    /// Deletes an empty folder.
    DeleteFolder = "folders.delete", FolderRequest => ();
    /// Profiles of one kind by id and name.
    ListProfiles = "profiles.list", ListProfilesRequest => Vec<ProfileSummary>;
    /// The default profile of a kind by id and name, or null while the kind has none.
    GetDefaultProfile = "profiles.get_default", GetDefaultProfileRequest => Option<ProfileSummary>;
    /// One saved profile in full.
    GetProfile = "profiles.get", ProfileRequest => Profile;
    /// Saves a new profile; its name must be unused among the kind and its settings valid, as in the profile editor.
    CreateProfile = "profiles.create", CreateProfileRequest => Profile;
    /// Replaces a saved profile under the same checks as creating one.
    UpdateProfile = "profiles.update", UpdateProfileRequest => Profile;
    /// Deletes a profile; while sessions use it a replacement or the default must be named, and they are pointed there first.
    DeleteProfile = "profiles.delete", DeleteProfileRequest => ProfileDeleted;
    /// Makes a profile the default of its kind, or leaves the kind without a default.
    SetDefaultProfile = "profiles.set_default", SetDefaultProfileRequest => ();
    /// Every open tab.
    ListTabs = "tabs.list", NoParams => Vec<TabInfo>;
    /// Disconnects a tab and leaves it open.
    Disconnect = "tabs.disconnect", TabRequest => ();
    /// Sends text to a terminal tab as if typed, or to a VNC tab as key presses (text that is not UTF-8 is refused and characters with no VNC key are dropped).
    SendText = "tabs.send_text", SendTextRequest => ();
    /// Sends named keys to a terminal tab.
    SendKeys = "tabs.send_keys", SendKeysRequest => ();
    /// The visible screen of a terminal tab.
    ReadScreen = "tabs.read_screen", TabRequest => ScreenText;
    /// The newest scrollback lines of a terminal tab, oldest first.
    ReadScrollback = "tabs.read_scrollback", ReadScrollbackRequest => Vec<String>;
    /// Waits until a terminal tab shows a pattern, failing after the mandatory timeout.
    WaitFor = "tabs.wait_for", WaitForRequest => WaitMatch;
    /// Sends text to several tabs at once (multi-session send); a VNC tab is typed as key presses, and one that cannot take the text is left out of the result.
    Broadcast = "broadcast.send", BroadcastRequest => BroadcastResult;
    /// Every button bar with its button labels.
    ListButtonBars = "button_bars.list", NoParams => Vec<ButtonBarSummary>;
    /// Runs one button of a bar against a tab, as a click does.
    InvokeButton = "button_bars.invoke", InvokeButtonRequest => ();
    /// Vault entries by id; an in-app script also gets the user name of the entries its manifest `vault` list names while the vault is unlocked. No password is ever returned.
    ListVault = "vault.list", NoParams => Vec<VaultRef>;
    /// Asks the user a yes/no question in a dialog; an unattended run gets `default` or fails.
    Confirm = "ui.confirm", ConfirmRequest => Confirmed, serial;
    /// Asks the user to pick one entry of a list; an unattended run gets `default` or fails.
    Select = "ui.select", SelectRequest => Picked, serial;
    /// Asks the user to press one of a few buttons; an unattended run gets `default` or fails.
    Choose = "ui.choose", ChooseRequest => Picked, serial;
    /// Asks the user to check entries of a list; an unattended run gets the `checked` entries or fails when none is.
    Checklist = "ui.checklist", ChecklistRequest => Checked, serial;
    /// Asks the user for text; an unattended run gets `default` or fails.
    Input = "ui.input", InputRequest => Picked, serial;
    /// Asks the user to fill in a form; an unattended run gets the field defaults or fails when a required field has none.
    Form = "ui.form", FormRequest => FormAnswer, serial;
}

impl Request {
    /// The entry of [`Request::METHODS`] named `name`.
    pub fn method_info(name: &str) -> Option<&'static MethodInfo> {
        Self::METHODS.iter().find(|info| info.name == name)
    }

    /// Whether method `name` is [`MethodInfo::serial`]; false for names that are not API
    /// methods.
    pub fn is_serial(name: &str) -> bool {
        Self::method_info(name).is_some_and(|info| info.serial)
    }
}

impl Request {
    /// Builds a request from a method name and its JSON params (`null` meaning none), the form
    /// JSON-RPC and the JavaScript bridge receive.
    pub fn from_json(method: &str, params: serde_json::Value) -> Result<Self, ApiError> {
        if !Self::METHODS.iter().any(|info| info.name == method) {
            return Err(ApiError::new(
                ErrorKind::UnknownMethod,
                format!("no method `{method}`"),
            ));
        }
        let params = if params.is_null() {
            serde_json::Value::Object(serde_json::Map::new())
        } else {
            params
        };
        serde_json::from_value(serde_json::json!({ "method": method, "params": params }))
            .map_err(|err| ApiError::invalid(format!("invalid params for `{method}`: {err}")))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    #[test]
    fn a_wait_for_without_a_timeout_is_rejected() {
        let missing = Request::from_json("tabs.wait_for", json!({ "tab": 1, "pattern": "$ " }));
        let zero = Request::from_json(
            "tabs.wait_for",
            json!({ "tab": 1, "pattern": "$ ", "timeout_ms": 0 }),
        );

        let missing = missing.expect_err("no timeout");
        assert_eq!(missing.kind, ErrorKind::InvalidRequest);
        assert!(
            missing.message.contains("timeout_ms"),
            "{}",
            missing.message
        );
        assert_eq!(
            zero.expect_err("zero timeout").kind,
            ErrorKind::InvalidRequest
        );
    }

    #[test]
    fn a_wait_for_cannot_be_built_with_a_zero_or_unbounded_timeout() {
        let pattern = || WaitPattern::literal("login:").expect("pattern");

        assert!(WaitForRequest::new(TabId(1), pattern(), Duration::ZERO).is_err());
        assert!(
            WaitForRequest::new(TabId(1), pattern(), MAX_WAIT + Duration::from_millis(1)).is_err()
        );
        assert!(WaitForRequest::new(TabId(1), pattern(), MAX_WAIT).is_ok());
    }

    #[test]
    fn a_wait_for_round_trips_through_its_wire_form() {
        let request = Request::from_json(
            "tabs.wait_for",
            json!({ "tab": 7, "pattern": "[#$] $", "regex": true, "timeout_ms": 1500 }),
        )
        .expect("valid");

        let Request::WaitFor(wait) = &request else {
            panic!("not a wait-for: {request:?}");
        };
        assert_eq!(wait.timeout(), Duration::from_millis(1500));
        assert!(wait.pattern().is_regex());
        let wire = serde_json::to_value(&request).expect("serialize");
        assert_eq!(
            wire,
            json!({ "method": "tabs.wait_for", "params": { "tab": 7, "pattern": "[#$] $", "regex": true, "timeout_ms": 1500 } })
        );
    }

    #[test]
    fn an_invalid_regex_is_rejected_when_the_request_is_built() {
        let err = WaitPattern::regex("(unclosed").expect_err("invalid");

        assert_eq!(err.kind, ErrorKind::InvalidRequest);
    }

    #[test]
    fn literal_and_regex_patterns_return_the_matched_text() {
        let literal = WaitPattern::literal("a.b").expect("literal");
        let regex = WaitPattern::regex(r"\d+ packets").expect("regex");

        assert_eq!(literal.find("xa.by"), Some("a.b"));
        assert_eq!(literal.find("xaZby"), None);
        assert_eq!(regex.find("sent 42 packets"), Some("42 packets"));
    }

    #[test]
    fn an_unknown_method_and_unknown_params_are_told_apart() {
        let unknown = Request::from_json("vault.resolve", json!({})).expect_err("no method");
        let typo = Request::from_json("tabs.send_text", json!({ "tab": 1, "txt": "x" }))
            .expect_err("unknown field");

        assert_eq!(unknown.kind, ErrorKind::UnknownMethod);
        assert_eq!(typo.kind, ErrorKind::InvalidRequest);
    }

    const BAR: &str = "5d8f3b8e-6d2c-4a41-9d73-2f0a9a0f7c11";

    fn invoke(params: Value) -> Result<InvokeButtonRequest, ApiError> {
        match Request::from_json("button_bars.invoke", params)? {
            Request::InvokeButton(request) => Ok(request),
            other => panic!("not an invoke: {other:?}"),
        }
    }

    #[test]
    fn a_button_invoke_takes_the_old_three_fields_or_answers_and_use_defaults() {
        let old = invoke(json!({ "tab": 1, "bar": BAR, "button": 2 })).expect("old form");
        let new = invoke(json!({
            "tab": 1, "bar": BAR, "button": 2,
            "answers": { "Name": "Rick" }, "use_defaults": true
        }))
        .expect("new form");

        assert_eq!((old.answers, old.use_defaults), (None, false));
        assert_eq!(
            new.answers,
            Some(BTreeMap::from([("Name".to_owned(), "Rick".to_owned())]))
        );
        assert!(new.use_defaults);
        let typo = invoke(json!({ "tab": 1, "bar": BAR, "button": 2, "answer": {} }));
        assert_eq!(
            typo.expect_err("unknown field").kind,
            ErrorKind::InvalidRequest
        );
        let wrong = invoke(json!({ "tab": 1, "bar": BAR, "button": 2, "answers": { "A": 1 } }));
        assert_eq!(
            wrong.expect_err("not a string").kind,
            ErrorKind::InvalidRequest
        );
    }

    #[test]
    fn a_button_invoke_never_shows_an_answer_in_debug() {
        let request = invoke(json!({
            "tab": 1, "bar": BAR, "button": 0, "answers": { "Password": "hunter2" }
        }))
        .expect("valid");
        let answers = ButtonAnswers::new(request.answers.clone(), false).expect("valid");

        for text in [format!("{request:?}"), format!("{answers:?}")] {
            assert!(text.contains("Password"), "{text}");
            assert!(!text.contains("hunter2"), "{text}");
        }
    }

    #[test]
    fn button_answers_keep_their_values_and_know_when_they_are_empty() {
        let none = ButtonAnswers::new(None, false).expect("none");
        let defaults = ButtonAnswers::new(Some(BTreeMap::new()), true).expect("defaults");
        let some = ButtonAnswers::new(
            Some(BTreeMap::from([("A".to_owned(), "1".to_owned())])),
            false,
        )
        .expect("some");

        assert!(none.is_empty() && !none.use_defaults());
        assert!(defaults.is_empty() && defaults.use_defaults());
        assert_eq!(some.get("A"), Some("1"));
        assert_eq!(some.get("B"), None);
        assert_eq!(some.labels().collect::<Vec<_>>(), ["A"]);
    }

    #[test]
    fn button_answers_hold_at_most_16_short_values_without_control_characters() {
        let one = |label: &str, value: &str| {
            ButtonAnswers::new(
                Some(BTreeMap::from([(label.to_owned(), value.to_owned())])),
                false,
            )
        };
        let many = |count: usize| {
            ButtonAnswers::new(
                Some(
                    (0..count)
                        .map(|n| (format!("L{n}"), String::new()))
                        .collect(),
                ),
                false,
            )
        };

        assert!(many(16).is_ok());
        assert!(many(17).is_err());
        assert!(one("L", &"x".repeat(256)).is_ok());
        assert!(one("L", &"x".repeat(257)).is_err());
        assert!(one(&"L".repeat(257), "v").is_err());
        assert!(one("L", "a\tb").is_err());
        assert!(one("L", "a\u{9b}b").is_err());
        assert!(one("L\u{7f}", "v").is_err());
        let err = one("L", "secret\u{1b}").expect_err("control character");
        assert!(!err.message.contains("secret"), "{}", err.message);
    }

    #[test]
    fn a_method_without_params_accepts_null() {
        let request = Request::from_json("tabs.list", serde_json::Value::Null).expect("valid");

        assert_eq!(request, Request::ListTabs(NoParams {}));
        assert_eq!(request.method(), "tabs.list");
    }

    fn ui_requests() -> [(&'static str, Value); 6] {
        [
            (
                "ui.confirm",
                json!({ "title": "Reboot", "message": "Reboot core-sw1?", "tab": 2, "timeout_ms": 60000,
                        "yes_label": "Reboot", "no_label": "Keep", "danger": true, "default": false }),
            ),
            (
                "ui.select",
                json!({ "options": [
                    { "value": "lab", "label": "Lab", "description": "test gear", "disabled": false },
                    { "value": "prod" },
                ], "default": "lab", "filter": true }),
            ),
            (
                "ui.choose",
                json!({ "buttons": [
                    { "value": "retry", "label": "Retry" }, { "value": "abort", "danger": true },
                ], "default": "retry" }),
            ),
            (
                "ui.checklist",
                json!({ "options": [
                    { "value": "a", "checked": true }, { "value": "b", "disabled": true },
                    { "value": "c", "label": "C", "description": "d" },
                ], "min": 1, "max": 2 }),
            ),
            (
                "ui.input",
                json!({ "label": "Folder", "default": "Lab", "placeholder": "name",
                        "multiline": false, "pattern": "^[A-Za-z]+$", "max_length": 40 }),
            ),
            (
                "ui.form",
                json!({ "fields": [
                    { "name": "folder", "type": "string", "default": "Lab", "required": true },
                    { "name": "dry_run", "type": "boolean", "default": true },
                    { "name": "retries", "type": "integer", "min": 0.0, "max": 9.0, "default": 3 },
                    { "name": "targets", "type": "multichoice",
                      "choices": [{ "value": "a" }, { "value": "b" }] },
                ], "submit_label": "Run" }),
            ),
        ]
    }

    /// `value` without the `null` members absent optional fields serialize as.
    fn without_nulls(value: Value) -> Value {
        match value {
            Value::Object(map) => Value::Object(
                map.into_iter()
                    .filter(|(_, v)| !v.is_null())
                    .map(|(k, v)| (k, without_nulls(v)))
                    .collect(),
            ),
            Value::Array(items) => Value::Array(items.into_iter().map(without_nulls).collect()),
            other => other,
        }
    }

    #[test]
    fn every_ui_request_round_trips_through_its_wire_form() {
        for (method, params) in ui_requests() {
            let request = Request::from_json(method, params.clone()).expect(method);

            assert_eq!(request.method(), method);
            let wire = serde_json::to_value(&request).expect("serialize");
            assert_eq!(wire["method"], method);
            assert_eq!(without_nulls(wire["params"].clone()), params, "{method}");
            let again = Request::from_json(method, wire["params"].clone()).expect("again");
            assert_eq!(again, request, "{method}");
        }
    }

    #[test]
    fn ui_requests_refuse_unknown_fields_and_need_their_lists() {
        for (method, params) in ui_requests() {
            let mut typo = params.clone();
            typo["secret"] = json!(true);
            let err = Request::from_json(method, typo).expect_err(method);
            assert_eq!(err.kind, ErrorKind::InvalidRequest, "{method}");
        }
        for (method, list) in [
            ("ui.select", "options"),
            ("ui.choose", "buttons"),
            ("ui.checklist", "options"),
            ("ui.form", "fields"),
        ] {
            let err = Request::from_json(method, json!({ "title": "t" })).expect_err(method);
            assert_eq!(err.kind, ErrorKind::InvalidRequest, "{method}");
            assert!(err.message.contains(list), "{method}: {}", err.message);
        }
        let option_typo = json!({ "options": [{ "value": "a", "checked": true }] });
        assert!(Request::from_json("ui.select", option_typo).is_err());
        assert!(Request::from_json("ui.confirm", Value::Null).is_ok());
    }

    #[test]
    fn exactly_the_ui_methods_run_alone() {
        let serial: Vec<&str> = Request::METHODS
            .iter()
            .filter(|info| info.serial)
            .map(|info| info.name)
            .collect();

        assert_eq!(
            serial,
            ui_requests().map(|(method, _)| method).to_vec(),
            "serial methods"
        );
        assert!(Request::is_serial("ui.form"));
        assert!(!Request::is_serial("tabs.read_screen"));
        assert!(!Request::is_serial("fs.read"));
    }

    #[test]
    fn method_names_are_unique_and_namespaced() {
        let mut names: Vec<&str> = Request::METHODS.iter().map(|m| m.name).collect();
        names.sort_unstable();
        names.dedup();

        assert_eq!(names.len(), Request::METHODS.len());
        for info in Request::METHODS {
            assert!(info.name.contains('.'), "{}", info.name);
            assert!(!info.description().is_empty(), "{}", info.name);
        }
    }
}
