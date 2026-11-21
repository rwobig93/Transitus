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
use transitus_core::model::{
    ButtonBarId, FolderId, ProtocolConfig, ProtocolProfileId, SessionAccent, SessionId,
};
use transitus_core::variables::REDACTED;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::effective::EffectiveSession;
use super::error::{ApiError, ErrorKind};
use super::export::{ExportWriteRequest, ExportWritten};
use super::forwards::{AddForwardRequest, ForwardInfo, RemoveForwardRequest};
use super::import::{ImportApplyRequest, ImportReport};
use super::model::{
    BroadcastResult, BroadcastTarget, ButtonBarIdSchema, ButtonBarSummary, CommandMode,
    CommandOutput, FindVaultRequest, Folder, FolderIdSchema, GetScriptSecretRequest, LineEnding,
    NewProfile, Profile, ProfileDeleted, ProfileIdSchema, ProfileKind, ProfileSummary, RunInfo,
    ScreenText, ScriptSecretAnswer, ScriptSecretSaved, SendResult, Session, SessionIdSchema,
    SetScriptSecretRequest, SetVaultTagsRequest, TabId, TabInfo, VaultEntryRequest, VaultMatches,
    VaultRef, VaultTags, WaitMatch,
};
use super::report::{SetProgressRequest, SetResultRequest};
use super::text::{ReadTextRequest, TextPage};
use super::ui::{
    CheckOption, ChoiceOption, ChooseButton, DEFAULT_SECRET_LENGTH, FormField, FormFieldType,
    FormValue, MAX_TIMEOUT_MS, PlainText, SecretHandle, SecretRules, SecretValue,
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
    /// The protocol profile of the session's protocol to inherit from; the default profile of
    /// that protocol when absent.
    #[serde(default)]
    #[schemars(with = "Option<ProfileIdSchema>")]
    pub protocol_profile: Option<ProtocolProfileId>,
    /// The color marking the session's tabs and row in the session tree: `red`, `orange`,
    /// `yellow`, `green`, `teal`, `blue`, `purple`, `pink`, `gray` or a custom `#rrggbb` color;
    /// none when absent.
    #[serde(default)]
    pub accent: Option<SessionAccent>,
    /// True to keep scripts, the command line and the API from reading the text of the
    /// session's tabs; scripts may read when absent.
    #[serde(default)]
    pub scripts_read_blocked: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateSessionRequest {
    /// The full session as it should be stored; `id` names the session to replace. A missing
    /// `scripts_read_blocked` keeps what is stored.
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

/// The mode a `tabs.run_command` caller asks for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    /// Exec on SSH tabs, shell on the other terminal tabs.
    #[default]
    Auto,
    /// A separate SSH exec channel; SSH tabs only.
    Exec,
    /// Typed into the tab's terminal.
    Shell,
}

/// How shell mode tells that the command has finished.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ShellCompletion {
    /// The prompt comes back: the prompt shown when the command is typed, or `prompt`.
    #[default]
    Prompt,
    /// A status line printed after the command (`; printf ...` is appended), which also gives
    /// the exit status. Needs a POSIX shell; a command with a `#` comment or an open quote, or
    /// one ending in `&`, `|`, `;` or `\`, is refused because the status line would not run.
    Marker,
    /// The tab prints nothing for `idle_ms`.
    Idle,
}

/// Shell mode settings of `tabs.run_command`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShellOptions {
    #[serde(default)]
    pub completion: ShellCompletion,
    /// With `completion = "prompt"` only: a regex matched against the last output line, used
    /// instead of the prompt shown when the command is typed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    /// With `completion = "idle"` only: the quiet time that ends the command, 200 to 60000 ms
    /// (default 1000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 200, max = 60_000))]
    pub idle_ms: Option<u64>,
}

/// A secret `tabs.run_command` types when the command asks for it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretInput {
    /// A handle from `ui.secret`, a `secret` form field or a secret parameter of this run. It
    /// is checked when the command runs, so a malformed, unknown or another run's handle fails
    /// the same way.
    #[schemars(with = "SecretHandle")]
    pub handle: String,
    /// A regex for the question the secret answers, matched against the last output line.
    pub prompt: String,
}

/// The handle is shown as `<secret>`, like a [`SecretHandle`].
impl fmt::Debug for SecretInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretInput")
            .field("handle", &"<secret>")
            .field("prompt", &self.prompt)
            .finish()
    }
}

/// The secret a command types: the question it answers and the value the run's secret store
/// resolved from the request's handle. `Debug` never shows the value.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretTyping {
    prompt: String,
    value: SecretValue,
}

impl SecretTyping {
    pub(crate) fn new(prompt: String, value: SecretValue) -> Self {
        Self { prompt, value }
    }

    /// The regex for the question the secret answers; it compiles under the wait-for size
    /// limit.
    pub fn prompt(&self) -> &str {
        &self.prompt
    }

    /// The secret; type it into the command and nowhere else.
    pub fn value(&self) -> &SecretValue {
        &self.value
    }
}

impl fmt::Debug for SecretTyping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretTyping")
            .field("prompt", &self.prompt)
            .field("value", &self.value)
            .finish()
    }
}

/// Runs `command` on a terminal tab and returns what it printed, failing after `timeout_ms`,
/// which is required.
// The wire form; `RunCommandRequest::try_from` checks it.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunCommandParams {
    /// A terminal tab; remote display and file manager tabs are refused.
    pub tab: TabId,
    /// 1 to 16384 bytes without NUL; a single line in shell mode.
    pub command: String,
    /// Required: give up after this many milliseconds (at most one day). Output is not returned
    /// on timeout; read the scrollback instead.
    #[schemars(range(min = 1, max = 86_400_000))]
    pub timeout_ms: u64,
    /// `auto` (default): exec on SSH tabs, shell on the others. Giving `shell` picks shell mode.
    #[serde(default)]
    pub mode: RunMode,
    /// The most output kept per stream, 1 to 8388608 bytes; `truncated` tells when more came.
    #[serde(default = "RunCommandParams::default_max_output_bytes")]
    #[schemars(range(min = 1, max = 8_388_608))]
    pub max_output_bytes: u64,
    /// Remove terminal escape sequences from the output.
    #[serde(default = "RunCommandParams::default_strip_ansi")]
    pub strip_ansi: bool,
    /// Shell mode settings; refused with `mode = "exec"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<ShellOptions>,
    /// A secret to type when the command asks for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_input: Option<SecretInput>,
}

impl RunCommandParams {
    /// `command` on `tab` with every default, giving up after `timeout`.
    pub fn new(tab: TabId, command: impl Into<String>, timeout: Duration) -> Self {
        Self {
            tab,
            command: command.into(),
            timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            mode: RunMode::default(),
            max_output_bytes: Self::default_max_output_bytes(),
            strip_ansi: true,
            shell: None,
            secret_input: None,
        }
    }

    fn default_max_output_bytes() -> u64 {
        RunCommandSpec::DEFAULT_OUTPUT_BYTES as u64
    }

    fn default_strip_ansi() -> bool {
        true
    }
}

/// What `tabs.run_command` runs, checked: the command, the mode asked for, the output limits
/// and the shell settings. `Debug` shows the command's length, never its text.
#[derive(Clone, PartialEq, Eq)]
pub struct RunCommandSpec {
    tab: TabId,
    command: String,
    mode: RunMode,
    max_output_bytes: usize,
    strip_ansi: bool,
    shell: Option<ShellOptions>,
    secret: Option<SecretTyping>,
}

impl RunCommandSpec {
    pub const MAX_COMMAND_BYTES: usize = 16 * 1024;
    pub const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
    pub const DEFAULT_OUTPUT_BYTES: usize = 1024 * 1024;
    pub const MIN_IDLE: Duration = Duration::from_millis(200);
    pub const MAX_IDLE: Duration = Duration::from_secs(60);
    pub const DEFAULT_IDLE: Duration = Duration::from_secs(1);

    fn new(params: &RunCommandParams) -> Result<Self, ApiError> {
        let command = &params.command;
        if command.is_empty() || command.len() > Self::MAX_COMMAND_BYTES {
            return Err(ApiError::invalid(format!(
                "the command must be 1 to {} bytes",
                Self::MAX_COMMAND_BYTES
            )));
        }
        if command.contains('\0') {
            return Err(ApiError::invalid("the command contains a NUL character"));
        }
        let max_output_bytes = usize::try_from(params.max_output_bytes)
            .ok()
            .filter(|bytes| (1..=Self::MAX_OUTPUT_BYTES).contains(bytes))
            .ok_or_else(|| {
                ApiError::invalid(format!(
                    "max_output_bytes must be between 1 and {}",
                    Self::MAX_OUTPUT_BYTES
                ))
            })?;
        if let Some(shell) = &params.shell {
            if params.mode == RunMode::Exec {
                return Err(ApiError::invalid(
                    "shell settings cannot be combined with mode `exec`",
                ));
            }
            Self::check_shell(shell)?;
        }
        let spec = Self {
            tab: params.tab,
            command: command.clone(),
            mode: params.mode,
            max_output_bytes,
            strip_ansi: params.strip_ansi,
            shell: params.shell.clone(),
            secret: None,
        };
        if let Some(mode) = spec.fixed_mode() {
            spec.check_resolved(mode)?;
        }
        Ok(spec)
    }

    fn check_shell(shell: &ShellOptions) -> Result<(), ApiError> {
        if shell.prompt.is_some() && shell.completion != ShellCompletion::Prompt {
            return Err(ApiError::invalid(
                "shell.prompt needs shell.completion `prompt`",
            ));
        }
        if let Some(prompt) = &shell.prompt {
            compile_regex("shell.prompt", prompt)?;
        }
        match shell.idle_ms {
            Some(_) if shell.completion != ShellCompletion::Idle => Err(ApiError::invalid(
                "shell.idle_ms needs shell.completion `idle`",
            )),
            Some(ms) if !(Self::MIN_IDLE..=Self::MAX_IDLE).contains(&Duration::from_millis(ms)) => {
                Err(ApiError::invalid(format!(
                    "shell.idle_ms must be between {} and {}",
                    Self::MIN_IDLE.as_millis(),
                    Self::MAX_IDLE.as_millis()
                )))
            }
            _ => Ok(()),
        }
    }

    /// Fails unless the spec can run in `mode`, the mode the host picked (for `auto`) or the one
    /// asked for: a mode other than the one asked for, and shell mode for a command with a line
    /// break or (with the marker) with an ending the marker breaks on, are `InvalidRequest`.
    /// The request checked this for a fixed mode; a host checks again after resolving `auto`.
    pub fn check_resolved(&self, mode: CommandMode) -> Result<(), ApiError> {
        if let Some(fixed) = self.fixed_mode()
            && fixed != mode
        {
            return Err(ApiError::invalid(format!(
                "the command asked for {} mode, not {}",
                fixed.as_str(),
                mode.as_str()
            )));
        }
        if mode == CommandMode::Exec {
            return Ok(());
        }
        if self.command.contains(['\r', '\n']) {
            return Err(ApiError::invalid(
                "a command typed into a shell must be a single line",
            ));
        }
        if self.completion() == ShellCompletion::Marker && !Self::marker_can_follow(&self.command) {
            return Err(ApiError::invalid(
                "the marker cannot follow this command: it has a `#` comment or an open quote, \
                 or ends in `&`, `|`, `;` or `\\`",
            ));
        }
        Ok(())
    }

    /// Whether a POSIX shell still runs the status line appended as `<command>; printf ...`:
    /// not when a comment swallows it, an open quote or a trailing `\` takes it in, or a
    /// trailing `&`, `|` or `;` makes the `;` a syntax error.
    fn marker_can_follow(command: &str) -> bool {
        let mut quote = None;
        let mut escaped = false;
        let mut word_start = true;
        for c in command.chars() {
            if escaped {
                escaped = false;
                word_start = false;
                continue;
            }
            match (quote, c) {
                (Some('\''), '\'') | (Some('"'), '"') => quote = None,
                (Some('"') | None, '\\') => escaped = true,
                (None, '\'' | '"') => quote = Some(c),
                (None, '#') if word_start => return false,
                _ => {}
            }
            word_start = quote.is_none() && (c.is_whitespace() || ";&|()".contains(c));
        }
        quote.is_none() && !escaped && !command.trim_end().ends_with(['&', '|', ';'])
    }

    pub fn tab(&self) -> TabId {
        self.tab
    }

    /// The command as given; never log it.
    pub fn command(&self) -> &str {
        &self.command
    }

    /// The mode as asked for, `auto` included.
    pub fn mode(&self) -> RunMode {
        self.mode
    }

    /// The mode the caller fixed: exec or shell as asked for, shell when shell settings were
    /// given with `auto`, and `None` for the host to pick.
    pub fn fixed_mode(&self) -> Option<CommandMode> {
        match (self.mode, &self.shell) {
            (RunMode::Exec, _) => Some(CommandMode::Exec),
            (RunMode::Shell, _) | (RunMode::Auto, Some(_)) => Some(CommandMode::Shell),
            (RunMode::Auto, None) => None,
        }
    }

    /// The most output bytes kept per stream.
    pub fn max_output_bytes(&self) -> usize {
        self.max_output_bytes
    }

    pub fn strip_ansi(&self) -> bool {
        self.strip_ansi
    }

    /// How shell mode tells the command finished; `prompt` when no shell settings were given.
    pub fn completion(&self) -> ShellCompletion {
        self.shell
            .as_ref()
            .map_or(ShellCompletion::Prompt, |shell| shell.completion)
    }

    /// The prompt regex that replaces the learned prompt, if one was given; it compiles under
    /// the wait-for size limit.
    pub fn prompt(&self) -> Option<&str> {
        self.shell
            .as_ref()
            .and_then(|shell| shell.prompt.as_deref())
    }

    /// The quiet time of the `idle` completion.
    pub fn idle(&self) -> Duration {
        self.shell
            .as_ref()
            .and_then(|shell| shell.idle_ms)
            .map_or(Self::DEFAULT_IDLE, Duration::from_millis)
    }

    /// The secret to type when the command asks for it: resolved by [`super::Api`] from the
    /// request's `secret_input` handle for the calling run, never present in a request a host
    /// did not get from the API.
    pub fn secret_input(&self) -> Option<&SecretTyping> {
        self.secret.as_ref()
    }

    #[must_use]
    pub(crate) fn with_secret(mut self, secret: SecretTyping) -> Self {
        self.secret = Some(secret);
        self
    }
}

impl fmt::Debug for RunCommandSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunCommandSpec")
            .field("tab", &self.tab)
            .field("command_bytes", &self.command.len())
            .field("mode", &self.mode)
            .field("max_output_bytes", &self.max_output_bytes)
            .field("strip_ansi", &self.strip_ansi)
            .field("shell", &self.shell)
            .field("secret_input", &self.secret)
            .finish()
    }
}

/// Runs a command on a terminal tab and returns what it printed. Like [`WaitForRequest`] the
/// timeout is mandatory: there is no constructor or wire form without one, and it is bounded
/// by [`MAX_WAIT`]. Built from [`RunCommandParams`] with `try_from`, which checks everything
/// that does not depend on the tab.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RunCommandParams", into = "RunCommandParams")]
pub struct RunCommandRequest {
    spec: RunCommandSpec,
    timeout: Duration,
    secret_input: Option<SecretInput>,
}

impl RunCommandRequest {
    pub fn spec(&self) -> &RunCommandSpec {
        &self.spec
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn secret_input(&self) -> Option<&SecretInput> {
        self.secret_input.as_ref()
    }

    pub fn into_parts(self) -> (RunCommandSpec, Duration, Option<SecretInput>) {
        (self.spec, self.timeout, self.secret_input)
    }
}

impl TryFrom<RunCommandParams> for RunCommandRequest {
    type Error = ApiError;

    fn try_from(params: RunCommandParams) -> Result<Self, Self::Error> {
        let timeout = Duration::from_millis(params.timeout_ms);
        if timeout.is_zero() || timeout > MAX_WAIT {
            return Err(ApiError::invalid(format!(
                "the run-command timeout must be between 1 ms and {} s",
                MAX_WAIT.as_secs()
            )));
        }
        if let Some(secret) = &params.secret_input {
            compile_regex("secret_input.prompt", &secret.prompt)?;
        }
        Ok(Self {
            spec: RunCommandSpec::new(&params)?,
            timeout,
            secret_input: params.secret_input,
        })
    }
}

impl From<RunCommandRequest> for RunCommandParams {
    fn from(request: RunCommandRequest) -> Self {
        let spec = request.spec;
        Self {
            tab: spec.tab,
            command: spec.command,
            timeout_ms: u64::try_from(request.timeout.as_millis()).unwrap_or(u64::MAX),
            mode: spec.mode,
            max_output_bytes: spec.max_output_bytes as u64,
            strip_ansi: spec.strip_ansi,
            shell: spec.shell,
            secret_input: request.secret_input,
        }
    }
}

impl JsonSchema for RunCommandRequest {
    fn schema_name() -> Cow<'static, str> {
        "RunCommandRequest".into()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        RunCommandParams::json_schema(generator)
    }
}

/// Compiles `pattern` under [`REGEX_SIZE_LIMIT`]; `what` names the field in the error.
fn compile_regex(what: &str, pattern: &str) -> Result<Regex, ApiError> {
    if pattern.is_empty() {
        return Err(ApiError::invalid(format!("{what} is empty")));
    }
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|err| ApiError::invalid(format!("invalid {what} regex: {err}")))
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
/// password use `ui.secret` or a `secret` form field, never this.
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

/// Asks for a secret such as a password in a masked field; takes the common `ui.*` fields (see
/// `ui.confirm`). The script gets a handle, never the text: Transitus keeps the secret in memory
/// for this run only and types it only as the `secret_input` of `tabs.run_command`. There is no
/// default, so an unattended run fails `unavailable`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretRequest {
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
    /// The field's label.
    #[serde(default)]
    pub label: Option<String>,
    /// Ask twice and accept only the same text both times.
    #[serde(default)]
    pub confirm: bool,
    /// Shortest answer in characters, 0 to `max_length` (default 1).
    #[serde(default)]
    pub min_length: Option<usize>,
    /// Longest answer in characters, 1 to 1024 (default 256).
    #[serde(default)]
    #[schemars(range(min = 1, max = 1024))]
    pub max_length: Option<usize>,
}

impl SecretRequest {
    /// What the typed secret must be.
    pub fn rules(&self) -> SecretRules {
        SecretRules {
            min_length: self.min_length.unwrap_or(1),
            max_length: self.max_length.unwrap_or(DEFAULT_SECRET_LENGTH),
        }
    }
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
/// field that has a value, in the field's type. A `secret` field's value is a secret handle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FormAnswer {
    /// False when the user dismissed the dialog.
    pub submitted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<BTreeMap<String, FormValue>>,
}

/// The answer to `ui.secret`; `handle` is present only when `submitted`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretAnswer {
    /// False when the user dismissed the dialog.
    pub submitted: bool,
    /// Stands for the typed secret in this run; pass it as `secret_input.handle` of
    /// `tabs.run_command`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<SecretHandle>,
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
    /// The calling run's own binding: its tab, whether it may act on every tab, whether a user is attending and its label. Needs no scope, as it reveals only the caller's own origin.
    RunInfo = "run.info", NoParams => RunInfo;
    /// Tells Transitus how far the calling run is and what it is doing, shown with the run. Needs no scope. Each call replaces the previous one. A caller that is not a Transitus run is accepted and nothing is shown. Text that holds a secret handle, a secret typed in this run or a script secret it read or wrote shows `<secret>` instead.
    SetProgress = "run.set_progress", SetProgressRequest => (), serial;
    /// Tells Transitus what the calling run found, shown with the run. Needs no scope. Each call replaces the previous one. A caller that is not a Transitus run is accepted and nothing is shown. Text that holds a secret handle, a secret typed in this run or a script secret it read or wrote shows `<secret>` instead.
    SetResult = "run.set_result", SetResultRequest => (), serial;
    /// Saved sessions, optionally only those directly in one folder.
    ListSessions = "sessions.list", ListSessionsRequest => Vec<Session>;
    /// One saved session, as stored: a setting the session leaves out inherits from its protocol profile and is absent here, and an explicit `"direct"`, `"none"` or `[]` is overridden to nothing.
    GetSession = "sessions.get", SessionRequest => Session;
    /// A saved session's settings as a connect resolves them: every unit taken from the session itself, its protocol profile or the default profile of its protocol, or the built-in baseline, with the layer each value came from. Credentials are vault ids, never secrets.
    GetEffectiveSession = "sessions.get_effective", SessionRequest => EffectiveSession;
    /// Saves a new session in an existing folder or at the top level; a setting left out inherits from the session's protocol profile, and a setting an admin policy locks cannot be turned on, directly or through the profile.
    CreateSession = "sessions.create", CreateSessionRequest => Session;
    /// Replaces a saved session; fields an admin policy locks must stay unchanged, directly or through the protocol profile, and `allow_cleartext_credential` cannot be turned on from a script.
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
    /// Profiles of one kind by id and name; the built-in profile of a protocol kind is listed too.
    ListProfiles = "profiles.list", ListProfilesRequest => Vec<ProfileSummary>;
    /// The default profile of a kind by id and name, or null while the kind has none. Only the button bar and the `protocol_*` kinds keep a default of their own; for a `protocol_*` kind it is the profile that sessions of that protocol inherit from when they name none. Color, highlight, keepalive and ssh_config profiles have no default of their own: it is a unit of the protocol default profiles, and asking for it fails with an error saying so.
    GetDefaultProfile = "profiles.get_default", GetDefaultProfileRequest => Option<ProfileSummary>;
    /// One saved profile in full; the built-in profile of a protocol kind is readable.
    GetProfile = "profiles.get", ProfileRequest => Profile;
    /// Saves a new profile; its name must be unused among the kind and its settings valid, as in the profile editor. A `protocol_*` profile may not turn on what an admin policy locks, make a session connect through itself or turn `allow_cleartext_credential` on.
    CreateProfile = "profiles.create", CreateProfileRequest => Profile;
    /// Replaces a saved profile under the same checks as creating one; a built-in profile is refused.
    UpdateProfile = "profiles.update", UpdateProfileRequest => Profile;
    /// Deletes a profile; while sessions use it a replacement or the default must be named, and they are pointed there first (to the default profile of the protocol for a `protocol_*` kind). A built-in profile is refused.
    DeleteProfile = "profiles.delete", DeleteProfileRequest => ProfileDeleted;
    /// Makes a profile the default of its kind, or leaves the kind without a default. Only the button bar and the `protocol_*` kinds have one; color, highlight, keepalive and ssh_config profiles fail with an error: their default is a unit of the protocol default profiles, which `profiles.update` of a `protocol_*` profile sets.
    SetDefaultProfile = "profiles.set_default", SetDefaultProfileRequest => ();
    /// Every open tab.
    ListTabs = "tabs.list", NoParams => Vec<TabInfo>;
    /// Disconnects a tab and leaves it open.
    Disconnect = "tabs.disconnect", TabRequest => ();
    /// Sends text to a terminal tab as if typed, or to a VNC tab as key presses (text that is not UTF-8 is refused). Characters with no VNC key are left out and counted in `skipped`; a terminal tab skips nothing.
    SendText = "tabs.send_text", SendTextRequest => SendResult;
    /// Sends named keys to a terminal tab, or to a VNC tab as key presses; what a VNC desktop has no key for is left out and counted in `skipped`.
    SendKeys = "tabs.send_keys", SendKeysRequest => SendResult;
    /// The visible screen of a terminal tab. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`.
    ReadScreen = "tabs.read_screen", TabRequest => ScreenText;
    /// The newest scrollback lines of a terminal tab, oldest first. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`.
    ReadScrollback = "tabs.read_scrollback", ReadScrollbackRequest => Vec<String>;
    /// A page of a terminal tab's text (the history, and the screen when asked) from an absolute row index, so a script continues where its last read ended and learns when rows were evicted in between. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`.
    ReadText = "tabs.read_text", ReadTextRequest => TextPage;
    /// Waits until a terminal tab shows a pattern, failing after the mandatory timeout. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`.
    WaitFor = "tabs.wait_for", WaitForRequest => WaitMatch;
    /// Runs a command on a terminal tab and returns what it printed, failing after the mandatory timeout: in exec mode on its own SSH channel, in shell mode typed into the tab. Remote display and file manager tabs are refused. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`.
    RunCommand = "tabs.run_command", RunCommandRequest => CommandOutput, serial;
    /// Sends text to several tabs at once (multi-session send); a VNC tab is typed as key presses, and one that cannot take the text is left out of the result.
    Broadcast = "broadcast.send", BroadcastRequest => BroadcastResult;
    /// Every button bar with its button labels.
    ListButtonBars = "button_bars.list", NoParams => Vec<ButtonBarSummary>;
    /// Runs one button of a bar against a tab, as a click does. The first chunk is written at once, also while a dialog is open; delayed sends after it wait for the dialog to close.
    InvokeButton = "button_bars.invoke", InvokeButtonRequest => ();
    /// Vault entries by id; an in-app script also gets the user name of the entries its manifest `vault` list names while the vault is unlocked. No password is ever returned.
    ListVault = "vault.list", NoParams => Vec<VaultRef>;
    /// Looks up vault entries by label without unlocking the vault: for each label (exact, case-sensitive after trimming) the id of the one entry that has it, or `id` null with a `reason` of `missing`, `ambiguous` (several entries share the label) or `unavailable` (the vault was not unlocked since the app started, or there is none). Labels are read when the vault is unlocked, so a rename made by another process shows after the next unlock. Only the labels asked for are answered; no list of labels, user name or secret is returned.
    FindVault = "vault.find", FindVaultRequest => VaultMatches;
    /// Replaces the tags of a vault entry, the tags that pick the credential of a session that names none. Needs the `credentials:write` scope, which no other scope includes: a tag can make such a session sign in with this entry. The tags follow the rules of the session editor; an empty list is refused, `vault.clear_tags` removes them. Only the tags change: the secret, label and user name stay as they are and never come back. The vault must be unlocked: a locked vault is `unavailable` (an attended run in the app asks to unlock it first, a headless run unlocks with the unattended key), an id no entry has is `not_found`.
    SetVaultTags = "vault.set_tags", SetVaultTagsRequest => VaultTags, serial;
    /// Removes every tag of a vault entry, under the checks of `vault.set_tags` with the `credentials:write` scope.
    ClearVaultTags = "vault.clear_tags", VaultEntryRequest => VaultTags, serial;
    /// The value of a script secret, a value the user stored in the vault for scripts (such as an API token). Needs the `secrets:read` scope, the name listed under the `secrets` key of the script's manifest, and the script on the secret's allowed scripts (Credentials > Script secrets), checked in that order; a script without the scope learns nothing about which secrets exist. A caller that is not a script run is refused, and so is every call while an admin policy forbids script secrets. A locked vault is `unavailable` (an attended run in the app asks to unlock it first), a name no secret has is `not_found`. The run's progress and result show `<secret>` instead of the value, and so does output the app or a headless `transitus-cli` run captures; a run forwarded by `transitus-cli` to the running app cannot hide it in its own output, so never print it.
    GetScriptSecret = "secrets.get", GetScriptSecretRequest => ScriptSecretAnswer;
    /// Creates or replaces the value of a script secret, under the checks of `secrets.get` with the `secrets:write` scope. A new secret allows only the writing script; an existing one is replaced only when its allowed scripts name the writing script, and its allowed scripts never change. Scripts cannot list, rename or delete script secrets.
    SetScriptSecret = "secrets.set", SetScriptSecretRequest => ScriptSecretSaved, serial;
    /// Writes an encrypted export file of the saved configuration, the file the Export window and `transitus-cli export` write, with the passphrase given as a secret handle. Needs the `export:write` scope. Credentials are never included; `import.apply` reads the file back. The path is absolute; a Lua or JavaScript script needs it inside its `filesystem` capability, and an existing file is replaced only with `force`. Categories left out or empty mean all of them; items an exported item uses come along.
    WriteExport = "export.write", ExportWriteRequest => ExportWritten;
    /// Reads an encrypted export file, with the passphrase given as a secret handle, and says what importing it would do; with `mode` `apply` it imports it. Needs the `import:write` scope, for a preview too. A preview (the default) writes nothing. An apply always asks the user to confirm in a Transitus dialog listing the counts, the conflicts and, with `apply_settings`, the settings and script settings it changes; holding the scope does not skip it, an unattended run is refused, and Cancel fails with `cancelled` and writes nothing. A headless `transitus-cli run-script` applies only when started with `--allow-import` and is refused (`permission_denied`) without it. Credentials, credential links and credential sources in the file are never imported; settings an administrator manages never change and are listed in `locked`. The write is all or nothing. The path is absolute; a Lua or JavaScript script needs it inside its `filesystem` capability. Categories left out or empty mean all of them.
    ImportApply = "import.apply", ImportApplyRequest => ImportReport, serial;
    /// The port forwards running on a connected SSH tab, oldest first. Needs the `tabs:forward` scope. SSH tabs only; any other tab fails with `invalid_request`.
    Forwards = "tabs.forwards", TabRequest => Vec<ForwardInfo>;
    /// Starts a port forward on a connected SSH tab and returns it with the port it got. Needs the `tabs:forward` scope. The forward lasts for the tab's current connection only: it is not saved to the session and a reconnect starts the saved forwards again. The administrator policy applies as for a saved forward (forwarding switched off, binds beyond loopback forbidden), at most 32 forwards run per session, and a SOCKS forward with a login reads it from the vault password entry its `credential` names, which must be unlocked. A held tab refuses it with `tab_busy`.
    AddForward = "tabs.add_forward", AddForwardRequest => ForwardInfo;
    /// Stops a port forward of a connected SSH tab by the id `tabs.forwards` or `tabs.add_forward` returned. Needs the `tabs:forward` scope. A held tab refuses it with `tab_busy`.
    RemoveForward = "tabs.remove_forward", RemoveForwardRequest => ();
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
    /// Asks the user for a password or other secret in a masked field and returns a handle that stands for it in this run; the script never gets the text. An unattended run fails.
    Secret = "ui.secret", SecretRequest => SecretAnswer, serial;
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

    /// The tabs this request acts on, which a bound run's [`super::TabAccess`] is checked
    /// against. Exhaustive on purpose: a new method does not compile until it is classified
    /// here. Listing tabs and saved sessions is metadata; `sessions.connect` opens a tab but
    /// acts on none, and the tab it opens is not added to a run's binding.
    pub fn tab_targets(&self) -> TabTargets {
        use Request as R;
        match self {
            R::Version(_)
            | R::RunInfo(_)
            | R::SetProgress(_)
            | R::SetResult(_)
            | R::ListSessions(_)
            | R::GetSession(_)
            | R::GetEffectiveSession(_)
            | R::CreateSession(_)
            | R::UpdateSession(_)
            | R::MoveSession(_)
            | R::DeleteSession(_)
            | R::Connect(_)
            | R::ListFolders(_)
            | R::CreateFolder(_)
            | R::RenameFolder(_)
            | R::MoveFolder(_)
            | R::DeleteFolder(_)
            | R::ListProfiles(_)
            | R::GetDefaultProfile(_)
            | R::GetProfile(_)
            | R::CreateProfile(_)
            | R::UpdateProfile(_)
            | R::DeleteProfile(_)
            | R::SetDefaultProfile(_)
            | R::ListTabs(_)
            | R::ListButtonBars(_)
            | R::ListVault(_)
            | R::FindVault(_)
            | R::SetVaultTags(_)
            | R::ClearVaultTags(_)
            | R::GetScriptSecret(_)
            | R::SetScriptSecret(_)
            | R::WriteExport(_)
            | R::ImportApply(_) => TabTargets::None,
            R::Forwards(p) => TabTargets::One(p.tab),
            R::AddForward(p) => TabTargets::One(p.tab),
            R::RemoveForward(p) => TabTargets::One(p.tab),
            R::Disconnect(p) | R::ReadScreen(p) => TabTargets::One(p.tab),
            R::SendText(p) => TabTargets::One(p.tab),
            R::SendKeys(p) => TabTargets::One(p.tab),
            R::ReadScrollback(p) => TabTargets::One(p.tab),
            R::ReadText(p) => TabTargets::One(p.tab),
            R::WaitFor(p) => TabTargets::One(p.tab()),
            R::RunCommand(p) => TabTargets::One(p.spec().tab()),
            R::InvokeButton(p) => TabTargets::One(p.tab),
            R::Broadcast(p) => match &p.target {
                BroadcastTarget::Tabs { tabs } => TabTargets::Many(tabs.clone()),
                BroadcastTarget::CurrentTab
                | BroadcastTarget::AllTabsInWindow
                | BroadcastTarget::AllTilesInView
                | BroadcastTarget::Group { .. } => TabTargets::Dynamic,
            },
            R::Confirm(ConfirmRequest { tab, .. })
            | R::Select(SelectRequest { tab, .. })
            | R::Choose(ChooseRequest { tab, .. })
            | R::Checklist(ChecklistRequest { tab, .. })
            | R::Input(InputRequest { tab, .. })
            | R::Form(FormRequest { tab, .. })
            | R::Secret(SecretRequest { tab, .. }) => tab.map_or(TabTargets::None, TabTargets::One),
        }
    }

    /// The same request with `tab` filled in where a `ui.*` question names no tab, so a bound
    /// run's dialogs open in the window of its tab. Every other request is unchanged.
    #[must_use]
    pub fn with_default_tab(mut self, bound: TabId) -> Self {
        use Request as R;
        if let R::Confirm(ConfirmRequest { tab, .. })
        | R::Select(SelectRequest { tab, .. })
        | R::Choose(ChooseRequest { tab, .. })
        | R::Checklist(ChecklistRequest { tab, .. })
        | R::Input(InputRequest { tab, .. })
        | R::Form(FormRequest { tab, .. })
        | R::Secret(SecretRequest { tab, .. }) = &mut self
        {
            tab.get_or_insert(bound);
        }
        self
    }
}

/// The tabs one request acts on ([`Request::tab_targets`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TabTargets {
    /// No tab: metadata, the store, or a question shown in no particular tab's window.
    None,
    One(TabId),
    /// The tabs a request lists.
    Many(Vec<TabId>),
    /// Tabs resolved when the request runs (the current tab, a window, a group), so a bound
    /// run cannot know them in advance.
    Dynamic,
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
mod tests;
