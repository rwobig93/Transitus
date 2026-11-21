use std::borrow::Cow;
use std::fmt;
use std::time::Duration;

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize};

use crate::api::error::ApiError;
use crate::api::model::{CommandMode, TabId};
use crate::api::ui::{SecretHandle, SecretValue};

use super::*;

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
