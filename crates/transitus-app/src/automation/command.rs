//! `tabs.run_command` in the GUI: [`CommandRun`] is one call of [`GuiHost`](super::GuiHost)'s
//! `run_command`, running on the caller's runtime and asking the UI thread only for what lives
//! there.
//!
//! - The UI thread classifies the tab first ([`HostCall::CommandTarget`]); `auto` picks exec on
//!   SSH tabs and shell on Telnet, serial and local shell tabs.
//! - Exec mode runs the command on its own SSH exec channel through the tab's
//!   [`ExecCapture`], here, off the UI thread; nothing is typed into the tab. A secret is the
//!   command's stdin.
//! - Shell mode types the command into the tab ([`HostCall::CaptureStart`]) and polls the
//!   capture slot of the tab's session ([`HostCall::CaptureStatus`]), which types the secret
//!   once its question shows. Dropping the call (cancel, timeout) removes the slot
//!   ([`HostCall::CaptureCancel`]).
//!
//! The command, its output and the secret are never logged: each run writes one INFO line with
//! the script, the tab, the mode, how it ended and the output sizes. A secret the remote printed
//! back is replaced by `<secret>` in the output.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use regex_automata::meta::Regex;
use tokio::sync::mpsc;
use transitus_script::api::{
    self, ApiError, CallOrigin, CommandMode, CommandOutput, CompletedBy, ErrorKind, RunCommandSpec,
    ShellCompletion,
};
use transitus_ssh::error::SshError;
use transitus_ssh::exec::{ExecCapture, ExecLimits};
use transitus_term::plain_text::{PlainLimits, PlainText};
use transitus_term::shell_capture::{
    self, CaptureError, CaptureSpec, Completed, Completion, ShellCapture,
};
use zeroize::Zeroizing;

use super::Event;
use super::host::{Answer, HostCall, Live, ask_ui};
use crate::session::command::{CaptureEnd, CaptureRefusal, CommandCapture, PendingSecret};
use crate::session::status_bar::Protocol;

/// How often a shell-mode run looks at its capture.
const CAPTURE_POLL: Duration = Duration::from_millis(50);
/// The exec run's own bound; the API's mandatory timeout ends the call well before it.
const EXEC_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
/// Stands in for a typed secret the remote printed back.
const SECRET_MARK: &str = "<secret>";
/// The size limit the API validated the regexes under.
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// What `tabs.run_command` needs to know of a terminal tab before it picks a mode.
#[derive(Clone, Debug)]
pub struct CommandTarget {
    ssh: bool,
    connected: bool,
    /// The exec helper of a connected SSH tab.
    exec: Option<Arc<ExecCapture>>,
}

/// A shell-mode command for the UI thread to type into `tab` and capture as `id`. `Debug`
/// shows neither the command nor the secret.
#[derive(Clone)]
pub struct CaptureStart {
    pub id: u64,
    pub tab: api::TabId,
    spec: CaptureSpec,
    nonce: [u8; 8],
    secret: Option<PendingSecret>,
    pub reply: Answer<()>,
}

impl fmt::Debug for CaptureStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptureStart")
            .field("id", &self.id)
            .field("tab", &self.tab)
            .field("command_bytes", &self.spec.command.len())
            .field("secret", &self.secret)
            .finish_non_exhaustive()
    }
}

impl Live<'_> {
    /// Classifies `tab` for a run: remote display and file manager tabs are `InvalidRequest`.
    pub fn command_target(&mut self, tab: api::TabId) -> Result<CommandTarget, ApiError> {
        let id = self.terminal(tab)?;
        let ssh = self
            .sessions
            .spec(id)
            .is_some_and(|spec| spec.protocol() == Protocol::Ssh);
        let connected = self.sessions.is_connected(id);
        let exec = (ssh && connected)
            .then(|| self.sessions.exec_capture(id))
            .flatten();
        Ok(CommandTarget {
            ssh,
            connected,
            exec,
        })
    }

    /// Types the command of `start` into its tab and installs the tab's capture slot. The
    /// prompt is learned from the cursor row as it reads now.
    pub fn capture_start(&mut self, start: CaptureStart) -> Result<(), ApiError> {
        let id = self.terminal(start.tab)?;
        // A busy tab is refused as busy whatever its grid shows: the row the grid would teach
        // a prompt from is the running command's output, not a prompt.
        self.sessions
            .check_capture_free(id)
            .map_err(capture_refusal)?;
        let row = self.cursor_row(start.tab)?;
        let (machine, typed) = ShellCapture::start(start.spec, &row, start.nonce, Instant::now())
            .map_err(|err| match err {
            CaptureError::NoPrompt => ApiError::new(
                ErrorKind::Unavailable,
                "no prompt to learn on the cursor row; give shell.prompt or another completion",
            ),
            CaptureError::NewlineInMarkerCommand => {
                ApiError::invalid("a command typed into a shell must be a single line")
            }
        })?;
        let capture = CommandCapture::new(start.id, machine, &row, &typed, start.secret);
        self.sessions
            .start_capture(id, capture, &typed)
            .map_err(capture_refusal)
    }

    /// Looks at capture `id` of `tab`: its output once the command finished.
    pub fn capture_status(
        &mut self,
        tab: api::TabId,
        id: u64,
    ) -> Result<Option<Completed>, ApiError> {
        let open = self.open_tab(tab).ok_or_else(|| tab_closed(tab))?;
        self.sessions
            .poll_capture(open, id, Instant::now())
            .map_err(|end| match end {
                CaptureEnd::TabGone => tab_closed(tab),
                CaptureEnd::ConnectionLost => {
                    ApiError::new(ErrorKind::Unavailable, "the connection was lost")
                }
                CaptureEnd::SecretRefused => ApiError::denied(
                    "the program asked for the secret again, so it was not accepted",
                ),
            })
    }

    /// Removes capture `id` of `tab` if it still runs.
    pub fn capture_cancel(&mut self, tab: api::TabId, id: u64) {
        if let Some(open) = self.open_tab(tab) {
            self.sessions.cancel_capture(open, id);
        }
    }

    /// The text of the cursor's row left of the cursor.
    fn cursor_row(&self, tab: api::TabId) -> Result<String, ApiError> {
        let grid = self.terminal_of(tab)?.parser().grid();
        let cursor = grid.cursor();
        let mut row = String::new();
        if let Some(line) = grid.row(cursor.row) {
            line.push_text(0, cursor.col, &mut row);
        }
        Ok(row)
    }
}

fn capture_refusal(refusal: CaptureRefusal) -> ApiError {
    match refusal {
        CaptureRefusal::NoTab | CaptureRefusal::NotConnected => not_connected(),
        CaptureRefusal::Busy => ApiError::new(
            ErrorKind::Unavailable,
            "another command is already running on this tab",
        ),
        CaptureRefusal::InputFull => {
            ApiError::new(ErrorKind::Unavailable, "the tab's input is full")
        }
    }
}

fn not_connected() -> ApiError {
    ApiError::new(ErrorKind::Unavailable, "the tab is not connected")
}

fn tab_closed(tab: api::TabId) -> ApiError {
    ApiError::not_found(format!("no tab {}", tab.0))
}

/// One `tabs.run_command` call of a [`GuiHost`](super::GuiHost), see the module docs.
pub struct CommandRun {
    calls: mpsc::UnboundedSender<Event>,
    /// The id of its shell-mode capture, unique in the host.
    capture: u64,
    origin: CallOrigin,
    spec: RunCommandSpec,
}

impl CommandRun {
    pub fn new(
        calls: mpsc::UnboundedSender<Event>,
        capture: u64,
        origin: CallOrigin,
        spec: RunCommandSpec,
    ) -> Self {
        Self {
            calls,
            capture,
            origin,
            spec,
        }
    }

    /// Runs the command and writes the run's log line, however the run ends.
    pub async fn run(self) -> Result<CommandOutput, ApiError> {
        let mut record = RunRecord {
            script: self.origin.label().to_owned(),
            tab: self.spec.tab().0,
            mode: None,
            outcome: None,
        };
        let result = self.execute(&mut record).await;
        record.outcome = Some(match &result {
            Ok(output) => Ok((
                output.completed_by,
                output.stdout.len(),
                output.stderr.len(),
            )),
            Err(err) => Err(err.kind),
        });
        result
    }

    async fn execute(&self, record: &mut RunRecord) -> Result<CommandOutput, ApiError> {
        let tab = self.spec.tab();
        let target = ask_ui(&self.calls, move |reply| {
            HostCall::CommandTarget(tab, reply)
        })
        .await?;
        let mode = self.spec.fixed_mode().unwrap_or(if target.ssh {
            CommandMode::Exec
        } else {
            CommandMode::Shell
        });
        record.mode = Some(mode);
        if mode == CommandMode::Exec && !target.ssh {
            return Err(ApiError::invalid("exec needs an SSH tab"));
        }
        self.spec.check_resolved(mode)?;
        if !target.connected {
            return Err(not_connected());
        }
        let output = match mode {
            CommandMode::Exec => {
                let exec = target.exec.ok_or_else(not_connected)?;
                self.exec(&exec).await?
            }
            CommandMode::Shell => self.shell().await?,
        };
        Ok(self.scrubbed(output))
    }

    async fn exec(&self, exec: &ExecCapture) -> Result<CommandOutput, ApiError> {
        let input = self.spec.secret_input().map(|secret| {
            let value = secret.value().expose_secret().as_bytes();
            let mut input = Zeroizing::new(Vec::with_capacity(value.len() + 1));
            input.extend_from_slice(value);
            input.push(b'\n');
            input
        });
        let limits = ExecLimits {
            timeout: EXEC_TIMEOUT,
            max_stdout: self.spec.max_output_bytes(),
            max_stderr: self.spec.max_output_bytes(),
        };
        let output = exec
            .run(
                self.spec.command(),
                input.as_ref().map(|input| input.as_slice()),
                limits,
            )
            .await
            .map_err(|err| match err {
                SshError::ChannelRequestRefused(_) => ApiError::new(
                    ErrorKind::Unavailable,
                    "the server refused the exec request; use mode shell",
                ),
                SshError::ExecBusy => ApiError::new(
                    ErrorKind::Unavailable,
                    "too many commands running on this tab",
                ),
                SshError::ChannelClosed | SshError::Closed => {
                    ApiError::new(ErrorKind::Unavailable, "the connection was lost")
                }
                other => ApiError::new(
                    ErrorKind::Unavailable,
                    format!("the command could not run: {other}"),
                ),
            })?;
        Ok(CommandOutput {
            mode: CommandMode::Exec,
            stdout: self.text(&output.stdout),
            stderr: self.text(&output.stderr),
            exit_status: output
                .exit_status
                .and_then(|status| i32::try_from(status).ok()),
            signal: output.signal.clone(),
            truncated: output.truncated,
            completed_by: CompletedBy::Exit,
        })
    }

    /// Exec output as text: lossy UTF-8, without escape sequences when the call asked.
    fn text(&self, bytes: &[u8]) -> String {
        if !self.spec.strip_ansi() {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut plain = PlainText::new(PlainLimits {
            max_total: usize::MAX,
            ..PlainLimits::default()
        });
        plain.feed(bytes);
        plain.finish()
    }

    async fn shell(&self) -> Result<CommandOutput, ApiError> {
        let tab = self.spec.tab();
        let id = self.capture;
        let spec = self.capture_spec()?;
        let secret = self
            .spec
            .secret_input()
            .map(|secret| {
                Ok::<_, ApiError>(PendingSecret::new(
                    compile("secret_input.prompt", secret.prompt())?,
                    secret.value().clone(),
                ))
            })
            .transpose()?;
        let nonce = Self::nonce();
        // From here on, dropping the call (cancel, timeout) takes the capture away.
        let _cancel = CancelCapture {
            calls: &self.calls,
            tab,
            id,
        };
        ask_ui(&self.calls, move |reply| {
            HostCall::CaptureStart(Box::new(CaptureStart {
                id,
                tab,
                spec,
                nonce,
                secret,
                reply,
            }))
        })
        .await?;
        loop {
            tokio::time::sleep(CAPTURE_POLL).await;
            let status = ask_ui(&self.calls, move |reply| {
                HostCall::CaptureStatus(tab, id, reply)
            })
            .await?;
            if let Some(done) = status {
                return Ok(CommandOutput {
                    mode: CommandMode::Shell,
                    stdout: done.stdout,
                    stderr: String::new(),
                    exit_status: done.exit_status,
                    signal: None,
                    truncated: done.truncated,
                    completed_by: match done.by {
                        shell_capture::CompletedBy::Marker => CompletedBy::Marker,
                        shell_capture::CompletedBy::Prompt => CompletedBy::Prompt,
                        shell_capture::CompletedBy::Idle => CompletedBy::Idle,
                    },
                });
            }
        }
    }

    fn capture_spec(&self) -> Result<CaptureSpec, ApiError> {
        let completion = match self.spec.completion() {
            ShellCompletion::Prompt => Completion::Prompt {
                regex: self
                    .spec
                    .prompt()
                    .map(|prompt| compile("shell.prompt", prompt))
                    .transpose()?,
            },
            ShellCompletion::Marker => Completion::Marker,
            ShellCompletion::Idle => Completion::Idle {
                idle: self.spec.idle(),
            },
        };
        Ok(CaptureSpec {
            command: self.spec.command().to_owned(),
            completion,
            max_bytes: self.spec.max_output_bytes(),
            strip_ansi: self.spec.strip_ansi(),
        })
    }

    /// The marker's nonce: the first bytes of a random (v4) UUID.
    fn nonce() -> [u8; 8] {
        let mut nonce = [0; 8];
        nonce.copy_from_slice(&uuid::Uuid::new_v4().as_bytes()[..8]);
        nonce
    }

    /// `output` with every exact occurrence of the typed secret replaced by `<secret>`.
    fn scrubbed(&self, mut output: CommandOutput) -> CommandOutput {
        if let Some(secret) = self.spec.secret_input() {
            let value = secret.value().expose_secret();
            if !value.is_empty() {
                for text in [&mut output.stdout, &mut output.stderr] {
                    if text.contains(value) {
                        *text = text.replace(value, SECRET_MARK);
                    }
                }
            }
        }
        output
    }
}

/// Compiles a regex the API validated with the `regex` crate, under the same syntax and size
/// limit.
fn compile(what: &str, pattern: &str) -> Result<Regex, ApiError> {
    Regex::builder()
        .configure(Regex::config().nfa_size_limit(Some(REGEX_SIZE_LIMIT)))
        .build(pattern)
        .map_err(|err| ApiError::invalid(format!("invalid {what} regex: {err}")))
}

/// Takes a shell-mode capture away when the call that started it is dropped.
struct CancelCapture<'a> {
    calls: &'a mpsc::UnboundedSender<Event>,
    tab: api::TabId,
    id: u64,
}

impl Drop for CancelCapture<'_> {
    fn drop(&mut self) {
        let _ = self
            .calls
            .send(Event::Host(HostCall::CaptureCancel(self.tab, self.id)));
    }
}

/// The one log line of a run, written when the run ends however it ends (a dropped call
/// included). It never holds the command, the output or a secret.
struct RunRecord {
    script: String,
    tab: u64,
    mode: Option<CommandMode>,
    /// How the command ended and its output sizes, or the error's kind; `None` while running.
    outcome: Option<Result<(CompletedBy, usize, usize), ErrorKind>>,
}

impl Drop for RunRecord {
    fn drop(&mut self) {
        let mode = self.mode.map_or("unresolved", CommandMode::as_str);
        let (script, tab) = (self.script.as_str(), self.tab);
        match self.outcome {
            Some(Ok((completed_by, stdout_bytes, stderr_bytes))) => tracing::info!(
                script,
                tab,
                mode,
                ?completed_by,
                stdout_bytes,
                stderr_bytes,
                "a script ran a command on a tab"
            ),
            Some(Err(error)) => tracing::info!(
                script,
                tab,
                mode,
                ?error,
                "a script's command on a tab failed"
            ),
            None => tracing::info!(
                script,
                tab,
                mode,
                "a script stopped waiting for its command on a tab"
            ),
        }
    }
}
