//! [`ScpShellFs`]: the file system of a server that has SCP but no SFTP, read and changed with
//! POSIX shell commands on exec channels of the same connection, so a file browser lists and
//! changes it as it does over SFTP while the bytes still move over SCP ([`ScpBackend`]).
//!
//! | [`RemoteFs`] method | command |
//! |---|---|
//! | `canonicalize` (folders) | `cd -- <path> && pwd -P` |
//! | `list`, `stat` | `ls -lAn` in the best form the server's `ls` takes ([`parse`]) |
//! | `create_dir` | `mkdir -- <path>` |
//! | `remove_file`, `remove_dir` | `rm -- <path>`, `rmdir -- <path>` |
//! | `rename` | `mv -- <from> <to>`, unless something is at `<to>` |
//! | `set_permissions` | `chmod -- <octal> <path>` |
//! | `open_read`, `open_write` | refused: transfers go through the queue |
//!
//! # Hardening
//!
//! - Nothing is sent before the server's shell answered the probe like a POSIX shell
//!   ([`RemoteShell::PROBE`], asked once per connection and shared with [`ScpBackend`]); any
//!   other answer, or none, refuses every method without sending its command.
//! - Every path is one single-quoted word ([`RemoteShell::quote`]: no control characters, at
//!   most 4096 bytes, `./` before a relative path that starts with `-`) after the `--` that
//!   ends the options. No command has a recursive or forced flag, and `rename` refuses an
//!   existing target the way SFTP v3 does, in the same command line as the `mv`.
//! - Output is bounded (16 MiB for a listing, 8 KiB otherwise), every command has a timeout,
//!   and the listing parser skips any entry whose name it cannot read without guessing.
//! - Server text in errors is cleaned of control characters and shortened.
//!
//! `LC_ALL=C` makes the messages and the `ls` format predictable, and `TZ=UTC0` makes listed
//! times UTC.

mod parse;

use std::borrow::Cow;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::AsyncReadExt;
use tokio::sync::OnceCell;

use self::parse::{LsEntry, LsKind, LsStyle, MAX_LS_ENTRIES, parse_ls, parse_stat};
use super::shell::ShellCheck;
use super::wire::RemoteShell;
use super::{RemoteExit, ScpConnector, ScpPipe, hang_up, wait_exit};
use crate::BoxFuture;
use crate::sftp::mode::MODE_MASK;
use crate::sftp::{
    EntryKind, FileEntry, FsAbilities, RemoteFs, RemoteRead, RemoteWrite, SftpError, WriteMode,
};
use crate::transfer::TransferError;
use crate::transfer::paths::{display_safe, remote_file_name};

/// How long one command may take, from opening its channel to its exit report.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
/// Bytes of a listing read; a larger one is refused rather than shown in part.
const LIST_OUTPUT_LIMIT: usize = 16 * 1024 * 1024;
/// Bytes read of every other command's output.
const SHORT_OUTPUT_LIMIT: usize = 8 * 1024;
/// Characters of the server's error text kept in an error.
const MAX_DETAIL_CHARS: usize = 300;
/// Starts every command line.
pub(super) const PREFIX: &str = "export LC_ALL=C; ";
/// What the rename command prints instead of moving when its target exists.
pub(super) const EXISTS_MARK: &str = "transitus:exists";

/// Why a server cannot be browsed over its shell.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ShellFsUnavailable {
    /// The shell did not answer the probe like a POSIX shell (no shell, Windows, a device).
    #[error("the server's shell is not a POSIX shell")]
    NotPosix,
    /// The check for the commands could not run.
    #[error("the server did not run the command check: {0}")]
    CheckFailed(String),
    /// The shell has no `ls`.
    #[error("the server has no ls command")]
    NoLs,
    /// No form of `ls` listed the home folder.
    #[error("the server's ls cannot list a folder: {0}")]
    LsUnusable(String),
}

/// A [`RemoteFs`] over POSIX shell commands for an SCP session. See the [module docs](self).
pub struct ScpShellFs {
    connector: Arc<dyn ScpConnector>,
    shell: ShellCheck,
    /// The `ls` form that works on this server, once one has.
    style: Mutex<Option<LsStyle>>,
    checked: OnceCell<Result<FsAbilities, ShellFsUnavailable>>,
}

impl fmt::Debug for ScpShellFs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScpShellFs")
            .field("style", &self.remembered_style())
            .field("checked", &self.checked.get())
            .finish_non_exhaustive()
    }
}

impl ScpShellFs {
    /// Prints which of the programs the methods run the shell has, one name per line (the
    /// shell's own `cd`, `pwd` and `test` are always there), and ends with status 0.
    pub const TOOLS_PROBE: &str = "for c in ls mkdir rmdir rm mv chmod ; do if command -v \"$c\" >/dev/null 2>&1 ; then echo \"$c\" ; fi ; done";

    /// A file system whose commands all run through `connector`, which must start them on one
    /// connection.
    pub fn new(connector: Arc<dyn ScpConnector>) -> Self {
        Self::sharing(connector, ShellCheck::default())
    }

    /// One that shares the shell check of the backend on the same connection.
    pub(super) fn sharing(connector: Arc<dyn ScpConnector>, shell: ShellCheck) -> Self {
        Self {
            connector,
            shell,
            style: Mutex::new(None),
            checked: OnceCell::new(),
        }
    }

    /// Whether the server can be browsed this way, and which changes it can make: the shell is
    /// POSIX, it has `ls`, and one form of `ls` lists the home folder. Asked once; later calls
    /// give the same answer, unless the server gave none about its shell.
    pub async fn check(&self) -> Result<FsAbilities, ShellFsUnavailable> {
        let checked = self.checked.get_or_try_init(|| async {
            match self.shell.shell(self.connector.as_ref()).await {
                Ok(RemoteShell::Posix) => Ok(self.examine().await),
                Ok(RemoteShell::Other) => Ok(Err(ShellFsUnavailable::NotPosix)),
                Err(err) => Err(ShellFsUnavailable::CheckFailed(err.to_string())),
            }
        });
        checked.await?.clone()
    }

    async fn examine(&self) -> Result<FsAbilities, ShellFsUnavailable> {
        let ran = self
            .run(Self::TOOLS_PROBE, SHORT_OUTPUT_LIMIT)
            .await
            .map_err(|err| ShellFsUnavailable::CheckFailed(err.to_string()))?;
        let found = String::from_utf8_lossy(&ran.stdout);
        let has = |tool: &str| found.lines().any(|line| line == tool);
        if !ran.succeeded() {
            return Err(ShellFsUnavailable::CheckFailed(ran.describe()));
        }
        if !has("ls") {
            return Err(ShellFsUnavailable::NoLs);
        }
        match self.list(".").await {
            // The `ls` works; the home folder is just not readable.
            Ok(_) | Err(SftpError::NotFound(_) | SftpError::PermissionDenied(_)) => {}
            Err(err) => return Err(ShellFsUnavailable::LsUnusable(err.to_string())),
        }
        Ok(FsAbilities {
            create_dir: has("mkdir"),
            rename: has("mv"),
            remove: has("rm") && has("rmdir"),
            set_permissions: has("chmod"),
        })
    }

    fn remembered_style(&self) -> Option<LsStyle> {
        *self.style.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn remember_style(&self, style: LsStyle) {
        *self.style.lock().unwrap_or_else(PoisonError::into_inner) = Some(style);
    }

    /// Refuses unless the server's shell is POSIX (asking it the first time).
    async fn posix(&self) -> Result<(), SftpError> {
        match self.shell.shell(self.connector.as_ref()).await {
            Ok(RemoteShell::Posix) => Ok(()),
            Ok(RemoteShell::Other) => Err(SftpError::Protocol(format!(
                "{}, so files cannot be listed or changed over SCP",
                ShellFsUnavailable::NotPosix
            ))),
            Err(err) => Err(SftpError::Protocol(err.to_string())),
        }
    }

    /// Runs `command` and reads at most `limit` bytes of its stdout.
    async fn run(&self, command: &str, limit: usize) -> Result<Ran, SftpError> {
        let ran = run_command(self.connector.as_ref(), command, limit);
        tokio::time::timeout(COMMAND_TIMEOUT, ran)
            .await
            .map_err(|_| {
                SftpError::Protocol(format!(
                    "the server did not finish a command within {} seconds",
                    COMMAND_TIMEOUT.as_secs()
                ))
            })?
    }

    /// Runs a command that changes `path` and prints nothing.
    async fn change(
        &self,
        what: &'static str,
        command: String,
        path: &str,
    ) -> Result<(), SftpError> {
        let ran = self.run(&command, SHORT_OUTPUT_LIMIT).await?;
        if ran.succeeded() {
            Ok(())
        } else {
            Err(ran.failure(what, path))
        }
    }

    /// Runs `ls` with `options(style)` on `quoted`, in the remembered form or, the first time,
    /// in each form until one is taken: one that succeeds, or fails over the path rather than
    /// the options.
    async fn ls(
        &self,
        options: fn(LsStyle) -> &'static str,
        quoted: &str,
        limit: usize,
    ) -> Result<(LsStyle, Ran), SftpError> {
        let line = |style| format!("{PREFIX}TZ=UTC0 ls {} -- {quoted}", options(style));
        if let Some(style) = self.remembered_style() {
            return Ok((style, self.run(&line(style), limit).await?));
        }
        let mut last = None;
        for style in LsStyle::ALL {
            let ran = self.run(&line(style), limit).await?;
            if ran.succeeded() || ran.path_problem().is_some() {
                self.remember_style(style);
                return Ok((style, ran));
            }
            last = Some(ran);
        }
        let detail = last.map_or_else(String::new, |ran| ran.describe());
        Err(SftpError::Protocol(format!(
            "the server's ls cannot list folders ({detail})"
        )))
    }
}

/// Runs `command` on a channel of its own and reads at most `limit` bytes of its stdout.
pub(super) async fn run_command(
    connector: &dyn ScpConnector,
    command: &str,
    limit: usize,
) -> Result<Ran, SftpError> {
    let pipe = connector.open(command).await.map_err(not_opened)?;
    read_command(pipe, limit).await
}

/// The error for a command that could not be started.
pub(super) fn not_opened(err: TransferError) -> SftpError {
    SftpError::Protocol(display_safe(&err.to_string()))
}

/// Reads at most `limit` bytes of the stdout of a started command, and how it ended.
pub(super) async fn read_command(pipe: ScpPipe, limit: usize) -> Result<Ran, SftpError> {
    let ScpPipe {
        mut reader,
        mut writer,
        exit,
    } = pipe;
    // Nothing is ever written to these commands; EOF makes one that reads stdin end.
    hang_up(writer.as_mut()).await;
    let mut stdout = Vec::new();
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    (&mut reader).take(cap).read_to_end(&mut stdout).await?;
    let truncated = stdout.len() > limit;
    stdout.truncate(limit);
    // Stops the channel's output if it was cut short.
    drop(reader);
    let exit = wait_exit(exit).await;
    Ok(Ran {
        stdout,
        truncated,
        exit,
    })
}

/// `path` as one word for a POSIX shell.
pub(super) fn quote(path: &str) -> Result<String, SftpError> {
    RemoteShell::Posix
        .quote(path)
        .map_err(|err| SftpError::Protocol(format!("`{}`: {err}", display_safe(path))))
}

/// What `ls` is given to list the entries of `dir`: `dir/.`, so a link to a folder lists the
/// folder and a file is an error rather than a listing of itself.
fn listed(dir: &str) -> String {
    if dir.is_empty() {
        // Refused by the quoting, rather than read as the root.
        return String::new();
    }
    format!("{}/.", dir.trim_end_matches('/'))
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

fn file_entry(entry: LsEntry) -> FileEntry {
    let kind = match entry.kind {
        LsKind::File => EntryKind::File,
        LsKind::Dir => EntryKind::Dir,
        LsKind::Symlink => EntryKind::Symlink,
        LsKind::Other => EntryKind::Other,
    };
    let modified = entry.modified.and_then(|seconds| {
        let offset = Duration::from_secs(seconds.unsigned_abs());
        if seconds >= 0 {
            UNIX_EPOCH.checked_add(offset)
        } else {
            UNIX_EPOCH.checked_sub(offset)
        }
    });
    FileEntry {
        name: entry.name,
        kind,
        size: entry.size,
        mode: entry.mode.map(|mode| mode & MODE_MASK),
        modified,
    }
}

/// A finished command.
pub(super) struct Ran {
    stdout: Vec<u8>,
    /// The output was longer than the limit and was cut.
    truncated: bool,
    /// `None` when the server did not report how the command ended in time.
    exit: Option<RemoteExit>,
}

/// What a failed command said about its path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PathProblem {
    Missing,
    Denied,
    Exists,
}

impl Ran {
    /// Whether the server said how the command ended.
    pub(super) fn ended(&self) -> bool {
        self.exit
            .as_ref()
            .is_some_and(|exit| exit.status.is_some() || exit.signal.is_some())
    }

    /// Whether the server said that the command ended, if only by closing its channel.
    pub(super) fn answered(&self) -> bool {
        self.exit.as_ref().is_some_and(RemoteExit::answered)
    }

    pub(super) fn output(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.stdout)
    }

    /// Whether `line` is one of the lines it printed.
    pub(super) fn printed(&self, line: &str) -> bool {
        self.stdout
            .split(|byte| *byte == b'\n')
            .any(|printed| printed.trim_ascii() == line.as_bytes())
    }

    pub(super) fn succeeded(&self) -> bool {
        self.exit
            .as_ref()
            .is_some_and(|exit| exit.status == Some(0) && exit.signal.is_none())
    }

    fn stderr(&self) -> &str {
        self.exit.as_ref().map_or("", |exit| exit.stderr.as_str())
    }

    fn path_problem(&self) -> Option<PathProblem> {
        let stderr = self.stderr();
        if stderr.contains("No such file or directory") || stderr.contains("Not a directory") {
            Some(PathProblem::Missing)
        } else if stderr.contains("Permission denied") || stderr.contains("Operation not permitted")
        {
            Some(PathProblem::Denied)
        } else if stderr.contains("File exists") {
            Some(PathProblem::Exists)
        } else {
            None
        }
    }

    /// How the command ended, for an error: the server's words (shortened) or its status.
    pub(super) fn describe(&self) -> String {
        let text = match &self.exit {
            Some(exit) => exit.describe(),
            None => String::new(),
        };
        if text.is_empty() {
            return "the server did not say how the command ended".to_owned();
        }
        let text = display_safe(text.trim());
        match text.char_indices().nth(MAX_DETAIL_CHARS) {
            Some((cut, _)) => format!("{}...", &text[..cut]),
            None => text,
        }
    }

    /// The error for a failed `what` of `path`.
    pub(super) fn failure(&self, what: &str, path: &str) -> SftpError {
        let shown = display_safe(path);
        match self.path_problem() {
            Some(PathProblem::Missing) => SftpError::NotFound(shown),
            Some(PathProblem::Denied) => SftpError::PermissionDenied(shown),
            Some(PathProblem::Exists) => SftpError::Exists(shown),
            None => SftpError::Protocol(format!("{what} `{shown}` failed: {}", self.describe())),
        }
    }
}

impl RemoteFs for ScpShellFs {
    fn abilities(&self) -> FsAbilities {
        match self.checked.get() {
            Some(Ok(abilities)) => *abilities,
            _ => FsAbilities::NONE,
        }
    }

    /// Folders only: `cd` cannot enter a file.
    fn canonicalize<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<String, SftpError>> {
        Box::pin(async move {
            self.posix().await?;
            let command = format!("{PREFIX}unset CDPATH; cd -- {} && pwd -P", quote(path)?);
            let ran = self.run(&command, SHORT_OUTPUT_LIMIT).await?;
            if !ran.succeeded() {
                return Err(ran.failure("opening", path));
            }
            let answer = std::str::from_utf8(&ran.stdout)
                .ok()
                .and_then(|text| text.strip_suffix('\n'))
                .filter(|text| {
                    text.starts_with('/') && !ran.truncated && !text.chars().any(char::is_control)
                });
            answer.map(str::to_owned).ok_or_else(|| {
                SftpError::Protocol(format!(
                    "the server's answer for `{}` is not a folder path",
                    display_safe(path)
                ))
            })
        })
    }

    fn list<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Vec<FileEntry>, SftpError>> {
        Box::pin(async move {
            self.posix().await?;
            let quoted = quote(&listed(path))?;
            let (style, ran) = self
                .ls(LsStyle::list_options, &quoted, LIST_OUTPUT_LIMIT)
                .await?;
            let listing = parse_ls(&ran.stdout, style, now());
            if ran.truncated || listing.truncated {
                return Err(SftpError::Protocol(format!(
                    "`{}` is too large to list (more than {MAX_LS_ENTRIES} entries or {} MiB)",
                    display_safe(path),
                    LIST_OUTPUT_LIMIT / (1024 * 1024)
                )));
            }
            // `ls` also ends with a failure when it could not read some of the entries; what
            // it could read is still the listing.
            if !ran.succeeded() && listing.entries.is_empty() {
                return Err(ran.failure("listing", path));
            }
            if listing.skipped > 0 {
                tracing::warn!(
                    skipped = listing.skipped,
                    "left out listed entries whose names cannot be shown safely"
                );
            }
            Ok(listing.entries.into_iter().map(file_entry).collect())
        })
    }

    fn stat<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Option<FileEntry>, SftpError>> {
        Box::pin(async move {
            self.posix().await?;
            let quoted = quote(path)?;
            let (style, ran) = self
                .ls(LsStyle::stat_options, &quoted, SHORT_OUTPUT_LIMIT)
                .await?;
            if !ran.succeeded() {
                return match ran.path_problem() {
                    Some(PathProblem::Missing) => Ok(None),
                    _ => Err(ran.failure("looking at", path)),
                };
            }
            let mut entry = parse_stat(&ran.stdout, style, now())
                .filter(|_| !ran.truncated)
                .ok_or_else(|| {
                    SftpError::Protocol(format!(
                        "the server's description of `{}` cannot be read",
                        display_safe(path)
                    ))
                })?;
            entry.name = remote_file_name(path).unwrap_or("/").to_owned();
            Ok(Some(file_entry(entry)))
        })
    }

    fn open_read<'a>(
        &'a self,
        _path: &'a str,
        _offset: u64,
    ) -> BoxFuture<'a, Result<Box<dyn RemoteRead>, SftpError>> {
        Box::pin(async { Err(SftpError::Unsupported(DIRECT_IO)) })
    }

    fn open_write<'a>(
        &'a self,
        _path: &'a str,
        _mode: WriteMode,
    ) -> BoxFuture<'a, Result<Box<dyn RemoteWrite>, SftpError>> {
        Box::pin(async { Err(SftpError::Unsupported(DIRECT_IO)) })
    }

    fn create_dir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            self.posix().await?;
            let command = format!("{PREFIX}mkdir -- {}", quote(path)?);
            self.change("creating", command, path).await
        })
    }

    fn remove_file<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            self.posix().await?;
            let command = format!("{PREFIX}rm -- {}", quote(path)?);
            self.change("removing", command, path).await
        })
    }

    fn remove_dir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            self.posix().await?;
            let command = format!("{PREFIX}rmdir -- {}", quote(path)?);
            self.change("removing", command, path).await
        })
    }

    fn rename<'a>(&'a self, from: &'a str, to: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            self.posix().await?;
            let (source, target) = (quote(from)?, quote(to)?);
            // `mv` onto an existing folder would move into it and onto a file would replace
            // it; neither may happen, so the target is looked at first in the same line.
            let command = format!(
                "{PREFIX}if test -e {target} || test -L {target} ; then echo {EXISTS_MARK} ; \
                 else mv -- {source} {target} ; fi"
            );
            let ran = self.run(&command, SHORT_OUTPUT_LIMIT).await?;
            if ran.printed(EXISTS_MARK) {
                return Err(SftpError::Exists(display_safe(to)));
            }
            if ran.succeeded() {
                Ok(())
            } else {
                Err(ran.failure("renaming", from))
            }
        })
    }

    fn set_permissions<'a>(
        &'a self,
        path: &'a str,
        bits: u32,
    ) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            self.posix().await?;
            let command = format!("{PREFIX}chmod -- {:04o} {}", bits & MODE_MASK, quote(path)?);
            self.change("changing the permissions of", command, path)
                .await
        })
    }
}

/// What [`SftpError::Unsupported`] says for `open_read` and `open_write`.
const DIRECT_IO: &str = "reading or writing a file directly over SCP (transfers use the queue)";

#[cfg(test)]
mod tests;
