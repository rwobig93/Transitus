//! Legacy SCP (`scp -t` / `scp -f` over an exec channel) for servers and devices that have no
//! SFTP subsystem, plugged into the protocol-neutral transfer queue.
//!
//! The wire format has no RFC; the codec, its limits and its hardening live in the sans-IO
//! [`wire`] submodule (self-contained, so the fuzz crate can compile it without this crate's
//! dependencies), and this module drives it over SSH:
//!
//! - [`ScpBackend`] is a [`TransferBackend`] for [`TransferProtocol::Scp`]: one file (or, with
//!   [`ScpOptions::recursive`], one directory tree) per [`TransferJob`], with the same progress,
//!   cancellation and error reporting as the SFTP backend, so the UI has no protocol branch;
//! - [`ScpConnector`] opens the exec channel (`scp -t ...` or `scp -f ...`); [`SshExecConnector`]
//!   does it on an authenticated [`SshClient`], and tests plug in their own;
//! - [`prepare_transfers`] applies the session's [`TransferMode`]: SFTP, SCP, or SFTP with SCP
//!   only when the server refuses the SFTP subsystem. It never falls back in any other case.
//! - [`ScpShellFs`] lists and changes the server's files with POSIX shell commands (`ls`,
//!   `mkdir`, `mv`, `rm`, `rmdir`, `chmod`) on the same connection, so a server without SFTP
//!   can still be browsed when it has such a shell; SCP itself has no listing.
//!
//! # Hardening
//!
//! Server bytes are only read through [`wire::SinkDecoder`] (downloads) and
//! [`wire::AckDecoder`] (uploads): bounded buffers, sizes checked before use, the
//! top-level name pinned to the requested one (CVE-2019-6111), `.`/empty/separator/control names
//! refused (CVE-2018-20685), server text sanitized before display (CVE-2019-6109/6110). On top of
//! that a downloaded name goes through [`crate::transfer::paths::sanitize_component`], every file
//! is written to a temporary sibling of its own ([`TransferJob::part_tag`]) and renamed, links
//! are never followed, and two names
//! that map to the same local file are refused. The remote path is quoted for the remote shell
//! ([`wire::RemoteShell::quote`]): a path that needs quoting is only sent once the server's
//! shell has answered a harmless probe like a POSIX shell, and refused otherwise (`cmd.exe`,
//! PowerShell and devices without a shell read single quotes differently).
//!
//! # What SCP cannot do
//!
//! - No resume: [`ConflictPolicy::Resume`] skips a destination that already has the right size
//!   and otherwise starts over.
//! - The protocol has no rename. On a server with a POSIX shell the upload of a file, or of a
//!   folder that is not there yet, goes to a temporary sibling and the shell puts it in place
//!   ([`stage`]). Elsewhere, into a folder that exists, and where the folder takes no new names or
//!   has no space for two copies, it is written under the real name, so one that fails or is
//!   cancelled can leave a truncated file there (the SFTP backend never does); one queue writes a
//!   destination with one job at a time, but such uploads from two queues can interleave. A
//!   server that gives no answer about its shell gets no upload over an existing file.
//! - The protocol cannot ask whether a file exists, so [`ConflictPolicy::Fail`], `Skip` and
//!   `Resume` on an upload first look with a short `scp -f` (an extra channel); a server that
//!   cannot answer that makes the job fail with a hint to choose overwrite. For a directory
//!   upload the policy applies to the directory itself, not to the files inside it. The same
//!   look is available before a job exists as [`DestinationProbe`], which [`ScpBackend`]
//!   implements, so a UI can ask about a name instead of letting the job fail.
//! - Downloads never copy remote permissions; uploads send fixed modes (`0644` files, `0755`
//!   directories), which the server applies to what is new (most through its umask). What is
//!   there already keeps its mode: the sink is never started with `-p`.
//! - The remote `scp` expands nothing: `~`, `$VARS` and glob characters are literal.
//! - On a server whose shell is not POSIX, remote paths are limited to plain characters (see
//!   [`wire::RemoteShell`]).
//! - Symbolic links and special files inside an uploaded directory are skipped, not followed.

mod exec;
mod shell;
mod shellfs;
mod sink;
mod source;
mod space;
mod stage;
pub mod wire;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use shell::CommandLines;
pub use space::SpaceCheck;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use transitus_core::model::TransferMode;
pub use wire::SinkLimits;
use wire::{CommandFlags, ProtocolError, display_safe};

pub use exec::SshExecConnector;
pub use shellfs::{ScpShellFs, ShellFsUnavailable};

use crate::BoxFuture;
use crate::client::SshClient;
use crate::error::SshError;
use crate::sftp::{EntryKind, SftpError, SftpSession};
use crate::transfer::{
    DestinationProbe, TransferBackend, TransferContext, TransferDirection, TransferError,
    TransferJob, TransferOutcome, TransferProtocol, TransferQueue,
};

/// How long to wait for the remote `scp` to report how it ended, once its output is finished.
const EXIT_WAIT: Duration = Duration::from_secs(10);

/// Settings of the SCP backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScpOptions {
    /// Allow directory transfers (`-r`): a download may receive a directory and an upload may
    /// send one. Off, a job that involves a directory fails.
    pub recursive: bool,
    /// Ask for modification times (`-p`) and apply them to downloads; uploads send them, which
    /// needs no flag.
    pub preserve_times: bool,
    /// Pass `-d` to `scp -t` so a missing upload directory is an error rather than a file named
    /// like it. Turn it off for a device that rejects the flag.
    pub target_is_directory: bool,
    /// Caps on what a server can make a download do.
    pub limits: SinkLimits,
    /// How a download checks that each file fits in the free space of its destination.
    pub space: SpaceCheck,
}

impl Default for ScpOptions {
    fn default() -> Self {
        Self {
            recursive: true,
            preserve_times: true,
            target_is_directory: true,
            limits: SinkLimits::default(),
            space: SpaceCheck::default(),
        }
    }
}

/// How a remote `scp` command ended.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemoteExit {
    /// The exit status, when the server reported one.
    pub status: Option<u32>,
    /// The signal that ended it, when it was killed.
    pub signal: Option<String>,
    /// The tail of what it wrote to stderr, control characters removed.
    pub stderr: String,
    /// The server ended the channel itself, rather than the connection being lost.
    pub closed: bool,
}

impl RemoteExit {
    /// The end of a run as a sentence, empty when nothing is known.
    fn describe(&self) -> String {
        let mut parts = Vec::new();
        if let Some(status) = self.status {
            parts.push(format!("exit status {status}"));
        }
        if let Some(signal) = &self.signal {
            parts.push(format!("signal {}", display_safe(signal)));
        }
        let mut text = parts.join(", ");
        let stderr = self.stderr.trim();
        if !stderr.is_empty() {
            if !text.is_empty() {
                text.push_str(": ");
            }
            text.push_str(stderr);
        }
        text
    }

    /// Whether the server said that the command ended, if only by closing its channel.
    fn answered(&self) -> bool {
        self.closed || self.status.is_some() || self.signal.is_some()
    }

    /// Whether the command reported a failure.
    fn failed(&self) -> bool {
        self.signal.is_some() || self.status.is_some_and(|status| status != 0)
    }
}

/// An open exec channel running `scp`.
pub struct ScpPipe {
    /// The command's stdout (its stderr is kept apart, in [`RemoteExit`]).
    pub reader: Box<dyn AsyncRead + Send + Unpin>,
    /// The command's stdin; shutting it down sends EOF, which makes the remote `scp` finish.
    pub writer: Box<dyn AsyncWrite + Send + Unpin>,
    /// Resolves when the remote command has ended.
    pub exit: BoxFuture<'static, RemoteExit>,
}

/// Starts remote commands for the backend.
pub trait ScpConnector: Send + Sync {
    /// Runs `command` (`scp -t ...` or `scp -f ...`) on a new exec channel. A server that
    /// refuses the exec request is [`TransferError::ExecRefused`].
    fn open<'a>(&'a self, command: &'a str) -> BoxFuture<'a, Result<ScpPipe, TransferError>>;
}

/// A [`TransferBackend`] for [`TransferProtocol::Scp`] jobs. See the [module docs](self).
pub struct ScpBackend {
    connector: Arc<dyn ScpConnector>,
    options: ScpOptions,
    commands: CommandLines,
}

impl ScpBackend {
    /// A backend whose commands all run through `connector`, which must start them on one
    /// connection (the server's shell is checked once and remembered).
    pub fn new(connector: Arc<dyn ScpConnector>, options: ScpOptions) -> Self {
        Self {
            connector,
            options,
            commands: CommandLines::default(),
        }
    }

    /// A backend that runs `scp` on new exec channels of `client`, which must be authenticated.
    /// It shares the client's connection, so authenticate before creating it.
    pub fn over_client(client: &SshClient, options: ScpOptions) -> Result<Self, SshError> {
        Ok(Self::new(Arc::new(SshExecConnector::new(client)?), options))
    }

    pub fn options(&self) -> &ScpOptions {
        &self.options
    }

    /// The server's file system over shell commands on this backend's connection, sharing its
    /// shell check. Nothing is sent until it is used; [`ScpShellFs::check`] says whether it can.
    pub fn shell_fs(&self) -> ScpShellFs {
        ScpShellFs::sharing(self.connector.clone(), self.commands.shell_check())
    }

    /// Makes `queue` run its [`TransferProtocol::Scp`] jobs with this backend (replacing any
    /// earlier one; jobs already running keep theirs).
    pub fn register(self: Arc<Self>, queue: &TransferQueue) {
        queue.register_backend(TransferProtocol::Scp, self);
    }
}

impl DestinationProbe for ScpBackend {
    /// One short `scp -f` of `remote_path`, the same look an upload makes before it starts.
    fn probe_destination<'a>(
        &'a self,
        remote_path: &'a str,
    ) -> BoxFuture<'a, Result<Option<EntryKind>, TransferError>> {
        Box::pin(async move {
            let server = Server {
                connector: self.connector.as_ref(),
                commands: &self.commands,
            };
            source::destination_kind(server, remote_path).await
        })
    }
}

impl fmt::Debug for ScpBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScpBackend")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl TransferBackend for ScpBackend {
    fn run(
        &self,
        job: TransferJob,
        ctx: TransferContext,
    ) -> BoxFuture<'_, Result<TransferOutcome, TransferError>> {
        Box::pin(async move {
            let server = Server {
                connector: self.connector.as_ref(),
                commands: &self.commands,
            };
            match job.direction {
                TransferDirection::Upload => {
                    source::upload(server, &self.options, &job, &ctx).await
                }
                TransferDirection::Download => {
                    sink::download(server, &self.options, &job, &ctx).await
                }
            }
        })
    }

    fn discard_part(&self, job: TransferJob) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let server = Server {
                connector: self.connector.as_ref(),
                commands: &self.commands,
            };
            if job.direction == TransferDirection::Upload
                && let Ok(true) = stage::is_available(server).await
                && let Ok(stage) = stage::Stage::new(server.connector, &job, false)
            {
                stage.discard().await;
            }
        })
    }
}

/// Where a job's commands go: the connector and the connection's command lines.
#[derive(Clone, Copy)]
struct Server<'a> {
    connector: &'a dyn ScpConnector,
    commands: &'a CommandLines,
}

impl Server<'_> {
    /// Starts `scp -f` of `path`.
    async fn source(&self, path: &str, flags: CommandFlags) -> Result<ScpPipe, TransferError> {
        let command = self.commands.source(self.connector, path, flags).await?;
        self.connector.open(&command).await
    }

    /// Starts `scp -t` into `directory`.
    async fn sink(&self, directory: &str, flags: CommandFlags) -> Result<ScpPipe, TransferError> {
        let command = self.commands.sink(self.connector, directory, flags).await?;
        self.connector.open(&command).await
    }
}

impl From<ProtocolError> for TransferError {
    fn from(err: ProtocolError) -> Self {
        match err {
            // The server's own words, already sanitized, and the shell refusal, which is not
            // a protocol violation.
            ProtocolError::RemoteWarning(_)
            | ProtocolError::RemoteFatal(_)
            | ProtocolError::NeedsPosixShell => Self::Remote(err.to_string()),
            other => Self::Remote(format!("SCP protocol error: {other}")),
        }
    }
}

/// Runs `future` unless the job is cancelled first.
async fn or_cancel<T>(
    ctx: &TransferContext,
    future: impl Future<Output = T>,
) -> Result<T, TransferError> {
    tokio::select! {
        biased;
        () = ctx.cancel.cancelled() => Err(TransferError::Cancelled),
        value = future => Ok(value),
    }
}

/// Sends EOF on the remote's stdin, which makes `scp` stop; bounded, because a stalled channel
/// must not hold up a cancel.
async fn hang_up(writer: &mut (dyn AsyncWrite + Send + Unpin)) {
    let _ = tokio::time::timeout(Duration::from_secs(2), writer.shutdown()).await;
}

/// Waits (bounded) for the remote command to end.
async fn wait_exit(exit: BoxFuture<'static, RemoteExit>) -> Option<RemoteExit> {
    tokio::time::timeout(EXIT_WAIT, exit).await.ok()
}

/// Adds what the remote said about how it ended to `err`, for the case where the stream just
/// stopped (a missing `scp` binary, a device that refuses the command).
async fn explain(
    err: TransferError,
    exit: Option<BoxFuture<'static, RemoteExit>>,
) -> TransferError {
    let (TransferError::Remote(message), Some(exit)) = (&err, exit) else {
        return err;
    };
    let Ok(ended) = tokio::time::timeout(Duration::from_secs(3), exit).await else {
        return err;
    };
    let detail = ended.describe();
    if detail.is_empty() {
        err
    } else {
        TransferError::Remote(format!("{message} ({detail})"))
    }
}

/// The error for a remote command that ended with a failure after a complete transfer.
fn exit_failure(exit: &RemoteExit) -> TransferError {
    TransferError::Remote(format!("the remote scp failed ({})", exit.describe()))
}

/// Why [`prepare_transfers`] could not set up transfers.
#[derive(Debug, thiserror::Error)]
pub enum TransferSetupError {
    #[error(transparent)]
    Sftp(#[from] SftpError),
    #[error(transparent)]
    Scp(#[from] SshError),
}

/// What [`prepare_transfers`] did.
#[derive(Debug)]
pub struct TransferSetup {
    /// The protocol the queue now runs: put it in the [`TransferRequest`](crate::transfer::TransferRequest)s.
    pub protocol: TransferProtocol,
    /// Whether SFTP was refused and SCP is used instead (worth telling the user).
    pub fell_back: bool,
    /// The SFTP session, when one was opened (a file browser needs it; SCP has no listing).
    pub sftp: Option<Arc<SftpSession>>,
    /// The SCP backend, when SCP was registered. Its [`DestinationProbe`] is the only way to
    /// ask whether a path exists on a server that has no SFTP.
    pub scp: Option<Arc<ScpBackend>>,
    /// With SCP, the server's file system over its shell, for browsing without SFTP. Nothing
    /// has been sent yet: [`ScpShellFs::check`] says whether it can be used.
    pub shell_fs: Option<Arc<ScpShellFs>>,
}

/// Registers the transfer backend the session's [`TransferMode`] asks for on `queue`.
///
/// - [`TransferMode::Sftp`] opens SFTP and nothing else; a server without SFTP is an error.
/// - [`TransferMode::Scp`] registers SCP and never touches the `sftp` subsystem.
/// - [`TransferMode::SftpWithScpFallback`] tries SFTP and registers SCP only when the server
///   answers the `sftp` subsystem request with a refusal. Any other failure (timeout, dropped
///   connection, a broken SFTP handshake) is returned as it is: an unhealthy server is not a
///   reason to pick a different protocol.
///
/// Call it after authenticating, before creating a
/// [`ForwardManager`](crate::forward::ForwardManager) on the same client.
pub async fn prepare_transfers(
    client: &SshClient,
    mode: TransferMode,
    queue: &TransferQueue,
    options: ScpOptions,
) -> Result<TransferSetup, TransferSetupError> {
    match mode {
        TransferMode::Sftp => Ok(open_sftp(client, queue).await?),
        TransferMode::Scp => register_scp(client, queue, options, false),
        TransferMode::SftpWithScpFallback => match open_sftp(client, queue).await {
            Ok(setup) => Ok(setup),
            Err(SftpError::Ssh(SshError::ChannelRequestRefused("sftp"))) => {
                tracing::info!("the server has no sftp subsystem; using scp as configured");
                register_scp(client, queue, options, true)
            }
            Err(other) => Err(other.into()),
        },
    }
}

async fn open_sftp(client: &SshClient, queue: &TransferQueue) -> Result<TransferSetup, SftpError> {
    let sftp = Arc::new(SftpSession::open(client).await?);
    sftp.register_transfers(queue);
    Ok(TransferSetup {
        protocol: TransferProtocol::Sftp,
        fell_back: false,
        sftp: Some(sftp),
        scp: None,
        shell_fs: None,
    })
}

fn register_scp(
    client: &SshClient,
    queue: &TransferQueue,
    options: ScpOptions,
    fell_back: bool,
) -> Result<TransferSetup, TransferSetupError> {
    let backend = Arc::new(ScpBackend::over_client(client, options)?);
    Arc::clone(&backend).register(queue);
    Ok(TransferSetup {
        protocol: TransferProtocol::Scp,
        fell_back,
        sftp: None,
        shell_fs: Some(Arc::new(backend.shell_fs())),
        scp: Some(backend),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_recursive_with_times_and_directory_targets() {
        let options = ScpOptions::default();
        assert!(options.recursive && options.preserve_times && options.target_is_directory);
        assert_eq!(options.limits, SinkLimits::default());
    }

    #[test]
    fn a_remote_exit_is_described_for_people() {
        let exit = RemoteExit {
            status: Some(127),
            signal: None,
            stderr: "sh: scp: command not found\n".into(),
            closed: true,
        };
        assert!(exit.failed());
        assert_eq!(
            exit.describe(),
            "exit status 127: sh: scp: command not found"
        );
        assert!(!RemoteExit::default().failed());
        assert_eq!(RemoteExit::default().describe(), "");
        assert!(
            RemoteExit {
                signal: Some("KILL".into()),
                ..RemoteExit::default()
            }
            .failed()
        );
    }

    #[test]
    fn protocol_errors_become_transfer_errors_without_doubled_prefixes() {
        let warning = TransferError::from(ProtocolError::RemoteWarning(
            "scp: /x: No such file or directory".into(),
        ));
        assert_eq!(
            warning.to_string(),
            "remote error: scp: /x: No such file or directory"
        );
        let violation = TransferError::from(ProtocolError::TrailingData);
        assert!(violation.to_string().contains("SCP protocol error"));
    }
}
