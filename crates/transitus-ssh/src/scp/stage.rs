//! Uploads that never leave half a file under its real name.
//!
//! SCP writes a file straight to its name and has no rename. On a server whose shell is POSIX
//! and has the few programs needed, [`Stage`] lets an upload go to a temporary sibling
//! ([`TransferJob::remote_part`], a folder for a folder) and puts it in place with one shell
//! command once all of it has arrived:
//!
//! | destination | command |
//! |---|---|
//! | nothing there | `mv`, unless something is at the name by then |
//! | a file the job may replace | `cat < part >| file`, which keeps its mode, owner and links |
//!
//! Until then the old file is untouched. [`Stage::prepare`] says beforehand when this cannot
//! work: the folder takes no new names, or has no space for a second copy. Such an upload, and
//! one into a folder that exists, is written under the real names right away.
//!
//! `cat` writes in place, so if it fails part way the temporary sibling is the whole new copy: it
//! stays, and the job ends with [`TransferError::Stranded`], which says where it is. Trying again
//! finishes that step first, with a rename when the server cannot write the file again.
//!
//! The paths are quoted as in [`super::shellfs`], and only the temporary sibling, whose name
//! carries the job's random tag, is ever removed. `>|` writes over a file also when the shell
//! has `noclobber` set.

use std::time::Duration;

use super::shell::no_answer;
use super::shellfs::{EXISTS_MARK, PREFIX, Ran, not_opened, quote, read_command, run_command};
use super::wire::RemoteShell;
use super::{ScpConnector, Server};
use crate::sftp::SftpError;
use crate::transfer::paths::{display_safe, remote_parent};
use crate::transfer::{
    TransferContext, TransferError, TransferJob, complete_upload_at, complete_upload_gone,
};

/// Bytes read of a command's output.
const OUTPUT_LIMIT: usize = 8 * 1024;
/// How long the check for the programs may take.
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);
/// What [`PROGRAMS`] prints when everything needed is there.
const READY_MARK: &str = "transitus:ready";
const FOLDER_MARK: &str = "transitus:folder";
const FILE_MARK: &str = "transitus:file";
/// The file at the destination cannot be written.
const LOCKED_MARK: &str = "transitus:locked";
/// The temporary sibling can be created.
const SIBLING_MARK: &str = "transitus:sibling";
/// The upload took the place of a file that could not be written.
const MOVED_MARK: &str = "transitus:moved";
/// Nothing is at the temporary name any more.
const GONE_MARK: &str = "transitus:gone";
/// Asks for the programs the commands below run.
const PROGRAMS: &str = "export LC_ALL=C; for c in cat mv rm ; do command -v \"$c\" >/dev/null 2>&1 || exit 1 ; done ; echo transitus:ready";
/// The note of an upload that ended as a new file instead of new contents of the old one.
const MOVED_NOTE: &str = "The server could not write to the old file, so a new one that only your account can read took its place";

/// What has the destination's name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Existing {
    Nothing,
    File,
    Folder,
}

/// What [`Stage::prepare`] found out before anything is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Look {
    pub(super) existing: Existing,
    /// The file there cannot be written.
    pub(super) locked: bool,
    /// The upload can go to the temporary sibling: the folder takes the name and has the space.
    pub(super) staged: bool,
}

impl Look {
    fn new(ran: &Ran, size: u64) -> Self {
        Self {
            existing: Existing::from_marks(ran),
            locked: ran.printed(LOCKED_MARK),
            staged: ran.printed(SIBLING_MARK) && has_room(&ran.output(), size),
        }
    }
}

impl Existing {
    fn from_marks(ran: &Ran) -> Self {
        if ran.printed(FOLDER_MARK) {
            Self::Folder
        } else if ran.printed(FILE_MARK) {
            Self::File
        } else {
            Self::Nothing
        }
    }
}

/// Whether the folder can hold a second copy of `size` bytes until it is written over the file
/// that is there. What the server does not tell counts as enough.
fn has_room(output: &str, size: u64) -> bool {
    let Some(free) = free_bytes(output) else {
        return true;
    };
    free >= size
        && listed_size(output).is_none_or(|old| free.saturating_add(old) >= size.saturating_mul(2))
}

/// The available space in the output of `df -Pk`: the number before the percentage.
fn free_bytes(output: &str) -> Option<u64> {
    output.lines().find_map(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        let percent = (4..words.len()).find(|at| {
            let number = words[*at].strip_suffix('%');
            number.is_some_and(|number| number.parse::<u64>().is_ok())
                && words[at - 3..*at].iter().all(|n| n.parse::<i64>().is_ok())
        })?;
        let free = words[percent - 1].parse::<i64>().ok()?;
        Some(u64::try_from(free).unwrap_or(0).saturating_mul(1024))
    })
}

/// The size of the one regular file `ls -ln` listed.
fn listed_size(output: &str) -> Option<u64> {
    output.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        let mode = words.next()?;
        if !mode.starts_with('-') || mode.len() < 10 {
            return None;
        }
        words.nth(3)?.parse().ok()
    })
}

/// Whether the shell of the server can put uploads in place. Asked once per connection; an
/// error means the server gave no answer, and the next upload asks again.
pub(super) async fn is_available(server: Server<'_>) -> Result<bool, TransferError> {
    let shell = server.commands.shell_check();
    if shell.shell(server.connector).await? != RemoteShell::Posix {
        return Ok(false);
    }
    let ready = server.commands.stage_check();
    ready
        .get_or_try_init(|| async {
            let asked = async {
                match server.connector.open(PROGRAMS).await {
                    Ok(pipe) => read_command(pipe, OUTPUT_LIMIT).await.map(Some),
                    Err(TransferError::ExecRefused(_)) => Ok(None),
                    Err(err) => Err(not_opened(err)),
                }
            };
            let ran = match tokio::time::timeout(CHECK_TIMEOUT, asked).await {
                Ok(Ok(Some(ran))) if ran.answered() => ran,
                Ok(Ok(None)) => return Ok(false),
                Ok(Ok(Some(_))) => return Err(no_answer("the connection was lost")),
                Ok(Err(err)) => return Err(no_answer(&err.to_string())),
                Err(_) => return Err(no_answer("timed out")),
            };
            // A server that does not say how a command ended cannot tell whether an upload got
            // its place either.
            Ok(ran.succeeded() && ran.printed(READY_MARK))
        })
        .await
        .copied()
}

/// The temporary sibling of one upload.
pub(super) struct Stage<'a> {
    connector: &'a dyn ScpConnector,
    job: &'a TransferJob,
    part: String,
    dest: String,
    /// The folder both are in.
    folder: String,
    keep_times: bool,
}

impl<'a> Stage<'a> {
    pub(super) fn new(
        connector: &'a dyn ScpConnector,
        job: &'a TransferJob,
        keep_times: bool,
    ) -> Result<Self, TransferError> {
        let folder = remote_parent(&job.remote_path).unwrap_or_else(|| ".".to_owned());
        Ok(Self {
            connector,
            job,
            part: quote(&job.remote_part())?,
            dest: quote(job.remote_path.trim_end_matches('/'))?,
            folder: quote(&folder)?,
            keep_times,
        })
    }

    async fn run(&self, command: &str) -> Result<Ran, SftpError> {
        run_command(self.connector, command, OUTPUT_LIMIT).await
    }

    /// Clears what an earlier attempt left and looks whether an upload of `size` bytes can go to
    /// the temporary sibling, without changing anything else.
    pub(super) async fn prepare(&self, size: u64) -> Result<Look, TransferError> {
        let ran = self.run(&self.prepare_command()).await?;
        if ran.succeeded() {
            Ok(Look::new(&ran, size))
        } else {
            Err(ran.failure("preparing", &self.job.remote_path).into())
        }
    }

    /// Moves the finished upload to a free name. Returns what has the name, with nothing
    /// changed, when it is not free.
    pub(super) async fn move_in_place(&self) -> Result<Existing, TransferError> {
        let ran = self.run(&self.move_command()).await?;
        if ran.printed(EXISTS_MARK) {
            Ok(Existing::from_marks(&ran))
        } else if ran.succeeded() {
            Ok(Existing::Nothing)
        } else {
            Err(ran.failure("renaming", &self.job.remote_part()).into())
        }
    }

    /// Writes the finished upload over the file that has the name. A failure is
    /// [`TransferError::Stranded`], also when the user cancels: the server may be half way.
    pub(super) async fn replace(&self, ctx: &TransferContext) -> Result<(), TransferError> {
        self.finish(&self.replace_command(), ctx).await.map(|_| ())
    }

    /// Finishes what an earlier attempt that ended [`TransferError::Stranded`] could not. The
    /// temporary sibling stays protected unless the finished file is seen in place.
    pub(super) async fn rescue(&self, ctx: &TransferContext) -> Result<(), TransferError> {
        let ran = self.finish(&self.rescue_command(), ctx).await?;
        // Without the sibling the last attempt may have worked although its answer was lost.
        if ran.printed(GONE_MARK) {
            let there = listed_size(&ran.output());
            if there.is_none() || there != self.job.bytes_total {
                return Err(complete_upload_gone(self.job));
            }
        }
        if ran.printed(MOVED_MARK) {
            ctx.progress.set_note(MOVED_NOTE);
        }
        ctx.progress.release_only_copy();
        Ok(())
    }

    async fn finish(&self, command: &str, ctx: &TransferContext) -> Result<Ran, TransferError> {
        let whole = complete_upload_at(&self.job.remote_part());
        let command = format!("{PREFIX}{command}");
        let ran = tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => return Err(TransferError::Stranded(format!(
                "cancelled while the server put the upload in place; unless it finished, {whole}"
            ))),
            ran = self.run(&command) => ran,
        };
        match ran {
            Ok(ran) if ran.succeeded() => Ok(ran),
            Ok(ran) if ran.ended() => Err(TransferError::Stranded(format!(
                "the server could not put the upload in place ({}); {whole}; make space or allow \
                 writing to `{}` and restart, or rename the upload yourself",
                ran.describe(),
                display_safe(&self.job.remote_path)
            ))),
            _ => Err(TransferError::Stranded(format!(
                "the connection was lost while the server put the upload in place; unless it \
                 finished, {whole}"
            ))),
        }
    }

    /// Removes the unfinished upload. Returns whether the server said that it is gone.
    pub(super) async fn discard(&self) -> bool {
        let command = format!("{PREFIX}rm -rf -- {}", self.part);
        let removing = self.run(&command);
        matches!(
            tokio::time::timeout(super::EXIT_WAIT, removing).await,
            Ok(Ok(ran)) if ran.succeeded()
        )
    }

    /// Opening the file to append changes nothing in it and tells for certain whether it can be
    /// written, and so does creating the sibling. The subshells keep a refused redirection from
    /// ending the shell.
    fn prepare_command(&self) -> String {
        let Self {
            part, dest, folder, ..
        } = self;
        format!(
            "{PREFIX}if test -d {dest} ; then echo {FOLDER_MARK} ; \
             elif test -e {dest} || test -L {dest} ; then echo {FILE_MARK} ; \
             if test -f {dest} && ! ( : >> {dest} ) 2>/dev/null ; then echo {LOCKED_MARK} ; fi ; \
             ls -ldnL {dest} 2>/dev/null ; df -Pk {folder} 2>/dev/null ; fi ; \
             if rm -rf -- {part} 2>/dev/null && ( umask 077 ; : >| {part} ) 2>/dev/null && \
             rm -f -- {part} ; then echo {SIBLING_MARK} ; fi"
        )
    }

    fn move_command(&self) -> String {
        let Self { part, dest, .. } = self;
        format!(
            "{PREFIX}if test -d {dest} ; then echo {EXISTS_MARK} ; echo {FOLDER_MARK} ; \
             elif test -e {dest} || test -L {dest} ; then echo {EXISTS_MARK} ; echo {FILE_MARK} ; \
             else mv -- {part} {dest} ; fi"
        )
    }

    /// The times are a courtesy: their failure is not one of the command.
    fn replace_command(&self) -> String {
        let Self { part, dest, .. } = self;
        let times = if self.keep_times {
            format!("touch -r {part} {dest} 2>/dev/null ; ")
        } else {
            String::new()
        };
        format!("cat < {part} >| {dest} && {{ {times}rm -rf -- {part} ; }}")
    }

    /// Writes the file again. If that fails although the file can be opened, its old contents
    /// are already lost, most likely to a full disk: then the sibling takes its name, which
    /// needs no space. A link is not replaced, as what it names would stay broken.
    fn rescue_command(&self) -> String {
        let Self { part, dest, .. } = self;
        let write = self.replace_command();
        format!(
            "if test ! -f {part} ; then echo {GONE_MARK} ; ls -ldnL {dest} 2>/dev/null || true ; \
             elif test -e {dest} || test -L {dest} ; then {write} || {{ \
             test -f {dest} && test ! -L {dest} && ( : >> {dest} ) 2>/dev/null && \
             chmod 600 {part} && mv -f -- {part} {dest} && echo {MOVED_MARK} ; }} ; \
             else mv -- {part} {dest} ; fi"
        )
    }
}

/// The error for a finished upload that waits at the temporary name of `job` while the server's
/// shell cannot be used.
pub(super) fn unreachable_shell(job: &TransferJob) -> TransferError {
    TransferError::Stranded(format!(
        "the server's shell cannot put the earlier upload of `{}` in place now; {}",
        display_safe(&job.remote_path),
        complete_upload_at(&job.remote_part())
    ))
}

#[cfg(test)]
mod tests;
