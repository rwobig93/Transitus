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
//! | a file the job may replace | `cat < part > file`, which keeps its mode, owner and links |
//! | a folder the job may merge into | `cp -R part/. folder/`, which does the same per file |
//!
//! Until then the old file is untouched. The last two write in place, so if they fail part way
//! the temporary sibling is the whole new copy: it stays, and the job ends with
//! [`TransferError::Stranded`], which says where it is. Trying again finishes that step first.
//!
//! The paths are quoted as in [`super::shellfs`], and only the temporary sibling, whose name
//! carries the job's random tag, is ever removed.

use super::shellfs::{EXISTS_MARK, PREFIX, Ran, quote, run_command};
use super::wire::RemoteShell;
use super::{ScpConnector, Server};
use crate::sftp::SftpError;
use crate::transfer::{
    TransferContext, TransferError, TransferJob, complete_upload_at, paths::display_safe,
};

/// Bytes read of a command's output.
const OUTPUT_LIMIT: usize = 8 * 1024;
/// What [`PROGRAMS`] prints when everything needed is there.
const READY_MARK: &str = "transitus:ready";
const FOLDER_MARK: &str = "transitus:folder";
const FILE_MARK: &str = "transitus:file";
/// Asks for the programs the commands below run.
const PROGRAMS: &str = "export LC_ALL=C; for c in cat cp mv rm ; do command -v \"$c\" >/dev/null 2>&1 || exit 1 ; done ; echo transitus:ready";
/// Gives the entries below `$2` the times of the same entries below `$1`; the names follow.
const COPY_TIMES: &str = "s=$1 d=$2; shift 2; for f do touch -r \"$f\" \"$d${f#\"$s\"}\"; done";

/// What has the destination's name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Existing {
    Nothing,
    File,
    Folder,
}

/// Whether the shell of the server can put uploads in place. Asked once per connection.
pub(super) async fn is_available(server: Server<'_>) -> Result<bool, TransferError> {
    let shell = server.commands.shell_check();
    if shell.shell(server.connector).await != RemoteShell::Posix {
        return Ok(false);
    }
    let ready = server.commands.stage_check();
    ready
        .get_or_try_init(|| async {
            let ran = run_command(server.connector, PROGRAMS, OUTPUT_LIMIT).await?;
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
    /// Unquoted, for messages.
    path: String,
    part: String,
    /// The entries of the part when it is a folder.
    part_entries: String,
    dest: String,
    keep_times: bool,
}

impl<'a> Stage<'a> {
    pub(super) fn new(
        connector: &'a dyn ScpConnector,
        job: &TransferJob,
        keep_times: bool,
    ) -> Result<Self, TransferError> {
        let path = job.remote_part();
        Ok(Self {
            connector,
            part: quote(&path)?,
            part_entries: quote(&format!("{path}/."))?,
            dest: quote(job.remote_path.trim_end_matches('/'))?,
            path,
            keep_times,
        })
    }

    async fn run(&self, command: &str) -> Result<Ran, SftpError> {
        run_command(self.connector, command, OUTPUT_LIMIT).await
    }

    /// Clears what an earlier attempt left and says what has the destination's name.
    pub(super) async fn prepare(&self) -> Result<Existing, TransferError> {
        let ran = self.run(&self.prepare_command()).await?;
        if !ran.succeeded() {
            return Err(ran.failure("preparing", &self.path).into());
        }
        Ok(if ran.printed(FOLDER_MARK) {
            Existing::Folder
        } else if ran.printed(FILE_MARK) {
            Existing::File
        } else {
            Existing::Nothing
        })
    }

    /// Moves the finished upload to a free name. Returns `false`, with nothing changed, when
    /// something has the name.
    pub(super) async fn move_in_place(&self) -> Result<bool, TransferError> {
        let ran = self.run(&self.move_command()).await?;
        if ran.printed(EXISTS_MARK) {
            Ok(false)
        } else if ran.succeeded() {
            Ok(true)
        } else {
            Err(ran.failure("renaming", &self.path).into())
        }
    }

    /// Writes the finished upload over what has the name. A failure is
    /// [`TransferError::Stranded`], also when the user cancels: the server may be half way.
    pub(super) async fn replace(
        &self,
        folder: bool,
        ctx: &TransferContext,
    ) -> Result<(), TransferError> {
        self.finish(&self.replace_command(folder), ctx).await
    }

    /// Finishes what an earlier attempt that ended [`TransferError::Stranded`] could not.
    pub(super) async fn rescue(&self, ctx: &TransferContext) -> Result<(), TransferError> {
        self.finish(&self.rescue_command(), ctx).await?;
        ctx.progress.release_only_copy();
        Ok(())
    }

    async fn finish(&self, command: &str, ctx: &TransferContext) -> Result<(), TransferError> {
        let whole = complete_upload_at(&self.path);
        let command = format!("{PREFIX}{command}");
        let ran = tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => return Err(TransferError::Stranded(format!(
                "cancelled while the server put the upload in place; unless it finished, {whole}"
            ))),
            ran = self.run(&command) => ran,
        };
        match ran {
            Ok(ran) if ran.succeeded() => Ok(()),
            Ok(ran) if ran.ended() => Err(TransferError::Stranded(format!(
                "the server could not put the upload in place ({}); {whole}",
                ran.describe()
            ))),
            _ => Err(TransferError::Stranded(format!(
                "the connection was lost while the server put the upload in place; unless it \
                 finished, {whole}"
            ))),
        }
    }

    /// Removes the unfinished upload, as far as the server still answers.
    pub(super) async fn discard(&self) {
        let command = format!("{PREFIX}rm -rf -- {}", self.part);
        let removing = self.run(&command);
        let _ = tokio::time::timeout(super::EXIT_WAIT, removing).await;
    }

    fn prepare_command(&self) -> String {
        let Self { part, dest, .. } = self;
        format!(
            "{PREFIX}rm -rf -- {part} && if test -d {dest} ; then echo {FOLDER_MARK} ; \
             elif test -e {dest} || test -L {dest} ; then echo {FILE_MARK} ; fi"
        )
    }

    fn move_command(&self) -> String {
        let Self { part, dest, .. } = self;
        format!(
            "{PREFIX}if test -e {dest} || test -L {dest} ; then echo {EXISTS_MARK} ; \
             else mv -- {part} {dest} ; fi"
        )
    }

    fn rescue_command(&self) -> String {
        let part = &self.part;
        format!(
            "if test -d {part} ; then {} ; elif test -e {part} ; then {} ; fi",
            self.replace_command(true),
            self.replace_command(false)
        )
    }

    /// The times are a courtesy: their failure is not one of the command.
    fn replace_command(&self, folder: bool) -> String {
        let Self {
            part,
            part_entries,
            dest,
            ..
        } = self;
        let (copy, times) = if folder {
            (
                format!("cp -R -- {part_entries} {dest}"),
                format!("find {part} -exec sh -c '{COPY_TIMES}' sh {part} {dest} {{}} +"),
            )
        } else {
            (
                format!("cat < {part} > {dest}"),
                format!("touch -r {part} {dest}"),
            )
        };
        let times = if self.keep_times {
            format!("{times} 2>/dev/null ; ")
        } else {
            String::new()
        };
        format!("{copy} && {{ {times}rm -rf -- {part} ; }}")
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
