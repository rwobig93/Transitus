//! [`CommandLines`]: the `scp` command lines of one connection, with the remote path quoted for
//! the server's shell.
//!
//! A plain path needs no answer from the server. The first path that needs quoting makes it
//! ask, once, whether the shell is POSIX ([`RemoteShell::PROBE`] on its own exec channel); the
//! answer is kept for the connection. Anything but the exact POSIX reply counts as
//! [`RemoteShell::Other`], which refuses such paths: fail closed. So does a server that refuses
//! to run the check, as devices that only take `scp` do. No answer at all (a channel that cannot
//! be opened, a timeout, a lost connection) is an error and is not kept: the next path asks again.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::sync::OnceCell;

use super::wire::{CommandFlags, ProtocolError, RemoteShell, sink_command, source_command};
use super::{ScpConnector, hang_up, wait_exit};
use crate::transfer::TransferError;
use crate::transfer::paths::display_safe;

/// How long the shell check may take.
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);
/// Bytes of the check's output read; the POSIX reply is far shorter.
const CHECK_OUTPUT_LIMIT: u64 = 256;

/// The answer to the shell check of one connection, asked for until there is one and shared by
/// everything that runs commands there.
#[derive(Clone, Default)]
pub(super) struct ShellCheck(Arc<OnceCell<RemoteShell>>);

impl ShellCheck {
    /// The connection's shell, asking `connector` unless it has answered before.
    pub(super) async fn shell(
        &self,
        connector: &dyn ScpConnector,
    ) -> Result<RemoteShell, TransferError> {
        self.0.get_or_try_init(|| ask(connector)).await.copied()
    }
}

/// The error for a server that did not say what its shell is or can do.
pub(super) fn no_answer(why: &str) -> TransferError {
    TransferError::Remote(format!(
        "the server did not answer the check of its shell ({})",
        display_safe(why)
    ))
}

/// Builds `scp -t` and `scp -f` command lines for one connection.
#[derive(Default)]
pub(super) struct CommandLines {
    shell: ShellCheck,
    stage: OnceCell<bool>,
}

impl CommandLines {
    /// The shell check these command lines use, for other commands on the same connection.
    pub(super) fn shell_check(&self) -> ShellCheck {
        self.shell.clone()
    }

    /// The remembered answer of [`super::stage::is_available`].
    pub(super) fn stage_check(&self) -> &OnceCell<bool> {
        &self.stage
    }

    /// `scp -t` into `directory`.
    pub(super) async fn sink(
        &self,
        connector: &dyn ScpConnector,
        directory: &str,
        flags: CommandFlags,
    ) -> Result<String, TransferError> {
        let shell = self.shell_for(connector, directory).await?;
        Ok(sink_command(directory, flags, shell)?)
    }

    /// `scp -f` of `path`.
    pub(super) async fn source(
        &self,
        connector: &dyn ScpConnector,
        path: &str,
        flags: CommandFlags,
    ) -> Result<String, TransferError> {
        let shell = self.shell_for(connector, path).await?;
        Ok(source_command(path, flags, shell)?)
    }

    /// The shell to quote `path` for: only a path that needs quoting is worth asking about.
    async fn shell_for(
        &self,
        connector: &dyn ScpConnector,
        path: &str,
    ) -> Result<RemoteShell, TransferError> {
        match RemoteShell::Other.quote(path) {
            Err(ProtocolError::NeedsPosixShell) => self.shell.shell(connector).await,
            _ => Ok(RemoteShell::Other),
        }
    }
}

/// Runs the probe and reads the answer.
async fn ask(connector: &dyn ScpConnector) -> Result<RemoteShell, TransferError> {
    let mut output = Vec::new();
    let asked = async {
        let mut pipe = match connector.open(RemoteShell::PROBE).await {
            Ok(pipe) => pipe,
            Err(TransferError::ExecRefused(_)) => return Ok(true),
            Err(err) => return Err(no_answer(&err.to_string())),
        };
        // The probe reads nothing; EOF ends a device's command line that would wait for more.
        hang_up(pipe.writer.as_mut()).await;
        (&mut pipe.reader)
            .take(CHECK_OUTPUT_LIMIT)
            .read_to_end(&mut output)
            .await
            .map_err(|err| no_answer(&err.to_string()))?;
        if RemoteShell::from_probe_output(&output) == RemoteShell::Posix {
            return Ok(true);
        }
        drop(pipe.reader);
        let exit = wait_exit(pipe.exit).await;
        Ok::<_, TransferError>(exit.is_some_and(|exit| exit.answered()))
    };
    let ended = tokio::time::timeout(CHECK_TIMEOUT, asked).await;
    let shell = RemoteShell::from_probe_output(&output);
    let answered = match ended {
        _ if shell == RemoteShell::Posix => true,
        Ok(ended) => ended?,
        // It said something else and keeps the channel open.
        Err(_) => !output.is_empty(),
    };
    tracing::debug!(?shell, answered, "remote shell checked");
    if answered {
        Ok(shell)
    } else {
        Err(no_answer("the connection was lost or is too slow"))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::BoxFuture;
    use crate::scp::{RemoteExit, ScpPipe};

    /// Answers every command with `stdout` (or refuses it) and records what was asked.
    struct Answering {
        stdout: Option<&'static [u8]>,
        /// The connection is lost after that.
        lost: bool,
        /// The channel opens, and the server refuses to run anything on it.
        refuses_exec: bool,
        asked: Mutex<Vec<String>>,
    }

    impl Answering {
        fn new(stdout: Option<&'static [u8]>) -> Self {
            Self {
                stdout,
                lost: false,
                refuses_exec: false,
                asked: Mutex::new(Vec::new()),
            }
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl ScpConnector for Answering {
        fn open<'a>(&'a self, command: &'a str) -> BoxFuture<'a, Result<ScpPipe, TransferError>> {
            self.asked.lock().unwrap().push(command.to_owned());
            let lost = self.lost;
            Box::pin(async move {
                if self.refuses_exec {
                    return Err(TransferError::ExecRefused("exec refused".into()));
                }
                let stdout = self
                    .stdout
                    .ok_or_else(|| TransferError::Remote("refused".into()))?;
                Ok(ScpPipe {
                    reader: Box::new(std::io::Cursor::new(stdout.to_vec())),
                    writer: Box::new(tokio::io::sink()),
                    exit: Box::pin(async move {
                        RemoteExit {
                            closed: !lost,
                            ..RemoteExit::default()
                        }
                    }),
                })
            })
        }
    }

    const POSIX_REPLY: &[u8] = b"a\\\\b'c$d!e^f\n";

    #[tokio::test]
    async fn a_plain_path_never_asks_the_server() {
        let server = Answering::new(Some(POSIX_REPLY));
        let lines = CommandLines::default();
        let flags = CommandFlags::default();
        assert_eq!(
            lines
                .source(&server, "flash:/image.bin", flags)
                .await
                .unwrap(),
            "scp -f flash:/image.bin"
        );
        assert_eq!(
            lines.sink(&server, "-up", flags).await.unwrap(),
            "scp -t ./-up"
        );
        assert!(server.asked().is_empty());
    }

    #[tokio::test]
    async fn a_posix_shell_is_asked_once_and_gets_quoted_paths() {
        let server = Answering::new(Some(POSIX_REPLY));
        let lines = CommandLines::default();
        let flags = CommandFlags::default();
        assert_eq!(
            lines.source(&server, "/a b", flags).await.unwrap(),
            "scp -f '/a b'"
        );
        assert_eq!(
            lines.sink(&server, "/c&d", flags).await.unwrap(),
            "scp -t '/c&d'"
        );
        assert_eq!(server.asked(), [RemoteShell::PROBE]);
    }

    #[tokio::test]
    async fn any_other_answer_refuses_paths_that_need_quoting() {
        for answer in [
            &b"'printf' is not recognized as an internal or external command\r\n"[..],
            b"a\\b'c$d!e^f\n",
            b"",
        ] {
            let server = Answering::new(Some(answer));
            let lines = CommandLines::default();
            let flags = CommandFlags::default();
            for path in ["/a&calc.txt", "/x'; calc; '", "/%COMSPEC%"] {
                let refused = lines.source(&server, path, flags).await.unwrap_err();
                assert!(
                    refused.to_string().contains("not a POSIX shell"),
                    "{refused}"
                );
                assert!(lines.sink(&server, path, flags).await.is_err());
            }
            assert_eq!(server.asked(), [RemoteShell::PROBE], "{answer:?}");
            assert_eq!(
                lines.source(&server, "/plain", flags).await.unwrap(),
                "scp -f /plain"
            );
        }
    }

    #[tokio::test]
    async fn a_refused_check_is_an_answer_and_is_kept() {
        let mut server = Answering::new(None);
        server.refuses_exec = true;
        let lines = CommandLines::default();
        let flags = CommandFlags::default();

        for _ in 0..2 {
            let refused = lines.source(&server, "/a b", flags).await.unwrap_err();
            assert!(
                refused.to_string().contains("not a POSIX shell"),
                "{refused}"
            );
        }
        assert_eq!(server.asked(), [RemoteShell::PROBE]);
    }

    #[tokio::test]
    async fn no_answer_is_an_error_and_the_next_path_asks_again() {
        for stdout in [None, Some(&b""[..]), Some(b"a\\")] {
            let mut server = Answering::new(stdout);
            server.lost = true;
            let lines = CommandLines::default();
            let flags = CommandFlags::default();

            let refused = lines.source(&server, "/a b", flags).await.unwrap_err();
            assert!(refused.to_string().contains("did not answer"), "{refused}");

            server.stdout = Some(POSIX_REPLY);
            assert_eq!(
                lines.source(&server, "/a b", flags).await.unwrap(),
                "scp -f '/a b'"
            );
            assert_eq!(server.asked(), [RemoteShell::PROBE; 2]);
        }
    }
}
