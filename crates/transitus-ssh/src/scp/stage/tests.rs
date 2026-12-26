use std::collections::VecDeque;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, ReadBuf};

use super::*;
use crate::BoxFuture;
use crate::scp::{CommandLines, RemoteExit, ScpBackend, ScpOptions, ScpPipe};
use crate::transfer::{
    TransferOptions, TransferProtocol, TransferQueue, TransferRequest, TransferState,
};

/// What a command prints and how it ends; without a status the connection is lost then.
type Answer = (Vec<u8>, Option<u32>);

/// A POSIX server with an existing file that goes away during one of the commands of an upload.
/// `answer` gives the answers to the commands after the checks; `None` refuses the channel.
struct GoesAway {
    answer: fn(&str) -> Option<Answer>,
    commands: Mutex<Vec<String>>,
}

impl GoesAway {
    fn new(answer: fn(&str) -> Option<Answer>) -> Arc<Self> {
        Arc::new(Self {
            answer,
            commands: Mutex::default(),
        })
    }

    /// Uploads a file over an existing one.
    async fn upload(self: &Arc<Self>) -> TransferJob {
        let queue = TransferQueue::current();
        Arc::new(ScpBackend::new(self.clone(), ScpOptions::default())).register(&queue);
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("x");
        std::fs::write(&local, b"new").unwrap();
        let id = queue.enqueue(replacing(&local, "/srv/x")).unwrap();
        queue.wait(id).await.unwrap()
    }
}

fn replacing(local: &Path, remote: &str) -> TransferRequest {
    TransferRequest::upload(TransferProtocol::Scp, local, remote)
        .with_options(TransferOptions::default().agreed_to_replace())
}

fn failure(job: &TransferJob) -> &str {
    match &job.state {
        TransferState::Failed(reason) => reason,
        other => panic!("expected a failed job, got {other:?}"),
    }
}

impl ScpConnector for GoesAway {
    fn open<'a>(&'a self, command: &'a str) -> BoxFuture<'a, Result<ScpPipe, TransferError>> {
        self.commands.lock().unwrap().push(command.to_owned());
        let answer = if command == RemoteShell::PROBE {
            Some((b"a\\\\b'c$d!e^f\n".to_vec(), Some(0)))
        } else if command == PROGRAMS {
            Some((format!("{READY_MARK}\n").into_bytes(), Some(0)))
        } else if command.contains(SIBLING_MARK) {
            let look = format!("{FILE_MARK}\n{SIBLING_MARK}\n");
            Some((look.into_bytes(), Some(0)))
        } else {
            (self.answer)(command)
        };
        Box::pin(async move {
            let (stdout, status) = answer.ok_or_else(|| TransferError::Remote("gone".into()))?;
            Ok(ScpPipe {
                reader: Box::new(ByteByByte(stdout.into())),
                writer: Box::new(tokio::io::sink()),
                exit: Box::pin(async move {
                    RemoteExit {
                        status,
                        ..RemoteExit::default()
                    }
                }),
            })
        })
    }
}

/// Gives one byte per read, as acknowledgements arrive.
struct ByteByByte(VecDeque<u8>);

impl AsyncRead for ByteByByte {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Some(byte) = self.0.pop_front() {
            buf.put_slice(&[byte]);
        }
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn a_connection_lost_while_replacing_keeps_the_upload() {
    let server = GoesAway::new(|command| {
        Some(if command.starts_with("scp ") {
            // The acknowledgements of the start, the times, the header and the content.
            (vec![0; 4], Some(0))
        } else {
            (Vec::new(), None)
        })
    });

    let job = server.upload().await;

    assert!(failure(&job).contains(&job.remote_part()), "{job:?}");
    assert!(job.part_is_only_copy);
    let commands = server.commands.lock().unwrap();
    assert!(
        commands.last().unwrap().contains("cat < "),
        "nothing removes the upload afterwards: {commands:?}"
    );
}

#[tokio::test]
async fn a_connection_lost_while_sending_names_the_temporary_file() {
    let server = GoesAway::new(|command| {
        // Lost before the header is acknowledged; no channel opens after that.
        command.starts_with("scp ").then(|| (vec![0; 2], None))
    });

    let job = server.upload().await;

    let left = format!("may be left at `{}`", job.remote_part());
    assert!(failure(&job).contains(&left), "{job:?}");
    assert!(!job.part_is_only_copy, "the old file is untouched");
}

#[tokio::test]
async fn discarding_removes_the_temporary_file_but_never_an_only_copy() {
    for only_copy in [false, true] {
        let server = GoesAway::new(|_| Some((Vec::new(), Some(0))));
        let queue = TransferQueue::current();
        Arc::new(ScpBackend::new(server.clone(), ScpOptions::default())).register(&queue);
        let mut job = job();
        job.part_is_only_copy = only_copy;

        queue.discard_part(job.clone()).await;

        let commands = server.commands.lock().unwrap().clone();
        let removal = named(&job, "export LC_ALL=C; rm -rf -- PART");
        assert_eq!(commands.contains(&removal), !only_copy, "{commands:?}");
    }
}

/// An upload to `/srv/it's` whose temporary name is known only by `job.remote_part()`.
fn job() -> TransferJob {
    crate::transfer::tests::upload_job(TransferProtocol::Scp, "/srv/it's")
}

/// `command` with the names of `job` put in: `PART` and `DEST`.
fn named(job: &TransferJob, command: &str) -> String {
    command
        .replace("PART", &quote(&job.remote_part()).unwrap())
        .replace("DEST", r"'/srv/it'\''s'")
}

#[test]
fn a_finished_upload_replaces_contents_and_not_the_file_itself() {
    let (server, job) = (GoesAway::new(|_| None), job());
    let mut stage = Stage::new(&*server, &job, false).unwrap();

    assert_eq!(
        stage.replace_command(),
        named(&job, "cat < PART >| DEST && { rm -rf -- PART ; }")
    );
    stage.keep_times = true;
    assert_eq!(
        stage.replace_command(),
        named(
            &job,
            "cat < PART >| DEST && { touch -r PART DEST 2>/dev/null ; rm -rf -- PART ; }"
        )
    );
}

#[test]
fn a_new_name_is_taken_with_a_move_that_looks_first() {
    let (server, job) = (GoesAway::new(|_| None), job());

    assert_eq!(
        Stage::new(&*server, &job, false).unwrap().move_command(),
        named(
            &job,
            "export LC_ALL=C; if test -d DEST ; then echo transitus:exists ; \
             echo transitus:folder ; elif test -e DEST || test -L DEST ; then \
             echo transitus:exists ; echo transitus:file ; else mv -- PART DEST ; fi"
        )
    );
}

#[test]
fn both_copies_must_fit_unless_the_server_does_not_say() {
    // `df -Pk` of coreutils and BusyBox, with 100 KiB free.
    let coreutils = "Filesystem     1024-blocks     Used Available Capacity Mounted on\n\
                     overlay         1055762868 61186228       100       7% /\n";
    let busybox = "Filesystem           1024-blocks    Used Available Capacity Mounted on\n\
                   //nas/my share 50%   1055762868  61147296 100   6% /mnt/50% off\n";
    let old = "-rw-r--r-- 1 1000 1000 51200 Jan  1 00:00 /srv/x\n";
    for df in [coreutils, busybox] {
        let output = format!("{FILE_MARK}\n{old}{df}{SIBLING_MARK}\n");
        assert_eq!(free_bytes(&output), Some(100 * 1024), "{df}");
        // 100 KiB free and the 50 KiB of the old file hold two copies of 75 KiB.
        assert!(has_room(&output, 75 * 1024));
        assert!(!has_room(&output, 75 * 1024 + 1));
    }
    let large_old = old.replace("51200", "999999999");
    assert!(
        !has_room(&format!("{large_old}{coreutils}"), 100 * 1024 + 1),
        "the first copy needs free space"
    );
    assert!(!has_room(&coreutils.replace("  100 ", "   -5 "), 1));
    // No `df`, a file system without numbers, and no size of the old file.
    assert!(has_room(old, u64::MAX));
    assert!(has_room("proc - - - - /proc\n", u64::MAX));
    assert!(has_room(coreutils, 100 * 1024));
}

/// The commands in the shell of this computer.
#[cfg(unix)]
mod in_a_real_shell {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::os::unix::process::ExitStatusExt;
    use std::path::PathBuf;
    use std::time::UNIX_EPOCH;

    use super::*;
    use crate::transfer::{TransferBackend, TransferId, TransferOutcome};

    /// Runs each command with `sh`, which has `noclobber` set.
    #[derive(Default)]
    struct Sh {
        /// While set, no file can grow beyond a few hundred bytes, like on a full disk.
        full: Mutex<bool>,
    }

    impl ScpConnector for Sh {
        fn open<'a>(&'a self, command: &'a str) -> BoxFuture<'a, Result<ScpPipe, TransferError>> {
            let limit = if *self.full.lock().unwrap() {
                "ulimit -f 1; "
            } else {
                ""
            };
            let ran = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("set -C; {limit}{command}"))
                .output()
                .unwrap();
            let exit = RemoteExit {
                status: ran.status.code().and_then(|code| u32::try_from(code).ok()),
                signal: ran.status.signal().map(|signal| signal.to_string()),
                stderr: String::from_utf8_lossy(&ran.stderr).into_owned(),
                closed: true,
            };
            Box::pin(async move {
                Ok(ScpPipe {
                    reader: Box::new(std::io::Cursor::new(ran.stdout)),
                    writer: Box::new(tokio::io::sink()),
                    exit: Box::pin(async move { exit }),
                })
            })
        }
    }

    /// Takes the last step of an upload: over the destination, or again after a failure.
    struct LastStep(Arc<Sh>);

    impl TransferBackend for LastStep {
        fn run(
            &self,
            job: TransferJob,
            ctx: TransferContext,
        ) -> BoxFuture<'_, Result<TransferOutcome, TransferError>> {
            Box::pin(async move {
                ctx.progress.set_total(NEW.len() as u64);
                let stage = Stage::new(&*self.0, &job, true)?;
                if job.part_is_only_copy {
                    stage.rescue(&ctx).await?;
                } else {
                    std::fs::write(job.remote_part(), NEW).unwrap();
                    set_mode(Path::new(&job.remote_part()), 0o600);
                    stage.replace(&ctx).await?;
                }
                Ok(TransferOutcome::Completed)
            })
        }
    }

    const NEW: &[u8] = &[b'n'; 4000];

    struct Server {
        sh: Arc<Sh>,
        queue: TransferQueue,
        _dir: tempfile::TempDir,
        /// A folder whose name needs quoting.
        folder: PathBuf,
    }

    impl Server {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let folder = dir.path().join("it's $(a) dir");
            std::fs::create_dir(&folder).unwrap();
            let sh = Arc::new(Sh::default());
            let queue = TransferQueue::current();
            queue.register_backend(TransferProtocol::Scp, Arc::new(LastStep(sh.clone())));
            Self {
                sh,
                queue,
                _dir: dir,
                folder,
            }
        }

        fn job(&self, name: &str) -> TransferJob {
            let path = self.folder.join(name);
            crate::transfer::tests::upload_job(TransferProtocol::Scp, path.to_str().unwrap())
        }

        /// Replaces `x`, which was not possible, and leaves the upload as its only whole copy.
        async fn stranded(&self) -> TransferJob {
            *self.sh.full.lock().unwrap() = true;
            let to = self.folder.join("x");
            let request = replacing(Path::new("unused"), to.to_str().unwrap());
            let id = self.queue.enqueue(request).unwrap();
            let job = self.queue.wait(id).await.unwrap();
            assert!(job.part_is_only_copy, "{job:?}");
            assert_eq!(std::fs::read(job.remote_part()).unwrap(), NEW);
            job
        }

        async fn again(&self, id: TransferId) -> TransferJob {
            assert!(self.queue.retry(id));
            self.queue.wait(id).await.unwrap()
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<_> = std::fs::read_dir(&self.folder)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn mode(path: &Path) -> u32 {
        path.metadata().unwrap().mode() & 0o777
    }

    #[tokio::test]
    async fn the_look_before_an_upload_changes_nothing() {
        let server = Server::new();
        let at = |name: &str| server.folder.join(name);
        std::fs::write(at("file"), b"old").unwrap();
        let file = std::fs::File::options().write(true).open(at("file"));
        file.unwrap().set_modified(UNIX_EPOCH).unwrap();
        std::fs::create_dir(at("folder")).unwrap();
        symlink("nowhere", at("link")).unwrap();

        for (name, existing) in [
            ("new", Existing::Nothing),
            ("file", Existing::File),
            ("folder", Existing::Folder),
            ("link", Existing::File),
        ] {
            let job = server.job(name);
            std::fs::write(job.remote_part(), b"of an earlier attempt").unwrap();
            let stage = Stage::new(&*server.sh, &job, true).unwrap();
            let look = stage.prepare(3).await.unwrap();
            let expected = Look {
                existing,
                locked: false,
                staged: true,
            };
            assert_eq!(look, expected, "{name}");
        }

        assert_eq!(server.names(), ["file", "folder", "link"]);
        assert_eq!(std::fs::read(at("file")).unwrap(), b"old");
        let modified = at("file").metadata().unwrap().modified().unwrap();
        assert_eq!(modified, UNIX_EPOCH);
        let job = server.job("file");
        let stage = Stage::new(&*server.sh, &job, true).unwrap();
        let huge = stage.prepare(u64::MAX / 4).await.unwrap();
        assert!(!huge.staged, "no disk holds two such copies");
        // Nothing can be created in a folder that is not there.
        let job = server.job("missing/new");
        let stage = Stage::new(&*server.sh, &job, true).unwrap();
        assert!(!stage.prepare(3).await.unwrap().staged);
    }

    #[tokio::test]
    async fn a_name_that_was_taken_is_not_moved_over() {
        let server = Server::new();
        std::fs::write(server.folder.join("file"), b"theirs").unwrap();
        std::fs::create_dir(server.folder.join("folder")).unwrap();
        symlink("nowhere", server.folder.join("link")).unwrap();

        for (name, existing) in [
            ("file", Existing::File),
            ("folder", Existing::Folder),
            ("link", Existing::File),
            ("free", Existing::Nothing),
        ] {
            let job = server.job(name);
            std::fs::write(job.remote_part(), b"mine").unwrap();
            let stage = Stage::new(&*server.sh, &job, true).unwrap();
            assert_eq!(stage.move_in_place().await.unwrap(), existing, "{name}");
            let moved = existing == Existing::Nothing;
            assert_eq!(Path::new(&job.remote_part()).exists(), !moved);
            assert!(stage.discard().await);
        }

        assert_eq!(server.names(), ["file", "folder", "free", "link"]);
        let read = |name: &str| std::fs::read(server.folder.join(name)).unwrap();
        assert_eq!(
            (read("file"), read("free")),
            (b"theirs".into(), b"mine".into())
        );
    }

    #[tokio::test]
    async fn a_replaced_file_keeps_its_mode_and_links_with_noclobber_set() {
        let server = Server::new();
        let x = server.folder.join("x");
        std::fs::write(&x, b"old").unwrap();
        set_mode(&x, 0o640);
        std::fs::hard_link(&x, server.folder.join("other")).unwrap();

        let id = (server.queue)
            .enqueue(replacing(Path::new("unused"), x.to_str().unwrap()))
            .unwrap();
        let job = server.queue.wait(id).await.unwrap();

        assert_eq!(job.state, TransferState::Completed, "{job:?}");
        assert_eq!(std::fs::read(server.folder.join("other")).unwrap(), NEW);
        assert_eq!(mode(&x), 0o640);
        assert_eq!(server.names(), ["other", "x"]);
    }

    #[tokio::test]
    async fn restarting_a_failed_last_step_does_not_need_the_space_that_was_missing() {
        for still_full in [true, false] {
            let server = Server::new();
            let x = server.folder.join("x");
            std::fs::write(&x, b"old").unwrap();
            set_mode(&x, 0o644);
            let job = server.stranded().await;
            assert!(failure(&job).contains(&job.remote_part()), "{job:?}");
            *server.sh.full.lock().unwrap() = still_full;

            let job = server.again(job.id).await;

            assert_eq!(job.state, TransferState::Completed, "{job:?}");
            assert!(!job.part_is_only_copy);
            assert_eq!(std::fs::read(&x).unwrap(), NEW);
            assert_eq!(server.names(), ["x"]);
            assert_eq!(mode(&x), if still_full { 0o600 } else { 0o644 });
            assert_eq!(job.note.is_some(), still_full, "{job:?}");
        }
    }

    #[tokio::test]
    async fn a_link_is_not_replaced_by_a_restart() {
        let server = Server::new();
        std::fs::write(server.folder.join("real"), b"old").unwrap();
        symlink("real", server.folder.join("x")).unwrap();
        let job = server.stranded().await;

        let job = server.again(job.id).await;

        assert!(failure(&job).contains("make space"), "{job:?}");
        assert!(job.part_is_only_copy);
        assert_eq!(std::fs::read(job.remote_part()).unwrap(), NEW);
        assert!(server.folder.join("x").is_symlink());
    }

    #[tokio::test]
    async fn an_upload_that_is_gone_is_released_only_when_it_is_in_place() {
        for (there, in_place) in [(None, false), (Some(&NEW[1..]), false), (Some(NEW), true)] {
            let server = Server::new();
            let x = server.folder.join("x");
            std::fs::write(&x, b"old").unwrap();
            let job = server.stranded().await;
            std::fs::remove_file(job.remote_part()).unwrap();
            match there {
                Some(content) => std::fs::write(&x, content).unwrap(),
                None => std::fs::remove_file(&x).unwrap(),
            }

            let job = server.again(job.id).await;

            assert_eq!(job.part_is_only_copy, !in_place, "{job:?}");
            if !in_place {
                assert!(failure(&job).contains("upload the file again"), "{job:?}");
            }
            assert_eq!(std::fs::read(&x).ok().as_deref(), there);
        }
    }
}

/// A POSIX server that cannot start the check for the programs.
struct NoPrograms {
    /// How the check fails: the exec request is refused, or no channel opens.
    refused: bool,
    asked: Mutex<Vec<String>>,
}

impl ScpConnector for NoPrograms {
    fn open<'a>(&'a self, command: &'a str) -> BoxFuture<'a, Result<ScpPipe, TransferError>> {
        self.asked.lock().unwrap().push(command.to_owned());
        let probe = command == RemoteShell::PROBE;
        Box::pin(async move {
            if !probe {
                return Err(if self.refused {
                    TransferError::ExecRefused("exec refused".into())
                } else {
                    TransferError::Remote("no channel".into())
                });
            }
            Ok(ScpPipe {
                reader: Box::new(std::io::Cursor::new(b"a\\\\b'c$d!e^f\n".to_vec())),
                writer: Box::new(tokio::io::sink()),
                exit: Box::pin(async { RemoteExit::default() }),
            })
        })
    }
}

#[tokio::test]
async fn a_refused_check_for_the_programs_is_kept_and_a_missing_channel_is_not() {
    for (refused, times_asked) in [(true, 1), (false, 2)] {
        let connector = NoPrograms {
            refused,
            asked: Mutex::default(),
        };
        let commands = CommandLines::default();
        let server = Server {
            connector: &connector,
            commands: &commands,
        };
        for _ in 0..2 {
            match is_available(server).await {
                Ok(available) => assert!(refused && !available),
                Err(err) => assert!(!refused && err.to_string().contains("did not answer")),
            }
        }
        let asked = connector.asked.lock().unwrap();
        let checks = asked.iter().filter(|command| *command == PROGRAMS).count();
        assert_eq!(checks, times_asked, "refused: {refused}");
    }
}
