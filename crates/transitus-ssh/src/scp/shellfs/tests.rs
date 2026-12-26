use std::sync::Mutex;

use super::*;
use crate::transfer::TransferError;

const POSIX_REPLY: &[u8] = b"a\\\\b'c$d!e^f\n";

/// What the scripted server answers one command with.
#[derive(Clone, Default)]
struct Reply {
    stdout: Vec<u8>,
    stderr: String,
    status: u32,
}

impl Reply {
    fn ok(stdout: impl Into<Vec<u8>>) -> Self {
        Self {
            stdout: stdout.into(),
            ..Self::default()
        }
    }

    fn fail(status: u32, stderr: &str) -> Self {
        Self {
            stderr: stderr.to_owned(),
            status,
            ..Self::default()
        }
    }
}

type Script = Box<dyn Fn(&str) -> Option<Reply> + Send + Sync>;

/// Answers the shell probe like a POSIX shell (unless `shell` says otherwise) and every other
/// command through `script` (`None` refuses to open the channel), recording what was asked.
struct Scripted {
    shell: &'static [u8],
    /// Whether the connection is lost instead of a command ending.
    lost: Mutex<bool>,
    script: Script,
    asked: Mutex<Vec<String>>,
}

impl Scripted {
    fn new(script: impl Fn(&str) -> Option<Reply> + Send + Sync + 'static) -> Arc<Self> {
        Self::with_shell(POSIX_REPLY, script)
    }

    fn with_shell(
        shell: &'static [u8],
        script: impl Fn(&str) -> Option<Reply> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            shell,
            lost: Mutex::default(),
            script: Box::new(script),
            asked: Mutex::new(Vec::new()),
        })
    }

    /// The commands asked after the shell probe.
    fn commands(&self) -> Vec<String> {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|command| *command != RemoteShell::PROBE)
            .cloned()
            .collect()
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    fn fs(self: &Arc<Self>) -> ScpShellFs {
        ScpShellFs::new(self.clone())
    }
}

impl ScpConnector for Scripted {
    fn open<'a>(&'a self, command: &'a str) -> BoxFuture<'a, Result<ScpPipe, TransferError>> {
        self.asked.lock().unwrap().push(command.to_owned());
        let reply = if command == RemoteShell::PROBE {
            Some(Reply::ok(self.shell))
        } else {
            (self.script)(command)
        };
        let lost = *self.lost.lock().unwrap();
        Box::pin(async move {
            let reply = reply.ok_or_else(|| TransferError::Remote("refused".into()))?;
            let exit = RemoteExit {
                status: (!lost).then_some(reply.status),
                signal: None,
                stderr: reply.stderr,
                closed: !lost,
            };
            Ok(ScpPipe {
                reader: Box::new(std::io::Cursor::new(reply.stdout)),
                writer: Box::new(tokio::io::sink()),
                exit: Box::pin(async move { exit }),
            })
        })
    }
}

/// A word as a POSIX shell reads it, and whether any shell syntax in it was left unquoted.
#[derive(Debug, PartialEq, Eq)]
struct Word {
    text: String,
    bare_syntax: bool,
}

/// Splits a command line the way a POSIX shell does for single quotes, backslashes and blanks.
fn shell_words(line: &str) -> Vec<Word> {
    let mut words = Vec::new();
    let mut word: Option<Word> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        let current = word.get_or_insert_with(|| Word {
            text: String::new(),
            bare_syntax: false,
        });
        match c {
            '\'' => {
                for quoted in chars.by_ref() {
                    if quoted == '\'' {
                        break;
                    }
                    current.text.push(quoted);
                }
            }
            '\\' => current.text.extend(chars.next()),
            ' ' => {
                if let Some(done) = word.take().filter(|w| !w.text.is_empty()) {
                    words.push(done);
                }
            }
            c => {
                if "$`\";&|<>()*?[~#{}!\n".contains(c) {
                    current.bare_syntax = true;
                }
                current.text.push(c);
            }
        }
    }
    words.extend(word.filter(|w| !w.text.is_empty()));
    words
}

/// The words of `command` after the common prefix.
fn words_after_prefix(command: &str) -> Vec<Word> {
    let rest = command
        .strip_prefix(PREFIX)
        .unwrap_or_else(|| panic!("no prefix: {command}"));
    shell_words(rest)
}

/// Names a third party could choose, and the word the server must receive for each.
const HOSTILE: [(&str, &str); 10] = [
    ("/a b", "/a b"),
    ("/it's", "/it's"),
    ("/$(reboot)", "/$(reboot)"),
    ("/`id`", "/`id`"),
    ("/q\"x", "/q\"x"),
    ("/x; rm -rf ~", "/x; rm -rf ~"),
    ("/*?[g]", "/*?[g]"),
    ("/~", "/~"),
    ("-rf", "./-rf"),
    ("/'; touch x; '", "/'; touch x; '"),
];

fn all_ok(_: &str) -> Option<Reply> {
    Some(Reply::ok(Vec::new()))
}

#[tokio::test]
async fn every_path_reaches_the_server_as_one_literal_word() {
    let server = Scripted::new(all_ok);
    let fs = server.fs();
    for (path, expected) in HOSTILE {
        fs.create_dir(path).await.unwrap();
        fs.remove_file(path).await.unwrap();
        fs.remove_dir(path).await.unwrap();
        fs.set_permissions(path, 0o644).await.unwrap();
        let commands = server.commands();
        let tail = &commands[commands.len() - 4..];
        let shapes: [&[&str]; 4] = [
            &["mkdir", "--"],
            &["rm", "--"],
            &["rmdir", "--"],
            &["chmod", "--", "0644"],
        ];
        for (command, shape) in tail.iter().zip(shapes) {
            let words = words_after_prefix(command);
            let texts: Vec<&str> = words.iter().map(|w| w.text.as_str()).collect();
            assert_eq!(&texts[..shape.len()], shape, "{command}");
            assert_eq!(
                texts.len(),
                shape.len() + 1,
                "one word for the path: {command}"
            );
            let last = words.last().unwrap();
            assert_eq!(last.text, expected, "{command}");
            assert!(!last.bare_syntax, "unquoted shell syntax: {command}");
        }
    }
}

#[tokio::test]
async fn rename_quotes_both_paths_and_checks_the_target_in_the_same_line() {
    let server = Scripted::new(all_ok);
    let fs = server.fs();
    fs.rename("/from 'a'", "/to $(b)").await.unwrap();
    let command = server.commands().pop().unwrap();
    let words = words_after_prefix(&command);
    let texts: Vec<&str> = words.iter().map(|w| w.text.as_str()).collect();
    assert_eq!(
        texts,
        [
            "if",
            "test",
            "-e",
            "/to $(b)",
            "||",
            "test",
            "-L",
            "/to $(b)",
            ";",
            "then",
            "echo",
            EXISTS_MARK,
            ";",
            "else",
            "mv",
            "--",
            "/from 'a'",
            "/to $(b)",
            ";",
            "fi"
        ]
    );
    for index in [3, 7, 16, 17] {
        assert!(!words[index].bare_syntax, "{command}");
    }
}

#[tokio::test]
async fn a_rename_onto_an_existing_name_fails_as_exists() {
    let server = Scripted::new(|command| {
        Some(if command.contains(" mv -- ") {
            Reply::ok(format!("{EXISTS_MARK}\n"))
        } else {
            Reply::ok(Vec::new())
        })
    });
    let err = server.fs().rename("/a", "/b").await.unwrap_err();
    assert!(
        matches!(&err, SftpError::Exists(name) if name == "/b"),
        "{err}"
    );
}

#[tokio::test]
async fn unusable_paths_are_refused_before_anything_is_sent() {
    let server = Scripted::new(all_ok);
    let fs = server.fs();
    let long = format!("/{}", "a".repeat(5000));
    for path in ["/a\nb", "/a\0b", "/a\u{1b}[2J", "", long.as_str()] {
        assert!(fs.create_dir(path).await.is_err(), "{path:?}");
        assert!(fs.list(path).await.is_err(), "{path:?}");
        assert!(fs.rename("/ok", path).await.is_err(), "{path:?}");
    }
    assert!(server.commands().is_empty(), "{:?}", server.commands());
}

#[tokio::test]
async fn a_shell_that_is_not_posix_gets_no_command_at_all() {
    for answer in [
        &b"'printf' is not recognized as an internal or external command\r\n"[..],
        b"a\\b'c$d!e^f\n",
        b"",
    ] {
        let server = Scripted::with_shell(answer, all_ok);
        let fs = server.fs();
        assert!(fs.canonicalize(".").await.is_err());
        assert!(fs.list("/").await.is_err());
        assert!(fs.stat("/x").await.is_err());
        assert!(fs.create_dir("/d").await.is_err());
        assert!(fs.remove_file("/f").await.is_err());
        assert!(fs.remove_dir("/d").await.is_err());
        assert!(fs.rename("/a", "/b").await.is_err());
        let refused = fs.set_permissions("/f", 0o600).await.unwrap_err();
        assert!(
            refused.to_string().contains("not a POSIX shell"),
            "{refused}"
        );
        assert_eq!(fs.check().await, Err(ShellFsUnavailable::NotPosix));
        assert_eq!(server.asked(), [RemoteShell::PROBE]);
    }
}

#[tokio::test]
async fn a_shell_that_did_not_answer_is_asked_again() {
    let server = Scripted::with_shell(b"", all_ok);
    *server.lost.lock().unwrap() = true;
    let fs = server.fs();
    let unavailable = fs.check().await;
    assert!(
        matches!(&unavailable, Err(ShellFsUnavailable::CheckFailed(why)) if why.contains("did not answer")),
        "{unavailable:?}"
    );
    assert!(server.commands().is_empty(), "nothing else was sent");

    *server.lost.lock().unwrap() = false;
    assert_eq!(fs.check().await, Err(ShellFsUnavailable::NotPosix));
}

#[tokio::test]
async fn reading_and_writing_directly_are_refused_without_a_command() {
    let server = Scripted::new(all_ok);
    let fs = server.fs();
    assert!(matches!(
        fs.open_read("/f", 0).await,
        Err(SftpError::Unsupported(_))
    ));
    assert!(matches!(
        fs.open_write("/f", WriteMode::Truncate).await,
        Err(SftpError::Unsupported(_))
    ));
    assert!(server.asked().is_empty());
}

const BUSYBOX_LISTING: &str = "total 4\n\
    drwxr-xr-x    2 0        0             40 Jan  1  2020 dir\n\
    -rw-r--r--    1 0        0              5 Jan  1  2020 a b\n";

/// A busybox `ls`: no `-b`, no `--time-style`.
fn busybox(command: &str) -> Option<Reply> {
    Some(if command.contains("--time-style") {
        Reply::fail(
            1,
            "ls: unrecognized option '--time-style=+%s'\nBusyBox v1.36 usage",
        )
    } else if command.contains(" -lAnb ") || command.contains(" -ldnLb ") {
        Reply::fail(1, "ls: invalid option -- 'b'\nBusyBox v1.36 usage")
    } else if command.contains(" ls -lAn ") {
        Reply::ok(BUSYBOX_LISTING)
    } else {
        Reply::fail(127, "sh: unexpected")
    })
}

#[tokio::test]
async fn the_listing_falls_back_to_the_form_the_ls_takes_and_remembers_it() {
    let server = Scripted::new(busybox);
    let fs = server.fs();
    let entries = fs.list("/srv/").await.unwrap();
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["dir", "a b"]);
    assert_eq!(entries[0].kind, EntryKind::Dir);
    assert_eq!(entries[1].size, Some(5));
    assert_eq!(entries[1].mode, Some(0o644));
    assert_eq!(
        entries[1].modified,
        Some(UNIX_EPOCH + Duration::from_secs(1_577_836_800))
    );
    let tried = server.commands();
    assert_eq!(tried.len(), 3, "{tried:?}");
    assert!(tried[0].ends_with("TZ=UTC0 ls -lAnb --time-style=+%s -- /srv/."));
    assert!(tried[2].ends_with("TZ=UTC0 ls -lAn -- /srv/."));

    fs.list("/srv").await.unwrap();
    let again = server.commands();
    assert_eq!(again.len(), 4);
    assert_eq!(again[3], tried[2]);
}

#[tokio::test]
async fn a_path_error_ends_the_search_for_the_ls_form() {
    let server = Scripted::new(|command| {
        Some(Reply::fail(
            2,
            &format!(
                "ls: cannot access '{}': No such file or directory\n",
                command.rsplit(' ').next().unwrap()
            ),
        ))
    });
    let fs = server.fs();
    let err = fs.list("/gone").await.unwrap_err();
    assert!(
        matches!(&err, SftpError::NotFound(path) if path == "/gone"),
        "{err}"
    );
    assert_eq!(fs.stat("/gone").await.unwrap(), None);
    let commands = server.commands();
    assert_eq!(commands.len(), 2, "{commands:?}");
    assert!(commands[1].contains(" ls -ldnLb --time-style=+%s -- /gone"));
}

#[tokio::test]
async fn no_form_of_ls_working_is_an_error_naming_what_the_server_said() {
    let server = Scripted::new(|_| Some(Reply::fail(1, "ls: \u{1b}[31mbroken")));
    let err = server.fs().list("/").await.unwrap_err().to_string();
    assert!(err.contains("cannot list folders"), "{err}");
    assert!(err.contains("broken") && !err.contains('\u{1b}'), "{err}");
    assert_eq!(server.commands().len(), LsStyle::ALL.len());
}

#[tokio::test]
async fn a_listing_larger_than_the_limit_is_refused_not_shown_in_part() {
    let server = Scripted::new(|_| Some(Reply::ok(vec![b'a'; LIST_OUTPUT_LIMIT + 1])));
    let err = server.fs().list("/").await.unwrap_err().to_string();
    assert!(err.contains("too large"), "{err}");
}

#[tokio::test]
async fn a_listing_with_unreadable_entries_still_shows_the_rest() {
    let server = Scripted::new(|_| {
        Some(Reply {
            stdout: b"-rw-r--r-- 1 0 0 1 5 ok\n-????????? ? ? ? ? ? hidden\n".to_vec(),
            stderr: "ls: cannot access '/d/./hidden': Permission denied\n".into(),
            status: 1,
        })
    });
    let entries = server.fs().list("/d").await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "ok");
}

#[tokio::test]
async fn stat_follows_links_and_names_the_entry_after_the_path() {
    let server = Scripted::new(|command| {
        Some(Reply::ok(if command.ends_with("-- '/a b/c d'") {
            &b"drwxr-x--- 2 0 0 40 1793859710 /a\\ b/c\\ d\n"[..]
        } else {
            b""
        }))
    });
    let entry = server.fs().stat("/a b/c d").await.unwrap().unwrap();
    assert_eq!(entry.name, "c d");
    assert_eq!((entry.kind, entry.mode), (EntryKind::Dir, Some(0o750)));
    assert!(server.commands()[0].contains(" ls -ldnLb "));
}

#[tokio::test]
async fn failures_map_to_the_errors_of_the_remote_fs_contract() {
    for (stderr, check) in [
        (
            "mkdir: cannot create directory '/d': File exists",
            (|err: &SftpError| matches!(err, SftpError::Exists(_))) as fn(&SftpError) -> bool,
        ),
        (
            "mkdir: cannot create directory '/d': Permission denied",
            |err| matches!(err, SftpError::PermissionDenied(_)),
        ),
        (
            "mkdir: cannot create directory '/d/e': No such file or directory",
            |err| matches!(err, SftpError::NotFound(_)),
        ),
        ("mkdir: \u{1b}]0;title\u{7}odd", |err| {
            let text = err.to_string();
            text.contains("creating `/d` failed: exit status 1") && !text.contains('\u{1b}')
        }),
    ] {
        let server = Scripted::new(move |_| Some(Reply::fail(1, stderr)));
        let err = server.fs().create_dir("/d").await.unwrap_err();
        assert!(check(&err), "{stderr}: {err}");
    }
}

#[tokio::test]
async fn a_command_the_server_will_not_start_is_an_error() {
    let server = Scripted::new(|_| None);
    let err = server.fs().create_dir("/d").await.unwrap_err();
    assert!(err.to_string().contains("refused"), "{err}");
}

#[tokio::test]
async fn permissions_are_sent_as_four_octal_digits_after_the_options_end() {
    let server = Scripted::new(all_ok);
    server.fs().set_permissions("/f", 0o104_755).await.unwrap();
    assert_eq!(server.commands(), [format!("{PREFIX}chmod -- 4755 /f")]);
}

#[tokio::test]
async fn canonicalize_takes_only_one_absolute_path_back() {
    for (stdout, expected) in [
        (&b"/home/user\n"[..], Some("/home/user")),
        (b"/a b/'c'\n", Some("/a b/'c'")),
        (b"relative\n", None),
        (b"/a\n/b\n", None),
        (b"/no-newline", None),
        (b"", None),
    ] {
        let server = Scripted::new(move |_| Some(Reply::ok(stdout)));
        let answer = server.fs().canonicalize(".").await;
        assert_eq!(answer.ok().as_deref(), expected, "{stdout:?}");
        assert_eq!(
            server.commands(),
            [format!("{PREFIX}unset CDPATH; cd -- . && pwd -P")]
        );
    }
}

/// The tools check answering with `tools`, then the listing of the home folder.
fn with_tools(tools: &'static str) -> impl Fn(&str) -> Option<Reply> + Send + Sync {
    move |command| {
        Some(if command == ScpShellFs::TOOLS_PROBE {
            Reply::ok(tools)
        } else if command.contains(" ls ") {
            Reply::ok("total 0\n")
        } else {
            Reply::fail(127, "unexpected")
        })
    }
}

#[tokio::test]
async fn the_check_reports_which_changes_the_server_has_commands_for() {
    let server = Scripted::new(with_tools("ls\nmkdir\nrmdir\nrm\nmv\n"));
    let fs = server.fs();
    assert_eq!(fs.abilities(), FsAbilities::NONE);
    let abilities = fs.check().await.unwrap();
    assert_eq!(
        abilities,
        FsAbilities {
            set_permissions: false,
            ..FsAbilities::ALL
        }
    );
    assert_eq!(fs.abilities(), abilities);
    assert_eq!(fs.check().await.unwrap(), abilities);
    assert_eq!(
        server.commands().len(),
        2,
        "checked once: {:?}",
        server.commands()
    );

    let all = Scripted::new(with_tools("ls\nmkdir\nrmdir\nrm\nmv\nchmod\n"));
    assert_eq!(all.fs().check().await, Ok(FsAbilities::ALL));
    let no_rmdir = Scripted::new(with_tools("ls\nmkdir\nrm\nmv\nchmod\n"));
    assert!(!no_rmdir.fs().check().await.unwrap().remove);
}

#[tokio::test]
async fn a_server_without_a_working_ls_cannot_be_browsed() {
    let server = Scripted::new(with_tools("mkdir\nrm\n"));
    assert_eq!(server.fs().check().await, Err(ShellFsUnavailable::NoLs));

    let refused = Scripted::new(|_| None);
    assert!(matches!(
        refused.fs().check().await,
        Err(ShellFsUnavailable::CheckFailed(_))
    ));

    let broken = Scripted::new(|command| {
        Some(if command == ScpShellFs::TOOLS_PROBE {
            Reply::ok("ls\n")
        } else {
            Reply::fail(1, "ls: Bad system call")
        })
    });
    assert!(matches!(
        broken.fs().check().await,
        Err(ShellFsUnavailable::LsUnusable(_))
    ));
}
