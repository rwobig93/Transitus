//! A small legacy SCP server for the fixture: what `sshd` runs for `scp -t <dir>` (sink) and
//! `scp -f <path>` (source), served from a directory on disk behind the exec channel. It follows
//! OpenSSH's `scp.c` closely enough for the client to be exercised end to end, and it can be
//! made hostile: [`ScpServer::hostile_source`] answers `scp -f` with fixed bytes, and names
//! starting with `deny` are refused with an escape-laden error message.
//!
//! The real interoperability check is `scripts/scp-e2e.sh`, which runs the same client against
//! OpenSSH's `scp`.
//!
//! It uses no `russh` type, because the tests of `transitus-app` include this file by `#[path]`.

#![allow(dead_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use transitus_ssh::scp::ScpShellFs;
use transitus_ssh::scp::wire::RemoteShell;
use transitus_ssh::sftp::{EntryKind, mode};

/// What an SCP server run ended with.
pub struct ScpRun {
    pub status: u32,
    /// Text for the client's stderr stream.
    pub stderr: Option<String>,
}

/// How the server ends the channel after a run: the order of exit report, EOF and close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finish {
    /// Exit status, EOF, close: what sshd does.
    InOrder,
    /// EOF, then the exit status after this long, then close.
    StatusAfterEof(Duration),
    /// Exit status and EOF, and the channel stays open until the client gives up on it.
    NeverClose,
    /// Close before the exit status; a client cannot get the status after that.
    CloseBeforeStatus,
}

/// The login shell the server pretends to run, for the client's shell check
/// ([`RemoteShell::PROBE`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FakeShell {
    /// Prints what bash and dash print.
    Posix,
    /// Windows OpenSSH's default, `cmd.exe`, which has no `printf`.
    Cmd,
    /// PowerShell, which cannot even parse the probe.
    PowerShell,
    /// A network device that takes the line literally and knows no such command.
    NoShell,
}

impl FakeShell {
    /// `(stdout, stderr, exit status)` for the probe.
    fn probe_answer(self) -> (&'static [u8], &'static str, u32) {
        match self {
            Self::Posix => (b"a\\\\b'c$d!e^f\n", "", 0),
            Self::Cmd => (
                b"",
                "'printf' is not recognized as an internal or external command,\r\n",
                1,
            ),
            Self::PowerShell => (b"", "The string is missing the terminator: '.\r\n", 1),
            Self::NoShell => (b"\r\n% Invalid input detected at '^' marker.\r\n", "", 1),
        }
    }
}

/// The limits of the server's files and folders, as the look before an upload finds them.
#[derive(Clone, Copy, Debug, Default)]
pub struct BeforeUpload {
    /// Existing files cannot be written.
    pub locked: bool,
    /// Folders take no new names from the shell.
    pub no_new_names: bool,
    /// The free space `df` prints.
    pub free_kib: Option<u64>,
}

/// Serves `scp -t` and `scp -f` from `root`.
#[derive(Clone)]
pub struct ScpServer {
    /// Remote absolute paths are resolved below this directory.
    pub root: Arc<PathBuf>,
    /// When set, `scp -f` sends exactly these bytes (then waits for the client to hang up).
    pub hostile: Option<Arc<Vec<u8>>>,
    /// Behave like a host without an `scp` binary: exit 127 with a shell's complaint.
    pub missing: bool,
    /// After acknowledging a file header, create or empty the file and stop reading (a server that has stalled).
    pub stall_sink: bool,
    /// How the channel ends after the run.
    pub finish: Finish,
    /// The exit status of a run that went well (1 for a scp that reported item errors).
    pub exit_status: u32,
    /// What answers the shell check.
    pub shell: FakeShell,
    /// Refuse to run every command but `scp` and allow one open channel, as some network devices
    /// do.
    pub scp_only: bool,
    /// When set, the server refuses to open the next channel.
    pub refuse_next_channel: Arc<AtomicBool>,
    /// The commands of the POSIX shell for the client's shell file system (`ScpShellFs`);
    /// `None` answers them like a shell that has none of them.
    pub tools: Option<FakeTools>,
    /// When set, every `ls` of a folder prints exactly these bytes.
    pub hostile_ls: Option<Arc<Vec<u8>>>,
    /// Permission bits set by `chmod` or by `scp -t` for what it creates (the files on disk keep
    /// theirs), by remote path.
    pub modes: Arc<Mutex<HashMap<String, u32>>>,
    /// While set, a command that writes over an existing file empties it and fails, like a full
    /// disk.
    pub full_disk: Arc<AtomicBool>,
    /// What the shell says about a file that is there before an upload over it.
    pub before_upload: BeforeUpload,
    /// Called when everything an `scp -t` received is on disk, before the client hears of it.
    pub after_sink: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl ScpServer {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: Arc::new(root.into()),
            hostile: None,
            missing: false,
            stall_sink: false,
            finish: Finish::InOrder,
            exit_status: 0,
            shell: FakeShell::Posix,
            scp_only: false,
            refuse_next_channel: Arc::default(),
            tools: None,
            hostile_ls: None,
            modes: Arc::default(),
            full_disk: Arc::default(),
            before_upload: BeforeUpload::default(),
            after_sink: None,
        }
    }

    /// Answers the commands of the client's shell file system with `tools`.
    pub fn with_tools(mut self, tools: FakeTools) -> Self {
        self.tools = Some(tools);
        self
    }

    /// Makes every `ls` of a folder print `bytes`.
    pub fn hostile_listing(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.hostile_ls = Some(Arc::new(bytes.into()));
        self
    }

    pub fn with_shell(mut self, shell: FakeShell) -> Self {
        self.shell = shell;
        self
    }

    /// Whether the server refuses to run `command` at all.
    pub fn refuses(&self, command: &str) -> bool {
        self.scp_only && !command.starts_with("scp ")
    }

    /// Whether the server refuses to open this channel while `open` others are.
    pub fn refuses_channel(&self, open: usize) -> bool {
        (self.scp_only && open > 0) || self.refuse_next_channel.swap(false, Ordering::SeqCst)
    }

    /// Whether `command` is for this server: `scp`, the client's shell check or a command of its
    /// shell file system.
    pub fn handles(command: &str) -> bool {
        command.starts_with("scp ")
            || command == RemoteShell::PROBE
            || command == ScpShellFs::TOOLS_PROBE
            || command.starts_with(SHELL_PREFIX)
    }

    pub fn after_sink(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.after_sink = Some(Arc::new(hook));
        self
    }

    pub fn stalling(mut self) -> Self {
        self.stall_sink = true;
        self
    }

    pub fn hostile_source(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.hostile = Some(Arc::new(bytes.into()));
        self
    }

    pub fn finishing(mut self, finish: Finish) -> Self {
        self.finish = finish;
        self
    }

    pub fn exiting_with(mut self, status: u32) -> Self {
        self.exit_status = status;
        self
    }

    pub fn without_scp(mut self) -> Self {
        self.missing = true;
        self
    }

    /// The local path of a remote path.
    pub fn local(&self, remote: &str) -> PathBuf {
        self.root.join(remote.trim_start_matches('/'))
    }

    /// Runs the command a client sent; the stream is the exec channel.
    pub async fn serve<S>(&self, mut stream: S, command: &str) -> ScpRun
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if command == ScpShellFs::TOOLS_PROBE || command.starts_with(SHELL_PREFIX) {
            let (stdout, run) = self.shell_command(command);
            let _ = stream.write_all(&stdout).await;
            let _ = stream.shutdown().await;
            return run;
        }
        if command == RemoteShell::PROBE {
            let (stdout, stderr, status) = self.shell.probe_answer();
            let _ = stream.write_all(stdout).await;
            let _ = stream.shutdown().await;
            return ScpRun {
                status,
                stderr: Some(stderr.to_owned()).filter(|text| !text.is_empty()),
            };
        }
        if self.missing {
            return ScpRun {
                status: 127,
                stderr: Some("sh: 1: scp: not found\n".into()),
            };
        }
        let words = shell_split(command);
        let flag = |name: &str| words.iter().any(|w| w == name);
        let Some(path) = words.last().filter(|_| words.len() >= 3).cloned() else {
            return ScpRun {
                status: 1,
                stderr: Some("usage: scp [-dfprt] path\n".into()),
            };
        };
        let options = Flags {
            recursive: flag("-r"),
            times: flag("-p"),
            dir_target: flag("-d"),
        };
        let result = if flag("-t") {
            let result = self.sink(&mut stream, &path, options).await;
            if let (Ok(()), Some(hook)) = (&result, &self.after_sink) {
                hook();
            }
            result
        } else if flag("-f") {
            self.source(&mut stream, &path, options).await
        } else {
            Err("scp: not a sink or a source".to_owned())
        };
        let _ = stream.shutdown().await;
        match result {
            Ok(()) => ScpRun {
                status: self.exit_status,
                stderr: None,
            },
            Err(message) => ScpRun {
                status: 1,
                stderr: Some(format!("{message}\n")),
            },
        }
    }

    async fn sink<S>(&self, stream: &mut S, path: &str, flags: Flags) -> Result<(), String>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let target = self.local(path);
        let is_dir = tokio::fs::metadata(&target).await.is_ok_and(|m| m.is_dir());
        if flags.dir_target && !is_dir {
            send_error(stream, &format!("scp: {path}: Not a directory")).await;
            return Err(format!("scp: {path}: Not a directory"));
        }
        let mut current = vec![target];
        let mut times: Option<(u64, u64)> = None;
        let mut dir_times: Vec<Option<(u64, u64)>> = Vec::new();
        ack(stream).await;
        loop {
            let mut kind = [0u8; 1];
            if stream.read(&mut kind).await.map_err(|e| e.to_string())? == 0 {
                return Ok(());
            }
            let line = read_line(stream).await?;
            match kind[0] {
                b'T' => {
                    let fields: Vec<u64> = line.split(' ').filter_map(|f| f.parse().ok()).collect();
                    if fields.len() != 4 {
                        return fatal(stream, "scp: bad T record").await;
                    }
                    times = Some((fields[0], fields[2]));
                    ack(stream).await;
                }
                b'C' | b'D' => {
                    let (mode, size, name) = parse_entry(&line)?;
                    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
                        return fatal(stream, "scp: error: unexpected filename").await;
                    }
                    if name.starts_with("deny") {
                        send_error(stream, &format!("scp: \u{1b}[2J{name}: Permission denied"))
                            .await;
                        return Err("denied".into());
                    }
                    let path = current.last().expect("root").join(&name);
                    if kind[0] == b'D' {
                        if !flags.recursive {
                            return fatal(stream, "scp: D: unexpected record").await;
                        }
                        // Like OpenSSH: `-p` gives the mode to what exists too.
                        if tokio::fs::create_dir(&path).await.is_ok() || flags.times {
                            self.set_mode(&path, mode);
                        }
                        current.push(path);
                        dir_times.push(times.take());
                        ack(stream).await;
                        continue;
                    }
                    if !path.exists() || flags.times {
                        self.set_mode(&path, mode);
                    }
                    ack(stream).await;
                    let mut file = tokio::fs::File::create(&path)
                        .await
                        .map_err(|e| e.to_string())?;
                    if self.stall_sink {
                        std::future::pending::<()>().await;
                    }
                    let mut left = size;
                    let mut buffer = vec![0u8; 32 * 1024];
                    while left > 0 {
                        let want = usize::try_from(left.min(buffer.len() as u64)).unwrap_or(1);
                        let n = stream
                            .read(&mut buffer[..want])
                            .await
                            .map_err(|e| e.to_string())?;
                        if n == 0 {
                            return Err("scp: lost connection".into());
                        }
                        file.write_all(&buffer[..n])
                            .await
                            .map_err(|e| e.to_string())?;
                        left -= n as u64;
                    }
                    file.flush().await.map_err(|e| e.to_string())?;
                    let mut status = [0u8; 1];
                    stream
                        .read_exact(&mut status)
                        .await
                        .map_err(|e| e.to_string())?;
                    drop(file);
                    if let Some((mtime, _)) = times.take() {
                        set_mtime(&path, mtime);
                    }
                    ack(stream).await;
                }
                b'E' => {
                    if current.len() <= 1 {
                        return fatal(stream, "scp: E without a directory").await;
                    }
                    let done = current.pop().expect("checked");
                    if let Some(Some((mtime, _))) = dir_times.pop() {
                        set_mtime(&done, mtime);
                    }
                    ack(stream).await;
                }
                other => {
                    return fatal(
                        stream,
                        &format!("scp: expected control record, got {other}"),
                    )
                    .await;
                }
            }
        }
    }

    /// Records the mode of an item below the root.
    fn set_mode(&self, local: &Path, mode: u32) {
        if let Ok(below) = local.strip_prefix(self.root.as_path()) {
            let remote = format!("/{}", below.to_string_lossy().replace('\\', "/"));
            self.modes.lock().unwrap().insert(remote, mode);
        }
    }

    async fn source<S>(&self, stream: &mut S, path: &str, flags: Flags) -> Result<(), String>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        expect_ack(stream).await?;
        if let Some(bytes) = &self.hostile {
            stream.write_all(bytes).await.map_err(|e| e.to_string())?;
            stream.flush().await.map_err(|e| e.to_string())?;
            // Stay until the client hangs up, so its acknowledgements have somewhere to go.
            let mut sink = [0u8; 256];
            while stream.read(&mut sink).await.is_ok_and(|n| n > 0) {}
            return Ok(());
        }
        let local = self.local(path);
        let name = path
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or(path)
            .to_owned();
        let Ok(meta) = tokio::fs::metadata(&local).await else {
            send_error(stream, &format!("scp: {path}: No such file or directory")).await;
            return Err("no such file".into());
        };
        if meta.is_dir() && !flags.recursive {
            send_error(stream, &format!("scp: {path}: not a regular file")).await;
            return Err("not a regular file".into());
        }
        self.send_tree(stream, &local, &name, flags).await
    }

    async fn send_tree<S>(
        &self,
        stream: &mut S,
        local: &Path,
        name: &str,
        flags: Flags,
    ) -> Result<(), String>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        // Iterative walk: (path, name, entered) frames.
        enum Step {
            Enter(PathBuf, String),
            Leave,
        }
        let mut steps = vec![Step::Enter(local.to_owned(), name.to_owned())];
        while let Some(step) = steps.pop() {
            match step {
                Step::Leave => {
                    stream.write_all(b"E\n").await.map_err(|e| e.to_string())?;
                    expect_ack(stream).await?;
                }
                Step::Enter(path, name) => {
                    let meta = tokio::fs::metadata(&path)
                        .await
                        .map_err(|e| e.to_string())?;
                    if flags.times {
                        let mtime = meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map_or(0, |d| d.as_secs());
                        stream
                            .write_all(format!("T{mtime} 0 {mtime} 0\n").as_bytes())
                            .await
                            .map_err(|e| e.to_string())?;
                        expect_ack(stream).await?;
                    }
                    if meta.is_dir() {
                        stream
                            .write_all(format!("D0755 0 {name}\n").as_bytes())
                            .await
                            .map_err(|e| e.to_string())?;
                        expect_ack(stream).await?;
                        steps.push(Step::Leave);
                        let mut children = Vec::new();
                        let mut read = tokio::fs::read_dir(&path)
                            .await
                            .map_err(|e| e.to_string())?;
                        while let Some(entry) =
                            read.next_entry().await.map_err(|e| e.to_string())?
                        {
                            children.push((
                                entry.file_name().to_string_lossy().into_owned(),
                                entry.path(),
                            ));
                        }
                        // Popped last-first, so push in reverse to send in name order.
                        children.sort();
                        for (child, child_path) in children.into_iter().rev() {
                            steps.push(Step::Enter(child_path, child));
                        }
                    } else {
                        let data = tokio::fs::read(&path).await.map_err(|e| e.to_string())?;
                        stream
                            .write_all(format!("C0644 {} {name}\n", data.len()).as_bytes())
                            .await
                            .map_err(|e| e.to_string())?;
                        expect_ack(stream).await?;
                        stream.write_all(&data).await.map_err(|e| e.to_string())?;
                        stream.write_all(&[0]).await.map_err(|e| e.to_string())?;
                        expect_ack(stream).await?;
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Flags {
    recursive: bool,
    times: bool,
    dir_target: bool,
}

async fn ack<S: AsyncWrite + Unpin>(stream: &mut S) {
    let _ = stream.write_all(&[0]).await;
    let _ = stream.flush().await;
}

async fn send_error<S: AsyncWrite + Unpin>(stream: &mut S, message: &str) {
    let _ = stream
        .write_all(format!("\u{1}{message}\n").as_bytes())
        .await;
    let _ = stream.flush().await;
}

async fn fatal<S: AsyncWrite + Unpin>(stream: &mut S, message: &str) -> Result<(), String> {
    let _ = stream
        .write_all(format!("\u{2}{message}\n").as_bytes())
        .await;
    let _ = stream.flush().await;
    Err(message.to_owned())
}

async fn expect_ack<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(), String> {
    let mut byte = [0u8; 1];
    stream
        .read_exact(&mut byte)
        .await
        .map_err(|e| e.to_string())?;
    if byte[0] == 0 {
        Ok(())
    } else {
        Err(format!("client answered {}", byte[0]))
    }
}

async fn read_line<S: AsyncRead + Unpin>(stream: &mut S) -> Result<String, String> {
    let mut line = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        stream
            .read_exact(&mut byte)
            .await
            .map_err(|e| e.to_string())?;
        if byte[0] == b'\n' {
            return Ok(String::from_utf8_lossy(&line).into_owned());
        }
        line.push(byte[0]);
        if line.len() > 4096 {
            return Err("line too long".into());
        }
    }
}

/// `0644 123 name` (after the record letter).
fn parse_entry(line: &str) -> Result<(u32, u64, String), String> {
    let mut parts = line.splitn(3, ' ');
    let mode = parts
        .next()
        .and_then(|m| u32::from_str_radix(m, 8).ok())
        .ok_or("bad mode")?;
    let size = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or("bad size")?;
    let name = parts.next().ok_or("no name")?.to_owned();
    Ok((mode, size, name))
}

fn set_mtime(path: &Path, seconds: u64) {
    let when = UNIX_EPOCH + Duration::from_secs(seconds);
    let mut options = std::fs::OpenOptions::new();
    if path.is_dir() {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_FLAG_BACKUP_SEMANTICS: needed to open a directory handle.
            options.write(true).custom_flags(0x0200_0000);
        }
        #[cfg(not(windows))]
        options.read(true);
    } else {
        options.write(true);
    }
    let file = options.open(path);
    if let Ok(file) = file {
        let _ = file.set_modified(when);
    }
}

/// Splits a command line the way a POSIX shell would for the cases the client produces:
/// single quotes, backslash escapes outside quotes, plain words.
pub fn shell_split(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut started = false;
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                started = true;
                for q in chars.by_ref() {
                    if q == '\'' {
                        break;
                    }
                    word.push(q);
                }
            }
            '\\' => {
                started = true;
                if let Some(next) = chars.next() {
                    word.push(next);
                }
            }
            c if c.is_whitespace() => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            c => {
                started = true;
                word.push(c);
            }
        }
    }
    if started {
        words.push(word);
    }
    words
}

/// How every command of the client's shell file system starts.
const SHELL_PREFIX: &str = "export LC_ALL=C; ";

/// The `ls` of the fake shell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FakeLs {
    /// GNU coreutils: takes `-b` and `--time-style`.
    Gnu,
    /// Busybox: takes neither, prints names as they are with `?` for control characters, and
    /// text times.
    Busybox,
}

/// The programs of the fake POSIX shell, for the client's shell file system. `mkdir`, `rm`,
/// `rmdir` and `mv` are always there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FakeTools {
    pub ls: Option<FakeLs>,
    pub chmod: bool,
}

impl FakeTools {
    pub const GNU: Self = Self {
        ls: Some(FakeLs::Gnu),
        chmod: true,
    };
    pub const BUSYBOX: Self = Self {
        ls: Some(FakeLs::Busybox),
        chmod: true,
    };

    fn has(self, tool: &str) -> bool {
        match tool {
            "ls" => self.ls.is_some(),
            "chmod" => self.chmod,
            "mkdir" | "rm" | "rmdir" | "mv" => true,
            _ => false,
        }
    }
}

/// What a fake shell command printed and how it ended.
type ShellRun = (Vec<u8>, ScpRun);

fn shell_ok(stdout: impl Into<Vec<u8>>) -> ShellRun {
    (
        stdout.into(),
        ScpRun {
            status: 0,
            stderr: None,
        },
    )
}

fn shell_fail(status: u32, stderr: impl Into<String>) -> ShellRun {
    (
        Vec::new(),
        ScpRun {
            status,
            stderr: Some(format!("{}\n", stderr.into())),
        },
    )
}

impl ScpServer {
    /// Runs one command of the client's shell file system the way a POSIX shell with
    /// [`ScpServer::tools`] would, against the files under the root (which is also the home
    /// folder). Only the command shapes the client builds are understood.
    fn shell_command(&self, command: &str) -> ShellRun {
        let Some(tools) = self.tools else {
            return shell_fail(127, "sh: 1: not found");
        };
        if command == ScpShellFs::TOOLS_PROBE {
            let found: String = ["ls", "mkdir", "rmdir", "rm", "mv", "chmod"]
                .into_iter()
                .filter(|tool| tools.has(tool))
                .map(|tool| format!("{tool}\n"))
                .collect();
            return shell_ok(found);
        }
        let rest = &command[SHELL_PREFIX.len()..];
        if rest.starts_with("for c in cat mv rm ;") {
            return shell_ok("transitus:ready\n");
        }
        if let Some(cd) = rest.strip_prefix("unset CDPATH; ") {
            let words = shell_split(cd);
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            return match words.as_slice() {
                ["cd", "--", path, "&&", "pwd", "-P"] => match self.resolve(path) {
                    Some((remote, local)) if local.is_dir() => shell_ok(format!("{remote}\n")),
                    _ => shell_fail(2, format!("sh: 1: cd: can't cd to {path}")),
                },
                _ => shell_fail(2, "sh: 1: Syntax error"),
            };
        }
        let words = shell_split(rest);
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        if let Some(run) = self.staging_command(rest, &words) {
            return run;
        }
        match words.as_slice() {
            ["TZ=UTC0", "ls", options @ .., "--", path] => match tools.ls {
                Some(flavour) => self.ls(flavour, &options.join(" "), path),
                None => shell_fail(127, "sh: 1: ls: not found"),
            },
            ["mkdir", "--", path] => self.mkdir(path),
            ["rm", "--", path] => self.rm(path),
            ["rm", "-rf", "--", part] => self.rm_tree(part),
            ["rmdir", "--", path] => self.rmdir(path),
            ["chmod", "--", bits, path] if tools.chmod => self.chmod(bits, path),
            [
                "if",
                "test",
                "-e",
                target,
                "||",
                "test",
                "-L",
                again,
                ";",
                "then",
                "echo",
                mark,
                ";",
                "else",
                "mv",
                "--",
                from,
                to,
                ";",
                "fi",
            ] if target == again && again == to => self.mv_unless_taken(from, to, mark),
            [tool, ..] => shell_fail(127, format!("sh: 1: {tool}: not found")),
            [] => shell_ok(Vec::new()),
        }
    }

    /// The normalized remote path and its local path, relative paths from the root; `None`
    /// for one that climbs out of it.
    fn resolve(&self, remote: &str) -> Option<(String, PathBuf)> {
        let mut parts: Vec<&str> = Vec::new();
        for part in remote.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop()?;
                }
                other => parts.push(other),
            }
        }
        let mut local = self.root.to_path_buf();
        local.extend(&parts);
        Some((format!("/{}", parts.join("/")), local))
    }

    fn mode_of(&self, remote: &str, meta: &std::fs::Metadata) -> u32 {
        let default = if meta.is_dir() {
            0o755
        } else if meta.is_symlink() {
            0o777
        } else {
            0o644
        };
        self.modes
            .lock()
            .unwrap()
            .get(remote)
            .copied()
            .unwrap_or(default)
    }

    fn ls(&self, flavour: FakeLs, options: &str, path: &str) -> ShellRun {
        let accepted: &[&str] = match flavour {
            FakeLs::Gnu => &[
                "-lAnb --time-style=+%s",
                "-lAnb",
                "-lAn",
                "-1Apq",
                "-ldnLb --time-style=+%s",
                "-ldnLb",
                "-ldnL",
                "-1dLpq",
            ],
            FakeLs::Busybox => &["-lAn", "-ldnL"],
        };
        if !accepted.contains(&options) {
            return shell_fail(
                1,
                "ls: unrecognized option\nBusyBox v1.36.1 multi-call binary.\n\nUsage: ls [-1AaCxdLHRFplinshrSXvctu] [FILE]...",
            );
        }
        let style = LineStyle {
            names_only: options.starts_with("-1"),
            epoch: options.contains("--time-style"),
            escape: options.contains('b'),
            flavour,
        };
        let describe = options.starts_with("-ld") || options.starts_with("-1d");
        let missing = || {
            shell_fail(
                2,
                format!("ls: cannot access '{path}': No such file or directory"),
            )
        };
        let Some((remote, local)) = self.resolve(path) else {
            return missing();
        };
        let Ok(meta) = std::fs::metadata(&local) else {
            return missing();
        };
        if describe {
            return shell_ok(self.ls_line(style, &remote, path, &meta, None));
        }
        if !meta.is_dir() {
            return shell_fail(2, format!("ls: cannot access '{path}': Not a directory"));
        }
        if let Some(bytes) = &self.hostile_ls {
            return shell_ok(bytes.to_vec());
        }
        let mut entries: Vec<_> = match std::fs::read_dir(&local) {
            Ok(entries) => entries.filter_map(Result::ok).collect(),
            Err(err) => {
                return shell_fail(2, format!("ls: cannot open directory '{path}': {err}"));
            }
        };
        entries.sort_by_key(std::fs::DirEntry::file_name);
        let mut out = if style.names_only {
            String::new()
        } else {
            "total 0\n".to_owned()
        };
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            let target = meta
                .is_symlink()
                .then(|| std::fs::read_link(entry.path()).ok())
                .flatten()
                .map(|target| target.to_string_lossy().into_owned());
            let child = format!("{}/{name}", remote.trim_end_matches('/'));
            out.push_str(&self.ls_line(style, &child, &name, &meta, target));
        }
        shell_ok(out)
    }

    /// One line of `ls` output for the entry at `remote`, shown as `shown`.
    fn ls_line(
        &self,
        style: LineStyle,
        remote: &str,
        shown: &str,
        meta: &std::fs::Metadata,
        link: Option<String>,
    ) -> String {
        let shown_name = |name: &str| -> String {
            if style.escape {
                gnu_escape(name)
            } else {
                name.chars()
                    .map(|c| if c.is_control() { '?' } else { c })
                    .collect()
            }
        };
        if style.names_only {
            let slash = if meta.is_dir() { "/" } else { "" };
            return format!("{}{slash}\n", shown_name(shown));
        }
        let kind = if meta.is_symlink() {
            EntryKind::Symlink
        } else if meta.is_dir() {
            EntryKind::Dir
        } else {
            EntryKind::File
        };
        let perm = mode::symbolic(kind, self.mode_of(remote, meta));
        let size = if meta.is_dir() { 4096 } else { meta.len() };
        let seconds = meta
            .modified()
            .ok()
            .and_then(|at| at.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |since| since.as_secs());
        let arrow = link.map_or_else(String::new, |target| format!(" -> {}", shown_name(&target)));
        if style.epoch {
            return format!(
                "{perm} 1 1000 1000 {size} {seconds} {}{arrow}\n",
                shown_name(shown)
            );
        }
        let (year, month, day) = civil_date(seconds);
        let months = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let owner = if style.flavour == FakeLs::Busybox {
            "0        0"
        } else {
            "0 0"
        };
        format!(
            "{perm}    1 {owner} {size:>12} {} {day:>2}  {year} {}{arrow}\n",
            months[month as usize - 1],
            shown_name(shown)
        )
    }

    fn mkdir(&self, path: &str) -> ShellRun {
        let failed =
            |why: &str| shell_fail(1, format!("mkdir: cannot create directory '{path}': {why}"));
        let Some((_, local)) = self.resolve(path) else {
            return failed("Permission denied");
        };
        match std::fs::create_dir(&local) {
            Ok(()) => shell_ok(Vec::new()),
            Err(err) => failed(&io_text(&err)),
        }
    }

    fn rm(&self, path: &str) -> ShellRun {
        let failed = |why: &str| shell_fail(1, format!("rm: cannot remove '{path}': {why}"));
        let Some((remote, local)) = self.resolve(path) else {
            return failed("No such file or directory");
        };
        match std::fs::symlink_metadata(&local) {
            Err(_) => failed("No such file or directory"),
            Ok(meta) if meta.is_dir() => failed("Is a directory"),
            Ok(_) => match std::fs::remove_file(&local) {
                Ok(()) => {
                    self.modes.lock().unwrap().remove(&remote);
                    shell_ok(Vec::new())
                }
                Err(err) => failed(&io_text(&err)),
            },
        }
    }

    fn rm_tree(&self, path: &str) -> ShellRun {
        if let Some((_, local)) = self.resolve(path) {
            let _ = if local.is_dir() {
                std::fs::remove_dir_all(&local)
            } else {
                std::fs::remove_file(&local)
            };
        }
        shell_ok(Vec::new())
    }

    /// Runs `rest` if it is a command of an upload that goes to a temporary name.
    fn staging_command(&self, rest: &str, words: &[&str]) -> Option<ShellRun> {
        let after = |before: &[&str]| {
            let found = words
                .windows(before.len() + 1)
                .find(|w| w.starts_with(before));
            found.map(|found| found[before.len()])
        };
        if rest.contains("echo transitus:sibling") {
            Some(self.look_before_upload(after(&["rm", "-f", "--"])?, after(&["test", "-d"])?))
        } else if rest.contains("echo transitus:gone") {
            Some(self.finish_again(after(&["!", "-f"])?, after(&["ls", "-ldnL"])?))
        } else if rest.contains("echo transitus:exists ; echo transitus:folder") {
            let (part, dest) = (after(&["mv", "--"])?, after(&["test", "-d"])?);
            Some(match self.kind_mark(dest) {
                Some(kind) => shell_ok(format!("transitus:exists\n{kind}\n")),
                None => self.mv_unless_taken(part, dest, ""),
            })
        } else if let ["cat", "<", part, ">|", dest, "&&", ..] = words {
            Some(self.put_over(part, dest))
        } else {
            None
        }
    }

    /// What the client's commands print about the thing at `path`, if there is one.
    fn kind_mark(&self, path: &str) -> Option<&'static str> {
        let (_, local) = self.resolve(path)?;
        let meta = local.metadata().ok()?;
        Some(if meta.is_dir() {
            "transitus:folder"
        } else {
            "transitus:file"
        })
    }

    fn look_before_upload(&self, part: &str, dest: &str) -> ShellRun {
        self.rm_tree(part);
        let kind = self.kind_mark(dest);
        let mut out = kind.map_or_else(String::new, |kind| format!("{kind}\n"));
        if kind == Some("transitus:file") {
            if self.before_upload.locked {
                out.push_str("transitus:locked\n");
            }
            let size = std::fs::metadata(self.local(dest)).map_or(0, |meta| meta.len());
            out.push_str(&format!(
                "-rw-r--r-- 1 1000 1000 {size} Jan  1 00:00 {dest}\n"
            ));
            if let Some(free) = self.before_upload.free_kib {
                out.push_str("Filesystem 1024-blocks Used Available Capacity Mounted on\n");
                out.push_str(&format!("/dev/sda1 1000000 1 {free} 50% /\n"));
            }
        }
        if !self.before_upload.no_new_names {
            out.push_str("transitus:sibling\n");
        }
        shell_ok(out)
    }

    /// Writes the contents of `part` over the file `dest` with its time, then removes `part`.
    fn put_over(&self, part: &str, dest: &str) -> ShellRun {
        let (from, to) = (self.local(part), self.local(dest));
        let copied = || -> std::io::Result<()> {
            let modified = from.metadata()?.modified()?;
            std::fs::write(&to, b"")?;
            if self.full_disk.load(Ordering::SeqCst) {
                return Err(std::io::Error::other("No space left on device"));
            }
            std::fs::write(&to, std::fs::read(&from)?)?;
            if let Ok(since) = modified.duration_since(UNIX_EPOCH) {
                set_mtime(&to, since.as_secs());
            }
            Ok(())
        };
        match copied() {
            Ok(()) => self.rm_tree(part),
            Err(err) => shell_fail(1, format!("write error: {err}")),
        }
    }

    fn finish_again(&self, part: &str, dest: &str) -> ShellRun {
        let (from, to) = (self.local(part), self.local(dest));
        if !from.is_file() {
            let listed = std::fs::metadata(&to).map_or_else(
                |_| String::new(),
                |meta| {
                    format!(
                        "-rw-r--r-- 1 1000 1000 {} Jan  1 00:00 {dest}\n",
                        meta.len()
                    )
                },
            );
            return shell_ok(format!("transitus:gone\n{listed}"));
        }
        if !to.exists() {
            return self.mv_unless_taken(part, dest, "");
        }
        let written = self.put_over(part, dest);
        if written.1.status == 0 {
            return written;
        }
        match std::fs::rename(&from, &to) {
            Ok(()) => shell_ok("transitus:moved\n"),
            Err(err) => shell_fail(1, io_text(&err)),
        }
    }

    fn rmdir(&self, path: &str) -> ShellRun {
        let failed = |why: &str| shell_fail(1, format!("rmdir: failed to remove '{path}': {why}"));
        let Some((remote, local)) = self.resolve(path) else {
            return failed("No such file or directory");
        };
        let has_entries =
            || std::fs::read_dir(&local).is_ok_and(|mut entries| entries.next().is_some());
        match std::fs::symlink_metadata(&local) {
            Err(_) => failed("No such file or directory"),
            Ok(meta) if !meta.is_dir() => failed("Not a directory"),
            Ok(_) if has_entries() => failed("Directory not empty"),
            Ok(_) => match std::fs::remove_dir(&local) {
                Ok(()) => {
                    self.modes.lock().unwrap().remove(&remote);
                    shell_ok(Vec::new())
                }
                Err(err) => failed(&io_text(&err)),
            },
        }
    }

    fn chmod(&self, bits: &str, path: &str) -> ShellRun {
        let Ok(bits) = u32::from_str_radix(bits, 8) else {
            return shell_fail(1, format!("chmod: invalid mode: '{bits}'"));
        };
        match self.resolve(path) {
            Some((remote, local)) if local.exists() => {
                self.modes.lock().unwrap().insert(remote, bits);
                shell_ok(Vec::new())
            }
            _ => shell_fail(
                1,
                format!("chmod: cannot access '{path}': No such file or directory"),
            ),
        }
    }

    fn mv_unless_taken(&self, from: &str, to: &str, mark: &str) -> ShellRun {
        let failed =
            |why: &str| shell_fail(1, format!("mv: cannot move '{from}' to '{to}': {why}"));
        let (Some((old, source)), Some((new, target))) = (self.resolve(from), self.resolve(to))
        else {
            return failed("Permission denied");
        };
        if std::fs::symlink_metadata(&target).is_ok() {
            return shell_ok(format!("{mark}\n"));
        }
        match std::fs::rename(&source, &target) {
            Ok(()) => {
                let mut modes = self.modes.lock().unwrap();
                if let Some(bits) = modes.remove(&old) {
                    modes.insert(new, bits);
                }
                shell_ok(Vec::new())
            }
            Err(err) => failed(&io_text(&err)),
        }
    }
}

/// How the fake `ls` writes one line.
#[derive(Clone, Copy)]
struct LineStyle {
    names_only: bool,
    epoch: bool,
    escape: bool,
    flavour: FakeLs,
}

/// The error text a C library gives for `err`.
fn io_text(err: &std::io::Error) -> String {
    match err.kind() {
        std::io::ErrorKind::NotFound => "No such file or directory".into(),
        std::io::ErrorKind::AlreadyExists => "File exists".into(),
        std::io::ErrorKind::PermissionDenied => "Permission denied".into(),
        _ => err.to_string(),
    }
}

/// A name as GNU `ls -b` prints it in the C locale: `\` and spaces escaped, every byte that is
/// not printable ASCII as three octal digits.
pub fn gnu_escape(name: &str) -> String {
    let mut out = String::new();
    for byte in name.bytes() {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b' ' => out.push_str("\\ "),
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            0x21..=0x7e => out.push(char::from(byte)),
            other => out.push_str(&format!("\\{other:03o}")),
        }
    }
    out
}

/// `(year, month, day)` (UTC) of `seconds` since the epoch.
fn civil_date(seconds: u64) -> (i64, u32, u32) {
    let days = i64::try_from(seconds / 86_400).unwrap_or(0) + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = u32::try_from(day_of_year - (153 * shifted_month + 2) / 5 + 1).unwrap_or(1);
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let month = u32::try_from(month).unwrap_or(1);
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}
