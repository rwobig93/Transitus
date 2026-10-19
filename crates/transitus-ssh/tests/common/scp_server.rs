//! A small legacy SCP server for the fixture: what `sshd` runs for `scp -t <dir>` (sink) and
//! `scp -f <path>` (source), served from a directory on disk behind the exec channel. It follows
//! OpenSSH's `scp.c` closely enough for the client to be exercised end to end, and it can be
//! made hostile: [`ScpServer::hostile_source`] answers `scp -f` with fixed bytes, and names
//! starting with `deny` are refused with an escape-laden error message.
//!
//! The real interoperability check is `scripts/scp-e2e.sh`, which runs the same client against
//! OpenSSH's `scp`.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use transitus_ssh::scp::wire::RemoteShell;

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

/// Serves `scp -t` and `scp -f` from `root`.
#[derive(Clone)]
pub struct ScpServer {
    /// Remote absolute paths are resolved below this directory.
    pub root: Arc<PathBuf>,
    /// When set, `scp -f` sends exactly these bytes (then waits for the client to hang up).
    pub hostile: Option<Arc<Vec<u8>>>,
    /// Behave like a host without an `scp` binary: exit 127 with a shell's complaint.
    pub missing: bool,
    /// After acknowledging a file header, stop reading (a server that has stalled).
    pub stall_sink: bool,
    /// How the channel ends after the run.
    pub finish: Finish,
    /// The exit status of a run that went well (1 for a scp that reported item errors).
    pub exit_status: u32,
    /// What answers the shell check.
    pub shell: FakeShell,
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
        }
    }

    pub fn with_shell(mut self, shell: FakeShell) -> Self {
        self.shell = shell;
        self
    }

    /// Whether `command` is for this server: `scp` or the client's shell check.
    pub fn handles(command: &str) -> bool {
        command.starts_with("scp ") || command == RemoteShell::PROBE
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
            self.sink(&mut stream, &path, options).await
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
                        let _ = tokio::fs::create_dir(&path).await;
                        current.push(path);
                        dir_times.push(times.take());
                        ack(stream).await;
                        continue;
                    }
                    let _ = mode;
                    ack(stream).await;
                    if self.stall_sink {
                        std::future::pending::<()>().await;
                    }
                    let mut file = tokio::fs::File::create(&path)
                        .await
                        .map_err(|e| e.to_string())?;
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
                    if flags.times
                        && let Some((mtime, _)) = times.take()
                    {
                        set_mtime(&path, mtime);
                    }
                    ack(stream).await;
                }
                b'E' => {
                    if current.len() <= 1 {
                        return fatal(stream, "scp: E without a directory").await;
                    }
                    let done = current.pop().expect("checked");
                    if let Some(Some((mtime, _))) = dir_times.pop()
                        && flags.times
                    {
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
