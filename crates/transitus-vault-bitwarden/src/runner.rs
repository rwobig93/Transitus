//! Runs the `bw` executable as a short-lived child process.
//!
//! Every call starts from an empty environment plus [`INHERITED_ENV`], so variables such as
//! `NODE_OPTIONS` (code injection into Node) or a stray `BW_SESSION` never reach the CLI. The
//! only secrets a child gets are the ones a call names, as environment variables; argv is
//! readable by other local users and never carries one.

use std::env;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use transitus_process_tree::ProcessTree;
use zeroize::Zeroizing;

/// The variable that points the CLI at its data directory (login, settings, encrypted vault).
pub const DATA_DIR_VAR: &str = "BITWARDENCLI_APPDATA_DIR";
/// The variable the CLI reads its session key from.
pub const SESSION_VAR: &str = "BW_SESSION";
/// Variables passed on from this process to every `bw` call; everything else is dropped. The
/// home and profile folders let the CLI find its default data directory, `SystemRoot` and the
/// temp folders keep Node working on Windows, and `PATH`/`PATHEXT` let an npm shim find
/// `node`.
pub const INHERITED_ENV: &[&str] = &[
    "PATH",
    "PATHEXT",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "XDG_CONFIG_HOME",
    "SystemRoot",
    "TEMP",
    "TMP",
    "TMPDIR",
];

/// Makes `cmd.exe` (which runs an npm `bw.cmd` shim) skip the current directory when it looks
/// up `node`.
#[cfg(windows)]
const NO_CWD_LOOKUP_VAR: &str = "NoDefaultCurrentDirectoryInExePath";

/// How often a running child is checked for exit while its output is still open.
const POLL: Duration = Duration::from_millis(20);

/// Time and size limits for `bw` calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// `bw unlock` runs the key derivation, which can take a while on a slow machine.
    pub unlock_timeout: Duration,
    pub call_timeout: Duration,
    /// A call whose stdout grows past this fails.
    pub stdout_cap: usize,
    /// Stderr past this is read and discarded.
    pub stderr_cap: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            unlock_timeout: Duration::from_secs(60),
            call_timeout: Duration::from_secs(20),
            stdout_cap: 1024 * 1024,
            stderr_cap: 4 * 1024,
        }
    }
}

/// What a finished call left behind. Both streams are zeroized on drop: stdout carries
/// session keys and item secrets, and stderr is never trusted to be free of them.
pub(crate) struct Output {
    pub status: ExitStatus,
    pub stdout: Zeroizing<Vec<u8>>,
    pub stderr: Zeroizing<Vec<u8>>,
}

impl Output {
    /// Case-insensitive match on stderr, for the CLI's fixed error messages.
    pub fn stderr_says(&self, phrase: &str) -> bool {
        contains_ignore_ascii_case(&self.stderr, phrase.as_bytes())
    }
}

/// Matches on the bytes so no plain copy of the secret-bearing stderr is allocated.
fn contains_ignore_ascii_case(haystack: &[u8], phrase: &[u8]) -> bool {
    phrase.is_empty()
        || haystack
            .windows(phrase.len())
            .any(|window| window.eq_ignore_ascii_case(phrase))
}

#[derive(Debug)]
pub(crate) enum RunError {
    /// The executable could not be started; the kind only, the message may echo arguments.
    Spawn(io::ErrorKind),
    Timeout,
    StdoutTooLarge,
    Io(io::ErrorKind),
}

/// One `bw` executable and the data directory it is pointed at.
#[derive(Debug)]
pub(crate) struct Cli {
    executable: PathBuf,
    data_dir: Option<PathBuf>,
    limits: Limits,
}

impl Cli {
    pub fn new(executable: PathBuf, data_dir: Option<PathBuf>, limits: Limits) -> Self {
        Self {
            executable,
            data_dir,
            limits,
        }
    }

    pub fn executable(&self) -> &Path {
        &self.executable
    }

    pub fn data_dir(&self) -> Option<&Path> {
        self.data_dir.as_deref()
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    pub fn with_limits(self, limits: Limits) -> Self {
        Self { limits, ..self }
    }

    /// Runs `bw <args>` with `secrets` as extra environment variables, waiting at most
    /// `timeout`. A child that overruns the time or the stdout cap is killed.
    pub fn run(
        &self,
        args: &[&str],
        secrets: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<Output, RunError> {
        self.run_or_linger(args, secrets, timeout)
            .map_err(|(error, _)| error)
    }

    /// [`Self::run`], handing back with the error of a call that was killed what it may have
    /// left running.
    pub fn run_or_linger(
        &self,
        args: &[&str],
        secrets: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<Output, (RunError, Option<Lingering>)> {
        let (mut child, tree) = ProcessTree::spawn(&mut self.command(args, secrets))
            .map_err(|error| (RunError::Spawn(error.kind()), None))?;
        let events = self.read_streams(&mut child);
        self.wait(&mut child, &events, Instant::now() + timeout)
            .map_err(|error| {
                // The whole tree goes, so a wrapper's `node` grandchild cannot finish the call
                // later; one that escaped the tree is what [`Lingering`] is for.
                tree.kill();
                let _ = child.kill();
                let _ = child.wait();
                (error, Some(Lingering { events }))
            })
    }

    fn command(&self, args: &[&str], secrets: &[(&str, &str)]) -> Command {
        let mut command = Command::new(&self.executable);
        command
            .args(args)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for name in INHERITED_ENV {
            if let Some(value) = env::var_os(name) {
                command.env(name, value);
            }
        }
        if let Some(dir) = &self.data_dir {
            command.env(DATA_DIR_VAR, dir);
        }
        for (name, value) in secrets {
            command.env(name, value);
        }
        // The working directory is the executable's own folder, never wherever this process
        // happens to run, so a shim cannot pick up a planted `node` from there.
        if let Some(dir) = self.executable.parent() {
            command.current_dir(dir);
        }
        #[cfg(windows)]
        command.env(NO_CWD_LOOKUP_VAR, "1");
        command
    }

    fn read_streams(&self, child: &mut Child) -> Receiver<Event> {
        let (sender, events) = mpsc::channel();
        if let Some(stdout) = child.stdout.take() {
            let sender = sender.clone();
            let cap = self.limits.stdout_cap;
            thread::spawn(move || {
                let _ = sender.send(Event::Stdout(read_capped(stdout, cap, Overflow::Fail)));
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let cap = self.limits.stderr_cap;
            thread::spawn(move || {
                let _ = sender.send(Event::Stderr(read_capped(stderr, cap, Overflow::Discard)));
            });
        }
        events
    }

    fn wait(
        &self,
        child: &mut Child,
        events: &Receiver<Event>,
        deadline: Instant,
    ) -> Result<Output, RunError> {
        let mut status = None;
        let mut stdout = None;
        let mut stderr = None;
        loop {
            if status.is_none() {
                status = child
                    .try_wait()
                    .map_err(|error| RunError::Io(error.kind()))?;
            }
            if let (Some(status), Some(_), Some(_)) = (status, &stdout, &stderr) {
                return Ok(Output {
                    status,
                    stdout: stdout.take().unwrap_or_default(),
                    stderr: stderr.take().unwrap_or_default(),
                });
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(RunError::Timeout);
            }
            let wait = if status.is_some() {
                deadline - now
            } else {
                (deadline - now).min(POLL)
            };
            match events.recv_timeout(wait) {
                Ok(Event::Stdout(read)) => match read {
                    Ok(Some(bytes)) => stdout = Some(bytes),
                    Ok(None) => return Err(RunError::StdoutTooLarge),
                    Err(error) => return Err(RunError::Io(error.kind())),
                },
                Ok(Event::Stderr(read)) => match read {
                    Ok(bytes) => stderr = Some(bytes.unwrap_or_default()),
                    Err(error) => return Err(RunError::Io(error.kind())),
                },
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    if stdout.is_none() || stderr.is_none() {
                        return Err(RunError::Io(io::ErrorKind::BrokenPipe));
                    }
                    // Both streams are in; only the exit status is outstanding.
                    thread::sleep(POLL.min(deadline.saturating_duration_since(now)));
                }
            }
        }
    }
}

/// The output pipes of a killed call. A grandchild that holds them (the `node` under a shell
/// wrapper) keeps them open while it runs; one that does not, such as the `node` under an npm
/// `bw.cmd` shim on Windows, can outlive them.
pub(crate) struct Lingering {
    events: Receiver<Event>,
}

impl Lingering {
    /// Waits at most `within` for every process of the call to end, i.e. for both pipe
    /// readers to finish; `true` when they did. What the call still printed is dropped
    /// zeroized.
    pub fn wait_ended(self, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        loop {
            match self
                .events
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                Ok(event) => drop(event),
                Err(RecvTimeoutError::Disconnected) => return true,
                Err(RecvTimeoutError::Timeout) => return false,
            }
        }
    }
}

enum Event {
    Stdout(io::Result<Option<Zeroizing<Vec<u8>>>>),
    Stderr(io::Result<Option<Zeroizing<Vec<u8>>>>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Overflow {
    /// Stop reading and report `None`; the caller kills the child.
    Fail,
    /// Keep the first `cap` bytes and drain the rest, so the child never blocks on a full
    /// pipe.
    Discard,
}

/// Reads `pipe` to its end into a buffer allocated once at `cap + 1` bytes, so growing it
/// never leaves an unzeroized copy behind. `None` when the output passed `cap` and
/// `overflow` is [`Overflow::Fail`].
fn read_capped(
    mut pipe: impl Read,
    cap: usize,
    overflow: Overflow,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut buffer = Zeroizing::new(vec![0_u8; cap.saturating_add(1)]);
    let mut len = 0;
    loop {
        if len == buffer.len() {
            match overflow {
                Overflow::Fail => return Ok(None),
                Overflow::Discard => {
                    drain(&mut pipe)?;
                    len = cap;
                    break;
                }
            }
        }
        match pipe.read(&mut buffer[len..]) {
            Ok(0) => break,
            Ok(read) => len += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    buffer.truncate(len);
    Ok(Some(buffer))
}

fn drain(pipe: &mut impl Read) -> io::Result<()> {
    let mut scratch = Zeroizing::new([0_u8; 4096]);
    loop {
        match pipe.read(&mut scratch[..]) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_within_the_cap_is_kept_whole() {
        let read = read_capped(&b"abc"[..], 3, Overflow::Fail).expect("read");
        assert_eq!(
            read.as_deref().map(|bytes| bytes.as_slice()),
            Some(&b"abc"[..])
        );
    }

    #[test]
    fn stdout_past_the_cap_fails() {
        let read = read_capped(&b"abcd"[..], 3, Overflow::Fail).expect("read");
        assert!(read.is_none());
    }

    #[test]
    fn stderr_phrases_match_regardless_of_case() {
        assert!(contains_ignore_ascii_case(
            b"Error: Invalid Master Password.",
            b"invalid master password"
        ));
        assert!(!contains_ignore_ascii_case(b"other", b"not found"));
        assert!(!contains_ignore_ascii_case(b"no", b"not found"));
    }

    #[test]
    fn stderr_matching_tolerates_invalid_utf8() {
        assert!(contains_ignore_ascii_case(
            &[
                0xff, 0xfe, b' ', b'N', b'O', b'T', b' ', b'F', b'O', b'U', b'N', b'D', 0x80
            ],
            b"not found"
        ));
    }

    #[test]
    fn stderr_past_the_cap_is_truncated() {
        let read = read_capped(&[b'e'; 10_000][..], 16, Overflow::Discard).expect("read");
        assert_eq!(read.map(|bytes| bytes.len()), Some(16));
    }
}
