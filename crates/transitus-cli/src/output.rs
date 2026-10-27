use std::io::{self, Write};
use std::path::Path;

use time::OffsetDateTime;
use transitus_script::host::{FileLog, LogSink, LogStream};

use crate::exit::Failure;

/// Where a run's lines go: printed lines to stdout, errors to stderr, and both to the log file
/// when there is one (`--log`, or the default of a detached run). The CLI's own messages are
/// prefixed with `transitus-cli:`; the file also gets a timestamped line where each run starts
/// and ends. Nothing secret is written: script arguments appear by name only.
pub struct Output {
    file: Option<FileLog>,
}

impl Output {
    pub fn new(log: Option<&Path>) -> Result<Self, Failure> {
        let file = match log {
            Some(path) => Some(open_log(path).map_err(|err| {
                Failure::usage(format!(
                    "the log file {} cannot be opened: {err}",
                    path.display()
                ))
            })?),
            None => None,
        };
        Ok(Self { file })
    }

    /// The console only, for tests and runs without a log file.
    pub fn console() -> Self {
        Self { file: None }
    }

    /// A message of the CLI itself (why a run could not start, how it ended early).
    pub fn note(&self, text: &str) {
        let line = format!("transitus-cli: {text}");
        let _ = writeln!(io::stderr().lock(), "{line}");
        self.to_file(&line);
    }

    /// A warning that does not stop the command, to stderr and the log file.
    pub fn warning(&self, text: &str) {
        let line = format!("warning: {text}");
        let _ = writeln!(io::stderr().lock(), "{line}");
        self.to_file(&line);
    }

    /// A timestamped line in the log file only.
    pub fn mark(&self, text: &str) {
        self.to_file(&format!(
            "[{}] {text}",
            timestamp(OffsetDateTime::now_utc())
        ));
    }

    fn to_file(&self, line: &str) {
        if let Some(file) = &self.file {
            file.line(LogStream::Output, line);
        }
    }
}

impl LogSink for Output {
    fn line(&self, stream: LogStream, text: &str) {
        // A closed pipe (`| head`) must not end the run.
        let _ = match stream {
            LogStream::Output => writeln!(io::stdout().lock(), "{text}"),
            LogStream::Error => writeln!(io::stderr().lock(), "error: {text}"),
        };
        if let Some(file) = &self.file {
            file.line(stream, text);
        }
    }
}

/// Opens `path` for appending, creating its folder first. On Unix a new log file is readable by
/// the owner only, since it holds whatever the scripts print.
fn open_log(path: &Path) -> io::Result<FileLog> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
    }
    FileLog::append(path)
}

pub(crate) fn timestamp(at: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_gets_output_errors_notes_and_timestamped_marks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("run.log");
        let output = Output::new(Some(&path)).expect("open");

        output.mark("run-script job.lua");
        output.line(LogStream::Output, "hello");
        output.line(LogStream::Error, "Lua: boom");
        output.note("the run exceeded --timeout");

        let text = std::fs::read_to_string(&path).expect("read");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].starts_with('[') && lines[0].ends_with("Z] run-script job.lua"));
        assert_eq!(
            lines[1..],
            [
                "hello",
                "error: Lua: boom",
                "transitus-cli: the run exceeded --timeout"
            ]
        );
    }

    #[test]
    fn timestamps_are_utc_iso_8601() {
        let at = OffsetDateTime::from_unix_timestamp(1_790_000_000).expect("time");

        assert_eq!(timestamp(at), "2026-09-21T14:13:20Z");
    }

    #[cfg(unix)]
    #[test]
    fn a_new_log_file_is_private_to_its_owner() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("logs").join("run.log");

        Output::new(Some(&path)).expect("open");

        let mode = std::fs::metadata(&path).expect("log").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
