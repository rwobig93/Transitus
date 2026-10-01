use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// Which kind of line a script run produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogStream {
    /// What the script printed.
    Output,
    /// Why the run failed, written by the host when it ends.
    Error,
}

/// Where a run's log lines go: the GUI's log panel, a file for headless runs (8-4). Script
/// output is never sent to the application log, since it may hold anything the script read.
pub trait LogSink: Send + Sync {
    fn line(&self, stream: LogStream, text: &str);
}

/// The log of one run: forwards to its sink until [`RunLog::MAX_BYTES`] were written, then
/// notes the truncation once and drops the rest, so a printing loop cannot flood the sink.
pub struct RunLog {
    sink: Arc<dyn LogSink>,
    written: AtomicUsize,
    truncated: AtomicBool,
}

impl RunLog {
    pub const MAX_BYTES: usize = 8 * 1024 * 1024;

    pub fn new(sink: Arc<dyn LogSink>) -> Self {
        Self {
            sink,
            written: AtomicUsize::new(0),
            truncated: AtomicBool::new(false),
        }
    }

    pub fn print(&self, text: &str) {
        let total = self.written.fetch_add(text.len(), Ordering::Relaxed) + text.len();
        if total <= Self::MAX_BYTES {
            self.sink.line(LogStream::Output, text);
        } else if !self.truncated.swap(true, Ordering::Relaxed) {
            self.sink.line(
                LogStream::Error,
                "output truncated: the run printed too much",
            );
        }
    }

    pub fn error(&self, text: &str) {
        self.sink.line(LogStream::Error, text);
    }
}

/// A log file for headless runs, appended to line by line.
pub struct FileLog(Mutex<File>);

impl FileLog {
    pub fn append(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self(Mutex::new(file)))
    }
}

impl LogSink for FileLog {
    fn line(&self, stream: LogStream, text: &str) {
        let tag = match stream {
            LogStream::Output => "",
            LogStream::Error => "error: ",
        };
        let mut file = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        // A log that cannot be written must not end the run.
        let _ = writeln!(file, "{tag}{text}");
    }
}

/// Keeps every line in memory, for tests.
#[derive(Default)]
pub struct MemoryLog(Mutex<Vec<(LogStream, String)>>);

impl MemoryLog {
    pub fn lines(&self) -> Vec<(LogStream, String)> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl LogSink for MemoryLog {
    fn line(&self, stream: LogStream, text: &str) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((stream, text.to_owned()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_past_the_cap_is_dropped_with_one_note() {
        let memory = Arc::new(MemoryLog::default());
        let log = RunLog::new(memory.clone());
        let chunk = "x".repeat(RunLog::MAX_BYTES / 2);

        for _ in 0..4 {
            log.print(&chunk);
        }

        let lines = memory.lines();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[2].0, LogStream::Error);
    }

    #[test]
    fn a_file_log_tags_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("run.log");
        let log = FileLog::append(&path).expect("open");

        log.line(LogStream::Output, "hello");
        log.line(LogStream::Error, "boom");

        let text = std::fs::read_to_string(&path).expect("read");
        assert_eq!(text.lines().collect::<Vec<_>>(), ["hello", "error: boom"]);
    }
}
