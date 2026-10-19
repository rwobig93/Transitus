//! Opt-in, per-session terminal output logging to disk.
//!
//! This is a convenience/audit transcript, not session recording or replay.
//! It is off by default ([`SessionLogConfig::enabled`]) and distinct from the
//! structured application log in `transitus-core`'s `logging` module.
//!
//! # What is logged
//!
//! - [`LogMode::Raw`]: the exact bytes the pump passes to
//!   [`crate::parser::TermParser::feed`], recorded through
//!   [`SessionLogger::log_raw`]. This is raw host output taken before the
//!   parser and before the [`crate::gate::SecurityGate`]; it is a diagnostic
//!   record of what was received, so gated or rejected sequences still appear.
//!   Call `log_raw` with the same slice you hand to `feed` (the parser keeps
//!   no copy of its input).
//! - [`LogMode::PlainText`]: the parser's printable text via
//!   [`crate::parser::TextSink`]. Install [`SessionLogger::text_sink`] with
//!   [`crate::parser::TermParser::set_text_sink`]; escape sequences, CR and
//!   other controls are already excluded by the parser, so nothing is
//!   re-parsed here.
//!
//! Without timestamps, raw output is byte-for-byte what was logged. With
//! [`SessionLogConfig::timestamps`], a UTC `YYYY-MM-DDTHH:MM:SS.mmmZ ` prefix
//! is inserted at the start of every line (after each `\n`) in either mode;
//! in raw mode this necessarily alters the byte stream.
//!
//! # Redaction
//!
//! Terminal transcripts are not redacted. Secret redaction is a
//! `transitus-core` concern for structured application logs; a transcript may
//! contain anything the host printed (command history, file contents, echoed
//! input). The protections here are owner-only file permissions and the admin
//! policy override, not content filtering.
//!
//! # Admin policy
//!
//! The settings model has only `session_logging_default` (with a per-field
//! locked flag from the policy merge). This module treats "the admin policy
//! sets it to `false` and it is locked" as forced off
//! ([`SessionLogPolicy::from_settings`]); no dedicated policy field exists.
//! When forced off, [`SessionLogger::start`] returns
//! [`SessionLogError::DisabledByPolicy`] before touching the filesystem,
//! whatever the per-session config says. A locked `true` merely equals the
//! default and does not force anything on: [`SessionLogConfig::enabled`]
//! stays the opt-in.
//!
//! # File naming and rotation
//!
//! The file name comes from [`SessionLogConfig::filename_template`] with
//! `{session}`, `{host}`, `{date}` (UTC `YYYY-MM-DD`) and `{time}` (UTC
//! `HHMMSS`) resolved by [`resolve_file_name`]. Substituted values are
//! sanitized (anything but ASCII alphanumerics, `-`, `_`, `.` becomes `_`, and
//! a leading `.` is replaced) and literal template text may not contain path
//! separators or characters illegal in Windows file names, so the result is
//! always a single file name inside [`SessionLogConfig::directory`].
//!
//! Rotation is size-based ([`SessionLogConfig::max_segment_bytes`]) rather
//! than session-based: a session is what can run for days, so a per-session
//! file alone would still grow unbounded. Segment 0 is the resolved name
//! (`a.log`); later segments insert a counter before the extension (`a.1.log`,
//! `a.2.log`). A write that would push the current segment past the limit
//! starts the next segment first, and a single write is never split, so a
//! segment may exceed the limit by at most one write (one line when
//! timestamps are on) and concatenating the segments in order reproduces the
//! logged stream exactly. Files are opened in append mode and never
//! truncated; old segments are only removed by the opt-in [`LogRetention::sweep`].
//!
//! # Permissions
//!
//! - Unix: files are created `0600` and re-chmodded to `0600` on open (a
//!   pre-existing looser file is tightened); a missing log directory is
//!   created `0700` through `transitus_core::storage::ensure_private_dir`.
//!   An existing directory is left untouched, because it may be a user-chosen
//!   location such as their home directory.
//! - Windows: no ACL is applied; files inherit the ACL of the log directory,
//!   the same approach `transitus-core` takes for its own logs and stores. The
//!   default directory should therefore live under the per-user profile. This
//!   is not asserted by tests.
//!
//! A symlink at the target path is refused.
//!
//! # Threading, flushing and teardown
//!
//! [`crate::parser::TextSink::text`] runs synchronously inside `feed` and
//! must not block, so output goes through a 32 KiB [`BufWriter`]. The buffer
//! is flushed when full, at rotation, on [`SessionLogger::flush`] (call it
//! when the pump goes idle) and on close. A crash can lose the unflushed
//! tail. A full buffer means one `write` syscall on the calling thread, which
//! is the only time I/O happens inside `feed`.
//!
//! [`SessionLogger::close`] (also run on drop) flushes and closes the file
//! handle even while a [`SessionLogger::text_sink`] clone is still alive in a
//! parser; later writes are ignored. A write error is not surfaced through
//! `feed`: it stops the log and is reported by [`SessionLogger::take_error`].

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use transitus_core::settings::{EffectiveSettings, LockedFields};

use crate::parser::TextSink;

const WRITE_BUFFER_BYTES: usize = 32 * 1024;

/// Default rotation threshold.
pub const DEFAULT_MAX_SEGMENT_BYTES: u64 = 16 * 1024 * 1024;

/// Default file name template.
pub const DEFAULT_FILENAME_TEMPLATE: &str = "{host}_{session}_{date}_{time}.log";

/// What a session log contains.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogMode {
    /// Bytes as received from the host, before parsing and gating.
    Raw,
    /// Printable text as reported by the parser, escapes stripped.
    #[default]
    PlainText,
}

/// Per-session logging configuration. `Default` is disabled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionLogConfig {
    pub enabled: bool,
    pub mode: LogMode,
    /// Prefix every line with a UTC timestamp.
    pub timestamps: bool,
    /// See the module docs for the supported variables.
    pub filename_template: String,
    /// Directory the log files are written to.
    pub directory: PathBuf,
    /// Rotation threshold in bytes; `None` disables rotation.
    pub max_segment_bytes: Option<u64>,
}

impl Default for SessionLogConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: LogMode::default(),
            timestamps: false,
            filename_template: DEFAULT_FILENAME_TEMPLATE.to_owned(),
            directory: PathBuf::new(),
            max_segment_bytes: Some(DEFAULT_MAX_SEGMENT_BYTES),
        }
    }
}

/// Values substituted into the filename template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionMetadata {
    /// Session name or id chosen by the caller.
    pub session: String,
    pub host: String,
}

/// Admin policy verdict for session logging.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionLogPolicy {
    forced_off: bool,
}

impl SessionLogPolicy {
    /// No admin restriction.
    pub const fn unrestricted() -> Self {
        Self { forced_off: false }
    }

    /// Admin policy prohibits session logging.
    pub const fn forced_off() -> Self {
        Self { forced_off: true }
    }

    /// Forced off when the admin policy locked `session_logging_default` to
    /// `false` (see the module docs for why this is the only signal).
    pub fn from_settings(effective: &EffectiveSettings, locked: &LockedFields) -> Self {
        Self {
            forced_off: locked.session_logging_default && !effective.session_logging_default,
        }
    }

    pub const fn is_forced_off(&self) -> bool {
        self.forced_off
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SessionLogError {
    #[error("session logging is disabled by admin policy")]
    DisabledByPolicy,
    #[error("session logging is not enabled for this session")]
    NotEnabled,
    #[error("invalid filename template: {0}")]
    InvalidTemplate(String),
    #[error("refusing to log through a symlink: {}", .0.display())]
    Symlink(PathBuf),
    #[error("session log I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Resolves `template` for `meta` at `when` (UTC) to a single file name.
pub fn resolve_file_name(
    template: &str,
    meta: &SessionMetadata,
    when: SystemTime,
) -> Result<String, SessionLogError> {
    let dt = OffsetDateTime::from(when);
    let mut out = String::new();
    let mut rest = template;
    while let Some(open) = rest.find(['{', '}']) {
        check_literal(&rest[..open], &mut out)?;
        let tail = &rest[open..];
        if tail.starts_with('}') {
            return Err(SessionLogError::InvalidTemplate("unmatched `}`".into()));
        }
        let close = tail
            .find('}')
            .ok_or_else(|| SessionLogError::InvalidTemplate("unclosed `{`".into()))?;
        match &tail[1..close] {
            "session" => out.push_str(&sanitize(&meta.session)),
            "host" => out.push_str(&sanitize(&meta.host)),
            "date" => {
                let _ = write!(
                    out,
                    "{:04}-{:02}-{:02}",
                    dt.year(),
                    u8::from(dt.month()),
                    dt.day()
                );
            }
            "time" => {
                let _ = write!(out, "{:02}{:02}{:02}", dt.hour(), dt.minute(), dt.second());
            }
            other => {
                return Err(SessionLogError::InvalidTemplate(format!(
                    "unknown variable `{{{other}}}`"
                )));
            }
        }
        rest = &tail[close + 1..];
    }
    check_literal(rest, &mut out)?;
    if out.is_empty() || out.chars().all(|c| c == '.') {
        return Err(SessionLogError::InvalidTemplate(
            "resolves to an empty or dot-only name".into(),
        ));
    }
    Ok(out)
}

fn check_literal(literal: &str, out: &mut String) -> Result<(), SessionLogError> {
    if let Some(bad) = literal.chars().find(|c| {
        c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
    }) {
        return Err(SessionLogError::InvalidTemplate(format!(
            "illegal character {bad:?} in template"
        )));
    }
    out.push_str(literal);
    Ok(())
}

fn sanitize(value: &str) -> String {
    let mut s: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.starts_with('.') {
        s.replace_range(..1, "_");
    }
    s
}

/// Name of segment `n`: the base name for 0, otherwise the counter goes
/// before the extension.
fn segment_name(base: &str, n: u32) -> String {
    if n == 0 {
        return base.to_owned();
    }
    match base.rfind('.') {
        Some(dot) if dot > 0 => format!("{}.{n}{}", &base[..dot], &base[dot..]),
        _ => format!("{base}.{n}"),
    }
}

fn open_private(path: &Path) -> Result<File, SessionLogError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(SessionLogError::Symlink(path.to_owned()));
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

type Clock = Box<dyn Fn() -> SystemTime + Send>;

struct Inner {
    writer: Option<BufWriter<File>>,
    directory: PathBuf,
    base_name: String,
    segment: u32,
    segment_len: u64,
    max_segment_bytes: Option<u64>,
    timestamps: bool,
    at_line_start: bool,
    clock: Clock,
    paths: Vec<PathBuf>,
    error: Option<io::Error>,
}

impl Inner {
    fn open_segment(&mut self) -> Result<(), SessionLogError> {
        let path = self
            .directory
            .join(segment_name(&self.base_name, self.segment));
        let file = open_private(&path)?;
        self.segment_len = file.metadata()?.len();
        self.paths.push(path);
        self.writer = Some(BufWriter::with_capacity(WRITE_BUFFER_BYTES, file));
        Ok(())
    }

    fn rotate(&mut self) -> Result<(), SessionLogError> {
        if let Some(mut writer) = self.writer.take() {
            writer.flush()?;
        }
        loop {
            self.segment += 1;
            self.open_segment()?;
            match self.max_segment_bytes {
                // An old file left by an earlier session may already be full.
                Some(max) if self.segment_len >= max => {}
                _ => return Ok(()),
            }
        }
    }

    fn record(&mut self, data: &[u8]) {
        if data.is_empty() || self.writer.is_none() {
            return;
        }
        if let Err(err) = self.try_record(data) {
            self.fail(err);
        }
    }

    fn try_record(&mut self, data: &[u8]) -> Result<(), SessionLogError> {
        let len = data.len() as u64;
        if let Some(max) = self.max_segment_bytes
            && self.segment_len > 0
            && self.segment_len.saturating_add(len) > max
        {
            self.rotate()?;
        }
        if let Some(writer) = self.writer.as_mut() {
            writer.write_all(data)?;
            self.segment_len += len;
        }
        Ok(())
    }

    fn fail(&mut self, err: SessionLogError) {
        self.writer = None;
        self.error = Some(match err {
            SessionLogError::Io(e) => e,
            other => io::Error::other(other.to_string()),
        });
    }

    /// Writes `data`, prefixing each line start when timestamps are on.
    fn write_stream(&mut self, data: &[u8]) {
        if !self.timestamps {
            self.record(data);
            return;
        }
        for piece in data.split_inclusive(|&b| b == b'\n') {
            let mut buf = Vec::with_capacity(piece.len() + 26);
            if self.at_line_start {
                buf.extend_from_slice(self.timestamp_prefix().as_bytes());
            }
            buf.extend_from_slice(piece);
            self.at_line_start = piece.ends_with(b"\n");
            self.record(&buf);
        }
    }

    fn timestamp_prefix(&self) -> String {
        let dt = OffsetDateTime::from((self.clock)());
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z ",
            dt.year(),
            u8::from(dt.month()),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second(),
            dt.millisecond()
        )
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.writer.as_mut() {
            Some(w) => w.flush(),
            None => Ok(()),
        }
    }

    fn close(&mut self) -> io::Result<()> {
        match self.writer.take() {
            Some(mut w) => w.flush(),
            None => Ok(()),
        }
    }
}

fn lock(inner: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    inner.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Owns one session's log file(s). Dropping it flushes and closes them.
pub struct SessionLogger {
    inner: Arc<Mutex<Inner>>,
    mode: LogMode,
}

impl SessionLogger {
    /// Starts logging with the system clock.
    pub fn start(
        config: &SessionLogConfig,
        meta: &SessionMetadata,
        policy: SessionLogPolicy,
    ) -> Result<Self, SessionLogError> {
        Self::start_with_clock(config, meta, policy, SystemTime::now)
    }

    /// Like [`Self::start`] with an injected clock (file name and line
    /// timestamps), for tests.
    ///
    /// Checks the policy first, so a forced-off policy wins even when the
    /// config is disabled, and creates nothing on any refusal.
    pub fn start_with_clock(
        config: &SessionLogConfig,
        meta: &SessionMetadata,
        policy: SessionLogPolicy,
        clock: impl Fn() -> SystemTime + Send + 'static,
    ) -> Result<Self, SessionLogError> {
        if policy.is_forced_off() {
            return Err(SessionLogError::DisabledByPolicy);
        }
        if !config.enabled {
            return Err(SessionLogError::NotEnabled);
        }
        let base_name = resolve_file_name(&config.filename_template, meta, clock())?;
        if !config.directory.exists() {
            transitus_core::storage::ensure_private_dir(&config.directory)?;
        }
        let mut inner = Inner {
            writer: None,
            directory: config.directory.clone(),
            base_name,
            segment: 0,
            segment_len: 0,
            max_segment_bytes: config.max_segment_bytes,
            timestamps: config.timestamps,
            at_line_start: true,
            clock: Box::new(clock),
            paths: Vec::new(),
            error: None,
        };
        inner.open_segment()?;
        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
            mode: config.mode,
        })
    }

    pub fn mode(&self) -> LogMode {
        self.mode
    }

    /// Records host bytes as passed to `feed`; a no-op unless the mode is
    /// [`LogMode::Raw`].
    pub fn log_raw(&self, bytes: &[u8]) {
        if self.mode == LogMode::Raw {
            lock(&self.inner).write_stream(bytes);
        }
    }

    /// Sink to install with `set_text_sink`; `None` unless the mode is
    /// [`LogMode::PlainText`].
    pub fn text_sink(&self) -> Option<Box<dyn TextSink>> {
        (self.mode == LogMode::PlainText).then(|| {
            Box::new(PlainTextSink {
                inner: Arc::clone(&self.inner),
            }) as Box<dyn TextSink>
        })
    }

    /// Flushes buffered output to the file.
    pub fn flush(&self) -> io::Result<()> {
        lock(&self.inner).flush()
    }

    /// Flushes and closes the file handle; idempotent. Later writes are
    /// ignored, including through an installed text sink.
    pub fn close(&self) -> io::Result<()> {
        lock(&self.inner).close()
    }

    /// False after [`Self::close`] or a write error.
    pub fn is_open(&self) -> bool {
        lock(&self.inner).writer.is_some()
    }

    /// Path of the segment currently being written.
    pub fn current_path(&self) -> PathBuf {
        lock(&self.inner).paths.last().cloned().unwrap_or_default()
    }

    /// Every segment this logger has opened, oldest first.
    pub fn segment_paths(&self) -> Vec<PathBuf> {
        lock(&self.inner).paths.clone()
    }

    /// Takes the write error that stopped logging, if any.
    pub fn take_error(&self) -> Option<io::Error> {
        lock(&self.inner).error.take()
    }
}

impl Drop for SessionLogger {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

struct PlainTextSink {
    inner: Arc<Mutex<Inner>>,
}

impl TextSink for PlainTextSink {
    fn text(&mut self, text: &str) {
        lock(&self.inner).write_stream(text.as_bytes());
    }
}

/// What one [`LogRetention::sweep`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Old `.log` files that were deleted.
    pub deleted: usize,
    /// Entries that could not be inspected or deleted; they were left alone.
    pub skipped: usize,
}

/// Opt-in removal of old session log segments. Deletion is permanent.
pub struct LogRetention;

impl LogRetention {
    /// `days` whole days as a [`Duration`].
    pub const fn age_of_days(days: u16) -> Duration {
        Duration::from_secs(days as u64 * 24 * 60 * 60)
    }

    /// Deletes the regular files named `*.log` directly in `dir` that were last modified more than
    /// `max_age` before `now`. Links, directories (and so everything below them) and other
    /// extensions are never touched, and a file that cannot be inspected or deleted is counted as
    /// skipped. A missing or unreadable `dir` is an empty report.
    pub fn sweep(dir: &Path, max_age: Duration, now: SystemTime) -> SweepReport {
        let mut report = SweepReport::default();
        let Ok(entries) = fs::read_dir(dir) else {
            return report;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                report.skipped += 1;
                continue;
            };
            if !entry.file_name().to_string_lossy().ends_with(".log") {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                report.skipped += 1;
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let Ok(modified) = meta.modified() else {
                report.skipped += 1;
                continue;
            };
            if !now.duration_since(modified).is_ok_and(|age| age > max_age) {
                continue;
            }
            match fs::remove_file(&path) {
                Ok(()) => report.deleted += 1,
                Err(_) => report.skipped += 1,
            }
        }
        report
    }
}
