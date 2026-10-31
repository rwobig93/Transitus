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
//! The file name comes from [`SessionLogConfig::filename_template`], whose
//! `{token}` variables ([`LogToken`]) [`resolve_file_name`] fills in with the
//! session's values and its local date and time. Substituted values are
//! sanitized (anything but ASCII alphanumerics, `-`, `_`, `.` becomes `_`, and
//! `_`, `-`, `.` are trimmed from their ends) and literal template text may not
//! contain path separators or characters illegal in Windows file names, so the
//! result is always a single file name inside [`SessionLogConfig::directory`].
//! A name that does not end in `.log` gets it, so [`LogRetention`] still sees
//! the file. The default template, [`DEFAULT_FILENAME_TEMPLATE`], is one file
//! per session and local day.
//!
//! Connections do not get files of their own: every connection to a session
//! on the same day appends to the same file (files are opened in append mode
//! and never truncated), and [`SessionLogger::begin_connection`] writes a
//! separator line ahead of each connection's output. That line is the one
//! deliberate addition to the byte stream in raw mode, and only exists when
//! that method is called. A logger still open when the local day changes
//! moves on to the new day's file (when the name depends on the date) and
//! writes the separator line first.
//!
//! Two live writers on one file would interleave mid-line and make each
//! one's size accounting drift, so a process-wide registry hands a file name
//! to one live logger at a time: a logger that finds its name held takes
//! `name-2.log`, `name-3.log`, and so on. Closing or dropping the logger frees
//! the name for the next connection, which appends to it.
//!
//! Rotation is size-based ([`SessionLogConfig::max_segment_bytes`]) on top of
//! that, because a session is what can run for days. Segment 0 is the
//! resolved name (`a.log`); later segments insert a counter before the
//! extension (`a.1.log`, `a.2.log`). A write that would push the current
//! segment past the limit starts the next segment first, and a single write
//! is never split, so a segment may exceed the limit by at most one write (one
//! line when timestamps are on) and concatenating the segments in order
//! reproduces the logged stream exactly. Old segments are only removed by the
//! opt-in [`LogRetention::sweep`].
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

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, UtcOffset};
use transitus_core::settings::{EffectiveSettings, LockedFields};

use crate::parser::TextSink;

const WRITE_BUFFER_BYTES: usize = 32 * 1024;

/// Default rotation threshold.
pub const DEFAULT_MAX_SEGMENT_BYTES: u64 = 16 * 1024 * 1024;

/// Default file name template.
pub const DEFAULT_FILENAME_TEMPLATE: &str = "{date}_{session}.log";

/// Longest file name, extension included, before the counters of a size segment (`.NN`) and of
/// a name held by another live logger (`-NN`) are added.
const MAX_NAME_BYTES: usize = 150;
const COUNTER_RESERVE: usize = 6;

/// Most live loggers that can share one resolved name (`name.log`, `name-2.log`, ...).
const MAX_LIVE_NAMES: u32 = 99;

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

/// Values substituted into the filename template. Values are raw: the resolver sanitizes them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionMetadata {
    /// Session name or id chosen by the caller.
    pub session: String,
    pub host: String,
    /// Lowercase protocol slug (`ssh`, `sftp`, `telnet`, `serial`, `local`, ...).
    pub protocol: String,
    /// Name of the folder holding the saved session; empty for none.
    pub folder: String,
    /// Login name; empty when not known at connect.
    pub user: String,
    /// Empty for serial and local sessions.
    pub port: Option<u16>,
    /// Offset of the local time zone from UTC. Dates and times in file names and in the
    /// connection line use it; line timestamps inside the file stay UTC.
    pub utc_offset_seconds: i32,
}

impl SessionMetadata {
    /// A session with every value filled in, in UTC, for checking and showing formats.
    pub fn sample() -> Self {
        Self {
            session: "core-sw1".into(),
            host: "10.0.0.1".into(),
            protocol: "ssh".into(),
            folder: "Lab".into(),
            user: "admin".into(),
            port: Some(22),
            utc_offset_seconds: 0,
        }
    }

    fn utc_offset(&self) -> UtcOffset {
        UtcOffset::from_whole_seconds(self.utc_offset_seconds).unwrap_or(UtcOffset::UTC)
    }

    /// The separator line that introduces a connection's output.
    fn connection_line(&self, when: SystemTime) -> String {
        let local = OffsetDateTime::from(when).to_offset(self.utc_offset());
        let offset = local.offset();
        let mut line = format!(
            "--- {:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}{:02}:{:02}",
            local.year(),
            u8::from(local.month()),
            local.day(),
            local.hour(),
            local.minute(),
            local.second(),
            if offset.is_negative() { '-' } else { '+' },
            offset.whole_hours().abs(),
            offset.minutes_past_hour().abs(),
        );
        let clean = |value: &str| {
            value
                .chars()
                .filter(|c| !c.is_control())
                .collect::<String>()
        };
        let session = clean(&self.session);
        if !session.is_empty() {
            line.push_str(" | ");
            line.push_str(&session);
        }
        let mut endpoint = clean(&self.protocol);
        let (user, host) = (clean(&self.user), clean(&self.host));
        let mut target = String::new();
        if !user.is_empty() {
            target.push_str(&user);
            target.push('@');
        }
        target.push_str(&host);
        if let Some(port) = self.port.filter(|_| !host.is_empty()) {
            target.push_str(&format!(":{port}"));
        }
        if !target.is_empty() {
            if !endpoint.is_empty() {
                endpoint.push(' ');
            }
            endpoint.push_str(&target);
        }
        if !endpoint.is_empty() {
            line.push_str(" | ");
            line.push_str(&endpoint);
        }
        line.push_str(" ---");
        line
    }
}

/// A `{variable}` of the file name template.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogToken {
    Date,
    Time,
    Year,
    Month,
    Day,
    Hour,
    Minute,
    Second,
    Session,
    Host,
    Protocol,
    Folder,
    User,
    Port,
}

impl LogToken {
    pub const ALL: [Self; 14] = [
        Self::Date,
        Self::Time,
        Self::Year,
        Self::Month,
        Self::Day,
        Self::Hour,
        Self::Minute,
        Self::Second,
        Self::Session,
        Self::Host,
        Self::Protocol,
        Self::Folder,
        Self::User,
        Self::Port,
    ];

    /// The text between the braces.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Date => "date",
            Self::Time => "time",
            Self::Year => "year",
            Self::Month => "month",
            Self::Day => "day",
            Self::Hour => "hour",
            Self::Minute => "minute",
            Self::Second => "second",
            Self::Session => "session",
            Self::Host => "host",
            Self::Protocol => "protocol",
            Self::Folder => "folder",
            Self::User => "user",
            Self::Port => "port",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::Date => "Local date, YYYY-MM-DD",
            Self::Time => "Local time, HHMMSS",
            Self::Year => "Local year, four digits",
            Self::Month => "Local month, two digits",
            Self::Day => "Local day of the month, two digits",
            Self::Hour => "Local hour, 00 to 23",
            Self::Minute => "Local minute, two digits",
            Self::Second => "Local second, two digits",
            Self::Session => "Name of the session",
            Self::Host => "Host name or address",
            Self::Protocol => "ssh, sftp, scp, ftp, ftps, telnet, serial or local",
            Self::Folder => "Name of the folder holding the saved session, empty for none",
            Self::User => "Login name, empty when it is asked for after connecting",
            Self::Port => "Port number, empty for serial and local sessions",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|token| token.name() == name)
    }

    /// Whether `template` has this token in it.
    pub fn is_used_in(self, template: &str) -> bool {
        template.contains(&format!("{{{}}}", self.name()))
    }

    /// Whether `template` names the date, so it resolves to a new name each local day.
    fn dates(template: &str) -> bool {
        [Self::Date, Self::Year, Self::Month, Self::Day]
            .into_iter()
            .any(|token| token.is_used_in(template))
    }

    fn value(self, meta: &SessionMetadata, local: OffsetDateTime) -> String {
        match self {
            Self::Date => format!(
                "{:04}-{:02}-{:02}",
                local.year(),
                u8::from(local.month()),
                local.day()
            ),
            Self::Time => format!(
                "{:02}{:02}{:02}",
                local.hour(),
                local.minute(),
                local.second()
            ),
            Self::Year => format!("{:04}", local.year()),
            Self::Month => format!("{:02}", u8::from(local.month())),
            Self::Day => format!("{:02}", local.day()),
            Self::Hour => format!("{:02}", local.hour()),
            Self::Minute => format!("{:02}", local.minute()),
            Self::Second => format!("{:02}", local.second()),
            Self::Session => sanitize(&meta.session),
            Self::Host => sanitize(&meta.host),
            Self::Protocol => sanitize(&meta.protocol),
            Self::Folder => sanitize(&meta.folder),
            Self::User => sanitize(&meta.user),
            Self::Port => meta.port.map(|port| port.to_string()).unwrap_or_default(),
        }
    }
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

/// Checks that `template` resolves to a usable file name: known tokens only, no path separators
/// or characters illegal in a file name, not empty. It resolves for [`SessionMetadata::sample`],
/// which fills every value, so a format made only of values a session may lack (`{user}.log`)
/// passes here and still fails to resolve for such a session.
pub fn validate_template(template: &str) -> Result<(), SessionLogError> {
    resolve_file_name(template, &SessionMetadata::sample(), SystemTime::UNIX_EPOCH).map(|_| ())
}

/// Resolves `template` for `meta` at `when` to a single file name ending in `.log`, with the
/// date and time in the local time zone of `meta`.
pub fn resolve_file_name(
    template: &str,
    meta: &SessionMetadata,
    when: SystemTime,
) -> Result<String, SessionLogError> {
    let local = OffsetDateTime::from(when).to_offset(meta.utc_offset());
    let mut out = String::new();
    let mut dropped = false;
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
        let name = &tail[1..close];
        let token = LogToken::from_name(name).ok_or_else(|| {
            SessionLogError::InvalidTemplate(format!("unknown variable `{{{name}}}`"))
        })?;
        let value = token.value(meta, local);
        let piece = value.trim_matches(['_', '-', '.']);
        dropped |= piece.is_empty();
        out.push_str(piece);
        rest = &tail[close + 1..];
    }
    check_literal(rest, &mut out)?;
    finish_name(&out, dropped)
}

/// Gives a resolved name its `.log` extension and keeps the stem usable: a missing token leaves
/// no run of `_` or dangling separator, the stem is not empty, dots only or a Windows device
/// name, and the name stays short.
fn finish_name(resolved: &str, dropped: bool) -> Result<String, SessionLogError> {
    const EXT: &str = ".log";
    let split = resolved
        .len()
        .checked_sub(EXT.len())
        .filter(|&at| {
            resolved
                .get(at..)
                .is_some_and(|tail| tail.eq_ignore_ascii_case(EXT))
        })
        .unwrap_or(resolved.len());
    let (stem, ext) = resolved.split_at(split);
    let ext = if ext.is_empty() { EXT } else { ext };
    let mut stem = if dropped {
        let mut collapsed = String::with_capacity(stem.len());
        for c in stem.chars() {
            if c != '_' || !collapsed.ends_with('_') {
                collapsed.push(c);
            }
        }
        collapsed.trim_matches(['_', '-']).to_owned()
    } else {
        stem.to_owned()
    };
    if stem.is_empty() || stem.chars().all(|c| c == '.') {
        return Err(SessionLogError::InvalidTemplate(
            "resolves to an empty or dot-only name".into(),
        ));
    }
    let budget = MAX_NAME_BYTES - ext.len() - COUNTER_RESERVE;
    while stem.len() > budget {
        stem.pop();
    }
    if is_device_name(stem.split('.').next().unwrap_or_default()) {
        stem.insert(0, '_');
    }
    Ok(stem + ext)
}

/// A name Windows treats as a device whatever its extension.
fn is_device_name(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ["COM", "LPT"].iter().any(|prefix| {
            upper
                .strip_prefix(prefix)
                .is_some_and(|n| matches!(n.as_bytes(), [b'1'..=b'9']))
        })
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
    insert_before_extension(base, &format!(".{n}"))
}

fn insert_before_extension(name: &str, insert: &str) -> String {
    match name.rfind('.') {
        Some(dot) if dot > 0 => format!("{}{insert}{}", &name[..dot], &name[dot..]),
        _ => format!("{name}{insert}"),
    }
}

/// File names held by live loggers, so no two writers share a file.
static OPEN_LOGS: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(Mutex::default);

/// A resolved file name held by one live logger; released on drop.
struct LogClaim(PathBuf);

impl LogClaim {
    /// Holds `name` in `directory`, or `stem-2.ext`, `stem-3.ext`, ... when another live logger
    /// has it; returns the claim and the name it covers.
    fn acquire(directory: &Path, name: &str) -> Result<(Self, String), SessionLogError> {
        let mut held = OPEN_LOGS.lock().unwrap_or_else(PoisonError::into_inner);
        for n in 1..=MAX_LIVE_NAMES {
            let candidate = if n == 1 {
                name.to_owned()
            } else {
                insert_before_extension(name, &format!("-{n}"))
            };
            let path = directory.join(&candidate);
            // Windows file names are case-insensitive.
            let key = if cfg!(windows) {
                PathBuf::from(path.to_string_lossy().to_lowercase())
            } else {
                path
            };
            if held.insert(key.clone()) {
                return Ok((Self(key), candidate));
            }
        }
        Err(SessionLogError::Io(io::Error::other(format!(
            "{MAX_LIVE_NAMES} session logs named {name} are already open"
        ))))
    }
}

impl Drop for LogClaim {
    fn drop(&mut self) {
        OPEN_LOGS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.0);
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
    template: String,
    meta: SessionMetadata,
    /// What the template resolved to at the last day check; `base_name` is this or a numbered
    /// variant when another live logger held it.
    resolved_name: String,
    base_name: String,
    claim: Option<LogClaim>,
    /// Local day number of the last write.
    day: i64,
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
        if let Err(err) = self.roll_day().and_then(|_| self.append(data)) {
            self.fail(err);
        }
    }

    fn day_of(&self, when: SystemTime) -> i64 {
        let local = i64::from(self.meta.utc_offset().whole_seconds());
        (OffsetDateTime::from(when).unix_timestamp() + local).div_euclid(86_400)
    }

    /// Moves on to the new day's file when the local day changed and the name depends on it.
    /// True when the file changed, in which case the connection line has been written.
    fn roll_day(&mut self) -> Result<bool, SessionLogError> {
        let now = (self.clock)();
        let day = self.day_of(now);
        if day == self.day {
            return Ok(false);
        }
        self.day = day;
        if !LogToken::dates(&self.template) {
            return Ok(false);
        }
        let name = resolve_file_name(&self.template, &self.meta, now)?;
        if name == self.resolved_name {
            return Ok(false);
        }
        if let Some(mut writer) = self.writer.take() {
            writer.flush()?;
        }
        self.claim = None;
        let (claim, base_name) = LogClaim::acquire(&self.directory, &name)?;
        self.claim = Some(claim);
        self.resolved_name = name;
        self.base_name = base_name;
        self.segment = 0;
        self.open_segment()?;
        self.write_connection_line(now)?;
        Ok(true)
    }

    fn begin_connection(&mut self) {
        if self.writer.is_none() {
            return;
        }
        let now = (self.clock)();
        let written = self.roll_day().and_then(|rolled| {
            if rolled {
                Ok(())
            } else {
                self.write_connection_line(now)
            }
        });
        if let Err(err) = written {
            self.fail(err);
        }
    }

    /// Writes the separator line, after a blank line when the file already has content.
    fn write_connection_line(&mut self, now: SystemTime) -> Result<(), SessionLogError> {
        let mut line = String::new();
        if self.segment_len > 0 {
            line.push('\n');
        }
        line.push_str(&self.meta.connection_line(now));
        line.push('\n');
        self.at_line_start = true;
        self.append(line.as_bytes())
    }

    fn append(&mut self, data: &[u8]) -> Result<(), SessionLogError> {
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
        self.claim = None;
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
        self.claim = None;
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
        let started = clock();
        let resolved_name = resolve_file_name(&config.filename_template, meta, started)?;
        if !config.directory.exists() {
            transitus_core::storage::ensure_private_dir(&config.directory)?;
        }
        let (claim, base_name) = LogClaim::acquire(&config.directory, &resolved_name)?;
        let mut inner = Inner {
            writer: None,
            directory: config.directory.clone(),
            template: config.filename_template.clone(),
            meta: meta.clone(),
            resolved_name,
            base_name,
            claim: Some(claim),
            day: 0,
            segment: 0,
            segment_len: 0,
            max_segment_bytes: config.max_segment_bytes,
            timestamps: config.timestamps,
            at_line_start: true,
            clock: Box::new(clock),
            paths: Vec::new(),
            error: None,
        };
        inner.day = inner.day_of(started);
        inner.open_segment()?;
        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
            mode: config.mode,
        })
    }

    /// Marks the start of a connection: writes the separator line that introduces its output,
    /// after a blank line when the file already has content. `start` does not write it, so
    /// raw output stays byte-for-byte what was received.
    pub fn begin_connection(&self) {
        lock(&self.inner).begin_connection();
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
