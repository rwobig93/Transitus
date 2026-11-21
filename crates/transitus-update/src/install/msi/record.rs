//! The pending MSI install record and the install result read back on the next start.
//!
//! Before `msiexec` starts, the app writes `{data}/updates/msi-pending.json`
//! ([`MsiInstallRecord`]): versions, scope, the verbose log, the package at its final path, the
//! detected install executable and, once known, the msiexec process id. The app then exits, so it
//! cannot see how msiexec ends. On its next start (normally the unelevated relaunch after the
//! installer) it calls [`MsiInstallRecord::take_result`]: the install succeeded when the running
//! version is the target version (or newer); otherwise the msiexec status is read from the tail
//! of the verbose log, and anything not positively known is [`MsiExitStatus::Unknown`] - never a
//! success.
//!
//! The record and the log are same-user files and treated as untrusted input: the record is
//! size-bounded and validated (versions, absolute paths, the log next to the record), only a
//! bounded tail of the log is read, and only a number is taken from it - no log text reaches the
//! caller.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::install::{MsiScope, remove_file_if_present};

/// File name of the pending install record in the download directory (`{data}/updates`). It does
/// not start with `transitus-`, so pruning old downloads never removes it.
pub const MSI_PENDING_FILE: &str = "msi-pending.json";

/// Schema version written into the record; a record with any other value is ignored.
const RECORD_SCHEMA: u32 = 1;
/// A valid record is a few hundred bytes; anything larger is not one.
const MAX_RECORD_BYTES: u64 = 16 * 1024;
/// How much of the end of the verbose log is searched for the result line. msiexec writes the
/// result a few lines before the end, so this is ample while keeping the read bounded.
pub(crate) const MAX_LOG_TAIL_BYTES: u64 = 64 * 1024;
/// The verbose-log line that carries the engine's return value, e.g.
/// `MSI (c) (74:34) [20:33:43:485]: MainEngineThread is returning 1603`.
const RESULT_MARKER: &str = "MainEngineThread is returning ";
/// More digits than any Windows Installer status has; a longer run is not a status.
const MAX_STATUS_DIGITS: usize = 10;

/// One `msiexec` run the app started and did not see finish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsiInstallRecord {
    /// The version that launched the installer.
    pub from: Version,
    /// The version being installed.
    pub to: Version,
    /// msiexec's verbose log, next to the record.
    pub log: PathBuf,
    pub scope: MsiScope,
    /// When the record was written (whole seconds).
    pub started_at: SystemTime,
    /// The executable of the detected install (the one to start again after the installer).
    pub installed_exe: PathBuf,
    /// msiexec's process id, when it could be learned; best effort (a pid can be reused once the
    /// process has ended).
    pub msiexec_pid: Option<u32>,
    /// The package msiexec reads, at its final path; the log msiexec writes is next to it
    /// ([`Self::held_log`]). The relaunch helper holds both open. `None` in a record written
    /// before it was kept.
    pub package: Option<PathBuf>,
}

/// How a recorded `msiexec` run ended, as learned on the next start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MsiInstallResult {
    /// The target version (or a newer one) is running.
    Succeeded { version: Version },
    /// The target version is not running. `status` is msiexec's result from its log;
    /// [`MsiExitStatus::RebootRequired`] means the files are replaced on the next Windows
    /// restart rather than a broken install.
    Failed {
        version: Version,
        status: MsiExitStatus,
        log: PathBuf,
    },
}

/// The Windows Installer status from the verbose log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiExitStatus {
    /// `0` (`ERROR_SUCCESS`).
    Success,
    /// `1602` (`ERROR_INSTALL_USEREXIT`): the install was cancelled.
    Cancelled,
    /// `1603` (`ERROR_INSTALL_FAILURE`): a fatal error; Windows Installer rolled it back.
    Failure,
    /// `1618` (`ERROR_INSTALL_ALREADY_RUNNING`): another install was in progress.
    AnotherInstallInProgress,
    /// `3010` (`ERROR_SUCCESS_REBOOT_REQUIRED`): Windows has to restart to finish.
    RebootRequired,
    /// Any other status code.
    Other(u32),
    /// No result in the log: it is missing, unreadable or truncated, or msiexec had not finished.
    Unknown,
}

impl MsiExitStatus {
    pub fn from_code(code: u32) -> Self {
        match code {
            0 => Self::Success,
            1602 => Self::Cancelled,
            1603 => Self::Failure,
            1618 => Self::AnotherInstallInProgress,
            3010 => Self::RebootRequired,
            other => Self::Other(other),
        }
    }

    /// The numeric status, `None` for [`Self::Unknown`].
    pub fn code(&self) -> Option<u32> {
        match self {
            Self::Success => Some(0),
            Self::Cancelled => Some(1602),
            Self::Failure => Some(1603),
            Self::AnotherInstallInProgress => Some(1618),
            Self::RebootRequired => Some(3010),
            Self::Other(code) => Some(*code),
            Self::Unknown => None,
        }
    }
}

impl fmt::Display for MsiExitStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Success => f.write_str("the installer reported success (0)"),
            Self::Cancelled => f.write_str("the install was cancelled (1602)"),
            Self::Failure => f.write_str("the install failed and was rolled back (1603)"),
            Self::AnotherInstallInProgress => {
                f.write_str("another installation was in progress (1618)")
            }
            Self::RebootRequired => f.write_str("Windows must restart to finish (3010)"),
            Self::Other(code) => write!(f, "the installer returned {code}"),
            Self::Unknown => f.write_str("result unknown"),
        }
    }
}

impl MsiInstallRecord {
    /// The record's place in the download directory `download_dir` (`{data}/updates`).
    pub fn path_in(download_dir: &Path) -> PathBuf {
        download_dir.join(MSI_PENDING_FILE)
    }

    /// A record for an install starting now, without a process id yet.
    pub(crate) fn starting(
        from: Version,
        to: Version,
        log: PathBuf,
        scope: MsiScope,
        installed_exe: PathBuf,
    ) -> Self {
        Self {
            from,
            to,
            log,
            scope,
            started_at: whole_seconds(SystemTime::now()),
            installed_exe,
            msiexec_pid: None,
            package: None,
        }
    }

    /// The package msiexec reads, at its final path.
    pub(crate) fn with_package(mut self, package: PathBuf) -> Self {
        self.package = Some(package);
        self
    }

    /// The log msiexec writes: [`Self::log`]'s file next to [`Self::package`], `None` without a
    /// package.
    pub fn held_log(&self) -> Option<PathBuf> {
        let package = self.package.as_ref()?;
        Some(package.with_file_name(self.log.file_name()?))
    }

    /// The result of this run for the running version `running`: [`MsiInstallResult::Succeeded`]
    /// when `running` is the target version or newer, otherwise
    /// [`MsiInstallResult::Failed`] with the status from the log (a bounded read of its tail).
    pub fn install_result(&self, running: &Version) -> MsiInstallResult {
        if running >= &self.to {
            return MsiInstallResult::Succeeded {
                version: self.to.clone(),
            };
        }
        MsiInstallResult::Failed {
            version: self.to.clone(),
            status: self.installer_status(),
            log: self.log.clone(),
        }
    }

    /// msiexec's status as its log reports it so far: [`MsiExitStatus::Unknown`] until the
    /// result line is written (for waiting on msiexec when its process id is not known).
    pub fn installer_status(&self) -> MsiExitStatus {
        read_exit_status(&self.log)
    }

    /// Reads the record at `path` (see [`Self::path_in`]), works out its result for `running`,
    /// and removes the record so the result is reported once. `None` when there is no record; a
    /// corrupt or invalid record is removed and also gives `None`.
    pub fn take_result(path: &Path, running: &Version) -> Option<MsiInstallResult> {
        let record = match Self::load(path) {
            Ok(Some(record)) => record,
            Ok(None) => return None,
            Err(err) => {
                tracing::warn!(error = %err, record = %path.display(), "ignoring an unreadable MSI install record");
                Self::discard(path);
                return None;
            }
        };
        let result = record.install_result(running);
        match &result {
            MsiInstallResult::Succeeded { version } => {
                tracing::info!(%version, from = %record.from, "the MSI update was installed");
            }
            MsiInstallResult::Failed {
                version, status, ..
            } => tracing::warn!(
                %version,
                %running,
                code = ?status.code(),
                "the MSI update was not installed: {status}"
            ),
        }
        Self::discard(path);
        Some(result)
    }

    /// Reads and validates the record at `path`; `Ok(None)` when there is none.
    pub fn load(path: &Path) -> io::Result<Option<Self>> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        if file.metadata()?.len() > MAX_RECORD_BYTES {
            return Err(invalid("the record is too large"));
        }
        let mut bytes = Vec::new();
        file.take(MAX_RECORD_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(invalid("the record is too large"));
        }
        let wire: RecordFile =
            serde_json::from_slice(&bytes).map_err(|err| invalid(&err.to_string()))?;
        wire.validate(path).map(Some)
    }

    /// Writes the record to `path` atomically (temporary file, flush, rename).
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let wire = RecordFile::from(self);
        let bytes = serde_json::to_vec_pretty(&wire).map_err(|err| invalid(&err.to_string()))?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut temporary = path.as_os_str().to_owned();
        temporary.push(".tmp");
        let temporary = PathBuf::from(temporary);
        let written = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()
        })();
        let renamed = written.and_then(|()| fs::rename(&temporary, path));
        if renamed.is_err() {
            let _ = remove_file_if_present(&temporary);
        }
        renamed
    }

    /// Removes the record at `path`, if any.
    pub fn remove(path: &Path) -> io::Result<()> {
        remove_file_if_present(path)
    }

    fn discard(path: &Path) {
        if let Err(err) = Self::remove(path) {
            tracing::warn!(error = %err, record = %path.display(), "could not remove the MSI install record");
        }
    }
}

/// Reads msiexec's result from the end of the verbose log at `log`. Windows Installer writes the
/// log as UTF-16LE with a byte order mark; a log without one is read as 8-bit text. Anything
/// that fails - no file, not a file, no result line in the tail - is [`MsiExitStatus::Unknown`].
pub(crate) fn read_exit_status(log: &Path) -> MsiExitStatus {
    read_log_tail(log)
        .ok()
        .and_then(|text| parse_exit_status(&text))
        .unwrap_or(MsiExitStatus::Unknown)
}

fn read_log_tail(log: &Path) -> io::Result<String> {
    let mut file = File::open(log)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(invalid("the log is not a file"));
    }
    let len = metadata.len();
    let mut bom = [0u8; 2];
    let utf16 = len >= 2 && {
        file.read_exact(&mut bom)?;
        bom == [0xFF, 0xFE]
    };
    let mut start = len.saturating_sub(MAX_LOG_TAIL_BYTES);
    if utf16 {
        // Code units start at even offsets (after the 2-byte mark).
        start = start.max(2);
        start += start % 2;
    }
    file.seek(SeekFrom::Start(start))?;
    let mut tail = Vec::new();
    file.take(MAX_LOG_TAIL_BYTES).read_to_end(&mut tail)?;
    if utf16 {
        let units: Vec<u16> = tail
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        Ok(String::from_utf16_lossy(&units))
    } else {
        Ok(String::from_utf8_lossy(&tail).into_owned())
    }
}

/// The status on the last result line of `text`, if that line carries a plain number and is
/// complete.
pub(crate) fn parse_exit_status(text: &str) -> Option<MsiExitStatus> {
    let (_, rest) = text.rsplit_once(RESULT_MARKER)?;
    let digits: String = rest
        .chars()
        .take_while(char::is_ascii_digit)
        .take(MAX_STATUS_DIGITS + 1)
        .collect();
    if digits.is_empty() || digits.len() > MAX_STATUS_DIGITS {
        return None;
    }
    // msiexec ends the line; a number at the very end of the text may be cut short.
    if !matches!(rest[digits.len()..].chars().next(), Some('\r' | '\n')) {
        return None;
    }
    digits.parse().ok().map(MsiExitStatus::from_code)
}

fn whole_seconds(time: SystemTime) -> SystemTime {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("invalid MSI install record: {message}"),
    )
}

/// The record on disk. Kept apart from [`MsiInstallRecord`] so the file format stays explicit
/// and every field is validated on the way in.
#[derive(Serialize, Deserialize)]
struct RecordFile {
    schema: u32,
    from: String,
    to: String,
    log: PathBuf,
    scope: String,
    started_at: u64,
    installed_exe: PathBuf,
    msiexec_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    package: Option<PathBuf>,
}

const PER_USER: &str = "per-user";
const PER_MACHINE: &str = "per-machine";

impl From<&MsiInstallRecord> for RecordFile {
    fn from(record: &MsiInstallRecord) -> Self {
        Self {
            schema: RECORD_SCHEMA,
            from: record.from.to_string(),
            to: record.to.to_string(),
            log: record.log.clone(),
            scope: match record.scope {
                MsiScope::PerUser => PER_USER,
                MsiScope::PerMachine => PER_MACHINE,
            }
            .to_string(),
            started_at: record
                .started_at
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0),
            installed_exe: record.installed_exe.clone(),
            msiexec_pid: record.msiexec_pid,
            package: record.package.clone(),
        }
    }
}

impl RecordFile {
    fn validate(self, record_path: &Path) -> io::Result<MsiInstallRecord> {
        if self.schema != RECORD_SCHEMA {
            return Err(invalid("unsupported schema"));
        }
        let version = |text: &str| Version::parse(text).map_err(|_| invalid("bad version"));
        let (from, to) = (version(&self.from)?, version(&self.to)?);
        if to <= from {
            return Err(invalid("the target version is not newer"));
        }
        let scope = match self.scope.as_str() {
            PER_USER => MsiScope::PerUser,
            PER_MACHINE => MsiScope::PerMachine,
            _ => return Err(invalid("unknown scope")),
        };
        // The log is always written next to the record; anything else is not ours to read.
        let log_is_ours = self.log.is_absolute()
            && self.log.parent() == record_path.parent()
            && self.log.extension().is_some_and(|ext| ext == "log");
        if !log_is_ours {
            return Err(invalid("the log is not in the download directory"));
        }
        if !self.installed_exe.is_absolute() {
            return Err(invalid("the install executable path is not absolute"));
        }
        // The log is named after the package: `{package}.log`.
        let package_is_ours = self.package.as_ref().is_none_or(|package| {
            let mut log_name = package.file_name().unwrap_or_default().to_owned();
            log_name.push(".log");
            package.is_absolute() && self.log.file_name() == Some(log_name.as_os_str())
        });
        if !package_is_ours {
            return Err(invalid("the package does not belong to the log"));
        }
        let started_at = UNIX_EPOCH
            .checked_add(Duration::from_secs(self.started_at))
            .ok_or_else(|| invalid("bad start time"))?;
        Ok(MsiInstallRecord {
            from,
            to,
            log: self.log,
            scope,
            started_at,
            installed_exe: self.installed_exe,
            msiexec_pid: self.msiexec_pid,
            package: self.package,
        })
    }
}
