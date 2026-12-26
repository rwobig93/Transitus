//! One update apply at a time across every process of an install, and no second apply by a
//! process that still runs the version another one already replaced.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use semver::Version;
use serde::{Deserialize, Serialize};
use transitus_core::storage::{AtomicWriter, FileLock, LockError};

use super::{InstallError, remove_file_if_present};
use crate::verify::sha256_hex;

/// The record of the last applied update, in the folder the lock is taken on.
const INSTALLED_FILE: &str = "installed.json";
const MAX_INSTALLED_BYTES: u64 = 4 * 1024;

/// The right to change the files of an install, held until dropped. The lock belongs to the
/// operating system, so a process that ends for any reason releases it.
pub(crate) struct ApplyGuard {
    _lock: FileLock,
    record: PathBuf,
}

/// What was installed last. The hash ties the record to the file on disk, so files replaced
/// by hand make it meaningless instead of blocking updates.
#[derive(Serialize, Deserialize)]
struct Installed {
    version: String,
    sha256: String,
}

impl ApplyGuard {
    /// Takes the lock in `dir` (created if missing) without waiting.
    pub fn acquire(dir: &Path) -> Result<Self, InstallError> {
        let failed = |err: &io::Error| InstallError::io("could not lock the installation", err);
        fs::create_dir_all(dir).map_err(|err| failed(&err))?;
        let lock = FileLock::try_acquire(dir).map_err(|err| match err {
            LockError::TimedOut(..) => InstallError::ApplyInProgress,
            LockError::Io { source, .. } => failed(&source),
        })?;
        Ok(Self {
            _lock: lock,
            record: dir.join(INSTALLED_FILE),
        })
    }

    /// Refuses when `installed` is already a version newer than `running`, put there by another
    /// process. A missing, unusable or non-matching record never refuses.
    pub fn refuse_already_applied(
        &self,
        running: &Version,
        installed: &Path,
    ) -> Result<(), InstallError> {
        let applied = read_bounded(&self.record, MAX_INSTALLED_BYTES)
            .ok()
            .flatten()
            .and_then(|bytes| serde_json::from_slice::<Installed>(&bytes).ok())
            .filter(|record| Version::parse(&record.version).is_ok_and(|v| v > *running))
            .is_some_and(|record| hash_file(installed).is_ok_and(|hash| hash == record.sha256));
        if applied {
            Err(InstallError::RestartPending)
        } else {
            Ok(())
        }
    }

    /// Records that `installed` is now `version`. The update is applied either way, so a
    /// failure is only logged.
    pub fn record_applied(&self, version: &Version, installed: &Path) {
        let written = hash_file(installed).and_then(|sha256| {
            let record = Installed {
                version: version.to_string(),
                sha256,
            };
            let bytes = serde_json::to_vec_pretty(&record).map_err(io::Error::other)?;
            AtomicWriter::write(&self.record, &bytes).map_err(io::Error::other)
        });
        if let Err(err) = written {
            tracing::warn!(error = %err, "could not record the applied update; another open Transitus may apply it again");
        }
    }

    /// Drops the record after the previous version was put back.
    pub fn forget_applied(&self) {
        if let Err(err) = remove_file_if_present(&self.record) {
            tracing::warn!(error = %err, "could not remove the record of the applied update");
        }
    }
}

fn hash_file(path: &Path) -> io::Result<String> {
    sha256_hex(&mut File::open(path)?)
}

/// The bytes of the file at `path`, `None` when there is none; more than `max` are an error.
pub(crate) fn read_bounded(path: &Path, max: u64) -> io::Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        opened => opened?,
    };
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the file is too large",
        ));
    }
    Ok(Some(bytes))
}
