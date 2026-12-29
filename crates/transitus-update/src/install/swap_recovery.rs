//! The on-disk record of a portable swap in progress, and undoing a swap that a crash or a
//! power loss cut off.
//!
//! The record names what is about to move before the first file does and goes away once every
//! file is in place (or back). A start that finds one puts the saved files back, so the
//! program never keeps running on files of two versions. The executable is swapped last and
//! recovery never touches it: the version that finds the record of its own update still runs
//! from the good one.
//!
//! One gap remains: a crash inside the replacement of the executable itself can leave no
//! program to start. The previous files are then still in `rollback-{from}` for a restore by
//! hand.

use std::collections::{BTreeSet, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use semver::Version;
use serde::{Deserialize, Serialize};
use transitus_core::storage::{AtomicWriter, sync_dir};

use super::apply_guard::read_bounded;
use super::remove_file_if_present;
use super::zip_appimage::{
    PORTABLE_MARKER, RestoreError, UPDATE_DIR_NAME, executable_name, remove_path,
    safe_relative_path,
};

const RECORD_FILE: &str = "applying.json";
const MAX_RECORD_BYTES: u64 = 64 * 1024;

/// A swap in progress: `{install}/.transitus-update/applying.json`.
#[derive(Serialize, Deserialize)]
pub(crate) struct SwapRecord {
    from: String,
    to: String,
    entries: Vec<SwapEntry>,
}

/// One top-level entry of the package.
#[derive(Serialize, Deserialize)]
struct SwapEntry {
    name: String,
    /// Whether the previous version had an entry of this name.
    existed: bool,
}

impl SwapRecord {
    fn path_in(work: &Path) -> PathBuf {
        work.join(RECORD_FILE)
    }

    /// `true` when a swap in `work` has not been finished or undone, or that cannot be told.
    pub fn is_present(work: &Path) -> bool {
        Self::path_in(work).try_exists().unwrap_or(true)
    }

    /// Writes the record of replacing `names` in `install_dir`, durable before this returns.
    /// A record recovery would not accept is an error, so nothing moves without a way back.
    pub fn begin(
        install_dir: &Path,
        from: &Version,
        to: &Version,
        names: &[OsString],
    ) -> io::Result<()> {
        let entries = names.iter().map(|name| {
            Ok(SwapEntry {
                name: name
                    .to_str()
                    .ok_or_else(|| io::Error::other("a package entry has an unusable name"))?
                    .to_string(),
                existed: fs::symlink_metadata(install_dir.join(name)).is_ok(),
            })
        });
        let record = Self {
            from: from.to_string(),
            to: to.to_string(),
            entries: entries.collect::<io::Result<_>>()?,
        };
        let bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(io::Error::other("the package has too many entries"));
        }
        Self::parse(&bytes).map_err(io::Error::other)?;
        AtomicWriter::write(&Self::path_in(&install_dir.join(UPDATE_DIR_NAME)), &bytes)
            .map_err(io::Error::other)
    }

    /// Removes the record: the swap in `work` is finished or undone.
    pub fn finish(work: &Path) -> io::Result<()> {
        remove_file_if_present(&Self::path_in(work))
    }

    /// The record in `bytes` with its versions. It is same-user data and treated as untrusted:
    /// the update must move forward and every name must be one plain, unreserved component that
    /// cannot be taken for the executable.
    fn parse(bytes: &[u8]) -> Result<(Self, Version, Version), String> {
        let record: Self = serde_json::from_slice(bytes).map_err(|err| err.to_string())?;
        let version = |text: &str| Version::parse(text).map_err(|_| "bad version".to_string());
        let (from, to) = (version(&record.from)?, version(&record.to)?);
        if to <= from {
            return Err("the update does not move forward".into());
        }
        let executable = executable_name();
        let mut seen = BTreeSet::new();
        for SwapEntry { name, .. } in &record.entries {
            let path = Path::new(name);
            let is_plain = safe_relative_path(path)
                .map_err(|err| err.to_string())?
                .is_some_and(|safe| safe.as_os_str() == path && safe.components().count() == 1);
            let is_disguised = *name != executable && name.eq_ignore_ascii_case(&executable);
            if !is_plain || is_disguised || !seen.insert(name) {
                return Err("an entry is not a plain, unique name".into());
            }
        }
        Ok((record, from, to))
    }
}

/// What a recovery undid.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Recovered {
    /// The version that was being installed.
    pub not_installed: Version,
}

/// Undoes an interrupted portable swap at the next start. Run it under the
/// [`ApplyGuard`](super::ApplyGuard): without the lock the swap may still be going on.
pub(crate) struct SwapRecovery;

impl SwapRecovery {
    /// Puts the files of `running` back into `install_dir` when the swap away from it did not
    /// finish. Running it again after a failure or another crash continues where it stopped.
    pub fn run(install_dir: &Path, running: &Version) -> Result<Option<Recovered>, RestoreError> {
        let work = install_dir.join(UPDATE_DIR_NAME);
        let unreadable =
            |err: io::Error| RestoreError::Refused(format!("cannot read the swap record: {err}"));
        let bytes = match read_bounded(&SwapRecord::path_in(&work), MAX_RECORD_BYTES) {
            Ok(None) => return Ok(None),
            Ok(Some(bytes)) => Ok(bytes),
            Err(err) if err.kind() == io::ErrorKind::InvalidData => Err(err.to_string()),
            Err(err) => return Err(unreadable(err)),
        };
        let drop_record = || {
            SwapRecord::finish(&work).map_err(|err| {
                RestoreError::Refused(format!("cannot remove the swap record: {err}"))
            })
        };
        let (record, from, to) = match bytes.and_then(|bytes| SwapRecord::parse(&bytes)) {
            Ok(parsed) => parsed,
            Err(why) => {
                tracing::warn!(why, "removing an unusable swap record; nothing was moved");
                return drop_record().map(|()| None);
            }
        };
        if *running != from {
            if *running != to {
                tracing::warn!(%from, %to, %running, "the interrupted update is not of this version (files replaced by hand); nothing was moved");
            }
            return drop_record().map(|()| None);
        }

        let rollback = work.join(format!("rollback-{from}"));
        let staging = work.join(format!("staging-{to}"));
        let mut failures = Self::restore(&record, install_dir, &rollback, &staging)
            .map_err(|err| RestoreError::Refused(err.to_string()))?;
        if failures.is_empty() {
            // The copy may be cut off, and the executable it was made from still runs.
            let done = remove_file_if_present(&rollback.join(executable_name()))
                // The renames are on disk before the record that would redo them is gone.
                .and_then(|()| sync_dir(install_dir))
                .and_then(|()| match sync_dir(&rollback) {
                    Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                    synced => synced,
                })
                .and_then(|()| SwapRecord::finish(&work));
            failures.extend(done.err().map(|err| err.to_string()));
        }
        if !failures.is_empty() {
            return Err(RestoreError::Incomplete {
                rollback,
                failed: staging,
                message: failures.join("; "),
            });
        }
        // Leftovers: the emptied rollback folder and files of the version not installed.
        let _ = fs::remove_dir(&rollback);
        let _ = fs::remove_dir_all(&staging);
        Ok(Some(Recovered { not_installed: to }))
    }

    /// Puts every entry but the executable back, moving entries of the new version back to
    /// `staging`; returns what failed. Names count as present only when the folder lists them
    /// exactly so: Windows also opens `data` as `data.` or by a short name.
    fn restore(
        record: &SwapRecord,
        install_dir: &Path,
        rollback: &Path,
        staging: &Path,
    ) -> io::Result<Vec<String>> {
        let (live_names, saved_names) = (names_in(install_dir)?, names_in(rollback)?);
        fs::create_dir_all(staging)?;
        let executable = executable_name();
        let mut failures = Vec::new();
        for SwapEntry { name, existed } in &record.entries {
            let is_marker = name == PORTABLE_MARKER;
            let is_saved = saved_names.contains(OsStr::new(name));
            // Not saved but there before: it never moved, or it is already back.
            if *name == executable || (!is_saved && (*existed || is_marker)) {
                continue;
            }
            let (live, saved, discarded) = (
                install_dir.join(name),
                rollback.join(name),
                staging.join(name),
            );
            let is_live = live_names.contains(OsStr::new(name));
            let restored = (|| {
                // The saved marker replaces the live one in one rename, see `save_marker`.
                if is_live && !is_marker {
                    if fs::symlink_metadata(&discarded).is_ok() {
                        remove_path(&discarded)?;
                    }
                    fs::rename(&live, &discarded)?;
                }
                if is_saved {
                    fs::rename(&saved, &live)?;
                }
                io::Result::Ok(())
            })();
            if let Err(err) = restored {
                failures.push(format!("{name}: {err}"));
            }
        }
        Ok(failures)
    }
}

/// The entry names in `dir`; none when it does not exist.
fn names_in(dir: &Path) -> io::Result<HashSet<OsString>> {
    match fs::read_dir(dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(HashSet::new()),
        entries => entries?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect(),
    }
}
