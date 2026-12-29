//! Swap-on-restart for the self-contained installs: the portable zip (Windows), the portable
//! tarball (Linux) and the AppImage.
//!
//! Nothing in the install directory changes until the verified archive has been fully extracted
//! and checked in a staging directory beside it (same volume, so every later step is a rename).
//! Then each top-level entry is moved aside into a rollback directory and the new one moved in,
//! with a journal that undoes those moves if any step fails; the running executable goes last,
//! through `self_replace`, after a copy of it has been kept. A record on disk ([`SwapRecord`])
//! covers the moves, so the next start can undo a swap that was cut off. The previous version
//! stays in `.transitus-update/rollback-<version>/` for a rollback, which [`restore_portable`]
//! records the same way. `data/` (portable settings and data) is never touched.
//!
//! An AppImage cannot use `self_replace`: the running binary lives in the read-only mount, so
//! the `.AppImage` file itself is replaced by an atomic rename, keeping the old one as
//! `<file>.previous`.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use semver::Version;
use transitus_core::storage::sync_dir;

use super::{
    Durability, InstallError, InstallPlatform, SwapRecord, SwapRecovery, remove_file_if_present,
};
use crate::verify::VerifiedAsset;

/// Working directory next to a portable install for staging and rollback copies.
pub const UPDATE_DIR_NAME: &str = ".transitus-update";
/// File stem of the GUI executable in every package (`transitus` / `transitus.exe`).
pub const APP_EXECUTABLE_STEM: &str = "transitus";
/// The portable marker every portable package carries (transitus-core `paths.rs`).
pub(crate) const PORTABLE_MARKER: &str = "portable";
/// Top-level names an archive may not contain: user data and this module's working directory.
const RESERVED_TOP_LEVEL: [&str; 2] = ["data", UPDATE_DIR_NAME];
const MAX_ARCHIVE_ENTRIES: usize = 100_000;
const MAX_EXTRACTED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

fn app_executable_name() -> String {
    format!("{APP_EXECUTABLE_STEM}{}", std::env::consts::EXE_SUFFIX)
}

/// Replaces the running executable while keeping a copy of the old one.
pub struct SwapOnRestart<'a> {
    platform: &'a dyn InstallPlatform,
}

impl<'a> SwapOnRestart<'a> {
    pub fn new(platform: &'a dyn InstallPlatform) -> Self {
        Self { platform }
    }

    /// Copies `current_exe` to `keep_as`, then has the platform put `new_exe` in its place. If
    /// the swap fails the kept copy is removed again and `current_exe` is unchanged. The copy
    /// is on disk before the replacement starts: a rollback after a power loss restores it.
    pub fn swap(&self, current_exe: &Path, new_exe: &Path, keep_as: &Path) -> io::Result<()> {
        copy_synced(current_exe, keep_as)?;
        if let Err(err) = self.platform.replace_running_exe(current_exe, new_exe) {
            let _ = fs::remove_file(keep_as);
            return Err(err);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArchiveFormat {
    Zip,
    TarGz,
}

pub(crate) struct PortableApplier<'a> {
    pub platform: &'a dyn InstallPlatform,
    pub executable: &'a Path,
    pub format: ArchiveFormat,
}

impl PortableApplier<'_> {
    /// Applies the verified archive; returns the rollback directory holding the previous files.
    pub fn apply(
        &self,
        asset: &mut VerifiedAsset,
        running: &Version,
        new: &Version,
    ) -> Result<PathBuf, InstallError> {
        let exe_name = app_executable_name();
        if self.executable.file_name() != Some(exe_name.as_ref()) {
            return Err(InstallError::NotInstallable(
                "the executable was renamed, so the package does not match it",
            ));
        }
        let install_dir = self
            .executable
            .parent()
            .ok_or(InstallError::NotInstallable(
                "the executable has no directory",
            ))?;
        let work = install_dir.join(UPDATE_DIR_NAME);
        let staging = work.join(format!("staging-{new}"));
        let rollback = work.join(format!("rollback-{running}"));
        if SwapRecord::is_present(&work) {
            // Its rollback folder may hold the only copy of some files.
            return Err(InstallError::RollbackIncomplete {
                rollback,
                message: "an earlier update was interrupted; restart Transitus to undo it".into(),
            });
        }

        fresh_dir(&staging).map_err(|err| InstallError::io("could not create staging", &err))?;
        let result = self.stage(asset, &staging, &exe_name).and_then(|()| {
            fresh_dir(&rollback)
                .map_err(|err| InstallError::io("could not create the rollback directory", &err))?;
            let names = staged_names(&staging, &exe_name)
                .map_err(|err| InstallError::io("could not read staging", &err))?;
            // The record only helps if the folder it is in survives a power loss too.
            let swapped = sync_dir(install_dir)
                .and_then(|()| SwapRecord::begin(install_dir, running, new, &names))
                .map_err(|err| InstallError::ApplyFailed(err.to_string()))
                .and_then(|()| self.swap_in(install_dir, &staging, &rollback, &names));
            // Flushed before the record goes: it is what would undo a half-written swap.
            match &swapped {
                Ok(()) => flush_swap(self.platform, install_dir, self.executable, &rollback),
                Err(InstallError::ApplyFailed(_)) => flush_undone(&[install_dir, &rollback]),
                Err(_) => {}
            }
            if !matches!(swapped, Err(InstallError::RollbackIncomplete { .. })) {
                SwapRecord::finish_or_warn(&work);
            }
            // A fully undone attempt leaves nothing worth keeping; an incomplete undo leaves
            // the only copy of some previous files there.
            if matches!(swapped, Err(InstallError::ApplyFailed(_))) {
                let _ = fs::remove_dir_all(&rollback);
            }
            swapped
        });
        let _ = fs::remove_dir_all(&staging);
        if let Err(err) = result {
            // Only removes the working directory if this attempt left it empty.
            let _ = fs::remove_dir(&work);
            return Err(err);
        }
        prune_old_rollbacks(&work, &rollback);
        Ok(rollback)
    }

    fn stage(
        &self,
        asset: &mut VerifiedAsset,
        staging: &Path,
        exe_name: &str,
    ) -> Result<(), InstallError> {
        let reader = asset
            .reader()
            .map_err(|err| InstallError::io("could not read the package", &err))?;
        match self.format {
            ArchiveFormat::Zip => extract_zip(reader, staging)?,
            ArchiveFormat::TarGz => extract_tar_gz(reader, staging)?,
        }
        for required in [exe_name, PORTABLE_MARKER] {
            if !staging.join(required).is_file() {
                return Err(InstallError::BadPackage(format!(
                    "the package has no `{required}`"
                )));
            }
        }
        // Nothing has moved yet, so a failure leaves the install as it was.
        self.platform
            .flush_tree(staging)
            .map_err(|err| InstallError::io("could not write the update to disk", &err))
    }

    fn swap_in(
        &self,
        install_dir: &Path,
        staging: &Path,
        rollback: &Path,
        names: &[OsString],
    ) -> Result<(), InstallError> {
        let exe_name = app_executable_name();
        let mut journal = Journal::default();
        for name in names.iter().filter(|name| *name != exe_name.as_str()) {
            let live = install_dir.join(name);
            let saved = rollback.join(name);
            let step = (|| -> io::Result<()> {
                if name == PORTABLE_MARKER {
                    save_marker(staging, &live, &saved)?;
                    journal.saved(&live, &saved);
                    return fs::rename(staging.join(name), &live);
                }
                if fs::symlink_metadata(&live).is_ok() {
                    fs::rename(&live, &saved)?;
                    journal.saved(&live, &saved);
                }
                fs::rename(staging.join(name), &live)?;
                journal.installed(&live);
                Ok(())
            })();
            if let Err(err) = step {
                return Err(journal.undo(rollback, &err));
            }
        }

        let swap = SwapOnRestart::new(self.platform).swap(
            self.executable,
            &staging.join(&exe_name),
            &rollback.join(&exe_name),
        );
        match swap {
            Ok(()) => Ok(()),
            Err(err) => Err(journal.undo(rollback, &err)),
        }
    }
}

/// Flushes a finished swap and the replaced files in `saved`. The files are in place by now, so a
/// failure is only logged.
fn flush_swap(platform: &dyn InstallPlatform, install_dir: &Path, executable: &Path, saved: &Path) {
    let flushed = platform
        .flush_swapped(install_dir, executable)
        .and_then(|()| sync_dir(saved));
    if let Err(err) = flushed {
        tracing::warn!(error = %err, "could not flush the replaced files to disk");
    }
}

/// Flushes the renames of an undone swap between `folders`; a failure is only logged.
fn flush_undone(folders: &[&Path]) {
    if let Err(err) = Durability::flush_renames(folders) {
        tracing::warn!(error = %err, "could not flush the files put back to disk");
    }
}

/// The top-level names of the extracted package in the order they are swapped in, the
/// executable last.
fn staged_names(staging: &Path, exe_name: &str) -> io::Result<Vec<OsString>> {
    let mut names: Vec<_> = fs::read_dir(staging)?
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<io::Result<_>>()?;
    names.sort_by_key(|name| (name == exe_name, name.clone()));
    Ok(names)
}

/// Puts a copy of the portable marker `live` at `saved` in one rename, made in `staging` first.
/// Markers are only copied and replaced, so that the live one is never missing: without it an
/// interrupted install would start as a non-portable one, with other data and without looking for
/// the swap record.
pub(crate) fn save_marker(staging: &Path, live: &Path, saved: &Path) -> io::Result<()> {
    let copy = staging.join("portable.previous");
    copy_synced(live, &copy)?;
    fs::rename(&copy, saved)
}

/// Copies `from` to `to` with its permissions and flushes the copy to disk.
fn copy_synced(from: &Path, to: &Path) -> io::Result<()> {
    let mut source = File::open(from)?;
    let mut copy = File::create(to)?;
    io::copy(&mut source, &mut copy)?;
    copy.sync_all()?;
    fs::set_permissions(to, source.metadata()?.permissions())
}

/// The renames done so far, undone in reverse on failure.
#[derive(Default)]
struct Journal {
    steps: Vec<Step>,
}

enum Step {
    Saved { live: PathBuf, saved: PathBuf },
    Installed { live: PathBuf },
}

impl Journal {
    fn saved(&mut self, live: &Path, saved: &Path) {
        self.steps.push(Step::Saved {
            live: live.to_path_buf(),
            saved: saved.to_path_buf(),
        });
    }

    fn installed(&mut self, live: &Path) {
        self.steps.push(Step::Installed {
            live: live.to_path_buf(),
        });
    }

    /// Restores the install directory; the error says whether that fully worked.
    fn undo(self, rollback: &Path, cause: &io::Error) -> InstallError {
        let mut failures = Vec::new();
        for step in self.steps.into_iter().rev() {
            let undone = match &step {
                Step::Installed { live } => remove_path(live),
                Step::Saved { live, saved } => fs::rename(saved, live),
            };
            if let Err(err) = undone {
                failures.push(err.to_string());
            }
        }
        if failures.is_empty() {
            InstallError::ApplyFailed(cause.to_string())
        } else {
            InstallError::RollbackIncomplete {
                rollback: rollback.to_path_buf(),
                message: format!("{cause}; undo failed: {}", failures.join("; ")),
            }
        }
    }
}

pub(crate) fn remove_path(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path)?.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

fn fresh_dir(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    fs::create_dir_all(path)
}

/// Keeps only the newest rollback directory; failures only cost disk space.
fn prune_old_rollbacks(work: &Path, keep: &Path) {
    let Ok(entries) = fs::read_dir(work) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_rollback = entry.file_name().to_string_lossy().starts_with("rollback-");
        if is_rollback && path != keep {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

/// Turns an archive path into a safe relative path under the staging directory: only plain
/// components (a leading `./` is dropped), never a reserved top-level name. `None` for the
/// archive root itself.
pub(crate) fn safe_relative_path(path: &Path) -> Result<Option<PathBuf>, InstallError> {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            _ => {
                return Err(InstallError::BadPackage(
                    "the package contains a path outside its root".into(),
                ));
            }
        }
    }
    let Some(Component::Normal(first)) = out.components().next() else {
        return Ok(None);
    };
    let first = first.to_string_lossy().to_ascii_lowercase();
    if RESERVED_TOP_LEVEL.contains(&first.as_str()) {
        return Err(InstallError::BadPackage(format!(
            "the package contains the reserved entry `{first}`"
        )));
    }
    Ok(Some(out))
}

/// Bounds on what an archive may expand to.
#[derive(Default)]
struct ExtractBudget {
    entries: usize,
    bytes: u64,
}

impl ExtractBudget {
    fn entry(&mut self) -> Result<(), InstallError> {
        self.entries += 1;
        if self.entries > MAX_ARCHIVE_ENTRIES {
            return Err(InstallError::BadPackage(
                "the package has too many entries".into(),
            ));
        }
        Ok(())
    }

    /// Writes one file from `reader`, failing once the total passes the limit.
    fn write_file(
        &mut self,
        reader: &mut dyn Read,
        out: &Path,
        #[cfg_attr(not(unix), allow(unused_variables))] mode: Option<u32>,
    ) -> Result<(), InstallError> {
        let io_err = |err: io::Error| InstallError::io("could not extract the package", &err);
        if let Some(parent) = out.parent() {
            fs::create_dir_all(parent).map_err(io_err)?;
        }
        let mut file = File::create_new(out).map_err(io_err)?;
        let remaining = MAX_EXTRACTED_BYTES - self.bytes;
        let written = io::copy(&mut reader.take(remaining + 1), &mut file).map_err(io_err)?;
        self.bytes += written;
        if self.bytes > MAX_EXTRACTED_BYTES {
            return Err(InstallError::BadPackage(
                "the package expands too far".into(),
            ));
        }
        file.flush().map_err(io_err)?;
        #[cfg(unix)]
        if let Some(mode) = mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(out, fs::Permissions::from_mode(mode & 0o755)).map_err(io_err)?;
        }
        Ok(())
    }
}

pub(crate) fn extract_zip(reader: &mut File, dest: &Path) -> Result<(), InstallError> {
    let bad = |err: zip::result::ZipError| InstallError::BadPackage(err.to_string());
    let mut archive = zip::ZipArchive::new(reader).map_err(bad)?;
    let mut budget = ExtractBudget::default();
    for index in 0..archive.len() {
        budget.entry()?;
        let mut entry = archive.by_index(index).map_err(bad)?;
        if entry.is_symlink() {
            return Err(InstallError::BadPackage(
                "the package contains a link".into(),
            ));
        }
        let name = entry.enclosed_name().ok_or_else(|| {
            InstallError::BadPackage("the package contains an unsafe path".into())
        })?;
        let Some(relative) = safe_relative_path(&name)? else {
            continue;
        };
        let out = dest.join(relative);
        if entry.is_dir() {
            fs::create_dir_all(&out)
                .map_err(|err| InstallError::io("could not extract the package", &err))?;
        } else {
            let mode = entry.unix_mode();
            budget.write_file(&mut entry, &out, mode)?;
        }
    }
    Ok(())
}

pub(crate) fn extract_tar_gz(reader: &mut File, dest: &Path) -> Result<(), InstallError> {
    let bad = |err: io::Error| InstallError::BadPackage(err.to_string());
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(reader));
    let mut budget = ExtractBudget::default();
    for entry in archive.entries().map_err(bad)? {
        budget.entry()?;
        let mut entry = entry.map_err(bad)?;
        let path = entry.path().map_err(bad)?.into_owned();
        let Some(relative) = safe_relative_path(&path)? else {
            continue;
        };
        let out = dest.join(relative);
        match entry.header().entry_type() {
            tar::EntryType::Directory => fs::create_dir_all(&out)
                .map_err(|err| InstallError::io("could not extract the package", &err))?,
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                let mode = entry.header().mode().ok();
                budget.write_file(&mut entry, &out, mode)?;
            }
            _ => {
                return Err(InstallError::BadPackage(
                    "the package contains a link or special file".into(),
                ));
            }
        }
    }
    Ok(())
}

pub(crate) struct AppImageApplier<'a> {
    pub image: &'a Path,
}

impl AppImageApplier<'_> {
    /// Replaces the `.AppImage` file atomically; returns the kept previous file.
    pub fn apply(&self, asset: &mut VerifiedAsset) -> Result<PathBuf, InstallError> {
        let (Some(dir), Some(name)) = (self.image.parent(), self.image.file_name()) else {
            return Err(InstallError::NotInstallable(
                "the AppImage path has no directory",
            ));
        };
        let name = name.to_string_lossy();
        let partial = dir.join(format!(".{name}.update.part"));
        let previous = dir.join(format!("{name}.previous"));

        let result = self.write_new(asset, &partial).and_then(|()| {
            remove_file_if_present(&previous)
                .and_then(|()| {
                    fs::hard_link(self.image, &previous)
                        .or_else(|_| fs::copy(self.image, &previous).map(|_| ()))
                })
                .map_err(|err| InstallError::io("could not keep the previous AppImage", &err))?;
            fs::rename(&partial, self.image).map_err(|err| {
                let _ = fs::remove_file(&previous);
                InstallError::ApplyFailed(err.to_string())
            })
        });
        if result.is_err() {
            let _ = remove_file_if_present(&partial);
        }
        result.map(|()| previous)
    }

    fn write_new(&self, asset: &mut VerifiedAsset, partial: &Path) -> Result<(), InstallError> {
        let io_err = |err: io::Error| InstallError::io("could not write the new AppImage", &err);
        remove_file_if_present(partial).map_err(io_err)?;
        let mut out = File::create_new(partial).map_err(io_err)?;
        io::copy(asset.reader().map_err(io_err)?, &mut out).map_err(io_err)?;
        out.sync_all().map_err(io_err)?;
        let permissions = fs::metadata(self.image).map_err(io_err)?.permissions();
        fs::set_permissions(partial, permissions).map_err(io_err)?;
        Ok(())
    }
}

/// How a restore puts the previous executable back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExeState {
    /// This process runs from the live executable (the new version at its own start): it is
    /// swapped through [`InstallPlatform::replace_running_exe`] (`self_replace`).
    Running,
    /// Nothing runs from the live executable (the previous version supervising a restart into
    /// the new one, after the new one exited): plain copies and a rename.
    Stopped,
}

/// Why a restore of the previous version did not happen or did not finish.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RestoreError {
    /// The rollback copy is not one this updater made or is incomplete; nothing was moved.
    #[error("the previous version cannot be restored: {0}")]
    Refused(String),
    /// A step failed and every move was undone: the current version is installed as before.
    #[error("the previous version could not be restored, the current version is unchanged: {0}")]
    Undone(String),
    /// A step failed and could not be fully undone. The previous files that were not moved back
    /// are still in `rollback`; the replaced current files are in `failed`.
    #[error(
        "the previous version could not be fully restored; its files are in {} and the replaced ones in {}: {message}",
        rollback.display(),
        failed.display()
    )]
    Incomplete {
        rollback: PathBuf,
        failed: PathBuf,
        message: String,
    },
}

impl RestoreError {
    /// `true` when files were left half moved, so the install may not start at all.
    pub fn left_install_changed(&self) -> bool {
        matches!(self, Self::Incomplete { .. })
    }
}

/// Renames done by a restore, undone in reverse on failure. Unlike the apply [`Journal`] no
/// step deletes anything: an undo only renames back.
#[derive(Default)]
struct MoveJournal {
    moves: Vec<(PathBuf, PathBuf)>,
}

impl MoveJournal {
    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)?;
        self.moves.push((from.to_path_buf(), to.to_path_buf()));
        Ok(())
    }

    fn undo(self, rollback: &Path, failed: &Path, cause: &io::Error) -> RestoreError {
        let mut failures = Vec::new();
        for (from, to) in self.moves.into_iter().rev() {
            if let Err(err) = fs::rename(&to, &from) {
                failures.push(format!("{}: {err}", to.display()));
            }
        }
        if failures.is_empty() {
            // Empty again after a full undo; this only removes the directory if it is.
            let _ = fs::remove_dir(failed);
            RestoreError::Undone(cause.to_string())
        } else {
            RestoreError::Incomplete {
                rollback: rollback.to_path_buf(),
                failed: failed.to_path_buf(),
                message: format!("{cause}; undo failed: {}", failures.join("; ")),
            }
        }
    }
}

/// Puts the previous version of a portable install back from `rollback`
/// (`{install}/.transitus-update/rollback-{previous}/`, as [`PortableApplier::apply`] left it).
///
/// Each entry of the rollback directory moves back into the install directory, the current
/// entry of the same name moving to `.transitus-update/failed-{failed}/` first; the executable
/// goes last (see [`ExeState`]) and its bytes are compared with the rollback copy before that
/// copy is removed. The portable marker is never moved away, only replaced in one rename.
/// `data/` is never touched, and entries the failed version added are left where they are.
/// Returns the directory holding the replaced files.
///
/// A record on disk covers the moves: when they are cut off, the next start of the failed version
/// undoes them. The record of an earlier swap is settled first, which can put files back into
/// `rollback`.
///
/// Before anything moves, `rollback` must be a real directory directly inside the install's
/// `.transitus-update` with a `rollback-{version}` name and must hold the executable and the
/// portable marker; otherwise [`RestoreError::Refused`]. A failing step undoes the moves made so
/// far ([`RestoreError::Undone`]); an undo that fails leaves the rest in `rollback`
/// ([`RestoreError::Incomplete`]) and the record for the next start. The rollback copy is never
/// deleted unless the restore was verified.
pub fn restore_portable(
    platform: &dyn InstallPlatform,
    executable: &Path,
    rollback: &Path,
    failed: &Version,
    exe_state: ExeState,
) -> Result<PathBuf, RestoreError> {
    let exe_name = app_executable_name();
    let refused = |why: &str| RestoreError::Refused(why.to_string());
    if executable.file_name() != Some(exe_name.as_ref()) {
        return Err(refused("the executable was renamed"));
    }
    let install_dir = executable
        .parent()
        .ok_or_else(|| refused("the executable has no directory"))?;
    let work = install_dir.join(UPDATE_DIR_NAME);
    let previous = rollback
        .file_name()
        .and_then(|name| name.to_str()?.strip_prefix("rollback-"))
        .and_then(|version| Version::parse(version).ok());
    let Some(previous) = previous.filter(|_| rollback.parent() == Some(work.as_path())) else {
        return Err(refused(
            "the rollback copy is not in the install's update directory",
        ));
    };
    if SwapRecord::is_present(&work) {
        SwapRecovery::run(install_dir, failed).map_err(|err| match err {
            RestoreError::Incomplete { message, .. } => RestoreError::Refused(format!(
                "an interrupted update or rollback could not be undone: {message}"
            )),
            err => err,
        })?;
    }
    if !fs::symlink_metadata(rollback).is_ok_and(|meta| meta.is_dir()) {
        return Err(refused("the rollback copy is missing"));
    }
    for required in [exe_name.as_str(), PORTABLE_MARKER] {
        if !fs::symlink_metadata(rollback.join(required)).is_ok_and(|meta| meta.is_file()) {
            return Err(RestoreError::Refused(format!(
                "the rollback copy has no `{required}`"
            )));
        }
    }
    let mut names: Vec<_> = fs::read_dir(rollback)
        .and_then(|dir| dir.map(|entry| entry.map(|e| e.file_name())).collect())
        .map_err(|err| RestoreError::Refused(format!("cannot read the rollback copy: {err}")))?;
    names.sort();
    names.retain(|name| name != exe_name.as_str() && name != PORTABLE_MARKER);
    let reserved = names.iter().any(|name| {
        RESERVED_TOP_LEVEL.contains(&name.to_string_lossy().to_ascii_lowercase().as_str())
    });
    if reserved {
        return Err(refused("the rollback copy contains a reserved entry"));
    }

    let failed_dir = work.join(format!("failed-{failed}"));
    fresh_dir(&failed_dir).map_err(|err| {
        RestoreError::Refused(format!("cannot create {}: {err}", failed_dir.display()))
    })?;
    // Without the marker a start after a crash would not look for the record.
    let (marker, previous_marker) = (
        install_dir.join(PORTABLE_MARKER),
        rollback.join(PORTABLE_MARKER),
    );
    if !marker.exists() {
        save_marker(&failed_dir, &previous_marker, &marker).map_err(|err| {
            RestoreError::Refused(format!("cannot restore `{PORTABLE_MARKER}`: {err}"))
        })?;
    }
    if let Err(err) = sync_dir(install_dir) {
        tracing::warn!(error = %err, "could not flush the install folder before the rollback");
    }
    let mut recorded = names.clone();
    recorded.push(exe_name.as_str().into());
    SwapRecord::begin_restore(install_dir, failed, &previous, &recorded)
        .map_err(|err| RestoreError::Refused(format!("cannot record the rollback: {err}")))?;

    let undo = |journal: MoveJournal, cause: &io::Error| {
        let error = journal.undo(rollback, &failed_dir, cause);
        // After an incomplete undo the next start needs the record to complete it.
        if !error.left_install_changed() {
            flush_undone(&[install_dir, rollback, &failed_dir]);
            SwapRecord::finish_or_warn(&work);
        }
        error
    };
    let mut journal = MoveJournal::default();
    for name in &names {
        let live = install_dir.join(name);
        let step = (|| -> io::Result<()> {
            if fs::symlink_metadata(&live).is_ok() {
                journal.rename(&live, &failed_dir.join(name))?;
            }
            journal.rename(&rollback.join(name), &live)
        })();
        if let Err(err) = step {
            return Err(undo(journal, &err));
        }
    }

    let previous_exe = rollback.join(&exe_name);
    let kept_exe = failed_dir.join(&exe_name);
    let swapped = match exe_state {
        ExeState::Running => {
            SwapOnRestart::new(platform).swap(executable, &previous_exe, &kept_exe)
        }
        ExeState::Stopped => put_back_stopped_exe(executable, &previous_exe, &kept_exe),
    };
    if let Err(err) = swapped {
        return Err(undo(journal, &err));
    }

    let unverified = |message: String| {
        // Every move is done, so there is nothing left for the next start to undo.
        SwapRecord::finish_or_warn(&work);
        RestoreError::Incomplete {
            rollback: rollback.to_path_buf(),
            failed: failed_dir.clone(),
            message,
        }
    };
    match same_contents(executable, &previous_exe) {
        Ok(true) => {}
        Ok(false) => {
            return Err(unverified(
                "the restored executable does not match the rollback copy".into(),
            ));
        }
        Err(err) => {
            return Err(unverified(format!(
                "the restored executable could not be checked: {err}"
            )));
        }
    }
    // Verified: every other entry moved back, and the executable copy is live now.
    if let Err(err) = save_marker(&failed_dir, &previous_marker, &marker) {
        tracing::warn!(error = %err, "keeping the portable marker of the failed version");
    }
    flush_swap(platform, install_dir, executable, &failed_dir);
    SwapRecord::finish_or_warn(&work);
    if let Err(err) = fs::remove_dir_all(rollback) {
        tracing::debug!(error = %err, "could not remove the emptied rollback directory");
    }
    Ok(failed_dir)
}

/// Copies the live (not running) executable to `keep_as`, then puts `previous` in its place
/// through a temporary file and a rename. Undoes the copy on failure.
fn put_back_stopped_exe(live: &Path, previous: &Path, keep_as: &Path) -> io::Result<()> {
    copy_synced(live, keep_as)?;
    let mut temporary = live.as_os_str().to_owned();
    temporary.push(".restore");
    let temporary = PathBuf::from(temporary);
    let result = copy_synced(previous, &temporary).and_then(|()| fs::rename(&temporary, live));
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
        let _ = fs::remove_file(keep_as);
    }
    result
}

/// Compares two files byte for byte.
pub(super) fn same_contents(left: &Path, right: &Path) -> io::Result<bool> {
    let (mut left, mut right) = (File::open(left)?, File::open(right)?);
    if left.metadata()?.len() != right.metadata()?.len() {
        return Ok(false);
    }
    let (mut a, mut b) = (vec![0u8; 64 * 1024], vec![0u8; 64 * 1024]);
    loop {
        let read = left.read(&mut a)?;
        if read == 0 {
            return Ok(true);
        }
        right.read_exact(&mut b[..read])?;
        if a[..read] != b[..read] {
            return Ok(false);
        }
    }
}

/// Puts the previous AppImage back: `previous` must be exactly `{image}.previous` (what
/// [`AppImageApplier::apply`] keeps) and a non-empty regular file; it then replaces `image` in
/// one atomic rename, so a failure leaves the current image as it was.
pub fn restore_appimage(image: &Path, previous: &Path) -> Result<(), RestoreError> {
    let (Some(dir), Some(name)) = (image.parent(), image.file_name()) else {
        return Err(RestoreError::Refused(
            "the AppImage path has no directory".into(),
        ));
    };
    let expected = dir.join(format!("{}.previous", name.to_string_lossy()));
    if previous != expected {
        return Err(RestoreError::Refused(
            "the previous AppImage is not the one this updater kept".into(),
        ));
    }
    let usable = fs::symlink_metadata(previous).is_ok_and(|meta| meta.is_file() && meta.len() > 0);
    if !usable {
        return Err(RestoreError::Refused(
            "the previous AppImage is missing or empty".into(),
        ));
    }
    fs::rename(previous, image).map_err(|err| RestoreError::Undone(err.to_string()))
}

/// Removes the `failed-*` directories earlier restores left in the update directory of the
/// portable install at `install_dir`; failures only cost disk space. Returns how many went. None
/// go while a swap record exists: they may hold the only copy of some files.
pub fn prune_failed_copies(install_dir: &Path) -> usize {
    let work = install_dir.join(UPDATE_DIR_NAME);
    if SwapRecord::is_present(&work) {
        return 0;
    }
    let Ok(entries) = fs::read_dir(work) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let is_failed = entry.file_name().to_string_lossy().starts_with("failed-");
        let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
        if is_failed && is_dir && fs::remove_dir_all(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// The executable file name of every package (`transitus` / `transitus.exe`).
pub fn executable_name() -> String {
    app_executable_name()
}
