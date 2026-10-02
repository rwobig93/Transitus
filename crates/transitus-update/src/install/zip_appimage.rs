//! Swap-on-restart for the self-contained installs: the portable zip (Windows), the portable
//! tarball (Linux) and the AppImage.
//!
//! Nothing in the install directory changes until the verified archive has been fully extracted
//! and checked in a staging directory beside it (same volume, so every later step is a rename).
//! Then each top-level entry is moved aside into a rollback directory and the new one moved in,
//! with a journal that undoes those moves if any step fails; the running executable goes last,
//! through `self_replace`, after a copy of it has been kept. The previous version stays in
//! `.transitus-update/rollback-<version>/` for manual rollback. `data/` (portable settings and
//! data) is never touched.
//!
//! An AppImage cannot use `self_replace`: the running binary lives in the read-only mount, so
//! the `.AppImage` file itself is replaced by an atomic rename, keeping the old one as
//! `<file>.previous`.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use semver::Version;

use super::{InstallError, InstallPlatform, remove_file_if_present};
use crate::verify::VerifiedAsset;

/// Working directory next to a portable install for staging and rollback copies.
pub const UPDATE_DIR_NAME: &str = ".transitus-update";
/// File stem of the GUI executable in every package (`transitus` / `transitus.exe`).
pub const APP_EXECUTABLE_STEM: &str = "transitus";
/// The portable marker every portable package carries (transitus-core `paths.rs`).
const PORTABLE_MARKER: &str = "portable";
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
    /// the swap fails the kept copy is removed again and `current_exe` is unchanged.
    pub fn swap(&self, current_exe: &Path, new_exe: &Path, keep_as: &Path) -> io::Result<()> {
        fs::copy(current_exe, keep_as)?;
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

        fresh_dir(&staging).map_err(|err| InstallError::io("could not create staging", &err))?;
        let result = self.stage(asset, &staging, &exe_name).and_then(|()| {
            fresh_dir(&rollback)
                .map_err(|err| InstallError::io("could not create the rollback directory", &err))?;
            let swapped = self.swap_in(install_dir, &staging, &rollback, &exe_name);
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
        Ok(())
    }

    fn swap_in(
        &self,
        install_dir: &Path,
        staging: &Path,
        rollback: &Path,
        exe_name: &str,
    ) -> Result<(), InstallError> {
        let mut entries: Vec<_> = fs::read_dir(staging)
            .and_then(|dir| dir.map(|entry| entry.map(|e| e.file_name())).collect())
            .map_err(|err| InstallError::io("could not read staging", &err))?;
        entries.sort();

        let mut journal = Journal::default();
        for name in entries.iter().filter(|name| name.as_os_str() != exe_name) {
            let live = install_dir.join(name);
            let saved = rollback.join(name);
            let step = (|| -> io::Result<()> {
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
            &staging.join(exe_name),
            &rollback.join(exe_name),
        );
        match swap {
            Ok(()) => Ok(()),
            Err(err) => Err(journal.undo(rollback, &err)),
        }
    }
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

fn remove_path(path: &Path) -> io::Result<()> {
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
fn safe_relative_path(path: &Path) -> Result<Option<PathBuf>, InstallError> {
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
