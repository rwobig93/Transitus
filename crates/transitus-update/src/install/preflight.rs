//! Checks that run before an update package is downloaded, so a download that could never be
//! applied is not started: free space on the download volume (and, for the self-replacing
//! portable and AppImage installs, next to the install for staging), and a writability probe of
//! the install directory.
//!
//! The probes are the [`InstallPlatform`] defaults ([`available_space`], [`probe_writable`]) so
//! tests can substitute a full disk or a read-only directory. Not knowing the free space is not
//! a reason to refuse: the later writes fail cleanly on their own. A directory that cannot be
//! written is.

use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use super::{InstallError, InstallKind, InstallPlatform, InstallTarget, UPDATE_DIR_NAME};

/// Free space wanted per volume, as a multiple of the signed package size: the package itself
/// plus as much again (an msiexec cache copy, an extracted archive or a staged AppImage).
const SPACE_FACTOR: u64 = 2;

/// The pre-flight checks for one install target.
pub(crate) struct Preflight<'a> {
    pub platform: &'a dyn InstallPlatform,
    pub target: &'a InstallTarget,
    pub download_dir: &'a Path,
}

impl Preflight<'_> {
    /// Runs every check for the package `package_name` of `package_size` bytes; the first
    /// failure wins. Bytes of it already in the download directory (a `.part` to resume, or a
    /// complete earlier download) need no new room there.
    pub fn check(&self, package_name: &str, package_size: u64) -> Result<(), InstallError> {
        let needed = package_size.saturating_mul(SPACE_FACTOR);
        fs::create_dir_all(self.download_dir).map_err(|err| InstallError::NotWritable {
            path: self.download_dir.to_path_buf(),
            message: err.to_string(),
        })?;
        let on_disk = [package_name.to_string(), format!("{package_name}.part")]
            .iter()
            .filter_map(|name| fs::metadata(self.download_dir.join(name)).ok())
            .map(|metadata| metadata.len().min(package_size))
            .max()
            .unwrap_or(0);
        self.require_space(self.download_dir, needed - on_disk)?;

        if let Some(install_dir) = self.self_replacing_install_dir() {
            let work = install_dir.join(UPDATE_DIR_NAME);
            self.platform
                .probe_writable(&work)
                .map_err(|err| InstallError::NotWritable {
                    path: install_dir.clone(),
                    message: err.to_string(),
                })?;
            self.require_space(&install_dir, needed)?;
        }
        Ok(())
    }

    /// The directory a portable or AppImage update writes into; `None` for installs whose files
    /// another installer replaces (MSI, deb).
    fn self_replacing_install_dir(&self) -> Option<PathBuf> {
        match self.target.kind() {
            InstallKind::PortableZip | InstallKind::PortableTarball => {
                self.target.executable().parent().map(Path::to_path_buf)
            }
            InstallKind::AppImage { image } => image.parent().map(Path::to_path_buf),
            InstallKind::Msi { .. }
            | InstallKind::Deb
            | InstallKind::Flatpak
            | InstallKind::Unknown => None,
        }
    }

    fn require_space(&self, dir: &Path, needed: u64) -> Result<(), InstallError> {
        match self.platform.available_space(dir) {
            Ok(available) if available < needed => Err(InstallError::InsufficientSpace {
                path: dir.to_path_buf(),
                needed,
                available,
            }),
            Ok(_) => Ok(()),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    dir = %dir.display(),
                    "could not read the free disk space; downloading anyway"
                );
                Ok(())
            }
        }
    }
}

/// Creates (when missing) `dir`, then creates and deletes a probe file in it, removing `dir`
/// again when this call created it. Any failure means updates cannot be written there.
pub(crate) fn probe_writable(dir: &Path) -> io::Result<()> {
    let created = !dir.exists();
    fs::create_dir_all(dir)?;
    let probe = dir.join(format!(".write-probe-{}", std::process::id()));
    let result = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .and_then(|file| {
            drop(file);
            fs::remove_file(&probe)
        });
    if result.is_err() {
        let _ = fs::remove_file(&probe);
    }
    if created {
        // Only removes it if empty: a concurrent writer's files are left alone.
        let _ = fs::remove_dir(dir);
    }
    result
}

/// Bytes the current user may still write on the volume holding `dir`.
#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn available_space(dir: &Path) -> io::Result<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut available = 0u64;
    // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives the call, `available` is a
    // valid writable u64, and the two optional out-pointers are null as the API allows.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut available,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(available)
}

/// Bytes the current user may still write on the volume holding `dir` (`f_bavail`, which
/// leaves out blocks reserved for root).
#[cfg(unix)]
pub(crate) fn available_space(dir: &Path) -> io::Result<u64> {
    let stats = rustix::fs::statvfs(dir)?;
    Ok(stats.f_bavail.saturating_mul(stats.f_frsize))
}

#[cfg(not(any(windows, unix)))]
pub(crate) fn available_space(_dir: &Path) -> io::Result<u64> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "free space is not known on this platform",
    ))
}
