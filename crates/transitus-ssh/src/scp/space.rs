//! The free-space guard of a download: a file whose announced size does not fit on the
//! destination volume is refused before any byte is written.

use std::io;
use std::path::{Component, Path};

use super::wire::display_safe;
use crate::transfer::TransferError;
use crate::transfer::paths::format_size;

/// How a download finds out whether the next file fits on the destination volume.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SpaceCheck {
    /// Ask the operating system for the free space of the destination folder.
    #[default]
    System,
    /// Take this many bytes as the free space of every destination (tests and embedders).
    Assume(u64),
    /// Do not check.
    Off,
}

impl SpaceCheck {
    /// Fails with [`TransferError::Local`] when `needed` bytes do not fit in the volume of
    /// `dir`. Space that cannot be read is not a reason to refuse: the download goes on.
    pub(super) async fn ensure(self, dir: &Path, needed: u64) -> Result<(), TransferError> {
        let available = match self {
            Self::Off => return Ok(()),
            Self::Assume(bytes) => Ok(bytes),
            Self::System => {
                let probe = dir.to_path_buf();
                tokio::task::spawn_blocking(move || available_space(&probe))
                    .await
                    .unwrap_or_else(|err| Err(io::Error::other(err)))
            }
        };
        match available {
            Ok(available) => Shortfall::between(volume_text(dir), needed, available)
                .map_or(Ok(()), |shortfall| Err(shortfall.into_error())),
            Err(err) => {
                tracing::debug!(error = %err, "could not read the free disk space; downloading anyway");
                Ok(())
            }
        }
    }
}

/// A file that needs more room than the volume has.
#[derive(Debug, PartialEq, Eq)]
struct Shortfall {
    volume: String,
    needed: u64,
    available: u64,
}

impl Shortfall {
    fn between(volume: String, needed: u64, available: u64) -> Option<Self> {
        (needed > available).then_some(Self {
            volume,
            needed,
            available,
        })
    }

    fn message(&self) -> String {
        format!(
            "not enough space on {}: needs {}, {} free",
            self.volume,
            format_size(self.needed),
            format_size(self.available)
        )
    }

    fn into_error(self) -> TransferError {
        TransferError::Local(self.message())
    }
}

/// The volume of `dir` as shown to the user: the drive root on Windows, the folder elsewhere.
fn volume_text(dir: &Path) -> String {
    match dir.components().next() {
        Some(Component::Prefix(prefix)) => {
            display_safe(&format!("{}\\", prefix.as_os_str().to_string_lossy()))
        }
        _ => display_safe(&dir.display().to_string()),
    }
}

/// Bytes the current user may still write on the volume holding `dir`.
#[cfg(windows)]
#[allow(unsafe_code)]
fn available_space(dir: &Path) -> io::Result<u64> {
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
fn available_space(dir: &Path) -> io::Result<u64> {
    let stats = rustix::fs::statvfs(dir)?;
    Ok(stats.f_bavail.saturating_mul(stats.f_frsize))
}

#[cfg(not(any(windows, unix)))]
fn available_space(_dir: &Path) -> io::Result<u64> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "free space is not known on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fitting_file_is_no_shortfall() {
        assert_eq!(Shortfall::between("/d".into(), 10, 10), None);
        assert_eq!(Shortfall::between("/d".into(), 0, 0), None);
        assert_eq!(Shortfall::between("/d".into(), 9, 10), None);
    }

    #[test]
    fn shortfall_names_volume_needed_and_free() {
        let shortfall = Shortfall::between("/data".into(), 3 * 1024 * 1024, 1024).unwrap();
        assert_eq!(
            shortfall.message(),
            "not enough space on /data: needs 3.0 MiB, 1.0 KiB free"
        );
    }

    #[cfg(unix)]
    #[test]
    fn volume_text_is_the_folder_on_unix() {
        assert_eq!(volume_text(Path::new("/data/dl")), "/data/dl");
    }

    #[cfg(windows)]
    #[test]
    fn volume_text_is_the_drive_root_on_windows() {
        assert_eq!(volume_text(Path::new(r"C:\Users\x\dl")), r"C:\");
    }

    #[tokio::test]
    async fn assumed_space_decides() {
        let dir = Path::new("dl");
        assert!(SpaceCheck::Assume(10).ensure(dir, 10).await.is_ok());
        assert!(matches!(
            SpaceCheck::Assume(9).ensure(dir, 10).await,
            Err(TransferError::Local(text)) if text.contains("not enough space")
        ));
        assert!(SpaceCheck::Off.ensure(dir, u64::MAX).await.is_ok());
    }

    #[tokio::test]
    async fn system_probe_error_proceeds() {
        let missing = Path::new("definitely/not/a/real/folder-for-space-probe");
        assert!(SpaceCheck::System.ensure(missing, u64::MAX).await.is_ok());
    }

    #[tokio::test]
    async fn system_probe_refuses_a_file_larger_than_the_volume() {
        let dir = std::env::temp_dir();
        assert!(matches!(
            SpaceCheck::System.ensure(&dir, u64::MAX).await,
            Err(TransferError::Local(_))
        ));
    }
}
