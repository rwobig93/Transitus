//! Crash-safe file writes: write to a same-directory temp file, `fsync`, then
//! rename over the target. Rename is atomic on both NTFS and same-volume
//! Linux filesystems, so a reader never observes a partially written file -
//! the design-around for mRemoteNG's truncated/overwritten connection files
//! (#1395, #2278, see `docs/dev/security-model.md`).

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Distinguishes "the write itself failed, the original file at `path` is
/// still exactly what it was before" from "the write succeeded but the
/// rename into place failed", which is safe to retry (the temp file's
/// contents are durable, only the final rename needs to happen again).
#[derive(Debug, thiserror::Error)]
pub enum AtomicWriteError {
    #[error("failed writing `{path}`; the original file is untouched: {source}")]
    WriteFailed { path: PathBuf, source: io::Error },
    #[error("wrote `{path}` but the rename into place failed; retrying is safe: {source}")]
    RenameFailed { path: PathBuf, source: io::Error },
}

/// Writes files by the temp-file-plus-rename pattern described in the
/// module docs.
pub struct AtomicWriter;

impl AtomicWriter {
    /// Atomically replaces `target` with `contents`.
    pub fn write(target: &Path, contents: &[u8]) -> Result<(), AtomicWriteError> {
        Self::write_with(target, |file| file.write_all(contents))
    }

    /// Atomically replaces `target` with whatever `write_fn` writes into the
    /// temp file. Exposed separately from [`AtomicWriter::write`] so tests
    /// can inject a write failure partway through and prove the original
    /// file at `target` is left byte-for-byte unchanged.
    pub fn write_with<F>(target: &Path, write_fn: F) -> Result<(), AtomicWriteError>
    where
        F: FnOnce(&mut File) -> io::Result<()>,
    {
        let dir = target.parent().unwrap_or_else(|| Path::new("."));
        let mut temp = tempfile::Builder::new()
            .prefix(&temp_prefix(target))
            .tempfile_in(dir)
            .map_err(|source| AtomicWriteError::WriteFailed {
                path: target.to_path_buf(),
                source,
            })?;

        write_fn(temp.as_file_mut()).map_err(|source| AtomicWriteError::WriteFailed {
            path: target.to_path_buf(),
            source,
        })?;
        temp.as_file()
            .sync_all()
            .map_err(|source| AtomicWriteError::WriteFailed {
                path: target.to_path_buf(),
                source,
            })?;

        temp.persist(target)
            .map_err(|err| AtomicWriteError::RenameFailed {
                path: target.to_path_buf(),
                source: err.error,
            })?;

        // Best-effort: the file sync above only guards the file's own data, not the rename.
        let _ = sync_dir(dir);

        Ok(())
    }

    /// The file name a write interrupted by a crash meant to replace, when `path` is the
    /// temp file it left behind (`.<target>.tmp-<random>`); `None` for any other file.
    pub fn temp_target(path: &Path) -> Option<&str> {
        let (target, random) = path
            .file_name()?
            .to_str()?
            .strip_prefix('.')?
            .rsplit_once(TEMP_MARKER)?;
        let is_random = !random.is_empty() && random.chars().all(|c| c.is_ascii_alphanumeric());
        (!target.is_empty() && is_random).then_some(target)
    }
}

const TEMP_MARKER: &str = ".tmp-";

fn temp_prefix(target: &Path) -> String {
    let stem = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("tmp");
    format!(".{stem}{TEMP_MARKER}")
}

/// Flushes the entries of `dir` (files created, renamed or removed in it) to disk, so that they
/// survive a power loss. Does nothing on Windows, which has no portable call for
/// it, or on a filesystem that cannot flush a folder, such as some network and FUSE mounts.
#[cfg_attr(not(unix), allow(unused_variables))]
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    if let Err(err) = File::open(dir)?.sync_all()
        && !cannot_flush_folders(&err)
    {
        return Err(err);
    }
    Ok(())
}

/// `true` for the answers of a filesystem without folder flushes (`EINVAL`, `ENOSYS`,
/// `EOPNOTSUPP`), `false` for a failed flush.
#[cfg(unix)]
fn cannot_flush_folders(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[cfg(target_os = "linux")]
    #[test]
    fn only_a_filesystem_without_folder_flushes_is_excused() {
        use rustix::io::Errno;

        for errno in [Errno::INVAL, Errno::NOSYS, Errno::OPNOTSUPP] {
            assert!(cannot_flush_folders(&errno.into()), "{errno:?}");
        }
        for errno in [Errno::IO, Errno::NOSPC, Errno::ACCESS] {
            assert!(!cannot_flush_folders(&errno.into()), "{errno:?}");
        }
    }

    #[test]
    fn write_replaces_target_contents() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("session.toml");
        std::fs::write(&target, b"old").expect("seed original");

        AtomicWriter::write(&target, b"new").expect("write");

        assert_eq!(std::fs::read(&target).expect("read"), b"new");
    }

    /// Regression test for mRemoteNG #1395/#2278: simulate a write that is
    /// interrupted before the rename step (the "process killed mid-save"
    /// scenario) and assert the original file is byte-for-byte unchanged.
    #[test]
    fn interrupted_write_leaves_original_untouched() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("session.toml");
        let original = b"schema_version = 1\nname = \"core-sw-1\"\n";
        std::fs::write(&target, original).expect("seed original");

        let result = AtomicWriter::write_with(&target, |file| {
            file.write_all(b"garbage-partial-writ")?;
            Err(io::Error::other("simulated crash before rename"))
        });

        assert!(matches!(result, Err(AtomicWriteError::WriteFailed { .. })));
        let mut on_disk = Vec::new();
        File::open(&target)
            .expect("original still present")
            .read_to_end(&mut on_disk)
            .expect("read original");
        assert_eq!(on_disk, original);
    }

    /// A temp file named exactly as a crashed write leaves it is recognised, together with
    /// its target; the target itself and look-alikes are not.
    #[test]
    fn temp_target_recognises_only_leftover_temp_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("session.toml");
        let (_, leftover) = tempfile::Builder::new()
            .prefix(&temp_prefix(&target))
            .tempfile_in(dir.path())
            .expect("temp file")
            .keep()
            .expect("keep, as a crash would");

        assert_eq!(AtomicWriter::temp_target(&leftover), Some("session.toml"));
        for other in [
            "session.toml",
            ".lock",
            ".session.toml.tmp-",
            "session.toml.tmp-abc123",
            "..tmp-abc123",
            ".session.toml.tmp-ab.c",
        ] {
            assert_eq!(
                AtomicWriter::temp_target(&dir.path().join(other)),
                None,
                "{other}"
            );
        }
    }

    /// Deterministic cross-platform trigger for the rename-failed path: a
    /// directory sitting at the target path cannot be replaced by a file
    /// rename, so `persist` fails after the temp file was fully written.
    #[test]
    fn rename_failure_is_reported_as_retry_safe() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("occupied-by-dir");
        std::fs::create_dir(&target).expect("seed directory at target path");

        let result = AtomicWriter::write(&target, b"new");

        assert!(
            matches!(result, Err(AtomicWriteError::RenameFailed { .. })),
            "{result:?}"
        );
        assert!(target.is_dir(), "original directory must be untouched");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .expect("list directory")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(leftovers, ["occupied-by-dir"], "no temp file may remain");
    }
}
