//! The last step of a download: the finished temporary file takes its real name, without
//! replacing anything the job may not replace. The destination was looked at before the transfer
//! began, but something can appear there while the bytes move.
//!
//! On Unix the new file keeps the mode of the file it replaces, and the temporary file is
//! private until then. On Windows both take the access list of their folder.

use std::io;
use std::path::Path;

use super::paths::display_safe;
use super::{ConflictPolicy, TransferError, TransferOptions};

#[cfg(unix)]
const PRIVATE_MODE: u32 = 0o600;

/// The mode of the regular file at `dest`, if there is one.
#[cfg(unix)]
async fn mode_of_file(dest: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let meta = tokio::fs::symlink_metadata(dest).await.ok()?;
    meta.is_file().then(|| meta.permissions().mode() & 0o777)
}

#[cfg(unix)]
async fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).await
}

/// Creates the temporary file `part` for writing. Nothing may have that name.
pub(crate) async fn create_part(part: &Path, dest: &Path) -> io::Result<tokio::fs::File> {
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if mode_of_file(dest).await.is_some() {
        options.mode(PRIVATE_MODE);
    }
    #[cfg(not(unix))]
    let _ = dest;
    options.open(part).await
}

/// Makes a temporary file that a resume continues private when it will replace `dest`.
pub(crate) async fn make_private(part: &Path, dest: &Path) -> io::Result<()> {
    #[cfg(unix)]
    if mode_of_file(dest).await.is_some() {
        set_mode(part, PRIVATE_MODE).await?;
    }
    #[cfg(not(unix))]
    let _ = (part, dest);
    Ok(())
}

/// What became of a finished temporary file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Placed {
    /// It has its real name.
    InPlace,
    /// Something took the name meanwhile and the job skips what exists: the temporary file is
    /// removed.
    LeftAlone,
}

/// A finished temporary file and the name it is to get.
pub(crate) struct Placement<'a> {
    pub part: &'a Path,
    pub dest: &'a Path,
    pub options: &'a TransferOptions,
}

impl Placement<'_> {
    /// Renames the file over the destination when the job may replace it, and only onto a free
    /// name otherwise. After an error the temporary file is still there.
    pub async fn commit(self) -> Result<Placed, TransferError> {
        let moved = if self.options.may_replace() {
            self.replace().await
        } else {
            let (part, dest) = (self.part.to_owned(), self.dest.to_owned());
            tokio::task::spawn_blocking(move || move_to_free_name(&part, &dest))
                .await
                .unwrap_or_else(|err| Err(io::Error::other(err)))
        };
        match moved {
            Ok(()) => Ok(Placed::InPlace),
            Err(err)
                if err.kind() == io::ErrorKind::AlreadyExists && !self.options.may_replace() =>
            {
                if self.options.conflict == ConflictPolicy::Skip {
                    let _ = tokio::fs::remove_file(self.part).await;
                    return Ok(Placed::LeftAlone);
                }
                Err(TransferError::Exists(display_safe(
                    &self.dest.display().to_string(),
                )))
            }
            Err(err) => Err(TransferError::local("cannot move the finished file", &err)),
        }
    }

    async fn replace(&self) -> io::Result<()> {
        #[cfg(unix)]
        if let Some(mode) = mode_of_file(self.dest).await {
            set_mode(self.part, mode).await?;
            let moved = tokio::fs::rename(self.part, self.dest).await;
            if moved.is_err() {
                let _ = set_mode(self.part, PRIVATE_MODE).await;
            }
            return moved;
        }
        tokio::fs::rename(self.part, self.dest).await
    }
}

/// Moves `part` to `dest`, failing with `AlreadyExists` when anything has that name. A hard link
/// is the one portable call that takes a name only when it is free.
fn move_to_free_name(part: &Path, dest: &Path) -> io::Result<()> {
    match std::fs::hard_link(part, dest) {
        Ok(()) => {
            if let Err(err) = std::fs::remove_file(part) {
                tracing::warn!(%err, "the temporary name of a finished download is left");
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Err(err),
        Err(_) => look_and_rename(part, dest),
    }
}

/// [`move_to_free_name`] on a file system without hard links (FAT, some network shares). A file
/// that appears between the look and the rename is still replaced; nothing portable closes that
/// gap.
fn look_and_rename(part: &Path, dest: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(dest) {
        Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => std::fs::rename(part, dest),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let (part, dest) = (dir.path().join("part"), dir.path().join("dest"));
        std::fs::write(&part, b"new").unwrap();
        (dir, part, dest)
    }

    fn agreed(conflict: ConflictPolicy) -> TransferOptions {
        TransferOptions::default()
            .agreed_to_replace()
            .with_conflict(conflict)
    }

    #[test]
    fn the_fallback_refuses_an_existing_target() {
        let (_dir, part, dest) = files();
        std::fs::write(&dest, b"old").unwrap();

        let refused = look_and_rename(&part, &dest).unwrap_err();

        assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&dest).unwrap(), b"old");
        assert_eq!(std::fs::read(&part).unwrap(), b"new");

        std::fs::remove_file(&dest).unwrap();
        look_and_rename(&part, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"new");
        assert!(!part.exists());
    }

    #[tokio::test]
    async fn only_an_agreed_job_replaces() {
        for (options, replaces) in [
            (TransferOptions::default(), false),
            (
                TransferOptions::default().with_conflict(ConflictPolicy::Resume),
                false,
            ),
            (agreed(ConflictPolicy::Fail), false),
            (agreed(ConflictPolicy::Overwrite), true),
            (agreed(ConflictPolicy::Resume), true),
        ] {
            let (_dir, part, dest) = files();
            std::fs::write(&dest, b"old").unwrap();
            let placement = Placement {
                part: &part,
                dest: &dest,
                options: &options,
            };

            let placed = placement.commit().await;

            if replaces {
                assert_eq!(placed.unwrap(), Placed::InPlace);
                assert_eq!(std::fs::read(&dest).unwrap(), b"new");
                assert!(!part.exists());
            } else {
                assert!(
                    matches!(placed, Err(TransferError::Exists(_))),
                    "{options:?}"
                );
                assert_eq!(std::fs::read(&dest).unwrap(), b"old");
                assert_eq!(std::fs::read(&part).unwrap(), b"new", "nothing is lost");
            }
        }
    }

    #[tokio::test]
    async fn a_free_name_is_taken_and_a_skipping_job_leaves_a_taken_one() {
        let (_dir, part, dest) = files();
        let skip = TransferOptions::default().with_conflict(ConflictPolicy::Skip);
        let placement = || Placement {
            part: &part,
            dest: &dest,
            options: &skip,
        };
        assert_eq!(placement().commit().await.unwrap(), Placed::InPlace);
        assert_eq!(std::fs::read(&dest).unwrap(), b"new");
        assert!(!part.exists());

        std::fs::write(&part, b"newer").unwrap();
        assert_eq!(placement().commit().await.unwrap(), Placed::LeftAlone);
        assert_eq!(std::fs::read(&dest).unwrap(), b"new");
        assert!(!part.exists());
    }
}
