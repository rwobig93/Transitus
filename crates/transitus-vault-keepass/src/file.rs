//! Capped, zeroizing reads of the database and key file. Every failure becomes a
//! [`SourceError::Unavailable`] with a fixed text: never the path, never file content.

use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::Path;
use std::time::SystemTime;

use transitus_vault::SourceError;
use zeroize::{Zeroize, Zeroizing};

/// Largest database file the source reads.
pub const MAX_DATABASE_BYTES: u64 = 64 * 1024 * 1024;
/// Largest key file the source reads.
pub const MAX_KEY_FILE_BYTES: u64 = 1024 * 1024;

/// A whole file and its stamp from before it was read.
pub(crate) type Contents = (Zeroizing<Vec<u8>>, Stamp);

/// A file being written while it is read is read again this many times in all.
const READ_ATTEMPTS: usize = 3;

/// What a file looked like when it was read: a different stamp means the file changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stamp {
    len: u64,
    modified: Option<SystemTime>,
}

impl Stamp {
    fn of(meta: &Metadata) -> Self {
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
        }
    }
}

/// Which of the two files is read; picks the cap and the error texts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FileRole {
    Database,
    KeyFile,
}

impl FileRole {
    fn cap(self) -> u64 {
        match self {
            Self::Database => MAX_DATABASE_BYTES,
            Self::KeyFile => MAX_KEY_FILE_BYTES,
        }
    }

    fn unavailable(self, problem: Problem) -> SourceError {
        let text = match (self, problem) {
            (Self::Database, Problem::Missing) => "the KeePass database file does not exist",
            (Self::Database, Problem::NotRegular) => "the KeePass database is not a regular file",
            (Self::Database, Problem::TooLarge) => {
                "the KeePass database file is larger than 64 MiB"
            }
            (Self::Database, Problem::Unreadable) => "the KeePass database file could not be read",
            (Self::Database, Problem::Changing) => {
                "the KeePass database file kept changing while it was read"
            }
            (Self::KeyFile, Problem::Missing) => "the KeePass key file does not exist",
            (Self::KeyFile, Problem::NotRegular) => "the KeePass key file is not a regular file",
            (Self::KeyFile, Problem::TooLarge) => "the KeePass key file is larger than 1 MiB",
            (Self::KeyFile, Problem::Unreadable) => "the KeePass key file could not be read",
            (Self::KeyFile, Problem::Changing) => {
                "the KeePass key file kept changing while it was read"
            }
        };
        SourceError::Unavailable(text.to_owned())
    }

    fn io(self, error: &io::Error) -> SourceError {
        tracing::debug!(file = ?self, kind = ?error.kind(), "KeePass source file not readable");
        self.unavailable(if error.kind() == io::ErrorKind::NotFound {
            Problem::Missing
        } else {
            Problem::Unreadable
        })
    }

    fn admit(self, meta: &Metadata) -> Result<(), SourceError> {
        if !meta.is_file() {
            Err(self.unavailable(Problem::NotRegular))
        } else if meta.len() > self.cap() {
            Err(self.unavailable(Problem::TooLarge))
        } else {
            Ok(())
        }
    }

    /// The file's stamp when it is a regular file within the cap. Follows symbolic links.
    pub(crate) fn check(self, path: &Path) -> Result<Stamp, SourceError> {
        let meta = fs::metadata(path).map_err(|error| self.io(&error))?;
        self.admit(&meta)?;
        Ok(Stamp::of(&meta))
    }

    /// The whole file and its stamp as it was before the read, so a write that lands after
    /// the stamp was taken shows up as a change on the next check.
    pub(crate) fn read(self, path: &Path) -> Result<Contents, SourceError> {
        for _ in 0..READ_ATTEMPTS {
            if let Some(read) = self.read_once(path)? {
                return Ok(read);
            }
        }
        Err(self.unavailable(Problem::Changing))
    }

    /// `None` when the file's length changed during the read.
    fn read_once(self, path: &Path) -> Result<Option<Contents>, SourceError> {
        // Checked before opening: opening a FIFO would block until a writer appears.
        self.check(path)?;
        let mut file = File::open(path).map_err(|error| self.io(&error))?;
        let meta = file.metadata().map_err(|error| self.io(&error))?;
        self.admit(&meta)?;
        let stamp = Stamp::of(&meta);
        let len = usize::try_from(meta.len()).map_err(|_| self.unavailable(Problem::TooLarge))?;
        // Sized up front so the buffer never reallocates and leaves an unzeroized copy behind.
        let mut data = Zeroizing::new(vec![0u8; len]);
        match file.read_exact(&mut data) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(self.io(&error)),
        }
        let mut probe = [0u8; 1];
        loop {
            match file.read(&mut probe) {
                Ok(0) => return Ok(Some((data, stamp))),
                Ok(_) => {
                    probe.zeroize();
                    return Ok(None);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(self.io(&error)),
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Problem {
    Missing,
    NotRegular,
    TooLarge,
    Unreadable,
    Changing,
}
