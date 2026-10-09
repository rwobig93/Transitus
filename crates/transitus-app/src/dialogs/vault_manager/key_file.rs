//! Reads a private key file typed into the manager: a regular file, at most [`KeyFile::MAX_BYTES`]
//! long, read through a bounded reader so a file that grows or a stream that never ends cannot
//! fill memory.

use std::io::Read;
use std::path::Path;

use transitus_core::logging::Secret;
use zeroize::Zeroizing;

/// Why a key file was not read.
#[derive(Debug)]
pub enum KeyFileError {
    /// Not a regular file (a folder, pipe or device).
    NotAFile,
    TooLarge,
    Io(String),
}

pub struct KeyFile;

impl KeyFile {
    /// The largest key file read; private keys are a few kilobytes.
    pub const MAX_BYTES: u64 = 256 * 1024;

    pub fn read(path: &Path) -> Result<Secret<Vec<u8>>, KeyFileError> {
        // Checked before opening: opening a pipe would wait for a writer.
        if !std::fs::metadata(path)?.is_file() {
            return Err(KeyFileError::NotAFile);
        }
        let file = std::fs::File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err(KeyFileError::NotAFile);
        }
        Self::read_from(file, Self::MAX_BYTES)
    }

    /// Reads `source` to its end, refusing more than `cap` bytes. The buffer is sized once, so
    /// no unwiped copies are left behind, and wiped on every failure.
    fn read_from(source: impl Read, cap: u64) -> Result<Secret<Vec<u8>>, KeyFileError> {
        let capacity = usize::try_from(cap).unwrap_or(0).saturating_add(1);
        let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
        source.take(cap.saturating_add(1)).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > cap {
            return Err(KeyFileError::TooLarge);
        }
        Ok(Secret::new(std::mem::take(&mut *bytes)))
    }
}

impl From<std::io::Error> for KeyFileError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_up_to_the_cap_is_read_whole() {
        let bytes = KeyFile::read_from(&[7u8; 10][..], 10).expect("read");
        assert_eq!(bytes.expose_secret(), &[7u8; 10]);
    }

    #[test]
    fn one_byte_over_the_cap_is_refused() {
        let result = KeyFile::read_from(&[7u8; 11][..], 10);
        assert!(matches!(result, Err(KeyFileError::TooLarge)));
    }

    #[test]
    fn a_stream_without_an_end_stops_at_the_cap_instead_of_filling_memory() {
        let result = KeyFile::read_from(std::io::repeat(b'a'), 1024);
        assert!(matches!(result, Err(KeyFileError::TooLarge)));
    }

    #[test]
    fn a_folder_is_not_a_key_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(matches!(
            KeyFile::read(dir.path()),
            Err(KeyFileError::NotAFile)
        ));
    }
}
