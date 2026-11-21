use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::error::{ImportError, Result};

/// A size-capped read of a file.
pub struct BoundedFile;

impl BoundedFile {
    /// The content of the file at `path`, or [`ImportError::TooLarge`] when it is longer than
    /// `limit` bytes. At most `limit + 1` bytes are read.
    pub fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        File::open(path)?
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err(ImportError::TooLarge { limit });
        }
        Ok(bytes)
    }
}
