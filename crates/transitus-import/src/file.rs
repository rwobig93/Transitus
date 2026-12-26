use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::error::{ImportError, Result};

/// A UNC path, in either slash form (`\\server\share`, `//server/share`), also below `~`, which
/// is joined to the home folder when the path is opened. The verbatim form of a local drive
/// (`\\?\C:\`) is local.
pub(crate) fn is_network_path(path: &Path) -> bool {
    let text = path.to_string_lossy().replace('/', "\\");
    let mut text = text.as_str();
    while let Some(rest) = text.strip_prefix(r"~\") {
        text = rest;
    }
    let Some(rest) = text
        .strip_prefix(r"\\")
        .or_else(|| text.strip_prefix(r"\??\"))
    else {
        return false;
    };
    let rest = rest.strip_prefix(r"?\").unwrap_or(rest);
    !matches!(rest.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic())
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_paths_are_told_from_local_ones() {
        for path in [
            r"\\server\share\id",
            "//server/share/id",
            r"/\server\share",
            r"\\?\UNC\server\share",
            r"\??\UNC\server\share",
            r"\\.\pipe\name",
            "~///server/share",
        ] {
            assert!(is_network_path(Path::new(path)), "{path}");
        }
        for path in [
            r"C:\keys\id",
            r"\\?\C:\keys\id",
            "//?/c:/keys/id",
            "~/.ssh/id",
            "/home/u/id",
            "id_ed25519",
        ] {
            assert!(!is_network_path(Path::new(path)), "{path}");
        }
    }
}
