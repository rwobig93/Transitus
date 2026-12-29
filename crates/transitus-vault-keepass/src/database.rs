//! Parsing a KDBX buffer into a database that wipes its readable values when dropped.

use std::ops::Deref;
use std::thread;

use crate::header::KdfLimits;
use keepass::db::{DatabaseOpenError, Value};
use keepass::{Database, DatabaseKey};
use transitus_vault::SourceError;
use zeroize::{Zeroize, Zeroizing};

/// Parsing recurses through nested groups; a dedicated thread gives it a known stack and
/// keeps a parser panic from unwinding into the caller.
const PARSE_STACK_BYTES: usize = 8 * 1024 * 1024;

/// Name of the thread the keepass parser runs on; a panic there is contained.
pub const PARSER_THREAD: &str = "keepass-parse";

const UNSUPPORTED: &str = "the file is not a KeePass database this version can open";
const DAMAGED: &str = "the KeePass database is damaged or could not be decrypted";
const FAILED: &str = "the KeePass database could not be opened";
const TOO_COSTLY: &str = "the KeePass database asks for more key derivation work than is allowed";

/// A parsed database. Protected values (passwords by default) are `SecretBox`es that zeroize
/// themselves; on drop this also wipes the unprotected field values of current entries and
/// unprotected attachment data, which the keepass crate frees without wiping. Entry history
/// is not reachable mutably through its API and is only dropped.
pub(crate) struct OpenDatabase(Database);

impl OpenDatabase {
    /// Parses `data` with `key` on a worker thread. A wrong key is
    /// [`SourceError::BadUnlock`]; anything else is [`SourceError::Unavailable`] with a fixed
    /// text.
    pub(crate) fn parse(data: Zeroizing<Vec<u8>>, key: DatabaseKey) -> Result<Self, SourceError> {
        if !KdfLimits::allows(&data) {
            return Err(SourceError::Unavailable(TOO_COSTLY.to_owned()));
        }
        let worker = thread::Builder::new()
            .name(PARSER_THREAD.to_owned())
            .stack_size(PARSE_STACK_BYTES)
            .spawn(move || Database::parse(&data, key).map(Self).map_err(open_error))
            .map_err(|_| SourceError::Unavailable(FAILED.to_owned()))?;
        worker.join().unwrap_or_else(|_| {
            tracing::warn!("KeePass database parser panicked");
            Err(SourceError::Unavailable(FAILED.to_owned()))
        })
    }
}

impl Deref for OpenDatabase {
    type Target = Database;

    fn deref(&self) -> &Database {
        &self.0
    }
}

impl Drop for OpenDatabase {
    fn drop(&mut self) {
        self.0.foreach_entry_mut(|mut entry| {
            for value in entry.fields.values_mut() {
                if let Value::Unprotected(text) = value {
                    text.zeroize();
                }
            }
        });
        self.0.foreach_attachment_mut(|mut attachment| {
            if let Value::Unprotected(bytes) = &mut attachment.data {
                bytes.zeroize();
            }
        });
    }
}

/// Only the error's category is logged: the keepass error texts can quote file content.
fn open_error(error: DatabaseOpenError) -> SourceError {
    match error {
        DatabaseOpenError::Key(_) => SourceError::BadUnlock,
        DatabaseOpenError::VersionParse(_) | DatabaseOpenError::UnsupportedVersion => {
            tracing::debug!("KeePass database version not supported");
            SourceError::Unavailable(UNSUPPORTED.to_owned())
        }
        other => {
            tracing::debug!(category = category(&other), "KeePass database not opened");
            SourceError::Unavailable(DAMAGED.to_owned())
        }
    }
}

fn category(error: &DatabaseOpenError) -> &'static str {
    match error {
        DatabaseOpenError::Io(_) => "io",
        DatabaseOpenError::UnexpectedEof => "unexpected end of file",
        DatabaseOpenError::Cryptography(_) => "cryptography",
        DatabaseOpenError::Format(_) => "format",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_header_demanding_too_much_key_derivation_is_refused_before_parsing() {
        let mut data = vec![0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 1, 0, 3, 0];
        data.extend([6, 8, 0]);
        data.extend((1u64 << 40).to_le_bytes());
        data.extend([0, 0, 0]);
        let key = DatabaseKey::new().with_password("x");
        let result = OpenDatabase::parse(Zeroizing::new(data), key);
        assert!(matches!(result, Err(SourceError::Unavailable(text)) if text == TOO_COSTLY));
    }
}
