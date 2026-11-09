//! Parsing a KDBX buffer into a database that wipes its readable values when dropped.

use std::ops::Deref;
use std::thread;

use keepass::db::{DatabaseOpenError, Value};
use keepass::{Database, DatabaseKey};
use transitus_vault::SourceError;
use zeroize::{Zeroize, Zeroizing};

/// Parsing recurses through nested groups; a dedicated thread gives it a known stack and
/// keeps a parser panic from unwinding into the caller.
const PARSE_STACK_BYTES: usize = 8 * 1024 * 1024;

const UNSUPPORTED: &str = "the file is not a KeePass database this version can open";
const DAMAGED: &str = "the KeePass database is damaged or could not be decrypted";
const FAILED: &str = "the KeePass database could not be opened";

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
        let worker = thread::Builder::new()
            .name("keepass-parse".to_owned())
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
