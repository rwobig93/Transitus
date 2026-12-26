use transitus_core::button_bar::ScriptHookId;
use transitus_core::storage::{LoadError, StoreError};
use transitus_vault::VaultError;

use crate::bundle::{ItemKind, ItemRef};

/// Every failure an export or import can report. No variant carries a passphrase, key
/// material or credential value; [`ImportError::Invalid`] messages must never quote secrets.
#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error("the file is larger than the {limit} byte limit")]
    TooLarge { limit: usize },
    #[error("not a Transitus export file")]
    NotAnExport,
    #[error("export format version {0} is not supported by this build")]
    UnsupportedVersion(u16),
    #[error("malformed import data: {0}")]
    Malformed(&'static str),
    #[error("invalid import data: {0}")]
    Invalid(String),
    #[error("an export passphrase is required and must not be empty")]
    EmptyPassphrase,
    #[error("an export that includes credentials needs a passphrase of at least {min} characters")]
    PassphraseTooShort { min: usize },
    #[error("decryption failed: wrong passphrase, or the file was modified")]
    Decrypt,
    #[error("encryption failed")]
    Encrypt,
    #[error("the OS random number generator failed")]
    Rng,
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error("more than the allowed number of {0} entries")]
    TooMany(ItemKind),
    #[error("{0} appears more than once")]
    DuplicateId(ItemRef),
    #[error("{item} allows more than {max} scripts")]
    TooManyAllowedScripts { item: ItemRef, max: usize },
    #[error("{item} has schema version {found}, this build expects {expected}")]
    SchemaVersion {
        item: ItemRef,
        found: u32,
        expected: u32,
    },
    #[error("button bar `{bar}` runs the script hook `{hook}`, which is not registered")]
    UnknownHook { bar: String, hook: ScriptHookId },
    #[error("the settings cannot be read or changed here: no settings folder is available")]
    SettingsUnavailable,
    #[error("the import contains credentials, which need an unlocked vault")]
    VaultRequired,
    #[error("no resolution chosen for the conflicting {0}")]
    Unresolved(ItemRef),
    #[error("{0} changed since the preview, so nothing was imported; preview the import again")]
    Changed(ItemRef),
    #[error("{0} cannot be renamed, only skipped or overwritten")]
    CannotRename(ItemRef),
    #[error("import failed and every change was rolled back: {0}")]
    Aborted(Box<ImportError>),
    #[error("import failed and {} item(s) could not be rolled back: {cause}", remaining.len())]
    RollbackIncomplete {
        cause: Box<ImportError>,
        remaining: Vec<ItemRef>,
    },
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Load(#[from] LoadError),
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T, E = ImportError> = std::result::Result<T, E>;
