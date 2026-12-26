use transitus_core::model::{CredentialRef, ScriptSecretError};
use transitus_core::storage::{LoadError, StoreError};

use crate::entry::EntryFields;
use crate::kek::Slot;
use crate::script_secret::{MAX_ALLOWED_SCRIPTS, MAX_SCRIPT_SECRETS};
use crate::source::{SourceError, SourceId};

/// Every failure the vault can report. No variant ever carries key material or plaintext;
/// keyring backend errors are flattened to their display text, never their payload. Script
/// secret variants carry neither the secret's name nor the script's identity, so a logged
/// error names neither; callers that answer a script add them.
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("the vault is locked")]
    Locked,
    #[error("no vault exists at this location")]
    NotInitialized,
    #[error("a vault already exists at this location")]
    AlreadyInitialized,
    #[error("a master password is required and must not be empty")]
    EmptyPassword,
    #[error("the key-encryption key is not available from its source")]
    KekUnavailable,
    #[error("the keyring entry already exists; refusing to overwrite key material")]
    KeyringEntryExists,
    #[error("keyring backend failed: {0}")]
    Keyring(String),
    #[error("the old and new key sources are the same keyring entry")]
    SameKekSource,
    #[error("the key source belongs to a different vault")]
    WrongVault,
    #[error("decryption failed: wrong key, or the data or its header was tampered with")]
    Decrypt,
    #[error("encryption failed")]
    Encrypt,
    #[error("malformed header: {0}")]
    MalformedHeader(&'static str),
    #[error("header format version {0} is not supported by this build")]
    UnsupportedVersion(u16),
    #[error("malformed entry payload: {0}")]
    MalformedEntry(&'static str),
    #[error("invalid entry label: {0}")]
    InvalidLabel(&'static str),
    #[error("invalid entry username: {0}")]
    InvalidUsername(&'static str),
    #[error("invalid entry tags: {0}")]
    InvalidTags(#[from] transitus_core::model::TagError),
    #[error("invalid entry host: {0}")]
    InvalidHost(&'static str),
    #[error("invalid custom field name: {0}")]
    InvalidFieldName(&'static str),
    #[error("invalid custom field value: {0}")]
    InvalidFieldValue(&'static str),
    #[error("an entry holds at most {} custom fields", EntryFields::MAX_FIELDS)]
    TooManyFields,
    #[error("the vault has no {0} key slot")]
    SlotMissing(Slot),
    #[error("the vault already has a {0} key slot")]
    SlotOccupied(Slot),
    #[error("the old and new key providers belong to different key slots")]
    SlotMismatch,
    #[error("refusing to revoke the last key slot; the vault would become unrecoverable")]
    LastSlot,
    #[error("no vault entry for {0:?}")]
    EntryNotFound(CredentialRef),
    #[error("stored entry is bound to a different id than the one requested")]
    EntryIdMismatch,
    #[error("the re-wrapped DEK does not match the original; nothing was persisted")]
    RewrapMismatch,
    #[error("no key source was given for the {0} key slot; revoke the slot or supply its source")]
    SlotNotCovered(Slot),
    #[error("a data key rotation is unfinished; finish it with every key source first")]
    RotationPending,
    #[error("the vault's keys were changed by another process; unlock it again and retry")]
    KeyChanged,
    #[error("entry {0:?} could only be read from a backup; save it again or delete it first")]
    EntryNeedsRepair(CredentialRef),
    /// The entry was restricted to some scripts and the file no longer says which.
    #[error(
        "the allowed scripts list of entry {0:?} is missing; check the entry in the credential manager and save it first"
    )]
    AllowedScriptsMissing(CredentialRef),
    #[error("{0}")]
    InvalidScriptSecret(#[from] ScriptSecretError),
    #[error("no script secret has this name")]
    ScriptSecretNotFound,
    #[error("another script secret already has this name")]
    ScriptSecretNameTaken,
    #[error("the vault already holds the most script secrets it can ({MAX_SCRIPT_SECRETS})")]
    TooManyScriptSecrets,
    #[error("an allowed scripts list names at most {MAX_ALLOWED_SCRIPTS} scripts")]
    TooManyAllowedScripts,
    #[error("the script is not on this script secret's allowed list")]
    ScriptNotAllowed,
    #[error("the script secret could only be read from a backup; save it again or delete it first")]
    ScriptSecretNeedsRepair,
    #[error("script secrets were changed by another process at the same time; retry")]
    ScriptSecretsChanged,
    /// `error` is also the [`std::error::Error::source`], so a printer that walks the chain
    /// shows its text twice.
    #[error("credential source {source}: {error}")]
    Source {
        source: SourceId,
        #[source]
        error: SourceError,
    },
    #[error("no credential source {0} is attached to this vault")]
    SourceNotAttached(SourceId),
    /// [`Vault::get_entry`](crate::Vault::get_entry) on a link entry: its secret lives in an
    /// external source and is read through [`Vault::open_entry`](crate::Vault::open_entry).
    #[error("entry {0:?} reads its secret from an external credential source")]
    ExternalEntry(CredentialRef),
    /// A write that would replace the secret of a link entry.
    #[error(
        "entry {0:?} is a link to an external credential source; its secret cannot be changed here"
    )]
    ReadOnlyEntry(CredentialRef),
    /// [`Vault::put_link`](crate::Vault::put_link) over an entry that holds its own secret.
    #[error("entry {0:?} holds its own secret; delete it before linking")]
    LocalEntry(CredentialRef),
    #[error("external links were changed by another process at the same time; retry")]
    LinksChanged,
    #[error("the OS random number generator failed")]
    Rng,
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Load(#[from] LoadError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T, E = VaultError> = std::result::Result<T, E>;
