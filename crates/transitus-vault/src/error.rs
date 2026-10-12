use transitus_core::model::CredentialRef;
use transitus_core::storage::{LoadError, StoreError};

use crate::kek::Slot;

/// Every failure the vault can report. No variant ever carries key material or plaintext;
/// keyring backend errors are flattened to their display text, never their payload.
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
