//! Credential vault: a random data-encryption key (DEK) encrypts every entry with
//! XChaCha20-Poly1305; a key-encryption key (KEK) from Argon2id(master password) or the OS
//! keyring wraps the DEK. Switching KEK source is only a DEK re-wrap ([`rewrap`],
//! [`Vault::switch_kek`]) - entries never change. Script secrets (values scripts read by
//! name, [`Vault::get_script_secret_for`]) sit in their own store under the same DEK and are
//! never listed with the entries.
//!
//! Invariants (`docs/dev/security-model.md`, Credential vault):
//! - No default key: every [`KekProvider`] needs a real secret; an empty password or a
//!   missing keyring entry is an error. The trait is sealed so all KEK sources live here.
//! - Decrypt on demand: unlocking decrypts only the DEK; [`Vault::get_entry`] decrypts one
//!   entry. Eager bulk decryption with a static key was mRemoteNG CVE-2023-30367.
//! - Encryption state: persisted types hold only header + nonce + ciphertext, and plaintext
//!   types do not implement `Serialize` (mRemoteNG #1346).
//! - Header binding: the versioned header (algorithm, purpose, subject id, KDF parameters,
//!   salt, nonce) is the AEAD associated data, so any header change fails decryption.
//! - Memory: keys live in page-aligned, best-effort `mlock`/`VirtualLock`ed pages inside
//!   [`transitus_core::logging::Secret`] and are zeroized on drop and on [`Vault::lock`].
//! - External sources ([`CredentialSource`]) unlock only while the vault is unlocked, and
//!   every vault lock, including drop, locks them all.
//!
//! Cargo feature `test-util`: exposes `KeyringStore` and the `with_store` constructors so
//! tests can use an in-memory keyring, and `MasterPasswordKek::for_tests` (cheap KDF costs). Enable it only under `[dev-dependencies]`; `cargo
//! xtask lint` fails any workspace member that enables it elsewhere (root `Cargo.toml`'s
//! `[workspace.metadata.transitus].dev-only-features`).

mod aead;
mod codec;
mod dek;
mod entry;
mod error;
mod header;
mod headless;
mod kdf;
mod kek;
mod key;
mod label_cache;
mod rotate;
mod script_secret;
mod sealing;
mod source;
mod vault;

#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;

pub use dek::{Dek, WrappedDek, rewrap};
pub use entry::{
    EntryKind, EntryLabel, EntrySummary, EntryTags, EntryUsername, LabelMatch, LabelOutcome,
    VaultEntry,
};
pub use error::{Result, VaultError};
pub use headless::{UNATTENDED_SERVICE, UnattendedKeyringKek};
pub use kdf::KdfParams;
#[cfg(any(test, feature = "test-util"))]
pub use kek::KeyringStore;
pub use kek::{INTERACTIVE_SERVICE, KekProvider, KeyringKek, MasterPasswordKek, OsKeyring, Slot};
pub use script_secret::{MAX_ALLOWED_SCRIPTS, MAX_SCRIPT_SECRETS};
pub use sealing::{NONCE_LEN, SALT_LEN, SealingKey, random_nonce, random_salt};
pub use source::{
    CredentialSource, ExternalItem, ExternalKind, ExternalSecret, SourceError, SourceHandle,
    SourceId, SourceKind, SourceRegistry, SourceState, SourceUnlock,
};
pub use transitus_core::storage::Loaded;
pub use vault::{VAULT_FILE, Vault};
