//! Credential lookup by [`CredentialRef`]: auth methods and key signers resolve vault entries
//! only at the moment they need them, through the object-safe [`CredentialProvider`], so this
//! crate never caches decrypted credentials and tests can substitute an in-memory provider.

use std::sync::{Arc, Mutex};

use transitus_core::model::CredentialRef;
use transitus_vault::{EntryKind, Vault, VaultError};

use crate::BoxFuture;

/// Why a credential could not be resolved. Never carries secret material.
#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    #[error("the credential vault is locked")]
    Locked,
    #[error("no vault entry for the referenced credential")]
    NotFound,
    #[error("the referenced credential is not {expected}")]
    WrongKind { expected: &'static str },
    #[error("vault error: {0}")]
    Vault(String),
}

/// Resolves a [`CredentialRef`] to its decrypted [`EntryKind`]. Callers drop the returned
/// value as soon as it has been used; its secret fields zeroize on drop.
pub trait CredentialProvider: Send + Sync {
    fn resolve(
        &self,
        credential: CredentialRef,
    ) -> BoxFuture<'_, Result<EntryKind, CredentialError>>;
}

/// [`CredentialProvider`] over the application's [`Vault`] (2-4). Each lookup decrypts
/// exactly one entry; a locked vault is reported as [`CredentialError::Locked`] rather than
/// prompting here, since unlocking is the vault UI's job.
#[derive(Clone)]
pub struct VaultCredentials {
    vault: Arc<Mutex<Vault>>,
}

impl VaultCredentials {
    pub fn new(vault: Arc<Mutex<Vault>>) -> Self {
        Self { vault }
    }

    fn lookup(&self, credential: CredentialRef) -> Result<EntryKind, CredentialError> {
        let vault = self
            .vault
            .lock()
            .map_err(|_| CredentialError::Vault("vault mutex poisoned".into()))?;
        let loaded = vault.get_entry(credential).map_err(|err| match err {
            VaultError::Locked => CredentialError::Locked,
            VaultError::EntryNotFound(_) => CredentialError::NotFound,
            other => CredentialError::Vault(other.to_string()),
        })?;
        if loaded.used_backup() {
            tracing::warn!("ssh credential was read from a vault backup and may be stale");
        }
        Ok(loaded.into_value().kind)
    }
}

impl CredentialProvider for VaultCredentials {
    fn resolve(
        &self,
        credential: CredentialRef,
    ) -> BoxFuture<'_, Result<EntryKind, CredentialError>> {
        // Vault reads are a single small file read plus one AEAD decryption; doing them inline
        // keeps the decrypted entry off any other thread.
        let result = self.lookup(credential);
        Box::pin(async move { result })
    }
}
