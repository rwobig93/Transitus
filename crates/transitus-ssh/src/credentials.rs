//! Credential lookup by [`CredentialRef`]: auth methods and key signers resolve vault entries
//! only at the moment they need them, through the object-safe [`CredentialProvider`], so this
//! crate never caches decrypted credentials and tests can substitute an in-memory provider.

use std::sync::{Arc, Mutex};

use transitus_core::model::CredentialRef;
use transitus_core::storage::Loaded;
use transitus_vault::{
    EntryKind, Opened, PendingFetch, SourceError, SourceId, Vault, VaultEntry, VaultError,
};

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
    /// The credential links to an external source that is locked; unlocking it may let a
    /// retry succeed.
    #[error("the credential source is locked")]
    SourceLocked(SourceId),
    #[error("the credential source is blocked by policy")]
    SourceBlocked,
    #[error("vault error: {0}")]
    Vault(String),
}

impl From<VaultError> for CredentialError {
    fn from(err: VaultError) -> Self {
        match err {
            VaultError::Locked => Self::Locked,
            VaultError::EntryNotFound(_) => Self::NotFound,
            VaultError::Source {
                source,
                error: SourceError::Locked,
            } => Self::SourceLocked(source),
            VaultError::Source {
                error: SourceError::Forbidden,
                ..
            } => Self::SourceBlocked,
            other => Self::Vault(other.to_string()),
        }
    }
}

/// Resolves a [`CredentialRef`] to its decrypted [`EntryKind`]. Callers drop the returned
/// value as soon as it has been used; its secret fields zeroize on drop.
pub trait CredentialProvider: Send + Sync {
    fn resolve(
        &self,
        credential: CredentialRef,
    ) -> BoxFuture<'_, Result<EntryKind, CredentialError>>;
}

/// Reads a link entry's secret from its source on the blocking pool: a source may run a
/// subprocess or parse a database, which must not stall the async runtime. The caller has
/// released the vault by now.
pub async fn fetch_link(pending: PendingFetch) -> Result<Loaded<VaultEntry>, CredentialError> {
    tokio::task::spawn_blocking(move || pending.fetch())
        .await
        .map_err(|_| CredentialError::Vault("the credential source read was interrupted".into()))?
        .map_err(CredentialError::from)
}

/// [`CredentialProvider`] over the application's [`Vault`]. Each lookup decrypts
/// exactly one entry; a locked vault is reported as [`CredentialError::Locked`] rather than
/// prompting here, since unlocking is the vault UI's job. A link entry is read from its
/// source after the vault is released; a locked source is reported as
/// [`CredentialError::SourceLocked`] for the same reason.
#[derive(Clone)]
pub struct VaultCredentials {
    vault: Arc<Mutex<Vault>>,
}

impl VaultCredentials {
    pub fn new(vault: Arc<Mutex<Vault>>) -> Self {
        Self { vault }
    }

    /// Opens the entry and releases the vault before returning.
    fn open(&self, credential: CredentialRef) -> Result<Opened, CredentialError> {
        let vault = self
            .vault
            .lock()
            .map_err(|_| CredentialError::Vault("vault mutex poisoned".into()))?;
        vault.open_entry(credential).map_err(CredentialError::from)
    }

    async fn lookup(&self, credential: CredentialRef) -> Result<EntryKind, CredentialError> {
        let loaded = match self.open(credential)? {
            Opened::Local(loaded) => loaded,
            Opened::External(pending) => fetch_link(pending).await?,
        };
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
        // A local entry is a single small file read plus one AEAD decryption, read without an
        // await so the decrypted entry stays on the asking task.
        Box::pin(self.lookup(credential))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use transitus_core::logging::Secret;
    use transitus_vault::{
        CredentialSource, ExternalKind, ExternalLink, FakeSource, LinkEntry, MasterPasswordKek,
        SourceUnlock,
    };

    use super::*;

    struct Rig {
        _dir: tempfile::TempDir,
        vault: Arc<Mutex<Vault>>,
        fake: Arc<FakeSource>,
        link: CredentialRef,
    }

    fn rig() -> Rig {
        let dir = tempfile::tempdir().expect("tempdir");
        let kek = MasterPasswordKek::for_tests(Secret::new("pw".to_owned())).expect("kek");
        let mut vault = Vault::create(dir.path(), &kek).expect("vault");
        let fake = FakeSource::new("source pw");
        let item = fake.add_item("db", Some("dba"), "from the source");
        let link = LinkEntry::new(ExternalLink {
            source: fake.id(),
            item,
            expects: ExternalKind::Password,
        });
        vault.attach_source(fake.clone());
        vault.put_link(&link).expect("link");
        Rig {
            _dir: dir,
            vault: Arc::new(Mutex::new(vault)),
            fake,
            link: link.id,
        }
    }

    #[tokio::test]
    async fn a_link_is_read_from_its_source_with_the_vault_released() {
        let rig = rig();
        rig.vault
            .lock()
            .expect("vault")
            .sources()
            .unlock(
                rig.fake.id(),
                SourceUnlock::Password(Secret::new("source pw".to_owned())),
            )
            .expect("source unlock");
        let free = Arc::new(AtomicBool::new(false));
        rig.fake.during_fetch({
            let (vault, free) = (Arc::clone(&rig.vault), Arc::clone(&free));
            move || free.store(vault.try_lock().is_ok(), Ordering::SeqCst)
        });

        let kind = VaultCredentials::new(Arc::clone(&rig.vault))
            .resolve(rig.link)
            .await
            .expect("read");

        match kind {
            EntryKind::Password(password) => {
                assert_eq!(password.expose_secret(), "from the source")
            }
            _ => panic!("not a password"),
        }
        assert!(
            free.load(Ordering::SeqCst),
            "the vault was free during the fetch"
        );
    }

    #[tokio::test]
    async fn a_locked_or_missing_source_is_reported_without_asking() {
        let rig = rig();
        let credentials = VaultCredentials::new(Arc::clone(&rig.vault));

        assert!(matches!(
            credentials.resolve(rig.link).await,
            Err(CredentialError::SourceLocked(source)) if source == rig.fake.id()
        ));

        rig.vault
            .lock()
            .expect("vault")
            .detach_source(rig.fake.id());
        assert!(matches!(
            credentials.resolve(rig.link).await,
            Err(CredentialError::Vault(_))
        ));
    }

    #[test]
    fn a_forbidden_source_maps_to_blocked_by_policy() {
        let err = CredentialError::from(VaultError::Source {
            source: SourceId(uuid::Uuid::new_v4()),
            error: SourceError::Forbidden,
        });
        assert!(matches!(err, CredentialError::SourceBlocked));
        assert!(err.to_string().contains("blocked by policy"));
    }
}
