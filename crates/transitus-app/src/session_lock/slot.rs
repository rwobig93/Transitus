//! The app's vault handle as connections, button bars and scripts hold it: a shared slot that
//! is empty without a vault and is filled once when a vault is created while the app runs.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use transitus_core::profiles::protocol::TagCredentials;
use transitus_vault::Vault;

use super::sources::ExternalSources;

/// Where the app's vault is, if it has one. Cheap to clone; clones share the slot, so a vault
/// created after a holder was built is read by that holder's next lookup. Never hold the slot
/// across a vault operation: [`VaultSlot::get`] hands out the vault's own handle. The slot also
/// carries the app's [`ExternalSources`], so every holder reads link entries by the same rules.
#[derive(Clone, Default)]
pub struct VaultSlot {
    vault: Arc<RwLock<Option<Arc<Mutex<Vault>>>>>,
    sources: ExternalSources,
}

impl VaultSlot {
    /// A slot holding `vault`, if any, whose link entries are read by `sources`' rules.
    pub fn with_sources(vault: Option<Arc<Mutex<Vault>>>, sources: ExternalSources) -> Self {
        Self {
            vault: Arc::new(RwLock::new(vault)),
            sources,
        }
    }

    /// The external credential sources link entries of the vault read from.
    pub fn sources(&self) -> &ExternalSources {
        &self.sources
    }

    /// A slot that holds `vault` from the start.
    pub fn filled(vault: Arc<Mutex<Vault>>) -> Self {
        Self::with_sources(Some(vault), ExternalSources::default())
    }

    /// The vault, when there is one (locked or not).
    pub fn get(&self) -> Option<Arc<Mutex<Vault>>> {
        self.vault
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Puts `vault` in the slot when it is empty; `false` when it already held one (which
    /// stays).
    pub fn fill(&self, vault: Arc<Mutex<Vault>>) -> bool {
        let mut slot = self.vault.write().unwrap_or_else(PoisonError::into_inner);
        if slot.is_some() {
            return false;
        }
        *slot = Some(vault);
        true
    }

    /// The vault's tagged credentials, as connects resolve a session's unset credential by its
    /// tags: none without a vault, [`TagCredentials::unknown`] while it was never unlocked in
    /// this process or cannot be read. Reads no secret.
    pub fn tag_credentials(&self) -> TagCredentials {
        let Some(vault) = self.get() else {
            return TagCredentials::none();
        };
        let vault = vault.lock().unwrap_or_else(PoisonError::into_inner);
        vault.tag_credentials().unwrap_or_else(|err| {
            tracing::warn!(error = %err, "the vault's tags could not be read");
            TagCredentials::unknown()
        })
    }

    pub fn is_filled(&self) -> bool {
        self.vault
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }
}

impl From<Option<Arc<Mutex<Vault>>>> for VaultSlot {
    fn from(vault: Option<Arc<Mutex<Vault>>>) -> Self {
        vault.map_or_else(Self::default, Self::filled)
    }
}

impl fmt::Debug for VaultSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("VaultSlot").field(&self.is_filled()).finish()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use transitus_core::logging::Secret;
    use transitus_vault::MasterPasswordKek;

    use super::*;

    fn vault(dir: &Path) -> Arc<Mutex<Vault>> {
        let kek = MasterPasswordKek::for_tests(Secret::new("slot pass".to_owned())).expect("kek");
        Arc::new(Mutex::new(Vault::create(dir, &kek).expect("vault")))
    }

    #[test]
    fn a_slot_is_empty_by_default() {
        let slot = VaultSlot::default();
        assert!(!slot.is_filled());
        assert!(slot.get().is_none());
        assert!(!VaultSlot::from(None).is_filled());
    }

    #[test]
    fn a_slot_is_filled_once_and_keeps_its_first_vault() {
        let (first, second) = (
            tempfile::tempdir().expect("dir"),
            tempfile::tempdir().expect("dir"),
        );
        let (first, second) = (vault(first.path()), vault(second.path()));
        let slot = VaultSlot::default();

        assert!(slot.fill(Arc::clone(&first)));
        assert!(!slot.fill(Arc::clone(&second)));

        let held = slot.get().expect("vault");
        assert!(Arc::ptr_eq(&held, &first));
        assert!(!Arc::ptr_eq(&held, &second));
    }

    #[test]
    fn a_clone_made_before_the_fill_reads_the_vault() {
        let dir = tempfile::tempdir().expect("dir");
        let vault = vault(dir.path());
        let slot = VaultSlot::default();
        let holder = slot.clone();

        assert!(slot.fill(Arc::clone(&vault)));

        assert!(holder.is_filled());
        assert!(Arc::ptr_eq(&holder.get().expect("vault"), &vault));
        assert!(!holder.fill(vault), "clones share one slot");
    }

    #[test]
    fn a_filled_slot_hands_out_the_vault_without_holding_the_slot() {
        let dir = tempfile::tempdir().expect("dir");
        let slot = VaultSlot::from(Some(vault(dir.path())));
        let held = slot.get().expect("vault");
        let _vault = held.lock().expect("vault lock");
        assert!(
            slot.vault.try_write().is_ok(),
            "the slot is free while the vault is used"
        );
    }
}
