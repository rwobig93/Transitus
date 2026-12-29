//! The app's vault handle as connections, button bars and scripts hold it: a shared slot that
//! is empty without a vault and is filled once when a vault is created while the app runs. A vault
//! that is there but could not be opened leaves it empty too, and the slot says so.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use transitus_core::profiles::ProtocolProfileSet;
use transitus_core::profiles::protocol::TagCredentials;
use transitus_core::sync::{MutexExt, RwLockExt};
use transitus_vault::Vault;

use super::sources::ExternalSources;
use crate::strings;

/// Where the app's vault is, if it has one. Cheap to clone; clones share the slot, so a vault
/// created after a holder was built is read by that holder's next lookup. Never hold the slot
/// across a vault operation: [`VaultSlot::get`] hands out the vault's own handle. The slot also
/// carries the app's [`ExternalSources`], so every holder reads link entries by the same rules.
#[derive(Clone, Default)]
pub struct VaultSlot {
    vault: Arc<RwLock<Option<Arc<Mutex<Vault>>>>>,
    /// The app found a vault at start and could not open it.
    unopened: Arc<AtomicBool>,
    sources: ExternalSources,
}

impl VaultSlot {
    /// A slot holding `vault`, if any, whose link entries are read by `sources`' rules.
    pub fn with_sources(vault: Option<Arc<Mutex<Vault>>>, sources: ExternalSources) -> Self {
        Self {
            vault: Arc::new(RwLock::new(vault)),
            unopened: Arc::default(),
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
        self.vault.read_recover().clone()
    }

    /// Whether there is a vault and it is unlocked; `None` while something else holds it. Never
    /// waits, so the UI thread can ask during a key derivation or a rotation.
    pub fn try_unlocked(&self) -> Option<bool> {
        let Some(vault) = self.get() else {
            return Some(false);
        };
        super::try_guard(&vault).map(|vault| vault.is_unlocked())
    }

    /// Puts `vault` in the slot when it is empty; `false` when it already held one (which
    /// stays).
    pub fn fill(&self, vault: Arc<Mutex<Vault>>) -> bool {
        let mut slot = self.vault.write_recover();
        if slot.is_some() {
            return false;
        }
        *slot = Some(vault);
        true
    }

    /// Records that there is a vault which could not be opened, for every clone of the slot.
    pub fn mark_unopened(&self) {
        self.unopened.store(true, Ordering::Relaxed);
    }

    /// Whether the slot is empty because the vault could not be opened, not because there is
    /// none.
    pub fn is_unopened(&self) -> bool {
        self.unopened.load(Ordering::Relaxed) && !self.is_filled()
    }

    /// The vault's tagged credentials, as connects resolve a session's unset credential by its
    /// tags: none without a vault, [`TagCredentials::unknown`] while it was never unlocked in
    /// this process, could not be opened or cannot be read. Reads no secret.
    pub fn tag_credentials(&self) -> TagCredentials {
        let Some(vault) = self.get() else {
            return if self.is_unopened() {
                TagCredentials::unknown()
            } else {
                TagCredentials::none()
            };
        };
        let vault = vault.lock_recover();
        vault.tag_credentials().unwrap_or_else(|err| {
            tracing::warn!(error = %err, "the vault's tags could not be read");
            TagCredentials::unknown()
        })
    }

    /// `profiles` as connects resolve sessions over it, with this vault's
    /// [`tag_credentials`](Self::tag_credentials).
    pub fn apply_tags(&self, profiles: ProtocolProfileSet) -> ProtocolProfileSet {
        if self.is_unopened() {
            profiles.with_unreadable_vault(strings::VAULT_TAGS_UNREADABLE)
        } else {
            profiles.with_tag_credentials(self.tag_credentials())
        }
    }

    /// [`apply_tags`](Self::apply_tags) for a connect nobody attends, which cannot ask to
    /// unlock: while the tags are not known, a session they may give a credential is refused
    /// instead of signing in with another login.
    pub fn apply_tags_unattended(&self, profiles: ProtocolProfileSet) -> ProtocolProfileSet {
        let set = self.apply_tags(profiles);
        if self.is_unopened() || set.tag_credentials().is_known() {
            set
        } else {
            set.with_unreadable_vault(strings::VAULT_TAGS_LOCKED_UNATTENDED)
        }
    }

    pub fn is_filled(&self) -> bool {
        self.vault.read_recover().is_some()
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
    fn an_unopened_vault_has_unknown_tags_until_a_vault_takes_its_place() {
        let slot = VaultSlot::default();
        let holder = slot.clone();
        assert_eq!(holder.tag_credentials(), TagCredentials::none());

        slot.mark_unopened();

        assert!(holder.is_unopened() && holder.get().is_none());
        assert_eq!(holder.tag_credentials(), TagCredentials::unknown());

        let dir = tempfile::tempdir().expect("dir");
        assert!(slot.fill(vault(dir.path())));
        assert!(!holder.is_unopened());
        assert!(holder.tag_credentials().is_known());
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
