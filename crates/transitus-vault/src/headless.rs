use uuid::Uuid;

use crate::dek::{Dek, WrappedDek};
use crate::error::Result;
#[cfg(any(test, feature = "test-util"))]
use crate::kek::KeyringStore;
use crate::kek::{KekProvider, KeyringKek, OsKeyring, Slot, sealed};

/// Keyring service name for unattended (headless / scheduled) vault unlock.
pub const UNATTENDED_SERVICE: &str = "transitus-vault-unattended";

/// The KEK provider headless `transitus-cli` runs unlock the vault with instead of prompting for
/// a master password: a KEK in the OS keyring of the account the scheduler runs as (Windows
/// Credential Manager / Secret Service), in its own [`Slot::Unattended`] key slot. Opt-in: the
/// slot exists only after a user turned it on, and anything running as that account can then
/// open the whole vault.
///
/// Lifecycle, driven by `transitus-cli vault unattended enable|disable|status`:
/// 1. `enable`, interactively as the scheduler account after a warning that names the risk:
///    unlock with the interactive slot (master password or keyring), then
///    [`UnattendedKeyringKek::provision`] (an existing entry of this vault id is reused, since
///    copies of a vault folder share it) and [`crate::Vault::enroll`], then a fresh open and
///    unlock with this provider to verify.
/// 2. Each headless run that needs a credential, and `status`: [`crate::Vault::open`] +
///    [`crate::Vault::unlock`] with this provider. A missing entry is
///    [`crate::VaultError::KekUnavailable`] and a missing slot
///    [`crate::VaultError::SlotMissing`]; there is no prompt and no fallback.
/// 3. `disable`: [`crate::Vault::revoke`] with [`Slot::Unattended`], then
///    [`KekProvider::retire`] to delete the keyring entry. A change of the interactive key
///    ([`crate::Vault::switch_kek`]) also removes the slot; a new vault never has one.
///
/// On Linux the Secret Service needs a D-Bus session bus and an unlocked collection, which
/// cron/systemd jobs often lack; the CLI reports that as the reason the vault is unavailable.
/// There is no kernel-keyutils or file backend.
pub struct UnattendedKeyringKek(KeyringKek);

impl UnattendedKeyringKek {
    /// OS keyring entry [`UNATTENDED_SERVICE`] with the account derived from `vault_id`
    /// ([`crate::Vault::id`]), so several vaults never share an entry.
    pub fn new(vault_id: Uuid) -> Self {
        Self(KeyringKek::for_slot(
            Box::new(OsKeyring),
            UNATTENDED_SERVICE,
            vault_id,
            Slot::Unattended,
        ))
    }

    /// [`UnattendedKeyringKek::new`] over a caller-supplied store. Only available with the
    /// `test-util` feature (and in this crate's own tests); the `transitus-cli` tests enable
    /// it under `[dev-dependencies]` only.
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_store(store: Box<dyn KeyringStore>, vault_id: Uuid) -> Self {
        Self(KeyringKek::for_slot(
            store,
            UNATTENDED_SERVICE,
            vault_id,
            Slot::Unattended,
        ))
    }

    /// Generates the KEK into the keyring entry; refuses to overwrite an existing one.
    pub fn provision(&self) -> Result<()> {
        self.0.provision()
    }
}

impl sealed::Sealed for UnattendedKeyringKek {
    fn keyring_locator(&self) -> Option<(&str, &str)> {
        sealed::Sealed::keyring_locator(&self.0)
    }

    fn bound_vault_id(&self) -> Option<Uuid> {
        sealed::Sealed::bound_vault_id(&self.0)
    }
}

impl KekProvider for UnattendedKeyringKek {
    fn slot(&self) -> Slot {
        Slot::Unattended
    }

    fn wrap_dek(&self, dek: &Dek, vault_id: Uuid) -> Result<WrappedDek> {
        self.0.wrap_dek(dek, vault_id)
    }

    fn unwrap_dek(&self, wrapped: &WrappedDek) -> Result<Dek> {
        self.0.unwrap_dek(wrapped)
    }

    fn retire(&self) -> Result<()> {
        self.0.retire()
    }
}
