use uuid::Uuid;

use crate::dek::{Dek, WrappedDek};
use crate::error::Result;
#[cfg(any(test, feature = "test-util"))]
use crate::kek::KeyringStore;
use crate::kek::{KekProvider, KeyringKek, OsKeyring, Slot, sealed};

/// Keyring service name for unattended (headless / scheduled) vault unlock.
pub const UNATTENDED_SERVICE: &str = "transitus-vault-unattended";

/// The KEK provider the planned headless CLI (40-05) unlocks the vault with instead of prompting
/// for a master password: a KEK in the OS keyring of the account the scheduler runs as (Windows
/// Credential Manager / Secret Service), in its own [`Slot::Unattended`] key slot. Not wired yet:
/// no CLI or app code enrols or uses it today.
///
/// Lifecycle (not wired yet; the planned `transitus-cli vault unattended` commands, 40-05, drive it):
/// 1. As the scheduler account, with the vault unlocked interactively once:
///    [`UnattendedKeyringKek::provision`], then [`crate::Vault::enroll`].
/// 2. Each scheduled run: [`crate::Vault::open`] + [`crate::Vault::unlock`] with this
///    provider. A missing entry is [`crate::VaultError::KekUnavailable`]; there is no
///    prompt and no fallback.
/// 3. Revocation, independent of interactive unlock: [`crate::Vault::revoke`] with
///    [`Slot::Unattended`], then [`KekProvider::retire`] to delete the keyring entry.
///
/// On Linux the Secret Service needs a D-Bus session bus and an unlocked collection, which
/// cron/systemd jobs often lack; the planned CLI must verify that environment (or add a
/// kernel-keyutils backend behind this crate's keyring store trait).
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
    /// `test-util` feature (and in this crate's own tests); 8-4's tests enable it under
    /// `[dev-dependencies]` only.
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
