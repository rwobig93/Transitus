//! Holding the vault for work that takes a while.

use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, MutexGuard};

use transitus_core::sync::MutexExt;
use transitus_vault::Vault;

/// The vault, held for a key derivation, a rotation or other work long enough for a lock to be
/// asked for meanwhile ([`transitus_vault::LockRequest`]). It locks the vault for such a request
/// before it lets go, so the vault is not left open between the end of the work and the UI
/// thread handling its result.
pub struct HeldVault<'a>(MutexGuard<'a, Vault>);

impl<'a> HeldVault<'a> {
    /// Waits for the vault; call off the UI thread.
    pub fn of(vault: &'a Mutex<Vault>) -> Self {
        Self(vault.lock_recover())
    }
}

impl Deref for HeldVault<'_> {
    type Target = Vault;

    fn deref(&self) -> &Vault {
        &self.0
    }
}

impl DerefMut for HeldVault<'_> {
    fn deref_mut(&mut self) -> &mut Vault {
        &mut self.0
    }
}

impl Drop for HeldVault<'_> {
    fn drop(&mut self) {
        if self.0.lock_request().pending() {
            self.0.lock();
        }
    }
}
