//! Unattended vault unlock: `transitus-cli vault unattended enable|disable|status`
//! ([`UnattendedUnlock`]) and the vault a headless run or `export --with-credentials` opens with
//! it ([`UnattendedVault`]).
//!
//! Turning it on stores a key that opens the whole vault in the OS keyring of the account the
//! CLI runs as, in the vault's own unattended key slot (`transitus_vault::UnattendedKeyringKek`).
//! Anything running as that account can then open the vault, so `enable` runs only on a terminal
//! after a warning that names that risk and an exact confirmation phrase, never as root. The
//! master password is read without echo, never from the command line or the environment.

use std::path::Path;

use transitus_vault::{Slot, VAULT_FILE, Vault, VaultError};
use uuid::Uuid;

use crate::environment::KeySources;
use crate::exit::Failure;

mod reader;
mod unlock;

pub use reader::{EntryReadError, UnattendedVault, Unavailable};
pub use unlock::UnattendedUnlock;

/// What the user types to turn unattended unlock on.
pub const CONFIRMATION: &str = "enable unattended unlock";

/// The command that turns unattended unlock off.
const DISABLE: &str = "transitus-cli vault unattended disable";

/// Opens the vault in `dir`, locked, without creating any folder when there is none.
fn open_vault(dir: &Path) -> Result<Vault, VaultError> {
    if !dir.join(VAULT_FILE).is_file() {
        return Err(VaultError::NotInitialized);
    }
    Vault::open(dir)
}

/// Whether this account's unattended key opens vault `id` in `dir` now: a fresh open and
/// unlock, locked again at once.
fn check_key(dir: &Path, keys: &dyn KeySources, id: Uuid) -> Result<(), VaultError> {
    let mut vault = open_vault(dir)?;
    if vault.id() != id {
        return Err(VaultError::WrongVault);
    }
    let unlocked = vault.unlock(&keys.unattended(id));
    vault.lock();
    unlocked
}

fn has_unattended_slot(vault: &Vault, dir: &Path) -> Result<bool, Failure> {
    vault
        .slots()
        .map(|slots| slots.contains(&Slot::Unattended))
        .map_err(|err| Unavailable::of(&err, dir).failure())
}
