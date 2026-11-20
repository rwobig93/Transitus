#[cfg(windows)]
mod credential_manager;

use std::fmt;

#[cfg(not(windows))]
use keyring::Error as KeyringError;
#[cfg(windows)]
use keyring_core::Error as KeyringError;
use serde::{Deserialize, Serialize};
use transitus_core::logging::Secret;
use uuid::Uuid;

#[cfg(windows)]
use self::credential_manager::LocalCredentials;
use crate::dek::{Dek, WrappedDek};
use crate::error::{Result, VaultError};
use crate::header::{Header, KdfSpec, Purpose};
use crate::kdf::KdfParams;
use crate::key::KeyMaterial;

/// Keyring service name for interactive keyring-backed vault unlock. The account is always
/// the vault id (see [`KeyringKek::new`]), never caller-chosen.
pub const INTERACTIVE_SERVICE: &str = "transitus-vault";

/// Keyring account for `vault_id`: one entry per vault and service, so retiring one vault's
/// KEK can never delete another vault's.
fn account_for(vault_id: Uuid) -> String {
    vault_id.hyphenated().to_string()
}

/// A named DEK wrap in the vault file. Each slot wraps the same DEK under its own KEK, so the
/// unattended (headless) slot can be enrolled and revoked without touching interactive
/// unlock - see [`crate::UnattendedKeyringKek`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Slot {
    Interactive,
    Unattended,
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Slot::Interactive => "interactive",
            Slot::Unattended => "unattended",
        })
    }
}

pub(crate) mod sealed {
    /// Seals [`super::KekProvider`]: every KEK source lives in this crate, so "no default
    /// key" is auditable in one place. Keyring backends plug in behind the crate's
    /// `KeyringStore` trait instead.
    pub trait Sealed {
        /// `(service, account)` when the KEK lives in a keyring entry; used to refuse
        /// switching between two providers backed by the same entry.
        fn keyring_locator(&self) -> Option<(&str, &str)> {
            None
        }

        /// The vault a provider is bound to, if any; [`crate::Vault::create`] adopts it as
        /// the new vault's id so a keyring-backed vault can be created directly.
        fn bound_vault_id(&self) -> Option<uuid::Uuid> {
            None
        }
    }
}

/// A source of the key-encryption key that wraps the vault's DEK. There is deliberately no
/// provider that works without a real secret: an empty master password or a missing keyring
/// entry is a hard error, never a fallback key.
pub trait KekProvider: sealed::Sealed {
    /// The vault key slot this provider unlocks.
    fn slot(&self) -> Slot {
        Slot::Interactive
    }

    fn wrap_dek(&self, dek: &Dek, vault_id: Uuid) -> Result<WrappedDek>;

    fn unwrap_dek(&self, wrapped: &WrappedDek) -> Result<Dek>;

    /// Destroys this provider's stored KEK material (e.g. its keyring entry) once a vault no
    /// longer uses it. A no-op for sources with nothing stored.
    fn retire(&self) -> Result<()> {
        Ok(())
    }
}

/// KEK = Argon2id(master password, per-wrap random salt), parameters stored in the header.
/// The vault never retains a provider; drop it right after unlock so the password is
/// zeroized.
pub struct MasterPasswordKek {
    password: Secret<String>,
    params: KdfParams,
}

impl MasterPasswordKek {
    /// Uses [`KdfParams::RECOMMENDED`] for new wraps. An empty password is rejected.
    pub fn new(password: Secret<String>) -> Result<Self> {
        Self::with_params(password, KdfParams::RECOMMENDED)
    }

    /// [`MasterPasswordKek::new`] with cheap cost parameters, so other crates' tests can create
    /// password vaults quickly (unlocking reads the parameters from the vault). Only with the
    /// `test-util` feature.
    #[cfg(any(test, feature = "test-util"))]
    pub fn for_tests(password: Secret<String>) -> Result<Self> {
        Self::with_params(
            password,
            KdfParams {
                m_cost_kib: 8,
                t_cost: 1,
                p_cost: 1,
            },
        )
    }

    pub(crate) fn with_params(password: Secret<String>, params: KdfParams) -> Result<Self> {
        if password.expose_secret().is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        params.validate()?;
        Ok(Self { password, params })
    }

    /// Parameters used for new wraps; unwrap always uses the ones in the header.
    pub fn params(&self) -> KdfParams {
        self.params
    }

    fn derive(&self, spec: &KdfSpec) -> Result<KeyMaterial> {
        spec.params
            .derive(self.password.expose_secret().as_bytes(), &spec.salt)
    }
}

impl sealed::Sealed for MasterPasswordKek {}

impl KekProvider for MasterPasswordKek {
    fn wrap_dek(&self, dek: &Dek, vault_id: Uuid) -> Result<WrappedDek> {
        let salt = crate::sealing::random_salt()?;
        let spec = KdfSpec {
            params: self.params,
            salt,
        };
        let kek = self.derive(&spec)?;
        let header = Header::new(Purpose::Dek(self.slot()), vault_id, Some(spec))?;
        WrappedDek::seal(&kek, &header, dek)
    }

    fn unwrap_dek(&self, wrapped: &WrappedDek) -> Result<Dek> {
        let header = wrapped.header()?;
        let spec = header.kdf.ok_or(VaultError::MalformedHeader(
            "key slot is not password-protected",
        ))?;
        let kek = self.derive(&spec)?;
        wrapped.open(&header, &kek, self.slot())
    }
}

/// Storage for raw KEK bytes in an OS keyring. [`OsKeyring`] is the production backend;
/// the trait exists so tests (this crate's, and the `transitus-cli` unattended unlock tests over
/// an in-memory store) never touch the real keyring.
/// Providers over any other store can only be built by the `with_store` constructors, which
/// need the `test-util` feature, so a production build cannot wrap a vault under a
/// constant-key "keyring".
pub trait KeyringStore: Send + Sync {
    /// `Ok(None)` when no entry exists.
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret<Vec<u8>>>>;
    fn set(&self, service: &str, account: &str, secret: &[u8]) -> Result<()>;
    /// Deleting a missing entry is not an error.
    fn delete(&self, service: &str, account: &str) -> Result<()>;
}

/// Windows Credential Manager on Windows (entries with Local persistence, see
/// `credential_manager`), the Secret Service (over D-Bus, via `zbus`) on Linux, through the
/// `keyring` crate.
pub struct OsKeyring;

#[cfg(not(windows))]
impl OsKeyring {
    fn entry(service: &str, account: &str) -> Result<keyring::Entry> {
        keyring::Entry::new(service, account).map_err(keyring_error)
    }
}

/// Keeps only the error's display text: some `keyring` error variants carry the raw bytes
/// that failed to decode, which must never reach logs.
fn keyring_error(err: KeyringError) -> VaultError {
    VaultError::Keyring(err.to_string())
}

#[cfg(windows)]
impl KeyringStore for OsKeyring {
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret<Vec<u8>>>> {
        LocalCredentials::os()?.get(service, account)
    }

    fn set(&self, service: &str, account: &str, secret: &[u8]) -> Result<()> {
        LocalCredentials::os()?.set(service, account, secret)
    }

    fn delete(&self, service: &str, account: &str) -> Result<()> {
        LocalCredentials::os()?.delete(service, account)
    }
}

#[cfg(not(windows))]
impl KeyringStore for OsKeyring {
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret<Vec<u8>>>> {
        match Self::entry(service, account)?.get_secret() {
            Ok(bytes) => Ok(Some(Secret::new(bytes))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(keyring_error(err)),
        }
    }

    fn set(&self, service: &str, account: &str, secret: &[u8]) -> Result<()> {
        Self::entry(service, account)?
            .set_secret(secret)
            .map_err(keyring_error)
    }

    fn delete(&self, service: &str, account: &str) -> Result<()> {
        match Self::entry(service, account)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(keyring_error(err)),
        }
    }
}

/// KEK = 256 random bits stored in an OS keyring entry. The entry must be created with
/// [`KeyringKek::provision`] before first use; a missing entry is
/// [`VaultError::KekUnavailable`], never a generated or default key.
///
/// A provider is bound to one vault: the keyring account is derived from the vault id, and
/// wrapping or unwrapping another vault's DEK is [`VaultError::WrongVault`].
pub struct KeyringKek {
    store: Box<dyn KeyringStore>,
    service: String,
    account: String,
    vault_id: Uuid,
    slot: Slot,
}

impl KeyringKek {
    /// Interactive slot of `vault_id` in the OS keyring: service [`INTERACTIVE_SERVICE`],
    /// account derived from the vault id. For a new keyring-backed vault, pick a fresh id,
    /// [`KeyringKek::provision`], then pass this provider to [`crate::Vault::create`], which
    /// adopts the id; for an existing vault use [`crate::Vault::id`].
    pub fn new(vault_id: Uuid) -> Self {
        Self::for_slot(
            Box::new(OsKeyring),
            INTERACTIVE_SERVICE,
            vault_id,
            Slot::Interactive,
        )
    }

    /// [`KeyringKek::new`] over a caller-supplied store instead of the OS keyring. Only
    /// available with the `test-util` feature (and in this crate's own tests); downstream
    /// crates (the `transitus-cli` unattended unlock tests) enable it under
    /// `[dev-dependencies]` only, never under `[dependencies]`.
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_store(store: Box<dyn KeyringStore>, vault_id: Uuid) -> Self {
        Self::for_slot(store, INTERACTIVE_SERVICE, vault_id, Slot::Interactive)
    }

    pub(crate) fn for_slot(
        store: Box<dyn KeyringStore>,
        service: &str,
        vault_id: Uuid,
        slot: Slot,
    ) -> Self {
        Self {
            store,
            service: service.to_owned(),
            account: account_for(vault_id),
            vault_id,
            slot,
        }
    }

    /// The vault this provider's keyring entry belongs to.
    pub fn vault_id(&self) -> Uuid {
        self.vault_id
    }

    /// Generates fresh KEK material into the keyring entry. Refuses to overwrite an existing
    /// entry, since that entry may be what currently wraps a vault's DEK.
    pub fn provision(&self) -> Result<()> {
        if self.store.get(&self.service, &self.account)?.is_some() {
            return Err(VaultError::KeyringEntryExists);
        }
        let kek = KeyMaterial::random()?;
        self.store.set(&self.service, &self.account, kek.as_bytes())
    }

    fn kek(&self) -> Result<KeyMaterial> {
        let stored = self
            .store
            .get(&self.service, &self.account)?
            .ok_or(VaultError::KekUnavailable)?;
        KeyMaterial::from_slice(stored.expose_secret())
            .ok_or_else(|| VaultError::Keyring("keyring entry has the wrong length".into()))
    }

    fn check_vault(&self, vault_id: Uuid) -> Result<()> {
        if vault_id == self.vault_id {
            Ok(())
        } else {
            Err(VaultError::WrongVault)
        }
    }
}

impl sealed::Sealed for KeyringKek {
    fn keyring_locator(&self) -> Option<(&str, &str)> {
        Some((&self.service, &self.account))
    }

    fn bound_vault_id(&self) -> Option<Uuid> {
        Some(self.vault_id)
    }
}

impl KekProvider for KeyringKek {
    fn slot(&self) -> Slot {
        self.slot
    }

    fn wrap_dek(&self, dek: &Dek, vault_id: Uuid) -> Result<WrappedDek> {
        self.check_vault(vault_id)?;
        let kek = self.kek()?;
        let header = Header::new(Purpose::Dek(self.slot), vault_id, None)?;
        WrappedDek::seal(&kek, &header, dek)
    }

    fn unwrap_dek(&self, wrapped: &WrappedDek) -> Result<Dek> {
        let header = wrapped.header()?;
        if header.kdf.is_some() {
            return Err(VaultError::MalformedHeader(
                "key slot is password-protected, not keyring-backed",
            ));
        }
        self.check_vault(header.subject)?;
        let kek = self.kek()?;
        wrapped.open(&header, &kek, self.slot)
    }

    fn retire(&self) -> Result<()> {
        self.store.delete(&self.service, &self.account)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{MemoryKeyring, memory_keyring_kek, password_kek};

    /// "Never a default key": no KEK source can be built from nothing.
    #[test]
    fn empty_master_password_is_a_hard_error() {
        assert!(matches!(
            MasterPasswordKek::new(Secret::new(String::new())),
            Err(VaultError::EmptyPassword)
        ));
    }

    #[test]
    fn missing_keyring_entry_is_a_hard_error_not_a_generated_key() {
        let store = MemoryKeyring::default();
        let vault_id = Uuid::new_v4();
        let kek = KeyringKek::with_store(Box::new(store.clone()), vault_id);
        let dek = Dek::generate().expect("dek");

        assert!(matches!(
            kek.wrap_dek(&dek, vault_id),
            Err(VaultError::KekUnavailable)
        ));
        assert!(
            store.is_empty(),
            "no key material may be created implicitly"
        );
    }

    #[test]
    fn provision_refuses_to_overwrite_existing_key_material() {
        let kek = memory_keyring_kek(Uuid::new_v4());
        kek.provision().expect("first provision");
        assert!(matches!(
            kek.provision(),
            Err(VaultError::KeyringEntryExists)
        ));
    }

    #[test]
    fn retire_deletes_the_keyring_entry() {
        let kek = memory_keyring_kek(Uuid::new_v4());
        kek.provision().expect("provision");
        let wrapped = kek
            .wrap_dek(&Dek::generate().expect("dek"), kek.vault_id())
            .expect("wrap");

        kek.retire().expect("retire");

        assert!(matches!(
            kek.unwrap_dek(&wrapped),
            Err(VaultError::KekUnavailable)
        ));
    }

    /// Two vaults over one keyring get separate entries, so retiring one vault's KEK leaves
    /// the other's intact; a provider also refuses another vault's DEK.
    #[test]
    fn keyring_entries_are_per_vault_and_bound_to_it() {
        let store = MemoryKeyring::default();
        let a = KeyringKek::with_store(Box::new(store.clone()), Uuid::new_v4());
        let b = KeyringKek::with_store(Box::new(store.clone()), Uuid::new_v4());
        a.provision().expect("provision a");
        b.provision().expect("b has its own entry");
        let dek = Dek::generate().expect("dek");
        let wrapped_b = b.wrap_dek(&dek, b.vault_id()).expect("wrap b");

        assert!(matches!(
            a.wrap_dek(&dek, b.vault_id()),
            Err(VaultError::WrongVault)
        ));
        assert!(matches!(
            a.unwrap_dek(&wrapped_b),
            Err(VaultError::WrongVault)
        ));
        a.retire().expect("retire a");
        assert!(b.unwrap_dek(&wrapped_b).expect("b intact").same_as(&dek));
    }

    #[test]
    fn wrong_password_fails_authentication() {
        let wrapped = password_kek("right")
            .wrap_dek(&Dek::generate().expect("dek"), Uuid::new_v4())
            .expect("wrap");
        assert!(matches!(
            password_kek("wrong").unwrap_dek(&wrapped),
            Err(VaultError::Decrypt)
        ));
    }

    #[test]
    fn master_password_kek_defaults_to_recommended_params() {
        let kek = MasterPasswordKek::new(Secret::new("pw".into())).expect("kek");
        assert_eq!(kek.params(), KdfParams::RECOMMENDED);
    }

    #[test]
    fn each_password_wrap_draws_a_fresh_salt() {
        let kek = password_kek("pw");
        let dek = Dek::generate().expect("dek");
        let vault_id = Uuid::new_v4();
        let salt = |wrapped: &WrappedDek| wrapped.header().expect("header").kdf.expect("kdf").salt;
        let first = kek.wrap_dek(&dek, vault_id).expect("wrap");
        let second = kek.wrap_dek(&dek, vault_id).expect("wrap");
        assert_ne!(salt(&first), salt(&second));
    }

    /// Real OS keyring round trip. Ignored because CI has no Secret Service and tests must
    /// not write to a developer's credential store; run manually with `--ignored`.
    #[test]
    #[ignore = "touches the real OS keyring (Windows Credential Manager / Secret Service)"]
    fn os_keyring_round_trip() {
        let kek = KeyringKek::new(Uuid::new_v4());
        kek.provision().expect("provision");
        let dek = Dek::generate().expect("dek");
        let wrapped = kek.wrap_dek(&dek, kek.vault_id()).expect("wrap");
        let unwrapped = kek.unwrap_dek(&wrapped).expect("unwrap");
        kek.retire().expect("retire");
        assert!(unwrapped.same_as(&dek));
    }
}
