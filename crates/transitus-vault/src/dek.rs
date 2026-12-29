use serde::{Deserialize, Serialize};
use transitus_core::logging::Secret;
use uuid::Uuid;

use crate::error::{Result, VaultError};
use crate::header::{Header, Purpose, Sealed};
use crate::kek::{KekProvider, Slot};
use crate::key::KeyMaterial;

/// The random 256-bit data-encryption key every vault entry is encrypted under. It is never
/// persisted in the clear, never `Clone`/`Serialize`, redacts in `Debug`, lives in locked
/// memory and is zeroized on drop. Only [`KekProvider`]s in this crate can wrap or unwrap it.
#[derive(Debug)]
pub struct Dek(Secret<KeyMaterial>);

impl Dek {
    pub(crate) fn generate() -> Result<Self> {
        KeyMaterial::random().map(|key| Self(Secret::new(key)))
    }

    pub(crate) fn key(&self) -> &KeyMaterial {
        self.0.expose_secret()
    }

    pub(crate) fn same_as(&self, other: &Dek) -> bool {
        self.key().ct_eq(other.key())
    }

    /// A second copy in locked memory of its own, zeroized on its own drop. Not `Clone`, so
    /// that no copy is made by accident.
    pub(crate) fn copy(&self) -> Result<Self> {
        KeyMaterial::fill_with(|copy| {
            copy.copy_from_slice(self.key().as_bytes());
            Ok(())
        })
        .map(|key| Self(Secret::new(key)))
    }
}

/// `(current, pending)` DEK ids of a vault file or an unlocked vault.
pub(crate) type KeyIds = (Option<Uuid>, Option<Uuid>);

/// The DEKs of an unlocked vault: the current one and, while a rotation is unfinished, the
/// one it moves to. Each carries its id from the vault file (`None` for a vault's original
/// DEK), so a process can tell that another one rotated the key under it. Dropping the ring
/// or replacing a key zeroizes it.
pub(crate) struct DekRing {
    current: Dek,
    current_id: Option<Uuid>,
    pending: Option<(Uuid, Dek)>,
}

impl DekRing {
    pub(crate) fn new(
        current: Dek,
        current_id: Option<Uuid>,
        pending: Option<(Uuid, Dek)>,
    ) -> Self {
        Self {
            current,
            current_id,
            pending,
        }
    }

    pub(crate) fn current(&self) -> &Dek {
        &self.current
    }

    pub(crate) fn pending(&self) -> Option<(Uuid, &Dek)> {
        self.pending.as_ref().map(|(id, dek)| (*id, dek))
    }

    /// Compared with the ids in the vault file.
    pub(crate) fn ids(&self) -> KeyIds {
        (self.current_id, self.pending.as_ref().map(|(id, _)| *id))
    }

    /// New ciphertext goes under the pending DEK during a rotation, so the rotation never
    /// has to revisit it.
    pub(crate) fn write_key(&self) -> &Dek {
        self.pending().map_or(&self.current, |(_, dek)| dek)
    }

    /// Every DEK an entry may currently be encrypted under.
    pub(crate) fn read_keys(&self) -> Vec<&Dek> {
        std::iter::once(&self.current)
            .chain(self.pending.as_ref().map(|(_, dek)| dek))
            .collect()
    }

    pub(crate) fn set_pending(&mut self, id: Uuid, dek: Dek) {
        self.pending = Some((id, dek));
    }

    /// Makes the pending DEK current; the old one is zeroized as it is dropped.
    pub(crate) fn commit(&mut self) {
        if let Some((id, dek)) = self.pending.take() {
            self.current = dek;
            self.current_id = Some(id);
        }
    }
}

/// A DEK encrypted under one key-encryption key: header (vault id, slot, KDF parameters and
/// salt when password-derived, nonce) plus ciphertext. Safe to persist.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WrappedDek(Sealed);

impl WrappedDek {
    pub(crate) fn seal(kek: &KeyMaterial, header: &Header, dek: &Dek) -> Result<Self> {
        Sealed::seal(kek, header, dek.key().as_bytes()).map(Self)
    }

    pub(crate) fn header(&self) -> Result<Header> {
        self.0.header()
    }

    /// Opens with `kek`; the header must describe a DEK for `slot`.
    pub(crate) fn open(&self, header: &Header, kek: &KeyMaterial, slot: Slot) -> Result<Dek> {
        if header.purpose != Purpose::Dek(slot) {
            return Err(VaultError::MalformedHeader("not a DEK for this key slot"));
        }
        let plaintext = self.0.open(header, kek)?;
        KeyMaterial::from_slice(&plaintext)
            .map(|key| Dek(Secret::new(key)))
            .ok_or(VaultError::MalformedHeader(
                "wrapped DEK has the wrong length",
            ))
    }

    pub(crate) fn vault_id(&self) -> Result<Uuid> {
        Ok(self.header()?.subject)
    }

    #[cfg(test)]
    pub(crate) fn sealed_mut(&mut self) -> &mut Sealed {
        &mut self.0
    }
}

/// Re-wraps a DEK from `old` to `new` - the only thing a KEK-source switch (master password
/// to keyring or back) ever does. The DEK and so every entry encrypted under it are
/// untouched. The new wrap is unwrapped again and compared with the original DEK before it
/// is returned, so a broken new provider can never produce an unopenable vault.
pub fn rewrap(
    old: &dyn KekProvider,
    new: &dyn KekProvider,
    wrapped: &WrappedDek,
) -> Result<WrappedDek> {
    rewrap_verified(old, new, wrapped).map(|(rewrapped, _)| rewrapped)
}

pub(crate) fn rewrap_verified(
    old: &dyn KekProvider,
    new: &dyn KekProvider,
    wrapped: &WrappedDek,
) -> Result<(WrappedDek, Dek)> {
    let vault_id = wrapped.vault_id()?;
    let dek = old.unwrap_dek(wrapped)?;
    let rewrapped = new.wrap_dek(&dek, vault_id)?;
    let check = new.unwrap_dek(&rewrapped)?;
    if !check.same_as(&dek) {
        return Err(VaultError::RewrapMismatch);
    }
    Ok((rewrapped, dek))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{memory_keyring_kek, password_kek};

    /// Core KEK-switch invariant: the DEK bytes are identical before and after re-wrapping
    /// from a master-password KEK to a (mock-backed) keyring KEK, and back.
    #[test]
    fn rewrap_preserves_dek_bytes_across_kek_sources() {
        let vault_id = Uuid::new_v4();
        let password = password_kek("hunter2");
        let keyring = memory_keyring_kek(vault_id);
        keyring.provision().expect("provision");
        let dek = Dek::generate().expect("dek");
        let original = *dek.key().as_bytes();

        let under_password = password.wrap_dek(&dek, vault_id).expect("wrap");
        let under_keyring = rewrap(&password, &keyring, &under_password).expect("rewrap");
        let back_to_password = rewrap(&keyring, &password, &under_keyring).expect("rewrap");

        assert_eq!(
            keyring
                .unwrap_dek(&under_keyring)
                .expect("unwrap")
                .key()
                .as_bytes(),
            &original
        );
        assert_eq!(
            password
                .unwrap_dek(&back_to_password)
                .expect("unwrap")
                .key()
                .as_bytes(),
            &original
        );
        assert!(password.unwrap_dek(&under_keyring).is_err());
    }

    #[test]
    fn rewrap_with_wrong_old_provider_fails_without_producing_a_wrap() {
        let vault_id = Uuid::new_v4();
        let wrapped = password_kek("right")
            .wrap_dek(&Dek::generate().expect("dek"), vault_id)
            .expect("wrap");
        let keyring = memory_keyring_kek(vault_id);
        keyring.provision().expect("provision");

        let result = rewrap(&password_kek("wrong"), &keyring, &wrapped);

        assert!(matches!(result, Err(VaultError::Decrypt)));
    }
}
