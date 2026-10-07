//! Passphrase sealing for files outside the vault (the native export). It reuses the vault's
//! Argon2id derivation, XChaCha20-Poly1305 and locked key memory; the caller owns the file
//! layout and passes its header as associated data.

use zeroize::Zeroizing;

use crate::aead;
use crate::error::{Result, VaultError};
use crate::kdf::KdfParams;
use crate::key::KeyMaterial;

pub use crate::aead::{NONCE_LEN, random_nonce};
pub use crate::kdf::SALT_LEN;

/// A fresh random Argon2id salt.
pub fn random_salt() -> Result<[u8; SALT_LEN]> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|_| VaultError::Rng)?;
    Ok(salt)
}

/// A key derived from a passphrase, held in locked memory and zeroized on drop. It never
/// implements `Debug`, `Clone` or `Serialize`.
pub struct SealingKey(KeyMaterial);

impl SealingKey {
    /// Derives the key with Argon2id; `params` outside [`KdfParams::validate`] bounds fail
    /// with [`VaultError::MalformedHeader`] before any work is done.
    pub fn derive(params: &KdfParams, passphrase: &[u8], salt: &[u8; SALT_LEN]) -> Result<Self> {
        params.derive(passphrase, salt).map(Self)
    }

    /// Encrypts `msg`, authenticating `aad`. Never reuse a nonce under one key.
    pub fn seal(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        aead::seal(&self.0, nonce, aad, msg)
    }

    /// Authenticates `aad` and `ciphertext` before returning any plaintext; a wrong
    /// passphrase or any tampering is [`VaultError::Decrypt`].
    pub fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        aead::open(&self.0, nonce, aad, ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams {
        m_cost_kib: 8,
        t_cost: 1,
        p_cost: 1,
    };
    const SALT: [u8; SALT_LEN] = [4; SALT_LEN];
    const NONCE: [u8; NONCE_LEN] = [6; NONCE_LEN];

    fn key(passphrase: &[u8]) -> SealingKey {
        SealingKey::derive(&FAST, passphrase, &SALT).expect("derive")
    }

    #[test]
    fn a_sealed_message_opens_only_with_the_same_passphrase_aad_and_nonce() {
        let sealed = key(b"pw").seal(&NONCE, b"header", b"secret").expect("seal");

        let opened = key(b"pw").open(&NONCE, b"header", &sealed).expect("open");
        assert_eq!(opened.as_slice(), b"secret");

        for (name, result) in [
            ("passphrase", key(b"px").open(&NONCE, b"header", &sealed)),
            ("aad", key(b"pw").open(&NONCE, b"headeR", &sealed)),
            (
                "nonce",
                key(b"pw").open(&[7; NONCE_LEN], b"header", &sealed),
            ),
        ] {
            assert!(matches!(result, Err(VaultError::Decrypt)), "{name}");
        }
        let mut flipped = sealed;
        flipped[0] ^= 1;
        assert!(matches!(
            key(b"pw").open(&NONCE, b"header", &flipped),
            Err(VaultError::Decrypt)
        ));
    }

    #[test]
    fn derivation_matches_the_vault_kdf() {
        let sealing = key(b"pw");
        let direct = FAST.derive(b"pw", &SALT).expect("derive");
        assert!(sealing.0.ct_eq(&direct));
    }

    #[test]
    fn out_of_bounds_params_are_rejected_before_deriving() {
        let hostile = KdfParams {
            m_cost_kib: u32::MAX,
            ..FAST
        };
        assert!(matches!(
            SealingKey::derive(&hostile, b"pw", &SALT),
            Err(VaultError::MalformedHeader(_))
        ));
    }

    #[test]
    fn random_values_are_fresh() {
        assert_ne!(random_salt().expect("salt"), random_salt().expect("salt"));
        assert_ne!(
            random_nonce().expect("nonce"),
            random_nonce().expect("nonce")
        );
    }
}
