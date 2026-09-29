use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};
use crate::key::KeyMaterial;

/// XChaCha20-Poly1305's 192-bit nonce: large enough that a fresh random nonce per message is
/// safe for the life of the vault, unlike AES-GCM's 96-bit nonce.
pub(crate) const NONCE_LEN: usize = 24;

pub(crate) fn random_nonce() -> Result<[u8; NONCE_LEN]> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| VaultError::Rng)?;
    Ok(nonce)
}

fn cipher(key: &KeyMaterial) -> XChaCha20Poly1305 {
    // The cipher zeroizes its own key copy on drop (`zeroize` feature).
    XChaCha20Poly1305::new(key.as_bytes().into())
}

pub(crate) fn seal(
    key: &KeyMaterial,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    cipher(key)
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::Encrypt)
}

/// Authenticates `aad` and `ciphertext` before returning any plaintext; a wrong key or any
/// tampering yields [`VaultError::Decrypt`], never partial or wrong plaintext.
pub(crate) fn open(
    key: &KeyMaterial,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    cipher(key)
        .decrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| VaultError::Decrypt)
}
