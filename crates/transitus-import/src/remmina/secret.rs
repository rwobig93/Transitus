use std::fmt;

use base64ct::{Base64, Encoding};
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use transitus_core::logging::Secret;
use zeroize::Zeroizing;

use crate::error::{ImportError, Result};

const MAX_PREF_LEN: usize = 1024 * 1024;
const MAX_BASE64_LEN: usize = 4096;
const KEY_LEN: usize = 24;
const IV_LEN: usize = 8;
const SECRET_LEN: usize = KEY_LEN + IV_LEN;
const BLOCK_LEN: usize = 8;
const PREF_GROUP: &str = "remmina_pref";
const PREF_KEY: &str = "secret";

/// The key Remmina encrypts saved passwords with: 32 random bytes stored base64 as `secret=`
/// in the `[remmina_pref]` section of `remmina.pref`. Holding one is the opt-in to password
/// import (see [`super::RemminaImporter::with_password_decryption`]); it is zeroized on drop
/// and never printed.
///
/// Scheme (from Remmina's `remmina_crypt.c`): a password is stored as the base64 of its
/// bytes, zero padded to the next multiple of 8 (always at least one zero byte), encrypted
/// with 3DES-CBC. The key is the first 24 bytes of the secret, the IV the next 8.
pub struct RemminaSecret {
    bytes: Zeroizing<[u8; SECRET_LEN]>,
}

impl fmt::Debug for RemminaSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RemminaSecret(<redacted>)")
    }
}

impl RemminaSecret {
    /// Reads the secret out of the text of a `remmina.pref` file (fuzz target). The caller
    /// owns `bytes` and should zeroize them afterwards.
    pub fn from_pref(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_PREF_LEN {
            return Err(ImportError::TooLarge {
                limit: MAX_PREF_LEN,
            });
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| ImportError::Invalid("remmina.pref is not valid UTF-8 text".into()))?;
        let mut in_group = false;
        let mut found = None;
        for line in text.lines().map(str::trim) {
            if let Some(name) = line.strip_prefix('[') {
                in_group = name.strip_suffix(']') == Some(PREF_GROUP);
            } else if in_group
                && let Some((key, value)) = line.split_once('=')
                && key.trim_end() == PREF_KEY
            {
                if found.is_some() {
                    return Err(ImportError::Invalid(
                        "remmina.pref has more than one `secret`".into(),
                    ));
                }
                found = Some(value.trim_start());
            }
        }
        let value = found.ok_or_else(|| {
            ImportError::Invalid("remmina.pref has no `secret` in `[remmina_pref]`".into())
        })?;
        Self::from_base64(value)
    }

    /// From the base64 text of the `secret` value.
    pub fn from_base64(text: &str) -> Result<Self> {
        let invalid = || ImportError::Invalid("the Remmina secret is not valid".into());
        if text.len() > MAX_BASE64_LEN {
            return Err(invalid());
        }
        let decoded = Zeroizing::new(Base64::decode_vec(text).map_err(|_| invalid())?);
        // Remmina uses the first 32 bytes and rejects anything shorter.
        let head = decoded.get(..SECRET_LEN).ok_or_else(invalid)?;
        let mut bytes = Zeroizing::new([0u8; SECRET_LEN]);
        bytes.copy_from_slice(head);
        Ok(Self { bytes })
    }

    /// The password behind one stored `password=` value, or `None` when it does not decrypt
    /// cleanly (wrong secret, truncated or hand-edited value). The result is a zeroize-on-drop
    /// secret; every intermediate buffer is zeroized as well.
    pub(super) fn decrypt(&self, stored: &str) -> Option<Secret<String>> {
        if stored.len() > MAX_BASE64_LEN {
            return None;
        }
        let mut buffer = Zeroizing::new(Base64::decode_vec(stored).ok()?);
        if buffer.is_empty() || buffer.len() % BLOCK_LEN != 0 {
            return None;
        }
        let (key, iv) = self.bytes.split_at(KEY_LEN);
        cbc::Decryptor::<des::TdesEde3>::new_from_slices(key, iv)
            .ok()?
            .decrypt_padded::<NoPadding>(&mut buffer)
            .ok()?;
        // Remmina always pads with at least one zero byte; anything else is a wrong key.
        let end = buffer.iter().position(|byte| *byte == 0)?;
        if end == 0 || buffer[end..].iter().any(|byte| *byte != 0) {
            return None;
        }
        let text = std::str::from_utf8(&buffer[..end]).ok()?;
        Some(Secret::new(text.to_owned()))
    }
}
