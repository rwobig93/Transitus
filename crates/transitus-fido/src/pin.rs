//! PIN token and `pinUvAuthParam` for CTAP2 requests the caller builds itself.
//!
//! The token comes from ctap-hid-fido2 (`getPinToken`: ECDH P-256 key agreement, AES-256-CBC
//! PIN hash, PIN/UV auth protocol 1), opened on the same device path before the CTAPHID
//! channel of the caller is opened, so the two never hold the device at once. The
//! `pinUvAuthParam` over a client data hash is computed here, because ctap-hid-fido2 only
//! offers it through request builders that hash the challenge themselves.

use ctap_hid_fido2::{FidoKeyHid, HidParam, LibCfg};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::FidoError;

/// The PIN/UV auth protocol the token belongs to.
pub const PIN_UV_AUTH_PROTOCOL: u8 = 1;

/// A PIN token of the authenticator at one device path.
pub struct PinToken {
    key: Zeroizing<Vec<u8>>,
}

impl PinToken {
    /// A token from its raw bytes.
    pub fn from_bytes(key: Vec<u8>) -> Self {
        Self {
            key: Zeroizing::new(key),
        }
    }

    /// Exchanges `pin` for a token with the authenticator at `path`. Blocking.
    pub fn obtain(path: &str, pin: &str) -> Result<Self, FidoError> {
        let mut config = LibCfg::init();
        config.enable_log = false;
        config.enable_keep_alive_msg = false;
        config.keep_alive_msg = String::new();
        let device = FidoKeyHid::new(&[HidParam::Path(path.to_owned())], &config)
            .map_err(|err| FidoError::from_message(&err.to_string()))?;
        let mut token = device
            .get_pin_token(pin)
            .map_err(|err| FidoError::from_message(&err.to_string()))?;
        Ok(Self::from_bytes(std::mem::take(&mut token.key)))
    }

    /// `pinUvAuthParam` for `client_data_hash`: the first 16 bytes of HMAC-SHA-256 under the
    /// token (PIN/UV auth protocol 1).
    pub fn auth_param(&self, client_data_hash: &[u8]) -> Vec<u8> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.key)
            .expect("HMAC accepts keys of any length");
        mac.update(client_data_hash);
        mac.finalize().into_bytes()[..16].to_vec()
    }
}

impl std::fmt::Debug for PinToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PinToken(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?".
    #[test]
    fn the_auth_param_is_the_first_16_bytes_of_hmac_sha256() {
        let token = PinToken::from_bytes(b"Jefe".to_vec());

        let param = token.auth_param(b"what do ya want for nothing?");

        assert_eq!(
            param,
            [
                0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
                0x75, 0xc7
            ]
        );
    }

    #[test]
    fn another_token_or_hash_gives_another_param() {
        let hash = [7u8; 32];
        let first = PinToken::from_bytes(vec![1; 16]).auth_param(&hash);
        assert_ne!(first, PinToken::from_bytes(vec![2; 16]).auth_param(&hash));
        assert_ne!(
            first,
            PinToken::from_bytes(vec![1; 16]).auth_param(&[8u8; 32])
        );
    }
}
