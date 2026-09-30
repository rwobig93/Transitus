//! RFB security type 2: classic VNC Authentication, a DES challenge-response
//! keyed by (a truncated/padded form of) the connection password.
//!
//! RFC 6143 section 7.2.2 specifies the exchange: the server sends a
//! 16-byte random challenge; the client encrypts it (as two independent
//! 8-byte ECB blocks) with a DES key derived from the password and returns
//! the 16-byte result. The non-obvious detail - present in every real-world
//! implementation, including the historical AT&T/RealVNC `vncauth.c` and
//! every open-source client since, but easy to miss reading the RFC prose
//! alone - is that the password bytes used as the DES key have the bit
//! order of *each byte* reversed before use as the key.

use des::Des;
use des::cipher::{Array, BlockCipherEncrypt, KeyInit};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::SecurityType;
use crate::error::RfbError;

/// Wire value of the VNC Authentication security type (RFC 6143 section
/// 7.2.2).
pub const VNC_AUTH_ID: u8 = 2;

/// RFB security type 2: VNC Authentication (DES). No transport
/// confidentiality - see [`SecurityType::is_weak`].
#[derive(Debug, Clone, Copy, Default)]
pub struct VncAuthSecurity;

impl SecurityType for VncAuthSecurity {
    fn id(&self) -> u8 {
        VNC_AUTH_ID
    }

    fn name(&self) -> &'static str {
        "VNC Authentication"
    }

    fn is_weak(&self) -> bool {
        true
    }

    fn preference(&self) -> u8 {
        20
    }
}

/// Reverses the bit order of a single byte (RFB's DES key quirk).
const fn reverse_bits(byte: u8) -> u8 {
    let mut result = 0u8;
    let mut i = 0;
    while i < 8 {
        result |= ((byte >> i) & 1) << (7 - i);
        i += 1;
    }
    result
}

/// Derives the 8-byte DES key RFB uses from a connection password: the
/// password is truncated to 8 bytes (or zero-padded if shorter - RFC 6143
/// allows shorter passwords and pads with null bytes), then each byte's
/// bits are reversed.
pub fn vnc_auth_key(password: &[u8]) -> [u8; 8] {
    let mut padded = [0u8; 8];
    let len = password.len().min(8);
    padded[..len].copy_from_slice(&password[..len]);

    let mut key = [0u8; 8];
    for (dst, src) in key.iter_mut().zip(padded.iter()) {
        *dst = reverse_bits(*src);
    }
    key
}

fn encrypt_block(cipher: &Des, input: &[u8]) -> [u8; 8] {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(input);
    let mut block: Array<u8, _> = buf.into();
    cipher.encrypt_block(&mut block);
    block.into()
}

/// Computes the 16-byte VNC-auth response for a 16-byte server challenge:
/// two independent DES-ECB blocks, each encrypted with the same
/// password-derived key (RFC 6143 section 7.2.2).
pub fn vnc_auth_response(password: &[u8], challenge: &[u8; 16]) -> [u8; 16] {
    let key = vnc_auth_key(password);
    let cipher = Des::new(&key.into());

    let mut response = [0u8; 16];
    response[0..8].copy_from_slice(&encrypt_block(&cipher, &challenge[0..8]));
    response[8..16].copy_from_slice(&encrypt_block(&cipher, &challenge[8..16]));
    response
}

/// Runs the VNC-auth challenge-response exchange over `stream`: reads the
/// server's 16-byte challenge and writes back the computed response.
///
/// This does not read the subsequent `SecurityResult` message - whether one
/// follows is version-dependent (RFC 6143 Appendix A.1/A.2), so that is the
/// handshake driver's responsibility, shared across every security type.
pub async fn perform_vnc_auth<S>(stream: &mut S, password: &[u8]) -> Result<(), RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut challenge = [0u8; 16];
    stream.read_exact(&mut challenge).await?;
    let response = vnc_auth_response(password, &challenge);
    stream.write_all(&response).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_bits_is_its_own_inverse_and_matches_a_hand_worked_example() {
        // 0x31 = 0b0011_0001 -> reversed = 0b1000_1100 = 0x8C: the first byte
        // of the worked "password 12345678 -> key bytes 8C 4C CC 2C AC 6C EC
        // 1C" example for RFB's password-bit-reversal quirk, as reproduced
        // in https://miloserdov.org/?p=4833 ("How to crack VNC password
        // from captured traffic").
        assert_eq!(reverse_bits(0x31), 0x8C);
        for byte in 0u8..=255 {
            assert_eq!(reverse_bits(reverse_bits(byte)), byte);
        }
    }

    #[test]
    fn vnc_auth_key_pads_short_passwords_and_truncates_long_ones() {
        // "ab" zero-padded to 8 bytes, then each byte's bits reversed.
        let short = vnc_auth_key(b"ab");
        let padded_ref = vnc_auth_key(b"ab\0\0\0\0\0\0");
        assert_eq!(short, padded_ref);

        // RFC 6143 passwords are effectively 8 characters; anything beyond
        // that is dropped rather than affecting the key.
        let long = vnc_auth_key(b"password123");
        let truncated = vnc_auth_key(b"password");
        assert_eq!(long, truncated);
    }

    /// Cross-checks this crate's `des`-crate wiring against the canonical
    /// DES test vector published in FIPS PUB 46-3's informative examples
    /// (also widely reproduced, e.g. Schneier, "Applied Cryptography", 2nd
    /// ed., section 12.3): key `0x133457799BBCDFF1`, plaintext
    /// `0x0123456789ABCDEF` encrypts to `0x85E813540F0AB405`. This is not
    /// RFB-specific; it only proves the raw DES-ECB block encryption this
    /// module builds on is wired correctly before layering RFB's key
    /// derivation on top.
    #[test]
    fn des_wiring_matches_the_published_fips_46_3_test_vector() {
        let key: [u8; 8] = [0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1];
        let plaintext: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
        let expected: [u8; 8] = [0x85, 0xE8, 0x13, 0x54, 0x0F, 0x0A, 0xB4, 0x05];

        let cipher = Des::new(&key.into());
        let ciphertext = encrypt_block(&cipher, &plaintext);

        assert_eq!(ciphertext, expected);
    }

    /// A full RFB VNC-auth (password, challenge) -> response test vector.
    ///
    /// No publicly published (password, challenge, response) RFB VNC-auth
    /// triple could be located (searched vnc-rs, whitequark/rust-vnc,
    /// vncdotool, TigerVNC/TightVNC sources and common VNC-cracking
    /// write-ups; captured-traffic examples that exist online omit the
    /// password, and password-only worked examples omit a matching
    /// challenge/response). This vector is therefore independently
    /// computed rather than sourced, per this item's brief:
    ///
    /// Computed with Python's `cryptography` library (OpenSSL-backed, a
    /// different implementation than this crate's RustCrypto `des`), using
    /// `TripleDES(key, key, key)` in ECB mode - mathematically identical to
    /// single-DES encryption, since 3DES-EDE with all three sub-keys equal
    /// reduces to Encrypt-Decrypt(same key)-Encrypt = a single Encrypt. The
    /// derivation script first re-verified that primitive against the same
    /// FIPS 46-3 vector asserted above (bit-for-bit match) before deriving
    /// this RFB vector, so the cross-check and this crate's own
    /// `des_wiring_matches_the_published_fips_46_3_test_vector` test both
    /// anchor to the same published DES ground truth from two independent
    /// implementations.
    #[test]
    fn vnc_auth_response_matches_an_independently_computed_vector() {
        let password = b"password";
        let challenge: [u8; 16] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10,
        ];
        let expected: [u8; 16] = [
            0xAB, 0xD2, 0x63, 0x95, 0xC6, 0xFB, 0x36, 0xAF, 0x42, 0x13, 0x13, 0x33, 0x96, 0xE3,
            0x81, 0xC4,
        ];

        assert_eq!(vnc_auth_response(password, &challenge), expected);
    }

    #[tokio::test]
    async fn perform_vnc_auth_reads_the_challenge_and_writes_the_computed_response() {
        let (mut server, mut client) = tokio::io::duplex(64);
        let challenge: [u8; 16] = [0x11; 16];
        server.write_all(&challenge).await.unwrap();

        perform_vnc_auth(&mut client, b"secret42").await.unwrap();

        let mut sent = [0u8; 16];
        server.read_exact(&mut sent).await.unwrap();
        assert_eq!(sent, vnc_auth_response(b"secret42", &challenge));
    }

    #[tokio::test]
    async fn perform_vnc_auth_returns_an_error_instead_of_panicking_on_a_truncated_challenge() {
        let (mut server, mut client) = tokio::io::duplex(64);
        // Only 4 of the required 16 challenge bytes, then the server closes.
        server.write_all(&[0u8; 4]).await.unwrap();
        drop(server);

        let result = perform_vnc_auth(&mut client, b"secret42").await;
        assert!(matches!(result, Err(RfbError::Io(_))));
    }
}
