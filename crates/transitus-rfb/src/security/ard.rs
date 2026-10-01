//! Apple Remote Desktop / "Diffie-Hellman Authentication" (security type 30), for macOS Screen
//! Sharing. Wire format per the rfbproto "Diffie-Hellman Authentication" section; byte-level
//! details (shared secret left-padded to the key size, 63-byte field limit) follow noVNC's
//! `core/rfb.js` `_negotiateARDAuth` and `core/crypto/dh.js`.
//!
//! 1. Server: `u16` generator, `u16` key size, prime and server public value (key size bytes
//!    each, big-endian).
//! 2. Client: DH with a random private exponent; the AES-128 key is the MD5 of the shared
//!    secret ([`legacy_md5_session_key`]).
//! 3. Client sends AES-128-ECB(username[64] || password[64]) (each NUL-terminated, rest random)
//!    followed by its public value (key size bytes).
//!
//! LEGACY COMPATIBILITY ONLY: MD5, unauthenticated ECB and a server-chosen DH group protect
//! only the credentials, never the session, and nothing authenticates the server. The type is
//! ranked below every encrypting type and classified weak; prefer VeNCrypt or an SSH tunnel.

use aes::Aes128;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use md5::{Digest, Md5};
use num_bigint::BigUint;
use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use super::SecurityType;
use super::credentials::Credentials;
use crate::error::RfbError;

/// Wire value of the Apple ARD security type.
pub const ARD_ID: u8 = 30;
/// Smallest accepted DH key size in bytes (1024 bits, what macOS sends; smaller groups are
/// trivially breakable).
pub const MIN_KEY_BYTES: usize = 128;
/// Largest accepted DH key size in bytes (bounds allocation and modular exponentiation cost).
pub const MAX_KEY_BYTES: usize = 512;
/// Each credential field is 64 bytes including the terminating NUL.
pub const MAX_FIELD_LEN: usize = 63;

/// Registry metadata for ARD: weak (credentials-only protection, legacy crypto).
#[derive(Debug, Clone, Copy, Default)]
pub struct ArdSecurity;

impl SecurityType for ArdSecurity {
    fn id(&self) -> u8 {
        ARD_ID
    }

    fn name(&self) -> &'static str {
        "Apple Remote Desktop"
    }

    fn is_weak(&self) -> bool {
        true
    }

    fn preference(&self) -> u8 {
        40
    }
}

/// The server's Diffie-Hellman parameters, validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArdParams {
    generator: BigUint,
    prime: BigUint,
    server_public: BigUint,
    key_len: usize,
}

impl ArdParams {
    /// Reads and validates the parameters, bounding the key size before allocating.
    pub async fn read<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Self, RfbError> {
        let generator = stream.read_u16().await?;
        let key_len = usize::from(stream.read_u16().await?);
        if !(MIN_KEY_BYTES..=MAX_KEY_BYTES).contains(&key_len) {
            return Err(failed(format!(
                "key size {key_len} bytes is outside {MIN_KEY_BYTES}..={MAX_KEY_BYTES}"
            )));
        }
        let mut prime = vec![0u8; key_len];
        let mut server_public = vec![0u8; key_len];
        stream.read_exact(&mut prime).await?;
        stream.read_exact(&mut server_public).await?;
        Self::new(generator, &prime, &server_public)
    }

    pub fn new(generator: u16, prime: &[u8], server_public: &[u8]) -> Result<Self, RfbError> {
        let key_len = prime.len();
        if !(MIN_KEY_BYTES..=MAX_KEY_BYTES).contains(&key_len) || server_public.len() != key_len {
            return Err(failed(format!("key size {key_len} bytes is not accepted")));
        }
        let generator = BigUint::from(generator);
        let prime = BigUint::from_bytes_be(prime);
        let server_public = BigUint::from_bytes_be(server_public);
        let two = BigUint::from(2u8);
        if prime.bits() < 8 * (key_len as u64 - 1) || !prime.bit(0) {
            return Err(failed(
                "prime is not an odd number of the declared size".into(),
            ));
        }
        let upper = &prime - &two;
        if generator < two || generator > upper {
            return Err(failed("generator is out of range".into()));
        }
        if server_public < two || server_public > upper {
            return Err(failed("server public value is out of range".into()));
        }
        Ok(Self {
            generator,
            prime,
            server_public,
            key_len,
        })
    }

    /// DH with the given private exponent: (client public value, shared secret), both
    /// left-padded to the key size.
    pub fn agree(&self, private: &BigUint) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), RfbError> {
        let public = self.generator.modpow(private, &self.prime);
        let shared = self.server_public.modpow(private, &self.prime);
        if shared <= BigUint::from(1u8) || shared == &self.prime - 1u8 {
            return Err(failed("degenerate shared secret".into()));
        }
        Ok((self.pad(&public), Zeroizing::new(self.pad(&shared))))
    }

    fn pad(&self, value: &BigUint) -> Vec<u8> {
        let bytes = value.to_bytes_be();
        let mut out = vec![0u8; self.key_len - bytes.len()];
        out.extend_from_slice(&bytes);
        out
    }
}

fn failed(why: String) -> RfbError {
    RfbError::SecurityHandshakeFailed(format!("Apple ARD: {why}"))
}

/// LEGACY COMPATIBILITY: the AES key ARD derives as MD5(shared secret). MD5 is used nowhere
/// else in Transitus; it exists only so older Apple Screen Sharing servers can be reached.
pub fn legacy_md5_session_key(shared_secret: &[u8]) -> [u8; 16] {
    Md5::digest(shared_secret).into()
}

/// Builds the 128-byte plaintext: username and password, each NUL-terminated in a 64-byte
/// field whose remainder is `filler` (random on the wire). Fields over 63 bytes are refused
/// rather than silently truncated.
pub fn credential_block(
    username: &[u8],
    password: &[u8],
    filler: &[u8; 128],
) -> Result<Zeroizing<[u8; 128]>, RfbError> {
    if username.len() > MAX_FIELD_LEN || password.len() > MAX_FIELD_LEN {
        return Err(RfbError::Authentication(format!(
            "Apple ARD username and password are limited to {MAX_FIELD_LEN} bytes"
        )));
    }
    let mut block = Zeroizing::new(*filler);
    for (offset, field) in [(0, username), (64, password)] {
        block[offset..offset + field.len()].copy_from_slice(field);
        block[offset + field.len()] = 0;
    }
    Ok(block)
}

/// AES-128-ECB over the 128-byte credential block (eight independent blocks).
pub fn encrypt_credentials(key: &[u8; 16], block: &[u8; 128]) -> [u8; 128] {
    let cipher = Aes128::new(&(*key).into());
    let mut out = *block;
    for chunk in out.as_chunks_mut::<16>().0 {
        let mut aes_block = Array::from(*chunk);
        cipher.encrypt_block(&mut aes_block);
        *chunk = aes_block.into();
    }
    out
}

/// Runs the ARD exchange after the type was selected; the caller reads `SecurityResult`.
pub(crate) async fn negotiate<S>(stream: &mut S, credentials: &Credentials) -> Result<(), RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let missing = || RfbError::Authentication("Apple ARD requires username and password".into());
    let username = credentials.username().ok_or_else(missing)?.as_bytes();
    let password = credentials.password().ok_or_else(missing)?;

    let params = ArdParams::read(stream).await?;
    let mut private_bytes = Zeroizing::new(vec![0u8; params.key_len]);
    rand::rng().fill_bytes(&mut private_bytes);
    let private = BigUint::from_bytes_be(&private_bytes);
    let (public, shared) = params.agree(&private)?;

    let mut filler = [0u8; 128];
    rand::rng().fill_bytes(&mut filler);
    let block = credential_block(username, password, &filler)?;
    let key = Zeroizing::new(legacy_md5_session_key(&shared));
    let encrypted = encrypt_credentials(&key, &block);

    stream.write_all(&encrypted).await?;
    stream.write_all(&public).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockCipherDecrypt;

    fn hex(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 2409 section 6.2, Oakley group 2 (1024-bit MODP), generator 2.
    fn oakley_group_2() -> Vec<u8> {
        hex("FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
             29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
             EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
             E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
             EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE65381
             FFFFFFFF FFFFFFFF")
    }

    fn server_side(server_private: &BigUint) -> (Vec<u8>, Vec<u8>) {
        let prime = oakley_group_2();
        let p = BigUint::from_bytes_be(&prime);
        let public = BigUint::from(2u8).modpow(server_private, &p).to_bytes_be();
        let mut padded = vec![0u8; 128 - public.len()];
        padded.extend_from_slice(&public);
        (prime, padded)
    }

    fn decrypt(key: &[u8; 16], data: &[u8; 128]) -> [u8; 128] {
        let cipher = Aes128::new(&(*key).into());
        let mut out = *data;
        for chunk in out.as_chunks_mut::<16>().0 {
            let mut block = Array::from(*chunk);
            cipher.decrypt_block(&mut block);
            *chunk = block.into();
        }
        out
    }

    /// FIPS-197 appendix C.1 AES-128 vector, run through the ECB helper, plus the DH
    /// agreement both sides reach - the default (non-MD5) layers of the exchange.
    #[test]
    fn ard_dh_agreement_and_aes_ecb_credentials_match_known_answers() {
        let key: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let mut block = [0u8; 128];
        block[..16].copy_from_slice(&hex("00112233445566778899aabbccddeeff"));
        let encrypted = encrypt_credentials(&key, &block);
        assert_eq!(encrypted[..16], hex("69c4e0d86a7b0430d8cdb78070b4c55a")[..]);

        let server_private = BigUint::from(0x1234_5678_9abc_def0u64);
        let client_private = BigUint::from(0x0fed_cba9_8765_4321u64);
        let (prime, server_public) = server_side(&server_private);
        let params = ArdParams::new(2, &prime, &server_public).unwrap();
        let (client_public, shared) = params.agree(&client_private).unwrap();
        assert_eq!(client_public.len(), 128);
        assert_eq!(shared.len(), 128);
        let server_shared = BigUint::from_bytes_be(&client_public)
            .modpow(&server_private, &BigUint::from_bytes_be(&prime));
        assert_eq!(BigUint::from_bytes_be(&shared), server_shared);
    }

    /// Legacy compatibility case: MD5 known answers (RFC 1321 appendix A.5).
    #[test]
    fn legacy_compat_md5_session_key_matches_rfc_1321() {
        assert_eq!(
            legacy_md5_session_key(b"").to_vec(),
            hex("d41d8cd98f00b204e9800998ecf8427e")
        );
        assert_eq!(
            legacy_md5_session_key(b"abc").to_vec(),
            hex("900150983cd24fb0d6963f7d28e17f72")
        );
    }

    /// Legacy compatibility case: the full exchange against a synthetic server that derives
    /// the MD5 key from its side of the DH agreement and decrypts the credentials.
    #[tokio::test]
    async fn legacy_compat_ard_exchange_against_a_synthetic_server() {
        let (mut server, mut client) = tokio::io::duplex(4096);
        let server_private = BigUint::from(0xdead_beef_cafe_f00du64);
        let (prime, server_public) = server_side(&server_private);
        let server_task = tokio::spawn(async move {
            server.write_u16(2).await.unwrap();
            server.write_u16(128).await.unwrap();
            server.write_all(&prime).await.unwrap();
            server.write_all(&server_public).await.unwrap();
            let mut encrypted = [0u8; 128];
            server.read_exact(&mut encrypted).await.unwrap();
            let mut client_public = [0u8; 128];
            server.read_exact(&mut client_public).await.unwrap();
            let shared = BigUint::from_bytes_be(&client_public)
                .modpow(&server_private, &BigUint::from_bytes_be(&prime))
                .to_bytes_be();
            let mut padded = vec![0u8; 128 - shared.len()];
            padded.extend_from_slice(&shared);
            decrypt(&legacy_md5_session_key(&padded), &encrypted)
        });
        let credentials = Credentials::new()
            .with_username("alice")
            .with_password("s3cret");
        negotiate(&mut client, &credentials).await.unwrap();
        let plain = server_task.await.unwrap();
        assert_eq!(&plain[..6], b"alice\0");
        assert_eq!(&plain[64..71], b"s3cret\0");
    }

    #[test]
    fn credential_fields_are_nul_terminated_and_bounded() {
        let block = credential_block(b"bob", b"pw", &[0xAA; 128]).unwrap();
        assert_eq!(&block[..4], b"bob\0");
        assert_eq!(block[4], 0xAA);
        assert_eq!(&block[64..67], b"pw\0");
        assert!(credential_block(&[b'x'; 63], &[b'y'; 63], &[0; 128]).is_ok());
        assert!(matches!(
            credential_block(&[b'x'; 64], b"pw", &[0; 128]),
            Err(RfbError::Authentication(_))
        ));
    }

    #[tokio::test]
    async fn hostile_parameters_are_rejected() {
        // Key size outside the accepted range, rejected before allocation.
        for key_len in [0u16, 64, 127, 513, u16::MAX] {
            let mut input: &[u8] = &[0, 2, (key_len >> 8) as u8, key_len as u8];
            assert!(ArdParams::read(&mut input).await.is_err(), "{key_len}");
        }
        let prime = oakley_group_2();
        let (_, server_public) = server_side(&BigUint::from(99u8));
        // Generator 1, server public 1 and p-1, and an even "prime".
        assert!(ArdParams::new(1, &prime, &server_public).is_err());
        let mut one = vec![0u8; 128];
        one[127] = 1;
        assert!(ArdParams::new(2, &prime, &one).is_err());
        let p_minus_1 = (BigUint::from_bytes_be(&prime) - 1u8).to_bytes_be();
        assert_eq!(p_minus_1.len(), 128);
        assert!(ArdParams::new(2, &prime, &p_minus_1).is_err());
        let mut even = prime.clone();
        even[127] &= 0xFE;
        assert!(ArdParams::new(2, &even, &server_public).is_err());
    }
}
