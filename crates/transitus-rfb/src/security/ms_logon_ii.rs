//! UltraVNC "MS-Logon II" (security type 113): a username and password sent under a key from a
//! 64-bit Diffie-Hellman exchange. The rfbproto registry does not document it; the wire format
//! follows LibVNC's client (`HandleUltraMSLogonIIAuth` in `rfbclient.c`, `rfbEncryptBytes2` in
//! `vncauth.c`, `encrypt_rfbdes` in `crypto_openssl.c`), which interoperates with UltraVNC.
//!
//! 1. Server: generator, prime and server public value, each 8 bytes big-endian.
//! 2. Client: DH with a random private exponent; the 8-byte shared secret (big-endian, left
//!    padded) is the DES key, bit-reversed per byte like VNC authentication.
//! 3. Client sends its public value (8 bytes), then the username (256 bytes) and the password
//!    (64 bytes), each NUL-padded and encrypted by [`encrypt_bytes`].
//!
//! LEGACY COMPATIBILITY ONLY: a 64-bit group and DES protect the credentials against nobody
//! who records the handshake (UltraVNC's own advisory CVE-2026-7830), and nothing authenticates
//! the server. The type is classified weak; prefer VeNCrypt or an SSH tunnel.

use des::Des;
use des::cipher::{Array, BlockCipherEncrypt, KeyInit};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use super::SecurityType;
use super::credentials::Credentials;
use super::vnc_auth::vnc_auth_key;
use crate::error::RfbError;

/// Wire value of the UltraVNC MS-Logon II security type.
pub const MS_LOGON_II_ID: u8 = 113;
/// Size of the username field on the wire, including its NUL padding.
pub const USERNAME_FIELD: usize = 256;
/// Size of the password field on the wire, including its NUL padding.
pub const PASSWORD_FIELD: usize = 64;
/// Smallest accepted prime; anything smaller offers no exchange at all.
const MIN_PRIME: u64 = 1 << 16;

/// Registry metadata for MS-Logon II: weak (credentials-only protection, legacy crypto).
#[derive(Debug, Clone, Copy, Default)]
pub struct MsLogonIiSecurity;

impl SecurityType for MsLogonIiSecurity {
    fn id(&self) -> u8 {
        MS_LOGON_II_ID
    }

    fn name(&self) -> &'static str {
        "UltraVNC MS-Logon II"
    }

    fn is_weak(&self) -> bool {
        true
    }

    fn preference(&self) -> u8 {
        25
    }
}

/// The server's Diffie-Hellman parameters, validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsLogonIiParams {
    generator: u64,
    prime: u64,
    server_public: u64,
}

impl MsLogonIiParams {
    pub async fn read<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Self, RfbError> {
        let generator = stream.read_u64().await?;
        let prime = stream.read_u64().await?;
        let server_public = stream.read_u64().await?;
        Self::new(generator, prime, server_public)
    }

    pub fn new(generator: u64, prime: u64, server_public: u64) -> Result<Self, RfbError> {
        if prime < MIN_PRIME || prime.is_multiple_of(2) {
            return Err(failed(
                "prime is not an odd number of at least 17 bits".into(),
            ));
        }
        let upper = prime - 2;
        if !(2..=upper).contains(&generator) {
            return Err(failed("generator is out of range".into()));
        }
        if !(2..=upper).contains(&server_public) {
            return Err(failed("server public value is out of range".into()));
        }
        Ok(Self {
            generator,
            prime,
            server_public,
        })
    }

    /// A private exponent in `2..prime - 1` from 64 random bits.
    pub fn private_from(&self, random: u64) -> u64 {
        random % (self.prime - 3) + 2
    }

    /// DH with the given private exponent: (client public value, shared secret as the 8-byte
    /// big-endian DES key material).
    pub fn agree(&self, private: u64) -> Result<(u64, Zeroizing<[u8; 8]>), RfbError> {
        let public = mod_pow(self.generator, private, self.prime);
        let shared = mod_pow(self.server_public, private, self.prime);
        if shared <= 1 || shared == self.prime - 1 {
            return Err(failed("degenerate shared secret".into()));
        }
        Ok((public, Zeroizing::new(shared.to_be_bytes())))
    }
}

fn failed(why: String) -> RfbError {
    RfbError::SecurityHandshakeFailed(format!("UltraVNC MS-Logon II: {why}"))
}

/// `base ^ exponent mod modulus`; the 128-bit intermediate cannot overflow for 64-bit operands.
fn mod_pow(base: u64, mut exponent: u64, modulus: u64) -> u64 {
    let modulus = u128::from(modulus);
    let mut base = u128::from(base) % modulus;
    let mut result = 1u128;
    while exponent > 0 {
        if exponent & 1 == 1 {
            result = result * base % modulus;
        }
        base = base * base % modulus;
        exponent >>= 1;
    }
    result as u64
}

/// UltraVNC's chained DES (`rfbEncryptBytes2`): the first block is XORed with the key, each
/// later block with the ciphertext before it, and every block is a single DES-ECB block under
/// the bit-reversed key. `data` is encrypted in place; its length is a multiple of 8.
pub fn encrypt_bytes(data: &mut [u8], key: &[u8; 8]) {
    debug_assert_eq!(data.len() % 8, 0);
    let cipher = Des::new(&vnc_auth_key(key).into());
    let mut previous = *key;
    for chunk in data.as_chunks_mut::<8>().0 {
        for (byte, mask) in chunk.iter_mut().zip(previous) {
            *byte ^= mask;
        }
        let mut block = Array::from(*chunk);
        cipher.encrypt_block(&mut block);
        *chunk = block.into();
        previous = *chunk;
    }
}

/// A NUL-padded field of `N` bytes holding `value`, which must leave room for the NUL.
fn field<const N: usize>(value: &[u8], what: &str) -> Result<Zeroizing<[u8; N]>, RfbError> {
    if value.len() >= N {
        return Err(RfbError::Authentication(format!(
            "UltraVNC MS-Logon II {what} is limited to {} bytes",
            N - 1
        )));
    }
    let mut out = Zeroizing::new([0u8; N]);
    out[..value.len()].copy_from_slice(value);
    Ok(out)
}

/// Runs the MS-Logon II exchange after the type was selected; the caller reads `SecurityResult`.
pub(crate) async fn negotiate<S>(stream: &mut S, credentials: &Credentials) -> Result<(), RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let missing =
        || RfbError::Authentication("UltraVNC MS-Logon II requires username and password".into());
    let username = credentials.username().ok_or_else(missing)?.as_bytes();
    let password = credentials.password().ok_or_else(missing)?;
    let mut username = field::<USERNAME_FIELD>(username, "username")?;
    let mut password = field::<PASSWORD_FIELD>(password, "password")?;

    let params = MsLogonIiParams::read(stream).await?;
    let private = Zeroizing::new(params.private_from(rand::rng().next_u64()));
    let (public, key) = params.agree(*private)?;
    encrypt_bytes(&mut *username, &key);
    encrypt_bytes(&mut *password, &key);

    stream.write_all(&public.to_be_bytes()).await?;
    stream.write_all(&*username).await?;
    stream.write_all(&*password).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigUint;

    /// The 64-bit prime 2^64 - 59, the largest below 2^64.
    const PRIME: u64 = u64::MAX - 58;

    fn decrypt_bytes(data: &mut [u8], key: &[u8; 8]) {
        use des::cipher::BlockCipherDecrypt;
        let cipher = Des::new(&vnc_auth_key(key).into());
        let mut chain = [*key; 1].to_vec();
        chain.extend(
            data.chunks(8)
                .map(|chunk| <[u8; 8]>::try_from(chunk).unwrap()),
        );
        for (index, chunk) in data.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let mut block = Array::from(*chunk);
            cipher.decrypt_block(&mut block);
            *chunk = block.into();
            for (byte, mask) in chunk.iter_mut().zip(chain[index]) {
                *byte ^= mask;
            }
        }
    }

    #[test]
    fn mod_pow_matches_big_integer_arithmetic() {
        for (base, exponent) in [
            (2u64, 0x1234_5678_9abc_def0u64),
            (u64::MAX - 100, u64::MAX - 7),
            (3, 1),
            (5, 0),
        ] {
            let expected =
                BigUint::from(base).modpow(&BigUint::from(exponent), &BigUint::from(PRIME));
            assert_eq!(BigUint::from(mod_pow(base, exponent, PRIME)), expected);
        }
    }

    /// The first block is `DES(key-reversed, plain ^ key)` and each next one chains on the
    /// ciphertext before it - checked block by block against the DES primitive.
    #[test]
    fn encryption_chains_on_the_key_and_the_previous_ciphertext() {
        let key = [0x13, 0x57, 0x9b, 0xdf, 0x02, 0x46, 0x8a, 0xce];
        let plain = *b"alice\0\0\0bob\0\0\0\0\0";
        let mut data = plain;
        encrypt_bytes(&mut data, &key);

        let cipher = Des::new(&vnc_auth_key(&key).into());
        let mut first: [u8; 8] = plain[..8].try_into().unwrap();
        first
            .iter_mut()
            .zip(key)
            .for_each(|(byte, mask)| *byte ^= mask);
        let mut block = Array::from(first);
        cipher.encrypt_block(&mut block);
        let first: [u8; 8] = block.into();
        assert_eq!(data[..8], first);

        let mut second: [u8; 8] = plain[8..].try_into().unwrap();
        second
            .iter_mut()
            .zip(first)
            .for_each(|(byte, mask)| *byte ^= mask);
        let mut block = Array::from(second);
        cipher.encrypt_block(&mut block);
        assert_eq!(data[8..], <[u8; 8]>::from(block));

        decrypt_bytes(&mut data, &key);
        assert_eq!(data, plain);
    }

    #[test]
    fn agreement_gives_both_sides_the_same_key() {
        let server_private = 0x0123_4567_89ab_cdefu64;
        let server_public = mod_pow(5, server_private, PRIME);
        let params = MsLogonIiParams::new(5, PRIME, server_public).unwrap();
        let (public, key) = params.agree(0x0fed_cba9_8765_4321).unwrap();
        assert_eq!(*key, mod_pow(public, server_private, PRIME).to_be_bytes());
    }

    #[test]
    fn private_exponents_stay_inside_the_group() {
        let params = MsLogonIiParams::new(5, PRIME, 7).unwrap();
        for random in [0, 1, PRIME - 4, PRIME - 3, PRIME, u64::MAX] {
            let private = params.private_from(random);
            assert!((2..PRIME - 1).contains(&private), "{random}");
        }
    }

    /// The full exchange against a synthetic server that derives the key from its side of
    /// the agreement and decrypts what the client sent.
    #[tokio::test]
    async fn the_exchange_against_a_synthetic_server_delivers_the_credentials() {
        let (mut server, mut client) = tokio::io::duplex(4096);
        let server_private = 0xdead_beef_cafe_f00du64;
        let server_task = tokio::spawn(async move {
            server.write_u64(5).await.unwrap();
            server.write_u64(PRIME).await.unwrap();
            server
                .write_u64(mod_pow(5, server_private, PRIME))
                .await
                .unwrap();
            let client_public = server.read_u64().await.unwrap();
            let mut username = [0u8; USERNAME_FIELD];
            let mut password = [0u8; PASSWORD_FIELD];
            server.read_exact(&mut username).await.unwrap();
            server.read_exact(&mut password).await.unwrap();
            let key = mod_pow(client_public, server_private, PRIME).to_be_bytes();
            decrypt_bytes(&mut username, &key);
            decrypt_bytes(&mut password, &key);
            (username, password)
        });
        let credentials = Credentials::new()
            .with_username("EXAMPLE\\alice")
            .with_password("s3cret");
        negotiate(&mut client, &credentials).await.unwrap();
        let (username, password) = server_task.await.unwrap();
        assert_eq!(&username[..14], b"EXAMPLE\\alice\0");
        assert!(username[13..].iter().all(|byte| *byte == 0));
        assert_eq!(&password[..7], b"s3cret\0");
        assert!(password[6..].iter().all(|byte| *byte == 0));
    }

    #[tokio::test]
    async fn credentials_that_do_not_fit_are_refused_before_anything_is_read() {
        let mut nothing: &[u8] = &[];
        for credentials in [
            Credentials::new().with_password("pw"),
            Credentials::new().with_username("alice"),
            Credentials::new()
                .with_username("x".repeat(USERNAME_FIELD))
                .with_password("pw"),
            Credentials::new()
                .with_username("alice")
                .with_password("y".repeat(PASSWORD_FIELD)),
        ] {
            assert!(matches!(
                negotiate(
                    &mut tokio::io::join(&mut nothing, tokio::io::sink()),
                    &credentials
                )
                .await,
                Err(RfbError::Authentication(_))
            ));
        }
        let longest = Credentials::new()
            .with_username("x".repeat(USERNAME_FIELD - 1))
            .with_password("y".repeat(PASSWORD_FIELD - 1));
        assert!(field::<USERNAME_FIELD>(longest.username().unwrap().as_bytes(), "u").is_ok());
        assert!(field::<PASSWORD_FIELD>(longest.password().unwrap(), "p").is_ok());
    }

    #[test]
    fn hostile_parameters_are_rejected() {
        let public = mod_pow(5, 99, PRIME);
        assert!(MsLogonIiParams::new(5, PRIME, public).is_ok());
        // An even or tiny prime, generators 0, 1 and p - 1, and server values 0, 1 and p - 1.
        assert!(MsLogonIiParams::new(5, PRIME - 1, public).is_err());
        assert!(MsLogonIiParams::new(2, 23, 5).is_err());
        for generator in [0, 1, PRIME - 1, PRIME] {
            assert!(MsLogonIiParams::new(generator, PRIME, public).is_err());
        }
        for value in [0, 1, PRIME - 1, PRIME] {
            assert!(MsLogonIiParams::new(5, PRIME, value).is_err());
        }
    }
}
