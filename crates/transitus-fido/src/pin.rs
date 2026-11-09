//! PIN tokens and `pinUvAuthParam` for CTAP2 requests the caller builds itself.
//!
//! Two ways to a token, both PIN/UV auth protocol 1 (ECDH P-256 key agreement, AES-256-CBC with
//! a zero IV, CTAP 2.1 section 6.5.6):
//!
//! - [`PinToken::obtain`] through ctap-hid-fido2 (`getPinToken`), opened on the same HID path
//!   before the caller's CTAPHID channel is opened, so the two never hold the device at once;
//! - [`ClientPin`] over any [`CtapChannel`] (HID or NFC), which can also ask for the token
//!   permissions CTAP 2.1 requires for credential management
//!   (`getPinUvAuthTokenUsingPinWithPermissions`).
//!
//! The `pinUvAuthParam` over a message is computed here, because ctap-hid-fido2 only offers it
//! through request builders that hash the challenge themselves.

use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use ciborium::value::Value;
use ctap_hid_fido2::{FidoKeyHid, HidParam, LibCfg};
use hmac::{Hmac, KeyInit, Mac};
use ring::agreement::{self, ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey};
use ring::rand::SystemRandom;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::FidoError;
use crate::ctap::{CborMap, CtapChannel, Limits, command, int, request};

/// The PIN/UV auth protocol the token belongs to.
pub const PIN_UV_AUTH_PROTOCOL: u8 = 1;

/// `authenticatorClientPIN` subcommands (CTAP 2.1, section 6.5.5).
mod subcommand {
    pub const GET_PIN_RETRIES: i64 = 0x01;
    pub const GET_KEY_AGREEMENT: i64 = 0x02;
    pub const GET_PIN_TOKEN: i64 = 0x05;
    pub const GET_TOKEN_USING_PIN_WITH_PERMISSIONS: i64 = 0x09;
}

/// `pinUvAuthToken` permissions (CTAP 2.1, section 6.5.5.7).
pub mod permission {
    pub const MAKE_CREDENTIAL: u8 = 0x01;
    pub const GET_ASSERTION: u8 = 0x02;
    pub const CREDENTIAL_MANAGEMENT: u8 = 0x04;
}

/// A PIN token of one authenticator.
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

    /// Exchanges `pin` for a token with the authenticator at the HID `path`. Blocking.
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

    /// `pinUvAuthParam` over `message` (a client data hash, or a subcommand and its parameters):
    /// the first 16 bytes of HMAC-SHA-256 under the token (PIN/UV auth protocol 1).
    pub fn auth_param(&self, message: &[u8]) -> Vec<u8> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.key)
            .expect("HMAC accepts keys of any length");
        mac.update(message);
        mac.finalize().into_bytes()[..16].to_vec()
    }
}

impl std::fmt::Debug for PinToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PinToken(..)")
    }
}

/// Which token to ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenRequest<'a> {
    /// `getPinToken`: CTAP 2.0's token; a CTAP 2.1 key grants it MakeCredential and
    /// GetAssertion only.
    Default,
    /// `getPinUvAuthTokenUsingPinWithPermissions`, limited to `rp_id` when given.
    Permissions {
        permissions: u8,
        rp_id: Option<&'a str>,
    },
}

/// `authenticatorClientPIN` over any transport (PIN/UV auth protocol 1).
pub struct ClientPin;

impl ClientPin {
    /// The PIN attempts left before the key locks.
    pub fn retries<C: CtapChannel + ?Sized>(
        channel: &mut C,
        limits: Limits<'_>,
    ) -> Result<u32, FidoError> {
        request(
            channel,
            command::CLIENT_PIN,
            vec![
                (int(1), int(i64::from(PIN_UV_AUTH_PROTOCOL))),
                (int(2), int(subcommand::GET_PIN_RETRIES)),
            ],
            limits,
        )?
        .unsigned(3)
        .and_then(|retries| u32::try_from(retries).ok())
        .ok_or_else(|| FidoError::Protocol("getPinRetries named no retries".into()))
    }

    /// Exchanges `pin` for a token: key agreement, then `token_request`. A wrong PIN is
    /// [`FidoError::PinInvalid`].
    pub fn token<C: CtapChannel + ?Sized>(
        channel: &mut C,
        pin: &str,
        token_request: TokenRequest<'_>,
        limits: Limits<'_>,
    ) -> Result<PinToken, FidoError> {
        let mut agreement = request(
            channel,
            command::CLIENT_PIN,
            vec![
                (int(1), int(i64::from(PIN_UV_AUTH_PROTOCOL))),
                (int(2), int(subcommand::GET_KEY_AGREEMENT)),
            ],
            limits,
        )?;
        let peer = agreement
            .take(1)
            .ok_or_else(|| FidoError::Protocol("getKeyAgreement named no key".into()))
            .and_then(CoseP256::from_value)?;
        let shared = SharedSecret::agree(&peer)?;
        let pin_hash = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(pin.as_bytes())));
        let pin_hash_enc = shared.encrypt(&pin_hash[..16])?;

        // Keys in canonical CTAP order (CTAP 2.1, section 8).
        let mut map = vec![
            (int(1), int(i64::from(PIN_UV_AUTH_PROTOCOL))),
            (int(2), int(subcommand::GET_PIN_TOKEN)),
            (int(3), shared.public.to_value()),
            (int(6), Value::Bytes(pin_hash_enc)),
        ];
        if let TokenRequest::Permissions { permissions, rp_id } = token_request {
            map[1].1 = int(subcommand::GET_TOKEN_USING_PIN_WITH_PERMISSIONS);
            map.push((int(9), int(i64::from(permissions))));
            if let Some(rp_id) = rp_id {
                map.push((int(0x0A), Value::Text(rp_id.to_owned())));
            }
        }
        let encrypted = request(channel, command::CLIENT_PIN, map, limits)?
            .bytes(2)
            .ok_or_else(|| FidoError::Protocol("the PIN token answer named no token".into()))?;
        let token = shared.decrypt(&encrypted)?;
        if !matches!(token.len(), 16 | 32) {
            return Err(FidoError::Protocol(format!(
                "a PIN token of {} bytes",
                token.len()
            )));
        }
        Ok(PinToken::from_bytes(token.to_vec()))
    }
}

/// A P-256 public key as COSE_Key (kty EC2, alg ECDH-ES+HKDF-256, crv P-256).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CoseP256 {
    pub(crate) x: [u8; 32],
    pub(crate) y: [u8; 32],
}

impl CoseP256 {
    pub(crate) fn from_value(value: Value) -> Result<Self, FidoError> {
        let invalid = || FidoError::Protocol("an unusable key agreement key".into());
        let mut map = CborMap::from_value(value)?;
        if map.unsigned(1) != Some(2) || map.unsigned(-1) != Some(1) {
            return Err(invalid());
        }
        let x = map.bytes(-2).and_then(|x| x.try_into().ok());
        let y = map.bytes(-3).and_then(|y| y.try_into().ok());
        match (x, y) {
            (Some(x), Some(y)) => Ok(Self { x, y }),
            _ => Err(invalid()),
        }
    }

    pub(crate) fn from_sec1(point: &[u8]) -> Result<Self, FidoError> {
        match point {
            [0x04, rest @ ..] if rest.len() == 64 => Ok(Self {
                x: rest[..32].try_into().expect("32 bytes"),
                y: rest[32..].try_into().expect("32 bytes"),
            }),
            _ => Err(FidoError::Backend("an unexpected P-256 public key".into())),
        }
    }

    pub(crate) fn sec1(&self) -> Vec<u8> {
        let mut point = Vec::with_capacity(65);
        point.push(0x04);
        point.extend_from_slice(&self.x);
        point.extend_from_slice(&self.y);
        point
    }

    pub(crate) fn to_value(&self) -> Value {
        Value::Map(vec![
            (int(1), int(2)),
            (int(3), int(-25)),
            (int(-1), int(1)),
            (int(-2), Value::Bytes(self.x.to_vec())),
            (int(-3), Value::Bytes(self.y.to_vec())),
        ])
    }
}

/// The shared secret of protocol 1 and the platform key that goes with it.
pub(crate) struct SharedSecret {
    pub(crate) public: CoseP256,
    secret: Zeroizing<[u8; 32]>,
}

impl SharedSecret {
    /// `encapsulate(peer)`: a fresh platform key, then SHA-256 of the ECDH x-coordinate.
    pub(crate) fn agree(peer: &CoseP256) -> Result<Self, FidoError> {
        let failed = |what: &str| FidoError::Backend(format!("PIN key agreement failed: {what}"));
        let private = EphemeralPrivateKey::generate(&ECDH_P256, &SystemRandom::new())
            .map_err(|_| failed("no key"))?;
        let public = CoseP256::from_sec1(
            private
                .compute_public_key()
                .map_err(|_| failed("no public key"))?
                .as_ref(),
        )?;
        let secret = agreement::agree_ephemeral(
            private,
            &UnparsedPublicKey::new(&ECDH_P256, peer.sec1()),
            |z| Zeroizing::new(<[u8; 32]>::from(Sha256::digest(z))),
        )
        .map_err(|_| FidoError::Protocol("an unusable key agreement key".into()))?;
        Ok(Self { public, secret })
    }

    #[cfg(test)]
    pub(crate) fn from_parts(public: CoseP256, secret: [u8; 32]) -> Self {
        Self {
            public,
            secret: Zeroizing::new(secret),
        }
    }

    pub(crate) fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, FidoError> {
        let mut buffer = plaintext.to_vec();
        cbc::Encryptor::<aes::Aes256>::new_from_slices(&self.secret[..], &[0u8; 16])
            .map_err(|_| FidoError::Backend("AES-256-CBC key".into()))?
            .encrypt_padded::<NoPadding>(&mut buffer, plaintext.len())
            .map(<[u8]>::to_vec)
            .map_err(|_| FidoError::Backend("AES-256-CBC input is not whole blocks".into()))
    }

    pub(crate) fn decrypt(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, FidoError> {
        let mut buffer = Zeroizing::new(ciphertext.to_vec());
        let plaintext =
            cbc::Decryptor::<aes::Aes256>::new_from_slices(&self.secret[..], &[0u8; 16])
                .map_err(|_| FidoError::Backend("AES-256-CBC key".into()))?
                .decrypt_padded::<NoPadding>(&mut buffer)
                .map_err(|_| {
                    FidoError::Protocol("an encrypted PIN token of partial blocks".into())
                })?
                .to_vec();
        Ok(Zeroizing::new(plaintext))
    }
}

#[cfg(test)]
pub(crate) mod fake {
    //! The authenticator side of protocol 1, for tests that need a real key agreement.

    use super::*;

    /// One `authenticatorClientPIN` peer with a PIN and a token.
    pub struct PinAuthority {
        pub pin: String,
        pub token: Vec<u8>,
        pub retries: u32,
        private: Option<EphemeralPrivateKey>,
        /// The permissions and rpId of every token handed out.
        pub granted: Vec<(Option<u8>, Option<String>)>,
    }

    impl PinAuthority {
        pub fn new(pin: &str, token: &[u8]) -> Self {
            Self {
                pin: pin.to_owned(),
                token: token.to_vec(),
                retries: 8,
                private: None,
                granted: Vec::new(),
            }
        }

        /// The answer to one `authenticatorClientPIN` map: status and response CBOR.
        pub fn answer(&mut self, mut map: CborMap) -> (u8, Vec<u8>) {
            let encode = |entries| crate::ctap::encode(&Value::Map(entries));
            match map.unsigned(2).and_then(|sub| i64::try_from(sub).ok()) {
                Some(subcommand::GET_PIN_RETRIES) => {
                    (0, encode(vec![(int(3), int(i64::from(self.retries)))]))
                }
                Some(subcommand::GET_KEY_AGREEMENT) => {
                    let private = EphemeralPrivateKey::generate(&ECDH_P256, &SystemRandom::new())
                        .expect("key");
                    let public =
                        CoseP256::from_sec1(private.compute_public_key().expect("public").as_ref())
                            .expect("point");
                    self.private = Some(private);
                    (0, encode(vec![(int(1), public.to_value())]))
                }
                Some(
                    sub @ (subcommand::GET_PIN_TOKEN
                    | subcommand::GET_TOKEN_USING_PIN_WITH_PERMISSIONS),
                ) => {
                    let Some(private) = self.private.take() else {
                        return (0x01, Vec::new());
                    };
                    let platform = CoseP256::from_value(map.take(3).expect("key")).expect("cose");
                    let secret = agreement::agree_ephemeral(
                        private,
                        &UnparsedPublicKey::new(&ECDH_P256, platform.sec1()),
                        |z| <[u8; 32]>::from(Sha256::digest(z)),
                    )
                    .expect("agreement");
                    let shared = SharedSecret::from_parts(platform, secret);
                    let sent = shared
                        .decrypt(&map.bytes(6).expect("pinHashEnc"))
                        .expect("hash");
                    if sent[..] != Sha256::digest(self.pin.as_bytes())[..16] {
                        self.retries -= 1;
                        return (0x31, Vec::new());
                    }
                    let (permissions, rp_id) = if sub == subcommand::GET_PIN_TOKEN {
                        (None, None)
                    } else {
                        (
                            map.unsigned(9).and_then(|bits| u8::try_from(bits).ok()),
                            map.take(0x0A).and_then(|rp| rp.into_text().ok()),
                        )
                    };
                    self.granted.push((permissions, rp_id));
                    let encrypted = shared.encrypt(&self.token).expect("token");
                    (0, encode(vec![(int(2), Value::Bytes(encrypted))]))
                }
                _ => (0x01, Vec::new()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::PinAuthority;
    use super::*;
    use crate::ctaphid::{CtapReply, Exchange};

    const PIN: &str = "735190";
    const TOKEN: &[u8] = b"pin-token-fixture-32-bytes-long!";

    /// A key that runs the real protocol through [`PinAuthority`].
    struct PinKey {
        authority: PinAuthority,
        commands: Vec<CborMap>,
    }

    impl PinKey {
        fn new() -> Self {
            Self {
                authority: PinAuthority::new(PIN, TOKEN),
                commands: Vec::new(),
            }
        }
    }

    impl CtapChannel for PinKey {
        fn ctap2(
            &mut self,
            ctap_command: u8,
            cbor: &[u8],
            _exchange: Exchange<'_>,
        ) -> Result<CtapReply, FidoError> {
            assert_eq!(ctap_command, command::CLIENT_PIN);
            self.commands.push(CborMap::decode(cbor)?);
            let (status, data) = self.authority.answer(CborMap::decode(cbor)?);
            Ok(CtapReply { status, data })
        }
    }

    fn limits() -> Limits<'static> {
        Limits {
            timeout: std::time::Duration::from_secs(1),
            cancelled: None,
        }
    }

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

    /// FIPS 197 appendix C.3: one block under the zero IV is plain AES-256.
    #[test]
    fn encryption_is_aes_256_cbc_with_a_zero_iv() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let shared = SharedSecret::from_parts(
            CoseP256 {
                x: [0; 32],
                y: [0; 32],
            },
            key,
        );
        let plaintext = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let ciphertext = shared.encrypt(&plaintext).expect("whole block");
        assert_eq!(
            ciphertext,
            [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
                0x60, 0x89
            ]
        );
        assert_eq!(
            &shared.decrypt(&ciphertext).expect("decrypt")[..],
            plaintext
        );
        assert!(shared.encrypt(&[0; 15]).is_err(), "no padding");
        assert!(shared.decrypt(&[0; 17]).is_err(), "no padding");
    }

    #[test]
    fn the_pin_gives_the_token_through_a_real_key_agreement() {
        let mut key = PinKey::new();
        let token =
            ClientPin::token(&mut key, PIN, TokenRequest::Default, limits()).expect("token");
        assert_eq!(
            token.auth_param(b"m"),
            PinToken::from_bytes(TOKEN.to_vec()).auth_param(b"m")
        );
        assert_eq!(key.authority.granted, [(None, None)]);
        let mut sent = key.commands.remove(1);
        assert_eq!(sent.unsigned(1), Some(1), "protocol 1");
        assert_eq!(sent.unsigned(2), Some(5), "getPinToken");
        assert_eq!(sent.bytes(6).map(|hash| hash.len()), Some(16));
        assert!(sent.take(9).is_none(), "no permissions");
    }

    #[test]
    fn credential_management_asks_for_the_cm_permission_on_one_site() {
        let mut key = PinKey::new();
        ClientPin::token(
            &mut key,
            PIN,
            TokenRequest::Permissions {
                permissions: permission::CREDENTIAL_MANAGEMENT,
                rp_id: Some("example.com"),
            },
            limits(),
        )
        .expect("token");
        assert_eq!(
            key.authority.granted,
            [(Some(0x04), Some("example.com".to_owned()))]
        );
        assert_eq!(key.commands[1].unsigned(2), Some(9));
    }

    #[test]
    fn a_wrong_pin_is_pin_invalid_and_retries_are_read() {
        let mut key = PinKey::new();
        let error = ClientPin::token(&mut key, "000000", TokenRequest::Default, limits())
            .expect_err("wrong");
        assert_eq!(error, FidoError::PinInvalid);
        assert_eq!(ClientPin::retries(&mut key, limits()), Ok(7));
    }

    #[test]
    fn a_key_agreement_key_off_the_curve_is_refused() {
        let off_curve = CoseP256 {
            x: [1; 32],
            y: [2; 32],
        };
        assert!(matches!(
            SharedSecret::agree(&off_curve),
            Err(FidoError::Protocol(_))
        ));
        let not_ec2 = Value::Map(vec![(int(1), int(1)), (int(-1), int(1))]);
        assert!(CoseP256::from_value(not_ec2).is_err());
    }
}
