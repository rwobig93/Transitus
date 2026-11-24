//! `authenticatorGetAssertion` (CTAP 2.1, section 6.2) over any [`CtapChannel`], with the client
//! data hash given as is: the caller hashes what it signs (SSH sends `sha256(data)`), and
//! `pinUvAuthParam` is computed over that same hash. `authenticatorGetNextAssertion` (section
//! 6.3) reads the further credentials of an answer that names `numberOfCredentials`.

use ciborium::value::Value;

use crate::FidoError;
use crate::credman::UserEntity;
use crate::ctap::{CborMap, CtapChannel, command, encode, int, text_map};
use crate::ctaphid::Exchange;
use crate::pin::{PIN_UV_AUTH_PROTOCOL, PinToken};

/// The authenticator data every assertion carries: rpIdHash (32), flags (1), signCount (4).
pub const AUTH_DATA_MIN: usize = 37;

/// One `authenticatorGetAssertion` request.
#[derive(Clone, Copy, Debug)]
pub struct GetAssertion<'a> {
    pub rp_id: &'a str,
    /// Sent unchanged as `clientDataHash`.
    pub client_data_hash: &'a [u8],
    /// The credential ids the key may answer with; empty asks for the site's discoverable
    /// credentials.
    pub allow_list: &'a [&'a [u8]],
    /// The `up` option; `false` makes a silent probe that needs no touch.
    pub user_presence: bool,
    /// The `uv` option, left out when `None`.
    pub user_verification: Option<bool>,
    /// Adds `pinUvAuthParam` over the client data hash (PIN/UV auth protocol 1).
    pub pin_token: Option<&'a PinToken>,
}

impl<'a> GetAssertion<'a> {
    /// A request that asks for a touch and nothing else.
    pub fn new(rp_id: &'a str, client_data_hash: &'a [u8]) -> Self {
        Self {
            rp_id,
            client_data_hash,
            allow_list: &[],
            user_presence: true,
            user_verification: None,
            pin_token: None,
        }
    }

    /// The CBOR parameters, keys in canonical CTAP order.
    pub fn encode(&self) -> Vec<u8> {
        let text = |text: &str| Value::Text(text.to_owned());
        let mut map = vec![
            (int(1), text(self.rp_id)),
            (int(2), Value::Bytes(self.client_data_hash.to_vec())),
        ];
        if !self.allow_list.is_empty() {
            let descriptors = self
                .allow_list
                .iter()
                .map(|id| {
                    Value::Map(vec![
                        (text("id"), Value::Bytes(id.to_vec())),
                        (text("type"), text("public-key")),
                    ])
                })
                .collect();
            map.push((int(3), Value::Array(descriptors)));
        }
        let mut options = vec![(text("up"), Value::Bool(self.user_presence))];
        if let Some(uv) = self.user_verification {
            options.push((text("uv"), Value::Bool(uv)));
        }
        map.push((int(5), Value::Map(options)));
        if let Some(token) = self.pin_token {
            map.push((
                int(6),
                Value::Bytes(token.auth_param(self.client_data_hash)),
            ));
            map.push((int(7), int(i64::from(PIN_UV_AUTH_PROTOCOL))));
        }
        encode(&Value::Map(map))
    }

    /// Sends the request; a non-zero status becomes its error ([`FidoError::NoCredential`] when
    /// the key holds none of the credentials).
    pub fn send<C: CtapChannel + ?Sized>(
        &self,
        channel: &mut C,
        exchange: Exchange<'_>,
    ) -> Result<Assertion, FidoError> {
        let data = channel
            .ctap2(command::GET_ASSERTION, &self.encode(), exchange)?
            .into_data()?;
        Assertion::decode(&data)
    }

    /// The next credential of the answer before, while fewer than its `numberOfCredentials`
    /// were read.
    pub fn next<C: CtapChannel + ?Sized>(
        channel: &mut C,
        exchange: Exchange<'_>,
    ) -> Result<Assertion, FidoError> {
        let data = channel
            .ctap2(command::GET_NEXT_ASSERTION, &[], exchange)?
            .into_data()?;
        Assertion::decode(&data)
    }
}

/// One assertion of a key.
#[derive(Clone, PartialEq, Eq)]
pub struct Assertion {
    /// The credential id; a key may leave it out when the allow list named a single one.
    pub credential: Option<Vec<u8>>,
    /// `rpIdHash || flags || signCount`, then any extension data.
    pub auth_data: Vec<u8>,
    pub signature: Vec<u8>,
    /// The user of a discoverable credential.
    pub user: Option<UserEntity>,
    /// How many credentials of the site matched; named in the first answer only, and only
    /// when there are several.
    pub number_of_credentials: Option<u32>,
}

impl Assertion {
    pub fn decode(data: &[u8]) -> Result<Self, FidoError> {
        let invalid = |what: &str| FidoError::Protocol(format!("an assertion {what}"));
        let mut map = CborMap::decode(data)?;
        let auth_data = map
            .bytes(2)
            .filter(|auth_data| auth_data.len() >= AUTH_DATA_MIN)
            .ok_or_else(|| invalid("without complete authenticator data"))?;
        let signature = map.bytes(3).ok_or_else(|| invalid("without a signature"))?;
        let credential = match map.take(1) {
            None => None,
            Some(descriptor) => Some(
                text_map(descriptor)
                    .and_then(|mut descriptor| descriptor.remove("id"))
                    .and_then(|id| id.into_bytes().ok())
                    .ok_or_else(|| invalid("with an unreadable credential"))?,
            ),
        };
        let user = match map.take(4) {
            None => None,
            Some(user) => Some(
                text_map(user)
                    .and_then(UserEntity::from_map)
                    .ok_or_else(|| invalid("with an unreadable user"))?,
            ),
        };
        let number_of_credentials = map
            .unsigned(5)
            .map(|count| u32::try_from(count).unwrap_or(u32::MAX));
        Ok(Self {
            credential,
            auth_data,
            signature,
            user,
            number_of_credentials,
        })
    }

    pub fn rp_id_hash(&self) -> &[u8] {
        &self.auth_data[..32]
    }

    pub fn flags(&self) -> u8 {
        self.auth_data[32]
    }

    pub fn sign_count(&self) -> u32 {
        u32::from_be_bytes(
            self.auth_data[33..AUTH_DATA_MIN]
                .try_into()
                .expect("four bytes"),
        )
    }
}

impl std::fmt::Debug for Assertion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Assertion")
            .field("flags", &self.flags())
            .field("sign_count", &self.sign_count())
            .field("number_of_credentials", &self.number_of_credentials)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use sha2::{Digest, Sha256};

    use super::*;
    use crate::ctap::fake::ScriptedKey;

    const RP_ID: &str = "ssh:";

    fn exchange<'a>() -> Exchange<'a> {
        Exchange {
            timeout: Duration::from_secs(1),
            ..Exchange::default()
        }
    }

    fn text(value: &str) -> Value {
        Value::Text(value.to_owned())
    }

    fn auth_data(flags: u8, count: u32) -> Vec<u8> {
        let mut data = Sha256::digest(RP_ID.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&count.to_be_bytes());
        data
    }

    #[test]
    fn a_bare_request_is_the_canonical_cbor_of_rp_hash_and_up() {
        let hash = [0u8; 32];
        let hex: String = GetAssertion::new("a", &hash)
            .encode()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            hex,
            ["a3", "016161", "025820", &"00".repeat(32), "05a1627570f5",].concat()
        );
    }

    #[test]
    fn the_hash_goes_out_unchanged_with_the_allow_list_options_and_pin_param() {
        let hash = Sha256::digest(b"data to sign");
        let token = PinToken::from_bytes(vec![0x5a; 32]);
        let request = GetAssertion {
            allow_list: &[b"handle-1", b"handle-2"],
            user_presence: false,
            user_verification: Some(false),
            pin_token: Some(&token),
            ..GetAssertion::new(RP_ID, &hash)
        };

        let mut map = CborMap::decode(&request.encode()).expect("map");

        assert_eq!(map.take(1), Some(text(RP_ID)));
        assert_eq!(map.bytes(2), Some(hash.to_vec()), "not hashed again");
        let Some(Value::Array(allowed)) = map.take(3) else {
            panic!("an allow list");
        };
        let ids: Vec<_> = allowed
            .into_iter()
            .map(|descriptor| {
                let mut descriptor = text_map(descriptor).expect("descriptor");
                assert_eq!(descriptor.remove("type"), Some(text("public-key")));
                descriptor
                    .remove("id")
                    .expect("id")
                    .into_bytes()
                    .expect("bytes")
            })
            .collect();
        assert_eq!(ids, [b"handle-1".to_vec(), b"handle-2".to_vec()]);
        let options = text_map(map.take(5).expect("options")).expect("map");
        assert_eq!(options.get("up"), Some(&Value::Bool(false)));
        assert_eq!(options.get("uv"), Some(&Value::Bool(false)));
        assert_eq!(map.bytes(6), Some(token.auth_param(&hash)));
        assert_eq!(map.unsigned(7), Some(1));
    }

    #[test]
    fn without_a_token_there_is_no_auth_param_and_no_uv_option() {
        let hash = [1u8; 32];
        let mut map = CborMap::decode(&GetAssertion::new(RP_ID, &hash).encode()).expect("map");
        assert!(map.take(3).is_none(), "no allow list");
        assert!(map.take(6).is_none());
        assert!(map.take(7).is_none());
        let options = text_map(map.take(5).expect("options")).expect("map");
        assert_eq!(options.len(), 1);
        assert_eq!(options.get("up"), Some(&Value::Bool(true)));
    }

    #[test]
    fn an_answer_gives_auth_data_signature_credential_and_user() {
        let answer = Value::Map(vec![
            (
                int(1),
                Value::Map(vec![
                    (text("id"), Value::Bytes(b"credential".to_vec())),
                    (text("type"), text("public-key")),
                ]),
            ),
            (int(2), Value::Bytes(auth_data(0x05, 0x0102_0304))),
            (int(3), Value::Bytes(vec![0x30, 0x06, 0x02, 0x01, 0x01])),
            (
                int(4),
                Value::Map(vec![
                    (text("id"), Value::Bytes(b"user".to_vec())),
                    (text("name"), text("alice")),
                ]),
            ),
            (int(5), int(2)),
        ]);
        let mut key = ScriptedKey::answering([(0, answer)]);
        let hash = [7u8; 32];

        let assertion = GetAssertion::new(RP_ID, &hash)
            .send(&mut key, exchange())
            .expect("assertion");

        assert_eq!(key.sent[0].0, command::GET_ASSERTION);
        assert_eq!(assertion.credential.as_deref(), Some(&b"credential"[..]));
        assert_eq!(
            assertion.rp_id_hash(),
            &Sha256::digest(RP_ID.as_bytes())[..]
        );
        assert_eq!(assertion.flags(), 0x05);
        assert_eq!(assertion.sign_count(), 0x0102_0304);
        assert_eq!(assertion.auth_data, auth_data(0x05, 0x0102_0304));
        assert_eq!(assertion.signature, [0x30, 0x06, 0x02, 0x01, 0x01]);
        assert_eq!(
            assertion.user,
            Some(UserEntity {
                id: b"user".to_vec(),
                name: Some("alice".into()),
                display_name: None,
            })
        );
        assert_eq!(assertion.number_of_credentials, Some(2));
    }

    #[test]
    fn the_further_credentials_come_from_get_next_assertion() {
        let second = Value::Map(vec![
            (int(2), Value::Bytes(auth_data(0x01, 9))),
            (int(3), Value::Bytes(vec![1; 64])),
        ]);
        let mut key = ScriptedKey::answering([(0, second)]);

        let assertion = GetAssertion::next(&mut key, exchange()).expect("next");

        assert_eq!(key.sent, [(command::GET_NEXT_ASSERTION, Vec::new())]);
        assert_eq!(assertion.sign_count(), 9);
        assert!(assertion.credential.is_none());
        assert!(assertion.number_of_credentials.is_none());
    }

    #[test]
    fn error_statuses_pass_through_as_their_errors() {
        let hash = [0u8; 32];
        for (status, expected) in [
            (0x2E, FidoError::NoCredential),
            (0x36, FidoError::PinRequired),
            (0x33, FidoError::PinInvalid),
            (0x27, FidoError::Ctap(0x27)),
        ] {
            let mut key = ScriptedKey::answering([(status, Value::Null)]);
            assert_eq!(
                GetAssertion::new(RP_ID, &hash).send(&mut key, exchange()),
                Err(expected),
                "{status:#x}"
            );
        }
    }

    #[test]
    fn an_answer_without_complete_auth_data_or_signature_is_a_protocol_error() {
        let short = Value::Map(vec![
            (int(2), Value::Bytes(vec![0; AUTH_DATA_MIN - 1])),
            (int(3), Value::Bytes(vec![1])),
        ]);
        let unsigned = Value::Map(vec![(int(2), Value::Bytes(auth_data(1, 1)))]);
        for answer in [short, unsigned] {
            assert!(matches!(
                Assertion::decode(&encode(&answer)),
                Err(FidoError::Protocol(_))
            ));
        }
    }
}
