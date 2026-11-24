//! CTAP2 commands independent of the transport: the [`CtapChannel`] seam that CTAPHID
//! ([`CtapHid`]) and NFC ([`NfcChannel`]) both serve, the command bytes, and the small CBOR
//! helpers the PIN and credential management code share.
//!
//! [`NfcChannel`]: crate::nfc::NfcChannel

use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use ciborium::value::{Integer, Value};

use crate::FidoError;
use crate::ctaphid::{CtapHid, CtapReply, Exchange, HidIo};

/// CTAP2 command bytes (CTAP 2.1, section 6).
pub mod command {
    pub const MAKE_CREDENTIAL: u8 = 0x01;
    pub const GET_ASSERTION: u8 = 0x02;
    pub const GET_INFO: u8 = 0x04;
    pub const GET_NEXT_ASSERTION: u8 = 0x08;
    pub const CLIENT_PIN: u8 = 0x06;
    pub const CREDENTIAL_MANAGEMENT: u8 = 0x0A;
    /// The `FIDO_2_1_PRE` prototype of credential management (CTAP 2.1, section 6.13).
    pub const CREDENTIAL_MANAGEMENT_PREVIEW: u8 = 0x41;
}

/// One authenticator that takes CTAP2 commands.
pub trait CtapChannel {
    /// Sends a CTAP2 command byte with its CBOR parameters and returns the status byte plus the
    /// CBOR of the response.
    fn ctap2(
        &mut self,
        command: u8,
        cbor: &[u8],
        exchange: Exchange<'_>,
    ) -> Result<CtapReply, FidoError>;
}

impl<T: HidIo> CtapChannel for CtapHid<T> {
    fn ctap2(
        &mut self,
        command: u8,
        cbor: &[u8],
        exchange: Exchange<'_>,
    ) -> Result<CtapReply, FidoError> {
        CtapHid::ctap2(self, command, cbor, exchange)
    }
}

/// The limits of a command that needs no touch, for code that sends several.
#[derive(Clone, Copy, Debug)]
pub struct Limits<'a> {
    pub timeout: Duration,
    pub cancelled: Option<&'a AtomicBool>,
}

impl<'a> Limits<'a> {
    pub fn exchange(self) -> Exchange<'a> {
        Exchange {
            timeout: self.timeout,
            cancelled: self.cancelled,
            on_keepalive: None,
        }
    }
}

/// Sends `command` with `map` and returns the decoded response map; a non-zero status becomes
/// its error.
pub(crate) fn request<C: CtapChannel + ?Sized>(
    channel: &mut C,
    command: u8,
    map: Vec<(Value, Value)>,
    limits: Limits<'_>,
) -> Result<CborMap, FidoError> {
    let data = channel
        .ctap2(command, &encode(&Value::Map(map)), limits.exchange())?
        .into_data()?;
    CborMap::decode(&data)
}

pub(crate) fn int(value: i64) -> Value {
    Value::Integer(Integer::from(value))
}

pub(crate) fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out).expect("writing to a Vec cannot fail");
    out
}

/// A CTAP response map with integer keys.
#[derive(Debug, Default)]
pub(crate) struct CborMap(BTreeMap<i64, Value>);

impl CborMap {
    pub(crate) fn decode(data: &[u8]) -> Result<Self, FidoError> {
        if data.is_empty() {
            return Ok(Self::default());
        }
        let value: Value = ciborium::de::from_reader(data)
            .map_err(|_| FidoError::Protocol("an unreadable CTAP2 response".into()))?;
        Self::from_value(value)
    }

    pub(crate) fn from_value(value: Value) -> Result<Self, FidoError> {
        let Value::Map(entries) = value else {
            return Err(FidoError::Protocol(
                "a CTAP2 response that is not a map".into(),
            ));
        };
        Ok(Self(
            entries
                .into_iter()
                .filter_map(|(key, value)| Some((i64::try_from(key.as_integer()?).ok()?, value)))
                .collect(),
        ))
    }

    pub(crate) fn take(&mut self, key: i64) -> Option<Value> {
        self.0.remove(&key)
    }

    pub(crate) fn bytes(&mut self, key: i64) -> Option<Vec<u8>> {
        self.take(key)?.into_bytes().ok()
    }

    pub(crate) fn unsigned(&self, key: i64) -> Option<u64> {
        u64::try_from(self.0.get(&key)?.as_integer()?).ok()
    }
}

/// The text-keyed entries of a CBOR map (WebAuthn entities).
pub(crate) fn text_map(value: Value) -> Option<BTreeMap<String, Value>> {
    match value {
        Value::Map(entries) => Some(
            entries
                .into_iter()
                .filter_map(|(key, value)| Some((key.into_text().ok()?, value)))
                .collect(),
        ),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use std::collections::VecDeque;

    use super::*;

    /// An authenticator that answers from a queue of replies and records every command.
    #[derive(Default)]
    pub struct ScriptedKey {
        pub replies: VecDeque<CtapReply>,
        pub sent: Vec<(u8, Vec<u8>)>,
    }

    impl ScriptedKey {
        pub fn answering(replies: impl IntoIterator<Item = (u8, Value)>) -> Self {
            Self {
                replies: replies
                    .into_iter()
                    .map(|(status, map)| CtapReply {
                        status,
                        data: if status == 0 {
                            encode(&map)
                        } else {
                            Vec::new()
                        },
                    })
                    .collect(),
                sent: Vec::new(),
            }
        }

        /// The decoded map of the `index`th command.
        pub fn map(&self, index: usize) -> CborMap {
            CborMap::decode(&self.sent[index].1).expect("a map")
        }
    }

    impl CtapChannel for ScriptedKey {
        fn ctap2(
            &mut self,
            command: u8,
            cbor: &[u8],
            _exchange: Exchange<'_>,
        ) -> Result<CtapReply, FidoError> {
            self.sent.push((command, cbor.to_vec()));
            self.replies
                .pop_front()
                .ok_or_else(|| FidoError::Protocol("no scripted reply".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integer_keys_are_read_and_others_ignored() {
        let value = Value::Map(vec![
            (int(1), Value::Bytes(vec![1, 2])),
            (Value::Text("x".into()), int(5)),
            (int(-3), int(7)),
        ]);
        let mut map = CborMap::from_value(value).expect("map");
        assert_eq!(map.bytes(1), Some(vec![1, 2]));
        assert_eq!(map.unsigned(-3), Some(7));
        assert!(map.take(2).is_none());
    }

    #[test]
    fn an_empty_answer_is_an_empty_map_and_garbage_is_a_protocol_error() {
        assert!(CborMap::decode(&[]).expect("empty").0.is_empty());
        assert!(matches!(
            CborMap::decode(&[0xff, 0x00]),
            Err(FidoError::Protocol(_))
        ));
        assert!(matches!(
            CborMap::decode(&encode(&int(3))),
            Err(FidoError::Protocol(_))
        ));
    }

    #[test]
    fn maps_encode_in_the_order_given() {
        let encoded = encode(&Value::Map(vec![(int(1), int(1)), (int(2), int(5))]));
        assert_eq!(encoded, [0xa2, 0x01, 0x01, 0x02, 0x05]);
    }
}
