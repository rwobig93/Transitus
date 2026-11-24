//! The discoverable credentials of one site on a key: `authenticatorCredentialManagement`
//! (CTAP 2.1, section 6.8.4), or its `FIDO_2_1_PRE` prototype (section 6.13) on keys that offer
//! only that. Both need a PIN token; [`CredentialManagement::token_request`] names the one to
//! ask for.

use std::collections::BTreeMap;

use ciborium::value::Value;
use sha2::{Digest, Sha256};

use crate::FidoError;
use crate::ctap::{CborMap, CtapChannel, Limits, command, encode, int, request, text_map};
use crate::pin::{PIN_UV_AUTH_PROTOCOL, PinToken, TokenRequest, permission};

/// The most credentials read from one key; a key that claims more is cut off there.
pub const MAX_CREDENTIALS: usize = 256;

mod subcommand {
    pub const ENUMERATE_CREDENTIALS_BEGIN: i64 = 0x04;
    pub const ENUMERATE_CREDENTIALS_NEXT: i64 = 0x05;
}

/// A WebAuthn user entity as the key stores it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserEntity {
    pub id: Vec<u8>,
    pub name: Option<String>,
    pub display_name: Option<String>,
}

impl UserEntity {
    /// The entity of a text-keyed CBOR map; `None` without an id.
    pub(crate) fn from_map(mut user: BTreeMap<String, Value>) -> Option<Self> {
        let text = |value: Option<Value>| value.and_then(|value| value.into_text().ok());
        Some(Self {
            id: user.remove("id")?.into_bytes().ok()?,
            name: text(user.remove("name")),
            display_name: text(user.remove("displayName")),
        })
    }
}

/// One discoverable credential of a site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub id: Vec<u8>,
    pub user: UserEntity,
}

/// The credential management command a key offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialManagement {
    /// `authenticatorCredentialManagement` (0x0A); its token needs the `cm` permission.
    Standard,
    /// The prototype (0x41), which takes a `getPinToken` token.
    Preview,
}

impl CredentialManagement {
    /// What `authenticatorGetInfo` options offer: `credMgmt` with `pinUvAuthToken` (needed for
    /// a token with permissions), else `credentialMgmtPreview`.
    pub fn offered(
        cred_mgmt: bool,
        pin_uv_auth_token: bool,
        credential_mgmt_preview: bool,
    ) -> Option<Self> {
        if cred_mgmt && pin_uv_auth_token {
            Some(Self::Standard)
        } else if credential_mgmt_preview {
            Some(Self::Preview)
        } else {
            None
        }
    }

    pub fn command(self) -> u8 {
        match self {
            Self::Standard => command::CREDENTIAL_MANAGEMENT,
            Self::Preview => command::CREDENTIAL_MANAGEMENT_PREVIEW,
        }
    }

    /// The token to list `rp_id`'s credentials with: `cm` for that site only, or the default.
    pub fn token_request(self, rp_id: &str) -> TokenRequest<'_> {
        match self {
            Self::Standard => TokenRequest::Permissions {
                permissions: permission::CREDENTIAL_MANAGEMENT,
                rp_id: Some(rp_id),
            },
            Self::Preview => TokenRequest::Default,
        }
    }

    /// The discoverable credentials of `rp_id`: enumerateCredentialsBegin, then
    /// enumerateCredentialsGetNextCredential for the rest. None when the site has none.
    pub fn credentials<C: CtapChannel + ?Sized>(
        self,
        channel: &mut C,
        token: &PinToken,
        rp_id: &str,
        limits: Limits<'_>,
    ) -> Result<Vec<Credential>, FidoError> {
        let params = vec![(
            int(1),
            Value::Bytes(Sha256::digest(rp_id.as_bytes()).to_vec()),
        )];
        let mut message =
            vec![u8::try_from(subcommand::ENUMERATE_CREDENTIALS_BEGIN).expect("a subcommand byte")];
        message.extend(encode(&Value::Map(params.clone())));
        let begin = vec![
            (int(1), int(subcommand::ENUMERATE_CREDENTIALS_BEGIN)),
            (int(2), Value::Map(params)),
            (int(3), int(i64::from(PIN_UV_AUTH_PROTOCOL))),
            (int(4), Value::Bytes(token.auth_param(&message))),
        ];
        let mut first = match request(channel, self.command(), begin, limits) {
            Ok(first) => first,
            Err(FidoError::NoCredential) => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let total = first
            .unsigned(9)
            .and_then(|total| usize::try_from(total).ok())
            .ok_or_else(|| FidoError::Protocol("the credential count is missing".into()))?;
        let total = total.min(MAX_CREDENTIALS);
        let mut credentials = Vec::with_capacity(total);
        if total > 0 {
            credentials.push(credential(&mut first)?);
        }
        while credentials.len() < total {
            let next = vec![(int(1), int(subcommand::ENUMERATE_CREDENTIALS_NEXT))];
            let mut answer = request(channel, self.command(), next, limits)?;
            credentials.push(credential(&mut answer)?);
        }
        Ok(credentials)
    }
}

/// The user (0x06) and credential id (0x07) of one enumerated credential.
fn credential(answer: &mut CborMap) -> Result<Credential, FidoError> {
    let missing =
        |what: &str| FidoError::Protocol(format!("an enumerated credential without {what}"));
    let mut descriptor = answer
        .take(7)
        .and_then(text_map)
        .ok_or_else(|| missing("an id"))?;
    let id = descriptor
        .remove("id")
        .and_then(|id| id.into_bytes().ok())
        .ok_or_else(|| missing("an id"))?;
    let user = answer
        .take(6)
        .and_then(text_map)
        .ok_or_else(|| missing("a user"))?;
    Ok(Credential {
        id,
        user: UserEntity::from_map(user).ok_or_else(|| missing("a user id"))?,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::ctap::fake::ScriptedKey;

    const RP_ID: &str = "login.example.com";

    fn limits() -> Limits<'static> {
        Limits {
            timeout: Duration::from_secs(1),
            cancelled: None,
        }
    }

    fn text(value: &str) -> Value {
        Value::Text(value.to_owned())
    }

    fn entry(id: &[u8], user: &[u8], name: &str, total: Option<i64>) -> Value {
        let mut map = vec![
            (
                int(6),
                Value::Map(vec![
                    (text("id"), Value::Bytes(user.to_vec())),
                    (text("name"), text(name)),
                    (text("displayName"), text(&name.to_uppercase())),
                ]),
            ),
            (
                int(7),
                Value::Map(vec![
                    (text("id"), Value::Bytes(id.to_vec())),
                    (text("type"), text("public-key")),
                ]),
            ),
        ];
        if let Some(total) = total {
            map.push((int(9), int(total)));
        }
        Value::Map(map)
    }

    fn token() -> PinToken {
        PinToken::from_bytes(vec![0x5a; 32])
    }

    #[test]
    fn every_credential_of_the_site_is_read() {
        let mut key = ScriptedKey::answering([
            (0, entry(b"cred-1", b"user-1", "alice", Some(2))),
            (0, entry(b"cred-2", b"user-2", "bob", None)),
        ]);
        let credentials = CredentialManagement::Standard
            .credentials(&mut key, &token(), RP_ID, limits())
            .expect("credentials");
        assert_eq!(
            credentials,
            [
                Credential {
                    id: b"cred-1".to_vec(),
                    user: UserEntity {
                        id: b"user-1".to_vec(),
                        name: Some("alice".into()),
                        display_name: Some("ALICE".into()),
                    },
                },
                Credential {
                    id: b"cred-2".to_vec(),
                    user: UserEntity {
                        id: b"user-2".to_vec(),
                        name: Some("bob".into()),
                        display_name: Some("BOB".into()),
                    },
                },
            ]
        );
        assert_eq!(key.sent[0].0, 0x0A);
        assert_eq!(key.sent[1].0, 0x0A);
        let mut next = key.map(1);
        assert_eq!(next.unsigned(1), Some(5));
        assert!(next.take(4).is_none(), "getNext carries no auth param");
    }

    /// CTAP 2.1, 6.8.4: pinUvAuthParam = authenticate(token, 0x04 || subCommandParams).
    #[test]
    fn begin_names_the_site_hash_and_authenticates_subcommand_and_params() {
        let mut key = ScriptedKey::answering([(0, entry(b"c", b"u", "n", Some(1)))]);
        CredentialManagement::Standard
            .credentials(&mut key, &token(), RP_ID, limits())
            .expect("credentials");
        let mut begin = key.map(0);
        assert_eq!(begin.unsigned(1), Some(4));
        assert_eq!(begin.unsigned(3), Some(1), "protocol 1");
        let hash = Sha256::digest(RP_ID.as_bytes()).to_vec();
        let mut params = begin
            .take(2)
            .map(CborMap::from_value)
            .expect("params")
            .expect("map");
        assert_eq!(params.bytes(1), Some(hash.clone()));

        let mut message = vec![0x04, 0xa1, 0x01, 0x58, 0x20];
        message.extend_from_slice(&hash);
        assert_eq!(begin.bytes(4), Some(token().auth_param(&message)));
    }

    #[test]
    fn a_site_without_credentials_is_an_empty_list() {
        let mut key = ScriptedKey::answering([(0x2E, Value::Null)]);
        let credentials = CredentialManagement::Standard
            .credentials(&mut key, &token(), RP_ID, limits())
            .expect("no error");
        assert!(credentials.is_empty());
        assert_eq!(key.sent.len(), 1);
    }

    #[test]
    fn the_preview_command_takes_the_default_token() {
        let mut key = ScriptedKey::answering([(0, entry(b"c", b"u", "n", Some(1)))]);
        CredentialManagement::Preview
            .credentials(&mut key, &token(), RP_ID, limits())
            .expect("credentials");
        assert_eq!(key.sent[0].0, 0x41);
        assert_eq!(
            CredentialManagement::Preview.token_request(RP_ID),
            TokenRequest::Default
        );
        assert_eq!(
            CredentialManagement::Standard.token_request(RP_ID),
            TokenRequest::Permissions {
                permissions: 0x04,
                rp_id: Some(RP_ID)
            }
        );
    }

    #[test]
    fn the_standard_command_needs_tokens_with_permissions() {
        assert_eq!(
            CredentialManagement::offered(true, true, true),
            Some(CredentialManagement::Standard)
        );
        assert_eq!(
            CredentialManagement::offered(true, false, true),
            Some(CredentialManagement::Preview)
        );
        assert_eq!(CredentialManagement::offered(true, false, false), None);
        assert_eq!(CredentialManagement::offered(false, true, false), None);
    }

    #[test]
    fn a_wrong_token_and_broken_answers_are_errors() {
        let mut key = ScriptedKey::answering([(0x33, Value::Null)]);
        assert_eq!(
            CredentialManagement::Standard.credentials(&mut key, &token(), RP_ID, limits()),
            Err(FidoError::PinInvalid)
        );
        let no_id = Value::Map(vec![(int(9), int(1)), (int(6), Value::Map(Vec::new()))]);
        let mut key = ScriptedKey::answering([(0, no_id)]);
        assert!(matches!(
            CredentialManagement::Standard.credentials(&mut key, &token(), RP_ID, limits()),
            Err(FidoError::Protocol(_))
        ));
    }

    #[test]
    fn a_key_claiming_too_many_credentials_is_cut_off() {
        let mut replies = vec![(0, entry(b"c", b"u", "n", Some(100_000)))];
        replies.extend((1..MAX_CREDENTIALS).map(|_| (0, entry(b"c", b"u", "n", None))));
        let mut key = ScriptedKey::answering(replies);
        let credentials = CredentialManagement::Standard
            .credentials(&mut key, &token(), RP_ID, limits())
            .expect("credentials");
        assert_eq!(credentials.len(), MAX_CREDENTIALS);
    }
}
