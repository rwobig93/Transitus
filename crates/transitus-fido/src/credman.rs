//! The discoverable credentials on a key: `authenticatorCredentialManagement` (CTAP 2.1, section
//! 6.8), or its `FIDO_2_1_PRE` prototype (section 6.13) on keys that offer only that. It lists
//! the sites (relying parties) with credentials and each site's credentials. Both commands need a
//! PIN token; [`CredentialManagement::token_request`] names the one to ask for.

use std::collections::BTreeMap;

use ciborium::value::Value;
use sha2::{Digest, Sha256};

use crate::FidoError;
use crate::ctap::{CborMap, CtapChannel, Limits, command, encode, int, request, text_map};
use crate::pin::{PIN_UV_AUTH_PROTOCOL, PinToken, TokenRequest, permission};

/// The most credentials read from one site of a key; a key that claims more is cut off there.
pub const MAX_CREDENTIALS: usize = 256;
/// The most sites read from one key.
pub const MAX_RELYING_PARTIES: usize = 256;

mod subcommand {
    pub const ENUMERATE_RPS_BEGIN: u8 = 0x02;
    pub const ENUMERATE_RPS_NEXT: u8 = 0x03;
    pub const ENUMERATE_CREDENTIALS_BEGIN: u8 = 0x04;
    pub const ENUMERATE_CREDENTIALS_NEXT: u8 = 0x05;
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

/// A site with discoverable credentials on a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelyingParty {
    pub id: String,
    pub name: Option<String>,
    /// SHA-256 of the id, as the key names it.
    pub id_hash: Vec<u8>,
}

/// A credential public key (COSE_Key) as raw bytes, by its key type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// `kty` OKP (Ed25519): the `x` coordinate as given.
    Okp(Vec<u8>),
    /// `kty` EC2 (P-256): the uncompressed SEC1 point `04 || x || y`.
    Ec2(Vec<u8>),
}

impl PublicKey {
    /// The key of a COSE_Key map; `None` for other key types or without coordinates.
    fn from_value(value: Value) -> Option<Self> {
        let mut map = CborMap::from_value(value).ok()?;
        match map.unsigned(1)? {
            1 => Some(Self::Okp(map.bytes(-2)?)),
            2 => {
                let mut point = vec![0x04];
                point.extend(map.bytes(-2)?);
                point.extend(map.bytes(-3)?);
                Some(Self::Ec2(point))
            }
            _ => None,
        }
    }
}

/// One discoverable credential of a site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub id: Vec<u8>,
    pub user: UserEntity,
    /// The public key, when the key names one of a type read here.
    pub public_key: Option<PublicKey>,
    /// The credProtect level (3: user verification required), when the key names it.
    pub cred_protect: Option<u8>,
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

    /// What the key's `authenticatorGetInfo` offers (see [`Self::offered`]).
    pub fn read<C: CtapChannel + ?Sized>(
        channel: &mut C,
        limits: Limits<'_>,
    ) -> Result<Option<Self>, FidoError> {
        let data = channel
            .ctap2(command::GET_INFO, &[], limits.exchange())?
            .into_data()?;
        let options = CborMap::decode(&data)?
            .take(4)
            .and_then(text_map)
            .unwrap_or_default();
        let option = |name: &str| options.get(name).and_then(Value::as_bool) == Some(true);
        Ok(Self::offered(
            option("credMgmt"),
            option("pinUvAuthToken"),
            option("credentialMgmtPreview"),
        ))
    }

    pub fn command(self) -> u8 {
        match self {
            Self::Standard => command::CREDENTIAL_MANAGEMENT,
            Self::Preview => command::CREDENTIAL_MANAGEMENT_PREVIEW,
        }
    }

    /// The token to list credentials with: `cm` for `rp_id` only (every site when `None`), or
    /// the default.
    pub fn token_request(self, rp_id: Option<&str>) -> TokenRequest<'_> {
        match self {
            Self::Standard => TokenRequest::Permissions {
                permissions: permission::CREDENTIAL_MANAGEMENT,
                rp_id,
            },
            Self::Preview => TokenRequest::Default,
        }
    }

    /// The first request of an enumeration: `subcommand` with its parameters and
    /// `pinUvAuthParam` over both (CTAP 2.1, 6.8). `None` when the key has nothing to list.
    fn begin<C: CtapChannel + ?Sized>(
        self,
        channel: &mut C,
        token: &PinToken,
        subcommand: u8,
        params: Option<Value>,
        limits: Limits<'_>,
    ) -> Result<Option<CborMap>, FidoError> {
        let mut message = vec![subcommand];
        let mut map = vec![(int(1), int(i64::from(subcommand)))];
        if let Some(params) = params {
            message.extend(encode(&params));
            map.push((int(2), params));
        }
        map.push((int(3), int(i64::from(PIN_UV_AUTH_PROTOCOL))));
        map.push((int(4), Value::Bytes(token.auth_param(&message))));
        match request(channel, self.command(), map, limits) {
            Ok(first) => Ok(Some(first)),
            Err(FidoError::NoCredential) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The items of an enumeration: the one in `first`, then one per `next` request until the
    /// count `first` names under `total_key` (at most `max`) is reached.
    #[allow(clippy::too_many_arguments)]
    fn enumerate<C: CtapChannel + ?Sized, T>(
        self,
        channel: &mut C,
        mut first: CborMap,
        total_key: i64,
        max: usize,
        next: u8,
        limits: Limits<'_>,
        read: fn(&mut CborMap) -> Result<T, FidoError>,
    ) -> Result<Vec<T>, FidoError> {
        let total = first
            .unsigned(total_key)
            .and_then(|total| usize::try_from(total).ok())
            .ok_or_else(|| FidoError::Protocol("the enumeration count is missing".into()))?
            .min(max);
        let mut items = Vec::with_capacity(total);
        if total > 0 {
            items.push(read(&mut first)?);
        }
        while items.len() < total {
            let request_next = vec![(int(1), int(i64::from(next)))];
            let mut answer = request(channel, self.command(), request_next, limits)?;
            items.push(read(&mut answer)?);
        }
        Ok(items)
    }

    /// The sites with discoverable credentials: enumerateRPsBegin, then enumerateRPsGetNextRP
    /// for the rest. None when the key holds none.
    pub fn relying_parties<C: CtapChannel + ?Sized>(
        self,
        channel: &mut C,
        token: &PinToken,
        limits: Limits<'_>,
    ) -> Result<Vec<RelyingParty>, FidoError> {
        let begin = self.begin(
            channel,
            token,
            subcommand::ENUMERATE_RPS_BEGIN,
            None,
            limits,
        )?;
        let Some(first) = begin else {
            return Ok(Vec::new());
        };
        self.enumerate(
            channel,
            first,
            5,
            MAX_RELYING_PARTIES,
            subcommand::ENUMERATE_RPS_NEXT,
            limits,
            relying_party,
        )
    }

    /// The discoverable credentials of `rp_id` (see [`Self::credentials_of`]).
    pub fn credentials<C: CtapChannel + ?Sized>(
        self,
        channel: &mut C,
        token: &PinToken,
        rp_id: &str,
        limits: Limits<'_>,
    ) -> Result<Vec<Credential>, FidoError> {
        let hash = Sha256::digest(rp_id.as_bytes());
        self.credentials_of(channel, token, &hash, limits)
    }

    /// The discoverable credentials of the site with `rp_id_hash`: enumerateCredentialsBegin,
    /// then enumerateCredentialsGetNextCredential for the rest. None when the site has none.
    pub fn credentials_of<C: CtapChannel + ?Sized>(
        self,
        channel: &mut C,
        token: &PinToken,
        rp_id_hash: &[u8],
        limits: Limits<'_>,
    ) -> Result<Vec<Credential>, FidoError> {
        let params = Value::Map(vec![(int(1), Value::Bytes(rp_id_hash.to_vec()))]);
        let begin = self.begin(
            channel,
            token,
            subcommand::ENUMERATE_CREDENTIALS_BEGIN,
            Some(params),
            limits,
        )?;
        let Some(first) = begin else {
            return Ok(Vec::new());
        };
        self.enumerate(
            channel,
            first,
            9,
            MAX_CREDENTIALS,
            subcommand::ENUMERATE_CREDENTIALS_NEXT,
            limits,
            credential,
        )
    }
}

/// The site (0x03) and its hash (0x04) of one enumerated relying party.
fn relying_party(answer: &mut CborMap) -> Result<RelyingParty, FidoError> {
    let missing = |what: &str| FidoError::Protocol(format!("an enumerated site without {what}"));
    let mut rp = answer
        .take(3)
        .and_then(text_map)
        .ok_or_else(|| missing("an id"))?;
    Ok(RelyingParty {
        id: rp
            .remove("id")
            .and_then(|id| id.into_text().ok())
            .ok_or_else(|| missing("an id"))?,
        name: rp.remove("name").and_then(|name| name.into_text().ok()),
        id_hash: answer.bytes(4).ok_or_else(|| missing("an id hash"))?,
    })
}

/// The user (0x06), credential id (0x07), public key (0x08) and credProtect level (0x0A) of one
/// enumerated credential.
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
        public_key: answer.take(8).and_then(PublicKey::from_value),
        cred_protect: answer
            .unsigned(0x0A)
            .and_then(|level| u8::try_from(level).ok()),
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
                    public_key: None,
                    cred_protect: None,
                },
                Credential {
                    id: b"cred-2".to_vec(),
                    user: UserEntity {
                        id: b"user-2".to_vec(),
                        name: Some("bob".into()),
                        display_name: Some("BOB".into()),
                    },
                    public_key: None,
                    cred_protect: None,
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
            CredentialManagement::Preview.token_request(Some(RP_ID)),
            TokenRequest::Default
        );
        assert_eq!(
            CredentialManagement::Standard.token_request(Some(RP_ID)),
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

    fn site(id: &str, name: Option<&str>, total: Option<i64>) -> Value {
        let mut rp = vec![(text("id"), text(id))];
        if let Some(name) = name {
            rp.push((text("name"), text(name)));
        }
        let mut map = vec![
            (int(3), Value::Map(rp)),
            (int(4), Value::Bytes(Sha256::digest(id.as_bytes()).to_vec())),
        ];
        if let Some(total) = total {
            map.push((int(5), int(total)));
        }
        Value::Map(map)
    }

    /// CTAP 2.1, 6.8.3: pinUvAuthParam = authenticate(token, 0x02), the subcommand alone.
    #[test]
    fn every_site_is_read_after_a_begin_authenticated_over_its_subcommand() {
        let mut key = ScriptedKey::answering([
            (0, site("ssh:", Some("OpenSSH"), Some(2))),
            (0, site("ssh:work", None, None)),
        ]);
        let sites = CredentialManagement::Preview
            .relying_parties(&mut key, &token(), limits())
            .expect("sites");
        assert_eq!(
            sites,
            [
                RelyingParty {
                    id: "ssh:".into(),
                    name: Some("OpenSSH".into()),
                    id_hash: Sha256::digest(b"ssh:").to_vec(),
                },
                RelyingParty {
                    id: "ssh:work".into(),
                    name: None,
                    id_hash: Sha256::digest(b"ssh:work").to_vec(),
                },
            ]
        );
        assert_eq!(key.sent[0].0, 0x41);
        let mut begin = key.map(0);
        assert_eq!(begin.unsigned(1), Some(2));
        assert!(begin.take(2).is_none(), "no parameters");
        assert_eq!(begin.bytes(4), Some(token().auth_param(&[0x02])));
        let mut next = key.map(1);
        assert_eq!(next.unsigned(1), Some(3));
        assert!(next.take(4).is_none());
    }

    #[test]
    fn a_key_without_discoverable_credentials_has_no_sites() {
        let mut key = ScriptedKey::answering([(0x2E, Value::Null)]);
        assert_eq!(
            CredentialManagement::Standard.relying_parties(&mut key, &token(), limits()),
            Ok(Vec::new())
        );
    }

    #[test]
    fn credentials_by_site_hash_carry_their_public_key_and_cred_protect_level() {
        let cose = |entries: Vec<(i64, Value)>| {
            Value::Map(entries.into_iter().map(|(k, v)| (int(k), v)).collect())
        };
        let with = |entry: Value, key: Value, protect: i64| {
            let Value::Map(mut map) = entry else {
                unreachable!()
            };
            map.push((int(8), key));
            map.push((int(0x0A), int(protect)));
            Value::Map(map)
        };
        let ed25519 = cose(vec![
            (1, int(1)),
            (3, int(-8)),
            (-1, int(6)),
            (-2, Value::Bytes(vec![7; 32])),
        ]);
        let p256 = cose(vec![
            (1, int(2)),
            (3, int(-7)),
            (-1, int(1)),
            (-2, Value::Bytes(vec![1; 32])),
            (-3, Value::Bytes(vec![2; 32])),
        ]);
        let rsa = cose(vec![(1, int(3)), (3, int(-257))]);
        let mut key = ScriptedKey::answering([
            (0, with(entry(b"a", b"u", "a", Some(3)), ed25519, 3)),
            (0, with(entry(b"b", b"u", "b", None), p256, 1)),
            (0, with(entry(b"c", b"u", "c", None), rsa, 2)),
        ]);
        let hash = Sha256::digest(b"ssh:").to_vec();

        let credentials = CredentialManagement::Standard
            .credentials_of(&mut key, &token(), &hash, limits())
            .expect("credentials");

        let mut point = vec![0x04];
        point.extend([1; 32]);
        point.extend([2; 32]);
        let keys: Vec<_> = credentials
            .iter()
            .map(|credential| (credential.public_key.clone(), credential.cred_protect))
            .collect();
        assert_eq!(
            keys,
            [
                (Some(PublicKey::Okp(vec![7; 32])), Some(3)),
                (Some(PublicKey::Ec2(point)), Some(1)),
                (None, Some(2)),
            ]
        );
        let mut params = key
            .map(0)
            .take(2)
            .map(CborMap::from_value)
            .expect("params")
            .expect("map");
        assert_eq!(params.bytes(1), Some(hash));
    }

    #[test]
    fn get_info_options_name_the_command() {
        let info = |options: &[&str]| {
            Value::Map(vec![(
                int(4),
                Value::Map(
                    options
                        .iter()
                        .map(|option| (text(option), Value::Bool(true)))
                        .collect(),
                ),
            )])
        };
        let mut key = ScriptedKey::answering([
            (
                0,
                info(&["credMgmt", "pinUvAuthToken", "credentialMgmtPreview"]),
            ),
            (0, info(&["credentialMgmtPreview"])),
            (0, info(&["clientPin"])),
        ]);
        let mut read = || CredentialManagement::read(&mut key, limits()).expect("info");
        assert_eq!(read(), Some(CredentialManagement::Standard));
        assert_eq!(read(), Some(CredentialManagement::Preview));
        assert_eq!(read(), None);
        assert_eq!(key.sent[0], (command::GET_INFO, Vec::new()));
        assert_eq!(
            CredentialManagement::Standard.token_request(None),
            TokenRequest::Permissions {
                permissions: 0x04,
                rp_id: None
            },
            "every site"
        );
    }
}
